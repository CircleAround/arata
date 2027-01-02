package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"sort"
	"time"

	"github.com/CircleAround/arata/internal/checks"
	"github.com/CircleAround/arata/internal/codes"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// 前の版の書いた利用者の ID と IP の組を消すコマンド (arata purge-user-ip) と、控え・audit.sqlite.bak の期限 (ADR 0131 の 7 節)。
const (
	// CodeUserIPPurgeDiffers は、消した後の判定が消す前と違う (何も消していない)。
	CodeUserIPPurgeDiffers = codes.UserIPPurgeDiffers
	// CodeUserIPPurgeFailed は、消す・戻すのを断った、または途中で止まった。
	CodeUserIPPurgeFailed = codes.UserIPPurgeFailed
	// CodeUserIPBackupOverdue は、消す日を過ぎた控えが残っている (警告)。
	CodeUserIPBackupOverdue = codes.UserIPBackupOverdue
	// CodeRebuildBackupExpired は、期限を過ぎた audit.sqlite.bak を消した。
	CodeRebuildBackupExpired = codes.RebuildBackupExpired
)

// UserIPCompare は、消す前と消した後の判定の比較。Key・利用者の ID・IP は持たない。
type UserIPCompare struct {
	// Profiles は評価したプロファイル (名前の順)。
	Profiles []string
	// Checks は走ったチェックごとの指摘の数 (全プロファイルの和。名前の順)。
	Checks []UserIPCheckDiff
	// CoverageSame は、走ったチェック・skip したチェック・注記 (coverage) が同じか。
	CoverageSame bool
}

// UserIPCheckDiff はチェック 1 つの指摘の数。Different は、片方にしか無いか、重大度・fingerprint・見出し・data の違う指摘。
type UserIPCheckDiff struct {
	Check           string
	Same, Different int
}

// Same は判定がすべて同じか。
func (c *UserIPCompare) Same() bool {
	for _, d := range c.Checks {
		if d.Different > 0 {
			return false
		}
	}
	return c.CoverageSame
}

// UserIPPurgeResult は PurgeUserIPs の結果。
type UserIPPurgeResult struct {
	*store.UserIPPurge
	// Compare は比べたときだけ (消すものが無ければ nil)。
	Compare *UserIPCompare
}

// PurgeUserIPs は、前の版が metrics と原本に書いた組を数え、消した後の判定を複製の上で比べる。apply なら、同じと確かめた後に消す。
// 判定が違うときは、apply でなければ結果だけを返し、apply なら何も消さずに USER_IP_PURGE_DIFFERS (どちらも結果を返す)。
func PurgeUserIPs(ctx context.Context, cfg *config.Config, deps Deps, apply bool) (*UserIPPurgeResult, error) {
	deps.fill(cfg)
	days := cfg.Retention.UserIPKeepDays()
	if days <= 0 {
		return nil, errors.New("retention.user_ip_days is not resolved")
	}
	now := deps.Now()
	res := &UserIPPurgeResult{}
	o := store.UserIPPurgeOptions{Apply: apply, Now: now, BackupDays: days, Keep: userIPKeep(cfg, now),
		Compare: func(ctx context.Context, before, after string) (bool, error) {
			c, err := compareStores(ctx, cfg, deps, now, before, after)
			if err != nil {
				return false, fmt.Errorf("compare the findings: %w", err)
			}
			res.Compare = c
			return c.Same(), nil
		}}
	var err error
	if cfg.Store.Scheme == "s3" {
		var api store.S3API
		if api, err = deps.S3Store(ctx, cfg); err != nil {
			err = fmt.Errorf("%w: %v", store.ErrS3Unavailable, err)
		} else {
			res.UserIPPurge, err = store.PurgeUserIPsS3(ctx, api, s3Location(cfg), o)
		}
	} else {
		res.UserIPPurge, err = store.PurgeUserIPs(ctx, cfg.Store.Dir, o)
	}
	if err != nil {
		if res.UserIPPurge == nil {
			res = nil
		}
		return res, purgeError(cfg, deps, err)
	}
	return res, nil
}

// RestoreUserIPs は控えから戻す (apply でなければ、戻せるかを確かめるだけ)。s3:// のストアでは、持ち主がバケットの前の版から戻す。
func RestoreUserIPs(ctx context.Context, cfg *config.Config, deps Deps, name string, apply bool) (*store.UserIPRestore, error) {
	deps.fill(cfg)
	if cfg.Store.Scheme == "s3" {
		return nil, purgeError(cfg, deps, errors.New("an s3:// store has no backup directory; the bucket's owner restores the previous versions of the objects (docs/purge-user-ip.md)"))
	}
	r, err := store.RestoreUserIPs(ctx, cfg.Store.Dir, name, apply, deps.Now())
	if err != nil {
		return r, purgeError(cfg, deps, err)
	}
	return r, nil
}

// purgeError は消す・戻すのに失敗した理由をログに出し、終了コード 2 にする。中断はそのまま返す (CLI が INTERRUPTED にする)。
func purgeError(cfg *config.Config, deps Deps, err error) error {
	dir := cfg.Store.String()
	code := CodeUserIPPurgeFailed
	switch {
	case errors.Is(err, context.Canceled):
		return err
	case errors.Is(err, store.ErrConflict):
		return storeConflict(deps, cfg, err)
	case isStoreUnavailable(err):
		return storeUnavailable(deps, cfg, err)
	case errors.Is(err, store.ErrLocked):
		code = CodeStoreLocked
	case errors.Is(err, store.ErrNoDatabase):
		code = CodeStoreCorrupt
	case errors.Is(err, store.ErrUserIPJudgement):
		code = CodeUserIPPurgeDiffers
	}
	deps.Logger.Error("purge-user-ip failed", "code", code, "store", dir, "error", err.Error())
	return &ExitError{Code: code, Exit: ExitConfig, Err: err}
}

// compareStores は 2 つのストアの複製を、同じ時刻で全部のプロファイルについて評価し、指摘と coverage を比べる。AWS には問い合わせない。
//
// 決定: 窓は max(window, max_catchup)。いちばん長く追いついた run が見る日まで比べる。
// 決定: 複製の評価のログは捨てる (同じ警告が 2 回ずつ出る)。判定に関わる違いは結果に出る。
func compareStores(ctx context.Context, cfg *config.Config, deps Deps, now time.Time, before, after string) (*UserIPCompare, error) {
	names := make([]string, 0, len(cfg.Profiles))
	for n := range cfg.Profiles {
		names = append(names, n)
	}
	sort.Strings(names)
	var judged [2]*judgement
	for i, dir := range []string{before, after} {
		var err error
		if judged[i], err = judge(ctx, cfg, deps, now, dir, names); err != nil {
			return nil, err
		}
	}
	a, b := judged[0], judged[1]
	out := &UserIPCompare{Profiles: names, Checks: []UserIPCheckDiff{}, CoverageSame: reflect.DeepEqual(a.coverage, b.coverage)}
	checksRun := map[string]bool{}
	for _, j := range judged {
		for c := range j.findings {
			checksRun[c] = true
		}
	}
	for c := range checksRun {
		d := UserIPCheckDiff{Check: c}
		for k, v := range a.findings[c] {
			if w, ok := b.findings[c][k]; ok && w == v {
				d.Same++
			} else {
				d.Different++
			}
		}
		for k := range b.findings[c] {
			if _, ok := a.findings[c][k]; !ok {
				d.Different++
			}
		}
		out.Checks = append(out.Checks, d)
	}
	sort.Slice(out.Checks, func(i, j int) bool { return out.Checks[i].Check < out.Checks[j].Check })
	return out, nil
}

// judgement はストア 1 つの評価の結果。
type judgement struct {
	findings map[string]map[string]string // チェック → プロファイルと Key → 重大度・fingerprint・見出し・data
	coverage []any
}

func judge(ctx context.Context, cfg *config.Config, deps Deps, now time.Time, dir string, profiles []string) (*judgement, error) {
	c := *cfg
	c.Store = config.Store{Scheme: "dir", Dir: dir}
	deps.Logger = slog.New(slog.DiscardHandler)
	deps.Now = func() time.Time { return now }
	e, err := OpenContext(ctx, &c, deps)
	if err != nil {
		return nil, err
	}
	defer e.Close()
	if err := e.prepareUserIPs(ctx, now); err != nil {
		return nil, err
	}
	out := &judgement{findings: map[string]map[string]string{}}
	profile, failed := "", error(nil)
	e.observe = func(check string, obs []checks.Observation) {
		for _, o := range obs {
			if err := out.add(profile, check, o); err != nil {
				failed = err
			}
		}
	}
	for _, name := range profiles {
		profile = name
		prof := c.Profiles[name]
		ev, err := e.Evaluate(ctx, name, collect.Window{From: now.Add(-max(prof.Window, prof.MaxCatchup)), To: now}, nil)
		if err != nil {
			return nil, err
		}
		out.coverage = append(out.coverage, ev.ChecksRun, ev.ChecksSkipped, ev.CoverageNotes, ev.Resets, ev.HoursSuspect, ev.HoursUnjudged, ev.Inputs, ev.Proposals, ev.Deferred, ev.Trial)
		for _, n := range ev.ChecksRun {
			if out.findings[n] == nil {
				out.findings[n] = map[string]string{}
			}
		}
		if failed != nil {
			return nil, failed
		}
	}
	return out, nil
}

// add は観測 1 つを足す。
//
// 決定: 差分判定の後の指摘でなく、チェックの返した観測を比べる。既にある指摘が「継続中」になると、差分判定は前回の重大度と data をそのまま返すので
// (checks.Diff)、消した後に軽くなっても同じに見える。
func (j *judgement) add(profile, check string, o checks.Observation) error {
	data, err := json.Marshal(o.Data)
	if err != nil {
		return err
	}
	if j.findings[check] == nil {
		j.findings[check] = map[string]string{}
	}
	// 同じ Key の観測が 2 つ以上あれば、順もそろっていることを比べる
	j.findings[check][profile+"\x00"+o.Key] += fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00", o.Severity, o.Fingerprint, o.Summary, data)
	return nil
}

// userIPKeep は組の移行と期限の指定。
func userIPKeep(cfg *config.Config, now time.Time) store.UserIPKeep {
	return store.UserIPKeep{From: userIPKeepFrom(cfg, now), PartsQuery: cwlogs.ActivityPartsQuery,
		PartsFrom: cwlogs.DayStart(now).AddDate(0, 0, -cfg.UserIPPartsDays()).Format(record.DateLayout)}
}

// sweepUserIPFiles は、期限を過ぎた audit.sqlite.bak を消し、消す日を過ぎた控えを知らせる (dir:// のストアだけ。run / evaluate / collect の始め)。
//
// 決定 (ADR 0131): audit.sqlite.bak は rebuild を戻すためのもので、組の期限を過ぎてから戻すことはまず無いので arata が消す。控えは、消すと
// 戻せなくなるので人が消し、arata は知らせるだけにする。どちらの失敗でも run は止めない。試しの実行では消さない。
func (e *Engine) sweepUserIPFiles(now time.Time) {
	if e.cfg.Store.Scheme == "s3" {
		return
	}
	if !e.scratch {
		days := e.cfg.Retention.UserIPKeepDays()
		path, err := store.ExpireRebuildBackup(e.cfg.Store.Dir, now.AddDate(0, 0, -days))
		switch {
		case err != nil:
			e.log.Warn("cannot delete the old database left by rebuild; it still holds user ID x IP pairs", "code", CodeRebuildBackupExpired, "path", path, "error", err.Error())
		case path != "":
			e.log.Info("deleted the old database left by rebuild (older than retention.user_ip_days)", "code", CodeRebuildBackupExpired, "path", path, "days", days)
		}
	}
	overdue, err := overdueUserIPBackups(e.cfg, now)
	if err != nil {
		e.log.Warn("cannot list the backups of purge-user-ip", "code", CodeUserIPBackupOverdue, "error", err.Error())
	}
	warnUserIPBackups(e.log, overdue)
}

func overdueUserIPBackups(cfg *config.Config, now time.Time) ([]store.UserIPBackup, error) {
	all, err := store.UserIPBackups(cfg.Store.Dir)
	var out []store.UserIPBackup
	for _, b := range all {
		if b.Overdue(now) {
			out = append(out, b)
		}
	}
	return out, err
}

func warnUserIPBackups(log *slog.Logger, overdue []store.UserIPBackup) {
	for _, b := range overdue {
		log.Warn("a backup of purge-user-ip is past its deletion date; it still holds user ID x IP pairs", "code", CodeUserIPBackupOverdue,
			"path", b.Path, "delete_after", b.DeleteAfter, "incomplete", b.Incomplete, "hint", "delete the directory if there is no need to restore it")
	}
}

// userIPBackups は、消すコマンドの控えを 1 つずつ行にする。消す日を過ぎていれば warn。
func (d *doctor) userIPBackups() {
	if d.cfg.Store.Scheme == "s3" {
		return
	}
	row := func(status, code, detail string) {
		d.res.Rows = append(d.res.Rows, DoctorRow{Source: "-", Kind: "-", Item: "user_ip_backup", Status: status, Code: code, Detail: detail})
	}
	all, err := store.UserIPBackups(d.cfg.Store.Dir)
	if err != nil {
		row(DoctorWarn, CodeUserIPBackupOverdue, "控えの一覧を読めない: "+err.Error())
		return
	}
	var overdue []store.UserIPBackup
	for _, b := range all {
		switch {
		case b.Incomplete:
			row(DoctorWarn, CodeUserIPBackupOverdue, b.Path+" は途中で止まった控えで、戻すのには使えない。利用者の ID と IP の組が残っているので消す")
		case b.Overdue(d.now):
			row(DoctorWarn, CodeUserIPBackupOverdue, fmt.Sprintf("%s は消す日 (%s) を過ぎた。利用者の ID と IP の組が残っているので、戻す必要が無ければ消す", b.Path, b.DeleteAfter))
		default:
			row(DoctorOK, "", fmt.Sprintf("%s (%s を過ぎたら消す)", b.Path, b.DeleteAfter))
			continue
		}
		overdue = append(overdue, b)
	}
	warnUserIPBackups(d.deps.Logger, overdue)
}
