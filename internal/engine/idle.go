package engine

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/CircleAround/arata/internal/checks"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/report"
	"github.com/CircleAround/arata/internal/store"
)

// checks_skipped の cause (report.json。ADR 0118)。
const (
	// CauseIdle は設定のせいで動かない (設定が空、または要る記録を出すソースが設定に無い)。設定を直すまで毎回同じ。
	CauseIdle = "idle"
	// CauseFailed は要る記録を出すソースが、この回の収集で失敗した。
	CauseFailed = "failed"
	// CauseUnavailable は collector が「取れない」と報告した (GuardDuty が無効、ID の付いた行が 0 件など。ADR 0015)。
	CauseUnavailable = "unavailable"
	// CauseNotCollected は要る記録を出すソースは設定にあるが、この回の run では読まなかった。
	CauseNotCollected = "not_collected"
)

// IdleCheck は、プロファイルに入っているが、設定のせいで何も見ないチェック (ADR 0118)。
// 設定だけで決まり、AWS にもストアにも繋がずに分かる。doctor・config check・run が同じ判定を使う。
type IdleCheck struct {
	Check    string
	Profiles []string // 入っているプロファイル (名前の順)
	Reason   string
}

// configuredRegistry は、プロファイル profile の設定の値 (checks:。どのプロファイルでも同じ。ADR 0153) と、ソースの設定から作る値で組んだチェックの一覧。
// 設定が空かどうか (checks.Disabler) は、これに聞く (既定値の Registry では分からない)。
func configuredRegistry(cfg *config.Config, profile string) *checks.Registry {
	r := checks.NewRegistryFor(cfg.ChecksFor(profile))
	r.SetAuditLogGroups(cfg.AuditLogGroups())
	r.SetWAFGlobalUnread(cfg.WAFGlobalUnread())
	r.SetUnusedRegionSources(cfg.UnusedRegionSources())
	r.SetPathIDSources(cfg.PathIDSources())
	r.SetHourlyWAFSources(cfg.HourlyWAFSources())
	return r
}

// configuredKinds は、設定のソースのどれかが出すレコード種類。
func configuredKinds(cfg *config.Config) map[record.Kind]bool {
	out := map[record.Kind]bool{}
	for _, src := range cfg.Sources {
		for _, k := range kindsOf(cfg, src) {
			out[k] = true
		}
	}
	return out
}

// idleReason は、設定で組んだチェック c が設定のせいで何も見ないなら理由を返す (動くなら "")。
//   - 設定が空で何も見ない (checks.Disabler。ADR 0050・0118)
//   - 要る記録 (Needs、保存済みの集計だけを読むものは StoredNeeds) を出すソースが設定に 1 つも無い
func idleReason(c checks.Check, configured map[record.Kind]bool) string {
	if d, ok := c.(checks.Disabler); ok && d.Disabled() != "" {
		return d.Disabled()
	}
	needs := c.Needs()
	if sn, ok := c.(checks.StoredNeeder); ok {
		needs = append(append([]record.Kind{}, needs...), sn.StoredNeeds()...)
	}
	for _, k := range needs {
		if !configured[k] {
			return fmt.Sprintf("no %s source", k)
		}
	}
	return ""
}

// IdleChecks は、どれかのプロファイルに入っていて、設定のせいで何も見ないチェックを、名前の順に返す (ADR 0118)。
// 未知のチェックは数えない (CONFIG_INVALID として別に出る)。reg は既定値の Registry (default-* の展開に使う)。
func IdleChecks(cfg *config.Config, reg *checks.Registry) []IdleCheck {
	configured := configuredKinds(cfg)
	byName := map[string]*IdleCheck{}
	profiles := make([]string, 0, len(cfg.Profiles))
	for p := range cfg.Profiles {
		profiles = append(profiles, p)
	}
	sort.Strings(profiles)
	for _, pname := range profiles {
		r := configuredRegistry(cfg, pname)
		for _, name := range cfg.Profiles[pname].ExpandChecks(reg.Defaults()) {
			c, ok := r.Get(name)
			if !ok {
				continue
			}
			reason := idleReason(c, configured)
			if reason == "" {
				continue
			}
			ic := byName[name]
			if ic == nil {
				ic = &IdleCheck{Check: name, Reason: reason}
				byName[name] = ic
			}
			ic.Profiles = append(ic.Profiles, pname)
		}
	}
	out := make([]IdleCheck, 0, len(byName))
	for _, ic := range byName {
		out = append(out, *ic)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Check < out[j].Check })
	return out
}

// InputZeroDays は、材料が続けて 0 なら CHECK_NO_INPUT を警告する日数 (ADR 0118 の 2 節)。
// 決定: 規則で固定する (設定にしない)。1 日の 0 は平常でありうる (429 は出ない日もある) ので、週をまたいで続いたときだけ。
const InputZeroDays = 7

// checkInput は走ったチェック c の材料の数 (ADR 0118 の 2 節)。窓に重なる UTC の日の和と、窓の終わりの日から遡った 0 の続き。
func checkInput(ctx context.Context, q store.Query, name string, c checks.InputCounter, w collect.Window) (report.CheckInput, error) {
	first := w.From.UTC().Format(record.DateLayout)
	lastT := w.To.Add(-time.Nanosecond).UTC()
	last := lastT.Format(record.DateLayout)
	from := min(first, lastT.AddDate(0, 0, -(InputZeroDays-1)).Format(record.DateLayout))
	days, err := c.Inputs(ctx, q, from, last)
	if err != nil {
		return report.CheckInput{}, err
	}
	out := report.CheckInput{Check: name, Metric: c.InputMetric(), ZeroDays: zeroDays(days, last)}
	for d, v := range days {
		if d >= first && d <= last {
			out.Count += v
			out.CollectedDays++
		}
	}
	return out, nil
}

// zeroDays は last から遡って、収集した日 (days にある日) で材料が 0 の日が続いた数 (InputZeroDays で止める。収集していない日で途切れる)。
func zeroDays(days map[string]float64, last string) int {
	t, err := time.Parse(record.DateLayout, last)
	if err != nil {
		return 0
	}
	n := 0
	for n < InputZeroDays {
		v, ok := days[t.AddDate(0, 0, -n).Format(record.DateLayout)]
		if !ok || v != 0 {
			break
		}
		n++
	}
	return n
}

// warnNoInput は、材料が InputZeroDays 続けて 0 のチェックを、WARN の 1 行 (CHECK_NO_INPUT) にまとめる (ADR 0118 の 2 節)。終了コードは変えない。
func (e *Engine) warnNoInput(profileName string, inputs []report.CheckInput) {
	var names []string
	for _, in := range inputs {
		if in.ZeroDays >= InputZeroDays {
			names = append(names, in.Check)
		}
	}
	if len(names) == 0 {
		return
	}
	sort.Strings(names)
	e.log.Warn("checks found no input lines on any collected day for a week; they report 0 findings without anything to judge", "code", CodeCheckNoInput, "profile", profileName, "checks", names,
		"days", InputZeroDays, "hint", "see coverage.inputs in report.json; check the paths and statuses in the check's settings against the access log")
}
