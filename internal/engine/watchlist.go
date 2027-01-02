package engine

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"time"

	"github.com/CircleAround/arata/internal/checks"
	"github.com/CircleAround/arata/internal/codes"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/report/schema"
	"github.com/CircleAround/arata/internal/store"
	"github.com/CircleAround/arata/internal/watchlist"
)

// watchState は、この回に使う見張りの一覧 (ADR 0166)。
type watchState struct {
	state, version, reason string
	rows                   []watchlist.Row
	problems               []watchlist.Problem
	excepts                []watchlist.Except // 今のファイルを読めた時だけ
	badWatch               []string           // 誤りの見張りの行の対象
}

// loadWatchlist は、一覧のファイルを 1 度だけ読む (書いていなければ何もしない)。
//
// 決定 (ADR 0166 の 5 節):
//   - 読めれば、ストアの表を丸ごと置き換える。全体の誤りなら表に触らず、前に読めた内容を使う
//   - 読めない事では回を止めない。ほかの検査は走り、watchlist_unreadable が知らせる。止めるのは、ストアの表を読み書きできない時だけ
//   - 表の行は、期限を過ぎ、もう判定しない (前の日の頭より前に切れた) なら消す。対象の番号を長く残さない
func (e *Engine) loadWatchlist(ctx context.Context, now time.Time) error {
	e.watch = nil
	if !e.cfg.WatchlistOn() {
		return nil
	}
	s := &watchState{}
	var file watchlist.File
	b, version, err := e.st.ReadFile(ctx, e.cfg.Watchlist.Path, watchlist.MaxBytes)
	switch {
	case err == nil:
		file = watchlist.Parse(b, e.cfg.WatchVocabulary())
	case errors.Is(err, fs.ErrNotExist):
		file.Reason = watchlist.ReasonMissing
	case errors.Is(err, store.ErrObjectTooLarge):
		file.Reason = watchlist.ReasonTooLarge
	default:
		file.Reason = watchlist.ReasonUnreadable
	}
	if file.Reason != "" {
		// 誤りの文は、場所と、読めなかった訳だけ (中身は入らない)
		attrs := []any{"code", codes.WatchlistUnreadable, "path", e.cfg.Watchlist.Path, "reason", file.Reason}
		if err != nil {
			attrs = append(attrs, "error", err.Error())
		}
		e.log.Warn("cannot use the watchlist; the last readable rows are used until they expire, and watchlist_unreadable reports it", attrs...)
	}
	// 判定は前の日の頭から (checks の hourlyDates)
	floor := cwlogs.DayStart(now).AddDate(0, 0, -1)
	if file.Reason == "" {
		s.state, s.version, s.problems, s.badWatch = schema.WatchlistOK, version, file.Problems, file.BadWatch
		var keep []store.WatchRow
		for _, r := range file.Rows {
			if !WatchRowHasMaterial(e.cfg, r) {
				s.problems = append(s.problems, watchlist.Problem{Line: r.Line, Reason: watchlist.ReasonNoMaterial})
				s.badWatch = append(s.badWatch, r.Target)
				continue
			}
			s.rows = append(s.rows, r)
			if r.Expires.After(floor) {
				keep = append(keep, store.WatchRow{ID: r.ID, Body: r.Encode(), Expires: r.Expires})
			}
		}
		for _, x := range file.Excepts {
			if !ExceptCheckRuns(e.cfg, e.deps.Registry, x) {
				s.problems = append(s.problems, watchlist.Problem{Line: x.Line, Reason: watchlist.ReasonCheckNotRun})
				continue
			}
			s.excepts = append(s.excepts, x)
		}
		slices.SortStableFunc(s.problems, func(a, b watchlist.Problem) int { return a.Line - b.Line })
		if err := e.st.PutWatchRows(ctx, keep, version); err != nil {
			return err
		}
		e.watch = s
		return nil
	}
	if err := e.st.ExpireWatchRows(ctx, floor); err != nil {
		return err
	}
	rows, version, ok, err := e.st.WatchRows(ctx)
	if err != nil {
		return err
	}
	s.state, s.reason = schema.WatchlistNone, file.Reason
	if ok {
		s.state, s.version = schema.WatchlistPrevious, version
		for _, r := range rows {
			if x, good := watchlist.RestoreRow(r.Body); good {
				s.rows = append(s.rows, x)
			}
		}
	}
	e.watch = s
	return nil
}

// WatchRowHasMaterial は、行に書いた語のどれか 1 つでも、材料を出すソースが設定に在るか。
// run と arata watchlist check が同じ規則で使う。
// 決定: 設定だけで決める。まだ 1 度も集めていないだけなら誤りにせず、報告の watchlist.unseen に出す。
func WatchRowHasMaterial(cfg *config.Config, r watchlist.Row) bool {
	return slices.ContainsFunc(cfg.WatchSources(), func(id string) bool {
		return slices.ContainsFunc(r.Operations, func(w string) bool { return cfg.WatchMaterial(id, w) })
	})
}

// ExceptCheckRuns は、例外の検査がどれかのプロファイルに在るか (試しの検査も在るとみなす)。run と arata watchlist check が同じ規則で使う。
func ExceptCheckRuns(cfg *config.Config, reg *checks.Registry, x watchlist.Except) bool {
	return slices.ContainsFunc(cfg.ProfileNames(), func(name string) bool {
		return slices.Contains(cfg.Profiles[name].ExpandChecks(reg.Defaults()), x.Check)
	})
}

// exceptInput は、この回に効かせる例外 (無ければ nil)。見張りとの重なりは、ここで期間にして渡す。
func (e *Engine) exceptInput(s *watchState) *checks.ExceptInput {
	if s == nil || len(s.excepts) == 0 {
		return nil
	}
	in := &checks.ExceptInput{ByCheck: map[string][]checks.Exception{}, Hit: e.cfg.ExceptHit}
	for _, x := range s.excepts {
		c := checks.Exception{ID: x.ID, Target: x.Target, Use: x.Use, From: x.From, Expires: x.Expires, BadWatch: slices.Contains(s.badWatch, x.Target)}
		for _, r := range s.rows {
			if r.Target == x.Target && slices.ContainsFunc(r.Operations, func(w string) bool { return e.cfg.ExceptOverlaps(x.Check, x.Use, w) }) {
				c.Watched = append(c.Watched, checks.ExceptPeriod{From: r.From, To: r.Expires})
			}
		}
		in.ByCheck[x.Check] = append(in.ByCheck[x.Check], c)
	}
	return in
}

// watchPlan は、ソース id で作る見張りの材料。
func (e *Engine) watchPlan(id string) *cwlogs.WatchPlan {
	p := &cwlogs.WatchPlan{Endpoints: e.cfg.Checks.WriteRepeat.Covers(id), Anonymous: e.cfg.WatchAnonymous(id), EndpointOf: e.cfg.WatchEndpointOf,
		Mark: func(w string) bool { return contains(config.LoginFollowupMarks, w) }}
	for _, r := range e.watch.rows {
		if slices.ContainsFunc(r.Operations, func(w string) bool { return e.cfg.WatchMaterial(id, w) }) {
			p.Rows = append(p.Rows, r)
		}
	}
	return p
}

// watchInput は、検査に渡す一覧と例外 (書いていなければ nil)。
func (e *Engine) watchInput(ctx context.Context, w collect.Window) (*checks.WatchInput, *checks.ExceptInput, error) {
	if !e.cfg.WatchlistOn() {
		return nil, nil, nil
	}
	if e.watch == nil {
		if err := e.loadWatchlist(ctx, e.deps.Now()); err != nil {
			return nil, nil, err
		}
		defer func() { e.watch = nil }()
	}
	in := &checks.WatchInput{State: e.watch.state, Version: e.watch.version, Rows: e.watch.rows, Excepts: e.watch.excepts, Reason: e.watch.reason, Problems: e.watch.problems,
		Material: e.cfg.WatchMaterial, Anonymous: e.cfg.WatchAnonymous}
	for _, src := range e.cfg.Sources {
		if !contains(e.cfg.WatchSources(), src.ID) {
			continue
		}
		// 部品を読む所 (cwlogs の readPartHours) と同じ境
		delay := src.IngestDelay
		if src.Request != nil {
			delay += src.Request.MaxDuration
		}
		until := e.deps.Now().UTC().Add(-delay)
		if w.To.Before(until) {
			until = w.To.UTC()
		}
		in.Sources = append(in.Sources, checks.WatchSource{ID: src.ID, Until: until.Truncate(src.PartLength())})
	}
	return in, e.exceptInput(e.watch), nil
}

// WatchlistProblems は、見張りの一覧の検査をプロファイルに書く時の誤り。run・doctor・config check が同じ規則で使う。
func WatchlistProblems(cfg *config.Config, reg *checks.Registry) []string {
	var out []string
	for _, name := range cfg.ProfileNames() {
		out = append(out, watchlistProblems(cfg, name, reg)...)
	}
	return out
}

// 決定 (ADR 0166):
//   - watchlist だけを書いた形は誤り。一覧が読めなくなっても、誰も気づかない
//   - 利用者ごとの記録を読む検査がほかに無いプロファイルも誤り。watchlist のためだけにログを読まない (読む量を増やさない)
func watchlistProblems(cfg *config.Config, profile string, reg *checks.Registry) []string {
	in := cfg.Profiles[profile].ExpandChecks(reg.Defaults())
	if !cfg.WatchlistOn() || !slices.Contains(in, "watchlist") {
		return nil
	}
	var out []string
	if !slices.Contains(in, "watchlist_unreadable") {
		out = append(out, fmt.Sprintf("profile %s: watchlist needs watchlist_unreadable in the same profile (it reports a list arata cannot read)", profile))
	}
	reads := slices.ContainsFunc(in, func(name string) bool {
		c, ok := reg.Get(name)
		if !ok || name == "watchlist" {
			return false
		}
		if d, ok := c.(checks.Disabler); ok && d.Disabled() != "" {
			return false
		}
		return slices.Contains(checks.CollectKinds(c), record.KindHTTPUserActivity)
	})
	if !reads && len(cfg.WatchSources()) > 0 {
		out = append(out, fmt.Sprintf("profile %s: watchlist reads nothing by itself; add a check that reads the same records to this profile (for example write_repeat or user_inactive_access)", profile))
	}
	return out
}
