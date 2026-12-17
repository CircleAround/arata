package engine

import (
	"context"
	"errors"
	"math"
	"sort"

	"github.com/CircleAround/arata/internal/codes"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/report"
	"github.com/CircleAround/arata/internal/report/schema"
	"github.com/CircleAround/arata/internal/store"
)

// FORMAT_DRIFT の判定 (設計書 2-2): 直近 driftRuns 回の解釈率の平均から driftDrop 以上落ちたら警告する。
// 決定: 過去の計測が driftMinRuns 回未満なら判定しない (導入直後の 1〜2 回の揺れで鳴らさない)。
const (
	driftRuns    = 7
	driftMinRuns = 3
	driftDrop    = 0.20
	// driftScanRuns は解釈率を探す run の数。hourly の run は Logs Insights を引かないので多めに見る。
	driftScanRuns = 200
)

// formatCoverage は collector の解釈率を report の形にし、FORMAT_DRIFT を判定してログに出す。
// FORMAT_MISMATCH のログは収集エラーとして Collect が出す。
func (e *Engine) formatCoverage(ctx context.Context, st collect.FormatStats, collectErr error, runID string) report.FormatCoverage {
	fc := report.FormatCoverage{Source: st.Source, Format: st.Format, LogGroup: st.LogGroup, Total: st.Total, Matched: st.Matched,
		Expected: st.Expected, BytesScanned: st.BytesScanned, Truncated: st.Truncated}
	fc.Requests = requestCoverage(st.Requests)
	fc.Queries = queryCoverage(st.Queries)
	fc.OutsideMatched = st.OutsideMatched
	fc.WAFLabels = wafLabelCoverage(st.WAFLabels)
	fc.ResetFlow, fc.AfterReset = resetFlowCoverage(st.ResetFlow), afterResetCoverage(st.AfterReset)
	if len(st.OutsideDays) > 0 {
		fc.OutsideCode = codes.StreamPrefixOutside
	}
	rate, ok := st.Rate()
	if !ok {
		return fc
	}
	r := round3(rate)
	fc.MatchRate = &r
	var ce *collect.Error
	if errors.As(collectErr, &ce) && ce.Code == collect.CodeFormatMismatch {
		fc.Code = collect.CodeFormatMismatch
		return fc
	}
	avg, n, err := e.recentMatchRate(ctx, st.Source)
	if err != nil {
		e.log.Warn("failed to read recent match rates", "code", codes.MatchRateHistoryUnavailable, "source", st.Source, "error", err.Error())
		return fc
	}
	if n < driftMinRuns {
		return fc
	}
	a := round3(avg)
	fc.RecentAverage = &a
	if avg-rate >= driftDrop {
		fc.Code = collect.CodeFormatDrift
		attrs := []any{"code", collect.CodeFormatDrift, "source", st.Source, "log_group", st.LogGroup, "format", st.Format,
			"match_rate", r, "recent_average", a, "recent_runs", n}
		if runID != "" {
			attrs = append(attrs, "run_id", runID)
		}
		e.log.Warn("match rate dropped sharply; log format may have changed", attrs...)
	}
	return fc
}

// resetFlowCoverage は再設定の流れの段の数を report の形にする (数えていないソースでは nil)。
func resetFlowCoverage(s *collect.ResetFlowStats) *schema.ResetFlowCoverage {
	if s == nil {
		return nil
	}
	return &schema.ResetFlowCoverage{Days: s.Days, Hours: s.Hours, Steps: copyCounts(s.Steps), Dropped: s.Dropped}
}

// afterResetCoverage は再設定の後の書き込みの数を report の形にする (数えていないソースでは nil)。
func afterResetCoverage(s *collect.AfterResetStats) *schema.AfterResetCoverage {
	if s == nil {
		return nil
	}
	return &schema.AfterResetCoverage{Users: s.Users, Writes: s.Writes, Kinds: copyCounts(s.Kinds)}
}

// wafLabelCoverage はラベルの件数の集計を report の形にする (数えていないソースでは nil)。
func wafLabelCoverage(w *collect.WAFLabelStats) *report.WAFLabelCoverage {
	if w == nil {
		return nil
	}
	out := &report.WAFLabelCoverage{Days: w.Days, DaysWithAny: w.DaysWithAny}
	for _, s := range w.Shares {
		out.MissingCredentialShare = append(out.MissingCredentialShare, wafLabelShare(s.ACL, s.Namespace, int64(s.Missing), int64(s.Total)))
	}
	return out
}

func wafLabelShare(acl, ns string, missing, total int64) schema.WAFLabelShare {
	s := schema.WAFLabelShare{WebACL: acl, Namespace: ns, Missing: missing, Total: total}
	if total > 0 {
		r := round3(float64(missing) / float64(total))
		s.Share = &r
	}
	return s
}

// addWAFLabelCoverage は q の数を t に足した複製を返す (init が日ごとの結果を合わせる)。割合は作り直す。
func addWAFLabelCoverage(t, q *report.WAFLabelCoverage) *report.WAFLabelCoverage {
	if t == nil || q == nil {
		if q == nil {
			return t
		}
		r := *q
		return &r
	}
	r := report.WAFLabelCoverage{Days: t.Days + q.Days, DaysWithAny: t.DaysWithAny + q.DaysWithAny}
	type key struct{ acl, ns string }
	sum := map[key][2]int64{}
	var order []key
	for _, l := range [][]schema.WAFLabelShare{t.MissingCredentialShare, q.MissingCredentialShare} {
		for _, s := range l {
			k := key{s.WebACL, s.Namespace}
			if _, ok := sum[k]; !ok {
				order = append(order, k)
			}
			v := sum[k]
			sum[k] = [2]int64{v[0] + s.Missing, v[1] + s.Total}
		}
	}
	sort.Slice(order, func(i, j int) bool {
		if order[i].acl != order[j].acl {
			return order[i].acl < order[j].acl
		}
		return order[i].ns < order[j].ns
	})
	for _, k := range order {
		r.MissingCredentialShare = append(r.MissingCredentialShare, wafLabelShare(k.acl, k.ns, sum[k][0], sum[k][1]))
	}
	return &r
}

// requestCoverage は request_lines のリクエスト単位の集計を report の形にする (それ以外の形式では nil)。
func requestCoverage(rs *collect.RequestStats) *report.RequestCoverage {
	if rs == nil {
		return nil
	}
	rc := &report.RequestCoverage{Total: rs.Total, Complete: rs.Complete, Expected: rs.Expected, WithStatus: rs.WithStatus,
		Starts: rs.Starts, Reused: rs.Reused, StartsUntagged: rs.StartsUntagged}
	if u := rs.Users; u != nil {
		rc.Users = &schema.UserCoverage{From: u.From, WithUser: u.Requests, Kinds: copyCounts(u.Kinds), WithBy: u.By, Invalid: u.Invalid}
		if u.States != nil {
			var n int64
			for _, v := range u.States {
				n += v
			}
			rc.Users.WithState, rc.Users.States = &n, copyCounts(u.States)
		}
	}
	if a := rs.Auth; a != nil {
		rc.Auth = &schema.AuthCoverage{Success: a.Success, Via: copyCounts(a.Via), Failure: a.Failure, Reasons: copyCounts(a.Reasons), Impersonate: a.Impersonate, Invalid: a.Invalid}
	}
	if s := rs.Signups; s != nil {
		rc.Signups = &schema.SignupCoverage{Success: s.Success, Via: copyCounts(s.Via), By: s.By, Invalid: s.Invalid}
	}
	if t := rs.Traps; t != nil {
		rc.Traps = &schema.TrapCoverage{Hits: t.Total, ByResult: copyCounts(t.ByResult), Unknown: t.Unknown, Invalid: t.Invalid}
	}
	if s := rs.Suspensions; s != nil {
		rc.Suspensions = &schema.SuspensionCoverage{Events: s.Total, ByAction: copyCounts(s.Events), Unknown: s.Unknown, Invalid: s.Invalid}
		if s.LockWithoutSuspension != nil {
			n := *s.LockWithoutSuspension
			rc.Suspensions.LockWithoutSuspension = &n
		}
	}
	setCompleteRate(rc)
	return rc
}

func copyCounts(m map[string]int64) map[string]int64 {
	out := make(map[string]int64, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// setCompleteRate は数から割合 (まとめられた割合と、ID の付いたリクエストの割合) を作り直す。
func setCompleteRate(rc *report.RequestCoverage) {
	rc.CompleteRate = nil
	if rc.Total > 0 {
		r := round3(float64(rc.Complete) / float64(rc.Total))
		rc.CompleteRate = &r
	}
	if rc.Users != nil {
		rc.Users.UserRate = nil
		if rc.Starts > 0 {
			r := round3(float64(rc.Users.WithUser) / float64(rc.Starts))
			rc.Users.UserRate = &r
		}
	}
}

// addRequestCoverage は q の数を t に足した複製を返す (init が日ごとの結果を合わせる)。割合は setCompleteRate で作り直す。
func addRequestCoverage(t, q *report.RequestCoverage) *report.RequestCoverage {
	r := *t
	r.Total, r.Complete, r.WithStatus = r.Total+q.Total, r.Complete+q.Complete, r.WithStatus+q.WithStatus
	r.Starts, r.Reused, r.StartsUntagged = r.Starts+q.Starts, r.Reused+q.Reused, r.StartsUntagged+q.StartsUntagged
	addCounts := func(dst, src map[string]int64) map[string]int64 {
		out := copyCounts(dst)
		for k, v := range src {
			out[k] += v
		}
		return out
	}
	if t.Users != nil && q.Users != nil {
		u := *t.Users
		u.WithUser, u.WithBy, u.Invalid, u.Kinds = u.WithUser+q.Users.WithUser, u.WithBy+q.Users.WithBy, u.Invalid+q.Users.Invalid, addCounts(u.Kinds, q.Users.Kinds)
		r.Users = &u
	}
	if t.Auth != nil && q.Auth != nil {
		a := *t.Auth
		a.Success, a.Failure, a.Impersonate, a.Invalid = a.Success+q.Auth.Success, a.Failure+q.Auth.Failure, a.Impersonate+q.Auth.Impersonate, a.Invalid+q.Auth.Invalid
		a.Via, a.Reasons = addCounts(a.Via, q.Auth.Via), addCounts(a.Reasons, q.Auth.Reasons)
		r.Auth = &a
	}
	if t.Traps != nil && q.Traps != nil {
		tr := *t.Traps
		tr.Hits, tr.Unknown, tr.Invalid, tr.ByResult = tr.Hits+q.Traps.Hits, tr.Unknown+q.Traps.Unknown, tr.Invalid+q.Traps.Invalid, addCounts(tr.ByResult, q.Traps.ByResult)
		r.Traps = &tr
	}
	if t.Suspensions != nil && q.Suspensions != nil {
		sp := *t.Suspensions
		sp.Events, sp.Unknown, sp.Invalid, sp.ByAction = sp.Events+q.Suspensions.Events, sp.Unknown+q.Suspensions.Unknown, sp.Invalid+q.Suspensions.Invalid, addCounts(sp.ByAction, q.Suspensions.ByAction)
		if a, b := t.Suspensions.LockWithoutSuspension, q.Suspensions.LockWithoutSuspension; a != nil || b != nil {
			var n int64
			for _, p := range []*int64{a, b} {
				if p != nil {
					n += *p
				}
			}
			sp.LockWithoutSuspension = &n
		}
		r.Suspensions = &sp
	}
	return &r
}

// recentMatchRate は直近 driftRuns 回 (このソースの解釈率を記録した run) の平均。
// 決定 (ADR 0132): 窓を指定する収集 (collect --window) は入れない。人が過去の日を引くと、その日の崩れが今の判定に混ざる。
func (e *Engine) recentMatchRate(ctx context.Context, source string) (float64, int, error) {
	runs, err := e.st.RecentRuns(ctx, driftScanRuns)
	if err != nil {
		return 0, 0, err
	}
	sum, n := 0.0, 0
	for _, r := range runs {
		if r.Profile == collectRunProfile {
			continue
		}
		rates, _ := r.Stats["match_rates"].(map[string]any)
		v, ok := rates[source].(float64)
		if !ok {
			continue
		}
		sum += v
		n++
		if n == driftRuns {
			break
		}
	}
	if n == 0 {
		return 0, 0, nil
	}
	return sum / float64(n), n, nil
}

// queryCoverage はクエリごとの読み取りの量・本数・時間を report の形にする (ADR 0132)。
func queryCoverage(l []collect.QueryStat) []report.QueryCoverage {
	var out []report.QueryCoverage
	for _, q := range l {
		v := report.QueryCoverage{Query: q.Name, Runs: q.Runs, RangeMinutes: q.RangeMinutes, RereadMinutes: q.RereadMinutes, BytesScanned: q.BytesScanned,
			Seconds: round3(q.Seconds), LimitRetries: q.LimitRetries, TruncatedMinutes: q.TruncatedMinutes, TruncatedHours: q.TruncatedHours}
		if q.HasRecords {
			matched, kept := q.RecordsMatched, q.RecordsKept
			v.RecordsMatched, v.RecordsKept = &matched, &kept
		}
		out = append(out, v)
	}
	return out
}

// refreshScanned は、収集の後に流したクエリ (listed) の読み取りを、もう作ったソースの行に入れ直す (ADR 0132)。
func refreshScanned(l []report.FormatCoverage, st *collect.FormatStats) {
	if st == nil {
		return
	}
	for i := range l {
		if l[i].Source == st.Source {
			l[i].BytesScanned, l[i].Queries = st.BytesScanned, queryCoverage(st.Queries)
		}
	}
}

// addQueryCoverage は q の数を名前ごとに t に足した複製を返す (init が日ごとの結果を合わせる)。
func addQueryCoverage(t, q []report.QueryCoverage) []report.QueryCoverage {
	out := append([]report.QueryCoverage(nil), t...)
	plus := func(a, b *float64) *float64 {
		if a == nil || b == nil {
			if a == nil {
				return b
			}
			return a
		}
		v := *a + *b
		return &v
	}
next:
	for _, n := range q {
		for i := range out {
			o := &out[i]
			if o.Query != n.Query {
				continue
			}
			o.Runs, o.RangeMinutes, o.RereadMinutes = o.Runs+n.Runs, o.RangeMinutes+n.RangeMinutes, o.RereadMinutes+n.RereadMinutes
			o.BytesScanned, o.Seconds, o.LimitRetries = o.BytesScanned+n.BytesScanned, round3(o.Seconds+n.Seconds), o.LimitRetries+n.LimitRetries
			o.TruncatedMinutes, o.TruncatedHours = o.TruncatedMinutes+n.TruncatedMinutes, o.TruncatedHours+n.TruncatedHours
			o.RecordsMatched, o.RecordsKept = plus(o.RecordsMatched, n.RecordsMatched), plus(o.RecordsKept, n.RecordsKept)
			continue next
		}
		out = append(out, n)
	}
	return out
}

// truncatedDays は、窓に重なる UTC の日のうち、WAF の集計のクエリが行の上限に当たった日 (日の値から。止めた要求のクエリが先。ADR 0132)。
// この run で読んだ分だけでなく、前の回 (時ごとの収集) で当たった分も出す。
func (e *Engine) truncatedDays(ctx context.Context, w collect.Window) ([]report.TruncatedDay, error) {
	days := utcDays(w)
	if len(days) == 0 {
		return nil, nil
	}
	var out []report.TruncatedDay
	for _, m := range cwlogs.WAFTruncatedMetrics {
		l, err := e.st.Metrics(ctx, store.MetricFilter{Metric: m.Metric, From: days[0], To: days[len(days)-1]})
		if err != nil {
			return nil, err
		}
		sort.SliceStable(l, func(i, j int) bool {
			if l[i].Source != l[j].Source {
				return l[i].Source < l[j].Source
			}
			return l[i].Date < l[j].Date
		})
		for _, v := range l {
			if v.Value > 0 {
				out = append(out, report.TruncatedDay{Source: v.Source, Query: m.Query, Date: v.Date, Minutes: int(v.Value)})
			}
		}
	}
	return out, nil
}

// addFormatStats は runs.stats に解釈率とスキャン量を残す (FORMAT_DRIFT の判定元)。
func addFormatStats(stats map[string]any, formats []report.FormatCoverage) {
	if len(formats) == 0 {
		return
	}
	rates, scanned, truncated, requests, queries := map[string]any{}, map[string]any{}, map[string]any{}, map[string]any{}, map[string]any{}
	for _, f := range formats {
		if q := f.Requests; q != nil {
			m := map[string]any{"total": q.Total, "complete": q.Complete, "with_status": q.WithStatus, "starts": q.Starts,
				"request_id_reused": q.Reused, "starts_untagged": q.StartsUntagged}
			if q.CompleteRate != nil {
				m["complete_rate"] = *q.CompleteRate
			}
			// ID の付いたリクエストの割合 (ADR 0052。後から「直近の平均から落ちた」を判定する元)
			if u := q.Users; u != nil {
				m["user_id_from"], m["with_user"], m["with_by"], m["user_id_invalid"] = u.From, u.WithUser, u.WithBy, u.Invalid
				if u.UserRate != nil {
					m["user_rate"] = *u.UserRate
				}
			}
			if a := q.Auth; a != nil {
				m["auth_success"], m["auth_failure"], m["auth_impersonate"], m["auth_invalid"] = a.Success, a.Failure, a.Impersonate, a.Invalid
			}
			requests[f.Source] = m
		}
		if f.MatchRate != nil {
			rates[f.Source] = *f.MatchRate
		}
		scanned[f.Source] = f.BytesScanned
		if len(f.Queries) > 0 {
			queries[f.Source] = f.Queries
		}
		if len(f.Truncated) > 0 {
			truncated[f.Source] = f.Truncated
		}
	}
	stats["match_rates"] = rates
	stats["bytes_scanned"] = scanned
	// クエリごとの読み取りの量・本数・時間 (ADR 0132。収集だけの run は報告を出さないので、ここで見る)
	if len(queries) > 0 {
		stats["queries"] = queries
	}
	// 行の上限 (10000) に当たった集計 (件数は少なめ。ADR 0023)
	if len(truncated) > 0 {
		stats["truncated_aggregates"] = truncated
	}
	// request_lines のリクエスト単位の集計 (まとめられた割合・使い回し。ADR 0051)
	if len(requests) > 0 {
		stats["request_stats"] = requests
	}
}

func round3(f float64) float64 { return math.Round(f*1000) / 1000 }

func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortFormats(l []report.FormatCoverage) {
	sort.Slice(l, func(i, j int) bool { return l[i].Source < l[j].Source })
}

// streamSiblings は src と同じロググループ (同じリージョン) を読む、ほかの cloudwatch-logs のソースの stream_prefix
// (空の文字列は接頭辞なし)。外の行 (ADR 0097) に数えない。
func streamSiblings(srcs []config.Source, src config.Source) []string {
	var out []string
	for _, o := range srcs {
		if o.ID == src.ID || o.Kind != config.KindCloudWatchLogs || o.LogGroup != src.LogGroup || len(o.Regions) == 0 || len(src.Regions) == 0 || o.Regions[0] != src.Regions[0] {
			continue
		}
		out = append(out, o.StreamPrefix)
	}
	return out
}
