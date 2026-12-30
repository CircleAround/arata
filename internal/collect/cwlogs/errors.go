package cwlogs

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// 入口の束ごとの 5xx (endpoint_error_spike の材料。ADR 0145 の 2 節)。クエリ B の束の拒否の行 (denied.go) に 5xx の行を足す。クエリも読む量も増えない。
//
// 決定:
//   - error_statuses を書かないソースの B は 1 バイトも変えない
//   - 並びは 登録 > 拒否 > 5xx (errorRank)。障害で 5xx の行が増えて上限に当たっても、登録と拒否の行は落ちない
//   - 拒否か 5xx かは Go でステータスから分ける。並べ替えのためだけに、拒否の行の印 d_m (ステータスの頭の 4) を parse で付ける
//     (s_m と同じく、count(<捕獲>) を使う。比較の式の値が数になるかは確かめていないので使わない)
//   - alb_access はターゲットのステータスで数える。alb_own_errors なら、ターゲットに届いていない (app_status が "-") 行の ALB の 502・503・504 も数える
//   - 部品ごとに、数えたステータスを書いた印の行を 1 つ残す (MergedQuery.Stamp)。日の値の「読んだ時の数」はこの印だけで数える:
//     5xx を数える前に読んだ日を 0 件の平常帯にすると、入れた直後に全部が新しい種類になるため
//   - 日の値の From は拒否と同じ http_denied (同じ B の束の行)。名前は endpoint_error_*
const (
	// deniedRowMark は拒否の行の印の集計の列。
	deniedRowMark = "d_mark"
	// errorTrunc は行の上限に当たった部品の行に書き添える印 (5xx の行が欠けた)。
	errorTrunc = "e_trunc"
	// errorReadMark は部品の印の行の列。値は数えたステータス (, 区切り)。
	errorReadMark = "e_read"
)

// endpoint_error_spike の日の値 (From は http_denied)。key の <束>・<HH:MM> は endpoint_denied_* と同じ。
const (
	MetricErrorHours           = "endpoint_error_hours"             // key = <ステータス>。その日のうち、このステータスを数えて B を読んだ時の数
	MetricErrorDay             = "endpoint_error_day"               // key = <束>。その日の件数
	MetricErrorSourcesDay      = "endpoint_error_sources_day"       // key = <束>。その日の異なる送り元の数
	MetricErrorStatus          = "endpoint_error_status"            // key = <束>|<ステータス>。ステータスごとの件数
	MetricErrorWindow          = "endpoint_error_window"            // key = <束>|<HH:MM>。その時刻から 60 分の件数 (0 の窓は出さない)
	MetricErrorWindowSources   = "endpoint_error_window_sources"    // key = <束>|<HH:MM>。その窓の異なる送り元の数
	MetricErrorWindowPerSource = "endpoint_error_window_per_source" // key = <束>|<HH:MM>。その窓で 1 つの送り元からの最大の件数
	MetricErrorWindowStatus    = "endpoint_error_window_status"     // key = <束>|<HH:MM>|<ステータス>。その窓のステータスごとの件数
	MetricErrorWindowMax       = "endpoint_error_window_max"        // key = <束>。その日に始まる窓の最大の件数
	MetricErrorWindowAt        = "endpoint_error_window_at"         // key = <束>。最大になった窓の始まり (UNIX 秒。同じ最大なら早い方)
	MetricErrorTruncated       = "endpoint_error_truncated"         // key なし。その日の、行の上限に当たった部品の数 (5xx の件数と送り元の数は下限)
)

var errorMetrics = groupMetrics{truncated: MetricErrorTruncated, day: MetricErrorDay, sourcesDay: MetricErrorSourcesDay, status: MetricErrorStatus,
	window: MetricErrorWindow, windowSources: MetricErrorWindowSources, windowPerSource: MetricErrorWindowPerSource, windowStatus: MetricErrorWindowStatus,
	windowMax: MetricErrorWindowMax, windowAt: MetricErrorWindowAt}

// ownErrors は ALB 自身の応答も数えるか (ターゲットのステータスを取り出す形式だけ)。
func ownErrors(p Profile, es config.EndpointErrorSpike) bool {
	return es.ALBOwnErrors && p.Has("app_status")
}

// countedErrors は数える 5xx のステータス (小さい順)。
func countedErrors(p Profile, es config.EndpointErrorSpike) []int {
	out := slices.Clone(es.ErrorStatuses)
	if ownErrors(p, es) {
		out = append(out, config.ALBOwnErrorStatuses...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// errorStatusCond は拒否と 5xx の行のステータスの条件。
func errorStatusCond(p Profile, ed config.EndpointDeniedSpike, es config.EndpointErrorSpike) string {
	field := deniedStatusField(p)
	cond := inList(field, intsToStrings(append(slices.Clone(ed.Statuses), es.ErrorStatuses...)))
	if ownErrors(p, es) {
		cond = "(" + cond + " or (" + field + " like /^-$/ and " + inList("status", intsToStrings(config.ALBOwnErrorStatuses)) + "))"
	}
	return cond
}

// errorRank は並べ替えのキー。登録 1 件 (10^12) > 拒否 1 件 (10^6) > 5xx の件数。1 分に 1 つの送り元から 100 万件を超えない限り、段は入れ替わらない。
// 数の大きさは、登録 1 件 = 10^12 なので、1 行 (1 分・1 つの送り元) の登録の成功 s_mark が 9,000 件までなら 2^53 (約 9.007 × 10^15) に収まり、倍精度でも 1 件まで正確。
// s_mark は多くて数十の想定。仮に超えても、丸められるのは下の桁 (5xx の件数) だけで、登録 > 拒否 > 5xx の順は変わらない。
// 10^12 を 1 つの数で書かないのは、大きな整数の扱いを確かめていないため。
func errorRank(signup bool) string {
	rank := "coalesce(" + deniedRowMark + ", 0) * 1000000 + " + signupHits
	if signup {
		rank = "coalesce(" + signupMark + ", 0) * 1000000 * 1000000 + " + rank
	}
	return rank
}

// errorStatusOf は行の、数える 5xx のステータスを返す関数を作る。
func errorStatusOf(p Profile, es config.EndpointErrorSpike) func(map[string]string) (int, bool) {
	field, own := deniedStatusField(p), ownErrors(p, es)
	return func(r map[string]string) (int, bool) {
		st := strings.TrimSpace(r[field])
		if own && st == "-" {
			code, err := strconv.Atoi(strings.TrimSpace(r["status"]))
			return code, err == nil && containsInt(config.ALBOwnErrorStatuses, code)
		}
		code, err := strconv.Atoi(st)
		return code, err == nil && containsInt(es.ErrorStatuses, code)
	}
}

// emitErrors は [from, to) の部分の行から、部分の行のある日の束の 5xx の値を作る。
func (c *Collector) emitErrors(ctx context.Context, from, to time.Time, sink collect.RecordSink) error {
	es := c.checks.EndpointErrorSpike
	return c.emitGroups(ctx, from, to, errorMetrics, countedErrors(c.prof, es), errorTrunc, func(rows []map[string]string) []deniedHit {
		return readGroupRows(rows, deniedGroupsOf(c.checks.EndpointDeniedSpike), errorStatusOf(c.prof, es), c.DeniedSource)
	}, func(emit emitFunc, day string, rows []map[string]string, _ int) error {
		hours := errorHours(rows)
		for _, code := range countedErrors(c.prof, es) {
			if n := len(hours[strconv.Itoa(code)]); n > 0 {
				if err := emit(day, MetricErrorHours, strconv.Itoa(code), float64(n)); err != nil {
					return err
				}
			}
		}
		return nil
	}, sink)
}

// errorHours は部品の印の行から、ステータス → それを数えて読んだ時 を返す。
func errorHours(rows []map[string]string) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	for _, r := range rows {
		v, ok := r[errorReadMark]
		if !ok {
			continue
		}
		t, ok := parseTime(r["t"])
		if !ok {
			continue
		}
		for _, st := range strings.Split(v, ",") {
			if out[st] == nil {
				out[st] = map[string]bool{}
			}
			out[st][t.Format(record.HourLayout)] = true
		}
	}
	return out
}
