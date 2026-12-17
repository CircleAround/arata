package cwlogs

import (
	"context"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/codes"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/record"
)

// クエリごとの読み取りの量・本数・時間と、行の上限 (MaxRows) で切れた量 (ADR 0132 の 1 節)。
//
// 決定:
//   - 1 回の収集 (Collect) の間、Insights に流したクエリを名前ごとに数え、FormatStats.Queries に出す (report.json の coverage.formats[].queries)
//   - 上限に当たったときの WARN (AGGREGATE_TRUNCATED) は、収集の終わりにクエリごとに 1 行だけ出す。止めた要求のクエリ (waf_blocks) を先頭にする。
//     範囲ごとの内訳は INFO に出す (時ごとの同じ WARN に、大事な方が埋もれないように)
//   - 切れた分数は部分の行にも書き添え、日の値 (waf_blocks_truncated・waf_challenges_truncated) にする。後の run でも、その日の値が下限だと分かる

// 行の上限に当たった範囲の、その日の分数の合計 (key なし。当たった日だけ。ADR 0132 の 1 節)。
const (
	MetricWAFBlocksTruncated     = "waf_blocks_truncated"     // BLOCK と許可された探索のクエリ (waf_blocks)
	MetricWAFChallengesTruncated = "waf_challenges_truncated" // Challenge / CAPTCHA のクエリ (waf_challenges)
)

// WAFTruncatedMetrics は切れた分数の日の値の名前 → クエリの名前 (止めた要求のクエリが先)。
var WAFTruncatedMetrics = []struct{ Metric, Query string }{
	{MetricWAFBlocksTruncated, wafBlocks},
	{MetricWAFChallengesTruncated, wafChallenges},
}

// partTruncated は、部分の行に書き添える「この部品のうち上限に当たった範囲の分数」の列。時の軸を持たない行に置くので、値の振り分けはこの行を読まない。
const partTruncated = "_truncated_minutes"

// queryOther は名前の無いクエリ (doctor の問い合わせなど) の名前。
const queryOther = "other"

type readSpan struct{ from, to time.Time }

func (s readSpan) minutes() int { return int(math.Round(s.to.Sub(s.from).Minutes())) }

// queryUse はクエリ 1 つの、この収集での使い方。
type queryUse struct {
	stat      collect.QueryStat
	metrics   []string
	truncated []readSpan
	ranged    time.Duration // 流した範囲の合計 (分に丸めるのは合計の後。1 分 15 秒の区間がある)
	reread    time.Duration
	actions   map[string]int // 上限に当たった結果の行の、action ごとの数の和
	matched   float64        // 直近に終わったクエリの Statistics.RecordsMatched
}

func (u *queryUse) addRange(s readSpan) {
	u.ranged += s.to.Sub(s.from)
	u.stat.RangeMinutes = int(math.Round(u.ranged.Minutes()))
}

func (u *queryUse) addReread(s readSpan) {
	u.reread += s.to.Sub(s.from)
	u.stat.RereadMinutes = int(math.Round(u.reread.Minutes()))
}

// use は名前ごとの記録を返す (無ければ作る)。
func (c *Collector) use(q MergedQuery) *queryUse {
	name := q.Name
	if name == "" {
		name = queryOther
	}
	for _, u := range c.uses {
		if u.stat.Name == name {
			return u
		}
	}
	u := &queryUse{stat: collect.QueryStat{Name: name}, metrics: q.Metrics}
	c.uses = append(c.uses, u)
	return u
}

// accept は、集計に使うことにした結果を数える (分けて引き直すために捨てた結果は数えない)。行の上限に当たっていれば記録して true を返す。
// from・to は値を取りたい範囲 (request_lines の余白を含まない)。
func (c *Collector) accept(q MergedQuery, from, to time.Time, rows []map[string]string) bool {
	u := c.use(q)
	if q.Count != "" {
		var kept float64
		for _, r := range rows {
			kept += math.Min(num(r[q.Count]), maxRequestCount) // Insights の結果は信用できない入力。和を JSON に書ける範囲に収める
		}
		u.stat.HasRecords = true
		u.stat.RecordsMatched += u.matched
		u.stat.RecordsKept += kept
	}
	if len(rows) < MaxRows {
		return false
	}
	u.truncated = append(u.truncated, readSpan{from, to})
	by := rowsByAction(rows)
	for a, n := range by {
		if u.actions == nil {
			u.actions = map[string]int{}
		}
		u.actions[a] += n
	}
	c.Logger.Info("aggregate hit the row limit in this range", "source", c.src.ID, "query", q.Name, "from", from.UTC().Format(time.RFC3339), "to", to.UTC().Format(time.RFC3339),
		"limit", MaxRows, "rows_by_action", by)
	return true
}

// syncQueries はクエリごとの記録を FormatStats に写す。収集の終わりと、その後に流すクエリ (listed.go) の後に呼ぶ。
func (c *Collector) syncQueries() {
	for _, u := range c.uses {
		hours := map[time.Time]bool{}
		var cut time.Duration
		for _, s := range u.truncated {
			cut += s.to.Sub(s.from)
			for h := s.from.UTC().Truncate(time.Hour); h.Before(s.to); h = h.Add(time.Hour) {
				hours[h] = true
			}
		}
		u.stat.TruncatedMinutes, u.stat.TruncatedHours = ceilMinutes(cut), len(hours)
	}
	if c.stats != nil {
		c.stats.BytesScanned = c.scanned
		c.stats.Queries = nil
		for _, u := range c.uses {
			c.stats.Queries = append(c.stats.Queries, u.stat)
		}
	}
}

// finishQueries は収集の終わりに、クエリごとの記録を FormatStats に写し、上限に当たったクエリごとに WARN を 1 行出す。
func (c *Collector) finishQueries() {
	c.syncQueries()
	// 決定 (ADR 0132): 攻撃のときに行が増えるのは waf_blocks なので、その切れを先に出す (ほかは流した順)
	order := append([]*queryUse(nil), c.uses...)
	sort.SliceStable(order, func(i, j int) bool { return order[i].stat.Name == wafBlocks && order[j].stat.Name != wafBlocks })
	for _, u := range order {
		if len(u.truncated) == 0 {
			continue
		}
		attrs := []any{"code", codes.AggregateTruncated, "source", c.src.ID, "query", u.stat.Name, "metrics", strings.Join(u.metrics, ","), "limit", MaxRows,
			"truncated_minutes", u.stat.TruncatedMinutes, "truncated_hours", u.stat.TruncatedHours, "range_minutes", u.stat.RangeMinutes, "rows_by_action", u.actions}
		if u.stat.HasRecords {
			attrs = append(attrs, "records_matched", u.stat.RecordsMatched, "records_kept", u.stat.RecordsKept)
		}
		c.Logger.Warn("aggregate truncated at row limit; counts are lower bounds", attrs...)
	}
}

// truncatedMarker は部分の行に書き添える、切れた分数の行。
func truncatedMarker(minutes int) map[string]string {
	return map[string]string{partTruncated: strconv.Itoa(minutes)}
}

// partTruncatedMinutes は部品の行から、上限に当たった範囲の分数を読む (部品の長さを超えない)。
// 書き添える前の版が残した部品は、行が上限の数だけあれば全体が切れたとみなす。
func partTruncatedMinutes(rows []map[string]string, length time.Duration) float64 {
	limit, marked, sum := length.Minutes(), false, 0.0
	for _, r := range rows {
		if v, ok := r[partTruncated]; ok {
			marked = true
			sum += num(v)
		}
	}
	if !marked && len(rows) >= MaxRows {
		return limit
	}
	return math.Min(sum, limit)
}

// emitWAFTruncated は、[from の日の頭, to) の日ごとの、上限に当たった範囲の分数を出す (当たった日だけ)。
func (c *Collector) emitWAFTruncated(ctx context.Context, from, to time.Time, sink collect.RecordSink) error {
	for _, m := range WAFTruncatedMetrics {
		days := map[string]float64{}
		if c.hourly() {
			spans, err := c.Parts.PartSpans(ctx, c.src.ID, m.Query, DayStart(from), to)
			if err != nil {
				return err
			}
			for _, s := range spans {
				days[s.Start.UTC().Format(record.DateLayout)] += partTruncatedMinutes(s.Rows, s.Length)
			}
		} else {
			for _, s := range c.use(MergedQuery{Name: m.Query}).truncated {
				days[s.from.UTC().Format(record.DateLayout)] += float64(s.minutes())
			}
		}
		for _, day := range sortedDays(days) {
			if days[day] <= 0 {
				continue
			}
			if err := sink.Emit(ctx, c.metric(day, m.Metric, "", days[day])); err != nil {
				return err
			}
		}
	}
	return nil
}
