package cwlogs

import (
	"context"
	"fmt"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// 部品ごとの数 (ADR 0162 の 2 節。チェック source_hour_gap の材料)。
//
// 決定:
//   - 今ある部品の行から作る。クエリの文・本数・範囲は変えない (Logs Insights の読みは増えない)
//   - 読み終えた部品だけに書く。行が 1 本も無い部品も 0 で書く (止まったことを 0 で見る材料)
//   - 行数の上限で切れた部品は、数を書かず、切れた印だけを書く (数は下限なので、減りと取り違える)
//   - wafv2 のソースの時ごとの行の数は、今ある waf_rule_hours_read (ADR 0141) がそのまま材料になるので、二重に残さない。切れた印だけを足す
//   - チェックを設定に書いていなくても残す (後から書いた日に平常が貯まっている。waf_rule_hour と同じ考え)
const (
	MetricHourLines          = "hour_lines"           // key = <時 00〜23>。collect: hourly の (wafv2 でない) ソースの、その時のログの行の数
	MetricHourLinesTruncated = "hour_lines_truncated" // key = <時 00〜23>。値は 1。collect: hourly のソースの、行数の上限で切れた時
	// MetricActivityPartRequests は key = <部品の始まり HH:MM>|<部品の長さ (分)>。利用者の動きのクエリ (user_activity) の部品の、要求の数の和
	// (利用者の番号のある要求だけ)。MetricActivityPartTruncated は同じ key で、値は 1。行数の上限で切れた部品
	MetricActivityPartRequests  = "activity_part_requests"
	MetricActivityPartTruncated = "activity_part_truncated"
)

// emitHourLines は、時の単位で読むソースの 1 本目のクエリの行 rows ([from の日の頭, to) の部品の行) から、読み終えた時ごとの行の数と、切れた印を出す。
// name は 1 本目のクエリの部品の名前。
func (c *Collector) emitHourLines(ctx context.Context, name string, rows []map[string]string, from, to time.Time, sink collect.RecordSink) error {
	if !c.hourly() {
		return nil
	}
	lines, read, truncated := dayCounts{}, dayCounts{}, dayCounts{}
	for _, r := range rows {
		day, ok := parseDay(r["day"])
		if !ok {
			continue
		}
		if h, ok := parseHour(r["day"]); ok {
			lines.add(day, h, num(r[MetricLinesTotal]))
		}
	}
	spans, err := c.Parts.PartSpans(ctx, c.src.ID, name, DayStart(from), to)
	if err != nil {
		return err
	}
	for _, s := range spans {
		if s.Length != time.Hour {
			continue // 1 本目のクエリの部品は 1 時間に 1 つ。満たない部品は読み終えたと数えない
		}
		at := s.Start.UTC()
		day, h := at.Format(record.DateLayout), at.Format("15")
		if partTruncatedMinutes(s.Rows, s.Length) > 0 {
			truncated.add(day, h, 1)
			continue
		}
		if c.prof.Yields != record.KindWAFAction {
			read.add(day, h, lines[day][h])
		}
	}
	return c.emitGapCounts(ctx, sink, c.prof.Yields, gapCounts{MetricHourLines, read}, gapCounts{MetricHourLinesTruncated, truncated})
}

// emitActivityParts は、[from, to) の利用者の動きの部品から、部品ごとの要求の数と、切れた印を出す。
func (c *Collector) emitActivityParts(ctx context.Context, from, to time.Time, sink collect.RecordSink) error {
	spans, err := c.Parts.PartSpans(ctx, c.src.ID, ActivityPartsQuery, DayStart(from), to.UTC())
	if err != nil {
		return err
	}
	counts, truncated := partCounts(spans)
	return c.emitGapCounts(ctx, sink, record.KindHTTPUserActivity, gapCounts{MetricActivityPartRequests, counts}, gapCounts{MetricActivityPartTruncated, truncated})
}

// partCounts は、部品の行から、部品ごとの数 (key = <始まり HH:MM>|<長さの分>) と切れた印を作る。行の無い部品は 0。切れた部品は数を出さない。
// 数えるのは、時の軸 (t) が読めて利用者の番号のある行の、件数の列 (activityHits) の和。印の行・形の違う値は数えない (部品の行は信用できない入力。ADR 0037)。
func partCounts(spans []store.PartSpan) (counts, truncated dayCounts) {
	counts, truncated = dayCounts{}, dayCounts{}
	for _, s := range spans {
		if s.Length != time.Hour && s.Length != store.PartQuarter {
			continue
		}
		at := s.Start.UTC()
		day, key := at.Format(record.DateLayout), fmt.Sprintf("%s|%d", at.Format("15:04"), int(s.Length/time.Minute))
		var n float64
		cut := false
		for _, r := range s.Rows {
			if _, ok := parseTime(r["t"]); !ok {
				continue
			}
			cut = cut || r[activityTrunc] == "1"
			// 決定: 利用者の番号のある行だけを数える。登録・ログインの失敗の相手・番号の無い書き込みの行は、設定 (contention・subjects など) で
			// 増えたり減ったりするので、設定を変えた日に「減った」と取り違える
			if r["user_id"] != "" {
				n += num(r[activityHits])
			}
		}
		if cut {
			truncated.add(day, key, 1)
			continue
		}
		counts.add(day, key, n)
	}
	return counts, truncated
}

// maxGapCount は部品ごとの数の上限。
const maxGapCount = 1e15

// gapCounts は日の値の名前と、日 → key → 値。
type gapCounts struct {
	name string
	m    dayCounts
}

func (c *Collector) emitGapCounts(ctx context.Context, sink collect.RecordSink, from record.Kind, outs ...gapCounts) error {
	for _, out := range outs {
		for _, day := range sortedDays(out.m) {
			for _, k := range sortedNames(out.m[day]) {
				// 部品の行は信用できない入力 (ADR 0037): 和が有限の範囲を出ないように上限で切る
				if err := sink.Emit(ctx, record.Metric{Date: day, Source: c.src.ID, From: from, Metric: out.name, Key: k, Value: min(out.m[day][k], maxGapCount)}); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
