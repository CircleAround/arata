package cwlogs

import (
	"context"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/record"
)

// 終了ルールごとの時の値 (ADR 0141 の 2 節。チェック waf_rule_shift の材料)。
//
// 決定:
//   - 時の単位で読むソース (collect: hourly) の waf_lines の部品の行から作る。クエリの文・本数・範囲は変えない。日の頭から読むソースは時の軸が無いので作らない
//   - waf_rule_hour は、設定に書いたルールに限らず、すべての終了ルールを残す (後からルールを書いても、平常が既に貯まっている)
//   - waf_rule_hours_read は読み終えた時の印。行が 1 本も無い時も 0 で書く (止めなくなったルールを 0 と数える材料)。
//     行数の上限で切れた時は書かない (数が下限なので、減りと取り違える)
const (
	MetricWAFRuleHour      = "waf_rule_hour"       // key = <WebACL>|<終了ルール>|<action>|<時 00〜23>
	MetricWAFRuleHoursRead = "waf_rule_hours_read" // key = <時 00〜23>。値はその時のログの行の数
)

// emitWAFRuleHours は waf_lines の行 rows (解釈率を通った、[from の日の頭, to) の部品の行) から、終了ルールごとの時の値と、読み終えた時の印を出す。
// name は 1 本目のクエリの部品の名前 (stream_prefix を書いたソースでは waf_lines と違う。stream.go)。
func (c *Collector) emitWAFRuleHours(ctx context.Context, name string, rows []map[string]string, from, to time.Time, sink collect.RecordSink) error {
	if c.prof.Yields != record.KindWAFAction || !c.hourly() {
		return nil
	}
	hours, lines, read := dayCounts{}, dayCounts{}, dayCounts{}
	for _, r := range rows {
		day, ok := parseDay(r["day"])
		if !ok {
			continue
		}
		h, ok := parseHour(r["day"])
		if !ok {
			continue
		}
		n := num(r[MetricLinesTotal])
		hours.add(day, r["acl"]+"|"+r["rule"]+"|"+r["action"]+"|"+h, n)
		lines.add(day, h, n)
	}
	spans, err := c.Parts.PartSpans(ctx, c.src.ID, name, DayStart(from), to)
	if err != nil {
		return err
	}
	for _, s := range spans {
		// waf_lines の部品は 1 時間に 1 つ (parts: 15m で先に読む 15 分は、別の名前に置く。early.go)。1 時間に満たない部品は、読み終えたと数えない
		if s.Length != time.Hour || partTruncatedMinutes(s.Rows, s.Length) > 0 {
			continue
		}
		at := s.Start.UTC()
		day, h := at.Format(record.DateLayout), at.Format("15")
		read.add(day, h, lines[day][h])
	}
	for _, out := range []struct {
		name string
		m    dayCounts
	}{{MetricWAFRuleHour, hours}, {MetricWAFRuleHoursRead, read}} {
		for _, day := range sortedDays(out.m) {
			for _, k := range sortedNames(out.m[day]) {
				if err := sink.Emit(ctx, c.metric(day, out.name, k, out.m[day][k])); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
