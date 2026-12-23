package engine

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/record"
)

// waf_rule_shift (ADR 0141): waf_lines の時の部品から時の値を作り、同じ時の平常と比べて、毎時の run (min_severity: high) が知らせる。
// Logs Insights に流す文は、このチェックを書かないときと同じ。値はすべて架空。実 AWS には接続しない。
func TestWAFRuleShiftEndToEnd(t *testing.T) {
	src := strings.Replace(wafSources, "    format: wafv2\n", "    format: wafv2\n    collect: hourly\n", 1)
	profiles := func(check string) string {
		return "  hourly:\n    window: 1h\n    min_severity: high\n    checks: [root_usage, waf_label_spike, " + check + "]\n" + `checks:
  waf_managed_labels: { sources: [waf], labels: ["awswaf:managed:aws:acfp:risk_score:high"] }
  waf_label_spike: { labels: ["awswaf:managed:aws:acfp:risk_score:high"] }
  waf_rule_shift:
    rules:
      - { rule: block-example, direction: drop, severity: high }
      - { rule: allow-example, direction: both, severity: medium }
      - { rule: blok-example, direction: drop, severity: high }
`
	}
	run := func(check string) (*RunResult, []string) {
		h := newHarnessWith(t, src, profiles(check))
		// allow-example は毎時 500 件。block-example は 05 時から 1 件も止めていない
		h.logs.On("as lines_total", cwlogstest.Response{RowsFor: func(in *cwl.StartQueryInput) []map[string]string {
			at := time.Unix(aws.ToInt64(in.StartTime), 0).UTC()
			row := func(rule, action string, n int) map[string]string {
				return cwlogstest.Rows("day", at.Format("2006-01-02 15:00:00.000"), "acl", "prod-waf", "rule", rule, "action", action, "lines_total", fmt.Sprint(n), "lines_matched", fmt.Sprint(n))
			}
			rows := []map[string]string{row("allow-example", "ALLOW", 500)}
			if at.Hour() < 5 {
				rows = append(rows, row("block-example", "BLOCK", 100))
			}
			return rows
		}})
		e := h.open(t)
		for d := 6; d <= 20; d++ {
			for hour := 0; hour < 24; hour++ {
				for _, m := range []record.Metric{
					{Metric: cwlogs.MetricWAFRuleHoursRead, Key: fmt.Sprintf("%02d", hour), Value: 140},
					{Metric: cwlogs.MetricWAFRuleHour, Key: fmt.Sprintf("prod-waf|block-example|BLOCK|%02d", hour), Value: 100},
					{Metric: cwlogs.MetricWAFRuleHour, Key: fmt.Sprintf("prod-waf|allow-example|ALLOW|%02d", hour), Value: 40},
				} {
					m.Date, m.Source, m.From = fmt.Sprintf("2026-10-%02d", d), "waf", record.KindWAFAction
					if err := e.Store().UpsertMetric(context.Background(), m); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
		r, err := e.Run(context.Background(), "hourly")
		if err != nil {
			t.Fatal(err)
		}
		return r, h.logs.Queries()
	}
	_, before := run("ecs_exec")
	r, after := run("waf_rule_shift")
	if strings.Join(before, "\n---\n") != strings.Join(after, "\n---\n") {
		t.Fatalf("流す文が変わった: %d 本 → %d 本", len(before), len(after))
	}
	got := map[string]string{}
	for _, f := range r.Report.Findings.New {
		if f.Check == "waf_rule_shift" {
			got[f.Key] = f.Severity + " " + fmt.Sprint(f.Data["hours"])
		}
	}
	// allow-example の増えは medium なので、min_severity: high の毎時の run には出ない
	if len(got) != 1 || !strings.HasPrefix(got["block-example|2026-10-21|drop"], "high [05 06 07") {
		t.Fatalf("%v\n%+v", got, r.Report.Coverage)
	}
	if n := strings.Join(r.Report.Coverage.Notes, "\n"); !strings.Contains(n, "ルールの名前がログに無い: blok-example") {
		t.Fatalf("notes: %s", n)
	}
}
