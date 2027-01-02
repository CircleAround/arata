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
	"github.com/CircleAround/arata/internal/config"
)

// waf_rule_expect (ADR 0178): waf_lines に足した印の列から時の値を作り、毎時の run (min_severity: high) が知らせる。
// 本数は変わらず、変わる文は waf_lines だけ。同じ時は次の回に知らせ直さない。値はすべて架空。実 AWS には接続しない。
func TestWAFRuleExpectEndToEnd(t *testing.T) {
	src := strings.Replace(wafSources, "    format: wafv2\n", "    format: wafv2\n    collect: hourly\n", 1)
	profiles := func(rows string) string {
		return "  hourly:\n    window: 1h\n    min_severity: high\n    checks: [root_usage, waf_rule_shift, waf_rule_expect]\n" + `checks:
  waf_rule_shift: { rules: [{ rule: block-example, direction: drop, severity: high }] }
` + rows
	}
	const expect = `  waf_rule_expect:
    window: 1h
    rules: [{ rule: block-example, may_stop: { methods: [GET], countries_not: [JP] }, min_count: 5, severity: high }]
    must_stop: [{ name: tool-a, match: { countries: [JP] }, min_count: 3, severity: medium }]
`
	may := "xe_" + cwlogs.WAFExpectMark(config.WAFExpectIf{Methods: []string{"GET"}, CountriesNot: []string{"JP"}}, nil)
	must := "xe_" + cwlogs.WAFExpectMark(config.WAFExpectIf{Countries: []string{"JP"}}, nil)
	start := func(rows string) *harness {
		h := newHarnessWith(t, src, profiles(rows))
		h.logs.On("as lines_total", cwlogstest.Response{RowsFor: func(in *cwl.StartQueryInput) []map[string]string {
			at := time.Unix(aws.ToInt64(in.StartTime), 0).UTC()
			row := func(rule, action string, n int, kv ...string) map[string]string {
				return cwlogstest.Rows(append([]string{"day", at.Format("2006-01-02 15:00:00.000"), "acl", "prod-waf", "rule", rule, "action", action, "lines_total", fmt.Sprint(n), "lines_matched", fmt.Sprint(n)}, kv...)...)
			}
			if at.Format("2006-01-02 15") == "2026-10-21 03" { // 20 件のうち 12 件だけが想定の内
				return []map[string]string{row("block-example", "BLOCK", 20, may, "12"), row("Default_Action", "ALLOW", 900, must, "700")}
			}
			return []map[string]string{row("block-example", "BLOCK", 20, may, "20"), row("Default_Action", "ALLOW", 900)}
		}})
		return h
	}
	run := func(e *Engine) *RunResult {
		r, err := e.Run(context.Background(), "hourly")
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	plain := start("")
	run(plain.open(t))
	h := start(expect)
	e := h.open(t)
	r := run(e)
	before, after := plain.logs.Queries(), h.logs.Queries()
	if len(before) != len(after) {
		t.Fatalf("クエリの本数が変わった: %d → %d", len(before), len(after))
	}
	for i := range before {
		if before[i] != after[i] && !strings.Contains(after[i], "as lines_total") {
			t.Fatalf("waf_lines のほかの文が変わった:\n%s\n%s", before[i], after[i])
		}
	}
	got := ""
	for _, f := range r.Report.Findings.New {
		if f.Check == "waf_rule_expect" {
			got += f.Key + " " + f.Severity + " " + fmt.Sprint(f.Data["hours"]) + "\n"
		}
	}
	if got != "rule=block-example|2026-10-21 high [03]\n" { // must_stop は medium なので、min_severity: high の毎時の run には出ない
		t.Fatalf("%q\n%v", got, r.Report.Coverage.Notes)
	}
	for _, f := range run(e).Report.Findings.New {
		if f.Check == "waf_rule_expect" {
			t.Fatalf("同じ時をもう一度知らせた: %+v", f)
		}
	}
}
