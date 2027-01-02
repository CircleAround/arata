package engine

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
)

// waf_collateral (ADR 0142): waf_blocks・waf_challenges の時の部品から入口の巻き添えの時の値を作り、毎時の run (min_severity: high) が知らせる。
// 入口とラベルを書いても、Logs Insights に流す文は書かないときと同じ。値はすべて架空。実 AWS には接続しない。
func TestWAFCollateralEndToEnd(t *testing.T) {
	src := strings.Replace(wafSources, "    format: wafv2\n", "    format: wafv2\n    collect: hourly\n", 1)
	profiles := func(check string) string {
		return "  hourly:\n    window: 1h\n    min_severity: high\n    checks: [root_usage, " + check + "]\n" + `endpoints:
  payment-notify: [{ methods: [POST], paths: [/webhooks/payment] }]
  qr: [{ methods: [GET], paths: ["/qr/:id"] }]
checks:
  waf_rule_shift: { rules: [{ rule: block-example, direction: drop, severity: high }] }
  waf_collateral:
    endpoints:
      - { use: payment-notify, severity: high }
      - { use: qr, severity: medium }
`
	}
	run := func(check string) (*RunResult, []string) {
		h := newHarnessWith(t, src, profiles(check))
		// 毎時、通知の入口への POST を 2 件止め、同じパスへの GET (探り) も 5 件止める。QR の画面も止める (medium なので毎時の run には出ない)
		h.logs.On("as lines_total", cwlogstest.Response{RowsFor: func(in *cwl.StartQueryInput) []map[string]string {
			at := time.Unix(aws.ToInt64(in.StartTime), 0).UTC().Format("2006-01-02 15:00:00.000")
			return []map[string]string{cwlogstest.Rows("day", at, "acl", "prod-waf", "rule", "block-example", "action", "BLOCK", "lines_total", "8", "lines_matched", "8")}
		}})
		h.logs.On(`filter action = "BLOCK" or`, cwlogstest.Response{RowsFor: func(in *cwl.StartQueryInput) []map[string]string {
			at := time.Unix(aws.ToInt64(in.StartTime), 0).UTC().Truncate(time.Hour).Format("2006-01-02 15:04:05.000")
			row := func(method, path string, n int) map[string]string {
				return cwlogstest.Rows("day", at, "acl", "prod-waf", "rule", "block-example", "action", "BLOCK", "method", method, "path", path, "ip", "192.0.2.10", "waf_actions", fmt.Sprint(n))
			}
			return []map[string]string{row("POST", "/webhooks/payment", 2), row("GET", "/webhooks/payment", 5), row("GET", "/qr/12", 1)}
		}})
		e := h.open(t)
		r, err := e.Run(context.Background(), "hourly")
		if err != nil {
			t.Fatal(err)
		}
		return r, h.logs.Queries()
	}
	_, before := run("waf_rule_shift")
	r, after := run("waf_rule_shift, waf_collateral")
	if strings.Join(before, "\n---\n") != strings.Join(after, "\n---\n") {
		t.Fatalf("流す文が変わった: %d 本 → %d 本", len(before), len(after))
	}
	var got []string
	for _, f := range r.Report.Findings.New {
		if f.Check == "waf_collateral" {
			got = append(got, f.Key+" "+f.Severity)
		}
	}
	if len(got) != 1 || !strings.HasPrefix(got[0], "endpoint|payment-notify|") || !strings.HasSuffix(got[0], " high") {
		t.Fatalf("%v\n%+v", got, r.Report.Coverage)
	}
}
