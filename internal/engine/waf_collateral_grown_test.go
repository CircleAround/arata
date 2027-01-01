package engine

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
)

// 未対応のまま、同じ日の別の時が鳴ったとき (ADR 0159): 知らせる分類 (new・changed・recurred) は増えず、報告の by_hour にその時の数が足される。
// 2 回の run を通す。値はすべて架空。実 AWS には接続しない。
func TestWAFCollateralGrownEndToEnd(t *testing.T) {
	h := newHarnessWith(t, "  - { id: waf, kind: cloudwatch-logs, log_group: aws-waf-logs-prod, format: wafv2, collect: hourly }\n", `  wdaily: { window: 24h, checks: [waf_collateral] }
checks:
  waf_collateral:
    session: { match: cookie_header, lines: [{ name: other, rules: [block-example], min_count: 1, severity: high }] }
`)
	at := func(in *cwl.StartQueryInput) string {
		return time.Unix(aws.ToInt64(in.StartTime), 0).UTC().Truncate(time.Hour).Format("2006-01-02 15:04:05.000")
	}
	h.logs.On("as lines_total", cwlogstest.Response{RowsFor: func(in *cwl.StartQueryInput) []map[string]string {
		return []map[string]string{cwlogstest.Rows("day", at(in), "acl", "prod-waf", "rule", "block-example", "action", "BLOCK", "lines_total", "8", "lines_matched", "8")}
	}})
	stopped := map[string][]string{"2026-10-21 05": {"198.51.100.90"}, "2026-10-21 09": {"198.51.100.91", "198.51.100.92"}}
	h.logs.On(`filter action = "BLOCK" or`, cwlogstest.Response{RowsFor: func(in *cwl.StartQueryInput) []map[string]string {
		var rows []map[string]string
		for _, ip := range stopped[at(in)[:13]] {
			rows = append(rows, cwlogstest.Rows("day", at(in), "acl", "prod-waf", "rule", "block-example", "action", "BLOCK", "method", "GET", "path", "/list", "ip", ip, "waf_actions", "2", "wc_sess", "1"))
		}
		return rows
	}})
	e := h.open(t)
	run := func() (notified int, max string, hours []string, by string) {
		r, err := e.Run(context.Background(), "wdaily")
		if err != nil {
			t.Fatal(err)
		}
		rep := r.Report
		n := 0
		for _, f := range slices.Concat(rep.Findings.New, rep.Findings.Changed, rep.Findings.Recurred, rep.Findings.StillOpen, rep.AlreadyReported) {
			if f.Check != "waf_collateral" {
				continue
			}
			n++
			by = fmt.Sprint(f.Data["by_hour"])
			if f.Evidence == nil {
				t.Fatal("証拠が無い")
			}
			hours = f.Evidence.Sets["hours"]
			if got := fmt.Sprint(f.Data["hours"]); got != fmt.Sprint(hours) {
				t.Fatalf("hours が食い違う: data %s 証拠 %v", got, hours)
			}
			for _, x := range hours {
				if !strings.Contains(by, x+":") {
					t.Fatalf("by_hour に %s が無い: %s", x, by)
				}
			}
		}
		if n != 1 {
			t.Fatalf("指摘が %d 件: %+v", n, rep)
		}
		return rep.Summary.New + rep.Summary.Changed + rep.Summary.Recurred, rep.Summary.MaxSeverity, hours, by
	}
	n, max, hours, _ := run()
	if n != 1 || max != "high" || !slices.Equal(hours, []string{"05"}) {
		t.Fatalf("1 回目: %d %s %v", n, max, hours)
	}
	h.now = h.now.Add(3 * time.Hour)
	n, max, hours, by := run()
	if n != 0 || max != "" || !slices.Equal(hours, []string{"05", "09"}) {
		t.Fatalf("2 回目は知らせず、時だけ増える: %d %q %v %s", n, max, hours, by)
	}
	h.now = h.now.Add(time.Hour)
	if n, _, hours, _ = run(); n != 0 || len(hours) != 2 {
		t.Fatalf("3 回目: %d %v", n, hours)
	}
}
