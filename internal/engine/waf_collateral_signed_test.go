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

// session.signed_in (ADR 0158): WAF とアプリの 2 つのソースを 1 回の run で集め、止めた送り元にログイン中の人がいたかで重大度が決まるまで。
// 流す文は signed_in を書かないときと同じ。値はすべて架空。実 AWS には接続しない。
func TestWAFCollateralSignedInEndToEnd(t *testing.T) {
	waf := "  - { id: waf, kind: cloudwatch-logs, log_group: aws-waf-logs-prod, format: wafv2, collect: hourly }\n"
	run := func(signed string, appUsers bool, blocked ...string) (string, string, []string) {
		h := newHarnessWith(t, activitySource+waf, `  sdaily: { window: 24h, checks: [user_multi_source, waf_collateral] }
checks:
  user_multi_source: { sources: [web] }
  waf_collateral:
    session: { match: cookie_header, `+signed+`lines: [{ name: other, rules: [block-example], min_count: 1, severity: high }] }
`)
		at := func(in *cwl.StartQueryInput) string {
			return time.Unix(aws.ToInt64(in.StartTime), 0).UTC().Truncate(time.Hour).Format("2006-01-02 15:04:05.000")
		}
		// 毎時、198.51.100.7 の人がアプリを使っている
		h.logs.On("as a_n", cwlogstest.Response{RowsFor: func(in *cwl.StartQueryInput) []map[string]string {
			if !appUsers {
				return nil
			}
			return []map[string]string{cwlogstest.Rows("t", at(in), "ip", "198.51.100.7", "a_n", "3", "a_n_ok", "3", "user_kind", "user", "user_id", "50")}
		}})
		h.logs.On("as lines_total", cwlogstest.Response{RowsFor: func(in *cwl.StartQueryInput) []map[string]string {
			return []map[string]string{cwlogstest.Rows("day", at(in), "acl", "prod-waf", "rule", "block-example", "action", "BLOCK", "lines_total", "8", "lines_matched", "8")}
		}})
		h.logs.On(`filter action = "BLOCK" or`, cwlogstest.Response{RowsFor: func(in *cwl.StartQueryInput) []map[string]string {
			if !strings.HasPrefix(at(in), "2026-10-21 05") {
				return nil
			}
			var rows []map[string]string
			for _, ip := range blocked {
				rows = append(rows, cwlogstest.Rows("day", at(in), "acl", "prod-waf", "rule", "block-example", "action", "BLOCK", "method", "GET", "path", "/list", "ip", ip, "waf_actions", "2", "wc_sess", "1"))
			}
			return rows
		}})
		r, err := h.open(t).Run(context.Background(), "sdaily")
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range r.Report.Findings.New {
			if f.Check == "waf_collateral" {
				if strings.Contains(fmt.Sprint(f.Summary, f.Data), "198.51.100.") {
					t.Fatalf("送り元が出た: %+v", f)
				}
				return f.Severity, f.Summary + "\n" + strings.Join(r.Report.Coverage.Notes, "\n"), h.logs.Queries()
			}
		}
		t.Fatalf("指摘が無い: %+v", r.Report)
		return "", "", nil
	}
	const lower = "signed_in: { sources: [web], absent: lower }, "
	sev, _, before := run("", true, "198.51.100.90")
	if sev != "high" {
		t.Fatalf("書かない設定: %s", sev)
	}
	sev, text, after := run(lower, true, "198.51.100.90")
	if sev != "medium" || !strings.Contains(text, "1 段下げた") {
		t.Fatalf("いなかった: %s %s", sev, text)
	}
	if strings.Join(before, "\n---\n") != strings.Join(after, "\n---\n") {
		t.Fatalf("流す文が変わった: %d 本 → %d 本", len(before), len(after))
	}
	if sev, text, _ = run("signed_in: { sources: [web] }, ", true, "198.51.100.90"); sev != "high" || !strings.Contains(text, "いなかったのは 1") {
		t.Fatalf("添えるだけ: %s %s", sev, text)
	}
	if sev, text, _ = run(lower, true, "198.51.100.90", "198.51.100.7"); sev != "high" {
		t.Fatalf("いた人が混ざる: %s %s", sev, text)
	}
	if sev, text, _ = run(lower, false, "198.51.100.90"); sev != "high" || !strings.Contains(text, "分からない") {
		t.Fatalf("アプリに誰もいない: %s %s", sev, text)
	}
}
