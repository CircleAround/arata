package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
)

// doctor の waf_collateral.session (ADR 0142 の 4 節): 費用の実測と同じ 1 本 (直近 24h) に足した列で、Cookie のヘッダーが無い・
// ヘッダーはあるが名前で当たらないを warn にする。読みは増やさない。値はすべて架空。
func TestDoctorWAFCollateralCookies(t *testing.T) {
	setup := func(t *testing.T, session string, headers, names string) *cli {
		c := newCLI(t)
		c.appConfig(`  - id: waf
    kind: cloudwatch-logs
    log_group: aws-waf-logs-prod
    format: wafv2
    collect: hourly
    max_scan_gb: 200
`)
		b, _ := os.ReadFile(c.cfg)
		c.writeConfig(string(b) + "checks:\n  waf_collateral:\n    session: " + session + "\n")
		c.logs.LogGroups = []string{"/app/nginx", "/app/rails", "aws-waf-logs-prod"}
		c.logs.On("sort @timestamp desc", doctorRows(100, 0))
		c.logs.On("as lines_total", cwlogstest.Response{BytesScanned: 4e9})
		c.logs.On("as "+cwlogs.CookieHeadersColumn, cwlogstest.Response{BytesScanned: 4e9,
			Rows: []map[string]string{cwlogstest.Rows("day", "2026-10-21 00:00:00.000", "lines_total", "1000", cwlogs.CookieHeadersColumn, headers, cwlogs.CookieNamesColumn, names)}})
		return c
	}
	get := func(t *testing.T, c *cli, args ...string) [2]string {
		t.Helper()
		if code := c.run(append([]string{"doctor", "--config", c.cfg, "--format", "json"}, args...)...); code != 0 {
			t.Fatalf("exit %d\n%s%s", code, c.stdout, c.stderr)
		}
		var res struct {
			Rows []struct{ Source, Item, Status, Detail string }
		}
		if err := json.Unmarshal(c.stdout.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		for _, r := range res.Rows {
			if r.Source == "waf" && r.Item == "waf_collateral" {
				return [2]string{r.Status, r.Detail}
			}
		}
		t.Fatalf("no waf_collateral row: %s", c.stdout)
		return [2]string{}
	}
	byName := "{ match: cookie_name, cookie: _example_session, lines: [{ name: rate, min_ips: 3, severity: medium }] }"
	byHeader := "{ match: cookie_header, lines: [{ name: rate, min_ips: 3, severity: medium }] }"

	c := setup(t, byName, "0", "0")
	if got := get(t, c); got[0] != "warn" || !strings.Contains(got[1], "Cookie のヘッダーが 1 つも無い") {
		t.Fatalf("no header: %v", got)
	}
	c = setup(t, byName, "500", "0")
	if got := get(t, c); got[0] != "warn" || !strings.Contains(got[1], "match: cookie_header にする") {
		t.Fatalf("redacted: %v", got)
	}
	c = setup(t, byName, "500", "120")
	if got := get(t, c); got[0] != "ok" || !strings.Contains(got[1], "Cookie のヘッダーのある行 500、そのうち cookie の名前に当たった行 120") {
		t.Fatalf("ok: %v", got)
	}
	// 流した 1 本に列を足した (別の 1 本を流さない)。Cookie の値を引く列は無い
	n := 0
	for _, q := range c.logs.Queries() {
		if strings.Contains(q, cwlogs.CookieHeadersColumn) {
			n++
			if !strings.Contains(q, "as lines_total") || !strings.Contains(q, "_example_session") {
				t.Fatalf("%s", q)
			}
		}
	}
	if n != 1 {
		t.Fatalf("Cookie の列のクエリ %d 本", n)
	}
	c = setup(t, byHeader, "500", "")
	if got := get(t, c); got[0] != "ok" || strings.Contains(got[1], "名前に当たった") {
		t.Fatalf("header: %v", got)
	}
	c = setup(t, byName, "0", "0")
	if got := get(t, c, "--no-measure-scan"); got[0] != "ok" || !strings.Contains(got[1], "--no-measure-scan") {
		t.Fatalf("no measure: %v", got)
	}
}
