package engine

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
)

// client_mismatch (ADR 0100): hourly は client_mix だけを時の単位で続きから読み、daily は形式の集計と合わせて読む。JA4 はすべて架空。実 AWS には接続しない。

const clientProfiles = `  hourly:
    window: 1h
    min_severity: high
    checks: [root_usage, client_mismatch]
  sdaily:
    window: 24h
    checks: [default-daily, client_mismatch]
checks:
  client_mismatch:
    sources: [waf]
    families:
      - name: app_ios
        kind: app
        claim: 'ExampleApp/[^ ]* \([^)]*ios'
        shape: 'ExampleApp/[0-9]+\.[0-9]+\.[0-9]+ \(ios; [a-z]{2}_[A-Z]{2}\)'
        ja4: [t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb]
      - name: browser
        kind: browser
        claim: 'Mozilla/5\.0 '
`

func clientMixCount(h *harness) int {
	n := 0
	for _, q := range h.logs.Queries() {
		if strings.Contains(q, "ja4Fingerprint as ja4") {
			n++
		}
	}
	return n
}

func TestClientMismatchAcrossProfiles(t *testing.T) {
	h := newHarnessWith(t, wafSources, clientProfiles)
	ctx := context.Background()
	h.logs.On("as lines_total", linesRows("2026-10-21", 1000, 1000))
	// 02 時に、アプリの形を真似た道具 (一覧に無い JA4) と、ブラウザを名乗る ALPN 00 の道具
	h.logs.On("ja4Fingerprint as ja4", cwlogstest.Response{RowsFor: func(in *cwl.StartQueryInput) []map[string]string {
		hr := time.Unix(*in.StartTime, 0).UTC()
		if hr != time.Date(2026, 10, 21, 2, 0, 0, 0, time.UTC) {
			return nil
		}
		t := hr.Format("2006-01-02 15:04:05.000")
		return []map[string]string{
			cwlogstest.Rows("t", t, "ja4", "t13d311100_eeeeeeeeeeee_ffffffffffff", "has_ua", "1", "c_app_ios", "1", "s_app_ios", "1", "c_browser", "0", "n", "40", "ips", "4"),
			cwlogstest.Rows("t", t, "ja4", "t13d311100_eeeeeeeeeeee_ffffffffffff", "has_ua", "1", "c_app_ios", "0", "s_app_ios", "0", "c_browser", "1", "n", "120", "ips", "9"),
		}
	}})
	h.logs.On("stats count(*) as n by ip", cwlogstest.Response{Rows: []map[string]string{cwlogstest.Rows("ip", "198.51.100.9", "n", "100")}})
	e := h.open(t)
	r, err := e.Run(ctx, "sdaily")
	if err != nil {
		t.Fatal(err)
	}
	n := clientMixCount(h)
	if n == 0 {
		t.Fatal("daily did not read client_mix")
	}
	got := classes(r.Report)
	if got["client_mismatch/app_ios|t13d311100_eeeeeeeeeeee|2026-10-21"] != "new" || got["client_mismatch/browser|t13d311100_eeeeeeeeeeee|2026-10-21"] != "new" {
		t.Fatalf("daily findings: %v", got)
	}
	// 止める案: 収集が 02 時を引き直した IP (/32) が付く
	for _, f := range r.Report.Findings.New {
		if f.Check != "client_mismatch" {
			continue
		}
		bh, _ := f.Data["block_hint"].(map[string]any)
		if bh == nil || bh["ip_lookup"] != "done" || !strings.Contains(fmt.Sprint(bh["ips"]), "198.51.100.9/32") {
			t.Fatalf("%s: %+v", f.Key, f.Data)
		}
	}
	// hourly は読んだ時を読み直さない (新しく読むのは 1 時間だけ)
	h.now = h.now.Add(time.Hour)
	before := len(h.logs.Started)
	if _, err := e.Run(ctx, "hourly"); err != nil {
		t.Fatal(err)
	}
	// hourly は wafv2 の形式の集計を流さない (client_mix の 1 時間だけ)
	if d := clientMixCount(h) - n; d != 1 || len(h.logs.Started)-before != 1 {
		t.Fatalf("hourly read %d hours of client_mix, %d queries in all; want 1", d, len(h.logs.Started)-before)
	}
}

// doctor: client_mix を queries の行で確かめ、費用を client_cost と cost の行に、JA4 のある要求の割合を client_ja4 の行に出す。
func TestDoctorClientMismatch(t *testing.T) {
	h := newHarnessWith(t, wafSources, clientProfiles)
	h.logs.LogGroups = []string{"aws-waf-logs-prod"}
	h.logs.On("ispresent", cwlogstest.Response{Rows: []map[string]string{cwlogstest.Rows("@message", "x", "arata_matched", "1")}})
	h.logs.On("as with_ja4", cwlogstest.Response{Rows: []map[string]string{cwlogstest.Rows("total", "200", "with_ja4", "150")}})
	res := Doctor(context.Background(), h.cfg, h.deps, time.Hour)
	rows := map[string]DoctorRow{}
	for _, r := range res.Rows {
		rows[r.Source+"/"+r.Item] = r
	}
	// 止める案の IP を知るクエリ (結果の値から作る文) も、文書用の JA4 で作った文を系統ごとに検査する
	if r := rows["waf/queries"]; r.Status != DoctorOK || !strings.Contains(r.Detail, "client_mix") || !strings.Contains(r.Detail, "client_ip/app_ios") || !strings.Contains(r.Detail, "client_ip/browser") {
		t.Fatalf("waf queries: %+v", r)
	}
	for item, wants := range map[string][]string{
		"waf/client_cost": {"client_mix", "hourly", "sdaily", "1 時間ずつ"},
		"waf/cost":        {"client_mix (client_mismatch): 1 日に 1 日分", "止める案の IP を知るクエリは 1 日に最大 6 回 × 1 時間"},
		"waf/client_ja4":  {"200 件", "150 件 (75%)"},
	} {
		for _, want := range wants {
			if !strings.Contains(rows[item].Detail, want) {
				t.Errorf("%s lacks %q: %+v", item, want, rows[item])
			}
		}
	}
	if rows["waf/client_ja4"].Status != DoctorOK {
		t.Fatalf("%+v", rows["waf/client_ja4"])
	}
}
