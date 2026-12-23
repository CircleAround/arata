package engine

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/store"
)

// signup_waf (ADR 0106 の 3 節の 3 段目・4 節): signup_burst が signup_waf.sources を書いたとき、wafv2 のソースに 1 本足したクエリを時の単位で続きから読む。
// hourly は wafv2 の形式の集計を流さず、signup_waf の読んでいない時だけを読む。値はすべて架空。実 AWS には接続しない。

const wafSignupProfiles = signupProfiles + `  signup_waf:
    sources: [waf]
    creation_paths: [/users]
`

func signupWAFQueryCount(h *harness) int {
	n := 0
	for _, q := range h.logs.Queries() {
		if strings.Contains(q, "(?<sw_create>") {
			n++
		}
	}
	return n
}

func TestSignupWAFAcrossProfiles(t *testing.T) {
	h := newHarnessWith(t, nginxSource+wafSources, wafSignupProfiles)
	ctx := context.Background()
	h.logs.On("as lines_total", linesRows("2026-10-21", 1000, 1000))
	h.logs.On("(?<sw_create>", cwlogstest.Response{Rows: []map[string]string{
		cwlogstest.Rows("t", "2026-10-21 02:10:00.000", "ip", "198.51.100.7", "ja4", "t13d1516h2_aaaaaaaaaaaa_cccccccccccc", "action", "ALLOW",
			"method", "POST", "cp", "1", "tp", "0", "n", "3"),
	}})
	e := h.open(t)
	if _, err := e.Run(ctx, "sdaily"); err != nil {
		t.Fatal(err)
	}
	n := signupWAFQueryCount(h)
	if n == 0 {
		t.Fatal("daily did not read signup_waf")
	}
	ms, err := e.Store().Metrics(ctx, store.MetricFilter{Metric: "signup_waf_posts"})
	if err != nil || len(ms) == 0 || ms[0].Source != "waf" {
		t.Fatalf("%v %v", ms, err)
	}
	h.now = h.now.Add(time.Hour)
	if _, err := e.Run(ctx, "hourly"); err != nil {
		t.Fatal(err)
	}
	if d := signupWAFQueryCount(h) - n; d != 1 {
		t.Fatalf("hourly read %d hours of signup_waf; want 1", d)
	}
}

// signup_waf.sources を書かなければ流さない (ADR 0014)。
func TestSignupWAFNotConfigured(t *testing.T) {
	h := newHarnessWith(t, nginxSource+wafSources, signupProfiles)
	h.logs.On("as lines_total", linesRows("2026-10-21", 1000, 1000))
	e := h.open(t)
	if _, err := e.Run(context.Background(), "sdaily"); err != nil {
		t.Fatal(err)
	}
	if n := signupWAFQueryCount(h); n != 0 {
		t.Fatalf("signup_waf ran %d times", n)
	}
}

// doctor: signup_waf を queries の行で確かめ、費用を signup_waf_cost と cost の行に出す。
func TestDoctorSignupWAF(t *testing.T) {
	h := newHarnessWith(t, nginxSource+wafSources, wafSignupProfiles)
	h.logs.LogGroups = []string{"aws-waf-logs-prod", "/app/nginx"}
	h.logs.On("ispresent", cwlogstest.Response{Rows: []map[string]string{cwlogstest.Rows("@message", "x", "arata_matched", "1")}})
	res := Doctor(context.Background(), h.cfg, h.deps, time.Hour)
	rows := map[string]DoctorRow{}
	for _, r := range res.Rows {
		rows[r.Source+"/"+r.Item] = r
	}
	if r := rows["waf/queries"]; !strings.Contains(r.Detail, "signup_waf") {
		t.Fatalf("waf queries: %+v", r)
	}
	for item, wants := range map[string][]string{
		"waf/signup_waf_cost": {"signup_waf", "hourly", "sdaily", "1 時間ずつ"},
		"waf/cost":            {"signup_waf (signup_burst の JA4・signup_waf_risk・login_waf_risk・trap_hit の入口): 1 日に 1 日分"},
	} {
		for _, want := range wants {
			if !strings.Contains(rows[item].Detail, want) {
				t.Errorf("%s lacks %q: %+v", item, want, rows[item])
			}
		}
	}
}
