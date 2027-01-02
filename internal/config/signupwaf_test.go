package config

import (
	"strings"
	"testing"
	"time"
)

// WAF との突き合わせ (signup_waf・signup_waf_risk.labels・trap_hit.waf_paths。ADR 0106 の 3 節の 3 段目・1 節・4 節)。値はすべて架空。
// どれも既定は空で、書かなければ読まない (ADR 0014)。

const acfpRisk = "awswaf:managed:aws:acfp:risk_score:high"

func TestSignupWAF(t *testing.T) {
	d := DefaultChecks()
	if len(d.SignupWAF.Sources) != 0 || len(d.SignupWAF.CreationPaths) != 0 || len(d.SignupWAFRisk.Labels) != 0 || len(d.TrapHit.WAFPaths) != 0 {
		t.Fatalf("既定は空: %+v %+v %+v", d.SignupWAF, d.SignupWAFRisk, d.TrapHit)
	}
	sb := d.SignupBurst
	if sb.JA4MinCount != 5 || sb.JA4MinIPs != 3 || sb.JA4CommonShare != 0.05 || sb.JA4BaselineDays != 14 || sb.JA4MinBaselineDays != 7 {
		t.Fatalf("JA4 の既定 (7 節の仮の値): %+v", sb)
	}
	if r := d.SignupWAFRisk; r.JoinWindow != "2m" || r.JoinWindowDuration() != 2*time.Minute || r.FollowDays != 3 || r.Enabled() {
		t.Fatalf("signup_waf_risk の既定 (7 節): %+v", r)
	}
	waf := logsSource("    format: wafv2\n")
	const signup = "  signup: [{ methods: [POST], paths: [/users] }]\n"
	body := eps("  signup: [{ methods: [POST], paths: [/users, /api/signup] }]\n") + waf + "checks:\n  signup_waf:\n    sources: [web]\n    endpoints: [signup]\n" +
		"  signup_waf_risk:\n    labels: [" + acfpRisk + "]\n  trap_hit:\n    waf_paths: [/fake-admin]\n"
	cfg, err := Load(write(t, body))
	if err != nil {
		t.Fatal(err)
	}
	c := cfg.Checks
	if !c.SignupWAF.Enabled("web") || c.SignupWAF.Enabled("trail") || strings.Join(c.SignupWAF.CreationPaths, ",") != "/users,/api/signup" ||
		strings.Join(c.SignupWAFRisk.Labels, ",") != acfpRisk || !c.SignupWAFRisk.Enabled() || strings.Join(c.TrapHit.WAFPaths, ",") != "/fake-admin" {
		t.Fatalf("%+v %+v %+v", c.SignupWAF, c.SignupWAFRisk, c.TrapHit)
	}
	// as は、口 signup のパスを書き換えた定義
	as := func(paths string) string { return "  signup: [{ methods: [POST], paths: [" + paths + "] }]\n" }
	const use = "  signup_waf:\n    sources: [web]\n    endpoints: [signup]\n"
	for _, x := range []struct{ name, src, defs, checks, want string }{
		{"wafv2 でないソース", logsSource("    format: nginx_access\n"), signup, use, "wafv2"},
		{"無いソース", waf, signup, "  signup_waf:\n    sources: [nope]\n    endpoints: [signup]\n", "not defined"},
		{"重なったソース", waf, signup, "  signup_waf:\n    sources: [web, web]\n    endpoints: [signup]\n", "twice"},
		{"作成のパスが無い", waf, "", "  signup_waf:\n    sources: [web]\n", "endpoints is empty"},
		{"/ で始まらない", waf, as("users"), use, "must start with /"},
		{"正規表現の文字", waf, as("\"/users(.*)\""), use, "signup_waf: endpoints"},
		{"引用符", waf, as("\"/a'b\""), use, "signup_waf: endpoints"},
		{"WAF で POST に見えない口", waf, "  signup: [{ methods: [PUT], paths: [/users] }]\n", use, "counts POST in the WAF log"},
		{"罠の入口の形", waf, signup, use + "  trap_hit:\n    waf_paths: [\"/a b\"]\n", "waf_paths"},
		{"読まない罠の入口", waf, "", "  trap_hit:\n    waf_paths: [/fake-admin]\n", "signup_waf.sources"},
		{"危険のラベルの形", waf, signup, use + "  signup_waf_risk:\n    labels: [risk_score:high]\n", "awswaf:"},
		{"読まない危険のラベル", waf, "", "  signup_waf_risk:\n    labels: [" + acfpRisk + "]\n", "signup_waf.sources"},
		{"突き合わせの幅", waf, "", "  signup_waf_risk:\n    join_window: 30s\n", "join_window"},
		{"突き合わせの幅が広い", waf, "", "  signup_waf_risk:\n    join_window: 20m\n", "join_window"},
		{"後の動きの日数", waf, "", "  signup_waf_risk:\n    follow_days: 30\n", "follow_days"},
		{"後の動きの日数が負", waf, "", "  signup_waf_risk:\n    follow_days: -1\n", "follow_days"},
		{"JA4 の割合", waf, "", "  signup_burst:\n    ja4_common_share: 1.5\n", "ja4_common_share"},
		{"JA4 の送り元", waf, "", "  signup_burst:\n    ja4_min_ips: 1\n", "ja4_min_ips"},
		{"JA4 の日数", waf, "", "  signup_burst:\n    ja4_min_baseline_days: 20\n", "ja4_min_baseline_days"},
	} {
		_, err := Load(write(t, eps(x.defs)+x.src+"checks:\n"+x.checks))
		if err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: got %v, want error containing %q", x.name, err, x.want)
		}
	}
}

// ValidWAFPath を通ったパスは、Insights のクエリの正規表現 (/…/) と文字列から抜け出せない (ADR 0106 の 3 節。ファズ)。
func FuzzWAFPath(f *testing.F) {
	for _, s := range []string{"/users", "/api/signup", "/", "/a.b", "/api/*/signup", "/a/**", "/a'b", `/a"b`, `/a\b`, "/a/b", "/a(b", "/a|b", "/a.b", "users", "/" + strings.Repeat("a", 200)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if !ValidWAFPath(s) {
			return
		}
		if !strings.HasPrefix(s, "/") || len(s) > 201 || strings.ContainsAny(s, "'\"\\ \t\r\n|()[]{}+?^$,") {
			t.Fatalf("通ってはいけないパス: %q", s)
		}
	})
}
