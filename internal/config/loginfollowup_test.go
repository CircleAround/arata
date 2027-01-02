package config

import (
	"strings"
	"testing"
	"time"
)

// 怪しいログインの後の重い操作 (login_followup。ADR 0163)。値はすべて架空。sources が空なら判定しない (ADR 0014)。

const (
	followDefs  = "  email: [{ methods: [PATCH], paths: [/settings/email] }]\n  order_cancel: [{ methods: [DELETE], paths: ['/orders/:id'] }]\n  pay: [{ methods: [POST], paths: [/pay] }]\n"
	followAfter = "  user_inactive_access: { sources: [app], states: [withdrawn], after_reset: { email_change: [email] } }\n  write_repeat: { sources: [app] }\n"
	followGood  = "  login_followup:\n    sources: [app]\n    marks: [new_source, shared_login]\n    heavy: [email_change]\n" +
		"    light:\n      - { use: order_cancel, min_count: 20, known_source: skip }\n      - { use: pay, min_count: 1, known_source: count }\n"
)

// followAuth は、手段 (auth_via) も読む auth の行 (取り合いの見方に要る)。
const followAuth = `      auth: { regex: 'auth result=(?P<auth_result>[a-z]+) kind=(?P<auth_kind>[a-z_]+) id=(?P<auth_id>[0-9]+) via=(?P<auth_via>[a-z_]+)$' }` + "\n"

// followBody は、checks が引く口の定義だけを書いた設定 (どの検査からも使われない口は誤り)。
func followBody(checks string) string {
	defs := ""
	for _, d := range strings.SplitAfter(followDefs+signupDef+loginDef, "\n") {
		if name, _, ok := strings.Cut(strings.TrimSpace(d), ":"); ok && (strings.Contains(checks, "["+name+"]") || strings.Contains(checks, "use: "+name+",")) {
			defs += d
		}
	}
	return eps(defs) + loginSources(loginUserRegex+followAuth) + checks
}

func followConfig(t *testing.T, checks string) (*Config, error) {
	t.Helper()
	return Load(write(t, "ip_orgs: orgs.txt\nip_ranges: ranges.txt\n"+followBody(checks)))
}

func TestLoginFollowupDefaults(t *testing.T) {
	d := DefaultChecks().LoginFollowup
	if d.Enabled() || d.Covers("app") || d.FollowWindowDuration() != time.Hour || d.KnownAfterDuration() != 24*time.Hour || d.MinHistoryDays != 7 || d.DormantDays != 30 ||
		d.MinFailures != 0 || d.FailureWindow != "" || d.MaxLoginsPerDay != 5000 || d.MaxSourcesPerUser != 32 || len(d.Marks) != 0 || d.Device() || d.NeedsWAF() {
		t.Fatalf("既定: %+v", d)
	}
	if err := d.validate(); err != nil {
		t.Fatal(err)
	}
	if DefaultRetention.UserSourcesRaw != "90d" {
		t.Fatalf("retention: %+v", DefaultRetention)
	}
}

func TestLoginFollowupLoad(t *testing.T) {
	cfg, err := followConfig(t, followAfter+followGood)
	if err != nil {
		t.Fatal(err)
	}
	l := cfg.Checks.LoginFollowup
	if !l.Enabled() || !l.Covers("app") || !l.Has(MarkNewSource) || l.Has(MarkForeign) || len(l.Light) != 2 || strings.Join(l.LightNames(), ",") != "order_cancel,pay" || cfg.Retention.UserSources != 90*24*time.Hour {
		t.Fatalf("%+v", l)
	}
	// 口は形を整えたパスとメソッドで当てる (write_repeat と同じ)。上から最初の 1 行
	if o, ok := l.LightOf("DELETE /orders/:id"); !ok || o.Name != "order_cancel" || o.MinCount != 20 || !o.SkipKnown {
		t.Fatalf("light: %+v %v", o, ok)
	}
	if o, ok := l.LightOf("POST /pay"); !ok || o.Name != "pay" || o.SkipKnown {
		t.Fatalf("light: %+v %v", o, ok)
	}
	for _, e := range []string{"GET /orders/:id", "POST /orders/:id", "POST /payments", "nope"} {
		if _, ok := l.LightOf(e); ok {
			t.Errorf("%q は当たらない", e)
		}
	}
	// 組を読むチェックなので、要る日数に数える (ADR 0131)
	if !userIPReaders["login_followup"](cfg.Checks) {
		t.Fatal("login_followup は組を読む")
	}
}

// 材料の無い印・操作を書いたら、設定の誤りにする (書いたのに黙って動かない、を作らない)。
func TestLoginFollowupErrors(t *testing.T) {
	base := "  login_followup:\n    sources: [app]\n"
	heavy := "    heavy: [email_change]\n"
	contention := strings.Replace(followAfter, "after_reset: {", "contention: { ipv4_prefix: 16, ipv6_prefix: 48, surge_baseline_days: 7, surge_min_baseline_days: 5, surge_factor: 3, surge_min: 5 }, after_reset: {", 1)
	for _, x := range []struct{ name, checks, want string }{
		{"印は暗黙の既定を持たない", followAfter + base + heavy, "marks is empty"},
		{"知らない印", followAfter + base + "    marks: [new_ip]\n" + heavy, "marks"},
		{"同じ印が 2 つ", followAfter + base + "    marks: [new_source, new_source]\n" + heavy, "twice"},
		{"操作が無い", followAfter + base + "    marks: [new_source]\n", "heavy and light"},
		{"foreign に国が無い", followAfter + base + "    marks: [foreign]\n" + heavy, "countries"},
		{"国の形", followAfter + base + "    marks: [foreign]\n    countries: [jp]\n" + heavy, "countries"},
		{"after_failures の線は既定を持たない", contention + base + "    marks: [after_failures]\n" + heavy, "min_failures"},
		{"after_failures は取り合いの見方のソースだけ", followAfter + base + "    marks: [after_failures]\n    min_failures: 3\n    failure_window: 10m\n" + heavy, "contention"},
		{"leaked は login_waf_risk が要る", followAfter + base + "    marks: [leaked]\n" + heavy, "login_waf_risk"},
		{"new_device は login_waf_risk が要る", followAfter + base + "    marks: [new_device]\n" + heavy, "login_waf_risk"},
		{"dormant は user_inactive_access のソースだけ", "  user_multi_source: { sources: [app] }\n  write_repeat: { sources: [app] }\n" + base + "    marks: [dormant]\n    light: [{ use: pay, min_count: 1, known_source: count }]\n", "dormant"},
		{"after_reset に無い種類", followAfter + base + "    marks: [new_source]\n    heavy: [payout_change]\n", "payout_change"},
		{"知らない種類", followAfter + base + "    marks: [new_source]\n    heavy: [transfer]\n", "heavy"},
		{"light は write_repeat のソースだけ", strings.Replace(followAfter, "  write_repeat: { sources: [app] }\n", "", 1) + base + "    marks: [new_source]\n    light: [{ use: pay, min_count: 1, known_source: count }]\n", "write_repeat"},
		{"light の線は既定を持たない", followAfter + base + "    marks: [new_source]\n    light: [{ use: pay, known_source: count }]\n", "min_count"},
		{"light のいつもの送り元の扱いは既定を持たない", followAfter + base + "    marks: [new_source]\n    light: [{ use: pay, min_count: 1 }]\n", "known_source"},
		{"定義の無いソース", followAfter + "  login_followup: { sources: [nope], marks: [new_source], heavy: [email_change] }\n", "not defined"},
		{"窓の形", followAfter + base + "    marks: [new_source]\n    follow_window: 90s\n" + heavy, "follow_window"},
		{"いつものと数えるまでが窓より短い", followAfter + base + "    marks: [new_source]\n    follow_window: 120m\n    known_after: 1h\n" + heavy, "known_after"},
		{"印だけの組: 印が 1 つ", followAfter + base + "    marks: [new_source, hosting]\n    alone: [{ marks: [new_source], severity: medium }]\n" + heavy, "two or more"},
		{"印だけの組: marks に無い印", followAfter + base + "    marks: [new_source, hosting]\n    alone: [{ marks: [new_source, dormant], severity: medium }]\n" + heavy, "must be listed"},
		{"印だけの組: 同じ印", followAfter + base + "    marks: [new_source, hosting]\n    alone: [{ marks: [new_source, new_source], severity: medium }]\n" + heavy, "twice"},
		{"印だけの組: 同じ組", followAfter + base + "    marks: [new_source, hosting]\n    alone: [{ marks: [new_source, hosting], severity: medium }, { marks: [hosting, new_source], severity: high }]\n" + heavy, "twice"},
		{"印だけの組: 失敗の印の無い min_failures", followAfter + base + "    marks: [new_source, hosting]\n    alone: [{ marks: [new_source, hosting], min_failures: 1, severity: medium }]\n" + heavy, "min_failures"},
		{"印だけの組: 重大度は既定を持たない", followAfter + base + "    marks: [new_source, hosting]\n    alone: [{ marks: [new_source, hosting] }]\n" + heavy, "severity"},
		{"表の行の上限", followAfter + base + "    marks: [new_source]\n    max_sources_per_user: 2\n" + heavy, "max_sources_per_user"},
	} {
		if _, err := followConfig(t, x.checks); err == nil || !strings.Contains(err.Error(), x.want) || !strings.Contains(err.Error(), "login_followup") {
			t.Errorf("%s: got %v, want error containing %q", x.name, err, x.want)
		}
	}
	// ip_orgs の無い設定では、会社と国の印は書けない
	body := followBody(followAfter + base + "    marks: [new_source]\n" + heavy)
	if _, err := Load(write(t, body)); err == nil || !strings.Contains(err.Error(), "ip_orgs") {
		t.Errorf("ip_orgs: %v", err)
	}
	// 再設定を起点にするには、手段 (auth_via) が要る
	resetBody := "ip_orgs: orgs.txt\n" + followBody(followAfter+base+"    marks: [new_source]\n    reset: true\n"+heavy)
	if _, err := Load(write(t, resetBody)); err != nil {
		t.Errorf("reset: %v", err)
	}
	if _, err := Load(write(t, strings.Replace(resetBody, " via=(?P<auth_via>[a-z_]+)", "", 1))); err == nil || !strings.Contains(err.Error(), "login_followup: reset") {
		t.Errorf("reset と auth_via: %v", err)
	}
	// 保持の期間は日の単位で、表の始まりの待ちより短くできない
	for _, r := range []string{"36h", "3d"} {
		if _, err := Load(write(t, "retention: { user_sources: "+r+" }\nip_orgs: orgs.txt\n"+body)); err == nil || !strings.Contains(err.Error(), "user_sources") {
			t.Errorf("retention %s: %v", r, err)
		}
	}
}

// 印の組み合わせは全部書ける (材料のある設定)。
func TestLoginFollowupAllMarks(t *testing.T) {
	after := "  signup_waf: { sources: [waf], endpoints: [signup] }\n" + loginRisk + "    account_update_severity: high\n" +
		"  user_inactive_access: { sources: [app], states: [withdrawn], contention: { ipv4_prefix: 16, ipv6_prefix: 48, surge_baseline_days: 7, surge_min_baseline_days: 5, surge_factor: 3, surge_min: 5 }, after_reset: { email_change: [email] } }\n"
	checks := after + "  login_followup:\n    sources: [app]\n    marks: [foreign, new_source, dormant, after_failures, leaked, shared_login, new_device, hosting]\n" +
		"    countries: [JP]\n    min_failures: 3\n    failure_window: 10m\n    heavy: [email_change]\n"
	cfg, err := followConfig(t, checks)
	if err != nil {
		t.Fatal(err)
	}
	if l := cfg.Checks.LoginFollowup; !l.Device() || !l.NeedsWAF() || l.FailureWindowDuration() != 10*time.Minute {
		t.Fatalf("%+v", l)
	}
}
