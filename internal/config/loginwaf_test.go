package config

import (
	"strings"
	"testing"
	"time"
)

// 漏れたパスワードの印の付いたログイン (login_waf_risk。ADR 0140)。値はすべて架空。labels と login_paths が空なら動かない (ADR 0014)。

const (
	atpCompromised = "awswaf:managed:aws:atp:signal:credential_compromised"
	loginAuthRegex = `      auth: { regex: 'auth result=(?P<auth_result>[a-z]+) kind=(?P<auth_kind>[a-z_]+) id=(?P<auth_id>[0-9]+)$' }` + "\n"
	loginUserRegex = `      user_id: { from: app_line, regex: 'actor kind=(?P<user_kind>[a-z_]+) id=(?P<user_id>[0-9]+)(?: state=(?P<user_state>[a-z_]+))?$' }` + "\n"
)

// loginSources は WAF のソース waf と、アプリの行のソース app。
func loginSources(user string) string {
	return strings.Replace(minimal, "profiles:", ""+
		"  - { id: waf, kind: cloudwatch-logs, log_group: aws-waf-logs-example, format: wafv2, collect: hourly }\n"+
		"  - id: app\n    kind: cloudwatch-logs\n    log_group: prod-app\n    format: request_lines\n    yields: http_user\n    request:\n"+
		`      id: '\[(?P<request_id>[0-9a-f-]+)\]'`+"\n      lines:\n"+
		`        - { name: started, regex: 'Started (?P<method>[A-Z]+) "(?P<path>[^"]+)" for (?P<ip>\S+)' }`+"\n"+
		`        - { name: completed, regex: 'Completed (?P<status>\d+)' }`+"\n"+user+
		"profiles:", 1) + "checks:\n"
}

const (
	loginBase = "  signup_waf: { sources: [waf], endpoints: [signup] }\n  user_inactive_access: { sources: [app], states: [withdrawn] }\n"
	loginRisk = "  login_waf_risk:\n    endpoints: [login]\n    labels: ['" + atpCompromised + "']\n"
	// 口の定義 (ADR 0153): signupDef は loginBase の signup_waf が、loginDef は loginRisk が引く
	signupDef = "  signup: [{ methods: [POST], paths: [/users] }]\n"
	loginDef  = "  login: [{ methods: [POST], paths: [/login, /api/v1/sessions] }]\n"
)

func TestLoginWAFRisk(t *testing.T) {
	r := DefaultChecks().LoginWAFRisk
	if r.Enabled() || r.JoinWindowDuration() != time.Minute || r.FollowWindowDuration() != time.Hour || r.OutboundWindowDuration() != 30*time.Minute ||
		r.OutboundMin != 5 || r.WithdrawMin != 4 || r.MaxLoginsPerDay != 5000 || r.AccountUpdateSeverity != "" {
		t.Fatalf("既定: %+v", r)
	}
	src := loginSources(loginUserRegex + loginAuthRegex)
	good := loginRisk + "    account_update_severity: high\n    waf_paths: { account_update: [{ use: profile_update, user_in_path: true }], account_change: [bank_account], withdraw: [account_close], email_confirm: [email_confirm] }\n"
	goodDefs := "  profile_update: [{ methods: [POST, PATCH], paths: ['/users/:id'] }]\n" +
		"  bank_account: [{ methods: [POST], paths: [/settings/bank_account] }, { methods: [PATCH], paths: ['/settings/bank_account/:id'], any_extension: true }]\n" +
		"  account_close: [{ methods: [POST], paths: [/account/close] }]\n  email_confirm: [{ methods: [GET], paths: [/users/confirmation] }]\n"
	cfg, err := Load(write(t, eps(signupDef+loginDef+goodDefs)+src+loginBase+good))
	if err != nil {
		t.Fatal(err)
	}
	r = cfg.Checks.LoginWAFRisk
	if !r.Enabled() || r.AccountUpdateSeverity != "high" || len(r.WAFPaths.AccountChange) != 2 || len(r.WAFPaths.Withdraw) != 1 || !r.WAFPaths.AccountUpdate[0].UserInPath || r.WAFPaths.EmailConfirm[0].Method != "GET" {
		t.Fatalf("%+v", r)
	}
	high := loginRisk + "    account_update_severity: high\n"
	const both = signupDef + loginDef
	a := func(s string) string { return both + "  a: [{ " + s + " }]\n" }
	for _, x := range []struct{ name, src, defs, checks, want string }{
		{"アカウントの変更の重大度は暗黙の既定を持たない", src, both, loginBase + loginRisk, "account_update_severity"},
		{"重大度の値", src, both, loginBase + loginRisk + "    account_update_severity: critical\n", "account_update_severity"},
		{"WAF のソースが無い", src, loginDef, "  user_inactive_access: { sources: [app], states: [withdrawn] }\n" + high, "signup_waf.sources"},
		{"アプリのソースが無い", src, both, "  signup_waf: { sources: [waf], endpoints: [signup] }\n" + high, "user_inactive_access.sources"},
		{"ログインの成功を読まないソース", loginSources(loginUserRegex), both, loginBase + high, "request.auth"},
		{"ラベルだけ", src, signupDef, loginBase + "  login_waf_risk:\n    labels: ['" + atpCompromised + "']\n    account_update_severity: high\n", "endpoints is empty"},
		{"パスだけ", src, both, loginBase + "  login_waf_risk:\n    endpoints: [login]\n    account_update_severity: high\n", "labels"},
		{"ラベルの形", src, both, loginBase + "  login_waf_risk:\n    endpoints: [login]\n    labels: [credential_compromised]\n    account_update_severity: high\n", "awswaf:"},
		{"ログインのパスの形", src, signupDef + "  login: [{ methods: [POST], paths: [\"/a'b\"] }]\n", loginBase + high, "endpoints"},
		{"ログインの口に POST が無い", src, signupDef + "  login: [{ methods: [GET], paths: [/login] }]\n", loginBase + high, "counts POST in the WAF log"},
		{"口座のパスの形", src, a("methods: [POST], paths: [bank]"), loginBase + high + "    waf_paths: { account_change: [a] }\n", "must start with /"},
		{"メソッドが無い", src, a("paths: [/account/close]"), loginBase + high + "    waf_paths: { withdraw: [a] }\n", "waf_paths.withdraw"},
		{"2 つの種類に同じ入口", src, a("methods: [POST], paths: [/a]"), loginBase + high + "    waf_paths: { account_change: [a], withdraw: [a] }\n", "waf_paths.withdraw"},
		{"利用者の ID の場所が無い", src, a("methods: [POST], paths: [/account]"), loginBase + high + "    waf_paths: { account_update: [{ use: a, user_in_path: true }] }\n", ":id"},
		{"利用者の ID の場所が 2 つ", src, a("methods: [POST], paths: ['/a/:id/b/:id']"), loginBase + high + "    waf_paths: { account_update: [{ use: a, user_in_path: true }] }\n", ":id"},
		{"結ぶ幅", src, both, loginBase + high + "    join_window: 30s\n", "join_window"},
		{"後の窓が長い", src, both, loginBase + high + "    follow_window: 25h\n", "follow_window"},
		{"送信の窓が後の窓より長い", src, both, loginBase + high + "    outbound_window: 2h\n", "outbound_window"},
		{"送信の数", src, both, loginBase + high + "    outbound_min: -1\n", "outbound_min"},
		{"退会の数", src, both, loginBase + high + "    withdraw_min: -1\n", "withdraw_min"},
		{"1 日の上限", src, both, loginBase + high + "    max_logins_per_day: 1000000\n", "max_logins_per_day"},
	} {
		_, err := Load(write(t, eps(x.defs)+x.src+x.checks))
		if err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: got %v, want error containing %q", x.name, err, x.want)
		}
	}
}

// 前の日のログインも見直すので、組の要る日数は窓より 1 日長い (ADR 0131)。
func TestLoginWAFRiskUserIPDays(t *testing.T) {
	c := &Config{Checks: DefaultChecks(), Profiles: map[string]Profile{"hourly": {Window: 24 * time.Hour, Checks: []string{"login_waf_risk"}}}}
	if n := c.UserIPNeed(); n.Days != 0 {
		t.Fatalf("動かないのに要る: %+v", n)
	}
	c.Checks.SignupWAF.Sources = []string{"waf"}
	c.Checks.LoginWAFRisk.Labels, c.Checks.LoginWAFRisk.LoginPaths = []string{atpCompromised}, []string{"/login"}
	if n := c.UserIPNeed(); n.Days != 2 || !strings.Contains(n.Reason, "previous day") {
		t.Fatalf("%+v", n)
	}
}
