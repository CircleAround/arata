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
	loginBase = "  signup_waf: { sources: [waf], creation_paths: [/users] }\n  user_inactive_access: { sources: [app], states: [withdrawn] }\n"
	loginRisk = "  login_waf_risk:\n    login_paths: [/login, /api/v1/sessions]\n    labels: ['" + atpCompromised + "']\n"
)

func TestLoginWAFRisk(t *testing.T) {
	r := DefaultChecks().LoginWAFRisk
	if r.Enabled() || r.JoinWindowDuration() != time.Minute || r.FollowWindowDuration() != time.Hour || r.OutboundWindowDuration() != 30*time.Minute ||
		r.OutboundMin != 5 || r.WithdrawMin != 4 || r.MaxLoginsPerDay != 5000 || r.AccountUpdateSeverity != "" {
		t.Fatalf("既定: %+v", r)
	}
	src := loginSources(loginUserRegex + loginAuthRegex)
	good := loginRisk + "    account_update_severity: high\n    waf_paths: { account_update: [{methods: [POST, PATCH], path: '/users/:id', user_in_path: true}], account_change: [{method: POST, path: /settings/bank_account}, {method: PATCH, path: '/settings/bank_account/:id', any_extension: true}], withdraw: [{method: POST, path: /account/close}], email_confirm: [{method: GET, path: /users/confirmation}] }\n"
	cfg, err := Load(write(t, src+loginBase+good))
	if err != nil {
		t.Fatal(err)
	}
	r = cfg.Checks.LoginWAFRisk
	if !r.Enabled() || r.AccountUpdateSeverity != "high" || len(r.WAFPaths.AccountChange) != 2 || len(r.WAFPaths.Withdraw) != 1 || !r.WAFPaths.AccountUpdate[0].UserInPath || r.WAFPaths.EmailConfirm[0].Method != "GET" {
		t.Fatalf("%+v", r)
	}
	high := loginRisk + "    account_update_severity: high\n"
	for _, x := range []struct{ name, src, checks, want string }{
		{"アカウントの変更の重大度は暗黙の既定を持たない", src, loginBase + loginRisk, "account_update_severity"},
		{"重大度の値", src, loginBase + loginRisk + "    account_update_severity: critical\n", "account_update_severity"},
		{"WAF のソースが無い", src, "  user_inactive_access: { sources: [app], states: [withdrawn] }\n" + high, "signup_waf.sources"},
		{"アプリのソースが無い", src, "  signup_waf: { sources: [waf], creation_paths: [/users] }\n" + high, "user_inactive_access.sources"},
		{"ログインの成功を読まないソース", loginSources(loginUserRegex), loginBase + high, "request.auth"},
		{"ラベルだけ", src, loginBase + "  login_waf_risk:\n    labels: ['" + atpCompromised + "']\n    account_update_severity: high\n", "login_paths"},
		{"パスだけ", src, loginBase + "  login_waf_risk:\n    login_paths: [/login]\n    account_update_severity: high\n", "labels"},
		{"ラベルの形", src, loginBase + "  login_waf_risk:\n    login_paths: [/login]\n    labels: [credential_compromised]\n    account_update_severity: high\n", "awswaf:"},
		{"ログインのパスの形", src, loginBase + "  login_waf_risk:\n    login_paths: [\"/a'b\"]\n    labels: ['" + atpCompromised + "']\n    account_update_severity: high\n", "login_paths"},
		{"口座のパスの形", src, loginBase + high + "    waf_paths: { account_change: [{method: POST, path: bank}] }\n", "waf_paths.account_change"},
		{"メソッドが無い", src, loginBase + high + "    waf_paths: { withdraw: [{path: /account/close}] }\n", "waf_paths.withdraw"},
		{"2 つの種類に同じ入口", src, loginBase + high + "    waf_paths: { account_change: [{method: POST, path: /a}], withdraw: [{method: POST, path: /a}] }\n", "waf_paths.withdraw"},
		{"利用者の ID の場所が無い", src, loginBase + high + "    waf_paths: { account_update: [{method: POST, path: /account, user_in_path: true}] }\n", ":id"},
		{"利用者の ID の場所が 2 つ", src, loginBase + high + "    waf_paths: { account_update: [{method: POST, path: '/a/:id/b/:id', user_in_path: true}] }\n", ":id"},
		{"結ぶ幅", src, loginBase + high + "    join_window: 30s\n", "join_window"},
		{"後の窓が長い", src, loginBase + high + "    follow_window: 25h\n", "follow_window"},
		{"送信の窓が後の窓より長い", src, loginBase + high + "    outbound_window: 2h\n", "outbound_window"},
		{"送信の数", src, loginBase + high + "    outbound_min: -1\n", "outbound_min"},
		{"退会の数", src, loginBase + high + "    withdraw_min: -1\n", "withdraw_min"},
		{"1 日の上限", src, loginBase + high + "    max_logins_per_day: 1000000\n", "max_logins_per_day"},
	} {
		_, err := Load(write(t, x.src+x.checks))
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
	if n := c.UserIPNeed(); n.Days != 2 || !strings.Contains(n.Reason, "login_waf_risk") {
		t.Fatalf("%+v", n)
	}
}
