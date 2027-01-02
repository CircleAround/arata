package config

import (
	"strings"
	"testing"
)

// login_signup_stop の段 1 (値を残すだけ。ADR 0148 の 8 節)。値はすべて架空。

const signupLineRegex = `      signup:
        regex: 'signup result=(?P<signup_result>success|failure) kind=(?P<signup_kind>[a-z_]{1,32}) id=(?P<signup_id>[A-Za-z0-9_-]{1,64})(?: via=(?P<signup_via>[a-z_]{1,32}))?$'
`

func TestLoginSignupStop(t *testing.T) {
	d := DefaultChecks().LoginSignupStop
	if len(d.LoginSources) != 0 || len(d.SignupSources) != 0 || d.Judge {
		t.Fatalf("既定: %+v", d)
	}
	full := loginSources(loginUserRegex + loginAuthRegex + signupLineRegex)
	const inactive = "  user_inactive_access: { sources: [app], states: [withdrawn] }\n"
	both := "  login_signup_stop: { login_sources: [app], signup_sources: [app], judge: false }\n"
	cfg, err := Load(write(t, full+inactive+both))
	if err != nil {
		t.Fatal(err)
	}
	if l := cfg.Checks.LoginSignupStop; !l.CoversLogin("app") || !l.CoversSignup("app") || l.CoversLogin("waf") {
		t.Fatalf("%+v", l)
	}
	login, signup := "  login_signup_stop: { login_sources: [app] }\n", "  login_signup_stop: { signup_sources: [app] }\n"
	for _, x := range []struct{ name, src, checks, want string }{
		{"判定はまだ無い", full, inactive + "  login_signup_stop: { login_sources: [app], judge: true }\n", "judge"},
		{"無いソース", full, inactive + "  login_signup_stop: { login_sources: [nope] }\n", `"nope" is not defined`},
		{"2 度書いた", full, inactive + "  login_signup_stop: { signup_sources: [app, app] }\n", "listed twice"},
		{"A を流していない (ログイン)", full, login, "user_inactive_access.sources"},
		{"A も B も流していない (登録)", full, signup, "signup_burst"},
		{"auth を読まない", loginSources(loginUserRegex + signupLineRegex), inactive + login, "request.auth"},
		{"signup を読まない", loginSources(loginUserRegex + loginAuthRegex), inactive + signup, "request.signup"},
		{"WAF のソース", full, inactive + "  login_signup_stop: { login_sources: [waf] }\n", "user_inactive_access.sources"},
		{"段 2 の項目はまだ書けない", full, inactive + "  login_signup_stop: { login_sources: [app], stop_ratio: 0.05 }\n", "stop_ratio"},
	} {
		if _, err := Load(write(t, x.src+x.checks)); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: got %v, want error containing %q", x.name, err, x.want)
		}
	}
}

// 登録をパスで数えるソース (クエリ B) は、signup_burst.path_sources にあればよい。
func TestLoginSignupStopPathSource(t *testing.T) {
	c := &Config{Checks: DefaultChecks(), Sources: []Source{{ID: "web", Kind: KindCloudWatchLogs, Yields: YieldsHTTPAccess, Format: FormatNginxAccess}}}
	c.Checks.LoginSignupStop.SignupSources = []string{"web"}
	if err := c.validateLoginSignupStop(); err == nil {
		t.Fatal("B を流していないソースを通した")
	}
	c.Checks.SignupBurst.PathSources = []string{"web"}
	if err := c.validateLoginSignupStop(); err != nil {
		t.Fatal(err)
	}
	c.Checks.LoginSignupStop.LoginSources = []string{"web"}
	if err := c.validateLoginSignupStop(); err == nil {
		t.Fatal("ログインを読めないソースを通した")
	}
}
