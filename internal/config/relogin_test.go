package config

import (
	"strings"
	"testing"
	"time"
)

// ロック中に外部の ID の連携で入り直した後の要求 (relogin。ADR 0123) の設定。値はすべて架空。
func TestUserInactiveAccessRelogin(t *testing.T) {
	if d := DefaultChecks().UserInactiveAccess.Relogin; d.Enabled() || !d.IsZero() {
		t.Fatalf("既定は書かない (ADR 0014): %+v", d)
	}
	src := railsRequest + actorStateBlock + "      auth:\n        regex: '" + authRegex + "'\n"
	relogin := "    relogin: { states: [locked], via: [oauth], window: 1h }\n"
	cfg, err := Load(write(t, logsSource(src)+"checks:\n"+inactiveChecks+relogin))
	if err != nil {
		t.Fatal(err)
	}
	r := cfg.Checks.UserInactiveAccess.Relogin
	if !r.Enabled() || !r.Covers("locked") || r.Covers("withdrawn") || !r.AcceptsVia("oauth") || r.AcceptsVia("") || r.AcceptsVia("remember") || r.WindowDuration() != time.Hour {
		t.Fatalf("relogin: %+v", r)
	}
	if !CollectionParams["relogin"] {
		t.Error("relogin は日の値の形を決める (集計条件)")
	}
	replace := func(old, new string) string { return strings.Replace(relogin, old, new, 1) }
	for _, c := range []struct{ name, src, checks, want string }{
		{"states が無い", src, replace("states: [locked], ", ""), "states is required"},
		{"states に無い状態", src, replace("[locked]", "[paused]"), `"paused" is not in states`},
		{"states の重複", src, replace("[locked]", "[locked, locked]"), "twice"},
		{"via が無い", src, replace("via: [oauth], ", ""), "via is required"},
		{"via の重複", src, replace("[oauth]", "[oauth, oauth]"), "twice"},
		{"window が無い", src, replace(", window: 1h", ""), "window"},
		{"window が短い", src, replace("1h", "4m"), "window"},
		{"window が長い", src, replace("1h", "25h"), "window"},
		{"window が分の単位でない", src, replace("1h", "330s"), "window"},
		{"auth を読むソースが無い", railsRequest + actorStateBlock, relogin, "auth_via"},
		{"手段を読まない", strings.Replace(src, "(?: via=(?P<auth_via>[a-z_]{1,32}))?", "", 1), relogin, "auth_via"},
	} {
		_, err := Load(write(t, logsSource(c.src)+"checks:\n"+inactiveChecks+c.checks))
		if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "relogin") {
			t.Errorf("%s: got %v, want error containing %q", c.name, err, c.want)
		}
	}
	// oauth のほかの手段は書けない。remember はロックの前に取られた cookie でも成功になる
	for _, via := range []string{"remember", "password", "app", "other", "token", "reset", "OAuth", "''"} {
		_, err := Load(write(t, logsSource(src)+"checks:\n"+inactiveChecks+replace("[oauth]", "[oauth, "+via+"]")))
		if err == nil || !strings.Contains(err.Error(), "only oauth") {
			t.Errorf("via %s: got %v", via, err)
		}
	}
}
