package config

import (
	"strings"
	"testing"
)

// login_followup の proxy_label (ADR 0177)。ラベルの名前はすべて架空。

func proxyConfig(t *testing.T, marks, rest string) (*Config, error) {
	t.Helper()
	checks := "  signup_waf: { sources: [waf], endpoints: [signup] }\n" + loginRisk + "    account_update_severity: high\n" +
		"  user_inactive_access: { sources: [app], states: [withdrawn], after_reset: { email_change: [email] } }\n" +
		"  login_followup:\n    sources: [app]\n    marks: " + marks + "\n    heavy: [email_change]\n" + rest
	return followConfig(t, checks)
}

func TestProxyLabels(t *testing.T) {
	const ok = "    proxy_labels: ['awswaf:managed:example:proxy']\n"
	for _, x := range []struct{ marks, rest, want string }{
		{"[proxy_label]", ok, ""},
		{"[proxy_label]", "    proxy_labels: ['awswaf:managed:example:reputation:', 'awswaf:managed:aws:bot-control:signal:']\n", ""},
		{"[proxy_label]", "", "proxy_labels is required"},
		{"[leaked]", ok, "only for the proxy_label mark"},
		{"[leaked]", "    reset_endpoints: [email]\n", "only for the proxy_label mark"},
		{"[proxy_label]", ok + "    reset_endpoints: [email]\n", "needs reset: true"},
		{"[proxy_label]", "    proxy_labels: ['proxy']\n", "must be a full label name"},
		{"[proxy_label]", "    proxy_labels: ['awswaf:managed:example::proxy']\n", "must be a full label name"},
		{"[proxy_label]", "    proxy_labels: ['awswaf:managed:example:proxy', 'awswaf:managed:example:proxy']\n", "listed twice"},
		// 広すぎる名前空間
		{"[proxy_label]", "    proxy_labels: ['awswaf:']\n", "must be a full label name"},
		{"[proxy_label]", "    proxy_labels: ['awswaf:managed:']\n", "too wide"},
		{"[proxy_label]", "    proxy_labels: ['awswaf:managed:example:']\n", "too wide"},
		{"[proxy_label]", "    proxy_labels: ['awswaf:managed:aws:']\n", "too wide"},
		{"[proxy_label]", "    proxy_labels: ['awswaf:managed:aws:bot-control:']\n", "too wide"},
		// 漏れたパスワードの印を、踏み台の印としても数えない
		{"[proxy_label]", "    proxy_labels: ['awswaf:managed:aws:atp:signal:credential_compromised']\n", "two marks"},
		{"[proxy_label]", "    proxy_labels: ['awswaf:managed:aws:atp:signal:']\n", "two marks"},
	} {
		_, err := proxyConfig(t, x.marks, x.rest)
		if x.want == "" && err != nil || x.want != "" && (err == nil || !strings.Contains(err.Error(), x.want)) {
			t.Errorf("%s %s: %v, want %q", x.marks, strings.TrimSpace(x.rest), err, x.want)
		}
	}
}

func TestProxyLabelMatches(t *testing.T) {
	for _, x := range []struct {
		row, label string
		want       bool
	}{
		{"awswaf:managed:example:proxy", "awswaf:managed:example:proxy", true},
		{"awswaf:managed:example:proxy", "awswaf:managed:example:proxy:residential", false},
		{"awswaf:managed:example:proxy", "awswaf:managed:example:proxy_free", false},
		{"awswaf:managed:example:g:", "awswaf:managed:example:g:residential", true},
		{"awswaf:managed:example:g:", "awswaf:managed:example:g2:x", false},
	} {
		if got := ProxyLabelMatches(x.row, x.label); got != x.want {
			t.Errorf("%s / %s: %v", x.row, x.label, got)
		}
	}
}

// 再設定の口: 口の定義のメソッドに依らず POST・PUT・PATCH に当てる。新しいパスワードを送れない口は誤り。
func TestFollowupResetEndpoints(t *testing.T) {
	c := &Config{Endpoints: map[string][]EndpointDef{
		"password_reset": {{Methods: []string{"PUT"}, Paths: []string{"/password"}}},
		"reset_form":     {{Methods: []string{"GET"}, Paths: []string{"/password/edit"}}},
	}}
	l := &c.Checks.LoginFollowup
	l.ResetUse = []UseRow{{Use: Names{"password_reset"}}}
	if err := c.resolveFollowupResets(); err != nil {
		t.Fatal(err)
	}
	if es := l.ResetEntries; len(es) != 1 || strings.Join(es[0].Methods, ",") != "POST,PUT,PATCH" || es[0].Path != "/password" {
		t.Errorf("%+v", es)
	}
	l.ResetUse = []UseRow{{Use: Names{"reset_form"}}}
	if err := c.resolveFollowupResets(); err == nil || !strings.Contains(err.Error(), "receives the new password") {
		t.Errorf("GET だけの口: %v", err)
	}
}
