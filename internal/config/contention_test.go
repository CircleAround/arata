package config

import (
	"strings"
	"testing"
)

// 再設定を取り合いで見る見方の設定 (ADR 0150)。値はすべて架空。
func TestUserInactiveAccessContention(t *testing.T) {
	const all = "{ ipv4_prefix: 16, ipv6_prefix: 48, surge_baseline_days: 7, surge_min_baseline_days: 5, surge_factor: 3, surge_min: 5 }"
	const auth = "      auth:\n        regex: 'auth result=(?P<auth_result>\\S+) kind=(?P<auth_kind>\\S+) id=(?P<auth_id>\\S+) via=(?P<auth_via>\\S+)$'\n"
	src := railsRequest + actorStateBlock + auth
	after := "    after_reset:\n      payout_change: [{ method: PUT, path: /account/payout }]\n      account_close: [{ method: POST, path: /account/close }]\n"
	load := func(src, after, contention string) (*Config, error) {
		return Load(write(t, logsSource(src)+"checks:\n"+inactiveChecks+after+"    contention: "+contention+"\n"))
	}
	cfg, err := load(src, after, all)
	if err != nil {
		t.Fatal(err)
	}
	if u := cfg.Checks.UserInactiveAccess; !u.Contention.Enabled() || u.Contention.IPv4Prefix != 16 || strings.Join(u.AfterReset.Kinds(), ",") != "payout_change,account_close" {
		t.Fatalf("%+v", u)
	}
	if !CollectionParams["contention"] {
		t.Error("contention は収集の条件 (overrides では変えられない)")
	}
	if (ResetContention{}).Enabled() {
		t.Error("書かなければ今までの見方")
	}
	for _, c := range []struct{ name, src, after, contention, want string }{
		{"アカウントの変更の入口が無い", src, "", all, "no entry for an account change"},
		{"退会と送信だけでは足りない", src, "    after_reset:\n      outbound: [{ method: POST, path: /messages }]\n      account_close: [{ method: POST, path: /account/close }]\n", all, "no entry for an account change"},
		{"auth を読むソースが無い", railsRequest + actorStateBlock, after, all, "contention needs a source"},
		{"粒度が無い", src, after, strings.Replace(all, "ipv4_prefix: 16, ", "", 1), "ipv4_prefix is required"},
		{"IPv6 の粒度が広すぎる", src, after, strings.Replace(all, "ipv6_prefix: 48", "ipv6_prefix: 8", 1), "ipv6_prefix is required and must be"},
		{"急増の数が無い", src, after, strings.Replace(all, "surge_factor: 3, ", "", 1), "surge_factor is required"},
		{"日数の前後", src, after, strings.Replace(all, "surge_min_baseline_days: 5", "surge_min_baseline_days: 8", 1), "must not be more than"},
	} {
		if _, err := load(c.src, c.after, c.contention); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
	}
}
