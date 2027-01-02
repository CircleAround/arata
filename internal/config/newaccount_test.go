package config

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// new_account_activity (登録したての利用者の早すぎる動き。ADR 0174) の設定。値はすべて架空。

const (
	newAccSignup = "      signup: { regex: 'signup result=(?P<signup_result>success) kind=(?P<signup_kind>[a-z_]+) id=(?P<signup_id>[0-9]+)$' }\n"
	newAccBy     = "      signup: { regex: 'signup result=(?P<signup_result>success) kind=(?P<signup_kind>[a-z_]+) id=(?P<signup_id>[0-9]+)(?: by_kind=(?P<signup_by_kind>[a-z]+) by_id=(?P<signup_by_id>[0-9]+))?$' }\n"
	newAccBase   = payBase + "  signup_burst: { sources: [app] }\n"
	newAccGood   = "  new_account_activity:\n    sources: [app]\n    actions: [{ use: card, within: 1h, min_count: 3, severity: medium }, { use: [pay], within: 24h, min_count: 1, severity: high }]\n"
)

func newAccLoad(t *testing.T, signup, defs, checks string) (*Config, error) {
	t.Helper()
	return Load(write(t, eps(defs)+loginSources(loginUserRegex+signup)+checks))
}

func TestNewAccountDefaults(t *testing.T) {
	a := DefaultChecks().NewAccountActivity
	if a.Enabled() || len(a.Actions) != 0 || a.MaxFindingsPerDay != 50 {
		t.Fatalf("既定: %+v", a)
	}
	if err := a.validate(); err != nil {
		t.Fatal(err)
	}
}

func TestNewAccountLoad(t *testing.T) {
	cfg, err := newAccLoad(t, newAccSignup, payDefs, newAccBase+newAccGood)
	if err != nil {
		t.Fatal(err)
	}
	a := cfg.Checks.NewAccountActivity
	if !a.Covers("app") || a.MaxWithin() != 24*time.Hour || len(a.Rows) != 2 || a.Rows[0].MinCount != 3 || a.Rows[1].Severity != "high" || a.MaxFindingsPerDay != 50 {
		t.Fatalf("%+v", a)
	}
	if a.ActionOf("POST /cards") != "card" || a.ActionOf("POST /orders/:id/pay") != "pay" || a.ActionOf("GET /cards") != "" {
		t.Error("口の当て方が違う")
	}
	if strings.Join(a.NoSignupBy, ",") != "app" {
		t.Errorf("だれが作ったかを読まないソース: %v", a.NoSignupBy)
	}
	by, err := newAccLoad(t, newAccBy, payDefs, newAccBase+newAccGood)
	if err != nil || len(by.Checks.NewAccountActivity.NoSignupBy) != 0 {
		t.Errorf("signup_by_id を読むソース: %v %v", by, err)
	}
	// 口の中身・within・min_count のどれが変わっても、別の値として数え直す。重大度だけなら数え直さない
	sig := func(old, now string) string {
		t.Helper()
		c, err := newAccLoad(t, newAccSignup, payDefs, newAccBase+strings.Replace(newAccGood, old, now, 1))
		if err != nil {
			t.Fatal(err)
		}
		return c.Checks.NewAccountActivity.Rows[0].Sig
	}
	if s := a.Rows[0].Sig; sig("1h", "2h") == s || sig("min_count: 3", "min_count: 4") == s || sig("severity: medium", "severity: high") != s || sig("1h", "60m") != s {
		t.Error("線の要約が、変わる・変わらないを取り違えた")
	}
	// いちばん長い daily (追いかけ 7 日 + 取り込みの遅れ → 8 日 + 前の日) に、さらに前の日の 1 日を足す
	prof := "profiles:\n  watch: { window: 1h, max_catchup: 1d, checks: [new_account_activity] }\n"
	c, err := Load(write(t, eps(payDefs)+strings.Replace(loginSources(loginUserRegex+newAccSignup), "profiles:\n", prof, 1)+newAccBase+newAccGood))
	if err != nil {
		t.Fatal(err)
	}
	if need := c.UserIPNeed(); need.Days != 10 || !strings.Contains(need.Reason, "new_account_activity") {
		t.Errorf("残す日数: %+v", need)
	}
}

// 登録の集まり: 下げる行だけ、窓・人数・下げた回数が線の要約に入る。書かない行の要約は変わらない (数え直さない)。
func TestNewAccountClusterLoad(t *testing.T) {
	load := func(window string, people, low int) NewAccountActivity {
		t.Helper()
		s := strings.Replace(newAccGood, "min_count: 3", fmt.Sprintf("min_count: 3, cluster_min_count: %d", low), 1)
		cfg, err := newAccLoad(t, newAccSignup, payDefs, newAccBase+s+fmt.Sprintf("    signup_cluster: { window: %s, min_signups: %d }\n", window, people))
		if err != nil {
			t.Fatal(err)
		}
		return cfg.Checks.NewAccountActivity
	}
	plain, err := newAccLoad(t, newAccSignup, payDefs, newAccBase+newAccGood)
	if err != nil {
		t.Fatal(err)
	}
	old, a := plain.Checks.NewAccountActivity, load("60m", 3, 2)
	if old.Clusters() || old.ClusterWindow() != 0 || !a.Clusters() || a.ClusterWindow() != time.Hour || a.Rows[0].ClusterMin != 2 || a.Rows[1].ClusterMin != 0 {
		t.Fatalf("%+v", a)
	}
	seen := map[string]bool{old.Rows[0].Sig: true}
	for _, x := range []NewAccountActivity{a, load("90m", 3, 2), load("60m", 4, 2), load("60m", 3, 1)} {
		if seen[x.Rows[0].Sig] {
			t.Errorf("変えたのに要約が同じ: %s", x.Rows[0].Sig)
		}
		seen[x.Rows[0].Sig] = true
		if x.Rows[1].Sig != old.Rows[1].Sig {
			t.Error("下げない行の要約が変わった")
		}
	}
	if load("1h", 3, 2).Rows[0].Sig != a.Rows[0].Sig {
		t.Error("窓の書き方だけで要約が変わった")
	}
}

func TestNewAccountErrors(t *testing.T) {
	const act = "actions: [{ use: card, within: 60m, min_count: 3, severity: high }]"
	card, _, _ := strings.Cut(payDefs, "  pay:")
	row := func(s string) string { return newAccBase + "  new_account_activity: { sources: [app], " + s + " }\n" }
	swap := func(old, now string) string { return row(strings.Replace(act, old, now, 1)) }
	clu := func(c string, n int) string {
		return row(strings.Replace(act, "min_count: 3", fmt.Sprintf("min_count: 3, cluster_min_count: %d", n), 1) + ", signup_cluster: { " + c + " }")
	}
	for _, x := range []struct{ name, defs, checks, want string }{
		{"口を集めていないソース", payDefs, "  user_inactive_access: { sources: [app], states: [withdrawn] }\n  signup_burst: { sources: [app] }\n" + newAccGood, "write_repeat.sources"},
		{"登録を集めていないソース", payDefs, payBase + newAccGood, "signup_burst.sources"},
		{"定義の無いソース", payDefs, newAccBase + strings.Replace(newAccGood, "[app]", "[nope]", 1), "not defined"},
		{"同じソースが 2 つ", payDefs, newAccBase + strings.Replace(newAccGood, "[app]", "[app, app]", 1), "twice"},
		{"ソースが無い", card, newAccBase + "  new_account_activity: { " + act + " }\n", "sources is required"},
		{"見る口が無い", "", row("max_findings_per_day: 9"), "actions is required"},
		{"時間が無い", card, swap("within: 60m, ", ""), "within is required"},
		{"時間が短い", card, swap("60m", "14m"), "within is required"},
		{"時間が長い", card, swap("60m", "25h"), "within is required"},
		{"時間が秒の単位", card, swap("60m", "1000s"), "within is required"},
		{"回数が無い", card, swap("min_count: 3, ", ""), "min_count is required"},
		{"重大度が無い", card, swap(", severity: high", ""), "severity is required"},
		{"知らない重大度", card, swap("high", "low"), "severity is required"},
		{"無い名前", card, swap("card", "nope"), "nope"},
		{"上限が大きすぎる", card, row(act + ", max_findings_per_day: 201"), "max_findings_per_day"},
		{"上限が負", card, row(act + ", max_findings_per_day: -1"), "max_findings_per_day"},
		{"集まりだけで、下げる行が無い", card, row(act + ", signup_cluster: { window: 60m, min_signups: 3 }"), "does nothing"},
		{"下げる行だけで、集まりが無い", card, swap("min_count: 3", "min_count: 3, cluster_min_count: 1"), "needs signup_cluster"},
		{"下げた線が同じ", card, clu("window: 60m, min_signups: 3", 3), "min_count - 1"},
		{"下げた線が負", card, clu("window: 60m, min_signups: 3", -1), "min_count - 1"},
		{"集まりの窓が無い", card, clu("min_signups: 3", 1), "window is required"},
		{"集まりの窓が短い", card, clu("window: 9m, min_signups: 3", 1), "window is required"},
		{"集まりの窓が長い", card, clu("window: 25h, min_signups: 3", 1), "window is required"},
		{"集まりの人数が無い", card, clu("window: 60m", 1), "min_signups is required"},
		{"集まりの人数が 1", card, clu("window: 60m, min_signups: 1", 1), "min_signups is required"},
		{"集まりの人数が多すぎる", card, clu("window: 60m, min_signups: 101", 1), "min_signups is required"},
		{"ソースが無い集まり", "", newAccBase + "  new_account_activity: { signup_cluster: { window: 60m, min_signups: 3 } }\n", "sources is required"},
	} {
		if _, err := newAccLoad(t, newAccSignup, x.defs, x.checks); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: got %v, want error containing %q", x.name, err, x.want)
		}
	}
}
