package config

import (
	"strings"
	"testing"
	"time"
)

// action_surge (同じ重い操作をした利用者の数が増えた。ADR 0170) の設定。値はすべて架空。

const surgeGood = "  action_surge:\n    sources: [app]\n    baseline_days: 14\n    min_baseline_days: 7\n" +
	"    actions: [{ use: card, window: 1h, min_users: 5, factor: 3, severity: high }, { use: [pay], window: 24h, min_users: 9, factor: 1.5, severity: medium }]\n"

func TestActionSurgeHasNoDefaults(t *testing.T) {
	a := DefaultChecks().ActionSurge
	if a.Enabled() || a.BaselineDays != 0 || a.MinBaselineDays != 0 || len(a.Actions) != 0 {
		t.Fatalf("既定を持った: %+v", a)
	}
	if err := a.validate(); err != nil {
		t.Fatal(err)
	}
}

func TestActionSurgeLoad(t *testing.T) {
	cfg, err := payLoad(t, payDefs, payBase+surgeGood)
	if err != nil {
		t.Fatal(err)
	}
	a := cfg.Checks.ActionSurge
	if !a.Covers("app") || a.MaxWindow() != 24*time.Hour || len(a.Rows) != 2 || a.Rows[0].WindowKey() != "60m" || a.Rows[1].Severity != "medium" {
		t.Fatalf("%+v", a)
	}
	for ep, want := range map[string]string{"POST /cards": "card", "POST /cards.json": "card", "PUT /cards": "", "POST /orders/:id/pay": "pay", "壊れた口": ""} {
		if got := a.ActionOf(ep); got != want {
			t.Errorf("%s: %q, want %q", ep, got, want)
		}
	}
	// 口の中身が変われば要約も変わる。並びと窓だけの違いでは変わらない
	sig := func(defs, body string) string {
		t.Helper()
		c, err := payLoad(t, defs, payBase+body)
		if err != nil {
			t.Fatal(err)
		}
		return c.Checks.ActionSurge.Rows[0].Sig
	}
	two := strings.Replace(payDefs, "paths: [/cards]", "paths: [/cards, /wallet]", 1)
	if a, b := sig(two, surgeGood), sig(strings.Replace(two, "[/cards, /wallet]", "[/wallet, /cards]", 1), strings.Replace(surgeGood, "1h", "30m", 1)); a != b || a == cfg.Checks.ActionSurge.Rows[0].Sig {
		t.Errorf("口の要約: %s %s %s", a, b, cfg.Checks.ActionSurge.Rows[0].Sig)
	}
	// 人ごとの時刻は、続きの始まりを探す 7 日前まで残す
	prof := "profiles:\n  watch: { window: 1h, max_catchup: 1d, checks: [action_surge] }\n"
	c, err := Load(write(t, eps(payDefs)+strings.Replace(loginSources(loginUserRegex), "profiles:\n", prof, 1)+payBase+surgeGood))
	if err != nil {
		t.Fatal(err)
	}
	if need := c.UserIPNeed(); need.Days < 1+1+ActionSurgeLookDays || !strings.Contains(need.Reason, "action_surge") {
		t.Errorf("残す日数: %+v", need)
	}
}

func TestActionSurgeErrors(t *testing.T) {
	const act = "actions: [{ use: card, window: 60m, min_users: 5, factor: 3, severity: high }]"
	const days = "baseline_days: 14, min_baseline_days: 7, "
	row := func(s string) string { return payBase + "  action_surge: { sources: [app], " + s + " }\n" }
	swap := func(old, now string) string { return row(days + strings.Replace(act, old, now, 1)) }
	card, _, _ := strings.Cut(payDefs, "  pay:")
	get := "  card: [{ methods: [GET], paths: [/cards] }]\n"
	for _, x := range []struct{ name, defs, checks, want string }{
		{"口を集めていないソース", payDefs, "  user_inactive_access: { sources: [app], states: [withdrawn] }\n" + surgeGood, "write_repeat.sources"},
		{"定義の無いソース", payDefs, payBase + strings.Replace(surgeGood, "[app]", "[nope]", 1), "not defined"},
		{"同じソースが 2 つ", payDefs, payBase + strings.Replace(surgeGood, "[app]", "[app, app]", 1), "twice"},
		{"ソースが無い", card, payBase + "  action_surge: { " + days + act + " }\n", "sources is required"},
		{"見る口が無い", "", row("baseline_days: 14, min_baseline_days: 7"), "actions is required"},
		{"平常帯の日数が無い", card, row(act), "baseline_days is required"},
		{"平常帯を使い始める日数が無い", card, row("baseline_days: 14, " + act), "min_baseline_days is required"},
		{"使い始める日数のほうが長い", card, row("baseline_days: 7, min_baseline_days: 8, " + act), "min_baseline_days is required"},
		{"窓が無い", card, swap("window: 60m, ", ""), "window is required"},
		{"窓が短い", card, swap("60m", "14m"), "window is required"},
		{"窓が長い", card, swap("60m", "25h"), "window is required"},
		{"窓が秒の単位", card, swap("60m", "1000s"), "window is required"},
		{"人数が無い", card, swap("min_users: 5, ", ""), "min_users"},
		{"人数が 1", card, swap("min_users: 5", "min_users: 1"), "min_users"},
		{"倍率が無い", card, swap("factor: 3, ", ""), "factor"},
		{"重大度が無い", card, swap(", severity: high", ""), "severity is required"},
		{"知らない重大度", card, swap("high", "low"), "severity is required"},
		{"無い名前", card, swap("card", "nope"), "nope"},
		{"GET だけの口", get, row(days + act), "writes only"},
		{"期限の無い除外", card, row(days + act + ", exempt_users: [{ user: 'user:42', reason: 'batch' }]"), "expires"},
	} {
		if _, err := payLoad(t, x.defs, x.checks); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: got %v, want error containing %q", x.name, err, x.want)
		}
	}
}
