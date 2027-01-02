package config

import (
	"strings"
	"testing"
	"time"
)

// payment_probe (カード・支払いの試し。ADR 0165) の設定。値はすべて架空。

const (
	payDefs = "  card: [{ methods: [POST], paths: [/cards], any_extension: true }]\n  pay: [{ methods: [POST], paths: ['/orders/:id/pay'] }]\n"
	payBase = "  user_inactive_access: { sources: [app], states: [withdrawn] }\n  write_repeat: { sources: [app] }\n"
	payGood = "  payment_probe:\n    sources: [app]\n    flows: [{ register: card, complete: pay, max_without_complete: 4 }]\n    repeats: [{ use: pay, max_per_user: 6 }]\n"
)

func payLoad(t *testing.T, defs, checks string) (*Config, error) {
	t.Helper()
	return Load(write(t, eps(defs)+loginSources(loginUserRegex)+checks))
}

func TestPaymentProbeDefaults(t *testing.T) {
	p := DefaultChecks().PaymentProbe
	if p.Enabled() || p.Covers("app") || p.WindowDuration() != 10*time.Minute || p.CompletedFactor != 3 || len(p.Flows)+len(p.Repeats) != 0 {
		t.Fatalf("既定: %+v", p)
	}
	if err := p.validate(); err != nil {
		t.Fatal(err)
	}
}

func TestPaymentProbeLoad(t *testing.T) {
	cfg, err := payLoad(t, payDefs, payBase+payGood)
	if err != nil {
		t.Fatal(err)
	}
	p := cfg.Checks.PaymentProbe
	if !p.Enabled() || !p.Covers("app") || len(p.Flows) != 1 || len(p.Repeats) != 1 || p.RepeatRows[0].Severity != "medium" {
		t.Fatalf("%+v", p)
	}
	for ep, want := range map[string][3]string{
		"POST /cards":               {"card", "", ""},
		"POST /cards.json":          {"card", "", ""},
		"PUT /cards":                {"", "", ""},
		"POST /orders/:id/pay":      {"", "card", "pay"},
		"POST /orders/:id/pay/more": {"", "", ""},
		"壊れた口":                      {"", "", ""},
	} {
		if got := [3]string{p.RegisterOf(ep), strings.Join(p.CompletesOf(ep), ","), p.RepeatOf(ep)}; got != want {
			t.Errorf("%s: %v, want %v", ep, got, want)
		}
	}
	// 束と、2 つの流れが同じ確定を使う形
	defs := payDefs + "  card2: [{ methods: [PUT], paths: [/wallet] }]\n  confirm: [{ methods: [POST], paths: [/confirm] }]\n"
	group := "endpoint_groups:\n  done: [pay, confirm]\n"
	body := payBase + "  payment_probe:\n    sources: [app]\n    flows:\n      - { register: card, complete: done, max_without_complete: 4 }\n      - { register: card2, complete: done, max_without_complete: 2 }\n"
	cfg, err = Load(write(t, eps(defs)+group+loginSources(loginUserRegex)+body))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cfg.Checks.PaymentProbe.CompletesOf("POST /confirm"), ","); got != "card,card2" {
		t.Errorf("同じ確定: %s", got)
	}
	// 口の一覧 (config endpoints) に、流れの登録と確定が出る
	v := cfg.EndpointsView()
	where := ""
	for _, e := range v.Endpoints {
		if e.Name == "confirm" {
			for _, u := range e.Uses {
				where += u.Check + " " + u.Where + ";"
			}
		}
	}
	if where != "payment_probe checks.payment_probe.flows.complete;" {
		t.Errorf("口の使い先: %q", where)
	}
}

func TestPaymentProbeErrors(t *testing.T) {
	row := func(s string) string { return payBase + "  payment_probe: { sources: [app], " + s + " }\n" }
	const flow = "flows: [{ register: card, complete: pay, max_without_complete: 4 }]"
	get := "  card: [{ methods: [GET], paths: [/cards] }]\n  pay: [{ methods: [POST], paths: ['/orders/:id/pay'] }]\n"
	for _, x := range []struct{ name, defs, checks, want string }{
		{"口を集めていないソース", payDefs, "  user_inactive_access: { sources: [app], states: [withdrawn] }\n" + payGood, "write_repeat.sources"},
		{"定義の無いソース", payDefs, payBase + "  payment_probe: { sources: [nope], " + flow + " }\n", "not defined"},
		{"同じソースが 2 つ", payDefs, payBase + "  payment_probe: { sources: [app, app], " + flow + " }\n", "twice"},
		{"見る口が無い", "", row("window: 10m"), "flows or repeats"},
		{"ソースが無い", payDefs, payBase + "  payment_probe: { " + flow + " }\n", "sources"},
		{"GET だけの口", get, row(flow), "writes only"},
		{"無い名前", payDefs, row("flows: [{ register: card, complete: nope, max_without_complete: 4 }]"), "nope"},
		{"確定が無い", payDefs, row("flows: [{ register: card, max_without_complete: 4 }], repeats: [{ use: pay, max_per_user: 1 }]"), "complete"},
		{"登録と確定が同じ口", payDefs, row("flows: [{ register: card, complete: card, max_without_complete: 4 }], repeats: [{ use: pay, max_per_user: 1 }]"), "same endpoint"},
		{"同じ登録が 2 つ", payDefs, row("flows: [{ register: card, complete: pay, max_without_complete: 4 }, { register: card, complete: pay, max_without_complete: 9 }]"), "already"},
		{"線が無い", payDefs, row("flows: [{ register: card, complete: pay }]"), "max_without_complete"},
		{"くり返しの線が無い", payDefs, row(flow + ", repeats: [{ use: pay }]"), "max_per_user"},
		{"知らない重大度", payDefs, row(flow + ", repeats: [{ use: pay, max_per_user: 4, severity: low }]"), "severity"},
		{"窓が長い", payDefs, row(flow + ", window: 2h"), "window"},
		{"窓が秒の単位", payDefs, row(flow + ", window: 90s"), "window"},
		{"倍率が 1 未満", payDefs, row(flow + ", completed_factor: 0.5"), "completed_factor"},
		{"期限の無い除外", payDefs, row(flow + ", exempt_users: [{ user: 'user:42', reason: 'sync' }]"), "expires"},
		{"番号の無い書き込みを読んでいないソース", payDefs, row(flow + ", direct: [{ use: pay }]"), "subjects"},
		{"元の検査の指摘も増えることを書く", payDefs, row(flow + ", direct: [{ use: pay }]"), "more findings"},
		{"direct の GET だけの口", get, strings.Replace(row("direct: [{ use: card }]"), "write_repeat: { sources: [app]", "write_repeat: { sources: [app], subjects: [user, ip]", 1), "writes only"},
		{"direct の知らない重大度", payDefs, row(flow + ", direct: [{ use: pay, severity: low }]"), "severity"},
		{"direct の同じ口が 2 つ", payDefs, row(flow + ", direct: [{ use: pay }, { use: pay }]"), "already"},
	} {
		if _, err := payLoad(t, x.defs, x.checks); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: got %v, want error containing %q", x.name, err, x.want)
		}
	}
}

// direct は、番号の無い書き込みを集めているソース (write_repeat か long_activity の subjects に ip) だけに書ける。
func TestPaymentProbeDirect(t *testing.T) {
	const direct = "  payment_probe: { sources: [app], direct: [{ use: pay }, { use: card, severity: high }] }\n"
	base := "  user_inactive_access: { sources: [app], states: [withdrawn] }\n"
	for name, checks := range map[string]string{
		"write_repeat":    base + "  write_repeat: { sources: [app], subjects: [user, ip] }\n",
		"write_repeat の行": base + "  write_repeat: { sources: [app], endpoints: [{ use: pay, subjects: [ip] }] }\n",
		"long_activity":   strings.Replace(base, "states: [withdrawn]", "states: [withdrawn], after_reset: { payout_change: [pay] }", 1) + "  write_repeat: { sources: [app] }\n  long_activity: { sources: [app], subjects: [user, ip] }\n",
	} {
		cfg, err := payLoad(t, payDefs, checks+direct)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		p := cfg.Checks.PaymentProbe
		if p.DirectOf("POST /orders/:id/pay") != "pay" || p.DirectOf("POST /cards.json") != "card" || p.DirectOf("POST /other") != "" {
			t.Errorf("%s: 口の当て方: %+v", name, p.DirectMatches)
		}
		if p.DirectSeverity("pay") != "medium" || p.DirectSeverity("card") != "high" || p.DirectSeverity("nope") != "" {
			t.Errorf("%s: 重大度: %+v", name, p.DirectRows)
		}
	}
}
