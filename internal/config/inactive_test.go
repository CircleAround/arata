package config

import (
	"strings"
	"testing"
	"time"
)

// user_inactive_access の S (ADR 0098 の 2 節) と、signup の行で数える signup_burst (3 節の sources) の設定。値はすべて架空。

const (
	actorStateBlock = "      user_id:\n        from: app_line\n        regex: '" + ` -- : \[[A-Za-z0-9_@-]{1,255}\] actor kind=(?P<user_kind>[a-z_]{1,32}) id=(?P<user_id>[A-Za-z0-9_-]{1,64})(?: state=(?P<user_state>[a-z_]{1,32}))?$` + "'\n"
	signupLineBlock = "      signup:\n        regex: '" + ` -- : \[[A-Za-z0-9_@-]{1,255}\] signup result=(?P<signup_result>success) kind=(?P<signup_kind>[a-z_]{1,32}) id=(?P<signup_id>[A-Za-z0-9_-]{1,64})(?: via=(?P<signup_via>[a-z_]{1,32}))?$` + "'\n"
	inactiveChecks  = "  user_inactive_access:\n    sources: [web]\n    states: [withdrawn, locked]\n    ignore_states: [unconfirmed]\n"
)

func TestUserInactiveAccessDefaults(t *testing.T) {
	c := DefaultChecks().UserInactiveAccess
	// 暗黙の既定を持たない (ADR 0014)。状態の値は雛形が書き出す
	if len(c.Sources) != 0 || len(c.States) != 0 || len(c.IgnoreStates) != 0 {
		t.Fatalf("既定は空: %+v", c)
	}
	if len(DefaultChecks().SignupBurst.Sources) != 0 {
		t.Fatal("signup_burst.sources は既定で空")
	}
}

func TestUserInactiveAccessConfig(t *testing.T) {
	cfg, err := Load(write(t, logsSource(railsRequest+actorStateBlock+signupLineBlock)+"checks:\n"+inactiveChecks+"  signup_burst:\n    sources: [web]\n"))
	if err != nil {
		t.Fatal(err)
	}
	c := cfg.Checks.UserInactiveAccess
	if !c.Covers("web") || c.Covers("trail") || c.StateClass("withdrawn") != StateWatched || c.StateClass("unconfirmed") != StateIgnored || c.StateClass("frozen") != StateUnknown {
		t.Fatalf("%+v", c)
	}
	if s := cfg.Checks.SignupBurst; !s.CountsLines("web") || s.CountsPaths("web") || !s.Counts("web") || s.Counts("trail") {
		t.Fatalf("signup_burst: %+v", s)
	}
}

func TestUserInactiveAccessInvalid(t *testing.T) {
	src := railsRequest + actorStateBlock + signupLineBlock
	noState := railsRequest + "      user_id:\n        from: app_line\n        regex: '" + ` -- : \[[A-Za-z0-9_@-]{1,255}\] actor kind=(?P<user_kind>[a-z_]{1,32}) id=(?P<user_id>[A-Za-z0-9_-]{1,64})$` + "'\n"
	for _, c := range []struct{ name, src, checks, want string }{
		{"知らないソース", src, strings.Replace(inactiveChecks, "[web]", "[nope]", 1), `source "nope" is not defined`},
		{"同じソースを 2 回", src, strings.Replace(inactiveChecks, "[web]", "[web, web]", 1), "twice"},
		{"user_state を取り出さない", noState, inactiveChecks, "user_state"},
		{"states が空", src, "  user_inactive_access:\n    sources: [web]\n", "states is required"},
		{"両方にある値", src, strings.Replace(inactiveChecks, "[unconfirmed]", "[locked]", 1), `"locked" is in both`},
		{"active", src, strings.Replace(inactiveChecks, "locked]", "active]", 1), `"active"`},
		{"形に合わない値", src, strings.Replace(inactiveChecks, "locked]", "Locked]", 1), `"Locked"`},
		{"signup の行の無いソース", noState, "  signup_burst:\n    sources: [web]\n", "request.signup"},
		{"path_sources と両方", src + "", "  signup_burst:\n    sources: [web]\n    path_sources: [web]\n    paths: [/users]\n    methods: [POST]\n    success_statuses: [201]\n", "both sources and path_sources"},
	} {
		_, err := Load(write(t, logsSource(c.src)+"checks:\n"+c.checks))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want error containing %q", c.name, err, c.want)
		}
	}
}

// D (休眠。ADR 0098 の 2 節・4 節): dormant_days と retention.user_last_seen。
func TestUserInactiveAccessDormant(t *testing.T) {
	c := DefaultChecks().UserInactiveAccess
	if c.DormantDays != 90 {
		t.Fatalf("dormant_days の既定: %d", c.DormantDays)
	}
	if DefaultRetention.UserLastSeenRaw != "400d" {
		t.Fatalf("retention.user_last_seen の既定: %q", DefaultRetention.UserLastSeenRaw)
	}
	cfg, err := Load(write(t, logsSource(railsRequest+actorStateBlock)+"checks:\n"+inactiveChecks+"    dormant_days: 30\nretention:\n  user_last_seen: 60d\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Checks.UserInactiveAccess.DormantDays != 30 || cfg.Retention.UserLastSeen != 60*24*time.Hour {
		t.Fatalf("%+v %v", cfg.Checks.UserInactiveAccess, cfg.Retention.UserLastSeen)
	}
	for _, c := range []struct{ name, body, want string }{
		{"保持が dormant_days より短い", "checks:\n" + inactiveChecks + "retention:\n  user_last_seen: 60d\n", "retention.user_last_seen"},
		{"dormant_days が大きすぎる", "checks:\n" + inactiveChecks + "    dormant_days: 400\nretention:\n  user_last_seen: 800d\n", "dormant_days"},
		{"保持が日の単位でない", "retention:\n  user_last_seen: 100h\n", "user_last_seen"},
	} {
		_, err := Load(write(t, logsSource(railsRequest+actorStateBlock)+c.body))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want error containing %q", c.name, err, c.want)
		}
	}
}

// R・N・X の設定 (ADR 0098 の 2 節・7 節)。reset_window と return_gap は収集の条件、suspect_ip_reasons と cloud_ranges は判定だけ。
func TestUserInactiveAccessSignals(t *testing.T) {
	c := DefaultChecks().UserInactiveAccess
	if c.ResetWindow != "1h" || c.ReturnGap != "24h" || len(c.SuspectIPReasons) != 0 || c.CloudRanges {
		t.Fatalf("既定: %+v", c)
	}
	if c.ResetWindowDuration() != time.Hour || c.ReturnGapDays() != 1 {
		t.Fatalf("%v %v", c.ResetWindowDuration(), c.ReturnGapDays())
	}
	list := "ip_list:\n  reasons:\n    sign_in_failure: {}\n"
	cfg, err := Load(write(t, logsSource(railsRequest+actorStateBlock)+"checks:\n"+inactiveChecks+
		"    reset_window: 30m\n    return_gap: 2d\n    suspect_ip_reasons: [sign_in_failure]\n    cloud_ranges: true\n"+list))
	if err != nil {
		t.Fatal(err)
	}
	if u := cfg.Checks.UserInactiveAccess; u.ResetWindowDuration() != 30*time.Minute || u.ReturnGapDays() != 2 || !u.CloudRanges || u.SuspectIPReasons[0] != "sign_in_failure" {
		t.Fatalf("%+v", u)
	}
	for _, k := range []string{"reset_window", "return_gap"} {
		if !CollectionParams[k] {
			t.Errorf("%s は収集の条件", k)
		}
	}
	for _, k := range []string{"suspect_ip_reasons", "cloud_ranges"} {
		if CollectionParams[k] {
			t.Errorf("%s は判定だけ", k)
		}
	}
	for _, c := range []struct{ name, body, want string }{
		{"窓が短すぎる", "    reset_window: 1m\n", "reset_window"},
		{"窓が長すぎる", "    reset_window: 25h\n", "reset_window"},
		{"窓が分の単位でない", "    reset_window: 90s\n", "reset_window"},
		{"間が日の単位でない", "    return_gap: 36h\n", "return_gap"},
		{"間が dormant_days より長い", "    return_gap: 100d\n", "return_gap"},
		{"理由の名前が無い", "    suspect_ip_reasons: [spam]\n", "suspect_ip_reasons"},
		{"ip_list に書いていない理由", "    suspect_ip_reasons: [probe]\n" + list, "suspect_ip_reasons"},
		{"ip_list が無い", "    suspect_ip_reasons: [sign_in_failure]\n", "suspect_ip_reasons"},
	} {
		_, err := Load(write(t, logsSource(railsRequest+actorStateBlock)+"checks:\n"+inactiveChecks+c.body))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want error containing %q", c.name, err, c.want)
		}
	}
}

// X の強さの設定 (ADR 0107 の 2 節)。strong_ip_reasons は suspect_ip_reasons の部分集合、anonymous は匿名のネットワークの出口を強い X にするか。どちらも判定だけ。
func TestUserInactiveAccessXStrength(t *testing.T) {
	c := DefaultChecks().UserInactiveAccess
	if len(c.StrongIPReasons) != 0 || c.Anonymous {
		t.Fatalf("既定 (ADR 0014): %+v", c)
	}
	list := "ip_list:\n  reasons:\n    waf_block: {}\n    probe: {}\n    sign_in_failure: {}\n"
	cfg, err := Load(write(t, logsSource(railsRequest+actorStateBlock)+"checks:\n"+inactiveChecks+
		"    suspect_ip_reasons: [waf_block, probe, sign_in_failure]\n    strong_ip_reasons: [waf_block, probe]\n    anonymous: true\n"+list))
	if err != nil {
		t.Fatal(err)
	}
	if u := cfg.Checks.UserInactiveAccess; !u.Anonymous || strings.Join(u.StrongIPReasons, ",") != "waf_block,probe" || !u.StrongIPReason("probe") || u.StrongIPReason("sign_in_failure") {
		t.Fatalf("%+v", u)
	}
	for _, k := range []string{"strong_ip_reasons", "anonymous"} {
		if CollectionParams[k] {
			t.Errorf("%s は判定だけ", k)
		}
	}
	for _, c := range []struct{ name, body, want string }{
		{"suspect_ip_reasons に無い理由", "    suspect_ip_reasons: [sign_in_failure]\n    strong_ip_reasons: [waf_block]\n" + list, "strong_ip_reasons"},
		{"suspect_ip_reasons が空", "    strong_ip_reasons: [probe]\n" + list, "strong_ip_reasons"},
	} {
		_, err := Load(write(t, logsSource(railsRequest+actorStateBlock)+"checks:\n"+inactiveChecks+c.body))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want error containing %q", c.name, err, c.want)
		}
	}
}

// passed_exempt (ADR 0105): 凍結などの状態でもアプリが通す入口を、passed に数えない。
func TestUserInactiveAccessPassedExempt(t *testing.T) {
	if len(DefaultChecks().UserInactiveAccess.PassedExempt) != 0 {
		t.Fatal("passed_exempt の既定は空 (ADR 0014)")
	}
	src := railsRequest + actorStateBlock
	ok := inactiveChecks + "    passed_exempt:\n      - { states: [locked], method: GET, path: /api/app/version }\n      - { states: [locked, withdrawn], method: DELETE, path: '/api/sessions/:id' }\n"
	cfg, err := Load(write(t, logsSource(src)+"checks:\n"+ok))
	if err != nil {
		t.Fatal(err)
	}
	ex := cfg.Checks.UserInactiveAccess.PassedExempt
	if len(ex) != 2 || ex[0].Method != "GET" || ex[0].Path != "/api/app/version" || len(ex[1].States) != 2 {
		t.Fatalf("%+v", ex)
	}
	rule := func(s string) string { return inactiveChecks + "    passed_exempt:\n      - " + s + "\n" }
	for _, c := range []struct{ name, checks, want string }{
		{"states に無い状態", rule("{ states: [frozen], method: GET, path: /v }"), `"frozen" is not in states`},
		{"ignore_states の状態", rule("{ states: [unconfirmed], method: GET, path: /v }"), `"unconfirmed" is not in states`},
		{"states が空", rule("{ method: GET, path: /v }"), "states is required"},
		{"method が空", rule("{ states: [locked], path: /v }"), "method is required"},
		{"method の形", rule("{ states: [locked], method: get, path: /v }"), `method "get"`},
		{"path が / で始まらない", rule("{ states: [locked], method: GET, path: v }"), "must start with /"},
		{"path に問い合わせ", rule("{ states: [locked], method: GET, path: '/v?x=1' }"), "query"},
		{"path に正規表現", rule("{ states: [locked], method: GET, path: '^/v$' }"), "glob"},
		{"path に空白", rule("{ states: [locked], method: GET, path: '/a b' }"), "glob"},
		{"同じ規則", rule("{ states: [locked], method: GET, path: /v }") + "      - { states: [locked], method: GET, path: /v }\n", "twice"},
		{"知らない項目", rule("{ states: [locked], method: GET, path: /v, paths: [/w] }"), "paths"},
	} {
		_, err := Load(write(t, logsSource(src)+"checks:\n"+c.checks))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want error containing %q", c.name, err, c.want)
		}
	}
	many := inactiveChecks + "    passed_exempt:\n"
	for i := 0; i <= MaxPassedExempt; i++ {
		many += "      - { states: [locked], method: GET, path: /v" + strings.Repeat("x", i+1) + " }\n"
	}
	if _, err := Load(write(t, logsSource(src)+"checks:\n"+many)); err == nil || !strings.Contains(err.Error(), "at most") {
		t.Fatalf("多すぎる規則: %v", err)
	}
	// 収集の条件なので overrides では変えられない
	if !CollectionParams["passed_exempt"] {
		t.Fatal("passed_exempt は収集の条件")
	}
}

// 再設定の流れ (flow) と再設定の後の書き込み (after_reset) の設定 (ADR 0107 の 7 節)。パスは架空。
func TestUserInactiveAccessFlow(t *testing.T) {
	if d := DefaultChecks().UserInactiveAccess; d.Flow.Enabled() || !d.Flow.IsZero() || !d.AfterReset.IsZero() {
		t.Fatalf("既定は書かない (ADR 0014): %+v %+v", d.Flow, d.AfterReset)
	}
	src := railsRequest + actorStateBlock
	flow := "    flow:\n      sources: [web]\n" +
		"      request: [{ method: POST, path: /password/reset }]\n" +
		"      link: [{ method: GET, path: /password/reset/edit }]\n" +
		"      update: [{ method: PUT, path: /password/reset }, { method: PATCH, path: /password/reset }]\n" +
		"      window: 15m\n      max_update_attempts: 5\n"
	after := "    after_reset:\n      outbound: [{ method: POST, path: /messages }]\n      email_change: [{ method: PATCH, path: /account/email }]\n" +
		"      link_change: [{ method: DELETE, path: '/account/connections/:id' }]\n"
	cfg, err := Load(write(t, logsSource(src)+"checks:\n"+inactiveChecks+flow+after))
	if err != nil {
		t.Fatal(err)
	}
	u := cfg.Checks.UserInactiveAccess
	if !u.Flow.Enabled() || !u.Flow.Covers("web") || u.Flow.Covers("trail") || u.Flow.WindowDuration() != 15*time.Minute || u.Flow.MaxUpdateAttempts != 5 || len(u.Flow.Update) != 2 {
		t.Fatalf("flow: %+v", u.Flow)
	}
	if k := u.AfterReset.Kinds(); strings.Join(k, ",") != "outbound,email_change,link_change" {
		t.Fatalf("after_reset の種類 (書いたものだけ、決まった順): %v", k)
	}
	for _, k := range []string{"flow", "after_reset"} {
		if !CollectionParams[k] {
			t.Errorf("%s はクエリの形を決める (集計条件)", k)
		}
	}
	step := func(s string) string {
		return strings.Replace(flow, "      link: [{ method: GET, path: /password/reset/edit }]\n", s, 1)
	}
	for _, c := range []struct{ name, checks, want string }{
		{"sources が空", strings.Replace(flow, "[web]", "[]", 1), "flow: sources is required"},
		{"知らないソース", strings.Replace(flow, "[web]", "[nope]", 1), `source "nope" is not defined`},
		{"段が無い", step(""), "flow: link is required"},
		{"window の範囲", strings.Replace(flow, "15m", "2h", 1), "window"},
		{"window が分でない", strings.Replace(flow, "15m", "90s", 1), "window"},
		{"max_update_attempts", strings.Replace(flow, "attempts: 5", "attempts: 0", 1), "max_update_attempts"},
		{"method の形", step("      link: [{ method: get, path: /e }]\n"), `method "get"`},
		{"method が空", step("      link: [{ path: /e }]\n"), "method is required"},
		{"path が / で始まらない", step("      link: [{ method: GET, path: e }]\n"), "must start with /"},
		{"path に問い合わせ", step("      link: [{ method: GET, path: '/e?t=1' }]\n"), "query"},
		{"path に正規表現", step("      link: [{ method: GET, path: '^/e$' }]\n"), "glob"},
		{"同じ入口を 2 つの段に", step("      link: [{ method: POST, path: /password/reset }]\n"), "both request and link"},
		{"after_reset の method", "    after_reset:\n      outbound: [{ method: post, path: /m }]\n", `after_reset: outbound[0]: method "post"`},
		{"after_reset の同じ入口", "    after_reset:\n      outbound: [{ method: POST, path: /m }]\n      email_change: [{ method: POST, path: /m }]\n", "both outbound and email_change"},
		{"after_reset の知らない種類", "    after_reset:\n      deletes: [{ method: POST, path: /m }]\n", "deletes"},
	} {
		_, err := Load(write(t, logsSource(src)+"checks:\n"+inactiveChecks+c.checks))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want error containing %q", c.name, err, c.want)
		}
	}
	// 決定 (ADR 0107 の追記): flow.sources は、アプリの監査の行 (request_lines の request の行。yields: http_user) も受ける。
	// フォームの _method=put で送る更新は、nginx の行では POST に見え、同じパスの申し込みと見分けられない。アプリの行は PUT と出る
	if _, err := Load(write(t, logsSource("    yields: http_user\n"+src)+"checks:\n"+inactiveChecks+flow)); err != nil {
		t.Errorf("request_lines (yields: http_user) のソースを flow に書けない: %v", err)
	}
	wafSrc := "  - id: waf\n    kind: cloudwatch-logs\n    log_group: aws-waf-logs-example\n    format: wafv2\n"
	if _, err := Load(write(t, logsSource(src+wafSrc)+"checks:\n"+inactiveChecks+strings.Replace(flow, "[web]", "[waf]", 1))); err == nil || !strings.Contains(err.Error(), "request_lines") {
		t.Errorf("要求の行でないソース (wafv2) は flow に書けない: %v", err)
	}
	many := "    after_reset:\n      outbound: ["
	for i := 0; i <= MaxAfterResetEndpoints; i++ {
		many += "{ method: POST, path: /m" + strings.Repeat("x", i) + " }, "
	}
	if _, err := Load(write(t, logsSource(src)+"checks:\n"+inactiveChecks+many+"]\n")); err == nil || !strings.Contains(err.Error(), "at most") {
		t.Errorf("入口の数の上限: %v", err)
	}
	row := func(method string, n int) string {
		var l []string
		for i := 0; i < n; i++ {
			l = append(l, "{ method: "+method+", path: /m"+strings.Repeat("x", i)+" }")
		}
		return "[" + strings.Join(l, ", ") + "]\n"
	}
	// 種類ごとの上限 (10) に収まっても、合計の上限 (16) を超えれば断る
	split := "    after_reset:\n      outbound: " + row("POST", MaxResetEndpoints) + "      link_change: " + row("DELETE", MaxAfterResetEndpoints-MaxResetEndpoints+1)
	if _, err := Load(write(t, logsSource(src)+"checks:\n"+inactiveChecks+split)); err == nil || !strings.Contains(err.Error(), "in all") {
		t.Errorf("種類をまたいだ合計の上限: %v", err)
	}
}

// flow.link_window (ADR 0113): 申し込みとリンクを遡って探す窓。update_repeat を数える窓 (window) とは別。
func TestUserInactiveAccessFlowLinkWindow(t *testing.T) {
	src := railsRequest + actorStateBlock
	flow := "    flow:\n      sources: [web]\n" +
		"      request: [{ method: POST, path: /password/reset }]\n" +
		"      link: [{ method: GET, path: /password/reset/edit }]\n" +
		"      update: [{ method: PUT, path: /password/reset }]\n" +
		"      window: 15m\n      max_update_attempts: 5\n"
	load := func(extra string) (ResetFlow, error) {
		cfg, err := Load(write(t, logsSource(src)+"checks:\n"+inactiveChecks+flow+extra))
		if err != nil {
			return ResetFlow{}, err
		}
		return cfg.Checks.UserInactiveAccess.Flow, nil
	}
	// 決定 (ADR 0113 の 2 節): 書かなければ window と同じ (今の動きのまま。互換)
	f, err := load("")
	if err != nil {
		t.Fatal(err)
	}
	if f.LinkWindowDuration() != 15*time.Minute {
		t.Fatalf("link_window を書かなければ window と同じ: %v", f.LinkWindowDuration())
	}
	f, err = load("      link_window: 1h\n")
	if err != nil {
		t.Fatal(err)
	}
	if f.LinkWindowDuration() != time.Hour || f.WindowDuration() != 15*time.Minute {
		t.Fatalf("link_window と window は別: %v %v", f.LinkWindowDuration(), f.WindowDuration())
	}
	if f, err := load("      link_window: 24h\n"); err != nil || f.LinkWindowDuration() != MaxFlowLinkWindow {
		t.Fatalf("上限 (24h) は書ける: %v %v", f.LinkWindowDuration(), err)
	}
	for _, c := range []struct{ name, extra string }{
		{"上限を超える", "      link_window: 25h\n"},
		{"分の単位でない", "      link_window: 90s\n"},
		{"window より短い", "      link_window: 10m\n"},
		{"解釈できない", "      link_window: soon\n"},
	} {
		if _, err := load(c.extra); err == nil || !strings.Contains(err.Error(), "flow: link_window") {
			t.Errorf("%s: got %v, want error containing flow: link_window", c.name, err)
		}
	}
	// link_window だけを書いても flow を書いたことになる (sources が要る)
	if _, err := Load(write(t, logsSource(src)+"checks:\n"+inactiveChecks+"    flow:\n      link_window: 1h\n")); err == nil || !strings.Contains(err.Error(), "flow: sources is required") {
		t.Errorf("link_window だけ: %v", err)
	}
}

// flow.link_elsewhere_window (ADR 0134): 同じまとまりにリンクが無いとき、別のまとまりの申し込み → リンクの対を探す窓。
// 書かなければ見ない (no_link のまま。暗黙の既定を持たない)。1m〜15m の分の単位で、link_window (書かなければ window) を超えない。
func TestUserInactiveAccessFlowLinkElsewhereWindow(t *testing.T) {
	src := railsRequest + actorStateBlock
	flow := "    flow:\n      sources: [web]\n" +
		"      request: [{ method: POST, path: /password/reset }]\n" +
		"      link: [{ method: GET, path: /password/reset/edit }]\n" +
		"      update: [{ method: PUT, path: /password/reset }]\n" +
		"      window: 5m\n      max_update_attempts: 5\n"
	load := func(extra string) (ResetFlow, error) {
		cfg, err := Load(write(t, logsSource(src)+"checks:\n"+inactiveChecks+flow+extra))
		if err != nil {
			return ResetFlow{}, err
		}
		return cfg.Checks.UserInactiveAccess.Flow, nil
	}
	f, err := load("")
	if err != nil {
		t.Fatal(err)
	}
	if f.LinkElsewhereWindowDuration() != 0 {
		t.Fatalf("書かなければ見ない (0): %v", f.LinkElsewhereWindowDuration())
	}
	if f, err := load("      link_elsewhere_window: 5m\n"); err != nil || f.LinkElsewhereWindowDuration() != 5*time.Minute {
		t.Fatalf("5m: %v %v", f.LinkElsewhereWindowDuration(), err)
	}
	if f, err := load("      link_window: 1h\n      link_elsewhere_window: 15m\n"); err != nil || f.LinkElsewhereWindowDuration() != MaxFlowLinkElsewhereWindow {
		t.Fatalf("上限 (15m) は書ける: %v %v", f.LinkElsewhereWindowDuration(), err)
	}
	for _, c := range []struct{ name, extra string }{
		{"上限を超える", "      link_window: 1h\n      link_elsewhere_window: 16m\n"},
		{"link_window を超える", "      link_elsewhere_window: 6m\n"},
		{"0", "      link_elsewhere_window: 0m\n"},
		{"分の単位でない", "      link_elsewhere_window: 90s\n"},
		{"解釈できない", "      link_elsewhere_window: soon\n"},
	} {
		if _, err := load(c.extra); err == nil || !strings.Contains(err.Error(), "flow: link_elsewhere_window") {
			t.Errorf("%s: got %v, want error containing flow: link_elsewhere_window", c.name, err)
		}
	}
	if _, err := Load(write(t, logsSource(src)+"checks:\n"+inactiveChecks+"    flow:\n      link_elsewhere_window: 5m\n")); err == nil || !strings.Contains(err.Error(), "flow: sources is required") {
		t.Errorf("link_elsewhere_window だけ: %v", err)
	}
}

// after_reset.account_update (ADR 0107 の追記): 1 つの入口で名前・メール・パスワードなどをまとめて更新するアプリの、項目を問わない種類。
// アカウントの変更として扱い、種類の並びの最後に足す (既存の順は変えない)。合計の上限にも数える。パスは架空。
func TestUserInactiveAccessAfterResetAccountUpdate(t *testing.T) {
	if got := strings.Join(AfterResetKinds, ","); got != "outbound,email_change,password_change,link_change,account_update,payout_change,account_close" {
		t.Fatalf("AfterResetKinds (既存の順のまま最後に足す): %s", got)
	}
	if got := strings.Join(AccountChangeKinds, ","); got != "email_change,password_change,link_change,account_update,payout_change" {
		t.Fatalf("AccountChangeKinds: %s", got)
	}
	src := railsRequest + actorStateBlock
	after := "    after_reset:\n      outbound: [{ method: POST, path: /messages }]\n" +
		"      account_update: [{ methods: [PUT, PATCH], path: /account, any_extension: true }]\n"
	cfg, err := Load(write(t, logsSource(src)+"checks:\n"+inactiveChecks+after))
	if err != nil {
		t.Fatal(err)
	}
	a := cfg.Checks.UserInactiveAccess.AfterReset
	if k := strings.Join(a.Kinds(), ","); k != "outbound,account_update" {
		t.Fatalf("Kinds: %s", k)
	}
	if k := strings.Join(a.AccountChangeKinds(), ","); k != "account_update" {
		t.Fatalf("AccountChangeKinds(): %s", k)
	}
	if eps := a.Endpoints("account_update"); len(eps) != 1 || len(eps[0].MethodList()) != 2 || !eps[0].AnyExtension {
		t.Fatalf("Endpoints(account_update): %+v", eps)
	}
	// 書かなければ種類に出ない
	if k := strings.Join(DefaultChecks().UserInactiveAccess.AfterReset.Kinds(), ","); k != "" {
		t.Fatalf("既定: %s", k)
	}
	for _, c := range []struct{ name, checks, want string }{
		{"同じ入口を email_change と account_update に", "    after_reset:\n      email_change: [{ method: PUT, path: /account }]\n      account_update: [{ method: PUT, path: /account }]\n", "both email_change and account_update"},
		{"account_update の method", "    after_reset:\n      account_update: [{ method: put, path: /account }]\n", `after_reset: account_update[0]: method "put"`},
		{"account_update も合計の上限に数える", "    after_reset:\n      outbound: [{ method: POST, path: /a }, { method: POST, path: /b }, { method: POST, path: /c }, { method: POST, path: /d }, { method: POST, path: /e }, { method: POST, path: /f }, { method: POST, path: /g }, { method: POST, path: /h }, { method: POST, path: /i }]\n" +
			"      account_update: [{ method: PUT, path: /a }, { method: PUT, path: /b }, { method: PUT, path: /c }, { method: PUT, path: /d }, { method: PUT, path: /e }, { method: PUT, path: /f }, { method: PUT, path: /g }, { method: PUT, path: /h }]\n", "in all"},
	} {
		_, err := Load(write(t, logsSource(src)+"checks:\n"+inactiveChecks+c.checks))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want error containing %q", c.name, err, c.want)
		}
	}
	ok := "    after_reset:\n      outbound: [{ method: POST, path: /a }, { method: POST, path: /b }, { method: POST, path: /c }, { method: POST, path: /d }, { method: POST, path: /e }]\n" +
		"      account_update: [{ method: PUT, path: /a }, { method: PUT, path: /b }, { method: PUT, path: /c }, { method: PUT, path: /d }, { method: PUT, path: /e }]\n"
	if _, err := Load(write(t, logsSource(src)+"checks:\n"+inactiveChecks+ok)); err != nil {
		t.Errorf("合計 10 は通る: %v", err)
	}
}
