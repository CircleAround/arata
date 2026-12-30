package config

import (
	"fmt"
	"strings"
	"testing"
)

// 決めた利用者を時ごとに見張る (user_watch。ADR 0144)。値はすべて架空。users が空なら判定しない (ADR 0014)。

const (
	watchBase  = "  user_inactive_access: { sources: [app], states: [withdrawn] }\n"
	watchAfter = "  user_inactive_access: { sources: [app], states: [withdrawn], after_reset: { outbound: [message] } }\n"
	// watchDefs は watchAfter が引く口の定義 (ADR 0153)
	watchDefs = "  message: [{ methods: [POST], paths: [/messages] }]\n"
	watchRest = "    severity: high\n    countries: [JP]\n    foreign_severity: medium\n"
)

func TestUserWatch(t *testing.T) {
	d := DefaultChecks().UserWatch
	if d.Enabled() || len(d.IDs()) != 0 || d.Severity != "" || d.ForeignSeverity != "" || len(d.Countries) != 0 {
		t.Fatalf("既定: %+v", d)
	}
	src := loginSources(loginUserRegex)
	cfg, err := Load(write(t, eps(watchDefs)+src+watchAfter+"  user_watch:\n    users:\n      - { user: 'admin:1001', max_requests: 2000, max_writes: 0 }\n      - { user: 'staff:1001', max_requests: 1 }\n      - { user: 'admin:a-B_2', max_requests: 5, max_writes: 30 }\n"+watchRest))
	if err != nil {
		t.Fatal(err)
	}
	u := cfg.Checks.UserWatch
	// 0 (1 件でも知らせる) と、書かない (数えるだけ) を分ける。同じ ID の別の種類は、印の ID では 1 つ
	if !u.Enabled() || u.Users[0].MaxWrites == nil || *u.Users[0].MaxWrites != 0 || u.Users[1].MaxWrites != nil || *u.Users[2].MaxWrites != 30 || fmt.Sprint(u.IDs()) != "[1001 a-B_2]" {
		t.Fatalf("%+v %v", u, u.IDs())
	}
	if fmt.Sprint(cfg.UserWatchSources()) != "[app]" || !cfg.Checks.UserWatchCountsWrites("app") || cfg.Checks.UserWatchCountsWrites("waf") {
		t.Fatalf("%v", cfg.UserWatchSources())
	}

	one := func(s string) string { return "  user_watch:\n    users: [{ " + s + " }]\n" }
	good := one("user: 'admin:1001', max_requests: 10")
	var many, countries []string
	for i := 0; i <= MaxUserWatchUsers; i++ {
		many = append(many, fmt.Sprintf("{ user: 'admin:%d', max_requests: 10 }", i))
	}
	for i := 0; i <= MaxUserWatchCountries; i++ {
		countries = append(countries, string(rune('A'+i/26))+string(rune('A'+i%26)))
	}
	noState := loginSources(strings.Replace(loginUserRegex, "(?: state=(?P<user_state>[a-z_]+))?", "", 1))
	for _, x := range []struct{ name, src, checks, want string }{
		{"種類が無い", src, watchBase + one("user: '1001', max_requests: 10") + watchRest, "user"},
		{"利用者が無い", src, watchBase + one("max_requests: 10") + watchRest, "user"},
		{"種類の大文字", src, watchBase + one("user: 'Admin:1001', max_requests: 10") + watchRest, "user"},
		{"ID に正規表現の文字", src, watchBase + one("user: 'admin:1.*', max_requests: 10") + watchRest, "user"},
		{"ID に key の区切り", src, watchBase + one("user: 'admin:1|2', max_requests: 10") + watchRest, "user"},
		{"ID に /", src, watchBase + one("user: 'admin:1/2', max_requests: 10") + watchRest, "user"},
		{"ID の後の改行", src, watchBase + one(`user: "admin:1\n", max_requests: 10`) + watchRest, "user"},
		{"メールアドレス", src, watchBase + one("user: 'admin:a@example.com', max_requests: 10") + watchRest, "user"},
		{"ID の長さ", src, watchBase + one("user: 'admin:"+strings.Repeat("a", 65)+"', max_requests: 10") + watchRest, "user"},
		{"重なり", src, watchBase + "  user_watch:\n    users: [{ user: 'admin:1', max_requests: 10 }, { user: 'admin:1', max_requests: 20 }]\n" + watchRest, "users[1]"},
		{"数の上限", src, watchBase + "  user_watch:\n    users: [" + strings.Join(many, ", ") + "]\n" + watchRest, "users"},
		{"要求の閾値は必須", src, watchBase + one("user: 'admin:1001'") + watchRest, "max_requests"},
		{"要求の閾値が負", src, watchBase + one("user: 'admin:1001', max_requests: -1") + watchRest, "max_requests"},
		{"書き込みの閾値が負", src, watchAfter + one("user: 'admin:1001', max_requests: 10, max_writes: -1") + watchRest, "max_writes"},
		{"書き込みを数えない設定", src, watchBase + one("user: 'admin:1001', max_requests: 10, max_writes: 5") + watchRest, "after_reset"},
		{"重大度は必須", src, watchBase + good + "    countries: [JP]\n    foreign_severity: high\n", "severity"},
		{"重大度の値", src, watchBase + good + "    severity: critical\n    countries: [JP]\n    foreign_severity: high\n", "severity"},
		{"国外の重大度は必須", src, watchBase + good + "    severity: high\n    countries: [JP]\n", "foreign_severity"},
		{"国外の重大度の値", src, watchBase + good + "    severity: high\n    countries: [JP]\n    foreign_severity: low\n", "foreign_severity"},
		{"国は必須", src, watchBase + good + "    severity: high\n    foreign_severity: high\n", "countries"},
		{"国の小文字", src, watchBase + good + "    severity: high\n    countries: [jp]\n    foreign_severity: high\n", "countries"},
		{"国の名前", src, watchBase + good + "    severity: high\n    countries: [Japan]\n    foreign_severity: high\n", "countries"},
		{"国の重なり", src, watchBase + good + "    severity: high\n    countries: [JP, JP]\n    foreign_severity: high\n", "countries"},
		{"国の数の上限", src, watchBase + good + "    severity: high\n    countries: ['" + strings.Join(countries, "', '") + "']\n    foreign_severity: high\n", "countries"},
		{"users が空でも値は確かめる", src, watchBase + "  user_watch: { severity: low }\n", "severity"},
		{"A を流すソースが無い", src, good + watchRest, "user_inactive_access.sources"},
		{"signup の行だけで A を流す設定", src, "  signup_burst: { sources: [] }\n" + good + watchRest, "user_inactive_access.sources"},
		{"state を取り出さないソース", noState, "  trap_hit: { sources: [app] }\n" + good + watchRest, ""},
	} {
		defs := ""
		if strings.Contains(x.checks, watchAfter) {
			defs = watchDefs
		}
		_, err := Load(write(t, eps(defs)+x.src+x.checks))
		if err == nil || !strings.Contains(err.Error(), x.want) || x.want != "" && !strings.Contains(err.Error(), "user_watch") {
			t.Errorf("%s: got %v, want error containing %q", x.name, err, x.want)
		}
	}

}

// 見張る利用者の操作を WAF のログの入口の数と結ぶ (user_watch.waf_actions。ADR 0146)。値とパスはすべて架空。
const watchWAF = "  signup_waf: { sources: [waf], endpoints: [signup] }\n"

func TestUserWatchWAFActions(t *testing.T) {
	src := loginSources(loginUserRegex)
	actions := "    waf_actions: [{ use: deletes, max_total: 0 }, exports]\n"
	actionDefs := signupDef + "  deletes: [{ methods: [POST, DELETE], paths: ['/admin/members/:id/close'], any_extension: true }]\n" +
		"  exports: [{ methods: [GET], paths: [/admin/members/export] }]\n"
	user := func(s string) string { return "    users: [{ user: 'admin:1001', max_requests: 10" + s + " }]\n" }
	cfg, err := Load(write(t, eps(actionDefs)+src+watchWAF+watchBase+"  user_watch:\n"+user(", max_actions: { deletes: 3, exports: 0 }")+actions+watchRest))
	if err != nil {
		t.Fatal(err)
	}
	u := cfg.Checks.UserWatch
	if len(u.WAFActions) != 2 || u.WAFActions[0].MaxTotal == nil || *u.WAFActions[0].MaxTotal != 0 || u.WAFActions[1].MaxTotal != nil ||
		*u.Users[0].MaxActions["deletes"] != 3 || *u.Users[0].MaxActions["exports"] != 0 || !u.CountsWAF() {
		t.Fatalf("%+v", u)
	}
	if DefaultChecks().UserWatch.CountsWAF() {
		t.Fatal("既定で数える")
	}
	// max_actions を書かない種類は数えるだけ
	if _, err := Load(write(t, eps(actionDefs)+src+watchWAF+watchBase+"  user_watch:\n"+user("")+actions+watchRest)); err != nil {
		t.Fatal(err)
	}

	// 口の定義: def は口 1 つ、ok は種類 deletes の口 (POST /a)
	def := func(name, s string) string { return "  " + name + ": [{ " + s + " }]\n" }
	ok := def("deletes", "methods: [POST], paths: [/a]")
	var manyDefs, many []string
	for i := 0; i <= MaxUserWatchWAFActions; i++ {
		manyDefs = append(manyDefs, def(fmt.Sprintf("a%c", 'a'+i), fmt.Sprintf("methods: [POST], paths: [/a/%d]", i)))
		many = append(many, fmt.Sprintf("a%c", 'a'+i))
	}
	one := func(s string) string { return "    waf_actions: [" + s + "]\n" }
	head := watchWAF + watchBase + "  user_watch:\n"
	// in は誤りの文に出る場所 (空なら user_watch)。口の定義の誤りは endpoints:、行の書き方の誤りは行の番号だけが出る
	for _, x := range []struct{ name, defs, checks, want, in string }{
		{"signup_waf が無い", ok, watchBase + "  user_watch:\n" + user("") + one("deletes") + watchRest, "signup_waf.sources", ""},
		{"利用者が無い", signupDef + ok, head + one("deletes") + watchRest, "users", ""},
		{"名前が無い", signupDef + ok, head + user("") + one("{ max_total: 1 }") + watchRest, "use is required", "line "},
		{"名前の大文字", signupDef + def("Deletes", "methods: [POST], paths: [/a]"), head + user("") + one("Deletes") + watchRest, "name", ""},
		{"名前に使えない文字 (-)", signupDef + def("a-b", "methods: [POST], paths: [/a]"), head + user("") + one("a-b") + watchRest, "name", ""},
		{"名前に key の区切り", signupDef + def("'a|b'", "methods: [POST], paths: [/a]"), head + user("") + one("'a|b'") + watchRest, "name", "endpoints:"},
		{"名前の長さ", signupDef + def(strings.Repeat("a", 33), "methods: [POST], paths: [/a]"), head + user("") + one(strings.Repeat("a", 33)) + watchRest, "name", ""},
		{"名前の重なり", signupDef + ok, head + user("") + one("deletes, deletes") + watchRest, `"deletes" is already listed`, ""},
		{"入口が無い", signupDef + def("deletes", "methods: [POST]"), head + user("") + one("deletes") + watchRest, "paths is required", "endpoints:"},
		{"入口の重なり", signupDef + ok + def("other", "methods: [GET, POST], paths: [/a]"), head + user("") + one("deletes, other") + watchRest, "both define POST /a", "endpoints:"},
		{"入口の形", signupDef + def("deletes", "methods: [post], paths: [/a]"), head + user("") + one("deletes") + watchRest, "upper-case", "endpoints:"},
		{"メソッドを書かない口", signupDef + def("deletes", "paths: [/a]"), head + user("") + one("deletes") + watchRest, "methods is required", ""},
		{"user_in_path は書けない", signupDef + def("deletes", "methods: [POST], paths: ['/a/:id']"), head + user("") + one("{ use: deletes, user_in_path: true }") + watchRest, "user_in_path", "line "},
		{"全体の閾値が負", signupDef + ok, head + user("") + one("{ use: deletes, max_total: -1 }") + watchRest, "max_total", ""},
		{"種類の数の上限", signupDef + strings.Join(manyDefs, ""), head + user("") + one(strings.Join(many, ", ")) + watchRest, "waf_actions", ""},
		{"知らない種類の閾値", signupDef + ok, head + user(", max_actions: { delete: 1 }") + one("deletes") + watchRest, "delete", ""},
		{"種類が無いのに閾値", signupDef, head + user(", max_actions: { deletes: 1 }") + watchRest, "deletes", ""},
		{"操作の閾値が空", signupDef + ok, head + user(", max_actions: { deletes: null }") + one("deletes") + watchRest, "max_actions", ""},
		{"操作の閾値が負", signupDef + ok, head + user(", max_actions: { deletes: -1 }") + one("deletes") + watchRest, "max_actions", ""},
	} {
		in := x.in
		if in == "" {
			in = "user_watch"
		}
		_, err := Load(write(t, eps(x.defs)+src+x.checks))
		if err == nil || !strings.Contains(err.Error(), x.want) || !strings.Contains(err.Error(), in) {
			t.Errorf("%s: got %v, want error containing %q (%s)", x.name, err, x.want, in)
		}
	}
}
