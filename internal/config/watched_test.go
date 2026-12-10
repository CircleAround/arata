package config

import (
	"slices"
	"strings"
	"testing"
)

// 見張る入口 (after_reset と flow.update) の、複数のメソッドと拡張子 (ADR 0124)。値はすべて架空。

const watchedFlow = "    flow:\n      sources: [web]\n" +
	"      request: [{ method: POST, path: /password }]\n" +
	"      link: [{ method: GET, path: /password/edit }]\n" +
	"      update: [{ methods: [PUT, PATCH], path: /password, any_extension: true }]\n" +
	"      window: 15m\n      max_update_attempts: 5\n"

func TestWatchedEndpoints(t *testing.T) {
	src := railsRequest + actorStateBlock
	load := func(src, checks string) (UserInactiveAccess, error) {
		cfg, err := Load(write(t, logsSource(src)+"checks:\n"+inactiveChecks+checks))
		if err != nil {
			return UserInactiveAccess{}, err
		}
		return cfg.Checks.UserInactiveAccess, nil
	}
	after := func(s string) string { return "    after_reset:\n" + s }
	email := func(s string) string { return after("      email_change: [" + s + "]\n") }

	u, err := load(src, watchedFlow+after("      email_change: [{ methods: [PUT, PATCH], path: /account, any_extension: true }]\n      link_change: [{ method: DELETE, path: '/account/links/:id' }]\n"))
	if err != nil {
		t.Fatal(err)
	}
	e := u.AfterReset.EmailChange[0]
	if got := e.MethodList(); !slices.Equal(got, []string{"PATCH", "PUT"}) || !slices.Equal(e.Methods, []string{"PUT", "PATCH"}) || !e.AnyExtension {
		t.Fatalf("methods は並べ替えて使い、書いた値は変えない: %v %+v", got, e)
	}
	if got := u.AfterReset.LinkChange[0].MethodList(); !slices.Equal(got, []string{"DELETE"}) || u.AfterReset.LinkChange[0].AnyExtension {
		t.Fatalf("今の書き方: %v", got)
	}

	// 上限は行で数える (メソッドの数では増えない)
	var rows []string
	for i := 0; i < MaxAfterResetEndpoints; i++ {
		rows = append(rows, "{ methods: [PUT, PATCH, POST], path: /m"+strings.Repeat("x", i)+" }")
	}
	if _, err := load(src, email(strings.Join(rows, ", "))); err != nil {
		t.Errorf("上限の行: %v", err)
	}
	if _, err := load(src, email(strings.Join(append(rows, "{ method: PUT, path: /n }"), ", "))); err == nil || !strings.Contains(err.Error(), "at most") {
		t.Errorf("上限を超えた行: %v", err)
	}

	rejected := func(p string) string { return src + "      rejected_paths: ['" + p + "']\n" }
	flow := func(old, new string) string { return strings.Replace(watchedFlow, old, new, 1) }
	for _, c := range []struct{ name, src, checks, want string }{
		{"method と methods の両方", src, email("{ method: PUT, methods: [PATCH], path: /a }"), "not both"},
		{"method と空の methods", src, email("{ method: PUT, methods: [], path: /a }"), "not both"},
		{"どちらも無い", src, email("{ path: /a }"), "method is required"},
		{"空の methods", src, email("{ methods: [], path: /a }"), "method is required"},
		{"methods の重複", src, email("{ methods: [PUT, PUT], path: /a }"), `"PUT" is listed twice`},
		{"methods の形", src, email("{ methods: [PUT, patch], path: /a }"), `method "patch"`},
		{"methods の空の値", src, email("{ methods: [''], path: /a }"), `method ""`},
		{"methods が多い", src, email("{ methods: [A, B, C, D, E, F], path: /a }"), "at most 5"},
		{"any_extension と *", src, email("{ method: PUT, path: '/a/*', any_extension: true }"), "any_extension"},
		{"any_extension と **", src, email("{ method: PUT, path: '/a/**', any_extension: true }"), "any_extension"},
		{"any_extension と途中までの *", src, email("{ method: PUT, path: '/a/b*', any_extension: true }"), "any_extension"},
		{"any_extension と末尾の /", src, email("{ method: PUT, path: /a/, any_extension: true }"), "any_extension"},
		{"any_extension と根", src, email("{ method: PUT, path: /, any_extension: true }"), "any_extension"},
		// 広げると重さが下がる側には書けない
		{"flow.request の methods", src, flow("{ method: POST, path: /password }", "{ methods: [POST], path: /password }"), "flow: request[0]: methods"},
		{"flow.request の any_extension", src, flow("{ method: POST, path: /password }", "{ method: POST, path: /password, any_extension: true }"), "flow: request[0]: any_extension"},
		{"flow.link の methods", src, flow("{ method: GET, path: /password/edit }", "{ methods: [GET, HEAD], path: /password/edit }"), "flow: link[0]: methods"},
		{"flow.link の any_extension", src, flow("{ method: GET, path: /password/edit }", "{ method: GET, path: /password/edit, any_extension: true }"), "flow: link[0]: any_extension"},
		{"passed_exempt の methods", src, "    passed_exempt: [{ states: [locked], methods: [GET], path: /v }]\n", "methods"},
		{"passed_exempt の any_extension", src, "    passed_exempt: [{ states: [locked], method: GET, path: /v, any_extension: true }]\n", "any_extension"},
		// 同じ入口を 2 か所に書けない (メソッドごと・拡張子を落とした形)
		{"メソッドの一部が同じ", src, email("{ methods: [PUT, PATCH], path: /a }, { method: PATCH, path: /a }"), "PATCH /a is listed twice"},
		{"別の種類に", src, after("      email_change: [{ methods: [PUT, PATCH], path: /a }]\n      password_change: [{ methods: [POST, PUT], path: /a }]\n"), "PUT /a is in both email_change and password_change"},
		{"any_extension の有無だけ違う", src, email("{ method: PUT, path: /a, any_extension: true }, { method: PUT, path: /a }"), "PUT /a is listed twice"},
		{"拡張子の付いた同じ入口", src, email("{ method: PUT, path: /a, any_extension: true }, { method: PUT, path: /a.json }"), "any_extension"},
		{"拡張子の付いた同じ入口 (逆の順)", src, after("      email_change: [{ method: PUT, path: /a.json }]\n      link_change: [{ methods: [PATCH, PUT], path: /a, any_extension: true }]\n"), "any_extension"},
		{"拡張子が *", src, email("{ method: PUT, path: /a, any_extension: true }, { method: PUT, path: '/a.*' }"), "any_extension"},
		{"flow の申し込みと更新", src, flow("{ method: POST, path: /password }", "{ method: PUT, path: /password.json }"), "any_extension"},
		// 弾いたパスとの重なり
		{"弾いたパスに拡張子", rejected("/a.json"), email("{ method: PUT, path: /a, any_extension: true }"), "rejected_paths"},
		{"弾いたパスの ID に拡張子", rejected("/items/12.json"), email("{ method: PUT, path: '/items/:id', any_extension: true }"), "rejected_paths"},
		{"弾いたパスと同じ", rejected("/a"), email("{ methods: [PUT, PATCH], path: /a }"), "PATCH|PUT /a"},
	} {
		if _, err := load(c.src, c.checks); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want error containing %q", c.name, err, c.want)
		}
	}
	// 書ける (今通る設定は通り続ける。当たらない物どうしは止めない)
	for _, c := range []struct{ name, src, checks string }{
		{"拡張子を落とさない行の .json は別の入口", src, email("{ method: PUT, path: /a }, { method: PUT, path: /a.json }")},
		{"メソッドが違う", src, email("{ methods: [PUT, PATCH], path: /a, any_extension: true }, { method: POST, path: /a.json }")},
		{"名前の続き", src, email("{ method: PUT, path: /a, any_extension: true }, { method: PUT, path: /ab.json }")},
		{"点が 2 つ", src, email("{ method: PUT, path: /a, any_extension: true }, { method: PUT, path: /a.b.json }")},
		{"弾いたパスの .json と、拡張子を落とさない行", rejected("/a.json"), email("{ method: PUT, path: /a }")},
		{"弾いたパスの点が 2 つ", rejected("/a.b.json"), email("{ method: PUT, path: /a, any_extension: true }")},
		{"弾いたパスの拡張子だけの区間", rejected("/a/.json"), email("{ method: PUT, path: /a, any_extension: true }")},
		{"弾いたパスの ID でない区間", rejected("/items/search.json"), email("{ method: PUT, path: '/items/:id', any_extension: true }")},
		{"any_extension: false", src, flow("{ method: POST, path: /password }", "{ method: POST, path: /password, any_extension: false }")},
	} {
		if _, err := load(c.src, c.checks); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}
