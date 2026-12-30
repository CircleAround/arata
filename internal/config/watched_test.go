package config

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// 見張る入口 (after_reset と flow.update) の、複数のメソッドと拡張子 (ADR 0124)。値はすべて架空。

const watchedFlow = "    flow:\n      sources: [web]\n      request: [pw_request]\n      link: [pw_link]\n      update: [pw_update]\n" +
	"      window: 15m\n      max_update_attempts: 5\n"

// watchedFlowDefs は watchedFlow が引く口の定義 (ADR 0153)。
const watchedFlowDefs = "  pw_request: [{ methods: [POST], paths: [/password] }]\n" +
	"  pw_link: [{ methods: [GET], paths: [/password/edit] }]\n" +
	"  pw_update: [{ methods: [PUT, PATCH], paths: [/password], any_extension: true }]\n"

// watched は、口の定義 (endpoints: の中身) と、user_inactive_access に足す設定の組。
type watched struct{ defs, checks string }

func TestWatchedEndpoints(t *testing.T) {
	src := railsRequest + actorStateBlock
	load := func(src string, w watched) (UserInactiveAccess, error) {
		cfg, err := Load(write(t, eps(w.defs)+logsSource(src)+"checks:\n"+inactiveChecks+w.checks))
		if err != nil {
			return UserInactiveAccess{}, err
		}
		return cfg.Checks.UserInactiveAccess, nil
	}
	// defs は、口 e0, e1, … の定義 (1 つの口に 1 行) と、その名前の並び
	defs := func(entries ...string) (string, string) {
		var d strings.Builder
		var names []string
		for i, e := range entries {
			names = append(names, fmt.Sprintf("e%d", i))
			fmt.Fprintf(&d, "  e%d: [%s]\n", i, e)
		}
		return d.String(), strings.Join(names, ", ")
	}
	// email は、口を email_change に並べた設定。kinds は、口を 1 つずつ別の種類に書いた設定
	email := func(entries ...string) watched {
		d, names := defs(entries...)
		return watched{d, "    after_reset:\n      email_change: [" + names + "]\n"}
	}
	kinds := func(kind0, entry0, kind1, entry1 string) watched {
		d, _ := defs(entry0, entry1)
		return watched{d, "    after_reset:\n      " + kind0 + ": [e0]\n      " + kind1 + ": [e1]\n"}
	}
	// flow は、再設定の流れの口の定義を書き換えた設定
	flow := func(old, new string) watched {
		if !strings.Contains(watchedFlowDefs, old) {
			t.Fatalf("置き換える定義が無い: %q", old)
		}
		return watched{strings.Replace(watchedFlowDefs, old, new, 1), watchedFlow}
	}

	u, err := load(src, watched{watchedFlowDefs + "  account: [{ methods: [PUT, PATCH], paths: [/account], any_extension: true }]\n  link_delete: [{ methods: [DELETE], paths: ['/account/links/:id'] }]\n",
		watchedFlow + "    after_reset:\n      email_change: [account]\n      link_change: [link_delete]\n"})
	if err != nil {
		t.Fatal(err)
	}
	e := u.AfterReset.EmailChange[0]
	if got := e.MethodList(); !slices.Equal(got, []string{"PATCH", "PUT"}) || !slices.Equal(e.Methods, []string{"PUT", "PATCH"}) || !e.AnyExtension {
		t.Fatalf("methods は並べ替えて使い、書いた値は変えない: %v %+v", got, e)
	}
	if got := u.AfterReset.LinkChange[0].MethodList(); !slices.Equal(got, []string{"DELETE"}) || u.AfterReset.LinkChange[0].AnyExtension {
		t.Fatalf("メソッド 1 つの口: %v", got)
	}

	// 上限は入口 (メソッドの組とパス) で数える (メソッドの数では増えない)
	var rows []string
	for i := 0; i < MaxResetEndpoints; i++ {
		rows = append(rows, "{ methods: [PUT, PATCH, POST], paths: [/m"+strings.Repeat("x", i)+"] }")
	}
	if _, err := load(src, email(rows...)); err != nil {
		t.Errorf("上限の行: %v", err)
	}
	if _, err := load(src, email(append(rows, "{ methods: [PUT], paths: [/n] }")...)); err == nil || !strings.Contains(err.Error(), "at most") {
		t.Errorf("上限を超えた行: %v", err)
	}

	rejected := func(p string) string { return src + "      rejected_paths: ['" + p + "']\n" }
	exemptV := func(v string) watched {
		return watched{"  v: [" + v + "]\n", "    passed_exempt: [{ use: v, states: [locked] }]\n"}
	}
	same := watched{"  a: [{ methods: [PUT, PATCH], paths: [/a] }]\n", "    after_reset:\n      email_change: [a]\n      password_change: [a]\n"}
	for _, c := range []struct {
		name, src string
		w         watched
		want      string
	}{
		{"メソッドが無い", src, email("{ paths: [/a] }"), "methods is required"},
		{"空の methods", src, email("{ methods: [], paths: [/a] }"), "methods is required"},
		{"methods の重複", src, email("{ methods: [PUT, PUT], paths: [/a] }"), `"PUT" is listed twice`},
		{"methods の形", src, email("{ methods: [PUT, patch], paths: [/a] }"), `"patch" must be an upper-case`},
		{"methods の空の値", src, email("{ methods: [''], paths: [/a] }"), `"" must be an upper-case`},
		{"methods が多い", src, email("{ methods: [A, B, C, D, E, F], paths: [/a] }"), "at most 5"},
		{"any_extension と *", src, email("{ methods: [PUT], paths: ['/a/*'], any_extension: true }"), "any_extension"},
		{"any_extension と **", src, email("{ methods: [PUT], paths: ['/a/**'], any_extension: true }"), "any_extension"},
		{"any_extension と途中までの *", src, email("{ methods: [PUT], paths: ['/a/b*'], any_extension: true }"), "any_extension"},
		{"any_extension と末尾の /", src, email("{ methods: [PUT], paths: [/a/], any_extension: true }"), "any_extension"},
		{"any_extension と根", src, email("{ methods: [PUT], paths: [/], any_extension: true }"), "any_extension"},
		// 広げると重さが下がる側には、拡張子を落とす口を書けない
		{"flow.request の any_extension", src, flow("paths: [/password] }]", "paths: [/password], any_extension: true }]"), "flow: request[0]: any_extension"},
		{"flow.link の any_extension", src, flow("paths: [/password/edit] }]", "paths: [/password/edit], any_extension: true }]"), "flow: link[0]: any_extension"},
		{"passed_exempt の any_extension", src, exemptV("{ methods: [GET], paths: [/v], any_extension: true }"), "any_extension"},
		// 同じ入口を 2 か所に書けない (メソッドごと・拡張子を落とした形)。口の定義の段で止まる
		{"メソッドの一部が同じ", src, email("{ methods: [PUT, PATCH], paths: [/a] }", "{ methods: [PATCH], paths: [/a] }"), "both define PATCH /a"},
		{"別の種類に (別の口)", src, kinds("email_change", "{ methods: [PUT, PATCH], paths: [/a] }", "password_change", "{ methods: [POST, PUT], paths: [/a] }"), "both define PUT /a"},
		{"別の種類に (同じ口)", src, same, "/a is in both email_change and password_change"},
		{"any_extension の有無だけ違う", src, email("{ methods: [PUT], paths: [/a], any_extension: true }", "{ methods: [PUT], paths: [/a] }"), "both define PUT /a"},
		{"拡張子の付いた同じ入口", src, email("{ methods: [PUT], paths: [/a], any_extension: true }", "{ methods: [PUT], paths: [/a.json] }"), "both define PUT /a.json"},
		{"拡張子の付いた同じ入口 (逆の順)", src, kinds("email_change", "{ methods: [PUT], paths: [/a.json] }", "link_change", "{ methods: [PATCH, PUT], paths: [/a], any_extension: true }"), "both define PUT /a"},
		{"拡張子が *", src, email("{ methods: [PUT], paths: [/a], any_extension: true }", "{ methods: [PUT], paths: ['/a.*'] }"), "both define PUT /a.*"},
		{"flow の申し込みと更新", src, flow("[{ methods: [POST], paths: [/password] }]", "[{ methods: [PUT], paths: [/password.json] }]"), "both define PUT /password"},
		// 弾いたパスとの重なり
		{"弾いたパスに拡張子", rejected("/a.json"), email("{ methods: [PUT], paths: [/a], any_extension: true }"), "rejected_paths"},
		{"弾いたパスの ID に拡張子", rejected("/items/12.json"), email("{ methods: [PUT], paths: ['/items/:id'], any_extension: true }"), "rejected_paths"},
		{"弾いたパスと同じ", rejected("/a"), email("{ methods: [PUT, PATCH], paths: [/a] }"), "PATCH|PUT /a"},
	} {
		if _, err := load(c.src, c.w); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want error containing %q", c.name, err, c.want)
		}
	}
	// 書ける (今通る設定は通り続ける。当たらない物どうしは止めない)
	for _, c := range []struct {
		name, src string
		w         watched
	}{
		{"拡張子を落とさない行の .json は別の入口", src, email("{ methods: [PUT], paths: [/a] }", "{ methods: [PUT], paths: [/a.json] }")},
		{"メソッドが違う", src, email("{ methods: [PUT, PATCH], paths: [/a], any_extension: true }", "{ methods: [POST], paths: [/a.json] }")},
		{"名前の続き", src, email("{ methods: [PUT], paths: [/a], any_extension: true }", "{ methods: [PUT], paths: [/ab.json] }")},
		{"点が 2 つ", src, email("{ methods: [PUT], paths: [/a], any_extension: true }", "{ methods: [PUT], paths: [/a.b.json] }")},
		{"弾いたパスの .json と、拡張子を落とさない行", rejected("/a.json"), email("{ methods: [PUT], paths: [/a] }")},
		{"弾いたパスの点が 2 つ", rejected("/a.b.json"), email("{ methods: [PUT], paths: [/a], any_extension: true }")},
		{"弾いたパスの拡張子だけの区間", rejected("/a/.json"), email("{ methods: [PUT], paths: [/a], any_extension: true }")},
		{"弾いたパスの ID でない区間", rejected("/items/search.json"), email("{ methods: [PUT], paths: ['/items/:id'], any_extension: true }")},
		{"any_extension: false", src, flow("[{ methods: [POST], paths: [/password] }]", "[{ methods: [POST], paths: [/password], any_extension: false }]")},
		// 申し込みとリンクの段は、メソッドごとに 1 つの入口に開く (メソッドを 2 つ持つ口も書ける)
		{"flow.link のメソッドが 2 つ", src, flow("[{ methods: [GET], paths: [/password/edit] }]", "[{ methods: [GET, HEAD], paths: [/password/edit] }]")},
	} {
		if _, err := load(c.src, c.w); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}
