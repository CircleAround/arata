package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// FuzzEndpointRows は、利用者が書く口の定義・束・検査の行 (ADR 0153) を、設定として読む。
//
// 守る規則 (読めた設定について):
//   - 行が指す口は、どれも定義がある
//   - 1 つの口は、1 つの場所で 1 行にしか入らない (上の行で使った口は、下の束から除く)
//   - どの行にも、当てる口が 1 つ以上ある
//   - 定義した口と束は、どれかの行が使っている
//   - write_repeat の内部の形 (パスごとの上書き) は、行の順のまま (上の行のパスが先)
func FuzzEndpointRows(f *testing.F) {
	f.Add("login: [{methods: [POST], paths: [/sign_in]}]\n  reset_web: [{methods: [POST], paths: [/password]}]\n  reset_app: [{methods: [POST], paths: [/api/app/password]}]",
		"reset: [reset_web, reset_app]", "[login, {use: reset_app, min_count: 50}, reset]")
	f.Add("a: [{paths: ['/a/**']}]\n  b: [{methods: [PUT, PATCH], front_methods: [POST], paths: ['/a/:id'], any_extension: true}]", "g: [a, b]", "[{use: [b, a], exclude: true}]")
	f.Add("all: [{methods: [POST, PUT, PATCH, DELETE], paths: ['/**']}]\n  x: [{methods: [POST], paths: ['/x*']}]", "{}", "[x, {use: all, min_subjects: 3}]")
	f.Add("a: [{paths: [/a]}]", "g: [g]", "[g, a, a]")
	f.Add("a: [{paths: [/a]}, {methods: [GET], paths: [/a]}]", "a: [a]", "[{use: a, bogus: 1}]")
	f.Fuzz(func(t *testing.T, defs, groups, rows string) {
		if len(defs)+len(groups)+len(rows) > 4000 {
			return
		}
		body := "name: acme\nstore: dir:///var/lib/arata/acme\naudit_account: none\nsources:\n  - id: trail\n    kind: cloudtrail-lookup\nprofiles:\n  daily:\n    window: 24h\n    checks: [default-daily]\n" +
			"endpoints:\n  " + defs + "\nendpoint_groups:\n  " + groups + "\nchecks:\n  write_repeat:\n    endpoints: " + rows + "\n"
		path := filepath.Join(t.TempDir(), "arata.yaml")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(path)
		if err != nil {
			return
		}
		used := map[string]bool{}
		for _, set := range c.endpointRows {
			seen := map[string]bool{}
			for _, tg := range set.targets {
				if len(tg.Members) == 0 || len(tg.Defs) == 0 {
					t.Fatalf("%s: 行 %q に当てる口が無い", set.where, tg.Name)
				}
				used[tg.Name] = true
				for _, m := range tg.Members {
					if _, ok := c.Endpoints[m]; !ok {
						t.Fatalf("%s: 行 %q が、定義の無い口 %q を指す", set.where, tg.Name, m)
					}
					if seen[m] {
						t.Fatalf("%s: 口 %q が 2 行に入った", set.where, m)
					}
					seen[m], used[m] = true, true
				}
				if tg.Group != (c.EndpointGroups[tg.Name] != nil) {
					t.Fatalf("%s: %q の束の印が違う", set.where, tg.Name)
				}
			}
		}
		for name := range c.Endpoints {
			if !used[name] {
				t.Fatalf("使われない口 %q が通った", name)
			}
		}
		for name := range c.EndpointGroups {
			if !used[name] {
				t.Fatalf("使われない束 %q が通った", name)
			}
		}
		// 内部の形は行の順: 上の行のパスが、下の行のパスより先に並ぶ
		var want []string
		for _, set := range c.endpointRows {
			if set.where != "checks.write_repeat.endpoints" {
				continue
			}
			for _, tg := range set.targets {
				for _, d := range tg.Defs {
					want = append(want, d.Paths...)
				}
			}
		}
		var got []string
		for _, o := range c.Checks.WriteRepeat.Overrides {
			if !strings.HasSuffix(o.Path, ".*") || slices.Contains(want, o.Path) {
				got = append(got, o.Path)
			}
		}
		if !slices.Equal(got, want) {
			t.Fatalf("行の順と内部の形の順が違う\n 行: %v\n 形: %v", want, got)
		}
	})
}

// FuzzPartStar は、区間の一部に * のある glob の区間と、ログ由来の口の区間の照合 (ADR 0153)。
//
// 守る規則:
//   - 伏せた区間 (:id・:x) と空の区間には当たらない
//   - 当たるなら、区間は * の前の文字で始まり、最後の * の後の文字で終わり、* 以外の文字を全部足した長さ以上
//   - * を含まない glob、* だけの glob は、この関数では当てない (別の枝が当てる)
//   - * を空の文字に置き換えた区間・* の所に文字を入れた区間には当たる (見落とさない)
func FuzzPartStar(f *testing.F) {
	f.Add("cards*", "cards_new", "x")
	f.Add("*-export", "csv-export", "")
	f.Add("a*b*c", "aXbYc", "zz")
	f.Add("*", ":id", "")
	f.Add("c*", ":x", ":")
	f.Add(":i*", ":id", "d") // 伏せた区間の文字で始まる glob でも、伏せた区間には当てない
	f.Add("*x", ":x", ":")
	f.Fuzz(func(t *testing.T, g, seg, fill string) {
		if strings.Contains(g, "/") || strings.Contains(seg, "/") || strings.Contains(fill, "*") || strings.Contains(fill, "/") {
			return
		}
		ok := partStar(g, seg)
		if ok {
			if seg == "" || seg == WriteRepeatID || seg == WriteRepeatX {
				t.Fatalf("伏せた区間・空の区間 %q に %q が当たった", seg, g)
			}
			if !strings.Contains(g, "*") || g == "*" {
				t.Fatalf("%q は区間の一部の * ではない", g)
			}
			parts := strings.Split(g, "*")
			if !strings.HasPrefix(seg, parts[0]) || !strings.HasSuffix(seg, parts[len(parts)-1]) || len(seg) < len(strings.ReplaceAll(g, "*", "")) {
				t.Fatalf("%q が %q に当たった", g, seg)
			}
		}
		if !strings.Contains(g, "*") || g == "*" {
			return
		}
		for _, made := range []string{strings.ReplaceAll(g, "*", ""), strings.ReplaceAll(g, "*", fill)} {
			if made == "" || made == WriteRepeatID || made == WriteRepeatX {
				continue
			}
			if !partStar(g, made) {
				t.Fatalf("%q が、* を埋めた %q に当たらない", g, made)
			}
		}
		// 区間ごとの照合 (matchWriteGlob) でも同じ答え (** は 0 区間以上に当たる別の記号なので除く。数字は落として比べるので、数字の無い glob だけ)
		if g != "**" && dropDigits(g) == g && matchWriteGlob("/a/"+g, "/a/"+seg) != (ok || g == seg) {
			t.Fatalf("matchWriteGlob(%q, %q) が partStar と違う", g, seg)
		}
	})
}
