package config

import (
	"fmt"
	"strings"
	"testing"
)

// intended_block_paths (ADR 0084 の追記): ルール + パス (+ メソッド) で、意図した BLOCK を書く。
func TestIntendedBlockPathsValidate(t *testing.T) {
	load := func(body string) (*Config, error) {
		return Load(write(t, minimal+"checks:\n  waf_review:\n"+body))
	}
	c, err := load("    intended_block_paths:\n" +
		"      - { rule: block-unused-paths, path: /old-admin }\n" +
		"      - { rule: block-unused-paths, path: /old-admin/users/:id, method: GET }\n" +
		"      - { rule: AWS-AWSManagedRulesCommonRuleSet/SizeRestrictions_BODY, path: /upload, method: POST }\n" +
		"      - { rule: block-unused-paths, path: / }\n")
	if err != nil {
		t.Fatal(err)
	}
	got := c.Checks.WAFReview.IntendedBlockPaths
	if len(got) != 4 || got[0] != (IntendedBlockPath{Rule: "block-unused-paths", Path: "/old-admin"}) || got[1].Method != "GET" {
		t.Fatalf("got %+v", got)
	}
	// 書いていなければ空 (暗黙の既定を持たない)
	if c, err := Load(write(t, minimal)); err != nil || len(c.Checks.WAFReview.IntendedBlockPaths) != 0 {
		t.Fatalf("default: %v %+v", err, c)
	}
	many := "    intended_block_paths:\n"
	for i := 0; i <= MaxIntendedBlockPaths; i++ {
		many += fmt.Sprintf("      - { rule: block-unused-paths, path: /old-%d-x }\n", i)
	}
	for _, x := range []struct{ name, body, want string }{
		{"ルールが無い", "    intended_block_paths: [{ path: /old-admin }]\n", "rule"},
		{"ルール名の形", "    intended_block_paths: [{ rule: \"block unused\", path: /old-admin }]\n", "rule"},
		{"区切りが多い", "    intended_block_paths: [{ rule: a/b/c, path: /old-admin }]\n", "rule"},
		{"パスが無い", "    intended_block_paths: [{ rule: block-unused-paths }]\n", "must start with /"},
		{"/ で始まらない", "    intended_block_paths: [{ rule: block-unused-paths, path: old-admin }]\n", "must start with /"},
		{"glob は書けない", "    intended_block_paths: [{ rule: block-unused-paths, path: \"/old-admin/*\" }]\n", "exact"},
		{"クエリは書けない", "    intended_block_paths: [{ rule: block-unused-paths, path: \"/old-admin?x=1\" }]\n", "query"},
		{"フラグメントは書けない", "    intended_block_paths: [{ rule: block-unused-paths, path: \"/old-admin#top\" }]\n", "query"},
		{"数字の区間は :id で書く", "    intended_block_paths: [{ rule: block-unused-paths, path: /old-admin/users/42 }]\n", ":id"},
		{"UUID の区間は :id で書く", "    intended_block_paths: [{ rule: block-unused-paths, path: /old/123e4567-e89b-12d3-a456-426614174000/edit }]\n", ":id"},
		{"メールアドレスらしき文字列", "    intended_block_paths: [{ rule: block-unused-paths, path: /old/alice@example.com }]\n", "<email>"},
		{"空白は書けない", "    intended_block_paths: [{ rule: block-unused-paths, path: \"/old admin\" }]\n", "path"},
		{"長すぎる", "    intended_block_paths: [{ rule: block-unused-paths, path: /" + strings.Repeat("a", MaxIntendedBlockPathLen) + " }]\n", "at most"},
		{"メソッドの形", "    intended_block_paths: [{ rule: block-unused-paths, path: /old-admin, method: get }]\n", "method"},
		{"同じ項目", "    intended_block_paths: [{ rule: block-unused-paths, path: /old-admin }, { rule: block-unused-paths, path: /old-admin }]\n", "listed twice"},
		{"同じ項目 (メソッドつき)", "    intended_block_paths: [{ rule: block-unused-paths, path: /old-admin, method: GET }, { rule: block-unused-paths, path: /old-admin, method: GET }]\n", "listed twice"},
		{"全メソッドの項目に含まれる", "    intended_block_paths: [{ rule: block-unused-paths, path: /old-admin }, { rule: block-unused-paths, path: /old-admin, method: GET }]\n", "already covered"},
		{"全メソッドの項目に含まれる (逆順)", "    intended_block_paths: [{ rule: block-unused-paths, path: /old-admin, method: GET }, { rule: block-unused-paths, path: /old-admin }]\n", "already covered"},
		{"グループの項目に含まれる", "    intended_block_paths: [{ rule: example-group, path: /old-admin }, { rule: example-group/inner-rule, path: /old-admin }]\n", "already covered"},
		{"件数の上限", many, "at most"},
		// intended_block_rules に同じルールがあると、パスの項目は意味を失う (ルール全体が外れる)。誤りにする
		{"intended_block_rules と重なる", "    intended_block_rules: [block-unused-paths]\n    intended_block_paths: [{ rule: block-unused-paths, path: /old-admin }]\n", "intended_block_rules"},
		{"intended_block_rules のグループと重なる", "    intended_block_rules: [example-group]\n    intended_block_paths: [{ rule: example-group/inner-rule, path: /old-admin }]\n", "intended_block_rules"},
	} {
		if _, err := load(x.body); err == nil || !strings.Contains(err.Error(), "waf_review") || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: got %v, want error containing waf_review and %q", x.name, err, x.want)
		}
	}
	// 理由の欄は持たない (理由は YAML のコメントに書く)。知らないキーは読み込みで止まる
	if _, err := load("    intended_block_paths: [{ rule: block-unused-paths, path: /old-admin, reason: x }]\n"); err == nil || !strings.Contains(err.Error(), "reason") {
		t.Errorf("知らないキー: %v", err)
	}
	// 重ならない組は通る: 別のパス、別のメソッド、グループの中の別のルール、intended_block_rules が中のルールだけ (グループの項目はほかの中のルールに効く)
	for _, ok := range []string{
		"    intended_block_paths: [{ rule: block-unused-paths, path: /old-admin, method: GET }, { rule: block-unused-paths, path: /old-admin, method: POST }]\n",
		"    intended_block_paths: [{ rule: example-group/inner-a, path: /old-admin }, { rule: example-group/inner-b, path: /old-admin }]\n",
		"    intended_block_rules: [example-group/inner-rule]\n    intended_block_paths: [{ rule: example-group, path: /old-admin }]\n",
		"    intended_block_rules: [block-geo-example]\n    intended_block_paths: [{ rule: block-unused-paths, path: /old-admin }]\n",
	} {
		if _, err := load(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
}

// 判定のパラメータ (日の値の形を変えない)。intended_block_rules と同じく overrides でも書ける。
func TestIntendedBlockPathsOverride(t *testing.T) {
	ov := strings.Replace(minimal, "    checks: [default-daily, root_usage]\n",
		"    checks: [default-daily, root_usage]\n    overrides:\n      waf_review: { intended_block_paths: [{ rule: block-unused-paths, path: /old-admin }] }\n", 1)
	if ov == minimal {
		t.Fatal("minimal の形が変わった")
	}
	if _, err := Load(write(t, ov)); err != nil {
		t.Fatal(err)
	}
	bad := strings.Replace(ov, "path: /old-admin", "path: old-admin", 1)
	if _, err := Load(write(t, bad)); err == nil || !strings.Contains(err.Error(), "must start with /") {
		t.Fatalf("overrides の値も確かめる: %v", err)
	}
}

// Validate を通った項目のパスは、/ で始まり、上限の長さに収まり、glob・クエリ・空白・制御文字を含まない (ファズ)。
// 候補のパスと同じ形 (正規化で変わらない) であることは、internal/checks の FuzzIntendedBlockPath が確かめる。
func FuzzIntendedBlockPathValidate(f *testing.F) {
	for _, s := range [][3]string{{"block-unused-paths", "/old-admin", ""}, {"g/inner", "/a/:id", "GET"}, {"", "", ""}, {"a b", "old", "get"},
		{"r", "/a*", ""}, {"r", "/a?b", ""}, {"r", "/1", ""}, {"r", "/a@b.example", ""}, {"r", "/" + strings.Repeat("a", 600), ""}, {"r", "/a\x00b", "POST"}} {
		f.Add(s[0], s[1], s[2])
	}
	f.Fuzz(func(t *testing.T, rule, path, method string) {
		e := IntendedBlockPath{Rule: rule, Path: path, Method: method}
		if e.Validate() != nil {
			return
		}
		if !validWAFRuleRef(rule) || !strings.HasPrefix(path, "/") || len(path) > MaxIntendedBlockPathLen || strings.ContainsAny(path, "*?# \t\r\n|\\\"") {
			t.Fatalf("通ってはいけない項目: %+v", e)
		}
		for _, c := range path {
			if c < 0x21 || c > 0x7e {
				t.Fatalf("通ってはいけない文字 %q: %+v", c, e)
			}
		}
		if method != "" && !exemptMethod.MatchString(method) {
			t.Fatalf("通ってはいけないメソッド: %+v", e)
		}
	})
}
