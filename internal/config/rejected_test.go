package config

import (
	"strings"
	"testing"
)

// アプリが弾いた要求のパス (request.rejected_paths。ADR 0122)。値はすべて架空。
func TestRequestRejectedPaths(t *testing.T) {
	src := railsRequest + actorStateBlock
	block := func(paths string) string { return "      rejected_paths: " + paths + "\n" }
	rejected := func(cfg *Config) []string {
		for _, s := range cfg.Sources {
			if s.Request != nil {
				return s.Request.RejectedPaths
			}
		}
		t.Fatal("request_lines のソースが無い")
		return nil
	}
	cfg, err := Load(write(t, logsSource(src)+"checks:\n"+inactiveChecks))
	if err != nil {
		t.Fatal(err)
	}
	if len(rejected(cfg)) != 0 {
		t.Fatal("rejected_paths の既定は空 (ADR 0014)")
	}
	cfg, err = Load(write(t, logsSource(src+block("[/unauthenticated, '/**/access_denied']"))+"checks:\n"+inactiveChecks))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(rejected(cfg), " "); got != "/unauthenticated /**/access_denied" {
		t.Fatalf("got %q", got)
	}
	// 口の定義 (ADR 0153): exemptDef は passed_exempt の口 ex、afterDef は after_reset.outbound の口 out
	const exempt, after = "    passed_exempt:\n      - { use: ex, states: [locked] }\n", "    after_reset:\n      outbound: [out]\n"
	exemptDef := func(p string) string { return "  ex: [{ methods: [PATCH], paths: ['" + p + "'] }]\n" }
	afterDef := func(p string) string { return "  out: [{ methods: [POST], paths: ['" + p + "'] }]\n" }
	for _, c := range []struct{ name, src, checks, want, defs string }{
		{"全部に当たる", src + block("['/**']"), "", "last segment", ""},
		{"1 区間の全部", src + block("['/*']"), "", "last segment", ""},
		{"下の階層の全部", src + block("['/api/**']"), "", "last segment", ""},
		{"最後の区間の一部が *", src + block("['/un*']"), "", "last segment", ""},
		{"ID の区間", src + block("['/items/:id']"), "", "last segment", ""},
		{"数字の区間は ID と読まれる", src + block("[/401]"), "", "last segment", ""},
		{"根", src + block("[/]"), "", "last segment", ""},
		{"末尾の /", src + block("[/unauthenticated/]"), "", "last segment", ""},
		{"/ で始まらない", src + block("[unauthenticated]"), "", "must start with /", ""},
		{"空", src + block("['']"), "", "must start with /", ""},
		{"正規表現", src + block("['^/unauthenticated$']"), "", "glob", ""},
		{"問い合わせ", src + block("['/unauthenticated?x=1']"), "", "query", ""},
		{"2 度", src + block("[/unauthenticated, /unauthenticated]"), "", "twice", ""},
		{"多すぎる", src + block("[/a, /b, /c, /d, /e, /f]"), "", "at most", ""},
		{"state を読まない", railsRequest + block("[/unauthenticated]"), "-", "user_state", ""},
		{"passed_exempt と同じ入口", src + block("[/unauthenticated]"), exempt, "passed_exempt", exemptDef("/unauthenticated")},
		{"passed_exempt と重なる", src + block("['/**/messages']"), exempt, "passed_exempt", exemptDef("/api/*/messages/")},
		{"after_reset と重なる", src + block("['/**/messages']"), after, "after_reset", afterDef("/api/v1/messages")},
	} {
		checks := "checks:\n" + inactiveChecks + c.checks
		if c.checks == "-" {
			checks = ""
		}
		_, err := Load(write(t, eps(c.defs)+logsSource(c.src)+checks))
		if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "rejected_paths") {
			t.Errorf("%s: got %v, want error containing %q", c.name, err, c.want)
		}
	}
	// 重ならない入口は書ける
	if _, err := Load(write(t, eps(exemptDef("/api/**")+afterDef("/messages"))+logsSource(src+block("[/unauthenticated]"))+"checks:\n"+inactiveChecks+exempt+after)); err != nil {
		t.Fatal(err)
	}
}

func TestGlobsOverlap(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"/a", "/a", true}, {"/a", "/a/", true}, {"/a", "/b", false}, {"/a", "/a/b", false},
		{"/**/b", "/b", true}, {"/**/b", "/x/y/b", true}, {"/**/b", "/b/c", false},
		{"/*/b", "/x/b", true}, {"/*/b", "/b", false}, {"/:id/b", "/42/b", true}, {"/:id/b", "/x/b", false},
		// :id は、区切りの位置を見ない 36 字の 16 進と - の並びにも当たる (cwlogs の idSegment と同じ意味)
		{"/:id/b", "/0f8fad5bd9cb469fa16570867728950e0000/b", true}, {"/:id/b", "/0f8fad5bd9cb469fa16570867728950e000/b", false},
		{"/m*s", "/messages", true}, {"/m*s", "/items", false}, {"/**", "/a/b", true},
	} {
		if GlobsOverlap(c.a, c.b) != c.want || GlobsOverlap(c.b, c.a) != c.want {
			t.Errorf("GlobsOverlap(%q, %q) != %v", c.a, c.b, c.want)
		}
	}
}
