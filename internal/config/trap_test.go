package config

import (
	"strings"
	"testing"
)

// 罠の当たり (trap_hit。ADR 0106 の 1 節) の設定。値はすべて架空。

const trapRegex = ` -- : \[[A-Za-z0-9_@-]{1,255}\] trap result=(?P<trap_result>[a-z_]{1,32}) name=(?P<trap_name>[a-z0-9_-]{1,64}) kind=(?P<trap_kind>[a-z_]{1,32}) id=(?P<trap_id>[A-Za-z0-9_-]{1,64})(?: reason=(?P<trap_reason>[a-z_]{1,64}))?$`

func trapBlock(regex string) string { return "      trap:\n        regex: '" + regex + "'\n" }

func TestRequestTrap(t *testing.T) {
	cfg, err := Load(write(t, logsSource(railsRequest+actorStateBlock+trapBlock(trapRegex))+"checks:\n  trap_hit:\n    sources: [web]\n    names: [fake_admin, hidden-field]\n"))
	if err != nil {
		t.Fatal(err)
	}
	s := cfg.Sources[len(cfg.Sources)-1]
	g, err := s.Request.TrapGroups()
	if err != nil || strings.Join(g, ",") != "trap_result,trap_name,trap_kind,trap_id,trap_reason" {
		t.Fatalf("trap groups: %v %v", g, err)
	}
	c := cfg.Checks.TrapHit
	if !c.Covers("web") || c.Covers("trail") || !c.Counts("fake_admin") || !c.Counts("hidden-field") || c.Counts("other_trap") {
		t.Fatalf("%+v", c)
	}
	// 書かなければ読まない
	if g, err := (&Request{}).TrapGroups(); g != nil || err != nil {
		t.Fatalf("書いていない trap: %v %v", g, err)
	}
	// names が空なら形に合う全部を数える
	if !(TrapHit{}).Counts("any_name") {
		t.Fatal("names が空なら全部")
	}
}

func TestTrapHitDefaults(t *testing.T) {
	// 暗黙の既定を持たない (ADR 0014)。ソースは雛形が書き出す
	if c := DefaultChecks().TrapHit; len(c.Sources) != 0 || len(c.Names) != 0 {
		t.Fatalf("既定は空: %+v", c)
	}
}

func TestRequestTrapInvalid(t *testing.T) {
	user := actorStateBlock
	for _, c := range []struct{ name, body, want string }{
		{"trap_result が無い", user + trapBlock(`trap name=(?P<trap_name>\w+) kind=(?P<trap_kind>\w+) id=(?P<trap_id>\w+)$`), "(?P<trap_result>"},
		{"trap_name が無い", user + trapBlock(`trap result=(?P<trap_result>\w+) kind=(?P<trap_kind>\w+) id=(?P<trap_id>\w+)$`), "(?P<trap_name>"},
		{"trap_kind が無い", user + trapBlock(`trap result=(?P<trap_result>\w+) name=(?P<trap_name>\w+) id=(?P<trap_id>\w+)$`), "(?P<trap_kind>"},
		{"trap_id が無い", user + trapBlock(`trap result=(?P<trap_result>\w+) name=(?P<trap_name>\w+) kind=(?P<trap_kind>\w+)$`), "(?P<trap_id>"},
		{"知らない名前", user + trapBlock(`trap result=(?P<trap_result>\w+) name=(?P<trap_name>\w+) kind=(?P<trap_kind>\w+) id=(?P<trap_id>\w+) ip=(?P<ip>\S+)$`), `unknown capture "ip"`},
		{"行末まで固定していない", user + trapBlock(`trap result=(?P<trap_result>\w+) name=(?P<trap_name>\w+) kind=(?P<trap_kind>\w+) id=(?P<trap_id>\w+)`), "must end with $"},
		{"regex が無い", user + "      trap: {}\n", "regex is required"},
		// 罠の数は http_user の日の値で、A に混ぜるので、ユーザー ID の取り方が要る
		{"user_id が無い", trapBlock(trapRegex), "request.trap needs request.user_id"},
	} {
		_, err := Load(write(t, logsSource(railsRequest+c.body)))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want error containing %q", c.name, err, c.want)
		}
	}
}

func TestTrapHitInvalid(t *testing.T) {
	src := railsRequest + actorStateBlock + trapBlock(trapRegex)
	noTrap := railsRequest + actorStateBlock
	for _, c := range []struct{ name, src, checks, want string }{
		{"知らないソース", src, "  trap_hit:\n    sources: [nope]\n", `source "nope" is not defined`},
		{"同じソースを 2 回", src, "  trap_hit:\n    sources: [web, web]\n", "twice"},
		{"罠の行の無いソース", noTrap, "  trap_hit:\n    sources: [web]\n", "request.trap"},
		{"名前の形", src, "  trap_hit:\n    sources: [web]\n    names: [Fake_Admin]\n", `"Fake_Admin"`},
		{"名前が 2 回", src, "  trap_hit:\n    sources: [web]\n    names: [a, a]\n", "twice"},
		{"名前が多すぎる", src, "  trap_hit:\n    sources: [web]\n    names: [" + manyNames(MaxTrapNames+1) + "]\n", "at most"},
	} {
		_, err := Load(write(t, logsSource(c.src)+"checks:\n"+c.checks))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want error containing %q", c.name, err, c.want)
		}
	}
}

func manyNames(n int) string {
	var out []string
	for i := 0; i < n; i++ {
		out = append(out, "trap_"+strings.Repeat("x", i%3+1)+"_"+string(rune('a'+i%26))+string(rune('a'+i/26)))
	}
	return strings.Join(out, ", ")
}
