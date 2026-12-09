package config

import (
	"strings"
	"testing"
)

// 送り元ごとの宛先の数 (dest_fanout。ADR 0117) の設定。値はすべて架空。

const destRegex = ` -- : \[[A-Za-z0-9_@-]{1,255}\] dest op=(?P<dest_op>[a-z_]{1,32}) h=(?P<dest_h>[0-9a-f]{4})$`

func destBlock(regex string) string { return "      dest:\n        regex: '" + regex + "'\n" }

const destChecks = "  dest_fanout:\n    sources: [web]\n    ops: [reset_request, confirm_resend, login_failure]\n"

func TestRequestDest(t *testing.T) {
	// dest の行はユーザー ID の取り方を要らない (宛先の数は利用者を読まない。ADR 0117 の 9 節)
	cfg, err := Load(write(t, logsSource(railsRequest+destBlock(destRegex))+"checks:\n"+destChecks))
	if err != nil {
		t.Fatal(err)
	}
	s := cfg.Sources[len(cfg.Sources)-1]
	g, err := s.Request.DestGroups()
	if err != nil || strings.Join(g, ",") != "dest_op,dest_h" {
		t.Fatalf("dest groups: %v %v", g, err)
	}
	c := cfg.Checks.DestFanout
	if !c.Covers("web") || c.Covers("trail") || !c.Counts("reset_request") || !c.Counts("login_failure") || c.Counts("signup") {
		t.Fatalf("%+v", c)
	}
	// 書かなければ読まない
	if g, err := (&Request{}).DestGroups(); g != nil || err != nil {
		t.Fatalf("書いていない dest: %v %v", g, err)
	}
}

func TestDestFanoutDefaults(t *testing.T) {
	// 暗黙の既定を持たない (ADR 0014)
	if c := DefaultChecks().DestFanout; len(c.Sources) != 0 || len(c.Ops) != 0 || len(c.StrongIPReasons) != 0 || c.Anonymous {
		t.Fatalf("既定は空: %+v", c)
	}
	// 閾値は ADR 0117 の 6 節の案 (config init --diff で見える)
	if c := DefaultChecks().DestFanout; c.MinDests != 3 || c.HighDests != 6 || c.GroupMinDests != 8 || c.SharedMinDests != 15 {
		t.Fatalf("閾値: %+v", c)
	}
}

// 強い理由は ip_list.reasons に書いた理由 (書いていない理由では一覧に載らない)。anonymous は書いたまま読む。
func TestDestFanoutStrong(t *testing.T) {
	cfg, err := Load(write(t, logsSource(railsRequest+destBlock(destRegex))+"ip_list:\n  reasons:\n    probe: {}\n"+
		"checks:\n"+destChecks+"    strong_ip_reasons: [probe]\n    anonymous: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c := cfg.Checks.DestFanout; !c.Anonymous || strings.Join(c.StrongIPReasons, ",") != "probe" {
		t.Fatalf("%+v", c)
	}
}

func TestRequestDestInvalid(t *testing.T) {
	for _, c := range []struct{ name, body, want string }{
		{"dest_op が無い", destBlock(`dest h=(?P<dest_h>[0-9a-f]{4})$`), "(?P<dest_op>"},
		{"dest_h が無い", destBlock(`dest op=(?P<dest_op>[a-z_]{1,32})$`), "(?P<dest_h>"},
		{"知らない名前", destBlock(`dest op=(?P<dest_op>\w+) h=(?P<dest_h>\w+) ip=(?P<ip>\S+)$`), `unknown capture "ip"`},
		{"行末まで固定していない", destBlock(`dest op=(?P<dest_op>\w+) h=(?P<dest_h>\w+)`), "must end with $"},
		{"regex が無い", "      dest: {}\n", "regex is required"},
	} {
		_, err := Load(write(t, logsSource(railsRequest+c.body)))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want error containing %q", c.name, err, c.want)
		}
	}
}

func TestDestFanoutInvalid(t *testing.T) {
	src := railsRequest + destBlock(destRegex)
	noDest := railsRequest
	for _, c := range []struct{ name, src, checks, want string }{
		{"知らないソース", src, "  dest_fanout:\n    sources: [nope]\n    ops: [reset_request]\n", `source "nope" is not defined`},
		{"同じソースを 2 回", src, "  dest_fanout:\n    sources: [web, web]\n    ops: [reset_request]\n", "twice"},
		{"dest の行の無いソース", noDest, "  dest_fanout:\n    sources: [web]\n    ops: [reset_request]\n", "request.dest"},
		{"request_lines でないソース", "    format: nginx_access\n", "  dest_fanout:\n    sources: [web]\n    ops: [reset_request]\n", "request_lines"},
		{"ops が無い", src, "  dest_fanout:\n    sources: [web]\n", "ops"},
		{"ops の形", src, "  dest_fanout:\n    sources: [web]\n    ops: [Reset]\n", `"Reset"`},
		{"ops が 2 回", src, "  dest_fanout:\n    sources: [web]\n    ops: [a, a]\n", "twice"},
		{"min_dests が 2 未満", src, "  dest_fanout:\n    sources: [web]\n    ops: [a]\n    min_dests: 1\n", "min_dests"},
		{"high_dests が min_dests 未満", src, "  dest_fanout:\n    sources: [web]\n    ops: [a]\n    min_dests: 5\n    high_dests: 4\n", "high_dests"},
		{"group_min_dests が 2 未満", src, "  dest_fanout:\n    sources: [web]\n    ops: [a]\n    group_min_dests: 1\n", "group_min_dests"},
		{"shared_min_dests が min_dests 未満", src, "  dest_fanout:\n    sources: [web]\n    ops: [a]\n    shared_min_dests: 2\n", "shared_min_dests"},
		{"閾値が大きすぎる", src, "  dest_fanout:\n    sources: [web]\n    ops: [a]\n    high_dests: 100000\n", "high_dests"},
		{"ip_list に無い強い理由", src, "  dest_fanout:\n    sources: [web]\n    ops: [a]\n    strong_ip_reasons: [waf_block]\n", "strong_ip_reasons"},
		{"ops が多すぎる", src, "  dest_fanout:\n    sources: [web]\n    ops: [" + manyOps(MaxDestOps+1) + "]\n", "at most"},
	} {
		_, err := Load(write(t, logsSource(c.src)+"checks:\n"+c.checks))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want error containing %q", c.name, err, c.want)
		}
	}
}

func manyOps(n int) string {
	out := make([]string, n)
	for i := range out {
		out[i] = "op_" + strings.Repeat("a", i+1)
	}
	return strings.Join(out, ", ")
}
