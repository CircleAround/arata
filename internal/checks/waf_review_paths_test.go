package checks

import (
	"context"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/collect/account"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/report/schema"
)

// intended_block_paths (ADR 0084 の追記): ルール × パス (× メソッド) に当たった BLOCK だけを、候補にも finding にもせず
// observation (excluded_by_config) に残す。同じルールが止めたほかのパスは今までどおり。
func TestWAFReviewIntendedBlockPaths(t *testing.T) {
	st := newStore(t)
	snapshot(t, st, record.KindWAFConfig, wafACL("prod-waf"),
		wafRule("prod-waf", "block-unused-paths", account.WAFRuleRegular, "BLOCK", "block_basis", account.WAFBasisPath, "statement_kinds", "uri_path_match"),
		wafRule("prod-waf", "block-query-example", account.WAFRuleRegular, "BLOCK", "block_basis", account.WAFBasisOther, "statement_kinds", "byte_match"),
		wafRule("prod-waf", "AWS-AWSManagedRulesSQLiRuleSet", account.WAFRuleManagedGroup, "NONE", "managed", "AWS/AWSManagedRulesSQLiRuleSet"),
	)
	m := metricSeed{st: st, t: t}
	keys := []string{
		"block-unused-paths|GET|/old-admin",                               // 項目 1 (メソッドなし) に当たる
		"block-unused-paths|POST|/old-admin",                              // 項目 1 に当たる (全メソッド)
		"block-unused-paths|GET|/old-admin/users",                         // 当たらない (接頭辞では当てない)
		"block-unused-paths|GET|/old-admi",                                // 当たらない
		"block-unused-paths|GET|/new-screen",                              // 当たらない (同じルールに後から足したパス)
		"block-query-example|GET|/old-admin",                              // 当たらない (別のルール)
		"block-query-example|POST|/items/:id",                             // 項目 2 (POST) に当たる
		"block-query-example|PUT|/items/:id",                              // 当たらない (別のメソッド)
		"AWS-AWSManagedRulesSQLiRuleSet/SQLi_BODY|POST|/search",           // 項目 3 (グループ/中のルール) に当たる
		"AWS-AWSManagedRulesSQLiRuleSet/SQLi_QUERYARGUMENTS|POST|/search", // 当たらない (中の別のルール)
		"AWS-AWSManagedRulesSQLiRuleSet/SQLi_BODY|POST|/upload",           // 項目 4 (グループ全体) に当たる
		"AWS-AWSManagedRulesSQLiRuleSet/SQLi_QUERYARGUMENTS|POST|/upload", // 項目 4 に当たる
	}
	for _, k := range keys {
		m.put("2026-10-21", "waf", cwlogs.MetricWAFBlockPath, "prod-waf|"+k, 300)
		m.put("2026-10-21", "waf", cwlogs.MetricWAFBlockPathIPs, "prod-waf|"+k, 60)
	}
	cfg := config.DefaultChecks()
	base := WAFReview{Config: cfg.WAFReview, SignInPaths: cfg.LoginBruteforce.Paths, ProbePaths: cfg.ProbePaths.Paths}
	run := func(c WAFReview) (map[string]string, map[string]schema.Proposal, []string) {
		t.Helper()
		props, obs, err := c.Propose(context.Background(), st, weekly())
		if err != nil {
			t.Fatal(err)
		}
		got, by := map[string]string{}, map[string]schema.Proposal{}
		for _, p := range props {
			if p.Kind != ProposalFalsePositive && p.About != ProposalFalsePositive {
				continue
			}
			k := p.Rule
			if p.RuleInGroup != "" {
				k += "/" + p.RuleInGroup
			}
			k += "|" + p.Method + "|" + p.Path
			got[k] = p.Kind + " " + p.Stage + " " + p.Reason
			if p.FindingKey != "" {
				got[k] += " finding"
			}
			by[k] = p
		}
		var findings []string
		for _, o := range obs {
			findings = append(findings, o.Key)
		}
		return got, by, findings
	}
	before, _, beforeFindings := run(base)
	for _, k := range keys {
		if strings.Contains(before[k], "excluded_by_config") || before[k] == "" {
			t.Fatalf("設定が空なのに外れた・出ていない: %s = %q", k, before[k])
		}
	}

	with := base
	with.Config.IntendedBlockPaths = []config.IntendedBlockPath{
		{Rule: "block-unused-paths", Path: "/old-admin"},
		{Rule: "block-query-example", Path: "/items/:id", Method: "POST"},
		{Rule: "AWS-AWSManagedRulesSQLiRuleSet/SQLi_BODY", Path: "/search"},
		{Rule: "AWS-AWSManagedRulesSQLiRuleSet", Path: "/upload"},
	}
	got, by, findings := run(with)
	hit := map[string]bool{keys[0]: true, keys[1]: true, keys[6]: true, keys[8]: true, keys[10]: true, keys[11]: true}
	for _, k := range keys {
		want := before[k] // 当たらないものは、設定が空のときと同じ
		if hit[k] {
			want = "observation none excluded_by_config"
		}
		if got[k] != want {
			t.Errorf("%s: got %q, want %q", k, got[k], want)
		}
	}
	if len(got) != len(keys) {
		t.Errorf("got %v", got)
	}
	// finding は、当たった key の分だけ減る
	var wantFindings []string
	for _, f := range beforeFindings {
		keep := true
		for k := range hit {
			rule, rest, _ := strings.Cut(k, "|")
			method, path, _ := strings.Cut(rest, "|")
			if f == "false_positive|prod-waf|"+rule+"|"+method+" "+path {
				keep = false
			}
		}
		if keep {
			wantFindings = append(wantFindings, f)
		}
	}
	if strings.Join(findings, ",") != strings.Join(wantFindings, ",") || len(findings) >= len(beforeFindings) {
		t.Errorf("findings: got %v, want %v (before %v)", findings, wantFindings, beforeFindings)
	}
	// note は intended_block_rules と見分けられる。根拠の数字は残る
	o := by[keys[0]]
	if !strings.Contains(o.Summary, "intended_block_paths") || strings.Contains(o.Summary, "intended_block_rules") || o.Evidence["count"] != 300.0 {
		t.Fatalf("observation: %+v", o)
	}
	// 当たらなかったパスの見直しの案内は、パスだけを書ける設定を先に挙げる
	if p := by[keys[4]]; p.Stage != StageReview || !strings.Contains(p.Summary, "intended_block_paths") {
		t.Fatalf("review: %+v", p)
	}

	// intended_block_rules が先 (ルール全体)。note はルールの側の文
	both := with
	both.Config.IntendedBlockRules = []string{"block-unused-paths"}
	_, by, _ = run(both)
	if o := by[keys[0]]; !strings.Contains(o.Summary, "intended_block_rules") {
		t.Fatalf("rules first: %+v", o)
	}
}

// intendedBlockPath (設定の値とログ由来の値の照合。ADR 0084 の追記) の規則 (ファズ):
//   - 設定が空なら当たらない
//   - 当たるのは完全一致だけ: パスの前後に 1 文字でも足す・削ると当たらない。メソッドを書いた項目は別のメソッドに当たらない。別のルールに当たらない
//   - 検証 (config) を通ったパスは、候補のパスと同じ形 (NormalizePath で変わらない)。通知や report のパスを写せば当たる
func FuzzIntendedBlockPath(f *testing.F) {
	for _, s := range [][5]string{
		{"block-unused-paths", "/old-admin", "", "GET", "x"},
		{"g/inner", "/a/:id", "POST", "POST", "/"},
		{"g", "/", "GET", "get", "a"},
		{"r", "/a|b", "", "GE|T", "|"},
		{"", "", "", "", ""},
		{"r", "/a\x00", "", "\xff", "\x00"},
	} {
		f.Add(s[0], s[1], s[2], s[3], s[4])
	}
	f.Fuzz(func(t *testing.T, rule, path, itemMethod, method, extra string) {
		if intendedBlockPath(nil, rule, "", method, path) || intendedBlockPath([]config.IntendedBlockPath{}, rule, "inner", method, path) {
			t.Fatal("設定が空なのに当たった")
		}
		item := config.IntendedBlockPath{Rule: rule, Path: path, Method: itemMethod}
		items := []config.IntendedBlockPath{item}
		group, inner, _ := strings.Cut(rule, "/")
		if inner == "" && rule != group {
			// `<グループ>/` (中のルールが空) は、設定の検証を通らず、日の値の key を分けた形 (中のルールなし) とも一致しない。当たらないことだけを確かめる
			if intendedBlockPath(items, group, inner, method, path) {
				t.Fatalf("中のルールが空の項目が当たった: %+v", item)
			}
			return
		}
		want := itemMethod == "" || itemMethod == method
		if got := intendedBlockPath(items, group, inner, method, path); got != want {
			t.Fatalf("同じルール・同じパス: got %v, want %v (%+v, method %q)", got, want, item, method)
		}
		if extra != "" {
			if intendedBlockPath(items, group, inner, method, path+extra) || intendedBlockPath(items, group, inner, method, extra+path) {
				t.Fatalf("完全一致でないパスに当たった: %+v + %q", item, extra)
			}
			if path != "" && intendedBlockPath(items, group, inner, method, path[:len(path)-1]) {
				t.Fatalf("短いパスに当たった: %+v", item)
			}
			if intendedBlockPath(items, group+extra, inner, method, path) {
				t.Fatalf("別のルールに当たった: %+v + %q", item, extra)
			}
			if itemMethod != "" && intendedBlockPath(items, group, inner, itemMethod+extra, path) {
				t.Fatalf("別のメソッドに当たった: %+v + %q", item, extra)
			}
		}
		// グループの名前だけの項目は中のルールすべてに当たり、中のルールの項目はグループの名前だけ (中のルールなし) や中の別のルールに当たらない
		if inner != "" && want {
			if !intendedBlockPath([]config.IntendedBlockPath{{Rule: group, Path: path, Method: itemMethod}}, group, inner, method, path) {
				t.Fatalf("グループの項目が中のルールに当たらない: %+v", item)
			}
			if intendedBlockPath(items, group, "", method, path) || extra != "" && intendedBlockPath(items, group, inner+extra, method, path) {
				t.Fatalf("中のルールの項目が別のルールに当たった: %+v", item)
			}
		}
		if item.Validate() == nil && cwlogs.NormalizePath(path) != path {
			t.Fatalf("検証を通ったパスが候補のパスの形でない: %q → %q", path, cwlogs.NormalizePath(path))
		}
	})
}
