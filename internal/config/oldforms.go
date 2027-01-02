package config

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// oldForm は、前の書き方 (ADR 0153 より前) の鍵と、新しい書き方の案内。path の * は、どの名前にも当たる。
type oldForm struct {
	path string
	hint string
}

var oldFormTable = []oldForm{
	{"checks.endpoint_denied_spike.groups", "write `endpoints: [<name>, ...]` here and define each name under the top-level `endpoints:`"},
	{"checks.endpoint_error_spike.group_overrides", "write `endpoints: [{use: <name>, min_count: ..., severity: ...}]`"},
	{"checks.write_repeat.overrides", "write `endpoints: [{use: <name>, exclude: true}, {use: <name>, min_count: ...}]` and define each name under the top-level `endpoints:`"},
	{"checks.signup_burst.paths", "write `endpoints: [<name>]` and define the name (methods and paths) under the top-level `endpoints:`"},
	{"checks.signup_burst.methods", "write the methods in the endpoint under the top-level `endpoints:` and `endpoints: [<name>]` here"},
	{"checks.signup_waf.creation_paths", "write `endpoints: [<name>]` and define the name under the top-level `endpoints:`"},
	{"checks.login_bruteforce.paths", "write `endpoints: [<name>]` and define the name (methods and paths) under the top-level `endpoints:`"},
	{"checks.login_bruteforce.methods", "write the methods in the endpoint under the top-level `endpoints:` and `endpoints: [<name>]` here"},
	{"checks.login_waf_risk.login_paths", "write `endpoints: [<name>]` and define the name under the top-level `endpoints:`"},
	{"profiles.*.overrides", "a check has one set of values: write them under `checks:`. A profile can differ in checks, window, min_severity and the like"},
}

// regionName はリージョンの名前の形 (誤りの文に、書いてある値を写してよいか)。
var regionName = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$`)

// oldForms は、設定の YAML に受けなくなった書き方があれば、消す行と書く行を添えた誤りを、当たった数だけ返す (行の番号の順)。
// YAML として読めないものは、後の読み込みが誤りにする。
// 決定 (ADR 0188): 値が空や null でも、行があれば誤りにする。黙って既定に落とさない。
func oldForms(body []byte) error {
	var doc yaml.Node
	if err := yaml.Unmarshal(body, &doc); err != nil || len(doc.Content) == 0 {
		return nil
	}
	root := doc.Content[0]
	type hit struct {
		line int
		err  error
	}
	var hits []hit
	for _, f := range oldFormTable {
		if n := findKey(root, strings.Split(f.path, ".")); n != nil {
			hits = append(hits, hit{n.Line, fmt.Errorf("line %d: %s is no longer read: %s (ADR 0153)", n.Line, f.path, f.hint)})
		}
	}
	if sources := mapValue(root, "sources"); sources != nil && sources.Kind == yaml.SequenceNode {
		for _, src := range sources.Content {
			n := findKey(src, []string{"region"})
			if n == nil {
				continue
			}
			value := "<region>"
			if v := mapValue(src, "region"); regionName.MatchString(v.Value) {
				value = v.Value
			}
			hits = append(hits, hit{n.Line, fmt.Errorf("line %d: sources[].region is no longer read: remove `region:` and write `regions: [%s]` (ADR 0188)", n.Line, value)})
		}
	}
	slices.SortStableFunc(hits, func(a, b hit) int { return a.line - b.line })
	var errs []error
	for _, h := range hits {
		errs = append(errs, h.err)
	}
	if v := mapValue(root, "audit_account"); root.Kind == yaml.MappingNode && (v == nil || v.Kind == yaml.ScalarNode && v.Value == "" || v.Tag == "!!null") {
		errs = append(errs, errAuditAccountRequired)
	}
	return errors.Join(errs...)
}

// errAuditAccountRequired は、監査する側のアカウントを選んでいない設定の誤り (ADR 0045 の「止めない」を ADR 0188 が置き換えた)。
var errAuditAccountRequired = errors.New("audit_account is required: write `audit_account: none` if the audit runs inside the target account or with local credentials, or " +
	"`audit_account: \"<12-digit AWS account ID>\"` if a role in another account assumes this target's read-only role (and list that account in the allowlist as account:) (ADR 0188)")

// mapValue は mapping の鍵の値の節 (無ければ nil)。
func mapValue(n *yaml.Node, key string) *yaml.Node {
	if n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

// findKey は、mapping の中の path の鍵の節 (無ければ nil)。
func findKey(n *yaml.Node, path []string) *yaml.Node {
	if n.Kind != yaml.MappingNode || len(path) == 0 {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i]
		if path[0] != "*" && k.Value != path[0] {
			continue
		}
		if len(path) == 1 {
			return k
		}
		if found := findKey(n.Content[i+1], path[1:]); found != nil {
			return found
		}
	}
	return nil
}
