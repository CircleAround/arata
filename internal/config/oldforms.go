package config

import (
	"fmt"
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

// oldForms は、設定の YAML に前の書き方の鍵があれば、新しい書き方を添えた誤りを返す。YAML として読めないものは、後の読み込みが誤りにする。
func oldForms(body []byte) error {
	var doc yaml.Node
	if err := yaml.Unmarshal(body, &doc); err != nil || len(doc.Content) == 0 {
		return nil
	}
	for _, f := range oldFormTable {
		if n := findKey(doc.Content[0], strings.Split(f.path, ".")); n != nil {
			return fmt.Errorf("line %d: %s is no longer read: %s (ADR 0153)", n.Line, f.path, f.hint)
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
