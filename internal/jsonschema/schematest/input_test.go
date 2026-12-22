package schematest

import (
	"errors"
	"reflect"
	"testing"
)

// 突き合わせの対象から外すのは、JSON で表せない入力だけ (.nan・.inf、独自のタグ、null のキー。ADR 0137)。ほかのキーは、書いたとおりに比べる。
func TestNodeValueLeavesOutOnlyWhatJSONCannotHold(t *testing.T) {
	for _, body := range []string{"~: 5", "null: 5", "a: [{b: 1, ~: 2}]", "&x : 5", "a: .nan", "a: -.inf", "a: !!binary eA==", "a: !own x"} {
		if v, err := nodeValue(ParseNode(t, []byte(body))); !errors.Is(err, errNotJSON) {
			t.Errorf("%q: %v %v", body, v, err)
		}
	}
	for body, want := range map[string]any{
		`{"": 1, "null": 2, "~": 3, 4: ~, true: 5}`: map[string]any{"": 1.0, "null": 2.0, "~": 3.0, "4": nil, "true": 5.0},
		"a: &m {b: 1, c: 2}\nd: {<<: *m, b: 3}":     map[string]any{"a": map[string]any{"b": 1.0, "c": 2.0}, "d": map[string]any{"b": 3.0, "c": 2.0}},
		"[2026-12-31, 1.5, yes, x]":                 []any{"2026-12-31", 1.5, "yes", "x"},
	} {
		if v, err := nodeValue(ParseNode(t, []byte(body))); err != nil || !reflect.DeepEqual(v, want) {
			t.Errorf("%q: got %#v (%v)\nwant %#v", body, v, err, want)
		}
	}
}
