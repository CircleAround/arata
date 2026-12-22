package config

import (
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/CircleAround/arata/internal/jsonschema"
	"github.com/CircleAround/arata/internal/yamlkeys"
)

// 決定 (ADR 0139): 書いてあるが読み込みが使わない行 (キーが null の行、ソースの kind が読まない項目) は、
// まず warn にする (段 A)。読み込みは止めず、config check と run が行と場所を出す。誤りに上げるかは別に決める。

// sourceKinds は、kinds のタグを持つ Source の項目 → その項目を読む kind。タグが無い項目はどの kind でも読む。
var sourceKinds = func() map[string][]string {
	fields, err := jsonschema.YAMLFields(reflect.TypeOf(Source{}))
	if err != nil {
		panic(err)
	}
	out := map[string][]string{}
	for _, f := range fields {
		if v, ok := f.Tag("kinds"); ok {
			out[f.Name] = strings.Split(v, ",")
		}
	}
	return out
}()

// ignoredKeys は body のうち、読み込みが使わない行を、行の順に返す。
func ignoredKeys(body []byte) ([]yamlkeys.Ignored, error) {
	out, err := yamlkeys.NullKeys(body)
	if err != nil {
		return nil, err
	}
	root, err := yamlkeys.Parse(body)
	if err != nil || root == nil || root.Kind != yaml.MappingNode {
		return out, err
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != "sources" || root.Content[i+1].Kind != yaml.SequenceNode {
			continue
		}
		for j, src := range root.Content[i+1].Content {
			out = append(out, kindMismatch(src, fmt.Sprintf("sources[%d]", j))...)
		}
	}
	sort.SliceStable(out, func(a, b int) bool { return out[a].Line < out[b].Line })
	return out, nil
}

// kindMismatch は、ソース 1 つのうち、その kind が読まない項目の行を返す。
func kindMismatch(src *yaml.Node, path string) []yamlkeys.Ignored {
	if src.Kind != yaml.MappingNode {
		return nil
	}
	kind, id := "", ""
	for i := 0; i+1 < len(src.Content); i += 2 {
		switch src.Content[i].Value {
		case "kind":
			kind = src.Content[i+1].Value
		case "id":
			id = src.Content[i+1].Value
		}
	}
	if !SupportedKinds[kind] {
		return nil // 知らない kind は検証が誤りにする
	}
	var out []yamlkeys.Ignored
	for i := 0; i+1 < len(src.Content); i += 2 {
		k := src.Content[i]
		kinds, ok := sourceKinds[k.Value]
		if !ok || slices.Contains(kinds, kind) {
			continue
		}
		out = append(out, yamlkeys.Ignored{Line: k.Line, Path: yamlkeys.Join(path, k.Value),
			Reason: fmt.Sprintf("only for kind %s, but source %q is kind %s, so the line is ignored", strings.Join(kinds, ", "), id, kind)})
	}
	return out
}
