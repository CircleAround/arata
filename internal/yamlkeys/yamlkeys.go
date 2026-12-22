// Package yamlkeys は、人が書く YAML のうち、読み込みが黙って無視する行を見つける (ADR 0139)。
// arata (arata.yaml・allowlist.yaml) と aratam (aratam.yaml) が使う。依存は YAML の読み込みだけ。
package yamlkeys

import (
	"fmt"
	"strconv"

	"gopkg.in/yaml.v3"
)

// ReasonNullKey は、キーが null の行の理由。
const ReasonNullKey = "the key is null (~ or empty), so the line is ignored"

// Ignored は、書いてあるが読み込みが使わない行 1 つ。
type Ignored struct {
	Line   int    // 1 から
	Path   string // 例 sources[0].format (null のキーは ~)
	Reason string
}

// String は人向けの 1 行 (path: 理由)。
func (i Ignored) String() string { return i.Path + ": " + i.Reason }

// Parse は body を YAML の木として読む (空なら nil)。
func Parse(body []byte) (*yaml.Node, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	if len(doc.Content) == 0 {
		return nil, nil
	}
	return doc.Content[0], nil
}

// NullKeys は、キーが null (`~`・`null`・空) の対応表の行を、出てくる順に返す。読み込み (yaml.v3) は、これらの行を黙って捨てる。
// 文字列の "null" や数のキーは null ではない。別名 (*a) の先は、元の場所で 1 度だけ数える。
func NullKeys(body []byte) ([]Ignored, error) {
	root, err := Parse(body)
	if err != nil || root == nil {
		return nil, err
	}
	var out []Ignored
	Walk(root, "", func(n *yaml.Node, path string) {
		if n.Kind != yaml.MappingNode {
			return
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			if k := n.Content[i]; k.Kind == yaml.ScalarNode && k.Tag == "!!null" {
				out = append(out, Ignored{Line: k.Line, Path: Join(path, "~"), Reason: ReasonNullKey})
			}
		}
	})
	return out, nil
}

// Walk は n の下の節を、行きがけ順に fn に渡す。path は `a.b[0].c` の形。別名 (*a) の先は辿らない (元の場所で辿る)。
func Walk(n *yaml.Node, path string, fn func(n *yaml.Node, path string)) {
	fn(n, path)
	switch n.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			name := k.Value
			if k.Tag == "!!null" {
				name = "~"
			}
			Walk(n.Content[i+1], Join(path, name), fn)
		}
	case yaml.SequenceNode:
		for i, c := range n.Content {
			Walk(c, path+"["+strconv.Itoa(i)+"]", fn)
		}
	}
}

// Join は path に key を足す。
func Join(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}
