package schematest

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/CircleAround/arata/internal/jsonschema"
	"github.com/CircleAround/arata/schemas"
)

// Input は、YAML で書く入力 (設定・既知リスト) のスキーマを、実際の読み込みと突き合わせるテストの材料 (ADR 0137)。
//
// 守る規則: 読み込みが通すものは、スキーマにも合う。例外は、読み込みが黙って読み替える書き間違いだけ (asRead)。
type Input struct {
	Name string // schemas/<Name>.schema.json
	Type reflect.Type
	Load func(t testing.TB, body []byte) error
	// Unread は、読み込みが見ずに読み飛ばす項目か (無ければ nil)。item は書いた値、key はその中の項目。
	Unread func(t reflect.Type, item map[string]any, key string) bool
}

var compiled sync.Map // 名前 → *jsonschema.Compiled

// VerifyNode は、YAML の値をスキーマに当てる。
func (in Input) VerifyNode(t testing.TB, n *yaml.Node) error {
	t.Helper()
	v, err := nodeValue(n)
	if err != nil {
		t.Fatal(err)
	}
	return in.verify(t, v)
}

func (in Input) verify(t testing.TB, v any) error {
	t.Helper()
	c, ok := compiled.Load(in.Name)
	if !ok {
		b, found := schemas.Lookup(in.Name)
		if !found {
			t.Fatalf("no embedded schema %q", in.Name)
		}
		s, err := jsonschema.Compile(b)
		if err != nil {
			t.Fatal(err)
		}
		c, _ = compiled.LoadOrStore(in.Name, s)
	}
	j, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return c.(*jsonschema.Compiled).Verify(j)
}

// Accepts は、読み込みが通す body がスキーマにも合うことを確かめる (読み込みが通したかを返す)。
// JSON にできないもの (YAML の .nan・.inf、独自のタグ) は確かめない。
func (in Input) Accepts(t testing.TB, body []byte) bool {
	t.Helper()
	if in.Load(t, body) != nil {
		return false
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Kind == 0 {
		return true // 空のファイル
	}
	v, err := nodeValue(&doc)
	if errors.Is(err, errNotJSON) {
		return true
	} else if err != nil {
		t.Fatal(err)
	}
	if in.verify(t, v) == nil {
		return true
	}
	if err := in.verify(t, in.asRead(in.Type, v)); err != nil {
		t.Errorf("読み込みは通すが、スキーマ %s に合わない: %v\n--- input ---\n%s", in.Name, err, body)
	}
	return true
}

// asRead は、読み込みが黙って読み替える書き方を、読み替えた後の値にする: 整数の項目の小数 (切り捨て)、並びの中の null (捨てる)、Unread の項目 (見ない)。
// 決定 (ADR 0137): これだけが「読み込みが通すものはスキーマにも合う」の例外 (書き間違いなので、スキーマは誤りと示す)。
func (in Input) asRead(rt reflect.Type, v any) any {
	for rt.Kind() == reflect.Pointer {
		rt = rt.Elem()
	}
	switch x := v.(type) {
	case float64:
		if rt.Kind() == reflect.Int {
			return math.Trunc(x)
		}
	case []any:
		if rt.Kind() != reflect.Slice {
			return v
		}
		out := []any{}
		for _, e := range x {
			if e != nil {
				out = append(out, in.asRead(rt.Elem(), e))
			}
		}
		return out
	case map[string]any:
		out := map[string]any{}
		types := map[string]reflect.Type{}
		if rt.Kind() == reflect.Struct {
			fields, _ := jsonschema.YAMLFields(rt)
			for _, f := range fields {
				types[f.Name] = f.Field.Type
			}
		}
		for k, e := range x {
			if in.Unread != nil && in.Unread(rt, x, k) {
				continue
			}
			et := types[k]
			if rt.Kind() == reflect.Map {
				et = rt.Elem()
			}
			if et != nil {
				e = in.asRead(et, e)
			}
			out[k] = e
		}
		return out
	}
	return v
}

// Each は、できあがったスキーマの項目を全部見る。owner は項目を持つ型の名前 (最上位は Go の型の名前)。
func (in Input) Each(t *testing.T, fn func(owner, name string, p map[string]any, required bool)) {
	t.Helper()
	b, ok := schemas.Lookup(in.Name)
	if !ok {
		t.Fatal("no schema")
	}
	var root map[string]any
	if err := json.Unmarshal(b, &root); err != nil {
		t.Fatal(err)
	}
	see := func(owner string, s map[string]any) {
		props, _ := s["properties"].(map[string]any)
		req, _ := s["required"].([]any)
		for name, p := range props {
			fn(owner, name, p.(map[string]any), slices.Contains(req, any(name)))
		}
	}
	see(in.Type.Name(), root)
	for name, d := range root["$defs"].(map[string]any) {
		see(name, d.(map[string]any))
	}
}

// Described は、どの項目にも説明があり、書かないときの動き (default か x-arata-unset) も分かることを確かめる。min は見た項目の数の下限。
func (in Input) Described(t *testing.T, min int) {
	t.Helper()
	n := 0
	in.Each(t, func(owner, name string, p map[string]any, required bool) {
		n++
		at := owner + "." + name
		if d, _ := p["description"].(string); strings.TrimSpace(d) == "" {
			t.Errorf("%s: no description (write a desc tag)", at)
		}
		_, hasDefault := p["default"]
		_, hasUnset := p[jsonschema.UnsetKeyword]
		ref, _ := p["$ref"].(string)
		section := ref != "" && strings.ToUpper(ref[8:9]) == ref[8:9] // 構造体の節は、中の項目が答える
		if !required && !section && !hasDefault && !hasUnset {
			t.Errorf("%s: write what happens when it is left out (a default or unset tag)", at)
		}
		if required && (hasDefault || hasUnset) {
			t.Errorf("%s: required, but says what happens when it is left out", at)
		}
	})
	if n < min {
		t.Fatalf("only %d properties were looked at", n)
	}
}

// Corpus は、見本のファイルがどれも読め、スキーマに合い、スキーマのどの項目もどれかに書いてあることを確かめる。
func (in Input) Corpus(t *testing.T, files ...string) {
	t.Helper()
	written := map[string]bool{}
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := in.Load(t, b); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		n := ReadNode(t, p)
		if err := in.VerifyNode(t, n); err != nil {
			t.Errorf("%s: %v", p, err)
		}
		collectKeys(in.Type, n, written)
	}
	in.Each(t, func(owner, name string, _ map[string]any, _ bool) {
		if !written[owner+"."+name] {
			t.Errorf("%s.%s: no file of the corpus writes it (add it to testdata/schema)", owner, name)
		}
	})
}

// collectKeys は、書いてある項目を <型>.<項目> で集める。
func collectKeys(rt reflect.Type, n *yaml.Node, out map[string]bool) {
	for rt.Kind() == reflect.Pointer {
		rt = rt.Elem()
	}
	switch {
	case rt == reflect.TypeOf(yaml.Node{}):
	case rt.Kind() == reflect.Struct && n.Kind == yaml.MappingNode:
		fields, _ := jsonschema.YAMLFields(rt)
		for i := 0; i+1 < len(n.Content); i += 2 {
			for _, f := range fields {
				if f.Name == n.Content[i].Value {
					out[rt.Name()+"."+f.Name] = true
					collectKeys(f.Field.Type, n.Content[i+1], out)
				}
			}
		}
	case rt.Kind() == reflect.Map && n.Kind == yaml.MappingNode:
		for i := 1; i < len(n.Content); i += 2 {
			collectKeys(rt.Elem(), n.Content[i], out)
		}
	case rt.Kind() == reflect.Slice && n.Kind == yaml.SequenceNode:
		for _, c := range n.Content {
			collectKeys(rt.Elem(), c, out)
		}
	}
}

// 値の総当たりに使う値。common は並び・真偽値などに、numbers と texts はその型の値に当てる (型の違いは scalars で少しだけ)。
var (
	common  = []string{"null", `""`, "0", "-1", "7", "0.5", "1.5", "true", "yes", "x", "/x/", "7d", "[]", "{}", "[1]", "[x, x]"}
	scalars = []string{"null", `""`, "0", "-1", "0.5", "true", "x", "7d", "[]"}
	numbers = []string{"1", "2", "3", "8", "14", "24", "60", "64", "90", "100", "128", "365", "399", "499", "599", "10000", "65535", "1.0"} // 検証の上限の値 (スキーマの上限がこれより小さければ落ちる)
	texts   = []string{`"y"`, "X", "x/y", "a:b", "0d", "1h30m", "2099-01-01", `"0"`, `"a b"`, "/x/", "yes"}
)

// Mutate は、値を 1 つずつ変えたもの全部に Accepts を当てる。roots は (入力の全体, その中の変える所) の組で、並べて流すときに分け合うので、
// 呼ぶたびに新しく作る関数で渡す。extra は、文字列の項目にさらに当てる値。
func (in Input) Mutate(t *testing.T, roots func(t *testing.T) [][2]*yaml.Node, extra ...string) (tried, accepted int64) {
	t.Helper()
	parse := func(l ...string) []*yaml.Node {
		var out []*yaml.Node
		for _, v := range l {
			var doc yaml.Node
			if err := yaml.Unmarshal([]byte(v), &doc); err != nil {
				t.Fatal(err)
			}
			out = append(out, doc.Content[0])
		}
		return out
	}
	forNumber, forText, forOther := parse(slices.Concat(numbers, scalars)...), parse(slices.Concat(texts, scalars, extra)...), parse(common...)
	const workers = 4 // 1 つの値ごとに読み直すので、並べて流す
	var nTried, nAccepted atomic.Int64
	t.Run("mutate", func(t *testing.T) {
		for w := 0; w < workers; w++ {
			t.Run(fmt.Sprint(w), func(t *testing.T) {
				t.Parallel()
				nth := 0
				var walk func(root, n *yaml.Node)
				walk = func(root, n *yaml.Node) {
					for i, c := range n.Content {
						if n.Kind == yaml.MappingNode && i%2 == 0 {
							continue
						}
						if nth++; nth%workers == w {
							values := forOther
							if c.Tag == "!!int" || c.Tag == "!!float" {
								values = forNumber
							} else if c.Tag == "!!str" || c.Tag == "!!timestamp" {
								values = forText
							}
							for _, v := range values {
								n.Content[i] = v
								nTried.Add(1)
								if in.Accepts(t, Marshal(t, root)) {
									nAccepted.Add(1)
								}
							}
							n.Content[i] = c
						}
						walk(root, c)
					}
				}
				for _, part := range roots(t) {
					walk(part[0], part[1])
				}
			})
		}
	})
	return nTried.Load(), nAccepted.Load()
}

// ReadNode は YAML のファイルの最上位の値。
func ReadNode(t testing.TB, path string) *yaml.Node {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return ParseNode(t, b)
}

// ParseNode は YAML の最上位の値。
func ParseNode(t testing.TB, b []byte) *yaml.Node {
	t.Helper()
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Content[0]
}

// Marshal は YAML に書く。
func Marshal(t testing.TB, n *yaml.Node) []byte {
	t.Helper()
	b, err := yaml.Marshal(n)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var errNotJSON = errors.New("not representable in JSON")

// nodeValue は YAML を JSON の値にする (別名と `<<` を開く)。エディタや検証の道具がスキーマに当てる値と同じもの。
func nodeValue(n *yaml.Node) (any, error) {
	switch n.Kind {
	case yaml.DocumentNode:
		return nodeValue(n.Content[0])
	case yaml.AliasNode:
		return nodeValue(n.Alias)
	case yaml.SequenceNode:
		out := []any{}
		for _, c := range n.Content {
			v, err := nodeValue(c)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case yaml.MappingNode:
		out := map[string]any{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Tag == "!!null" {
				return nil, errNotJSON // 名前の無いキー (`~: 5`)。JSON では表せず、読み込みは黙って捨てる
			}
			v, err := nodeValue(n.Content[i+1])
			if err != nil {
				return nil, err
			}
			if n.Content[i].Tag != "!!merge" {
				out[n.Content[i].Value] = v
				continue
			}
			maps, ok := v.([]any)
			if !ok {
				maps = []any{v}
			}
			for _, m := range maps {
				mm, ok := m.(map[string]any)
				if !ok {
					return nil, errNotJSON
				}
				for k, e := range mm {
					if _, has := out[k]; !has && !hasKey(n, k) {
						out[k] = e
					}
				}
			}
		}
		return out, nil
	case yaml.ScalarNode:
		switch n.Tag {
		case "!!null":
			return nil, nil
		case "!!bool":
			var b bool
			err := n.Decode(&b)
			return b, err
		case "!!int", "!!float":
			var f float64
			if err := n.Decode(&f); err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
				return nil, errNotJSON
			}
			return f, nil
		case "!!str", "!!timestamp":
			return n.Value, nil
		}
		return nil, errNotJSON
	}
	return nil, fmt.Errorf("unexpected node %d", n.Kind)
}

func hasKey(n *yaml.Node, k string) bool {
	for i := 0; i < len(n.Content); i += 2 {
		if n.Content[i].Value == k && n.Content[i].Tag != "!!merge" {
			return true
		}
	}
	return false
}
