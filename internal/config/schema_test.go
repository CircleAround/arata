package config

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/CircleAround/arata/internal/jsonschema"
	"github.com/CircleAround/arata/internal/jsonschema/schematest"
	"github.com/CircleAround/arata/schemas"
)

var update = flag.Bool("update", false, "スキーマのファイルを更新する")

// TestConfigSchema は schemas/config.schema.json を設定の型から作ったものに固定する (ADR 0137)。
func TestConfigSchema(t *testing.T) {
	o := SchemaOptions()
	schematest.Golden(t, schematest.Spec{Name: ConfigSchema, Version: ConfigSchemaVersion, Type: Config{}, Description: ConfigSchemaDescription, Input: &o}, *update)
}

// 値を持つ項目には説明があり、書かないときの動き (default か x-arata-unset) も分かる。
func TestEveryConfigFieldIsDescribed(t *testing.T) {
	n := 0
	eachProperty(t, func(owner, name string, p map[string]any, required bool) {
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
	if n < 350 {
		t.Fatalf("only %d properties were looked at", n)
	}
}

// eachProperty は、できあがったスキーマの項目を全部見る。
func eachProperty(t *testing.T, fn func(owner, name string, p map[string]any, required bool)) {
	t.Helper()
	b, ok := schemas.Lookup(ConfigSchema)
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
	see("Config", root)
	for name, d := range root["$defs"].(map[string]any) {
		see(name, d.(map[string]any))
	}
}

// チェックのパラメータの default のタグは、実際の既定値と同じ。既定値のある項目に default も unset も無い、はほかのテストが落とす。
func TestParamDefaultTags(t *testing.T) {
	params := DefaultChecks().Params()
	eff := map[string]any{}
	for _, p := range params {
		eff[p.Check+"."+p.Key] = p.Value
	}
	seen := 0
	checkFields(func(check string, f jsonschema.YAMLField) {
		at := check + "." + f.Name
		v := reflect.ValueOf(eff[at])
		if tag, ok := f.Tag("default"); ok {
			want, err := jsonschema.TagValue(f.Field.Type, tag, schemaValues)
			if err != nil || !reflect.DeepEqual(want, eff[at]) {
				t.Errorf("%s: the default tag says %v, the code uses %v (%v)", at, want, eff[at], err)
			}
			seen++
		} else if v.IsValid() && !v.IsZero() && v.Kind() != reflect.Struct {
			// ほかの項目から決まる既定は、式を unset の文に書く
			if u, _ := f.Tag("unset"); !strings.Contains(u, "min_count") && !strings.Contains(u, "baseline_days") {
				t.Errorf("%s: the code uses %v when it is left out, but the tag says neither a default nor how it is computed (%q)", at, eff[at], u)
			}
		}
	})
	if seen < 100 {
		t.Fatalf("only %d defaults were compared", seen)
	}
}

// 説明の文が語彙を書き写している所は、語彙と同じ。
func TestDescListsTheKinds(t *testing.T) {
	if d := ParamDescs()["log_hygiene.kinds"]; d != "数える種類: "+strings.Join(LogHygieneKinds(), " / ")+"。集計条件" {
		t.Fatal(d)
	}
}

// 雛形のほかに、全部の項目を書いた設定で確かめる (スキーマのどの項目も、どれかの設定に出る)。
var schemaCorpus = []string{"testdata/schema/app.yaml", "testdata/schema/trail-s3.yaml", "../../examples/arata.yaml", "../../examples/arata-trail-s3.yaml", "../../examples/audit-repo/aws/prod/arata.yaml", "../../examples/audit-repo/aws/staging/arata.yaml", "../scaffold/testdata/config.yaml"}

func TestSchemaAcceptsTheCorpus(t *testing.T) {
	written := map[string]bool{}
	for _, p := range schemaCorpus {
		if _, err := Load(p); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if err := verifySchema(t, mustJSON(t, p)); err != nil {
			t.Errorf("%s: %v", p, err)
		}
		collectKeys(reflect.TypeOf(Config{}), readNode(t, p), written)
	}
	eachProperty(t, func(owner, name string, _ map[string]any, _ bool) {
		if !written[owner+"."+name] {
			t.Errorf("%s.%s: no config of the corpus writes it (add it to testdata/schema)", owner, name)
		}
	})
}

// collectKeys は、設定に書いてある項目を <型>.<項目> で集める。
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

// 1 つの値だけを変えた設定でも、Load が通すならスキーマに合う。範囲・形・語彙の外の値をスキーマが断るなら、Load も断る (ADR 0137)。
func TestSchemaIsNotStricterThanLoad(t *testing.T) {
	common := []string{"null", `""`, "0", "-1", "7", "0.5", "1.5", "true", "yes", "x", "/x/", "7d", "[]", "{}", "[1]", "[x, x]"}
	scalars := []string{"null", `""`, "0", "-1", "0.5", "true", "x", "7d", "[]"}                                                             // 数と文字列に当てる分 (型の違いは少しだけ)
	numbers := []string{"1", "2", "3", "8", "14", "24", "60", "64", "90", "100", "128", "365", "399", "499", "599", "10000", "65535", "1.0"} // 検証の上限の値 (スキーマの上限がこれより小さければ落ちる)
	texts := []string{`"y"`, "X", "x/y", "a:b", "0d", "1h30m", "2099-01-01", `"0"`, `"a b"`}
	parse := func(l []string) []*yaml.Node {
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
	base := [3][]*yaml.Node{parse(common), parse(append(numbers, scalars...)), parse(append(append(texts, "/x/", "yes"), scalars...))}
	const workers = 4 // 1 つの値ごとに設定を読み直すので、並べて流す
	var tried, accepted atomic.Int64
	t.Run("mutate", func(t *testing.T) {
		for w := 0; w < workers; w++ {
			t.Run(fmt.Sprint(w), func(t *testing.T) {
				t.Parallel()
				f, nth := filepath.Join(t.TempDir(), "c.yaml"), 0
				var walk func(root, n *yaml.Node)
				walk = func(root, n *yaml.Node) {
					for i, c := range n.Content {
						if n.Kind == yaml.MappingNode && i%2 == 0 {
							continue
						}
						if nth++; nth%workers == w {
							values := base[0]
							if c.Tag == "!!int" || c.Tag == "!!float" {
								values = base[1]
							} else if c.Tag == "!!str" {
								values = base[2]
							}
							for _, v := range values {
								n.Content[i] = v
								writeNode(t, f, root)
								tried.Add(1)
								if checkSchemaAccepts(t, f) {
									accepted.Add(1)
								}
							}
							n.Content[i] = c
						}
						walk(root, c)
					}
				}
				for _, p := range schemaCorpus[:2] {
					for _, part := range splitChecks(t, readNode(t, p), f) {
						walk(part[0], part[1])
					}
				}
			})
		}
	})
	if tried.Load() < 10000 || accepted.Load() < 2000 {
		t.Fatalf("tried %d, accepted %d", tried.Load(), accepted.Load())
	}
}

// splitChecks は、設定を「checks: の無いもの」と「checks: の節 1 つだけのもの」に分ける (設定と、その中の変える所の組)。
// 読む量を減らして速くするため。ほかの節が要る節 (1 つだけでは読めないもの) は、分けずに全部を持つ。
func splitChecks(t *testing.T, root *yaml.Node, f string) [][2]*yaml.Node {
	t.Helper()
	at := -1
	for i := 0; i < len(root.Content); i += 2 {
		if root.Content[i].Value == "checks" {
			at = i
		}
	}
	if at < 0 {
		return [][2]*yaml.Node{{root, root}}
	}
	none, checks := *root, root.Content[at+1]
	none.Content = slices.Delete(slices.Clone(root.Content), at, at+2)
	out := [][2]*yaml.Node{{&none, &none}}
	for i := 0; i < len(checks.Content); i += 2 {
		one, section := *root, *checks
		one.Content = slices.Clone(root.Content)
		section.Content = []*yaml.Node{checks.Content[i], checks.Content[i+1]}
		one.Content[at+1] = &section
		writeNode(t, f, &one)
		if _, err := Load(f); err == nil {
			out = append(out, [2]*yaml.Node{&one, &section})
		} else {
			out = append(out, [2]*yaml.Node{root, checks.Content[i+1]})
		}
	}
	return out
}

func writeNode(t *testing.T, path string, root *yaml.Node) {
	t.Helper()
	b, err := yaml.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// 例外は 3 つだけ (asRead)。Load が通し、スキーマが断ることを、名指しで固定する (どちらかが変わったら例外から外す)。
func TestSchemaExceptions(t *testing.T) {
	head := "name: a\nstore: dir:///tmp/x\nprofiles: {d: {window: 1h, checks: [root_usage]}}\n"
	src := "sources: [{id: t, kind: cloudtrail-lookup}]\n"
	for name, body := range map[string]string{
		"整数の項目の小数は切り捨てて読む":                 head + src + "checks: {waf_review: {days: 7.9}}\n",
		"並びの中の null は捨てて読む":                head + src + "checks: {waf_review: {rate_path_groups: [null, /a]}}\n",
		"cloudwatch-logs 用の項目は、ほかの種類では見ない": head + "sources: [{id: t, kind: cloudtrail-lookup, format: bogus, expected_match_rate: 5}]\n",
	} {
		p := write(t, body)
		if _, err := Load(p); err != nil {
			t.Errorf("%s: Load が断るようになった (例外から外す): %v", name, err)
		}
		if err := verifySchema(t, mustJSON(t, p)); err == nil {
			t.Errorf("%s: スキーマが通すようになった (例外から外す)", name)
		}
	}
}

// default のある項目は、書かないのと default の値を書くのとで、設定の意味が同じ。
func TestSchemaDefaultsAreWhatLoadUses(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range schemaCorpus[:2] {
		root := readNode(t, p)
		var walk func(rt reflect.Type, n *yaml.Node, overrides bool)
		walk = func(rt reflect.Type, n *yaml.Node, overrides bool) {
			for rt.Kind() == reflect.Pointer {
				rt = rt.Elem()
			}
			switch {
			case rt.Kind() == reflect.Map && n.Kind == yaml.MappingNode:
				for i := 1; i < len(n.Content); i += 2 {
					walk(rt.Elem(), n.Content[i], overrides)
				}
			case rt.Kind() == reflect.Slice && n.Kind == yaml.SequenceNode:
				for _, c := range n.Content {
					walk(rt.Elem(), c, overrides)
				}
			case rt.Kind() == reflect.Struct && n.Kind == yaml.MappingNode && rt != reflect.TypeOf(yaml.Node{}):
				fields, _ := jsonschema.YAMLFields(rt)
				for i := 0; i+1 < len(n.Content); i += 2 {
					for _, f := range fields {
						if f.Name != n.Content[i].Value {
							continue
						}
						tag, ok := f.Tag("default")
						if ok && !overrides {
							ft := f.Field.Type
							if ft.Kind() == reflect.Pointer {
								ft = ft.Elem()
							}
							v, err := jsonschema.TagValue(ft, tag, schemaValues)
							if err != nil {
								t.Fatal(err)
							}
							old := n.Content
							var def yaml.Node
							if err := def.Encode(v); err != nil {
								t.Fatal(err)
							}
							n.Content = slices.Clone(old)
							n.Content[i+1] = &def
							with, werr := loadNode(t, root)
							n.Content = slices.Delete(slices.Clone(old), i, i+2)
							without, oerr := loadNode(t, root)
							n.Content = old
							at := rt.Name() + "." + f.Name
							if (werr == nil) != (oerr == nil) || werr == nil && !reflect.DeepEqual(with, without) {
								t.Errorf("%s: the default %v is not what Load uses when it is left out (%v / %v)", at, v, werr, oerr)
							} else if werr == nil {
								seen[at] = true
							}
						}
						walk(f.Field.Type, n.Content[i+1], overrides || rt == reflect.TypeOf(Profile{}) && f.Name == "overrides")
					}
				}
			}
		}
		walk(reflect.TypeOf(Config{}), root, false)
	}
	eachProperty(t, func(owner, name string, p map[string]any, _ bool) {
		if _, ok := p["default"]; ok && !seen[owner+"."+name] {
			t.Errorf("%s.%s: the default was never compared", owner, name)
		}
	})
}

// loadNode は設定を読み、書いた形のまま持つ項目 (…Raw と checksRaw) を空にして返す (意味だけを比べる)。
func loadNode(t *testing.T, root *yaml.Node) (*Config, error) {
	t.Helper()
	f := filepath.Join(t.TempDir(), "c.yaml")
	writeNode(t, f, root)
	c, err := Load(f)
	if err != nil {
		return nil, err
	}
	c.checksRaw, c.Path = Checks{}, ""
	c.Allowlist = strings.TrimPrefix(c.Allowlist, filepath.Dir(f))
	c.IPRanges = strings.TrimPrefix(c.IPRanges, filepath.Dir(f))
	c.IPOrgs = strings.TrimPrefix(c.IPOrgs, filepath.Dir(f))
	for i := range c.Sources {
		s := &c.Sources[i]
		clearRaw(reflect.ValueOf(s).Elem())
		if s.Request != nil {
			clearRaw(reflect.ValueOf(s.Request).Elem())
		}
		if s.PartLength() == time.Hour {
			s.Parts = "" // 書いた値のまま持ち、使う所で長さにする
		}
	}
	for n, p := range c.Profiles {
		clearRaw(reflect.ValueOf(&p).Elem())
		c.Profiles[n] = p
	}
	return c, nil
}

func clearRaw(v reflect.Value) {
	for i := 0; i < v.NumField(); i++ {
		if strings.HasSuffix(v.Type().Field(i).Name, "Raw") {
			v.Field(i).SetZero()
		}
	}
}

var compiledSchema = sync.OnceValues(func() (*jsonschema.Compiled, error) {
	b, _ := schemas.Lookup(ConfigSchema)
	return jsonschema.Compile(b)
})

func verifySchema(t testing.TB, doc []byte) error {
	t.Helper()
	c, err := compiledSchema()
	if err != nil {
		t.Fatal(err)
	}
	return c.Verify(doc)
}

// checkSchemaAccepts は、Load が通す設定がスキーマにも合うことを確かめる (Load が通したかを返す)。
// JSON にできないもの (YAML の .nan・.inf、独自のタグ) は確かめない。
func checkSchemaAccepts(t testing.TB, path string) bool {
	t.Helper()
	if _, err := Load(path); err != nil {
		return false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	v, err := nodeValue(&doc)
	if errors.Is(err, errNotJSON) {
		return true
	} else if err != nil {
		t.Fatal(err)
	}
	first := verifyValue(t, v)
	if first == nil {
		return true
	}
	if err := verifyValue(t, asRead(reflect.TypeOf(Config{}), v)); err != nil {
		t.Errorf("Load は通すが、スキーマに合わない: %v\n--- config ---\n%s", err, b)
	}
	return true
}

func verifyValue(t testing.TB, v any) error {
	t.Helper()
	j, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return verifySchema(t, j)
}

// logsOnlyFields は、cloudwatch-logs でないソースでは検証されずに読み飛ばされる項目。
var logsOnlyFields = []string{"stream_prefix", "log_group", "format", "regex", "yields", "fields", "expected_match_rate", "sample_lines", "strip_path_prefix", "resources", "max_scan_gb", "request", "path_ids", "expected_complete_rate"}

// asRead は、読み込みが黙って読み替える 3 つの書き方を、読み替えた後の値にする。
// 決定 (ADR 0137): この 3 つだけが「Load が通す設定はスキーマにも合う」の例外 (書き間違いなので、スキーマは誤りと示す)。
//   - 整数の項目の小数 (切り捨て)、並びの中の null (捨てる)、cloudwatch-logs でないソースに書いた cloudwatch-logs 用の項目 (見ない)
func asRead(rt reflect.Type, v any) any {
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
				out = append(out, asRead(rt.Elem(), e))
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
			if rt == reflect.TypeOf(Source{}) && x["kind"] != KindCloudWatchLogs && slices.Contains(logsOnlyFields, k) {
				continue
			}
			et := types[k]
			if rt.Kind() == reflect.Map {
				et = rt.Elem()
			}
			if et != nil {
				e = asRead(et, e)
			}
			out[k] = e
		}
		return out
	}
	return v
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

func readNode(t *testing.T, path string) *yaml.Node {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Content[0]
}

func mustJSON(t *testing.T, path string) []byte {
	t.Helper()
	v, err := nodeValue(readNode(t, path))
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
