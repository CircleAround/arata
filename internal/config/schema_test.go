package config

import (
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/CircleAround/arata/internal/jsonschema"
	"github.com/CircleAround/arata/internal/jsonschema/schematest"
)

var update = flag.Bool("update", false, "スキーマのファイルを更新する")

// TestConfigSchema は schemas/config.schema.json を設定の型から作ったものに固定する (ADR 0137)。
func TestConfigSchema(t *testing.T) {
	o := SchemaOptions()
	schematest.Golden(t, schematest.Spec{Name: ConfigSchema, Version: ConfigSchemaVersion, Type: Config{}, Description: ConfigSchemaDescription, Input: &o}, *update)
}

// 値を持つ項目には説明があり、書かないときの動き (default か x-arata-unset) も分かる。
func TestEveryConfigFieldIsDescribed(t *testing.T) { schemaInput.Described(t, 350) }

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
var schemaCorpus = []string{"testdata/schema/app.yaml", "testdata/schema/trail-s3.yaml", "testdata/schema/app-ip.yaml", "../../examples/arata.yaml", "../../examples/arata-trail-s3.yaml", "../../examples/audit-repo/aws/prod/arata.yaml", "../../examples/audit-repo/aws/staging/arata.yaml", "../scaffold/testdata/config.yaml"}

func TestSchemaAcceptsTheCorpus(t *testing.T) { schemaInput.Corpus(t, schemaCorpus...) }

// 1 つの値だけを変えた設定でも、Load が通すならスキーマに合う。範囲・形・語彙の外の値をスキーマが断るなら、Load も断る (ADR 0137)。
func TestSchemaIsNotStricterThanLoad(t *testing.T) {
	tried, accepted := schemaInput.Mutate(t, func(t *testing.T) [][2]*yaml.Node {
		var out [][2]*yaml.Node
		for _, p := range schemaCorpus[:2] {
			out = append(out, splitChecks(t, schematest.ReadNode(t, p))...)
		}
		return out
	})
	if tried < 10000 || accepted < 2000 {
		t.Fatalf("tried %d, accepted %d", tried, accepted)
	}
}

// splitChecks は、設定を「checks: の無いもの」と「checks: の節 1 つだけのもの」に分ける (設定と、その中の変える所の組)。
// 読む量を減らして速くするため。ほかの節が要る節 (1 つだけでは読めないもの) は、分けずに全部を持つ。
// 口の定義 (endpoints:・endpoint_groups:。ADR 0153) は、その節が引く名前だけを残す (どの検査からも使われない口は誤りなので、全部は持てない)。
func splitChecks(t *testing.T, root *yaml.Node) [][2]*yaml.Node {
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
	checks := root.Content[at+1]
	none := withEndpointsOf(root, at, nil)
	out := [][2]*yaml.Node{{none, none}}
	for i := 0; i < len(checks.Content); i += 2 {
		section := *checks
		section.Content = []*yaml.Node{checks.Content[i], checks.Content[i+1]}
		one := withEndpointsOf(root, at, &section)
		if schemaInput.Load(t, schematest.Marshal(t, one)) == nil {
			out = append(out, [2]*yaml.Node{one, &section})
		} else {
			out = append(out, [2]*yaml.Node{root, checks.Content[i+1]})
		}
	}
	return out
}

// withEndpointsOf は、root の checks: (at の位置) を section に替え (nil なら checks: を消す)、口と束の定義を section が引く名前だけにした設定を返す。
func withEndpointsOf(root *yaml.Node, at int, section *yaml.Node) *yaml.Node {
	used := map[string]bool{}
	var collect func(n *yaml.Node)
	collect = func(n *yaml.Node) {
		if n.Kind == yaml.ScalarNode {
			used[n.Value] = true
		}
		for _, c := range n.Content {
			collect(c)
		}
	}
	if section != nil {
		collect(section)
	}
	// keep は、mapping n の、名前が used にある項目だけを残したもの (1 つも残らなければ nil)
	keep := func(n *yaml.Node, each func(*yaml.Node)) *yaml.Node {
		kept := *n
		kept.Content = nil
		for i := 0; i+1 < len(n.Content); i += 2 {
			if used[n.Content[i].Value] {
				kept.Content = append(kept.Content, n.Content[i], n.Content[i+1])
				if each != nil {
					each(n.Content[i+1])
				}
			}
		}
		if len(kept.Content) == 0 {
			return nil
		}
		return &kept
	}
	part := map[string]*yaml.Node{}
	for _, key := range []string{"endpoint_groups", "endpoints"} { // 束を先に: 束が引く口も残す
		for i := 0; i+1 < len(root.Content); i += 2 {
			if root.Content[i].Value == key {
				each := collect
				if key == "endpoints" {
					each = nil
				}
				part[key] = keep(root.Content[i+1], each)
			}
		}
	}
	out := *root
	out.Content = nil
	for i := 0; i+1 < len(root.Content); i += 2 {
		k, v := root.Content[i], root.Content[i+1]
		switch {
		case i == at && section == nil:
			continue
		case i == at:
			v = section
		case k.Value == "endpoints" || k.Value == "endpoint_groups":
			if v = part[k.Value]; v == nil {
				continue
			}
		}
		out.Content = append(out.Content, k, v)
	}
	return &out
}

// 例外は 3 つだけ (schematest.Input の asRead と、logsOnlyFields)。Load が通し、スキーマが断ることを、名指しで固定する (どちらかが変わったら例外から外す)。
func TestSchemaExceptions(t *testing.T) {
	head := "name: a\nstore: dir:///tmp/x\naudit_account: none\nprofiles: {d: {window: 1h, checks: [root_usage]}}\n"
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
		if err := schemaInput.VerifyNode(t, schematest.ReadNode(t, p)); err == nil {
			t.Errorf("%s: スキーマが通すようになった (例外から外す)", name)
		}
	}
}

// default のある項目は、書かないのと default の値を書くのとで、設定の意味が同じ。
func TestSchemaDefaultsAreWhatLoadUses(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range schemaCorpus[:2] {
		root := schematest.ReadNode(t, p)
		var walk func(rt reflect.Type, n *yaml.Node)
		walk = func(rt reflect.Type, n *yaml.Node) {
			for rt.Kind() == reflect.Pointer {
				rt = rt.Elem()
			}
			switch {
			case rt.Kind() == reflect.Map && n.Kind == yaml.MappingNode:
				for i := 1; i < len(n.Content); i += 2 {
					walk(rt.Elem(), n.Content[i])
				}
			case rt.Kind() == reflect.Slice && n.Kind == yaml.SequenceNode:
				for _, c := range n.Content {
					walk(rt.Elem(), c)
				}
			case rt.Kind() == reflect.Struct && n.Kind == yaml.MappingNode && rt != reflect.TypeOf(yaml.Node{}):
				fields, _ := jsonschema.YAMLFields(rt)
				for i := 0; i+1 < len(n.Content); i += 2 {
					for _, f := range fields {
						if f.Name != n.Content[i].Value {
							continue
						}
						tag, ok := f.Tag("default")
						if ok {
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
						walk(f.Field.Type, n.Content[i+1])
					}
				}
			}
		}
		walk(reflect.TypeOf(Config{}), root)
	}
	schemaInput.Each(t, func(owner, name string, p map[string]any, _ bool) {
		if _, ok := p["default"]; ok && !seen[owner+"."+name] {
			t.Errorf("%s.%s: the default was never compared", owner, name)
		}
	})
}

// loadNode は設定を読み、書いた形のまま持つ項目 (…Raw と checksRaw) を空にして返す (意味だけを比べる)。
func loadNode(t *testing.T, root *yaml.Node) (*Config, error) {
	t.Helper()
	f := write(t, string(schematest.Marshal(t, root)))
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

// logsOnlyFields は、cloudwatch-logs でないソースでは検証されずに読み飛ばされる項目。
var logsOnlyFields = []string{"stream_prefix", "log_group", "format", "regex", "yields", "fields", "expected_match_rate", "sample_lines", "strip_path_prefix", "resources", "max_scan_gb", "request", "path_ids", "expected_complete_rate"}

// schemaInput は、スキーマと Load を突き合わせる材料。
var schemaInput = schematest.Input{Name: ConfigSchema, Type: reflect.TypeOf(Config{}),
	Load: func(t testing.TB, body []byte) error {
		f, err := os.CreateTemp("", "arata-schema-*.yaml") // 総当たりで何万回も呼ぶので、t.TempDir は使わない
		if err != nil {
			t.Fatal(err)
		}
		defer os.Remove(f.Name())
		if _, err = f.Write(body); err == nil {
			err = f.Close()
		}
		if err != nil {
			t.Fatal(err)
		}
		_, err = Load(f.Name())
		return err
	},
	Unread: func(rt reflect.Type, item map[string]any, key string) bool {
		return rt == reflect.TypeOf(Source{}) && item["kind"] != KindCloudWatchLogs && slices.Contains(logsOnlyFields, key)
	},
}
