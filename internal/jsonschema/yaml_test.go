package jsonschema

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

type yamlBand struct {
	Days  int     `yaml:"days" desc:"日数" default:"14" minimum:"1"`
	Ratio float64 `yaml:"ratio" desc:"割合" default:"0.5" exclusiveMinimum:"0" maximum:"1"`
}

// yamlWords は独自の読み方を持つ型の代わり (一覧か、all の 1 語)。
type yamlWords []string

type yamlEntry struct {
	Path string         `yaml:"path" jsonschema:"required" desc:"パス" pattern:"^/"`
	Set  map[string]int `yaml:"set" desc:"補う値" unset:"補わない" minimum:"100" maximum:"599"`
}

type yamlSample struct {
	Name    string        `yaml:"name" jsonschema:"required" desc:"名前"`
	Region  string        `yaml:"region" desc:"リージョン" default:"@region"`
	Mode    string        `yaml:"mode" desc:"読み方" unset:"今まで" jsonschema:"enum=@modes"`
	Level   string        `yaml:"level" desc:"下限" unset:"下限なし" jsonschema:"enum=high|low,nonempty"`
	Parsed  time.Duration `yaml:"-"`
	Window  string        `yaml:"window" desc:"窓" default:"10m" pattern:"@duration"`
	Account string        `yaml:"account" desc:"アカウント" unset:"見ない" pattern:"^[0-9]{12}$"`
	Rate    *float64      `yaml:"rate" desc:"閾値" default:"0.8" exclusiveMinimum:"0" maximum:"1"`
	Free    int           `yaml:"free" desc:"上限" unset:"上限なし" minimum:"0" maximum:"@max"`
	On      bool          `yaml:"on" desc:"切り替え" unset:"切" template:"true"`
	Band    yamlBand      `yaml:",inline" desc.days:"この節の日数" default.days:"7"`
	Codes   []int         `yaml:"codes" desc:"番号" unset:"見ない" template:"400|401" minimum:"400" maximum:"499" maxItems:"3"`
	Words   yamlWords     `yaml:"words" desc:"語" unset:"見ない" template:"all"`
	Entries []yamlEntry   `yaml:"entries" desc:"入口"  unset:"見ない"`
	One     *yamlEntry    `yaml:"one,omitempty" desc:"1 つ" unset:"見ない"`
	hidden  string
}

func yamlOptions() Options {
	return Options{Title: "sample", YAML: true,
		Values: map[string]any{"region": "ap-northeast-1", "modes": []string{"hourly"}, "duration": "^[0-9]+[mhd]$", "max": 24},
		Types: map[reflect.Type]json.RawMessage{
			reflect.TypeOf(yamlWords{}): json.RawMessage(`{"anyOf":[{"const":"all"},{"type":"array","items":{"type":"string"}},{"type":"null"}]}`)}}
}

// 設定 (YAML で書く入力) のスキーマは、書かないときの動き・既定値・雛形の値を分けて持つ。
func TestGenerateYAML(t *testing.T) {
	_ = yamlSample{hidden: "x"}
	got, err := Generate(yamlSample{}, yamlOptions())
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Properties map[string]map[string]any `json:"properties"`
		Required   []string                  `json:"required"`
		Additional any                       `json:"additionalProperties"`
		Defs       map[string]map[string]any `json:"$defs"`
	}
	if err := json.Unmarshal(got, &doc); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(doc.Required, []string{"name"}) || doc.Additional != false {
		t.Fatalf("required %v, additionalProperties %v", doc.Required, doc.Additional)
	}
	for _, c := range []struct {
		prop, key string
		want      any
	}{
		{"region", "default", "ap-northeast-1"}, {"region", "description", "リージョン"}, {"region", UnsetKeyword, nil},
		{"mode", UnsetKeyword, "今まで"}, {"mode", "default", nil},
		{"rate", "default", 0.8}, {"window", "default", "10m"},
		{"on", TemplateKeyword, true}, {"on", "default", nil}, {"on", UnsetKeyword, "切"},
		{"days", "description", "この節の日数"}, {"days", "default", 7.0}, {"ratio", "description", "割合"},
		{"codes", TemplateKeyword, []any{400.0, 401.0}}, {"codes", "maxItems", 3.0}, {"words", TemplateKeyword, "all"},
	} {
		if v := doc.Properties[c.prop][c.key]; !reflect.DeepEqual(v, c.want) {
			t.Errorf("%s.%s = %#v, want %#v", c.prop, c.key, v, c.want)
		}
	}
	if doc.Defs["yamlEntry"]["additionalProperties"] != false {
		t.Errorf("nested objects must be closed too: %v", doc.Defs["yamlEntry"])
	}
	for d, ok := range map[string]bool{
		`{"name":"a"}`: true,
		`{}`:           false, `{"name":""}`: false, `{"name":null}`: false,
		// YAML の読み込みは、文字列の項目に書いた引用符の無い数も文字列として読む
		`{"name":2024}`: true, `{"name":"a","account":123456789012}`: true, `{"name":"a","account":"12"}`: false,
		`{"name":"a","window":5}`: false, `{"name":"a","window":"5x"}`: false, `{"name":"a","window":"5m"}`: true,
		// 書かないのと同じ値 (null・0・空文字) は、範囲や語彙の外でも通す
		`{"name":"a","days":0}`: true, `{"name":"a","days":null}`: true, `{"name":"a","days":-1}`: false, `{"name":"a","days":1.5}`: false,
		`{"name":"a","mode":""}`: true, `{"name":"a","mode":"daily"}`: false, `{"name":"a","window":""}`: true, `{"name":"a","window":null}`: true,
		// ポインタの項目の 0 は書いた値。nonempty は空と null を断る
		`{"name":"a","rate":0}`: false, `{"name":"a","rate":null}`: true, `{"name":"a","rate":1}`: true, `{"name":"a","rate":1.1}`: false,
		`{"name":"a","level":""}`: false, `{"name":"a","level":null}`: false, `{"name":"a","level":"low"}`: true,
		`{"name":"a","ratio":-0.1}`: false, `{"name":"a","ratio":0}`: true, `{"name":"a","free":24}`: true, `{"name":"a","free":25}`: false,
		`{"name":"a","on":"yes"}`: true, `{"name":"a","on":"true"}`: false, `{"name":"a","on":1}`: false,
		`{"name":"a","codes":[400]}`: true, `{"name":"a","codes":[0]}`: false, `{"name":"a","codes":[400,401,402,403]}`: false, `{"name":"a","codes":null}`: true,
		`{"name":"a","words":"all"}`: true, `{"name":"a","words":"some"}`: false,
		`{"name":"a","entries":[{"path":"/a","set":{"status":404}}]}`: true, `{"name":"a","entries":[{"path":"a"}]}`: false,
		`{"name":"a","entries":[{"path":"/a","set":{"status":99}}]}`: false, `{"name":"a","entries":[{}]}`: false,
		`{"name":"a","one":null}`: true,
		`{"name":"a","typo":1}`:   false, `{"name":"a","entries":[{"path":"/a","typo":1}]}`: false,
	} {
		if err := Verify(got, []byte(d)); (err == nil) != ok {
			t.Errorf("%s: %v", d, err)
		}
	}
}

// 引けない名前・型に合わない値・両方書いた項目は、黙って落とさずエラーにする。
func TestGenerateYAMLRejects(t *testing.T) {
	for name, v := range map[string]any{
		"no yaml tag": struct{ A int }{},
		"unknown value": struct {
			A int `yaml:"a" maximum:"@none"`
		}{},
		"bad default": struct {
			A int `yaml:"a" default:"x"`
		}{},
		"minimum on a text": struct {
			A string `yaml:"a" minimum:"1"`
		}{},
		"pattern on a count": struct {
			A int `yaml:"a" pattern:"^1$"`
		}{},
		"broken pattern": struct {
			A string `yaml:"a" pattern:"("`
		}{},
		"default and unset": struct {
			A int `yaml:"a" default:"1" unset:"x"`
		}{},
		"override of nothing": struct {
			B yamlBand `yaml:",inline" desc.none:"x"`
		}{},
	} {
		if out, err := Generate(v, yamlOptions()); err == nil {
			t.Errorf("%s: want an error, got\n%s", name, out)
		}
	}
	// 出力のスキーマ (json) では、設定のタグを使えない
	if _, err := Generate(struct {
		A int `json:"a" default:"1"`
	}{}, Options{}); err == nil {
		t.Error("default is for YAML input only")
	}
}

func TestTagValue(t *testing.T) {
	values := map[string]any{"list": []string{"a", "b"}}
	for _, c := range []struct {
		zero any
		tag  string
		want any
	}{{"", "3d", "3d"}, {0, "3", 3}, {0.0, "0.5", 0.5}, {false, "true", true}, {[]string{}, "a|b", []string{"a", "b"}}, {[]int{}, "1|2", []int{1, 2}},
		{yamlWords{}, "all", yamlWords{"all"}}, {[]string{}, "@list", []string{"a", "b"}}, {(*float64)(nil), "0.5", 0.5}, {(*int)(nil), "3", 3}} {
		if got, err := TagValue(reflect.TypeOf(c.zero), c.tag, values); err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%T %q: %#v, %v", c.zero, c.tag, got, err)
		}
	}
	for _, c := range []struct {
		zero any
		tag  string
	}{{0, "x"}, {false, "yes"}, {struct{}{}, "x"}, {"", "@none"}, {0, "@list"}} {
		if got, err := TagValue(reflect.TypeOf(c.zero), c.tag, values); err == nil {
			t.Errorf("%T %q: want an error, got %#v", c.zero, c.tag, got)
		}
	}
}

func TestVerifyRanges(t *testing.T) {
	for _, c := range []struct {
		schema, doc string
		ok          bool
	}{
		{`{"minimum":1}`, `1`, true}, {`{"minimum":1}`, `0.9`, false}, {`{"maximum":1}`, `1.1`, false}, {`{"exclusiveMinimum":0}`, `0`, false},
		{`{"exclusiveMaximum":1}`, `1`, false}, {`{"exclusiveMaximum":1}`, `0.9`, true}, {`{"minimum":1}`, `"a"`, true},
		{`{"maxItems":1}`, `[1,2]`, false}, {`{"maxItems":1}`, `[1]`, true}, {`{"enum":[null,0,""]}`, `0`, true}, {`{"enum":[null,0,""]}`, `null`, true},
		{`{"enum":[null,0]}`, `false`, false}, {`{"type":"object","additionalProperties":false}`, `{"a":1}`, false},
		{`{"minimum":"1"}`, `1`, false}, {`{"x-arata-unset":"a","x-arata-template":[1],"default":1}`, `2`, true}, {`{"x-other":1}`, `2`, false},
	} {
		if err := Verify([]byte(c.schema), []byte(c.doc)); (err == nil) != c.ok {
			t.Errorf("%s with %s: %v", c.schema, c.doc, err)
		}
	}
	if err := Verify([]byte(`{"type":"object","additionalProperties":false}`), []byte(`{"typo":1}`)); err == nil || !strings.Contains(err.Error(), "typo") {
		t.Errorf("the error must name the unknown key: %v", err)
	}
}
