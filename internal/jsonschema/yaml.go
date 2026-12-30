package jsonschema

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// 設定 (YAML で書く入力) のスキーマ (ADR 0137)。出力のスキーマと違うところ:
//
//   - 項目の名前は yaml のタグから取る (`inline` は親に並べ、`-` は出さない)。タグの無い公開の項目はエラー
//   - 閉じた形にする (additionalProperties: false)。設定の読み込みも、知らないキーを誤りにするため
//   - 項目は書かなくてよい。書かなければならない項目だけ `jsonschema:"required"` と書く
//   - 書いても「書いていない」と同じになる値 (null・0・空文字。Go のゼロ値) は、範囲や語彙の外でも通す。
//     ポインタの項目の 0 と空文字は書いた値として扱う。ゼロ値も断る項目は `jsonschema:"nonempty"` と書く (required はこれを含む)
//   - YAML の読み込みの読み替え (文字列の項目に書いた引用符の無い数、真偽値の yes / on など) も通す
//
// タグ (値に `@名前` と書くと Options.Values から引く。並びは `a|b`):
//
//   - `desc:"説明"`、`default:"値"` (書かないときに効く値)、`unset:"文"` (書かないときの動き。x-arata-unset)、
//     `template:"値"` (雛形が書く値。既定ではない。x-arata-template)。default と unset はどちらか 1 つ
//   - `minimum`・`exclusiveMinimum`・`maximum`・`exclusiveMaximum`・`pattern`・`jsonschema:"enum=a|b"`。並びと表では要素に当てる。並びの数は `maxItems`
//   - inline の項目には、`desc.<項目>:"…"` のように、中の項目のタグを上書きして書ける (同じ型を、節ごとに違う説明と既定値で使うため)

// 注記のキーワード。
const (
	UnsetKeyword    = "x-arata-unset"
	TemplateKeyword = "x-arata-template"
)

// yamlOnlyTags は設定のスキーマでだけ使えるタグ。
var yamlOnlyTags = []string{"default", "unset", "template", "minimum", "exclusiveMinimum", "maximum", "exclusiveMaximum", "pattern", "maxItems"}

// 設定のスキーマが共通に使う $defs の名前 (Go の型の名前と重ならないよう小文字で始める)。
const (
	defText        = "text"
	defFlag        = "flag"
	defUnsetText   = "unset_text"
	defUnsetNumber = "unset_number"
)

var yamlDefs = map[string]schema{
	defText: {Description: "文字列。引用符の無い数や真偽値も、書いたとおりの文字列として読む", Type: []string{"string", "number", "boolean", "null"}},
	defFlag: {Description: "真偽値。YAML 1.1 の書き方 (yes / no / on / off) も読む", AnyOf: []*schema{{Type: []string{"boolean", "null"}},
		{Enum: words([]string{"y", "Y", "yes", "Yes", "YES", "on", "On", "ON", "n", "N", "no", "No", "NO", "off", "Off", "OFF"})}}},
	defUnsetText:   {Description: "書かないのと同じ値", Enum: []any{"", nil}},
	defUnsetNumber: {Description: "書かないのと同じ値", Enum: []any{0, nil}},
}

func (g *generator) yamlDef(name string) *schema {
	d := yamlDefs[name]
	g.defs[name] = &d
	return &schema{Ref: "#/$defs/" + name}
}

// TagValue はタグに書いた値を型 t の値にする。`@名前` なら values から引く。並びは `a|b`。
func TagValue(t reflect.Type, tag string, values map[string]any) (any, error) {
	if t.Kind() == reflect.Pointer {
		// 書かないことと 0 を分けるポインターの項目 (ADR 0151 の high_factor)。値は指す先の型で読み、指す先の値で返す
		return TagValue(t.Elem(), tag, values)
	}
	if name, ok := strings.CutPrefix(tag, "@"); ok {
		v, ok := values[name]
		if !ok {
			return nil, fmt.Errorf("no value is named %q", name)
		}
		rv := reflect.ValueOf(v)
		if !rv.IsValid() || rv.Kind() != t.Kind() && !(isNumber(rv.Kind()) && isNumber(t.Kind())) || !rv.CanConvert(t) {
			return nil, fmt.Errorf("the value %q is a %T, not a %s", name, v, t)
		}
		return rv.Convert(t).Interface(), nil
	}
	v := reflect.New(t).Elem()
	switch t.Kind() {
	case reflect.String:
		v.SetString(tag)
	case reflect.Bool:
		if tag != "true" && tag != "false" {
			return nil, fmt.Errorf("%q is not true or false", tag)
		}
		v.SetBool(tag == "true")
	case reflect.Int, reflect.Int64:
		n, err := strconv.ParseInt(tag, 10, 64)
		if err != nil {
			return nil, err
		}
		v.SetInt(n)
	case reflect.Float64:
		n, err := strconv.ParseFloat(tag, 64)
		if err != nil {
			return nil, err
		}
		v.SetFloat(n)
	case reflect.Slice:
		for _, s := range strings.Split(tag, "|") {
			e, err := TagValue(t.Elem(), s, nil)
			if err != nil {
				return nil, err
			}
			v = reflect.Append(v, reflect.ValueOf(e))
		}
	default:
		return nil, fmt.Errorf("a tag cannot hold a %s", t)
	}
	return v.Interface(), nil
}

func isNumber(k reflect.Kind) bool {
	return k == reflect.Int || k == reflect.Int64 || k == reflect.Float64
}

// YAMLField は設定の構造体の項目 1 つ (inline は展開した後)。
type YAMLField struct {
	Name  string
	Field reflect.StructField
	// Index は、列挙した構造体からの位置 (reflect.Value.FieldByIndex)。
	Index []int
	// over は inline の親が書いた上書き (`desc.<項目>` など。key はタグの名前)。
	over map[string]string
}

// Tag は項目のタグ key の値。inline の親の上書きがあればそれ。default と unset は、どちらかの上書きがあれば中の両方を消す。
func (f YAMLField) Tag(key string) (string, bool) {
	if v, ok := f.over[key]; ok {
		return v, true
	}
	if key == "default" || key == "unset" {
		for _, k := range []string{"default", "unset"} {
			if _, ok := f.over[k]; ok {
				return "", false
			}
		}
	}
	return f.Field.Tag.Lookup(key)
}

// YAMLFields は構造体 t の項目を定義の順に並べる (inline は親に並べ、`-` と公開していない項目は除く)。
func YAMLFields(t reflect.Type) ([]YAMLField, error) {
	var out []YAMLField
	seen := map[string]bool{}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag, tagged := f.Tag.Lookup("yaml")
		if tag == "-" || !f.IsExported() {
			continue
		}
		name, opts, _ := strings.Cut(tag, ",")
		add := []YAMLField{{Name: name, Field: f, Index: []int{i}}}
		if slices.Contains(strings.Split(opts, ","), "inline") {
			inner, err := YAMLFields(f.Type)
			if err != nil {
				return nil, err
			}
			over, err := overrides(f.Tag)
			if err != nil {
				return nil, fmt.Errorf("%s.%s: %w", t, f.Name, err)
			}
			for j := range inner {
				e := &inner[j]
				e.Index = append([]int{i}, e.Index...)
				if o := over[e.Name]; o != nil {
					e.over = o
					delete(over, e.Name)
				}
			}
			for n := range over {
				return nil, fmt.Errorf("%s.%s: a tag overrides %q, which %s does not have", t, f.Name, n, f.Type)
			}
			add = inner
		} else if !tagged || name == "" {
			return nil, fmt.Errorf("%s.%s: a yaml tag with a name is required", t, f.Name)
		}
		for _, e := range add {
			if seen[e.Name] {
				return nil, fmt.Errorf("%s.%s: the name %q is used twice", t, f.Name, e.Name)
			}
			seen[e.Name] = true
			out = append(out, e)
		}
	}
	return out, nil
}

var tagPair = regexp.MustCompile(`^ *([^ :"]+):("(?:[^"\\]|\\.)*")`)

// overrides は、inline の項目のタグから `<タグ>.<項目>:"値"` を集める (項目 → タグ → 値)。
func overrides(tag reflect.StructTag) (map[string]map[string]string, error) {
	out := map[string]map[string]string{}
	for rest := string(tag); strings.TrimSpace(rest) != ""; {
		m := tagPair.FindStringSubmatch(rest)
		if m == nil {
			return nil, fmt.Errorf("broken tag near %q", rest)
		}
		rest = rest[len(m[0]):]
		key, name, ok := strings.Cut(m[1], ".")
		if !ok {
			continue
		}
		v, err := strconv.Unquote(m[2])
		if err != nil {
			return nil, fmt.Errorf("tag %s: %w", m[1], err)
		}
		if out[name] == nil {
			out[name] = map[string]string{}
		}
		out[name][key] = v
	}
	return out, nil
}

func (g *generator) yamlObject(t reflect.Type) (*schema, error) {
	fields, err := YAMLFields(t)
	if err != nil {
		return nil, err
	}
	s := &schema{Type: "object", AdditionalProperties: false}
	for _, f := range fields {
		ps, required, err := g.yamlField(f)
		if err != nil {
			return nil, fmt.Errorf("%s.%s: %w", t, f.Field.Name, err)
		}
		s.Properties = append(s.Properties, property{f.Name, ps})
		if required {
			s.Required = append(s.Required, f.Name)
		}
	}
	return s, nil
}

// limits は値 1 つに当てる条件。
type limits struct {
	enum                       []any
	pattern                    string
	min, exMin, max, exMax     *float64
	nonempty, explicitZero, in bool // explicitZero はポインタ (ゼロ値も書いた値)、in は並びと表の要素
}

func (l limits) numeric() bool {
	return l.min != nil || l.exMin != nil || l.max != nil || l.exMax != nil
}

func (l limits) allowsZero() bool {
	return !(l.min != nil && *l.min > 0 || l.exMin != nil && *l.exMin >= 0 || l.max != nil && *l.max < 0 || l.exMax != nil && *l.exMax <= 0)
}

func (g *generator) yamlField(f YAMLField) (s *schema, required bool, err error) {
	var l limits
	if tag, _ := f.Tag("jsonschema"); tag != "" {
		for _, part := range strings.Split(tag, ",") {
			switch key, value, _ := strings.Cut(part, "="); {
			case part == "required":
				required, l.nonempty = true, true
			case part == "nonempty":
				l.nonempty = true
			case key == "enum" && value != "":
				v, err := TagValue(reflect.TypeOf([]string{}), value, g.o.Values)
				if err != nil {
					return nil, false, fmt.Errorf("enum: %w", err)
				}
				l.enum = words(v.([]string))
			default:
				return nil, false, fmt.Errorf("jsonschema tag %q is not supported in a YAML input", part)
			}
		}
	}
	for key, dst := range map[string]**float64{"minimum": &l.min, "exclusiveMinimum": &l.exMin, "maximum": &l.max, "exclusiveMaximum": &l.exMax} {
		if *dst, err = g.bound(f, key); err != nil {
			return nil, false, err
		}
	}
	if p, ok := f.Tag("pattern"); ok {
		v, err := TagValue(reflect.TypeOf(""), p, g.o.Values)
		if err != nil {
			return nil, false, fmt.Errorf("pattern: %w", err)
		}
		l.pattern = v.(string)
		if _, err := regexp.Compile(l.pattern); err != nil || l.pattern == "" {
			return nil, false, fmt.Errorf("pattern %q is not a regular expression", l.pattern)
		}
	}
	t := f.Field.Type
	if t.Kind() == reflect.Pointer {
		t, l.explicitZero = t.Elem(), true
	}
	if s, err = g.yamlType(t, l); err != nil {
		return nil, false, err
	}
	if s.MaxItems, err = orNil(g.bound(f, "maxItems")); err != nil {
		return nil, false, err
	}
	if s.MaxItems != nil && s.Items == nil {
		return nil, false, fmt.Errorf("maxItems is only for lists")
	}
	s.Description, _ = f.Tag("desc")
	var hasDefault, hasUnset bool
	if s.Default, hasDefault, err = g.annotation(f, t, "default"); err != nil {
		return nil, false, err
	}
	if s.Template, _, err = g.annotation(f, t, "template"); err != nil {
		return nil, false, err
	}
	if s.Unset, hasUnset = f.Tag("unset"); hasDefault && hasUnset {
		return nil, false, fmt.Errorf("write either default or unset, not both")
	}
	return s, required, nil
}

func orNil(n *float64, err error) (any, error) {
	if n == nil {
		return nil, err
	}
	return *n, err
}

func (g *generator) bound(f YAMLField, key string) (*float64, error) {
	tag, ok := f.Tag(key)
	if !ok {
		return nil, nil
	}
	v, err := TagValue(reflect.TypeOf(0.0), tag, g.o.Values)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", key, err)
	}
	n := v.(float64)
	return &n, nil
}

// annotation は default・template の値。手で書いたスキーマの型は、タグに書いた語のまま出す (読み込む前の形)。
func (g *generator) annotation(f YAMLField, t reflect.Type, key string) (any, bool, error) {
	tag, ok := f.Tag(key)
	if !ok {
		return nil, false, nil
	}
	if _, custom := g.o.Types[t]; custom {
		return tag, true, nil
	}
	v, err := TagValue(t, tag, g.o.Values)
	if err != nil {
		return nil, false, fmt.Errorf("%s: %w", key, err)
	}
	return v, true, nil
}

func (g *generator) yamlType(t reflect.Type, l limits) (*schema, error) {
	if raw, ok := g.o.Types[t]; ok {
		s := &schema{}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(s); err != nil {
			return nil, fmt.Errorf("the schema written for %s: %w", t, err)
		}
		if l.enum != nil && s.Type == "string" {
			s.Enum, l.enum = l.enum, nil
		}
		if l.enum != nil || l.pattern != "" || l.numeric() {
			return nil, fmt.Errorf("%s has its own schema; the tags cannot limit it", t)
		}
		return s, nil
	}
	text, number := t.Kind() == reflect.String, isNumber(t.Kind())
	container := t.Kind() == reflect.Slice || t.Kind() == reflect.Map
	if (l.enum != nil || l.pattern != "") && !text && !container || l.numeric() && !number && !container {
		return nil, fmt.Errorf("the limits in the tags do not fit a %s", t)
	}
	optional := !l.nonempty && !l.in
	switch t.Kind() {
	case reflect.String:
		return g.yamlText(l, optional), nil
	case reflect.Bool:
		return g.yamlDef(defFlag), nil
	case reflect.Int, reflect.Int64, reflect.Float64:
		name := "integer"
		if t.Kind() == reflect.Float64 {
			name = "number"
		}
		s := &schema{Type: name, Minimum: deref(l.min), ExclusiveMinimum: deref(l.exMin), Maximum: deref(l.max), ExclusiveMaximum: deref(l.exMax)}
		if optional && !l.explicitZero && !l.allowsZero() {
			return &schema{AnyOf: []*schema{s, g.yamlDef(defUnsetNumber)}}, nil
		}
		if optional {
			s.Type = []string{name, "null"}
		}
		return s, nil
	case reflect.Slice, reflect.Map:
		inner := l
		inner.in, inner.nonempty, inner.explicitZero = true, false, false
		elem := t.Elem()
		if elem.Kind() == reflect.Pointer {
			// 要素のポインタ (map[string]*int) は、空 (null) を読み込みの検査で誤りにする前提で、中身の型で書く
			elem = elem.Elem()
		}
		e, err := g.yamlType(elem, inner)
		if err != nil {
			return nil, err
		}
		s := &schema{Type: "array", Items: e}
		if t.Kind() == reflect.Map {
			if t.Key().Kind() != reflect.String {
				return nil, fmt.Errorf("%s: map keys must be plain strings", t)
			}
			s = &schema{Type: "object", AdditionalProperties: e}
		}
		if !l.nonempty {
			s.Type = []string{s.Type.(string), "null"}
		}
		return s, nil
	case reflect.Struct:
		name := t.Name()
		if name == "" {
			return nil, fmt.Errorf("%s: only named structs are supported", t)
		}
		if seen, ok := g.types[name]; !ok {
			g.types[name] = t
			s, err := g.yamlObject(t)
			if err != nil {
				return nil, err
			}
			s.Type = []string{"object", "null"}
			g.defs[name] = s
		} else if seen != t {
			return nil, fmt.Errorf("two types are named %s (%s and %s)", name, seen, t)
		}
		if g.o.TextOr[t] {
			return &schema{AnyOf: []*schema{{Type: "string"}, {Ref: "#/$defs/" + name}}}, nil
		}
		return &schema{Ref: "#/$defs/" + name}, nil
	}
	return nil, fmt.Errorf("%s (%s) is not supported", t, t.Kind())
}

func deref(n *float64) any {
	if n == nil {
		return nil
	}
	return *n
}

// yamlText は文字列の項目。引用符の無い数や真偽値も、形に合いうるなら通す (読み込みが、書いたとおりの文字列にする)。
func (g *generator) yamlText(l limits, optional bool) *schema {
	switch {
	case l.enum != nil:
		s := &schema{Type: "string", Enum: l.enum}
		if optional {
			return &schema{AnyOf: []*schema{s, g.yamlDef(defUnsetText)}}
		}
		return s
	case l.pattern != "":
		re := regexp.MustCompile(l.pattern)
		types := []string{"string"}
		if slices.ContainsFunc([]string{"0", "1", "123456789012", "-1", "1.5", "0x1f", "1e3"}, re.MatchString) {
			types = append(types, "number")
		}
		if slices.ContainsFunc([]string{"true", "True", "TRUE"}, re.MatchString) {
			types = append(types, "boolean")
		}
		s := &schema{Type: types, Pattern: l.pattern}
		if len(types) == 1 {
			s.Type = types[0]
		}
		if optional && !re.MatchString("") {
			return &schema{AnyOf: []*schema{s, g.yamlDef(defUnsetText)}}
		}
		if optional {
			s.Type = append(types, "null")
		}
		return s
	case l.nonempty:
		return &schema{Type: []string{"string", "number", "boolean"}, MinLength: 1}
	}
	return g.yamlDef(defText)
}
