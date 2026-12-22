package jsonschema

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Verify は、Generate が作ったスキーマに doc (JSON) が合うかを確かめる。テスト用 (実行時には使わない。ADR 0054)。
//
// JSON Schema の検証器ではない。読むのは Generate が出すキーワードだけで、知らないキーワードがあればエラーにする
// (読めないキーワードを黙って飛ばして「確かめた」ことにしない)。format は確かめない。
// 確かめるのは、型 (null を出してよい項目か)・必須の項目・enum・const・pattern (Go の正規表現として読む)・数の範囲・並びの数。
// スキーマに無い項目は、additionalProperties: false の object (設定のスキーマ) でだけ誤りにする (出力のスキーマは開いた形)。
func Verify(schemaJSON, doc []byte) error {
	c, err := Compile(schemaJSON)
	if err != nil {
		return err
	}
	return c.Verify(doc)
}

// Compiled は読み終えたスキーマ (同じスキーマで何度も確かめるときに使う)。
type Compiled struct {
	root map[string]any
	defs map[string]any
}

// Compile はスキーマを読む。
func Compile(schemaJSON []byte) (*Compiled, error) {
	var root map[string]any
	if err := decodeOne(schemaJSON, &root); err != nil {
		return nil, fmt.Errorf("schema: %w", err)
	}
	defs, _ := root["$defs"].(map[string]any)
	return &Compiled{root: root, defs: defs}, nil
}

// Verify は doc を確かめる (Verify と同じ)。
func (s *Compiled) Verify(doc []byte) error {
	var v any
	if err := decodeOne(doc, &v); err != nil {
		return fmt.Errorf("document: %w", err)
	}
	return (&verifier{defs: s.defs}).check(s.root, v, "$")
}

func decodeOne(b []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(into); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("trailing data after the JSON value")
	}
	return nil
}

type verifier struct {
	defs map[string]any
}

func (c *verifier) check(s map[string]any, v any, at string) error {
	keys := make([]string, 0, len(s))
	for k := range s {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		kw := s[k]
		var err error
		switch k {
		case "$schema", "$id", "title", "description", "format", "$defs", "required", "additionalProperties", "default", UnsetKeyword, TemplateKeyword:
			// 見出しと、下の properties / type と一緒に見るもの
		case "$ref":
			name, ok := strings.CutPrefix(fmt.Sprint(kw), "#/$defs/")
			def, found := c.defs[name].(map[string]any)
			if !ok || !found {
				return fmt.Errorf("%s: unresolved $ref %v", at, kw)
			}
			err = c.check(def, v, at)
		case "type":
			err = checkType(kw, v, at)
		case "const":
			if !equal(kw, v) {
				err = fmt.Errorf("%s: want %v, got %v", at, kw, v)
			}
		case "enum":
			list, _ := kw.([]any)
			found := false
			for _, e := range list {
				found = found || equal(e, v)
			}
			if !found {
				err = fmt.Errorf("%s: %v is not one of %v", at, v, list)
			}
		case "pattern":
			re, cerr := regexp.Compile(fmt.Sprint(kw))
			if cerr != nil {
				return fmt.Errorf("%s: pattern: %w", at, cerr)
			}
			if str, isStr := v.(string); isStr && !re.MatchString(str) {
				err = fmt.Errorf("%s: %q does not match %s", at, str, kw)
			}
		case "minimum", "exclusiveMinimum", "maximum", "exclusiveMaximum":
			err = checkRange(k, kw, v, at)
		case "minLength":
			n, cerr := number(kw)
			if cerr != nil {
				return fmt.Errorf("%s: %s: %w", at, k, cerr)
			}
			if str, isStr := v.(string); isStr && float64(utf8.RuneCountInString(str)) < n {
				err = fmt.Errorf("%s: %q is shorter than %v", at, str, kw)
			}
		case "maxItems":
			n, cerr := number(kw)
			if cerr != nil {
				return fmt.Errorf("%s: %s: %w", at, k, cerr)
			}
			if arr, isArr := v.([]any); isArr && float64(len(arr)) > n {
				err = fmt.Errorf("%s: %d items, more than %v", at, len(arr), kw)
			}
		case "properties":
			err = c.properties(s, v, at)
		case "items":
			items, ok := kw.(map[string]any)
			if !ok {
				return fmt.Errorf("%s: items must be a schema", at)
			}
			if arr, isArr := v.([]any); isArr {
				for i, e := range arr {
					if err := c.check(items, e, fmt.Sprintf("%s[%d]", at, i)); err != nil {
						return err
					}
				}
			}
		case "anyOf":
			list, _ := kw.([]any)
			var first error
			matched := false
			for _, e := range list {
				sub, ok := e.(map[string]any)
				if !ok {
					return fmt.Errorf("%s: anyOf must list schemas", at)
				}
				if e := c.check(sub, v, at); e == nil {
					matched = true
				} else if first == nil {
					first = e
				}
			}
			if !matched {
				err = fmt.Errorf("%s: matches none of anyOf (%v)", at, first)
			}
		default:
			return fmt.Errorf("%s: schema keyword %q is not supported by Verify", at, k)
		}
		if err != nil {
			return err
		}
	}
	// properties の無い object (map[string]T) の値
	if _, has := s["properties"]; !has {
		if err := c.additional(s, v, at, nil); err != nil {
			return err
		}
	}
	if _, has := s["properties"]; !has && s["required"] != nil {
		return fmt.Errorf("%s: required without properties", at)
	}
	return nil
}

func (c *verifier) properties(s map[string]any, v any, at string) error {
	props, ok := s["properties"].(map[string]any)
	if !ok {
		return fmt.Errorf("%s: properties must be an object", at)
	}
	obj, isObj := v.(map[string]any)
	if !isObj {
		return nil // 型の違いは type が報せる
	}
	if req, ok := s["required"].([]any); ok {
		for _, r := range req {
			if _, has := obj[fmt.Sprint(r)]; !has {
				return fmt.Errorf("%s: required %q is missing", at, r)
			}
		}
	}
	names := make([]string, 0, len(props))
	for n := range props {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		sub, ok := props[n].(map[string]any)
		if !ok {
			return fmt.Errorf("%s.%s: property must be a schema", at, n)
		}
		if pv, has := obj[n]; has {
			if err := c.check(sub, pv, at+"."+n); err != nil {
				return err
			}
		}
	}
	return c.additional(s, v, at, props)
}

// additional は additionalProperties のスキーマを、properties に無い項目の値に当てる。
func (c *verifier) additional(s map[string]any, v any, at string, props map[string]any) error {
	kw, has := s["additionalProperties"]
	if !has {
		return nil
	}
	sub, ok := kw.(map[string]any)
	if !ok && kw != false {
		return fmt.Errorf("%s: additionalProperties must be a schema or false", at)
	}
	obj, _ := v.(map[string]any)
	names := make([]string, 0, len(obj))
	for n := range obj {
		if _, known := props[n]; !known {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	for _, n := range names {
		if !ok {
			return fmt.Errorf("%s: unknown key %q", at, n)
		}
		if err := c.check(sub, obj[n], at+"."+n); err != nil {
			return err
		}
	}
	return nil
}

func checkType(kw, v any, at string) error {
	var want []string
	switch t := kw.(type) {
	case string:
		want = []string{t}
	case []any:
		for _, e := range t {
			want = append(want, fmt.Sprint(e))
		}
	}
	if len(want) == 0 {
		return fmt.Errorf("%s: type must be a name or a list of names", at)
	}
	for _, w := range want {
		ok := false
		switch w {
		case "string":
			_, ok = v.(string)
		case "boolean":
			_, ok = v.(bool)
		case "number":
			_, ok = v.(json.Number)
		case "integer":
			if n, isNum := v.(json.Number); isNum {
				_, err := n.Int64()
				ok = err == nil
			}
		case "array":
			_, ok = v.([]any)
		case "object":
			_, ok = v.(map[string]any)
		case "null":
			ok = v == nil
		default:
			return fmt.Errorf("%s: unknown type %q", at, w)
		}
		if ok {
			return nil
		}
	}
	return fmt.Errorf("%s: want %s, got %s", at, strings.Join(want, " or "), describe(v))
}

func describe(v any) string {
	if v == nil {
		return "null"
	}
	b, _ := json.Marshal(v)
	if len(b) > 60 {
		b = append(b[:60], "…"...)
	}
	return string(b)
}

// equal は const / enum の比較 (文字列・数・null)。数は値で比べる (0 と 0.0 は同じ)。
func equal(a, b any) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	_, aok := a.(json.Number)
	_, bok := b.(json.Number)
	if aok || bok {
		x, xerr := number(a)
		y, yerr := number(b)
		return xerr == nil && yerr == nil && x == y
	}
	as, aok := a.(string)
	bs, bok := b.(string)
	return aok && bok && as == bs
}

func number(v any) (float64, error) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, fmt.Errorf("%v is not a number", v)
	}
	return n.Float64()
}

// checkRange は数の範囲 (数でない値には当てない。型の違いは type が報せる)。
func checkRange(k string, kw, v any, at string) error {
	limit, err := number(kw)
	if err != nil {
		return fmt.Errorf("%s: %s: %w", at, k, err)
	}
	n, err := number(v)
	if err != nil {
		return nil
	}
	if k == "minimum" && n < limit || k == "exclusiveMinimum" && n <= limit || k == "maximum" && n > limit || k == "exclusiveMaximum" && n >= limit {
		return fmt.Errorf("%s: %v is out of range (%s %v)", at, v, k, kw)
	}
	return nil
}
