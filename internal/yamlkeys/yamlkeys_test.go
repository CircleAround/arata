package yamlkeys

import (
	"reflect"
	"strings"
	"testing"
)

// キーが null の行 (`~: 5`・`null: 5`・`: 5` の空のキー) は、YAML の読み込みが黙って捨てる。見つけて行と場所を返す (ADR 0139)。
// 文字列の "null"・"~" や数のキーは null ではない。
func TestNullKeys(t *testing.T) {
	body := strings.Join([]string{
		"name: acme",       // 1
		"~: 5",             // 2
		"sources:",         // 3
		"  - id: web",      // 4
		"    null: x",      // 5
		"    \"null\": ok", // 6 文字列の null は対象の外
		"checks:",          // 7
		"  probe_paths:",   // 8
		"    ? ",           // 9 明示の空のキー
		"    : 3",          // 10
		"    '~': ok",      // 11 文字列の ~ は対象の外
		"    1: ok",        // 12 数のキーは対象の外
		"",
	}, "\n")
	got, err := NullKeys([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	want := []Ignored{
		{Line: 2, Path: "~", Reason: ReasonNullKey},
		{Line: 5, Path: "sources[0].~", Reason: ReasonNullKey},
		{Line: 9, Path: "checks.probe_paths.~", Reason: ReasonNullKey},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
	if got, err := NullKeys(nil); err != nil || len(got) != 0 {
		t.Fatalf("empty: %v %v", got, err)
	}
	if _, err := NullKeys([]byte("a: [")); err == nil {
		t.Fatal("broken YAML must be an error")
	}
}

// 守る規則: パニックしない。返す行は 1 以上で、本文の行の数を超えない。
func FuzzNullKeys(f *testing.F) {
	for _, s := range []string{"~: 1", "a:\n  null: 2", "- {~: 1}", "? \n: 1", "&a {~: 1}\nb: *a", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got, err := NullKeys([]byte(s))
		if err != nil {
			return
		}
		lines := strings.Count(s, "\n") + 1
		for _, g := range got {
			if g.Line < 1 || g.Line > lines || g.Reason != ReasonNullKey {
				t.Fatalf("%q: %+v", s, g)
			}
		}
	})
}
