package engine

import (
	"reflect"
	"testing"
)

// テストの Deps は、AWS に繋ぐ関数の項目をすべて偽物にする (fill の既定は実のクライアントで、偽物の無い項目は
// このホストの既定の資格で実の AWS に向かいうる。CloudWatch で 1 度起きた)。項目の名前を並べず reflect で見るので、
// Deps に項目を足して偽物を入れ忘れたらここが落ちる。AWS に繋がない項目だけを、理由つきで外す。
func TestHarnessFakesEveryClient(t *testing.T) {
	h := newHarnessWith(t, "", "")
	notAWS := map[string]string{
		"User": "OS の利用者名を読むだけ",
		"Git":  "手元の git を動かすだけ (repo の操作のテストが自分で入れる)",
	}
	v, typ := reflect.ValueOf(h.deps), reflect.TypeOf(h.deps)
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if f.Type.Kind() != reflect.Func {
			continue
		}
		if _, ok := notAWS[f.Name]; !ok && v.Field(i).IsNil() {
			t.Errorf("harness Deps.%s is nil: fill would put the real client in; give the harness a fake (or an error)", f.Name)
		}
	}
}
