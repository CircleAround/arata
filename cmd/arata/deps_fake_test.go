package main

import (
	"reflect"
	"testing"
)

// コマンドのテストに渡す engine の Deps は、AWS に繋ぐ関数の項目をすべて偽物にする (engine の fill の既定は実のクライアントで、
// 偽物の無い項目はこのホストの既定の資格で実の AWS に向かいうる)。項目の名前を並べず reflect で見るので、
// engine.Deps に項目を足して偽物を入れ忘れたらここが落ちる。AWS に繋がない項目だけを、理由つきで外す。
func TestCLIFakesEveryClient(t *testing.T) {
	c := newCLI(t)
	d := c.deps().Engine
	notAWS := map[string]string{
		"User": "OS の利用者名を読むだけ",
		"Git":  "手元の git を動かすだけ",
	}
	v, typ := reflect.ValueOf(d), reflect.TypeOf(d)
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if f.Type.Kind() != reflect.Func {
			continue
		}
		if _, ok := notAWS[f.Name]; !ok && v.Field(i).IsNil() {
			t.Errorf("cli engine.Deps.%s is nil: fill would put the real client in; give the test a fake (or an error)", f.Name)
		}
	}
}
