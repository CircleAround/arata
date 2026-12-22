package engine

import (
	"reflect"
	"testing"
)

// 空の Deps を fill したら、関数の項目 (クライアントを作る関数など) はどれも nil でない。cmd/arata は空の Deps を渡すので、
// fill が埋めない項目は実際のコマンドでだけ nil になる (偽のクライアントを直に渡すテストでは見えない。CloudWatch で 1 度起きた)。
// 項目の名前を並べず reflect で見るので、項目を足して fill を直し忘れたらここが落ちる。
func TestFillSetsEveryFunc(t *testing.T) {
	h := newHarnessWith(t, unjudgedSources, "")
	var d Deps
	d.fill(h.cfg)
	v, typ := reflect.ValueOf(d), reflect.TypeOf(d)
	// nil に意味がある項目 (理由つき)。ここに足すのは、nil のときの動きが使う側に書いてあるものだけ
	nilOK := map[string]string{"Sleep": "nil なら各収集が実時間で待つ"}
	n := 0
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if f.Type.Kind() != reflect.Func {
			continue
		}
		n++
		if _, ok := nilOK[f.Name]; !ok && v.Field(i).IsNil() {
			t.Errorf("Deps.%s is nil after fill (cmd/arata passes an empty Deps; set a default in fill)", f.Name)
		}
	}
	if n < 10 {
		t.Fatalf("only %d func fields were checked", n)
	}
	// DefaultDeps が埋める項目は、fill も埋める (どちらかだけに足す漏れを見る)
	def := reflect.ValueOf(DefaultDeps(nil))
	for i := 0; i < typ.NumField(); i++ {
		if typ.Field(i).Type.Kind() == reflect.Func && !def.Field(i).IsNil() && v.Field(i).IsNil() {
			t.Errorf("Deps.%s is set by DefaultDeps but not by fill", typ.Field(i).Name)
		}
	}
}
