package report

import (
	"fmt"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/checks"
	"github.com/CircleAround/arata/internal/report/schema"
)

// 下限より下で捨てた観測 (ADR 0163 の 5 節): 下限を書いた報告にだけ、重い順・決まった順で、上限まで出す。人向けの report.md には出さない。
func TestDeferredItems(t *testing.T) {
	const mail = "alice@example.com"
	in := Input{MinSeverity: "high", Deferred: 3, DeferredItems: []schema.DeferredItem{
		{Check: "b", Severity: string(checks.Low), Key: "k1"}, {Check: "b", Severity: string(checks.Medium), Key: mail}, {Check: "a", Severity: string(checks.Medium), Key: "k2"}}}
	r := Build(in)
	var got []string
	for _, d := range r.DeferredItems {
		got = append(got, d.Check+":"+d.Severity)
	}
	if strings.Join(got, ",") != "a:medium,b:medium,b:low" {
		t.Fatalf("並び: %v", got)
	}
	j, err := r.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(j), mail) {
		t.Fatal("メールアドレスを伏せていない")
	}
	if md := r.Markdown(); strings.Contains(md, "k1") || strings.Contains(md, "k2") {
		t.Fatalf("report.md に Key が出た:\n%s", md)
	}
	if in.DeferredItems[0].Key != "k1" {
		t.Fatal("渡した並びを書き換えた")
	}

	in.DeferredItems = nil
	for i := 0; i < schema.MaxDeferredItems+7; i++ {
		in.DeferredItems = append(in.DeferredItems, schema.DeferredItem{Check: "c", Severity: "low", Key: fmt.Sprintf("k%04d", i)})
	}
	in.DeferredItems = append(in.DeferredItems, schema.DeferredItem{Check: "z", Severity: "medium", Key: "m"})
	in.Deferred = len(in.DeferredItems)
	r = Build(in)
	if len(r.DeferredItems) != schema.MaxDeferredItems || r.DeferredItemsDropped != 8 || r.DeferredItems[0].Check != "z" {
		t.Fatalf("上限: %d 件、落とした %d、先頭 %+v", len(r.DeferredItems), r.DeferredItemsDropped, r.DeferredItems[0])
	}

	j, err = Build(Input{}).JSON()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(j), "deferred") {
		t.Fatal("下限の無い報告に項目が出た")
	}
}
