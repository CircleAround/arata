package engine

import (
	"fmt"
	"testing"

	"github.com/CircleAround/arata/internal/collect"
)

// ラベルの件数の coverage (ADR 0106 の 3 節): 割合は missing / total (分母 0 なら null)。init は日ごとの結果を足して割合を作り直す。
func TestWAFLabelCoverage(t *testing.T) {
	if wafLabelCoverage(nil) != nil {
		t.Fatal("数えていないソース")
	}
	a := wafLabelCoverage(&collect.WAFLabelStats{Days: 1, DaysWithAny: 1, Shares: []collect.WAFLabelShare{{ACL: "prod-waf", Namespace: "atp", Missing: 1, Total: 4}, {ACL: "prod-waf", Namespace: "acfp", Missing: 2, Total: 0}}})
	if *a.MissingCredentialShare[0].Share != 0.25 || a.MissingCredentialShare[1].Share != nil {
		t.Fatalf("%+v", a.MissingCredentialShare)
	}
	b := wafLabelCoverage(&collect.WAFLabelStats{Days: 1, Shares: []collect.WAFLabelShare{{ACL: "prod-waf", Namespace: "atp", Missing: 3, Total: 4}, {ACL: "a-waf", Namespace: "atp", Missing: 1, Total: 1}}})
	sum := addWAFLabelCoverage(a, b)
	var got []string
	for _, s := range sum.MissingCredentialShare {
		share := "null"
		if s.Share != nil {
			share = fmt.Sprint(*s.Share)
		}
		got = append(got, fmt.Sprintf("%s|%s|%d/%d=%s", s.WebACL, s.Namespace, s.Missing, s.Total, share))
	}
	if sum.Days != 2 || sum.DaysWithAny != 1 || fmt.Sprint(got) != "[a-waf|atp|1/1=1 prod-waf|acfp|2/0=null prod-waf|atp|4/8=0.5]" {
		t.Fatalf("%+v %v", sum, got)
	}
	if addWAFLabelCoverage(nil, b) == b || addWAFLabelCoverage(a, nil) != a {
		t.Fatal("片方だけ")
	}
}
