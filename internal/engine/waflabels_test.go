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

// 再設定の流れの段の数と、再設定の後の書き込みの数の coverage (数だけ)。数えていないソースは nil。
// init は日ごとの結果を足さず、最後の日の分を残す (どちらも、読んだ日とその前の日の値を作り直すので、足すと重なる)。
func TestResetCoverage(t *testing.T) {
	if resetFlowCoverage(nil) != nil || afterResetCoverage(nil) != nil {
		t.Fatal("数えていないソース")
	}
	rf := resetFlowCoverage(&collect.ResetFlowStats{Days: 2, Hours: 28, Steps: map[string]int64{"request": 2, "link": 1, "update": 10}, Dropped: 3})
	if rf.Days != 2 || rf.Hours != 28 || rf.Dropped != 3 || fmt.Sprint(rf.Steps) != "map[link:1 request:2 update:10]" {
		t.Fatalf("%+v", rf)
	}
	ar := afterResetCoverage(&collect.AfterResetStats{Users: 2, Writes: 4, Kinds: map[string]int64{"outbound": 2, "email_change": 1}})
	if ar.Users != 2 || ar.Writes != 4 || fmt.Sprint(ar.Kinds) != "map[email_change:1 outbound:2]" {
		t.Fatalf("%+v", ar)
	}
}
