package cwlogs

import (
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
)

// A と解釈率のクエリの長さ (ADR 0105・0106・0107)。actor (state・by)・auth・signup に、passed_exempt・after_reset・罠・凍結を重ねる。
// 守る規則: 上限 (UserQueryLen) を超えるクエリは、どの組み合わせでも LongQueries が返す (config check と doctor が止め、断られる文を送らない)。
// 上限の数を全部書くと超えるので、収まる組み合わせの目安をここで固定する (文書の目安と合わせる)。
func TestActivityQueryLengthCombinations(t *testing.T) {
	type combo struct {
		exempt, after int
		trap, susp    bool
	}
	build := func(c combo) *Collector {
		t.Helper()
		src := signalSource()
		ch := activityChecks()
		if c.trap {
			src.Request.Trap = &config.RequestTrap{Regex: trapRegex}
			ch.TrapHit = config.TrapHit{Sources: []string{"web"}}
		}
		if c.susp {
			src.Request.Suspension = &config.RequestSuspension{Regex: suspensionRegex}
		}
		for i := 0; i < c.after; i++ {
			ch.UserInactiveAccess.AfterReset.Outbound = append(ch.UserInactiveAccess.AfterReset.Outbound, config.Endpoint{Method: "POST", Path: "/api/v1/messages/:id/" + string(rune('a'+i))}) // 別の入口 (同じパスは 1 本の parse にまとまる)
		}
		for i := 0; i < c.exempt; i++ {
			ch.UserInactiveAccess.PassedExempt = append(ch.UserInactiveAccess.PassedExempt, config.PassedExempt{States: []string{"locked"}, Method: "GET", Path: "/api/v1/version/" + string(rune('a'+i))})
		}
		col, err := New(src, ch, &cwlogstest.Fake{})
		if err != nil {
			t.Fatal(err)
		}
		return col
	}
	fits := map[combo]bool{
		{0, 0, true, true}:  true,  // 罠と凍結だけ
		{2, 2, true, true}:  true,  // ふつうの長さの入口を少し書いた設定
		{2, 3, true, true}:  true,  // :id の正規表現を短くした (endpoint.go の idSegment) ので、:id を含む after_reset を 3 つまで書ける
		{4, 4, true, true}:  false, // 罠と凍結を読むと、after_reset を 4 つ書いた時点で超える
		{4, 4, true, false}: true,
		{config.MaxPassedExempt, config.MaxAfterResetEndpoints, true, true}: false, // 上限の数を全部書くと超える
	}
	for _, ex := range [][2]int{{0, 0}, {2, 2}, {2, 3}, {4, 4}, {6, 6}, {config.MaxPassedExempt, config.MaxAfterResetEndpoints}} {
		for _, lines := range [][2]bool{{false, false}, {true, false}, {true, true}} {
			c := combo{ex[0], ex[1], lines[0], lines[1]}
			col := build(c)
			var over []string
			for _, q := range col.queries() {
				(&cwlogstest.Sim{}).Rows(q.Query, now, now, nil)
				if len(q.Query) > UserQueryLen {
					over = append(over, q.Name)
				}
			}
			a, err := col.activityQuery()
			if err != nil {
				t.Fatal(err)
			}
			(&cwlogstest.Sim{}).Rows(a.Query, now, now, nil)
			if len(a.Query) > UserQueryLen {
				over = append(over, a.Name)
			}
			long := col.LongQueries()
			for _, name := range over {
				if !strings.Contains(strings.Join(long, "\n"), " "+name+" ") {
					t.Errorf("%+v: %s が上限を超えたのに LongQueries に無い: %v", c, name, long)
				}
			}
			if len(over) == 0 && len(long) > 0 {
				t.Errorf("%+v: 超えていないのに LongQueries: %v", c, long)
			}
			if want, ok := fits[c]; ok && want != (len(over) == 0) {
				t.Errorf("%+v: 収まる %v, want %v (A %d)", c, len(over) == 0, want, len(a.Query))
			}
			t.Logf("exempt %d after %d trap %v susp %v: A %d, 超えた %v", c.exempt, c.after, c.trap, c.susp, len(a.Query), over)
		}
	}
}
