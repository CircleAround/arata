package cwlogs

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// passed_exempt (ADR 0105): 凍結などの状態でもアプリが通す入口を、クエリ A の中で印にし、通った数から分けて数える。値はすべて架空。

func exemptChecks() config.Checks {
	c := activityChecks()
	c.UserInactiveAccess.PassedExempt = []config.PassedExempt{
		{States: []string{"locked"}, Method: "GET", Path: "/api/app/version"},
		{States: []string{"locked", "withdrawn"}, Method: "DELETE", Path: "/api/sessions/:id"},
	}
	return c
}

func TestActivityQueryPassedExempt(t *testing.T) {
	col, err := New(activitySource(), exemptChecks(), &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	q, err := ActivityQuery(col.prof, exemptChecks().UserInactiveAccess.PassedExempt)
	if err != nil {
		t.Fatal(err)
	}
	(&cwlogstest.Sim{}).Rows(q.Query, now, now, nil) // 同じ一時フィールドを 2 度定義していない・concat の引数の数
	checkGolden(t, "activity_exempt_query.golden", q.Query+"\n")
	if len(q.Query) > UserQueryLen {
		t.Fatalf("len %d", len(q.Query))
	}
	// 規則が無ければ、今の A と 1 文字も変わらない
	plain, err := ActivityQuery(col.prof, nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain.Query, "a_ex") || strings.Contains(plain.Query, "ix0") {
		t.Fatalf("規則の無い A に除外の印がある:\n%s", plain.Query)
	}
	// 上限の数の規則でも、Insights の長さと concat の引数の上限に収まる
	var many []config.PassedExempt
	for i := 0; i < config.MaxPassedExempt; i++ {
		many = append(many, config.PassedExempt{States: []string{"locked", "withdrawn"}, Method: "DELETE", Path: "/api/v1/**/sessions/:id/" + strings.Repeat("x", 30) + "/*.json"})
	}
	q, err = ActivityQuery(col.prof, many)
	if err != nil {
		t.Fatal(err)
	}
	(&cwlogstest.Sim{}).Rows(q.Query, now, now, nil)
	if len(q.Query) > UserQueryLen {
		t.Fatalf("上限の規則で len %d > %d", len(q.Query), UserQueryLen)
	}
}

func TestCollectActivityPassedExempt(t *testing.T) {
	var ev []cwlogstest.Event
	n := 0
	add := func(at time.Time, method, uri string, status int, actor string) {
		n++
		ev = append(ev, userReq(at, rid(n), method, uri, "198.51.100.7", status, actor)...)
	}
	// 70 (locked): 版の確認 (問い合わせ付きも) とサインアウトは除外。拒まれた版の確認は除外に数えない。POST は規則の外なので通った
	add(day21(2, 0, 0), "GET", "/api/app/version?build=3", 200, "actor kind=user id=70 state=locked")
	add(day21(2, 1, 0), "GET", "/api/app/version", 401, "actor kind=user id=70 state=locked")
	add(day21(2, 2, 0), "POST", "/api/app/version", 200, "actor kind=user id=70 state=locked")
	add(day21(2, 3, 0), "DELETE", "/api/sessions/123", 302, "actor kind=user id=70 state=locked")
	// 71 (withdrawn): 版の確認の規則は locked だけ。サインアウトは withdrawn も除外
	add(day21(3, 0, 0), "GET", "/api/app/version", 200, "actor kind=user id=71 state=withdrawn")
	add(day21(3, 1, 0), "DELETE", "/api/sessions/9", 204, "actor kind=user id=71 state=withdrawn")
	// 72 (locked): 除外の入口だけが通った
	add(day21(4, 0, 0), "GET", "/api/app/version", 200, "actor kind=user id=72 state=locked")
	add(day21(4, 1, 0), "GET", "/api/app/version", 200, "actor kind=user id=72 state=locked")
	// 73 (locked): 全体一致。下の階層・前に付いたパス・GET の 3xx (通っていない) は除外に当たらない
	add(day21(5, 0, 0), "GET", "/api/app/version/extra", 200, "actor kind=user id=73 state=locked")
	add(day21(5, 1, 0), "GET", "/x/api/app/version", 200, "actor kind=user id=73 state=locked")
	add(day21(5, 2, 0), "GET", "/api/app/version", 304, "actor kind=user id=73 state=locked")
	// ふつうの利用者は除外の入口に来ても関係しない
	add(day21(6, 0, 0), "GET", "/api/app/version", 200, "actor kind=user id=42")

	sim := &cwlogstest.Sim{Events: ev}
	f := &cwlogstest.Fake{}
	f.On("as "+activityHits, sim.Response(nil))
	col, err := New(activitySource(), exemptChecks(), f)
	if err != nil {
		t.Fatal(err)
	}
	col.Sleep = func(context.Context, time.Duration) error { return nil }
	col.Now = func() time.Time { return activityNow }
	col.Parts = &memParts{}
	col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true})
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: activityNow.Add(-time.Hour), To: activityNow}, sink); err != nil {
		t.Fatal(err)
	}
	day := "2026-10-21"
	m := sink.metrics()
	want := map[string]float64{
		day + "|" + MetricInactiveRequests + "|user:70|locked":        4,
		day + "|" + MetricInactivePassed + "|user:70|locked":          3,
		day + "|" + MetricInactivePassedExempt + "|user:70|locked":    2,
		day + "|" + MetricInactivePassed + "|user:71|withdrawn":       2,
		day + "|" + MetricInactivePassedExempt + "|user:71|withdrawn": 1,
		day + "|" + MetricInactivePassed + "|user:72|locked":          2,
		day + "|" + MetricInactivePassedExempt + "|user:72|locked":    2,
		day + "|" + MetricInactivePassed + "|user:73|locked":          2,
	}
	for k, w := range want {
		if got, ok := m[k]; !ok || got != w {
			t.Errorf("%s = %v (ok %v), want %v", k, got, ok, w)
		}
	}
	for k := range m {
		if strings.Contains(k, MetricInactivePassedExempt+"|user:73") || strings.Contains(k, "user:42") {
			t.Errorf("残すべきでない key: %s", k)
		}
	}
}

// 除外に当たる数は、通った数を超えない (ログ由来の値。部分の行は信用しない)。
func TestReadActivityRowExempt(t *testing.T) {
	r, ok := readActivityRow(map[string]string{"t": "2026-10-21 02:00:00.000", activityHits: "5", "user_kind": "user", "user_id": "70", "user_state": "locked",
		"a_n_ok": "2", "a_n_pr": "0", "a_n_ex": "9"})
	if !ok || r.passed != 2 || r.exempt != 2 {
		t.Fatalf("%+v", r)
	}
	// state の無い行 (ふつうの利用者) は除外を持たない
	r, _ = readActivityRow(map[string]string{"t": "2026-10-21 02:00:00.000", activityHits: "5", "user_kind": "user", "user_id": "70", "a_n_ok": "2", "a_n_ex": "2"})
	if r.exempt != 0 {
		t.Fatalf("%+v", r)
	}
}
