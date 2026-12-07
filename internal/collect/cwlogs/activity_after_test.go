package cwlogs

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// 再設定の後の書き込み (ADR 0107 の 4 節・7 節。クエリ A の列)。値はすべて架空。実 AWS には接続しない (cwlogstest.Sim)。

func afterChecks() config.Checks {
	c := activityChecks()
	c.UserInactiveAccess.AfterReset = config.AfterReset{
		Outbound:    []config.Endpoint{{Method: "POST", Path: "/messages"}, {Method: "POST", Path: "/api/v1/messages"}},
		EmailChange: []config.Endpoint{{Method: "PATCH", Path: "/account/email"}},
	}
	return c
}

func TestActivityQueryAfterReset(t *testing.T) {
	col, err := New(signalSource(), afterChecks(), &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	q, err := col.activityQuery()
	if err != nil {
		t.Fatal(err)
	}
	(&cwlogstest.Sim{}).Rows(q.Query, now, now, nil)
	checkGolden(t, "activity_after_query.golden", q.Query+"\n")
	if len(q.Query) > UserQueryLen {
		t.Fatalf("len %d", len(q.Query))
	}
	// after_reset が無ければ、今の A と 1 文字も変わらない
	plain, _ := ActivityQuery(col.prof, nil)
	if strings.Contains(plain.Query, "a_n_w") || strings.Contains(plain.Query, "ar_") {
		t.Fatalf("after_reset の無い A に書き込みの列がある:\n%s", plain.Query)
	}
	// 上限の数のふつうの長さの入口 (種類をまたいで 8) だけなら、Insights の長さと concat の引数の上限に収まる
	var many []config.Endpoint
	for i := 0; i < config.MaxAfterResetEndpoints/2; i++ {
		many = append(many, config.Endpoint{Method: "DELETE", Path: "/api/v1/account/connections/:id/" + strings.Repeat("x", i)})
	}
	big := config.AfterReset{Outbound: many, LinkChange: many}
	q, err = ActivityQueryWith(col.prof, nil, big)
	if err != nil {
		t.Fatal(err)
	}
	(&cwlogstest.Sim{}).Rows(q.Query, now, now, nil)
	if len(q.Query) > UserQueryLen {
		t.Fatalf("上限の入口で len %d > %d", len(q.Query), UserQueryLen)
	}
	// passed_exempt の上限と合わせると長さを超えうる。そのときは LongQueries が返し、config check と doctor が止める (断られるクエリを送らない)
	c := afterChecks()
	c.UserInactiveAccess.AfterReset = big
	for i := 0; i < config.MaxPassedExempt; i++ {
		c.UserInactiveAccess.PassedExempt = append(c.UserInactiveAccess.PassedExempt,
			config.PassedExempt{States: []string{"locked", "withdrawn"}, Method: "DELETE", Path: "/api/v1/**/sessions/:id/" + strings.Repeat("y", 30-i) + "/*.json"}) // 別の入口 (同じパスは 1 本の parse にまとまる)
	}
	col, err = New(signalSource(), c, &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	if long := col.LongQueries(); len(long) != 1 || !strings.Contains(long[0], ActivityPartsQuery) || !strings.Contains(long[0], "after_reset") {
		t.Fatalf("LongQueries = %v", long)
	}
}

func TestCollectActivityAfterReset(t *testing.T) {
	var ev []cwlogstest.Event
	n := 0
	add := func(at time.Time, method, uri, ip string, status int, extra ...string) {
		n++
		ev = append(ev, userReq(at, rid(n), method, uri, ip, status, extra...)...)
	}
	// 80: 再設定の後、他人に届く書き込み 2 件 (1 件は API)・メールの変更 1 件・ふつうの書き込み 1 件。拒まれた送信は数えない
	add(day21(2, 10, 0), "PUT", "/password/reset", "198.51.100.30", 302, "auth result=success kind=user id=80 via=reset")
	add(day21(2, 12, 0), "POST", "/messages", "198.51.100.30", 302, "actor kind=user id=80")
	add(day21(2, 13, 0), "POST", "/api/v1/messages", "198.51.100.30", 201, "actor kind=user id=80")
	add(day21(2, 14, 0), "POST", "/messages", "198.51.100.30", 403, "actor kind=user id=80")
	add(day21(2, 15, 0), "PATCH", "/account/email", "198.51.100.30", 200, "actor kind=user id=80")
	add(day21(2, 16, 0), "POST", "/search", "198.51.100.30", 200, "actor kind=user id=80")
	add(day21(2, 17, 0), "GET", "/items", "198.51.100.30", 200, "actor kind=user id=80")
	// 81: 再設定の後、読むだけ (書き込み 0)
	add(day21(3, 10, 0), "PUT", "/password/reset", "198.51.100.31", 302, "auth result=success kind=user id=81 via=reset")
	add(day21(3, 20, 0), "GET", "/items", "198.51.100.31", 200, "actor kind=user id=81")
	sim := &cwlogstest.Sim{Events: ev}
	f := &cwlogstest.Fake{}
	f.On("as "+activityHits, sim.Response(nil))
	col, err := New(signalSource(), afterChecks(), f)
	if err != nil {
		t.Fatal(err)
	}
	col.Now = func() time.Time { return activityNow }
	col.Parts = &memParts{}
	col.LastSeenRetentionDays = 400
	col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true})
	col.LastSeen = &memLastSeen{since: "2026-01-01", prev: map[string]string{}, last: map[string]string{"user:80": "2026-10-20", "user:81": "2026-10-20"}}
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: activityNow.Add(-time.Hour), To: activityNow}, sink); err != nil {
		t.Fatal(err)
	}
	m := sink.metrics()
	day := "2026-10-21"
	for k, want := range map[string]float64{
		day + "|" + MetricSignalAfter + "|user:80|writes":       4, // 送信 2・メールの変更 1・検索 1 (拒まれた送信と GET は数えない)
		day + "|" + MetricSignalAfter + "|user:80|outbound":     2,
		day + "|" + MetricSignalAfter + "|user:80|email_change": 1,
		day + "|" + MetricSignalAfter + "|user:81|writes":       0,
		day + "|" + MetricSignalAfter + "|user:81|outbound":     0,
		day + "|" + MetricSignalAfter + "|user:81|email_change": 0,
	} {
		if got, ok := m[k]; !ok || got != want {
			t.Errorf("%s = %v (ok %v), want %v", k, got, ok, want)
		}
	}
	for k := range m {
		if strings.Contains(k, "password_change") || strings.Contains(k, "link_change") {
			t.Errorf("書いていない種類を出した: %s", k)
		}
	}
}

// 再設定の後の書き込みの数を coverage (FormatStats.AfterReset) にも出す。利用者の ID は出さず、数えた利用者の数・書き込みの和・種類ごとの和だけ。
func TestAfterResetCoverage(t *testing.T) {
	var ev []cwlogstest.Event
	n := 0
	add := func(at time.Time, method, uri, ip string, status int, extra ...string) {
		n++
		ev = append(ev, userReq(at, rid(n), method, uri, ip, status, extra...)...)
	}
	add(day21(2, 10, 0), "PUT", "/password/reset", "198.51.100.30", 302, "auth result=success kind=user id=80 via=reset")
	add(day21(2, 12, 0), "POST", "/messages", "198.51.100.30", 302, "actor kind=user id=80")
	add(day21(2, 15, 0), "PATCH", "/account/email", "198.51.100.30", 200, "actor kind=user id=80")
	add(day21(3, 10, 0), "PUT", "/password/reset", "198.51.100.31", 302, "auth result=success kind=user id=81 via=reset")
	add(day21(3, 20, 0), "GET", "/items", "198.51.100.31", 200, "actor kind=user id=81")
	sim := &cwlogstest.Sim{Events: ev}
	f := &cwlogstest.Fake{}
	f.On("", sim.Response(nil))
	col, err := New(signalSource(), afterChecks(), f)
	if err != nil {
		t.Fatal(err)
	}
	col.Now = func() time.Time { return activityNow }
	col.Parts = &memParts{}
	col.LastSeenRetentionDays = 400
	col.Select(map[record.Kind]bool{record.KindHTTPUser: true, record.KindHTTPUserActivity: true})
	col.LastSeen = &memLastSeen{since: "2026-01-01", prev: map[string]string{}, last: map[string]string{"user:80": "2026-10-20", "user:81": "2026-10-20"}}
	if err := col.Collect(t.Context(), collect.Window{From: activityNow.Add(-time.Hour), To: activityNow}, &sinkRecorder{}); err != nil {
		t.Fatal(err)
	}
	st := col.FormatStats()
	if st == nil || st.AfterReset == nil {
		t.Fatalf("after_reset の coverage が無い: %+v", st)
	}
	if got := *st.AfterReset; got.Users != 2 || got.Writes != 2 || fmt.Sprint(got.Kinds) != "map[email_change:1 outbound:1]" {
		t.Fatalf("after_reset = %+v", got)
	}
}
