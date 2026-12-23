package cwlogs

import (
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// user_multi_source の印に足す、同じ日の口座・メールなどの変更 (ADR 0099 の追記 2026-12-23)。値はすべて架空。実 AWS には接続しない。
func TestCollectMultiSourceChanges(t *testing.T) {
	var ev []cwlogstest.Event
	n := 0
	add := func(at time.Time, method, path, ip string, status int, user string) {
		n++
		ev = append(ev, userReq(at, rid(n), method, path, ip, status, "actor kind=user id="+user)...)
	}
	day22 := func(h, m int) time.Time { return time.Date(2026, 10, 22, h, m, 0, 0, time.UTC) }
	ips := []string{"203.0.113.1", "198.51.100.2", "192.0.2.3", "192.168.0.4"}
	for _, u := range []string{"70", "71", "72"} {
		for i, ip := range ips {
			add(day21(2, 5*i, 0), "GET", "/items", ip, 200, u)
		}
	}
	add(day21(9, 0, 0), "PATCH", "/account/email", "10.1.0.5", 200, "70")  // 後の時の変更 (送り元の届いた時の外)
	add(day21(10, 0, 0), "PATCH", "/account", "10.1.0.5", 302, "70")       //
	add(day21(10, 5, 0), "POST", "/messages", "10.1.0.5", 200, "70")       // outbound はアカウントの変更でない
	add(day21(9, 0, 0), "PATCH", "/account/email", "10.1.0.5", 403, "71")  // 拒まれた
	add(day22(1, 0), "PATCH", "/account/email", "10.1.0.5", 200, "72")     // 次の日
	add(day21(9, 30, 0), "PATCH", "/account/email", "10.1.0.5", 200, "73") // 広い送り元の少ない利用者は残さない
	for i, ip := range ips {                                               // 日をまたぐ窓の中の変更
		add(day21(23, 46+3*i, 0), "GET", "/items", ip, 200, "74")
	}
	add(day22(0, 10), "PATCH", "/account/email", ips[0], 200, "74")

	checks := multiChecks(true)
	checks.UserInactiveAccess.AfterReset = config.AfterReset{
		Outbound:      []config.Endpoint{{Method: "POST", Path: "/messages"}},
		EmailChange:   []config.Endpoint{{Method: "PATCH", Path: "/account/email"}},
		AccountUpdate: []config.Endpoint{{Method: "PATCH", Path: "/account"}},
	}
	sim := &cwlogstest.Sim{Events: ev}
	f := &cwlogstest.Fake{}
	f.On("as "+activityHits, sim.Response(nil))
	col, err := New(activitySource(), checks, f)
	if err != nil {
		t.Fatal(err)
	}
	setParts(col, config.PartsQuarter)
	now := day22(2, 33)
	col.Now = func() time.Time { return now }
	col.Parts, col.IPUsers = &memParts{}, &memIPUsers{}
	col.LastSeen = &memLastSeen{since: "2026-01-01", prev: map[string]string{}, last: map[string]string{}}
	col.IPUsersRetentionDays, col.LastSeenRetentionDays = 15, 400
	col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true})
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: day21(1, 0, 0), To: now}, sink); err != nil {
		t.Fatal(err)
	}
	m := sink.metrics()
	for k, w := range map[string]float64{"70|email_change": 1, "70|account_update": 1, "70|outbound": 0, "71|email_change": 0, "72|email_change": 0, "73|email_change": 0, "74|email_change": 1} {
		if got := m["2026-10-21|"+MetricMultiMarks+"|user:"+k]; got != w {
			t.Errorf("%s = %v, want %v", k, got, w)
		}
	}
}
