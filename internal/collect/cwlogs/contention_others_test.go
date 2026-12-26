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

// 取り合いの見方 (contention。ADR 0150) は、クエリ A の行から作るほかの日の値を変えない: 同じログを両方の設定で収集し、
// inactive_reset_* のほかの全部の日の値が一致する。違ってよいもの: 行の上限 (1 時間 10000 行) に当たった時だけは、残る行が違う (並びが違い、失敗の行も数に入る)。
func TestContentionKeepsOtherMetrics(t *testing.T) {
	ev := equivalentEvents()
	n := 20000
	add := func(at time.Time, method, uri, ip string, status int, extra ...string) {
		n++
		ev = append(ev, userReq(at, rid(n), method, uri, ip, status, extra...)...)
	}
	for i, ip := range []string{"203.0.113.1", "198.51.100.2", "192.0.2.3", "192.168.0.4", "10.1.0.5", "2001:db8:1::1"} {
		add(day21(2, 5*i, 0), "GET", "/items", ip, 200, "actor kind=user id=180")
		add(day21(4, 5+5*i, 0), "GET", "/items", ip, 200, "actor kind=user id=182")
		add(day21(5, 5*i, 0), "GET", "/items", ip, 401, "actor kind=user id=181 state=withdrawn")
		add(day21(6, 5*i, 0), "POST", "/users/sign_in", ip, 422, "auth result=failure kind=user id=180 via=password reason=invalid")
		// ログインしたままの利用者の失敗 (同じ要求に actor と auth の失敗がある)
		add(day21(6, 5*i, 30), "POST", "/users/sign_in", ip, 200, "auth result=failure kind=user id=80 via=password reason=invalid", "actor kind=user id=182")
		add(day21(6, 5*i, 40), "PATCH", "/account/email", ip, 200, "actor kind=user id=182")
	}
	add(day21(4, 0, 0), "POST", "/users", "203.0.113.7", 302, "signup result=success kind=user id=182 via=form")
	add(day21(3, 0, 0), "POST", "/users/sign_in", "192.0.2.70", 302, "auth result=success kind=user id=180 via=password")
	add(day21(3, 5, 0), "POST", "/messages", "192.0.2.70", 200, "actor kind=user id=180")
	add(day21(3, 10, 0), "GET", "/admin.php", "192.0.2.71", 404, "actor kind=user id=180", "trap result=record name=fake_admin kind=user id=180 reason=path")
	add(day21(3, 11, 0), "GET", "/admin.php", "192.0.2.71", 404, "auth result=failure kind=user id=180 via=password", "trap result=lock name=fake_admin kind=user id=180 reason=path")
	add(day21(3, 20, 0), "POST", "/items", "192.0.2.72", 200, "actor kind=admin id=1001")

	src := signalSource()
	src.Request.Trap = &config.RequestTrap{Regex: trapRegex}
	run := func(contention bool, step time.Duration) map[string]float64 {
		c := contentionChecks()
		if !contention {
			c.UserInactiveAccess.Contention = config.ResetContention{}
		}
		c.UserMultiSource = config.UserMultiSource{Sources: []string{"web"}, HighWide: 5, CriticalWide: 4, NewWithin: "24h"}
		c.TrapHit = config.TrapHit{Sources: []string{"web"}}
		c.UserWatch = userWatch("admin:1001")
		c.SignupWAF, c.LoginWAFRisk = loginWAFChecks().SignupWAF, loginRisk()
		c.SignupWAFRisk = config.SignupWAFRisk{Labels: []string{compromised}, JoinWindow: "2m", FollowDays: 3}
		sim := &cwlogstest.Sim{Events: ev}
		f := &cwlogstest.Fake{}
		f.On("as "+activityHits, sim.Response(nil))
		col, err := New(src, c, f)
		if err != nil {
			t.Fatal(err)
		}
		col.Parts = &memParts{}
		col.LastSeen = &memLastSeen{since: "2026-01-01", prev: map[string]string{}, last: map[string]string{"user:80": "2026-10-20", "user:180": "2026-05-01"}}
		col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true, record.KindHTTPSignup: true})
		sink := &sinkRecorder{}
		for at := day21(9, 3, 0).Add(-2 * step); !at.After(day21(9, 3, 0)); at = at.Add(step) { // 続きから読む収集も通す
			col.Now = func() time.Time { return at }
			if err := col.Collect(t.Context(), collect.Window{From: at.Add(-24 * time.Hour), To: at}, sink); err != nil {
				t.Fatal(err)
			}
		}
		return sink.metrics()
	}
	for _, step := range []time.Duration{time.Hour, 3 * time.Hour} {
		on, off := run(true, step), run(false, step)
		own := 0
		for k, v := range on {
			if strings.Contains(k, "|inactive_reset_events|") || strings.Contains(k, "|inactive_reset_read_hours|") || strings.Contains(k, "|inactive_reset_dropped|") {
				own++
				continue
			}
			if w, ok := off[k]; !ok || w != v {
				t.Errorf("%s: contention あり %v、なし %v (%v)", k, v, w, ok)
			}
		}
		for k, v := range off {
			if _, ok := on[k]; !ok {
				t.Errorf("%s: contention ありに無い (%v)", k, v)
			}
		}
		if own == 0 {
			t.Error("取り合いの日の値が無い (比べになっていない)")
		}
		// 空どうしを比べて通さない: A の行から作る日の値の、どの組も入っている
		names := map[string]bool{}
		for k := range off {
			names[strings.SplitN(k, "|", 3)[1]] = true
		}
		for _, want := range []string{MetricInactiveRequests, MetricSignalUsers, MetricSignalIPs, MetricSignalAfter, MetricMultiWide, MetricMultiMarks, MetricMultiIPs, MetricLoginIDs, MetricLoginWrites,
			MetricTrapIPHits, MetricTrapIPIDs, MetricUserWatchHour, MetricSignupIDs, MetricSignupCount, MetricActivityHours} {
			if !names[want] {
				t.Errorf("%s が無い (%s)", want, fmt.Sprint(len(off)))
			}
		}
	}
}
