package cwlogs

import (
	"context"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// アプリが弾いた要求のパス (request.rejected_paths。ADR 0122)。値はすべて架空。実 AWS には接続しない (cwlogstest.Sim)。

func rejectedActivity(t *testing.T, src config.Source, c config.Checks, paths ...string) (*Collector, string) {
	t.Helper()
	req := *src.Request
	req.RejectedPaths = paths
	src.Request = &req
	col, err := New(src, c, &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	q, err := col.activityQuery()
	if err != nil {
		t.Fatal(err)
	}
	(&cwlogstest.Sim{}).Rows(q.Query, now, now, nil) // 一時フィールドの重なり・同じ正規表現の 2 度の parse が無い
	return col, q.Query
}

func TestActivityQueryRejectedPaths(t *testing.T) {
	c := afterChecks()
	c.UserInactiveAccess.PassedExempt = exemptChecks().UserInactiveAccess.PassedExempt
	_, q := rejectedActivity(t, signalSource(), c, "/unauthenticated", "/**/access_denied")
	checkGolden(t, "activity_rejected_query.golden", q+"\n")
	// 書かなければ、弾いた印もクエリの短い形も入らない (ほかのゴールデンが 1 文字も変わらないことを固定する)
	if _, plain := rejectedActivity(t, signalSource(), c); strings.Contains(plain, "a_rj") || !strings.Contains(plain, "rl_m_ix0_g1") {
		t.Fatalf("rejected_paths の無い A が変わった:\n%s", plain)
	}
	// 設定はソースに付くので、user_multi_source だけが読むソースの通った数にも効く
	mc := activityChecks()
	mc.UserInactiveAccess = config.UserInactiveAccess{}
	mc.UserMultiSource = config.UserMultiSource{Sources: []string{"web"}}
	if _, q := rejectedActivity(t, signalSource(), mc, "/unauthenticated"); !strings.Contains(q, `coalesce(a_rj, "")`) {
		t.Fatalf("user_multi_source だけの A に弾いた印が無い:\n%s", q)
	}
	// 通った印を使わない設定 (state を読まない) では使わない
	src := activitySource()
	src.Request.UserID = &config.RequestUserID{From: config.UserIDFromAppLine, Regex: actorRegex}
	c = activityChecks()
	c.UserInactiveAccess = config.UserInactiveAccess{}
	if _, q := rejectedActivity(t, src, c, "/unauthenticated"); strings.Contains(q, "a_rj") {
		t.Fatalf("state を読まない A に弾いた印がある:\n%s", q)
	}
}

// 長い設定 (passed_exempt 6、after_reset 7、flow、state・by・auth・signup を読む request_lines) でも上限に収まる。
// 約 8,900 文字の設定に足しても伸びない (短い形で減る分が、足す分より多い)。
func TestActivityQueryRejectedPathsLength(t *testing.T) {
	ep := func(m, p string) config.Endpoint { return config.Endpoint{Method: m, Path: p} }
	build := func(pad int) (config.Source, config.Checks) {
		c := activityChecks()
		u := &c.UserInactiveAccess
		for i := 0; i < 6; i++ {
			u.PassedExempt = append(u.PassedExempt, config.PassedExempt{States: []string{"locked"}, Method: "GET", Path: "/api/v1/version/" + string(rune('a'+i)) + strings.Repeat("x", pad)})
		}
		u.AfterReset = config.AfterReset{
			Outbound:       []config.Endpoint{ep("POST", "/messages"), ep("POST", "/api/v1/messages")},
			EmailChange:    []config.Endpoint{ep("PATCH", "/account"), ep("PUT", "/account")},
			PasswordChange: []config.Endpoint{ep("PATCH", "/account/password"), ep("PUT", "/account/password")},
			LinkChange:     []config.Endpoint{ep("DELETE", "/account/links/:id")},
		}
		u.Flow = config.ResetFlow{Sources: []string{"web"}, Request: []config.Endpoint{ep("POST", "/password")}, Link: []config.Endpoint{ep("GET", "/password/edit")},
			Update: []config.Endpoint{ep("PUT", "/password")}, Window: "15m", MaxUpdateAttempts: 5}
		return signalSource(), c
	}
	// link_change をもう 1 つ足しても (relogin を書くときに要る。ADR 0123)、約 8,900 文字の設定の A に収まる
	{
		src, c := build(0)
		_, plain := rejectedActivity(t, src, c)
		src, c = build((8900 - len(plain)) / 6)
		_, before := rejectedActivity(t, src, c, "/unauthenticated")
		c.UserInactiveAccess.AfterReset.LinkChange = append(c.UserInactiveAccess.AfterReset.LinkChange, ep("POST", "/account/links/**/connect"))
		_, q := rejectedActivity(t, src, c, "/unauthenticated")
		t.Logf("link_change を足す: %d → %d", len(before), len(q))
		if len(q) > 8600 {
			t.Errorf("link_change を足した A %d", len(q))
		}
	}
	for _, target := range []int{0, 8900, UserQueryLen} {
		pad := 0
		src, c := build(0)
		_, plain := rejectedActivity(t, src, c)
		if target > 0 {
			if len(plain) > target {
				t.Fatalf("もとの長さ %d が %d を超えている", len(plain), target)
			}
			pad = (target - len(plain)) / 6
			src, c = build(pad)
			_, plain = rejectedActivity(t, src, c)
		}
		col, q := rejectedActivity(t, src, c, "/unauthenticated")
		t.Logf("pad %d: %d → %d", pad, len(plain), len(q))
		if len(plain) > UserQueryLen || len(q) > len(plain) || len(q) > UserQueryLen {
			t.Errorf("pad %d: 書かない A %d、書いた A %d (上限 %d)", pad, len(plain), len(q), UserQueryLen)
		}
		if long := col.LongQueries(); len(long) != 0 {
			t.Errorf("LongQueries = %v", long)
		}
	}
}

func collectRejected(t *testing.T, ev []cwlogstest.Event, c config.Checks, paths ...string) map[string]float64 {
	t.Helper()
	col, _ := rejectedActivity(t, signalSource(), c, paths...)
	f := &cwlogstest.Fake{}
	f.On("as "+activityHits, (&cwlogstest.Sim{Events: ev}).Response(nil))
	col, err := New(col.src, c, f)
	if err != nil {
		t.Fatal(err)
	}
	col.Sleep = func(context.Context, time.Duration) error { return nil }
	col.Now = func() time.Time { return activityNow }
	col.Parts = &memParts{}
	col.LastSeenRetentionDays = 400
	col.LastSeen = &memLastSeen{since: "2026-01-01", prev: map[string]string{}, last: map[string]string{}}
	col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true})
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: activityNow.Add(-time.Hour), To: activityNow}, sink); err != nil {
		t.Fatal(err)
	}
	return sink.metrics()
}

func TestCollectActivityRejectedPaths(t *testing.T) {
	var ev []cwlogstest.Event
	n := 0
	add := func(at time.Time, method, uri string, status int, line string) {
		n++
		ev = append(ev, userReq(at, rid(n), method, uri, "198.51.100.7", status, line)...)
	}
	// 70: 弾いた 3xx だけ (メソッドによらない。末尾の / と問い合わせは見ない)
	for i, m := range []string{"PATCH", "POST", "PUT", "DELETE", "GET"} {
		add(day21(2, i, 0), m, "/unauthenticated", 302, "actor kind=user id=70 state=locked")
	}
	add(day21(2, 10, 0), "PATCH", "/unauthenticated/?x=1", 303, "actor kind=user id=70 state=locked")
	// 71: 別の state でも同じ。401 はもともと拒まれた側
	add(day21(3, 0, 0), "PATCH", "/unauthenticated", 302, "actor kind=user id=71 state=withdrawn")
	add(day21(3, 1, 0), "PATCH", "/unauthenticated", 401, "actor kind=user id=71 state=withdrawn")
	// 72: 2xx は、パスが当たっても通った (本物を隠さない)
	add(day21(4, 0, 0), "GET", "/unauthenticated", 200, "actor kind=user id=72 state=locked")
	add(day21(4, 1, 0), "POST", "/unauthenticated", 204, "actor kind=user id=72 state=locked")
	// 73: ほかのパスの 3xx は今までどおり通った (全体一致)
	add(day21(5, 0, 0), "PATCH", "/items/1", 302, "actor kind=user id=73 state=locked")
	add(day21(5, 1, 0), "PATCH", "/unauthenticated/x", 302, "actor kind=user id=73 state=locked")
	add(day21(5, 2, 0), "PATCH", "/x/unauthenticated", 302, "actor kind=user id=73 state=locked")
	// 80: 再設定の後の書き込み。弾いた 3xx は数えず、2xx とほかのパスの 3xx は数える
	add(day21(6, 0, 0), "PUT", "/password/reset", 302, "auth result=success kind=user id=80 via=reset")
	add(day21(6, 5, 0), "PATCH", "/unauthenticated", 302, "actor kind=user id=80")
	add(day21(6, 6, 0), "POST", "/unauthenticated", 200, "actor kind=user id=80")
	add(day21(6, 7, 0), "POST", "/messages", 302, "actor kind=user id=80")

	c := afterChecks()
	c.UserInactiveAccess.PassedExempt = exemptChecks().UserInactiveAccess.PassedExempt
	day := "2026-10-21|"
	check := func(name string, m, want map[string]float64) {
		t.Helper()
		for k, w := range want {
			if got, ok := m[day+k]; !ok || got != w {
				t.Errorf("%s: %s = %v (ok %v), want %v", name, k, got, ok, w)
			}
		}
	}
	plain := collectRejected(t, ev, c)
	check("書かない", plain, map[string]float64{
		MetricInactivePassed + "|user:70|locked": 5, MetricInactivePassed + "|user:71|withdrawn": 1, MetricInactivePassed + "|user:72|locked": 2,
		MetricInactivePassed + "|user:73|locked": 3, MetricSignalAfter + "|user:80|writes": 3,
	})
	check("書いた", collectRejected(t, ev, c, "/unauthenticated"), map[string]float64{
		MetricInactiveRequests + "|user:70|locked": 6, MetricInactivePassed + "|user:70|locked": 0,
		MetricInactiveRequests + "|user:71|withdrawn": 2, MetricInactivePassed + "|user:71|withdrawn": 0,
		MetricInactivePassed + "|user:72|locked": 2, MetricInactivePassed + "|user:73|locked": 3,
		MetricSignalAfter + "|user:80|writes": 2, MetricSignalAfter + "|user:80|outbound": 1,
	})
	// 短い形は意味を変えない: 当たらないパスを書いた A は、書かない A と同じ日の値になる (除外・書き込み・同じパスの共有を含む)
	add(day21(7, 0, 0), "GET", "/api/app/version?build=3", 200, "actor kind=user id=74 state=locked")
	add(day21(7, 1, 0), "DELETE", "/api/sessions/123/", 302, "actor kind=user id=74 state=locked")
	add(day21(7, 2, 0), "PUT", "/password/reset", 302, "auth result=success kind=user id=81 via=reset")
	add(day21(7, 3, 0), "PATCH", "/account/email", 200, "actor kind=user id=81")
	add(day21(7, 4, 0), "PUT", "/account/email", 200, "actor kind=user id=81")
	c.UserInactiveAccess.AfterReset.PasswordChange = []config.Endpoint{{Method: "PUT", Path: "/account/email"}} // email_change と同じパス
	a, b := collectRejected(t, ev, c), collectRejected(t, ev, c, "/never/matches")
	if !reflect.DeepEqual(a, b) {
		t.Errorf("短い形で日の値が変わった:\n%v\n%v", a, b)
	}
	check("共有", b, map[string]float64{MetricInactivePassedExempt + "|user:74|locked": 2,
		MetricSignalAfter + "|user:81|email_change": 1, MetricSignalAfter + "|user:81|password_change": 1})
}

// 規則 (ADR 0122): 弾いたパスに当たった要求は、3xx だけが「通った」から外れ、ほかのステータスとほかのパスの答えは変わらない。書き込みの印も同じ。
func FuzzRejectedPassed(f *testing.F) {
	f.Add("/unauthenticated", "PATCH", "302", "/unauthenticated")
	f.Add("/unauthenticated", "POST", "200", "/unauthenticated/?x")
	f.Add("/**/denied", "GET", "302", "/a/denied")
	f.Add("/a", "PUT", "302/", "/a")
	f.Add("/a", "POST", "", "/b")
	names := regexp.MustCompile(`\(\?<`)
	comp := func(s string) *regexp.Regexp { return regexp.MustCompile(names.ReplaceAllString(s, "(?P<")) }
	passed0, writes0 := comp(passedPattern), comp(writesPattern)
	passed1, writes1 := comp(passedRejectPattern), comp(writesRejectPattern)
	f.Fuzz(func(t *testing.T, glob, method, status, path string) {
		if config.ValidateRejectedPaths([]string{glob}) != nil || !strings.HasPrefix(path, "/") || len(glob) > 64 || len(path) > 128 || strings.Contains(status, "/") {
			return // ステータスは数字 3 桁で取り出す ("/" を含む値は、印と取り違えうるので対象にしない)
		}
		mark := ""
		hit := comp(rejectedRegex("", []string{glob})).MatchString(path)
		if hit != MatchGlob("", glob, path) {
			t.Fatalf("%q on %q: %v, MatchGlob と違う", glob, path, hit)
		}
		if hit {
			mark = "/"
		}
		named := func(re *regexp.Regexp, s string) bool {
			m := re.FindStringSubmatch(s)
			for i, n := range re.SubexpNames() {
				if m != nil && n != "" && m[i] != "" {
					return true
				}
			}
			return false
		}
		ms := method + " " + status
		drop := hit && strings.HasPrefix(status, "3")
		for _, p := range [][2]*regexp.Regexp{{passed0, passed1}, {writes0, writes1}} {
			if got, want := named(p[1], ms+mark), named(p[0], ms) && !drop; got != want {
				t.Fatalf("%q %q (当たり %v): %v, want %v", ms, path, hit, got, want)
			}
		}
	})
}
