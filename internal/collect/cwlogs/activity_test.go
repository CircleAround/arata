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

// クエリ A (user_activity。ADR 0098 の 2 節の S と、3 節の signup の行で数える形。5 節の時の部品)。値はすべて架空。実 AWS には接続しない (cwlogstest.Sim)。

const actorStateByRegex = ` -- : \[[A-Za-z0-9_@-]{1,255}\] actor kind=(?P<user_kind>[a-z_]{1,32}) id=(?P<user_id>[A-Za-z0-9_-]{1,64})(?: state=(?P<user_state>[a-z_]{1,32}))?(?: by=(?P<by_kind>[a-z_]{1,32}):(?P<by_id>[A-Za-z0-9_-]{1,64}))?$`

func activityChecks() config.Checks {
	c := checksCfg()
	c.UserInactiveAccess = config.UserInactiveAccess{Sources: []string{"web"}, States: []string{"withdrawn", "locked"}, IgnoreStates: []string{"unconfirmed"}}
	c.SignupBurst = config.SignupBurst{Sources: []string{"web"}, Window: "10m", MinCount: 3, SharedMinCount: 15}
	return c
}

func activitySource() config.Source {
	src := userSource(actorStateByRegex, "")
	src.Request.Signup = &config.RequestSignup{Regex: signupRegex}
	return src
}

// activityNow は A を読む時刻。時 H は H + 1h + max_duration (60s) を過ぎてから読むので、09:03 では 00:00〜08:00 の 9 つ。
var activityNow = time.Date(2026, 10, 21, 9, 3, 0, 0, time.UTC)

func activityEvents() []cwlogstest.Event {
	var ev []cwlogstest.Event
	n := 0
	add := func(at time.Time, method, uri, ip string, status int, extra ...string) {
		n++
		ev = append(ev, userReq(at, rid(n), method, uri, ip, status, extra...)...)
	}
	// S: 通った要求 (2xx、POST の 3xx) と拒まれた要求 (GET の 3xx・401)
	add(day21(2, 10, 0), "GET", "/items", "198.51.100.7", 200, "actor kind=user id=50 state=withdrawn")
	add(day21(2, 20, 0), "POST", "/orders", "198.51.100.8", 302, "actor kind=user id=50 state=withdrawn")
	add(day21(2, 30, 0), "GET", "/items", "198.51.100.8", 302, "actor kind=user id=50 state=withdrawn")
	add(day21(3, 0, 0), "GET", "/items", "198.51.100.9", 401, "actor kind=user id=51 state=locked")
	add(day21(3, 1, 0), "GET", "/items", "198.51.100.9", 401, "actor kind=user id=51 state=locked")
	add(day21(3, 2, 0), "GET", "/items", "198.51.100.9", 200, "actor kind=user id=52 state=unconfirmed") // 数えるだけ
	add(day21(3, 3, 0), "GET", "/items", "198.51.100.9", 200, "actor kind=user id=53 state=frozen")      // states にも ignore_states にも無い
	add(day21(3, 4, 0), "GET", "/items", "198.51.100.9", 200, "actor kind=user id=54 state=withdrawn by=staff:5")
	add(day21(3, 5, 0), "GET", "/items", "198.51.100.9", 200, "actor kind=user id=56 state=active") // state なし
	for i := 0; i < 5; i++ {
		add(day21(1, i, 0), "GET", "/items", "192.0.2.10", 200, "actor kind=user id=42") // ふつうの利用者は A の行にならない
	}
	// signup の行: 同じ送り元から 5 分に 3 人 (61 は同じ ID の行が 2 回)。by の付いた登録は数えない
	add(day21(4, 0, 0), "POST", "/users", "203.0.113.7", 302, "signup result=success kind=user id=60 via=form")
	add(day21(4, 1, 0), "POST", "/users", "203.0.113.7", 302, "signup result=success kind=user id=61 via=form")
	add(day21(4, 3, 0), "POST", "/users", "203.0.113.7", 302, "signup result=success kind=user id=62 via=oauth")
	add(day21(4, 4, 0), "POST", "/users", "203.0.113.7", 302, "signup result=success kind=user id=61 via=form")
	add(day21(4, 2, 0), "POST", "/staff/users", "203.0.113.7", 302, "actor kind=staff id=5", "signup result=success kind=user id=63 via=staff by=staff:5")
	add(day21(5, 0, 0), "POST", "/users", "198.51.100.20", 302, "signup result=success kind=user id=64 via=form")
	// 08:00 の時の終わりの余白 (09:00:30) に始まった要求は、09:00 の時に数える (まだ読まない)
	add(time.Date(2026, 10, 21, 9, 0, 30, 0, time.UTC), "GET", "/items", "198.51.100.7", 200, "actor kind=user id=57 state=withdrawn")
	return ev
}

func activityCollector(t *testing.T, sim *cwlogstest.Sim, parts *memParts, at time.Time, needs ...record.Kind) (*Collector, *cwlogstest.Fake) {
	t.Helper()
	f := &cwlogstest.Fake{}
	f.On("as "+activityHits, sim.Response(nil))
	col, err := New(activitySource(), activityChecks(), f)
	if err != nil {
		t.Fatal(err)
	}
	col.Sleep = func(context.Context, time.Duration) error { return nil }
	col.Now = func() time.Time { return at }
	col.Parts = parts
	sel := map[record.Kind]bool{}
	for _, k := range needs {
		sel[k] = true
	}
	col.Select(sel)
	return col, f
}

func TestActivityQuery(t *testing.T) {
	col, err := New(activitySource(), activityChecks(), &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	q, err := ActivityQuery(col.prof)
	if err != nil {
		t.Fatal(err)
	}
	(&cwlogstest.Sim{}).Rows(q.Query, now, now, nil) // 同じ一時フィールドを 2 度定義していない
	for _, want := range []string{
		"latest(rl_v_signup) as rl_signup", "latest(rl_v_signup_by) as rl_signup_by",
		"| filter not ispresent(by_id)", "| filter not ispresent(rl_signup_by)",
		"| parse rl_user /^(?<a_kind>[a-z_]{1,32}) (?<a_id>[A-Za-z0-9_-]{1,64}) (?<a_state>" + userStateKeyPattern + ")$/",
		"| parse rl_signup /^(?<a_skind>[a-z_]{1,32}) (?<a_sid>[A-Za-z0-9_-]{1,64})$/",
		"| fields coalesce(a_id, a_sid) as a_any\n| filter ispresent(a_any)",
		`| fields concat(method, " ", status) as a_ms`,
		"| stats count(*) as " + activityHits + ", count(a_ok) as a_n_ok, count(a_pr) as a_n_pr by t, ip, a_kind, a_id, a_state, a_skind, a_sid, signup_via",
		"| sort " + activityHits + " desc\n| limit 10000",
	} {
		if !strings.Contains(q.Query, want) {
			t.Errorf("A に %q が無い:\n%s", want, q.Query)
		}
	}
	if q.Name != ActivityPartsQuery || len(q.Query) > UserQueryLen {
		t.Fatalf("name %q, len %d", q.Name, len(q.Query))
	}
	// state も signup も書かない設定では作らない
	if _, err := ActivityQuery(probeSourceProfile(t)); err == nil {
		t.Fatal("state も signup も無い設定で A を作った")
	}
}

func probeSourceProfile(t *testing.T) Profile {
	p, err := ProfileFor(userSource(actorRegex, ""))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCollectActivity(t *testing.T) {
	sim := &cwlogstest.Sim{Events: activityEvents()}
	parts := &memParts{}
	col, f := activityCollector(t, sim, parts, activityNow, record.KindHTTPUserActivity, record.KindHTTPSignup)
	if got := kindsOf(col); got != "http_user_activity,http_signup" {
		t.Fatalf("種類: %s", got)
	}
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: activityNow.Add(-time.Hour), To: activityNow}, sink); err != nil {
		t.Fatal(err)
	}
	if n := len(f.Queries()); n != 9 {
		t.Fatalf("queries = %d, want 9 (00:00〜08:00。形式の集計は流さない)", n)
	}
	day := "2026-10-21"
	m := sink.metrics()
	want := map[string]float64{
		// S: states の利用者だけを key に残す。state ごとの数は全部
		day + "|" + MetricInactiveRequests + "|user:50|withdrawn":           3,
		day + "|" + MetricInactivePassed + "|user:50|withdrawn":             2,
		day + "|" + MetricInactiveFirst + "|user:50|withdrawn|198.51.100.7": float64(day21(2, 10, 0).Unix()),
		day + "|" + MetricInactiveRequests + "|user:51|locked":              2,
		day + "|" + MetricInactivePassed + "|user:51|locked":                0,
		day + "|" + MetricInactiveFirst + "|user:51|locked|198.51.100.9":    float64(day21(3, 0, 0).Unix()),
		day + "|" + MetricInactiveStates + "|withdrawn":                     3,
		day + "|" + MetricInactiveStates + "|locked":                        2,
		day + "|" + MetricInactiveStates + "|unconfirmed":                   1,
		day + "|" + MetricInactiveStates + "|frozen":                        1,
		day + "|" + MetricActivityHours + "|":                               9,
		day + "|" + MetricSignupWindowMax + "|203.0.113.7":                  3, // 61 は 1 人
		day + "|" + MetricSignupCount + "|203.0.113.7":                      3,
		day + "|" + MetricSignupWindowAt + "|203.0.113.7":                   float64(day21(4, 0, 0).Unix()),
		day + "|" + MetricSignupTotal + "|":                                 4,
		day + "|" + MetricSignupHours + "|":                                 9,
		day + "|" + MetricSignupWindowIDs + "|203.0.113.7|user:60":          float64(day21(4, 0, 0).Unix()),
		day + "|" + MetricSignupWindowIDs + "|203.0.113.7|user:61":          float64(day21(4, 1, 0).Unix()),
		day + "|" + MetricSignupWindowIDs + "|203.0.113.7|user:62":          float64(day21(4, 3, 0).Unix()),
		day + "|" + MetricSignupWindowVia + "|203.0.113.7|form":             2,
		day + "|" + MetricSignupWindowVia + "|203.0.113.7|oauth":            1,
	}
	for k, w := range want {
		if got, ok := m[k]; !ok || got != w {
			t.Errorf("%s = %v (ok %v), want %v", k, got, ok, w)
		}
	}
	for k := range m {
		if strings.Contains(k, "user:52") || strings.Contains(k, "user:53") || strings.Contains(k, "user:54") || strings.Contains(k, "user:56") ||
			strings.Contains(k, "user:57") || strings.Contains(k, "user:42") || strings.Contains(k, "user:63") || strings.Contains(k, "198.51.100.20") {
			t.Errorf("残すべきでない key: %s", k)
		}
	}
	for _, r := range sink.recs {
		mt := r.(record.Metric)
		if strings.HasPrefix(mt.Metric, "signup_") != (mt.From == record.KindHTTPSignup) || !strings.HasPrefix(mt.Metric, "signup_") && mt.From != record.KindHTTPUserActivity {
			t.Errorf("%s の From が %s", mt.Metric, mt.From)
		}
	}

	// 同じ時刻にもう一度回しても読み直さない。1 時間後は 09:00 だけを読み、その日を作り直す
	col, f = activityCollector(t, sim, parts, activityNow, record.KindHTTPUserActivity)
	sink = &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: activityNow.Add(-time.Hour), To: activityNow}, sink); err != nil || len(f.Queries()) != 0 || len(sink.recs) != 0 {
		t.Fatalf("読み直した: %v %d %d", err, len(f.Queries()), len(sink.recs))
	}
	later := activityNow.Add(time.Hour)
	col, f = activityCollector(t, sim, parts, later, record.KindHTTPUserActivity)
	sink = &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: later.Add(-time.Hour), To: later}, sink); err != nil || len(f.Queries()) != 1 {
		t.Fatalf("09:00: %v %d", err, len(f.Queries()))
	}
	if m := sink.metrics(); m[day+"|"+MetricInactiveRequests+"|user:57|withdrawn"] != 1 || m[day+"|"+MetricInactiveRequests+"|user:50|withdrawn"] != 3 || m[day+"|"+MetricActivityHours+"|"] != 10 {
		t.Fatalf("作り直した日の値: %s", dump(m))
	}
	// http_user_activity だけを選んだ収集は、signup の日の値を出さない
	for _, r := range sink.recs {
		if r.(record.Metric).From == record.KindHTTPSignup {
			t.Fatalf("選んでいない種類: %+v", r)
		}
	}
}

// 種類を選ばない収集 (collect・init) と、A を要らない種類だけの収集は A を流さない。
func TestCollectActivityNotSelected(t *testing.T) {
	sim := &cwlogstest.Sim{Events: activityEvents()}
	col, f := activityCollector(t, sim, &memParts{}, activityNow, record.KindHTTPUser)
	_ = col.Collect(t.Context(), collect.Window{From: activityNow.Add(-time.Hour), To: activityNow}, &sinkRecorder{})
	for _, q := range f.Queries() {
		if strings.Contains(q, activityHits) {
			t.Fatal("http_user だけの収集で A を流した")
		}
	}
	// signup_burst.sources に無いソースは、http_signup を求められても A を流さない
	c := activityChecks()
	c.SignupBurst.Sources = nil
	c.UserInactiveAccess.Sources = nil
	col2, err := New(activitySource(), c, &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	col2.Select(map[record.Kind]bool{record.KindHTTPSignup: true, record.KindHTTPUserActivity: true})
	if got := kindsOf(col2); got != "" {
		t.Fatalf("種類: %q", got)
	}
}

func TestReadActivityRow(t *testing.T) {
	row := func(kv ...string) map[string]string {
		return cwlogstest.Rows(append([]string{"t", "2026-10-21 02:10:00.000", "ip", "198.51.100.7", activityHits, "3", "a_n_ok", "1", "a_n_pr", "1"}, kv...)...)
	}
	r, ok := readActivityRow(row("a_kind", "user", "a_id", "50", "a_state", "withdrawn"))
	if !ok || r.user != "user:50" || r.state != "withdrawn" || r.n != 3 || r.passed != 2 || r.signup != "" {
		t.Fatalf("%+v %v", r, ok)
	}
	// 形に合わない値は捨てる (Insights の結果は信用しない入力)
	for _, kv := range [][]string{
		{"a_kind", "User", "a_id", "50", "a_state", "withdrawn"},
		{"a_kind", "user", "a_id", "a@b", "a_state", "withdrawn"},
		{"a_kind", "user", "a_id", "50", "a_state", "active"},
		{"a_kind", "user", "a_id", "50", "a_state", "With drawn"},
	} {
		if r, _ := readActivityRow(row(kv...)); r.user != "" || r.state != "" {
			t.Errorf("%v: %+v", kv, r)
		}
	}
	// 通った数は全体を超えない
	if r, _ := readActivityRow(cwlogstest.Rows("t", "2026-10-21 02:10:00.000", activityHits, "1", "a_n_ok", "5", "a_n_pr", "5", "a_kind", "user", "a_id", "50", "a_state", "withdrawn")); r.passed != 1 {
		t.Fatalf("passed %v", r.passed)
	}
	r, ok = readActivityRow(row("a_skind", "user", "a_sid", "60", "signup_via", "form"))
	if !ok || r.signup != "user:60" || r.via != "form" || r.user != "" {
		t.Fatalf("%+v", r)
	}
	if _, ok := readActivityRow(cwlogstest.Rows("t", "not-a-time", activityHits, "1")); ok {
		t.Fatal("時刻の読めない行")
	}
}
