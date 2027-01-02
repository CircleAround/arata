package cwlogs

import (
	"context"
	"fmt"
	"sort"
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
	c.UserInactiveAccess = config.UserInactiveAccess{Sources: []string{"web"}, States: []string{"withdrawn", "locked"}, IgnoreStates: []string{"unconfirmed"}, DormantDays: 90, ResetWindow: "1h", ReturnGap: "24h"}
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
	// ふつうの利用者 (state なし) は、user_last_seen と D のために (時, 送り元, 利用者) の行になる (ADR 0098 の 4 節)
	for i := 0; i < 5; i++ {
		add(day21(1, i, 0), "GET", "/items", "192.0.2.10", 200, "actor kind=user id=42")
	}
	add(day21(6, 0, 0), "GET", "/items", "192.0.2.11", 200, "actor kind=user id=43")
	add(day21(7, 0, 0), "GET", "/items", "192.0.2.12", 200, "actor kind=user id=44")
	add(day21(7, 30, 0), "GET", "/items", "192.0.2.12", 200, "actor kind=user id=44 by=staff:5") // 代わりのログインは活動に数えない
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
	col.LastSeenRetentionDays = 400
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
	q, err := ActivityQuery(col.prof, nil)
	if err != nil {
		t.Fatal(err)
	}
	(&cwlogstest.Sim{}).Rows(q.Query, now, now, nil) // 同じ一時フィールドを 2 度定義していない
	for _, want := range []string{
		"latest(rl_v_signup) as rl_signup", "latest(rl_v_signup_by) as rl_signup_by",
		"| fields bin(1h) as rl_bin", "min(@timestamp) as rl_first",
		"| filter not ispresent(by_id)", "| filter not ispresent(rl_signup_by)",
		"| parse rl_signup /^(?<a_skind>[a-z_]{1,32}) (?<a_sid>[A-Za-z0-9_-]{1,64})$/",
		"| fields coalesce(user_id, a_sid) as a_any\n| filter ispresent(a_any)",
		"| fields coalesce(user_state, a_sid) as a_m",
		`| fields concat(method, " ", status) as a_ms`,
		"| stats count(*) as " + activityHits + ", count(a_m) as a_mark, min(rl_first) as a_t, count(a_ok) as a_n_ok, count(a_pr) as a_n_pr by t, ip, user_kind, user_id, user_state, a_skind, a_sid, signup_via",
		"| sort a_mark desc\n| limit 10000",
	} {
		if !strings.Contains(q.Query, want) {
			t.Errorf("A に %q が無い:\n%s", want, q.Query)
		}
	}
	if q.Name != ActivityPartsQuery || len(q.Query) > UserQueryLen {
		t.Fatalf("name %q, len %d", q.Name, len(q.Query))
	}
	// state も signup も書かない設定では作らない
	if _, err := ActivityQuery(probeSourceProfile(t), nil); err == nil {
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

// memLastSeen は user_last_seen のフェイク (store.Dir.TouchUsers と同じ返し方。読み残した前の日の "?" は持たない)。
type memLastSeen struct {
	since      string
	last, prev map[string]string
	calls      []string // <日>|<利用者,…>|<keepFrom>
}

func (m *memLastSeen) TouchUsers(_ context.Context, _, date string, users []string, keepFrom string) (map[string]string, string, error) {
	if m.since == "" {
		m.since = date
	}
	if m.last == nil {
		m.last, m.prev = map[string]string{}, map[string]string{}
	}
	sorted := append([]string(nil), users...)
	sort.Strings(sorted)
	m.calls = append(m.calls, date+"|"+strings.Join(sorted, ",")+"|"+keepFrom)
	out := map[string]string{}
	for _, u := range users {
		l, ok := m.last[u]
		switch {
		case !ok:
			out[u] = ""
			m.last[u] = date
		case l == date:
			out[u] = m.prev[u]
		default:
			out[u], m.prev[u], m.last[u] = l, l, date
		}
	}
	return out, m.since, nil
}

func TestCollectActivity(t *testing.T) {
	sim := &cwlogstest.Sim{Events: activityEvents()}
	parts := &memParts{}
	col, f := activityCollector(t, sim, parts, activityNow, record.KindHTTPUserActivity, record.KindHTTPSignup)
	// 42 は 06-01 が最後 (90 日より前で休眠)、43 は前の日、44 は記録なし (始まりの日が 90 日より前なので休眠)
	seen := &memLastSeen{since: "2026-06-01", last: map[string]string{"user:42": "2026-06-01", "user:43": "2026-10-20"}, prev: map[string]string{}}
	col.LastSeen = seen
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
		// D (休眠): 42 と 44 と 56 (state=active は state なしと同じ)。state の付いた利用者・代わりのログイン・作った ID は活動に数えない
		day + "|" + MetricInactiveSignals + "|D":                   3,
		day + "|" + MetricLastSeenSince + "|":                      float64(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC).Unix()),
		day + "|" + MetricSignupWindowMax + "|203.0.113.7":         3, // 61 は 1 人
		day + "|" + MetricSignupCount + "|203.0.113.7":             3,
		day + "|" + MetricSignupWindowAt + "|203.0.113.7":          float64(day21(4, 0, 0).Unix()),
		day + "|" + MetricSignupTotal + "|":                        4,
		day + "|" + MetricSignupHours + "|":                        9,
		day + "|" + MetricSignupWindowIDs + "|203.0.113.7|user:60": float64(day21(4, 0, 0).Unix()),
		day + "|" + MetricSignupWindowIDs + "|203.0.113.7|user:61": float64(day21(4, 1, 0).Unix()),
		day + "|" + MetricSignupWindowIDs + "|203.0.113.7|user:62": float64(day21(4, 3, 0).Unix()),
		day + "|" + MetricSignupWindowVia + "|203.0.113.7|form":    2,
		day + "|" + MetricSignupWindowVia + "|203.0.113.7|oauth":   1,
		// 登録の方法ごとの時の数 (ADR 0106 の 4 節)。担当が作った登録 (by) は数えない
		day + "|" + MetricSignupViaHour + "|form|04":  2,
		day + "|" + MetricSignupViaHour + "|oauth|04": 1,
		day + "|" + MetricSignupViaHour + "|form|05":  1,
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
	// user_last_seen は時ごとに、その時のふつうの利用者だけで進める。保持は 400 日
	if got := strings.Join(seen.calls, " "); got != "2026-10-21|user:42|2025-09-16 2026-10-21|user:56|2025-09-16 2026-10-21|user:43|2025-09-16 2026-10-21|user:44|2025-09-16" {
		t.Fatalf("TouchUsers: %s", got)
	}
	if _, ok := m[day+"|"+MetricInactiveDormantUnknown+"|"]; ok {
		t.Fatal("分かる日に unknown を出した")
	}
	// ふつうの利用者の要求は state ごとの数に入れない (state の空の key を作らない)
	if _, ok := m[day+"|"+MetricInactiveStates+"|"]; ok {
		t.Fatal("state の無い要求を state ごとの数に入れた")
	}
	for _, r := range sink.recs {
		mt := r.(record.Metric)
		if mt.Metric == record.MetricUserIPRecorded {
			continue // 記録の印は種類ごとに出す (ADR 0131)
		}
		if mt.Metric == MetricIngestLagMax {
			continue // 読んだクエリごとの種類 (ingestlag_test.go)
		}
		if strings.HasPrefix(mt.Metric, "signup_") != (mt.From == record.KindHTTPSignup) || !strings.HasPrefix(mt.Metric, "signup_") && mt.From != record.KindHTTPUserActivity {
			t.Errorf("%s の From が %s", mt.Metric, mt.From)
		}
	}

	// 同じ時刻にもう一度回しても読み直さない。1 時間後は 09:00 だけを読み、その日を作り直す
	col, f = activityCollector(t, sim, parts, activityNow, record.KindHTTPUserActivity)
	col.LastSeen = seen
	sink = &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: activityNow.Add(-time.Hour), To: activityNow}, sink); err != nil || len(f.Queries()) != 0 || len(sink.recs) != 0 {
		t.Fatalf("読み直した: %v %d %d", err, len(f.Queries()), len(sink.recs))
	}
	later := activityNow.Add(time.Hour)
	col, f = activityCollector(t, sim, parts, later, record.KindHTTPUserActivity)
	col.LastSeen = seen
	sink = &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: later.Add(-time.Hour), To: later}, sink); err != nil || len(f.Queries()) != 1 {
		t.Fatalf("09:00: %v %d", err, len(f.Queries()))
	}
	// 作り直しても D は部品の行に書き添えた前の日から数える (同じ日を何度作っても変わらない)
	if m := sink.metrics(); m[day+"|"+MetricInactiveRequests+"|user:57|withdrawn"] != 1 || m[day+"|"+MetricInactiveRequests+"|user:50|withdrawn"] != 3 || m[day+"|"+MetricActivityHours+"|"] != 10 ||
		m[day+"|"+MetricInactiveSignals+"|D"] != 3 {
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
	// t は時 (1 段目の bin(1h))、a_t は最初の要求の時刻 (エポックのミリ秒)
	at := day21(2, 10, 30)
	row := func(kv ...string) map[string]string {
		return cwlogstest.Rows(append([]string{"t", "2026-10-21 02:00:00.000", "a_t", fmt.Sprint(at.UnixMilli()), "ip", "198.51.100.7", activityHits, "3", "a_n_ok", "1", "a_n_pr", "1"}, kv...)...)
	}
	r, ok := readActivityRow(row("user_kind", "user", "user_id", "50", "user_state", "withdrawn"))
	if !ok || r.user != "user:50" || r.state != "withdrawn" || r.n != 3 || r.passed != 2 || r.signup != "" || !r.t.Equal(day21(2, 10, 0)) {
		t.Fatalf("%+v %v", r, ok)
	}
	// state の無い利用者はふつうの活動。書き添えた前の日と始まりの日を読む。通った数も読む (user_multi_source の送り元ごとの数。ADR 0099)
	r, ok = readActivityRow(row("user_kind", "user", "user_id", "42", "a_prev", "2026-06-01", "a_since", "2026-05-01"))
	if !ok || r.user != "user:42" || r.state != "" || r.passed != 2 || r.prev != "2026-06-01" || r.since != "2026-05-01" || !r.seen {
		t.Fatalf("%+v", r)
	}
	// 形に合わない値は捨てる (Insights の結果は信用しない入力)
	for _, kv := range [][]string{
		{"user_kind", "User", "user_id", "50", "user_state", "withdrawn"},
		{"user_kind", "user", "user_id", "a@b", "user_state", "withdrawn"},
	} {
		if r, _ := readActivityRow(row(kv...)); r.user != "" || r.state != "" {
			t.Errorf("%v: %+v", kv, r)
		}
	}
	// 形に合わない state の要求は、ふつうの活動にも数えない (state のある身元を休眠の判定から外す)
	for _, st := range []string{"active", "With drawn"} {
		if r, _ := readActivityRow(row("user_kind", "user", "user_id", "50", "user_state", st)); r.user != "" || r.seen {
			t.Errorf("%s: %+v", st, r)
		}
	}
	// 書き添えの値も形を確かめる
	if r, _ := readActivityRow(row("user_kind", "user", "user_id", "42", "a_prev", "x|y", "a_since", "bogus")); r.prev != "?" || r.since != "" {
		t.Fatalf("annotation: %+v", r)
	}
	// 通った数は全体を超えない
	if r, _ := readActivityRow(cwlogstest.Rows("t", "2026-10-21 02:00:00.000", activityHits, "1", "a_n_ok", "5", "a_n_pr", "5", "user_kind", "user", "user_id", "50", "user_state", "withdrawn")); r.passed != 1 {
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

// D の分からない間 (始まりの日から dormant_days が過ぎるまで) は印にせず、分からない利用者の数を出す。user_last_seen が無い収集も同じ。
func TestCollectActivityDormantUnknown(t *testing.T) {
	for _, seen := range []*memLastSeen{{since: "2026-10-01"}, nil} {
		col, _ := activityCollector(t, &cwlogstest.Sim{Events: activityEvents()}, &memParts{}, activityNow, record.KindHTTPUserActivity)
		if seen != nil {
			col.LastSeen = seen
		}
		sink := &sinkRecorder{}
		if err := col.Collect(t.Context(), collect.Window{From: activityNow.Add(-time.Hour), To: activityNow}, sink); err != nil {
			t.Fatal(err)
		}
		m := sink.metrics()
		day := "2026-10-21"
		if _, ok := m[day+"|"+MetricInactiveSignals+"|D"]; ok || m[day+"|"+MetricInactiveDormantUnknown+"|"] != 4 {
			t.Fatalf("seen %v: %s", seen != nil, dump(m))
		}
		if _, since := m[day+"|"+MetricLastSeenSince+"|"]; since != (seen != nil) {
			t.Fatalf("since: %s", dump(m))
		}
	}
}

func TestDormant(t *testing.T) {
	for _, c := range []struct {
		prev, since string
		d, known    bool
	}{
		{"2026-07-22", "2026-01-01", true, true},  // 90 日の前の日 (07-23) より前
		{"2026-07-23", "2026-01-01", false, true}, // ちょうど 90 日前は休眠でない
		{"", "2026-07-23", true, true},            // 記録なしで、始まりが 90 日前
		{"", "2026-07-24", false, false},          // 始まりから 90 日たっていない
		{"?", "2026-01-01", false, false},         // 前の日が分からない
		{"2026-07-01", "", false, false},          // user_last_seen が無い
		{"bogus", "2026-01-01", false, false},     // 形に合わない値
	} {
		if d, known := dormant("2026-10-21", c.prev, c.since, 90); d != c.d || known != c.known {
			t.Errorf("%+v: got %v %v", c, d, known)
		}
	}
}

// 行の上限に当たった時は、その時の行に印を書き添え、日の値に時の数を出す (その日の D は誤りうる)。
func TestActivityTruncatedHours(t *testing.T) {
	parts := &memParts{}
	col, _ := activityCollector(t, nil, parts, activityNow, record.KindHTTPUserActivity)
	col.LastSeen = &memLastSeen{since: "2026-01-01"}
	h := day21(2, 0, 0)
	rows := []map[string]string{cwlogstest.Rows("t", "2026-10-21 02:00:00.000", activityHits, "1", "user_kind", "user", "user_id", "42")}
	if err := col.annotateActivity(t.Context(), h, rows, true); err != nil {
		t.Fatal(err)
	}
	if rows[0][activityTrunc] != "1" || rows[0][activityPrev] != "" || rows[0][activitySince] != "2026-01-01" {
		t.Fatalf("書き添え: %v", rows[0])
	}
	if err := parts.PutParts(t.Context(), "web", ActivityPartsQuery, h, rows, 0); err != nil {
		t.Fatal(err)
	}
	sink := &sinkRecorder{}
	if err := col.emitActivity(t.Context(), DayStart(h), h.Add(time.Hour), sink); err != nil {
		t.Fatal(err)
	}
	if m := sink.metrics(); m["2026-10-21|"+MetricActivityTruncated+"|"] != 1 || m["2026-10-21|"+MetricInactiveSignals+"|D"] != 1 {
		t.Fatalf("%s", dump(m))
	}
}

// 版をまたぐ互換: v0.40.0 の A の部分の行 (軸は (1 分, 送り元, a_kind・a_id・a_state, 作った ID, 経路)。state の付いた要求と登録だけ) が
// 置いてある時は読み直さず、新しい形の時と混ぜて日の値を作り直す。S と登録の数は、全部を新しい形で読んだときと同じ。
// 旧い形の時は user_last_seen を進めない (ふつうの利用者の行が無い)。D はそれより後の時の利用者だけ。
func TestCollectActivityOldParts(t *testing.T) {
	sim := &cwlogstest.Sim{Events: activityEvents()}
	old := func(at time.Time, ip string, n, ok, pr int, kv ...string) map[string]string {
		return cwlogstest.Rows(append([]string{"t", at.Format("2006-01-02 15:04:05.000"), "ip", ip, activityHits, fmt.Sprint(n), "a_n_ok", fmt.Sprint(ok), "a_n_pr", fmt.Sprint(pr)}, kv...)...)
	}
	st := func(id, state string) []string { return []string{"a_kind", "user", "a_id", id, "a_state", state} }
	sg := func(id, via string) []string { return []string{"a_skind", "user", "a_sid", id, "signup_via", via} }
	// activityEvents の 00:00〜04:00 を、v0.40.0 の A が返した形で置く
	parts := &memParts{}
	oldHours := map[int][]map[string]string{
		2: {old(day21(2, 10, 0), "198.51.100.7", 1, 1, 0, st("50", "withdrawn")...), old(day21(2, 20, 0), "198.51.100.8", 1, 0, 1, st("50", "withdrawn")...),
			old(day21(2, 30, 0), "198.51.100.8", 1, 0, 0, st("50", "withdrawn")...)},
		3: {old(day21(3, 0, 0), "198.51.100.9", 1, 0, 0, st("51", "locked")...), old(day21(3, 1, 0), "198.51.100.9", 1, 0, 0, st("51", "locked")...),
			old(day21(3, 2, 0), "198.51.100.9", 1, 1, 0, st("52", "unconfirmed")...), old(day21(3, 3, 0), "198.51.100.9", 1, 1, 0, st("53", "frozen")...)},
		4: {old(day21(4, 0, 0), "203.0.113.7", 1, 0, 1, sg("60", "form")...), old(day21(4, 1, 0), "203.0.113.7", 1, 0, 1, sg("61", "form")...),
			old(day21(4, 3, 0), "203.0.113.7", 1, 0, 1, sg("62", "oauth")...), old(day21(4, 4, 0), "203.0.113.7", 1, 0, 1, sg("61", "form")...)},
	}
	for h := 0; h <= 4; h++ {
		if err := parts.PutParts(t.Context(), "web", ActivityPartsQuery, day21(h, 0, 0), oldHours[h], 0); err != nil {
			t.Fatal(err)
		}
	}
	col, f := activityCollector(t, sim, parts, activityNow, record.KindHTTPUserActivity, record.KindHTTPSignup)
	seen := &memLastSeen{}
	col.LastSeen = seen
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: activityNow.Add(-time.Hour), To: activityNow}, sink); err != nil {
		t.Fatal(err)
	}
	if n := len(f.Queries()); n != 4 {
		t.Fatalf("queries = %d, want 4 (05:00〜08:00。旧い形の時は読み直さない)", n)
	}
	// 全部を新しい形で読んだとき (TestCollectActivity) と同じ S と登録の値
	all, fAll := activityCollector(t, sim, &memParts{}, activityNow, record.KindHTTPUserActivity, record.KindHTTPSignup)
	all.LastSeen = &memLastSeen{}
	want := &sinkRecorder{}
	if err := all.Collect(t.Context(), collect.Window{From: activityNow.Add(-time.Hour), To: activityNow}, want); err != nil || len(fAll.Queries()) != 9 {
		t.Fatal(err)
	}
	got, w := sink.metrics(), want.metrics()
	for k, v := range w {
		// 部品ごとの数 (ADR 0162) は部品の形ごとの値なので比べない (旧い形の部品は、残す日数を過ぎて今は無い)
		if strings.Contains(k, "|inactive_signals|") || strings.Contains(k, "|inactive_dormant_unknown|") || strings.Contains(k, "|user_last_seen_since|") || partFormMetric(k) {
			continue
		}
		if got[k] != v {
			t.Errorf("%s = %v, want %v (全部を新しい形で読んだとき)", k, got[k], v)
		}
	}
	for k := range got {
		if _, ok := w[k]; !ok {
			t.Errorf("余分な値 %s = %v", k, got[k])
		}
	}
	// user_last_seen は新しい形で読んだ時 (05:00〜) の利用者だけで進める。始まりの日はその日
	if c := strings.Join(seen.calls, " "); c != "2026-10-21|user:43|2025-09-16 2026-10-21|user:44|2025-09-16" || seen.since != "2026-10-21" {
		t.Fatalf("TouchUsers: %s (since %s)", c, seen.since)
	}
	if got["2026-10-21|"+MetricInactiveDormantUnknown+"|"] != 2 {
		t.Fatalf("D の分からない数: %s", dump(got))
	}
}
