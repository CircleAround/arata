package cwlogs

import (
	"context"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// user_multi_source (同じ利用者の 1 時間の多数の広い送り元。ADR 0099) の日の値。値はすべて架空。実 AWS には接続しない (cwlogstest.Sim)。

func multiChecks(inactive bool) config.Checks {
	c := activityChecks()
	if !inactive {
		c.UserInactiveAccess.Sources = nil
	}
	c.SignupBurst.Sources = nil
	c.UserMultiSource = config.UserMultiSource{Sources: []string{"web"}, HighWide: 5, CriticalWide: 4, NewWithin: "24h"}
	return c
}

func multiEvents() []cwlogstest.Event {
	var ev []cwlogstest.Event
	n := 0
	add := func(at time.Time, method, ip string, status int, extra ...string) {
		n++
		ev = append(ev, userReq(at, rid(n), method, "/items", ip, status, extra...)...)
	}
	// 80: 02 時に 6 つの広い送り元 (IPv4 の /16 が 5 つ・IPv6 の /32 が 1 つ)。10.1.0.5 と 10.1.9.9 は同じ /16 で別の /24。2001:db8:1::1 と 2001:db8:2::1 は同じ /32 で別の /48
	for i, ip := range []string{"203.0.113.1", "198.51.100.2", "192.0.2.3", "192.168.0.4", "10.1.0.5", "2001:db8:1::1", "10.1.9.9", "2001:db8:2::1"} {
		add(day21(2, 5*i, 0), "GET", ip, 200, "actor kind=user id=80")
	}
	add(day21(2, 50, 0), "POST", "10.1.0.5", 401, "actor kind=user id=80") // 拒まれた要求も送り元に数える
	// 81: 退会済み (state) で 03 時に 4 つ
	for i, ip := range []string{"203.0.113.1", "198.51.100.2", "192.0.2.3", "192.168.0.4"} {
		add(day21(3, 5*i, 0), "GET", ip, 401, "actor kind=user id=81 state=withdrawn")
	}
	// 82: 04:00 に登録し、04 時に 4 つ (作ったばかり)
	add(day21(4, 0, 0), "POST", "203.0.113.7", 302, "signup result=success kind=user id=82 via=form")
	for i, ip := range []string{"203.0.113.1", "198.51.100.2", "192.0.2.3", "192.168.0.4"} {
		add(day21(4, 5+5*i, 0), "GET", ip, 200, "actor kind=user id=82")
	}
	// 83: Wi-Fi とモバイルの回線 (2 つ)。日の値に残さない
	add(day21(5, 0, 0), "GET", "203.0.113.1", 200, "actor kind=user id=83")
	add(day21(5, 10, 0), "GET", "198.51.100.2", 200, "actor kind=user id=83")
	// 84: 正時をまたいで 3 つずつ (1 時間の箱では 3、隣の時と合わせて 6)
	for i, ip := range []string{"203.0.113.1", "198.51.100.2", "192.0.2.3"} {
		add(day21(5, 50+3*i, 0), "GET", ip, 200, "actor kind=user id=84")
	}
	for i, ip := range []string{"192.168.0.4", "10.1.0.5", "172.16.0.6"} {
		add(day21(6, 1+3*i, 0), "GET", ip, 200, "actor kind=user id=84")
	}
	// 85: 代わりのログイン (by) は数えない
	for i, ip := range []string{"203.0.113.1", "198.51.100.2", "192.0.2.3", "192.168.0.4"} {
		add(day21(7, 5*i, 0), "GET", ip, 200, "actor kind=user id=85 by=staff:5")
	}
	return ev
}

func multiCollector(t *testing.T, checks config.Checks, ls *memLastSeen) (*Collector, *sinkRecorder) {
	t.Helper()
	return multiCollectorSrc(t, activitySource(), checks, ls)
}

func multiCollectorSrc(t *testing.T, src config.Source, checks config.Checks, ls *memLastSeen) (*Collector, *sinkRecorder) {
	t.Helper()
	sim := &cwlogstest.Sim{Events: multiEvents()}
	f := &cwlogstest.Fake{}
	f.On("as "+activityHits, sim.Response(nil))
	col, err := New(src, checks, f)
	if err != nil {
		t.Fatal(err)
	}
	col.Now = func() time.Time { return activityNow }
	col.Parts = &memParts{}
	col.IPUsers = &memIPUsers{}
	col.IPUsersRetentionDays = 15
	col.LastSeenRetentionDays = 400
	col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true})
	if ls != nil {
		col.LastSeen = ls
	}
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: activityNow.Add(-time.Hour), To: activityNow}, sink); err != nil {
		t.Fatal(err)
	}
	return col, sink
}

func TestCollectMultiSource(t *testing.T) {
	_, sink := multiCollector(t, multiChecks(false), nil)
	day := "2026-10-21"
	h := func(hh int) float64 { return float64(day21(hh, 0, 0).Unix()) }
	u := func(hh, mm int) float64 { return float64(day21(hh, mm, 0).Unix()) }
	want := map[string]float64{
		day + "|" + MetricMultiWide + "|user:80":                 6,
		day + "|" + MetricMultiDetail + "|user:80|hour":          h(2),
		day + "|" + MetricMultiDetail + "|user:80|ips":           8,
		day + "|" + MetricMultiDetail + "|user:80|narrow":        8,
		day + "|" + MetricMultiDetail + "|user:80|wide_2h":       6,
		day + "|" + MetricMultiIPs + "|user:80|203.0.113.1":      u(2, 0),
		day + "|" + MetricMultiIPs + "|user:80|2001:db8:2::1":    u(2, 35),
		day + "|" + MetricMultiIPRequests + "|user:80|10.1.0.5":  2,
		day + "|" + MetricMultiIPPassed + "|user:80|10.1.0.5":    1,
		day + "|" + MetricMultiWide + "|user:81":                 4,
		day + "|" + MetricMultiMarks + "|user:81|state":          4,
		day + "|" + MetricMultiStates + "|user:81|withdrawn":     4,
		day + "|" + MetricMultiIPPassed + "|user:81|203.0.113.1": 0,
		day + "|" + MetricMultiWide + "|user:82":                 4,
		day + "|" + MetricMultiMarks + "|user:82|new_id":         u(4, 0),
		day + "|" + MetricMultiWide + "|user:84":                 3,
		day + "|" + MetricMultiDetail + "|user:84|hour":          h(5),
		day + "|" + MetricMultiDetail + "|user:84|wide_2h":       6,
		day + "|" + MetricMultiDist + "|wide|max":                6,
		day + "|" + MetricMultiDist + "|wide|ge3":                4,
		day + "|" + MetricMultiDist + "|wide|ge4":                3,
		day + "|" + MetricMultiDist + "|wide|ge5":                1,
		day + "|" + MetricMultiDist + "|wide|ge7":                0,
		day + "|" + MetricMultiDist + "|wide6|max":               1,
		day + "|" + MetricMultiDist + "|ip|max":                  8,
		day + "|" + MetricMultiDist + "|p24|max":                 8,
	}
	m := sink.metrics()
	for k, w := range want {
		if got, ok := m[k]; !ok || got != w {
			t.Errorf("%s = %v (ok %v), want %v", k, got, ok, w)
		}
	}
	for k, v := range m {
		if strings.Contains(k, "|"+MetricMultiWide+"|") {
			if _, ok := want[k]; !ok {
				t.Errorf("余分な利用者 %s = %v (83 は 2 つ、85 は代わりのログイン)", k, v)
			}
		}
		if strings.Contains(k, "|user:80|") && strings.Contains(k, "|"+MetricMultiMarks+"|") {
			t.Errorf("80 に印は無い: %s", k)
		}
	}
}

// user_inactive_access も同じソースを読むとき、印 D・R・N を添える (ADR 0099 の 4 節の (c))。作ったばかり (b) は signup の行の登録の時刻だけ。
func TestCollectMultiSourceMarks(t *testing.T) {
	ls := &memLastSeen{since: "2026-01-01", prev: map[string]string{}, last: map[string]string{"user:80": "2026-05-01", "user:84": "2026-10-20"}}
	_, sink := multiCollector(t, multiChecks(true), ls)
	m := sink.metrics()
	day := "2026-10-21"
	if got := m[day+"|"+MetricMultiMarks+"|user:80|D"]; got != 1 {
		t.Errorf("80 は休眠 (D): %v", got)
	}
	if _, ok := m[day+"|"+MetricMultiMarks+"|user:84|D"]; ok {
		t.Error("84 は前の日に活動している")
	}
	// 82 は登録の行がある (作ったばかり。D にしない)
	if got := m[day+"|"+MetricMultiMarks+"|user:82|new_id"]; got != float64(day21(4, 0, 0).Unix()) {
		t.Errorf("82 の new_id: %v", got)
	}
}

// 作ったばかり (new_id) は signup の行の登録の時刻があるときだけ。user_last_seen の記録が無いだけの id は new_id にしない
// (導入から dormant_days の間は、久しぶりに戻った正規の利用者も記録が無い。0098 の D と同じ考え)。
// signup の行を読まないソースでは new_id を使わず、日ごとに multi_source_no_signup を出す (チェックが coverage.notes に出す)。
func TestCollectMultiSourceNewIDOnlyFromSignup(t *testing.T) {
	ls := &memLastSeen{since: "2026-01-01", prev: map[string]string{}, last: map[string]string{"user:84": "2026-10-20"}}
	_, sink := multiCollector(t, multiChecks(true), ls)
	m := sink.metrics()
	if got, ok := m["2026-10-21|"+MetricMultiMarks+"|user:80|new_id"]; ok {
		t.Errorf("80 は記録が無いだけ (登録の行が無い): %v", got)
	}
	if _, ok := m["2026-10-21|"+MetricMultiNoSignup+"|"]; ok {
		t.Error("signup の行を読むソースでは出さない")
	}
	src := activitySource()
	src.Request.Signup = nil
	_, sink = multiCollectorSrc(t, src, multiChecks(true), ls)
	m = sink.metrics()
	if got := m["2026-10-21|"+MetricMultiNoSignup+"|"]; got != 1 {
		t.Errorf("no_signup: %v", got)
	}
	if _, ok := m["2026-10-21|"+MetricMultiMarks+"|user:82|new_id"]; ok {
		t.Error("signup の行を読まないソースでは new_id を使わない")
	}
	if got := m["2026-10-21|"+MetricMultiWide+"|user:80"]; got != 6 {
		t.Errorf("数えることは変わらない: %v", got)
	}
}

// user_multi_source だけを書いたソースでも A を流す (user_inactive_access・signup_burst を書かない)。
func TestCollectMultiSourceOnly(t *testing.T) {
	c := multiChecks(false)
	col, err := New(activitySource(), c, &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	if !col.activityCovered() {
		t.Fatal("A を流す")
	}
	c.UserMultiSource.Sources = nil
	col, err = New(activitySource(), c, &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	if col.activityCovered() {
		t.Fatal("どのチェックも書かなければ流さない")
	}
}

func TestWidePrefix(t *testing.T) {
	for _, c := range []struct{ ip, wide, narrow string }{
		{"192.168.3.9", "192.168.0.0/16", "192.168.3.0/24"},
		{"2001:db8:1:2::1", "2001:db8::/32", "2001:db8:1::/48"},
		{"::ffff:10.1.2.3", "10.1.0.0/16", "10.1.2.0/24"},
	} {
		a := netip.MustParseAddr(c.ip).Unmap()
		if w, n := widePrefix(a).String(), narrowPrefix(a).String(); w != c.wide || n != c.narrow {
			t.Errorf("%s: %s %s", c.ip, w, n)
		}
	}
}

// A の行 (ログ由来の送り元・利用者・数) から user_multi_source の束を作る所 (ADR 0041)。守る規則:
//   - 利用者の key は <kind>:<id> の形に合ったものだけ、送り元は netip の正規の形 (IPv4 射影は IPv4)
//   - 広い送り元の数 ≦ 送り元の数 ≦ IP の数 ≦ maxMultiIPs、IPv4 と IPv6 の広い送り元の和 = 広い送り元の数
//   - 通った数 ≦ 要求の数、要求の数は maxRequestCount まで (箱をまとめた窓でも)
func FuzzActivityMulti(f *testing.F) {
	f.Add("2026-10-21 02:00:00.000", "1792548600000", "198.51.100.30", "user", "80", "", "3", "1", "", 3)
	f.Add("2026-10-21 02:00:00.000", "x", "::ffff:203.0.113.1", "user", "a@b", "withdrawn", "1e300", "NaN", "user 9", 40)
	f.Add("2026-10-21 02:00:00.000", "1792548600000", "2001:db8::1%eth0", "User", "1", "x", "-1", "2", "", 1)
	f.Fuzz(func(t *testing.T, tt, at, ip, kind, id, state, n, ok, signup string, spread int) {
		ms := newMultiInput()
		spread = min(max(spread, 1), 300)
		for i := 0; i < spread; i++ {
			raw := cwlogstest.Rows("t", tt, "a_t", at, "ip", ip, "user_kind", kind, "user_id", id, "user_state", state, activityHits, n, "a_n_ok", ok, "a_skind", "user", "a_sid", signup)
			r, good := readActivityRow(raw)
			if !good {
				continue
			}
			if i > 0 && r.ip.IsValid() && r.ip.Is4() {
				// 同じ利用者が別の送り元から来たことにする (送り元の数の上限を確かめる)
				b := r.ip.As4()
				b[1], b[3] = byte(i), byte(i/256)
				r.ip = netip.AddrFrom4(b)
			}
			ms.add(r)
		}
		// ip_user_days の材料: IP は正規の形、利用者は形に合う key だけ (ログ由来の任意の文字列を数えない)
		for _, ips := range ms.ipUsers {
			for a, users := range ips {
				if !a.IsValid() || a.Is4In6() || a.Zone() != "" || len(users) == 0 {
					t.Fatalf("ip_user_days の IP %v", a)
				}
				for u := range users {
					if !validUserKey(u) {
						t.Fatalf("ip_user_days の利用者 %q", u)
					}
				}
			}
		}
		// 箱をまとめた窓 (ADR 0101 の 2 節) も、IP の数は maxMultiIPs まで、数は maxRequestCount まで
		var slots []time.Time
		for s := range ms.slots {
			slots = append(slots, s)
		}
		for _, users := range ms.slots {
			for user := range users {
				for _, v := range mergeMultiIPs(ms, slots, user) {
					if v.passed > v.n || v.n > maxRequestCount || v.n < 1 {
						t.Fatalf("窓: %+v", v)
					}
				}
				if n := len(mergeMultiIPs(ms, slots, user)); n > maxMultiIPs {
					t.Fatalf("窓の IP の数 %d", n)
				}
			}
		}
		for _, users := range ms.slots {
			for user, ips := range users {
				if !validUserKey(user) {
					t.Fatalf("利用者の key %q", user)
				}
				cnt := countMulti(ips)
				if len(cnt.wide) > cnt.narrow || cnt.narrow > cnt.ips || cnt.ips > maxMultiIPs || cnt.wide4+cnt.wide6 != len(cnt.wide) {
					t.Fatalf("%+v", cnt)
				}
				for a, v := range ips {
					if !a.IsValid() || a.Is4In6() || a.Zone() != "" || a.String() != netip.MustParseAddr(a.String()).String() {
						t.Fatalf("送り元 %v", a)
					}
					if v.passed > v.n || v.n > maxRequestCount || v.n < 1 {
						t.Fatalf("%+v", v)
					}
				}
			}
		}
	})
}

type memIPUsers struct {
	days map[string]map[string]int // <source>|<日> → IP → 利用者の数
	keep []string
}

func (m *memIPUsers) ReplaceIPUserDay(_ context.Context, source, date string, rows []store.IPUserRow, keepFrom string) error {
	if m.days == nil {
		m.days = map[string]map[string]int{}
	}
	d := map[string]int{}
	for _, r := range rows {
		d[r.IP] = r.Users
	}
	m.days[source+"|"+date] = d
	m.keep = append(m.keep, keepFrom)
	return nil
}

// IP ごとの、通った要求をした異なる利用者の数 (ip_user_days。ADR 0099 の 7 節)。state の付いた要求・by の付いた要求・拒まれただけの要求・登録の要求は数えない。
func TestCollectIPUserDays(t *testing.T) {
	col, _ := multiCollector(t, multiChecks(true), &memLastSeen{since: "2026-01-01", prev: map[string]string{}, last: map[string]string{}})
	m := col.IPUsers.(*memIPUsers)
	got := m.days["web|2026-10-21"]
	want := map[string]int{
		"203.0.113.1": 4, "198.51.100.2": 4, // 80・82・83・84 (81 は state、85 は by)
		"192.0.2.3": 3, "192.168.0.4": 3, // 80・82・84
		"10.1.0.5": 2, // 80 (通った GET)・84
		"10.1.9.9": 1, "2001:db8:1::1": 1, "2001:db8:2::1": 1, "172.16.0.6": 1,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
	if len(m.keep) == 0 || m.keep[0] != "2026-10-06" {
		t.Errorf("keepFrom (15 日): %v", m.keep)
	}
	// signed_in (ADR 0158) を書いたときだけ、入れ終えた時の印を出す
	hours := func(c config.Checks) map[string]float64 {
		_, sink := multiCollector(t, c, &memLastSeen{since: "2026-01-01", prev: map[string]string{}, last: map[string]string{}})
		out := map[string]float64{}
		for k, v := range sink.metrics() {
			if p := strings.SplitN(k, "|", 3); p[1] == MetricWAFCollateralUsersRead {
				out[p[0]+"|"+p[2]] = v
			}
		}
		return out
	}
	c := multiChecks(true)
	if got := hours(c); len(got) != 0 {
		t.Errorf("signed_in を書かない設定の印: %v", got)
	}
	c.WAFCollateral.Session = config.WAFCollateralSession{Match: config.WAFCollateralCookieHeader, SignedIn: config.WAFCollateralSignedIn{Sources: []string{"web"}, LookbackDays: 1}}
	read := hours(c)
	if v, ok := read["2026-10-21|02"]; !ok || v != 0 {
		t.Errorf("読み終えた時の印: %v", read)
	}
	if _, ok := read["2026-10-21|"+activityNow.Format("15")]; ok {
		t.Errorf("終わっていない時に印を出した: %v", read)
	}
	// user_multi_source を書かないソースでは書かない
	c = multiChecks(true)
	c.UserMultiSource.Sources = nil
	col, _ = multiCollector(t, c, &memLastSeen{since: "2026-01-01", prev: map[string]string{}, last: map[string]string{}})
	if len(col.IPUsers.(*memIPUsers).days) != 0 {
		t.Error("user_multi_source のソースだけ")
	}
}

// 0098 の X の multi_source の材料 (ADR 0099 の 6 節): R・N の候補の再設定と利用の送り元ごとに、その時のその利用者の広い送り元の数。
func TestCollectSignalIPWide(t *testing.T) {
	ev := signalEvents()
	n := 900
	for i, ip := range []string{"192.0.2.60", "10.1.0.5", "192.168.0.4"} {
		n++
		ev = append(ev, userReq(day21(2, 25+5*i, 0), rid(n), "GET", "/items", ip, 200, "actor kind=user id=70")...)
	}
	run := func(c config.Checks) map[string]float64 {
		sim := &cwlogstest.Sim{Events: ev}
		f := &cwlogstest.Fake{}
		f.On("as "+activityHits, sim.Response(nil))
		col, err := New(signalSource(), c, f)
		if err != nil {
			t.Fatal(err)
		}
		col.Now = func() time.Time { return activityNow }
		col.Parts = &memParts{}
		col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true})
		col.LastSeen = &memLastSeen{since: "2026-01-01", prev: map[string]string{}, last: map[string]string{"user:70": "2026-05-01", "user:71": "2026-10-20", "user:72": "2026-03-01"}}
		sink := &sinkRecorder{}
		if err := col.Collect(t.Context(), collect.Window{From: activityNow.Add(-time.Hour), To: activityNow}, sink); err != nil {
			t.Fatal(err)
		}
		return sink.metrics()
	}
	m := run(multiChecks(true))
	day := "2026-10-21"
	// 70 は 02 時に 198.51 (再設定と利用)・192.0・10.1・192.168 の 4 つ
	for _, k := range []string{"user:70|reset|198.51.100.30", "user:70|use|198.51.100.31"} {
		if got := m[day+"|"+MetricSignalIPWide+"|"+k]; got != 4 {
			t.Errorf("%s = %v", k, got)
		}
	}
	// 3 より少ない時は出さない (71 は 198.51 の 1 つ、72 は 192.0 の 1 つ)
	for k := range m {
		if strings.Contains(k, "|"+MetricSignalIPWide+"|") && !strings.Contains(k, "user:70|") {
			t.Errorf("出さない: %s", k)
		}
	}
	// user_multi_source を書かないソースでは出さない
	c := multiChecks(true)
	c.UserMultiSource.Sources = nil
	for k := range run(c) {
		if strings.Contains(k, "|"+MetricSignalIPWide+"|") {
			t.Errorf("出さない: %s", k)
		}
	}
}

// user_multi_source だけが読むソースも、http_user_activity を出したことになる (ならないと、engine がこのチェックを「材料のソースが無い」として skip する)。
func TestMultiOnlySourceYieldsActivity(t *testing.T) {
	col, err := New(activitySource(), multiChecks(false), &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true})
	if got := col.Yields(); !slices.Contains(got, record.KindHTTPUserActivity) {
		t.Fatalf("yields %v", got)
	}
}
