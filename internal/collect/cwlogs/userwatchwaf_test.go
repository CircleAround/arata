package cwlogs

import (
	"math"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// user_watch.waf_actions の材料 (ADR 0146 の 2 節)。パスと値はすべて架空。実 AWS には接続しない。

func watchActions() []config.UserWatchWAFAction {
	return []config.UserWatchWAFAction{
		{Name: "deletes", Entries: []config.Endpoint{{Methods: []string{"DELETE", "POST"}, Path: "/admin/members/:id/close", AnyExtension: true}}, MaxTotal: intp(0)},
		{Name: "exports", Entries: []config.Endpoint{{Method: "GET", Path: "/admin/members/export"}}},
	}
}

func watchWAFChecks() config.Checks {
	c := signupWAFChecks()
	c.UserWatch = userWatch("admin:1001")
	c.UserWatch.WAFActions = watchActions()
	return c
}

// waf_actions を書かなければ signup_waf の文も A の文も 1 バイトも変わらない。書けば signup_waf の列だけが増え、A は変わらない。
func TestUserWatchWAFQuery(t *testing.T) {
	p, _ := ProfileFor(wafSource())
	before, err := SignupWAFQuery(p, signupWAFChecks())
	if err != nil {
		t.Fatal(err)
	}
	c := signupWAFChecks()
	c.UserWatch = userWatch("admin:1001") // 利用者だけ (種類なし)
	if q, err := SignupWAFQuery(p, c); err != nil || q.Query != before.Query {
		t.Fatalf("書いていないのに変わった: %v\n%s", err, q.Query)
	}
	c.UserWatch, c.UserWatch.WAFActions = config.UserWatch{}, watchActions() // 利用者が無ければ数えない
	if q, err := SignupWAFQuery(p, c); err != nil || q.Query != before.Query {
		t.Fatalf("利用者が無いのに変わった: %v\n%s", err, q.Query)
	}
	q, err := SignupWAFQuery(p, watchWAFChecks())
	if err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "signup_waf_user_watch_query.golden", strings.ReplaceAll(q.Query, uncaptureGroups(idSegment), "<:id>")+"\n")
	// login_waf_risk と一緒でも、sw_mp は 1 度だけ作り、login_waf_risk の列は変わらない
	lc := loginWAFChecks()
	login, err := SignupWAFQuery(p, lc)
	if err != nil {
		t.Fatal(err)
	}
	lc.UserWatch = watchWAFChecks().UserWatch
	both, err := SignupWAFQuery(p, lc)
	if err != nil || strings.Count(both.Query, " as sw_mp") != 1 {
		t.Fatalf("%v\n%s", err, both.Query)
	}
	for _, line := range strings.Split(login.Query, "\n") {
		if strings.HasPrefix(line, "| parse sw_mp") && !strings.Contains(both.Query, line) {
			t.Fatalf("login_waf_risk の印が変わった: %s", line)
		}
	}

	// A の文は変わらない (送り元は A の行に今もある)
	a := afterChecks()
	a.UserWatch = userWatch("admin:1001")
	withoutWAF := activityQueryText(t, a)
	a.UserWatch.WAFActions = watchActions()
	if got := activityQueryText(t, a); got != withoutWAF {
		t.Fatalf("A が変わった:\n%s\n---\n%s", withoutWAF, got)
	}
}

func TestUserWatchWAFQueryMatch(t *testing.T) {
	q, err := SignupWAFQuery(Profile{}, watchWAFChecks())
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		name, in string
		want     bool
	}{
		{"sw_ua_deletes", "POST /admin/members/42/close", true}, {"sw_ua_deletes", "DELETE /Admin/members/42/close.json?x=1", true},
		{"sw_ua_deletes", "GET /admin/members/42/close", false}, {"sw_ua_deletes", "POST /admin/members/42/closed", false},
		{"sw_ua_exports", "GET /admin/members/export", true}, {"sw_ua_exports", "GET /admin/members/export.csv", false}, {"sw_ua_exports", "POST /admin/members/export", false},
	} {
		if got := mpRegex(t, q.Query, x.name).MatchString(x.in); got != x.want {
			t.Errorf("%s %q: %v", x.name, x.in, got)
		}
	}
}

// 長さの上限を超える文は config check・doctor (LongQueries) が知らせ、収集は送らずに止める。
func TestUserWatchWAFLongQuery(t *testing.T) {
	c := watchWAFChecks()
	for i := len(c.UserWatch.WAFActions); i < config.MaxUserWatchWAFActions; i++ {
		c.UserWatch.WAFActions = append(c.UserWatch.WAFActions, config.UserWatchWAFAction{Name: "kind_" + string(rune('a'+i))})
	}
	for i := range c.UserWatch.WAFActions {
		for j := len(c.UserWatch.WAFActions[i].Entries); j < config.MaxResetEndpoints; j++ {
			c.UserWatch.WAFActions[i].Entries = append(c.UserWatch.WAFActions[i].Entries, config.Endpoint{Method: "POST", Path: "/" + strings.Repeat("x", 190) + strconv.Itoa(i*100+j)})
		}
	}
	col, err := New(wafSource(), c, &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	if l := col.LongQueries(); len(l) != 1 || !strings.Contains(l[0], WAFSignupPartsQuery) || !strings.Contains(l[0], "user_watch.waf_actions") {
		t.Fatalf("%v", l)
	}
	if _, err := SignupWAFQuery(col.prof, c); err == nil {
		t.Fatal("収集は送らずに止める")
	}
}

// uaRow は signup_waf の、操作の入口の行。
func uaRow(at, ip, action, name string, n int) map[string]string {
	r := swRow(at, ip, swJA4Tool, "POST", "0", "0", n)
	r["action"], r[watchWAFColumn(name)] = action, "1"
	return r
}

func TestEmitUserWatchWAF(t *testing.T) {
	rows := []map[string]string{
		uaRow("2026-10-21 10:05:00.000", "198.51.100.7", "ALLOW", "deletes", 2),
		uaRow("2026-10-21 10:05:00.000", "::ffff:198.51.100.7", "ALLOW", "deletes", 1), // 同じ送り元
		uaRow("2026-10-21 10:06:00.000", "198.51.100.7", "BLOCK", "deletes", 5),        // 止めた要求は数えない
		uaRow("2026-10-21 10:06:00.000", "198.51.100.7", "CAPTCHA", "exports", 5),
		uaRow("2026-10-21 10:07:00.000", "bad", "ALLOW", "deletes", 1),
		uaRow("2026-10-21 10:08:00.000", "203.0.113.5", "ALLOW", "exports", 1),
		uaRow("2026-10-21 10:09:00.000", "203.0.113.5", "ALLOW", "gone", 1), // 設定に無い種類
	}
	m := putWAFParts(t, watchWAFChecks(), rows)
	key := func(ip string, min int) string {
		return ip + "|" + strconv.FormatInt(time.Date(2026, 10, 21, 10, min, 0, 0, time.UTC).Unix(), 10)
	}
	want := map[string]float64{
		MetricUserWatchWAF + "|" + key("198.51.100.7", 5) + "|deletes": 3,
		MetricUserWatchWAF + "|" + key("203.0.113.5", 8) + "|exports":  1,
		MetricUserWatchWAFHoursRead + "|10":                            1, // putWAFParts は行の上限に当たった印 (3 行) を付けない。下で確かめる
	}
	got := map[string]float64{}
	for k, v := range m {
		if k = strings.TrimPrefix(k, "2026-10-21|"); strings.HasPrefix(k, "user_watch_") {
			got[k] = v
		}
	}
	delete(want, MetricUserWatchWAFHoursRead+"|10")
	if v, ok := got[MetricUserWatchWAFHoursRead+"|10"]; !ok || v != 0 {
		t.Errorf("読んだ時の印: %v %v", v, ok)
	}
	delete(got, MetricUserWatchWAFHoursRead+"|10")
	wantMetrics(t, got, want)

	// 書かなければ残さない。login_waf_risk・signup の値は変わらない
	for k := range putWAFParts(t, signupWAFChecks(), rows) {
		if strings.Contains(k, "|user_watch_") {
			t.Fatalf("書かずに残した: %s", k)
		}
	}
	lc := loginWAFChecks()
	lr := append(rows, lwRow("2026-10-21 10:05:00.000", "198.51.100.7", "POST", "ALLOW", loginWAFColumns["withdraw"], "", 1))
	login := putWAFParts(t, lc, lr)
	lc.UserWatch = watchWAFChecks().UserWatch
	for k, v := range putWAFParts(t, lc, lr) {
		if strings.Contains(k, "|user_watch_") {
			continue
		}
		if login[k] != v {
			t.Errorf("waf_actions で変わった: %s = %v, want %v", k, v, login[k])
		}
		delete(login, k)
	}
	if len(login) != 0 {
		t.Errorf("waf_actions で消えた: %v", login)
	}
}

// 行の上限に当たった時は印 1 (数は下限)。読んでいない時は印を出さない。
func TestEmitUserWatchWAFTruncated(t *testing.T) {
	parts := &memParts{}
	at := time.Date(2026, 10, 21, 10, 0, 0, 0, time.UTC)
	rows := []map[string]string{uaRow("2026-10-21 10:05:00.000", "198.51.100.7", "ALLOW", "deletes", 2)}
	rows[0][wafSignupTrunc] = "1"
	if err := parts.PutPart(t.Context(), "waf", WAFSignupPartsQuery, at, time.Hour, rows, 1); err != nil {
		t.Fatal(err)
	}
	if err := parts.PutPart(t.Context(), "waf", WAFSignupPartsQuery, at.Add(2*time.Hour), time.Hour, nil, 0); err != nil {
		t.Fatal(err)
	}
	sink := &sinkRecorder{}
	if err := (&Collector{src: wafSource(), checks: watchWAFChecks(), Parts: parts}).emitSignupWAF(t.Context(), at, at.Add(14*time.Hour), sink); err != nil {
		t.Fatal(err)
	}
	m := sink.metrics()
	if m["2026-10-21|"+MetricUserWatchWAFHoursRead+"|10"] != 1 || m["2026-10-21|"+MetricUserWatchWAFHoursRead+"|12"] != 0 {
		t.Fatalf("%v", m)
	}
	if _, ok := m["2026-10-21|"+MetricUserWatchWAFHoursRead+"|11"]; ok {
		t.Fatalf("読んでいない時に印: %v", m)
	}
}

// アプリの側: 見張る利用者の (時, 送り元) と、同じ時・同じ送り元のほかの利用者の数を user_ip_metrics に残す。
func TestEmitUserWatchIPs(t *testing.T) {
	parts := &memParts{}
	col, _ := activityCollector(t, nil, parts, activityNow, record.KindHTTPUserActivity)
	col.checks.UserWatch, col.Country = userWatch("admin:1001"), watchCountry
	col.checks.UserWatch.WAFActions = watchActions()
	other := func(at, ip, kind, id string) map[string]string {
		r := watchRow(at, ip, 1)
		r["user_kind"], r["user_id"] = kind, id
		return r
	}
	put := func(at time.Time, rows ...map[string]string) {
		t.Helper()
		if err := parts.PutPart(t.Context(), col.src.ID, ActivityPartsQuery, at, time.Hour, rows, 0); err != nil {
			t.Fatal(err)
		}
	}
	put(day21(2, 0, 0),
		watchRow("2026-10-21 02:00:00.000", "203.0.113.5", 3), watchRow("2026-10-21 02:10:00.000", "198.51.100.7", 1), watchRow("2026-10-21 02:20:00.000", "bad", 1),
		other("2026-10-21 02:30:00.000", "::ffff:203.0.113.5", "staff", "7"), other("2026-10-21 02:40:00.000", "203.0.113.5", "user", "1001"),
		other("2026-10-21 02:41:00.000", "203.0.113.5", "user", "1001"), // 同じ利用者は 1 人
		other("2026-10-21 02:50:00.000", "192.0.2.1", "staff", "8"))
	put(day21(3, 0, 0), other("2026-10-21 03:00:00.000", "198.51.100.7", "staff", "9")) // 別の時のほかの利用者は数えない
	sink := &sinkRecorder{}
	if err := col.emitActivity(t.Context(), day21(0, 0, 0), day21(5, 0, 0), sink); err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for k, v := range sink.metrics() {
		if strings.Contains(k, "|"+MetricUserWatchIPs+"|") {
			got[k] = v
		}
	}
	wantMetrics(t, got, map[string]float64{
		"2026-10-21|" + MetricUserWatchIPs + "|admin:1001|02|203.0.113.5":  2,
		"2026-10-21|" + MetricUserWatchIPs + "|admin:1001|02|198.51.100.7": 0,
	})
	if !record.IsUserIPMetric(MetricUserWatchIPs) || record.IsUserIPMetric(MetricUserWatchWAF) {
		t.Fatal("置き場所")
	}

	// 書かなければ残さない
	col.checks.UserWatch.WAFActions = nil
	sink = &sinkRecorder{}
	if err := col.emitActivity(t.Context(), day21(0, 0, 0), day21(5, 0, 0), sink); err != nil {
		t.Fatal(err)
	}
	for k := range sink.metrics() {
		if strings.Contains(k, MetricUserWatchIPs) {
			t.Fatalf("書かずに残した: %s", k)
		}
	}
}

// signup_waf の行はログ由来 (ADR 0041)。任意の行から user_watch_waf を作る。
// 守る規則:
//   - key は `<正規の形の送り元>|<分の頭の UNIX 秒>|<設定の種類の名前>` か `<時>` だけ
//   - 値は有限の 0 以上で、行の数 n を超えない。ALLOW でない行は数えない
func FuzzUserWatchWAFRows(f *testing.F) {
	f.Add("2026-10-21 10:05:00.000", "198.51.100.7", "ALLOW", "1", "", "2", "")
	f.Add("2026-10-21 10:05:00.000", "fe80::1%eth0", "ALLOW", "true", "1", "1e308", "1")
	f.Add("bad", "198.51.100.7|x", "allow", "1", "1", "NaN", "x")
	f.Add("2026-10-21 23:59:00.000", "::ffff:203.0.113.5", "BLOCK", "1", "0", "-1", "")
	f.Fuzz(func(t *testing.T, at, ip, action, del, exp, n, trunc string) {
		row := map[string]string{"t": at, "ip": ip, "action": action, "method": "POST", "n": n, watchWAFColumn("deletes"): del, watchWAFColumn("exports"): exp, wafSignupTrunc: trunc}
		parts := &memParts{}
		h := time.Date(2026, 10, 21, 10, 0, 0, 0, time.UTC)
		if err := parts.PutPart(t.Context(), "waf", WAFSignupPartsQuery, h, time.Hour, []map[string]string{row, row}, 0); err != nil {
			t.Fatal(err)
		}
		sink := &sinkRecorder{}
		if err := (&Collector{src: wafSource(), checks: watchWAFChecks(), Parts: parts}).emitSignupWAF(t.Context(), h, h.Add(time.Hour), sink); err != nil {
			t.Fatal(err)
		}
		wafKey := regexp.MustCompile(`^([^|]+)\|([0-9]+)\|(deletes|exports)$`)
		readKey := regexp.MustCompile(`^([01][0-9]|2[0-3])$`)
		rowN := math.Min(math.Floor(num(n)), maxRequestCount)
		for _, r := range sink.recs {
			m := r.(record.Metric)
			if !strings.HasPrefix(m.Metric, "user_watch_") {
				continue
			}
			if math.IsNaN(m.Value) || math.IsInf(m.Value, 0) || m.Value < 0 {
				t.Fatalf("値 %v", m)
			}
			switch m.Metric {
			case MetricUserWatchWAF:
				p := wafKey.FindStringSubmatch(m.Key)
				if p == nil || action != wafAllow {
					t.Fatalf("key %q (action %q)", m.Key, action)
				}
				if a, err := netip.ParseAddr(p[1]); err != nil || a.String() != p[1] || a.Is4In6() || a.Zone() != "" {
					t.Fatalf("送り元の形 %q", p[1])
				}
				if m.Value > 2*rowN {
					t.Fatalf("行の数より多い: %v > 2*%v", m.Value, rowN)
				}
			case MetricUserWatchWAFHoursRead:
				if !readKey.MatchString(m.Key) || (m.Value != 0 && m.Value != 1) {
					t.Fatalf("%v", m)
				}
			default:
				t.Fatalf("知らない日の値 %v", m)
			}
		}
	})
}
