package cwlogs

import (
	"math"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// user_watch の材料 (ADR 0144 の 2 節)。値はすべて架空。実 AWS には接続しない。

func activityQueryText(t *testing.T, c config.Checks) string {
	t.Helper()
	col, err := New(signalSource(), c, &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	q, err := col.activityQuery()
	if err != nil {
		t.Fatal(err)
	}
	(&cwlogstest.Sim{}).Rows(q.Query, now, now, nil)
	return q.Query
}

// user_watch を書かない A の文を固定する (このチェックを足す前の版で作ったゴールデン。1 バイトも変えない。ADR 0144 の 2 節)。
func TestActivityQueryWithoutUserWatch(t *testing.T) {
	checkGolden(t, "activity_query.golden", activityQueryText(t, activityChecks())+"\n----\n"+activityQueryText(t, afterChecks())+"\n")
}

func intp(n int) *int { return &n }

func userWatch(users ...string) config.UserWatch {
	w := config.UserWatch{Severity: "high", ForeignSeverity: "high", Countries: []string{"JP"}}
	for _, u := range users {
		w.Users = append(w.Users, config.UserWatchUser{User: u, MaxRequests: 100, MaxWrites: intp(0)})
	}
	return w
}

// 見張る利用者を書くと、印の 1 行と coalesce の 1 つだけが増える。行の軸と列は変わらない。
func TestActivityQueryUserWatch(t *testing.T) {
	c := afterChecks()
	before := activityQueryText(t, c)
	c.UserWatch = userWatch("admin:1001", "staff:1001", "admin:a-B_2")
	after := activityQueryText(t, c)
	const mark = "\n| parse user_id /^(?<a_uw>1001|a-B_2)$/"
	if strings.Count(after, mark) != 1 || !strings.Contains(after, ", a_uw) as a_m") {
		t.Fatalf("印が無い:\n%s", after)
	}
	if got := strings.Replace(strings.Replace(after, mark, "", 1), ", a_uw) as a_m", ") as a_m", 1); got != before {
		t.Fatalf("印のほかも変わった:\n%s\n---\n%s", before, got)
	}
	c = afterChecks()
	c.UserWatch = userWatch("admin:1001")
	if n := len(activityQueryText(t, c)) - len(before); n > 45 {
		t.Fatalf("1 人で %d 字伸びた (約 40 字の見込み。ADR 0144)", n)
	}
	// 印が state だけの設定でも、印を足せる
	src := userSource(actorStateByRegex, "")
	c = activityChecks()
	c.SignupBurst.Sources, c.UserWatch = nil, userWatch("admin:1001")
	col, err := New(src, c, &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	q, err := col.activityQuery()
	if err != nil || !strings.Contains(q.Query, "| fields coalesce(user_state, a_uw) as a_m") || !strings.Contains(q.Query, "count(a_m) as a_mark") {
		t.Fatalf("%v\n%s", err, q.Query)
	}
}

// 長さの上限を超える文は、ID の数で伸びた分も LongQueries (config check・doctor) が知らせる。
func TestActivityQueryUserWatchLong(t *testing.T) {
	c := afterChecks()
	var users []string
	for i := 0; i < 100; i++ { // config の上限 (20 人) より多く書いて、上限を超えさせる
		users = append(users, "admin:"+strings.Repeat("a", 60)+strconv.Itoa(i))
	}
	c.UserWatch = userWatch(users...)
	col, err := New(signalSource(), c, &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	if l := strings.Join(col.LongQueries(), "\n"); !strings.Contains(l, " "+ActivityPartsQuery+" ") {
		t.Fatalf("%q", l)
	}
}

func watchCountry(a netip.Addr) string {
	switch {
	case netip.MustParsePrefix("198.51.100.0/24").Contains(a):
		return "JP"
	case netip.MustParsePrefix("203.0.113.0/24").Contains(a):
		return "US"
	case a.String() == "192.0.2.99":
		return "x|y" // 表の側の誤り。key に出さない
	}
	return ""
}

func watchEvents() []cwlogstest.Event {
	var ev []cwlogstest.Event
	n := 0
	add := func(at time.Time, method, uri, ip string, status int, extra ...string) {
		n++
		ev = append(ev, userReq(at, rid(n), method, uri, ip, status, extra...)...)
	}
	const admin = "actor kind=admin id=1001"
	add(day21(2, 10, 0), "GET", "/items", "198.51.100.7", 200, admin)
	add(day21(2, 11, 0), "GET", "/items", "198.51.100.7", 401, admin) // 拒まれた要求も数える
	add(day21(2, 12, 0), "DELETE", "/items/1", "198.51.100.8", 302, admin)
	add(day21(2, 13, 0), "POST", "/items", "198.51.100.8", 422, admin) // 通っていない書き込み
	add(day21(2, 14, 0), "GET", "/items", "203.0.113.5", 200, admin+" state=locked")
	add(day21(2, 15, 0), "GET", "/items", "192.0.2.10", 200, admin) // 国を引けない
	add(day21(2, 16, 0), "GET", "/items", "192.0.2.99", 200, admin)
	add(day21(3, 1, 0), "GET", "/items", "198.51.100.7", 200, admin)
	add(day21(2, 20, 0), "GET", "/items", "203.0.113.6", 200, "actor kind=user id=1001") // 種類の違う同じ ID
	add(day21(2, 21, 0), "GET", "/items", "203.0.113.6", 200, "actor kind=user id=42")
	add(day21(2, 22, 0), "GET", "/items", "203.0.113.6", 200, admin+" by=staff:5") // 代わりの操作は A が外す
	return ev
}

func collectWatch(t *testing.T, c config.Checks, country func(netip.Addr) string) (map[string]float64, []string) {
	t.Helper()
	f := &cwlogstest.Fake{}
	f.On("as "+activityHits, (&cwlogstest.Sim{Events: watchEvents()}).Response(nil))
	col, err := New(signalSource(), c, f)
	if err != nil {
		t.Fatal(err)
	}
	col.Now = func() time.Time { return activityNow }
	col.Parts, col.LastSeen, col.Country = &memParts{}, &memLastSeen{since: "2026-01-01"}, country
	col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true})
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: activityNow.Add(-time.Hour), To: activityNow}, sink); err != nil {
		t.Fatal(err)
	}
	return watchMetrics(sink), f.Queries()
}

// watchMetrics は user_watch の日の値だけ (日の値の名前から)。
func watchMetrics(s *sinkRecorder) map[string]float64 {
	out := map[string]float64{}
	for k, v := range s.metrics() {
		if day, rest, _ := strings.Cut(k, "|"); strings.HasPrefix(rest, "user_watch_") {
			out[day+"|"+rest] = v
		}
	}
	return out
}

func wantMetrics(t *testing.T, got, want map[string]float64) {
	t.Helper()
	for k, v := range want {
		if g, ok := got[k]; !ok || g != v {
			t.Errorf("%s = %v (%v), want %v", k, g, ok, v)
		}
	}
	for k, v := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("余分: %s = %v", k, v)
		}
	}
}

func TestCollectUserWatch(t *testing.T) {
	c := afterChecks()
	if m, _ := collectWatch(t, c, watchCountry); len(m) != 0 {
		t.Fatalf("書いていないのに残した: %v", m)
	}
	_, before := collectWatch(t, c, watchCountry)
	c.UserWatch = userWatch("admin:1001")
	m, after := collectWatch(t, c, watchCountry)
	if len(before) != len(after) {
		t.Fatalf("クエリの本数が変わった: %d → %d", len(before), len(after))
	}
	want := map[string]float64{
		"2026-10-21|" + MetricUserWatchHour + "|admin:1001|02|requests":   7,
		"2026-10-21|" + MetricUserWatchHour + "|admin:1001|02|writes":     1,
		"2026-10-21|" + MetricUserWatchHour + "|admin:1001|03|requests":   1,
		"2026-10-21|" + MetricUserWatchHour + "|admin:1001|03|writes":     0,
		"2026-10-21|" + MetricUserWatchCountry + "|admin:1001|02|JP":      2,
		"2026-10-21|" + MetricUserWatchCountry + "|admin:1001|02|US":      1,
		"2026-10-21|" + MetricUserWatchCountry + "|admin:1001|02|unknown": 2,
		"2026-10-21|" + MetricUserWatchCountry + "|admin:1001|03|JP":      1,
	}
	for h := 0; h < 9; h++ {
		want["2026-10-21|"+MetricUserWatchHoursRead+"|0"+strconv.Itoa(h)] = 0
	}
	wantMetrics(t, m, want)

	// 書き込みを数えない設定 (after_reset が無い) では、0 件と取り違えないよう writes を出さない。表が無ければ国は全部 unknown
	c = activityChecks()
	c.UserWatch = userWatch("admin:1001")
	m, _ = collectWatch(t, c, nil)
	for k := range m {
		if strings.HasSuffix(k, "|writes") {
			t.Errorf("数えていないのに出した: %s", k)
		}
	}
	if m["2026-10-21|"+MetricUserWatchCountry+"|admin:1001|02|unknown"] != 5 || m["2026-10-21|"+MetricUserWatchCountry+"|admin:1001|02|US"] != 0 {
		t.Fatalf("%v", m)
	}
}

func watchRow(at, ip string, n int) map[string]string {
	return map[string]string{"t": at, "ip": ip, activityHits: strconv.Itoa(n), "user_kind": "admin", "user_id": "1001"}
}

// 15 分の部品は 1 時間にまとめ、同じ送り元は 1 つに数える。行の上限で切れた時は、見張る利用者の行が無くても印を残す。
func TestEmitUserWatchParts(t *testing.T) {
	parts := &memParts{}
	col, _ := activityCollector(t, nil, parts, activityNow, record.KindHTTPUserActivity)
	col.checks.UserWatch, col.Country = userWatch("admin:1001"), watchCountry
	put := func(at time.Time, l time.Duration, rows ...map[string]string) {
		t.Helper()
		if err := parts.PutPart(t.Context(), col.src.ID, ActivityPartsQuery, at, l, rows, 0); err != nil {
			t.Fatal(err)
		}
	}
	put(day21(2, 0, 0), 15*time.Minute, watchRow("2026-10-21 02:00:00.000", "203.0.113.5", 3), watchRow("2026-10-21 02:00:00.000", "bad", 1))
	put(day21(2, 15, 0), 15*time.Minute, watchRow("2026-10-21 02:15:00.000", "203.0.113.5", 4), watchRow("2026-10-21 02:15:00.000", "::ffff:203.0.113.5", 1), watchRow("2026-10-21 02:15:00.000", "", 1))
	cut := watchRow("2026-10-21 04:00:00.000", "198.51.100.7", 1)
	cut["user_id"], cut[activityTrunc] = "42", "1"
	put(day21(4, 0, 0), time.Hour, cut)
	sink := &sinkRecorder{}
	if err := col.emitActivity(t.Context(), day21(0, 0, 0), day21(5, 0, 0), sink); err != nil {
		t.Fatal(err)
	}
	wantMetrics(t, watchMetrics(sink), map[string]float64{
		"2026-10-21|" + MetricUserWatchHour + "|admin:1001|02|requests":   10,
		"2026-10-21|" + MetricUserWatchCountry + "|admin:1001|02|US":      1,
		"2026-10-21|" + MetricUserWatchCountry + "|admin:1001|02|unknown": 1, // 読めない送り元は、合わせて 1 つの「分からない」
		"2026-10-21|" + MetricUserWatchHoursRead + "|02":                  0,
		"2026-10-21|" + MetricUserWatchHoursRead + "|04":                  1,
	})
}

// A を user_watch の読まないソース (利用者の要求の日の値を作らない) で流しても、文も日の値も変わらない。
func TestUserWatchCovered(t *testing.T) {
	c := activityChecks()
	c.UserInactiveAccess.Sources = nil // signup の行だけで A を流す
	c.UserWatch = userWatch("admin:1001")
	col, err := New(signalSource(), c, &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	if q, err := col.activityQuery(); err != nil || strings.Contains(q.Query, "a_uw") || col.watchCovered() {
		t.Fatalf("%v\n%s", err, q.Query)
	}
}

// 見張る利用者の ID は文に入る (ADR 0144 の 2 節)。
// 守る規則:
//   - 印の行は 1 行だけ増え、正規表現の区切りの / は閉じの 1 つだけ。改行で命令を足さない。捕捉は a_uw の 1 つだけ
//   - 正規表現は、ID の形に合う ID そのものにだけ、文字どおりに当たる (ID の形でないものは文に入らない)
func FuzzUserWatchMark(f *testing.F) {
	f.Add("1001", "a-B_2", "1002")
	f.Add("1.*", "1)$/\n| limit 1", "10")
	f.Add("a|b", "", "(?<x>1)")
	f.Add("-", "_", "1001\n")
	f.Fuzz(func(t *testing.T, a, b, other string) {
		line := watchMark([]string{a, b})
		var valid []string
		for _, id := range []string{a, b} {
			if ValidUserID(id) {
				valid = append(valid, id)
			}
		}
		if len(valid) == 0 {
			if line != "" {
				t.Fatalf("ID が無いのに足した: %q", line)
			}
			return
		}
		body, ok := strings.CutPrefix(line, "\n| parse user_id /")
		body, ok2 := strings.CutSuffix(body, "/")
		if !ok || !ok2 || strings.ContainsAny(body, "/\n\r\\") {
			t.Fatalf("行の形 %q", line)
		}
		re, err := regexp.Compile(strings.ReplaceAll(body, "(?<", "(?P<"))
		if err != nil || re.NumSubexp() != 1 || re.SubexpNames()[1] != "a_uw" {
			t.Fatalf("正規表現 %q: %v", body, err)
		}
		for _, s := range []string{a, b, other, a + b, a + "\n"} {
			if want := ValidUserID(s) && (s == a || s == b); re.MatchString(s) != want {
				t.Fatalf("%q が %q に当たる: %v, want %v", body, s, !want, want)
			}
		}
	})
}

// A の行はログ由来 (ADR 0041)。任意の行から user_watch の日の値を作る。
// 守る規則:
//   - key は `<見張る利用者>|<時>|<requests・writes>` か `<見張る利用者>|<時>|<2 文字の国か unknown>` か `<時>` だけ。送り元の値はどこにも出ない
//   - 値は有限の 0 以上で、通った書き込みは要求の数を超えない。国ごとの送り元の数の和は、行の数を超えない
func FuzzUserWatchRows(f *testing.F) {
	f.Add("2026-10-21 02:00:00.000", "198.51.100.7", "2", "admin", "1001", "1", "", "JP")
	f.Add("2026-10-21 02:00:00.000", "fe80::1%eth0", "1e308", "admin", "1001", "1e308", "1", "x|y")
	f.Add("bad", "203.0.113.5|x", "NaN", "Admin", "10|01", "-1", "2", "198.51.100.7")
	f.Add("2026-10-21 02:00:00.000", "2001:db8::1", "3", "admin", "1001", "9", "", "")
	f.Fuzz(func(t *testing.T, at, ip, n, kind, id, writes, trunc, country string) {
		row := map[string]string{"t": at, "ip": ip, activityHits: n, "user_kind": kind, "user_id": id, "a_n_ok": n, activityWrites: writes, activityTrunc: trunc}
		parts := &memParts{}
		col, _ := activityCollector(t, nil, parts, activityNow, record.KindHTTPUserActivity)
		col.checks.UserInactiveAccess.AfterReset = afterChecks().UserInactiveAccess.AfterReset
		col.checks.UserWatch, col.Country = userWatch("admin:1001"), func(netip.Addr) string { return country }
		if err := parts.PutParts(t.Context(), col.src.ID, ActivityPartsQuery, day21(2, 0, 0), []map[string]string{row, row}, 0); err != nil {
			t.Fatal(err)
		}
		sink := &sinkRecorder{}
		if err := col.emitActivity(t.Context(), day21(0, 0, 0), day21(4, 0, 0), sink); err != nil {
			t.Fatal(err)
		}
		hourKey := regexp.MustCompile(`^admin:1001\|([01][0-9]|2[0-3])\|(requests|writes)$`)
		countryKey := regexp.MustCompile(`^admin:1001\|([01][0-9]|2[0-3])\|([A-Z]{2}|unknown)$`)
		readKey := regexp.MustCompile(`^([01][0-9]|2[0-3])$`)
		var reqs, wrote, sources float64
		for _, r := range sink.recs {
			m := r.(record.Metric)
			if !strings.HasPrefix(m.Metric, "user_watch_") {
				continue
			}
			if !(m.Value >= 0) || math.IsInf(m.Value, 1) {
				t.Fatalf("値 %+v", m)
			}
			ok := false
			switch m.Metric {
			case MetricUserWatchHour:
				ok = hourKey.MatchString(m.Key)
				if strings.HasSuffix(m.Key, "|writes") {
					wrote += m.Value
				} else {
					reqs += m.Value
				}
			case MetricUserWatchCountry:
				ok = countryKey.MatchString(m.Key)
				sources += m.Value
			case MetricUserWatchHoursRead:
				ok = readKey.MatchString(m.Key) && m.Value <= 1
			}
			if !ok {
				t.Fatalf("key %+v", m)
			}
		}
		if wrote > reqs || sources > 2 {
			t.Fatalf("要求 %v 書き込み %v 送り元 %v", reqs, wrote, sources)
		}
	})
}
