package cwlogs

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/pathids"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// 時の部品で読む U2 (user_id_enumeration.hourly。ADR 0164)。値はすべて架空。実 AWS には接続しない (cwlogstest.Sim)。

// 日次の U2 の文 (ADR 0164)。hourly を書かない設定では 1 文字も変わらない (ゴールデンは hourly を足す前のコードで作った)。
func TestUserIDsQueryUnchanged(t *testing.T) {
	c := probeChecks("web")
	p, err := ProfileFor(probeSource(t))
	if err != nil {
		t.Fatal(err)
	}
	plain := UserIDsQuery(p, c)
	c.UserIDEnumeration.DeniedStatuses = []int{401, 403, 404, 302}
	checkGolden(t, "user_ids_query.golden", plain+"\n\n"+UserIDsQuery(p, c)+"\n")
}

func idHoursChecks() config.Checks {
	c := probeChecks("web")
	c.UserIDEnumeration.Hourly = config.UserIDHourly{MinDistinct: 5}
	return c
}

var idHoursNeeds = map[record.Kind]bool{record.KindHTTPUserIDs: true}

func idHoursCollector(t *testing.T, src config.Source, c config.Checks, ev []cwlogstest.Event, parts *memParts, needs map[record.Kind]bool) (*Collector, *cwlogstest.Fake) {
	t.Helper()
	f := &cwlogstest.Fake{}
	sim := &cwlogstest.Sim{Events: ev}
	registerRequests(f, sim, c, src.ID)
	f.On("count(u_dn) as", sim.Response(nil))
	f.On("as "+MetricUserIDsOK, sim.Response(nil))
	f.On("as "+MetricIPUsers, sim.Response(nil))
	col, err := New(src, c, f)
	if err != nil {
		t.Fatal(err)
	}
	col.Sleep = func(context.Context, time.Duration) error { return nil }
	col.Parts = parts
	col.Select(needs)
	return col, f
}

// readIDHours は ends の時刻ごとに run する (窓は 24 時間)。
func readIDHours(t *testing.T, col *Collector, ends ...time.Time) map[string]float64 {
	t.Helper()
	sink := &sinkRecorder{}
	for _, end := range ends {
		col.Now = func() time.Time { return end }
		if err := col.Collect(t.Context(), collect.Window{From: end.Add(-24 * time.Hour), To: end}, sink); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range sink.recs {
		if m := r.(record.Metric); m.From != record.KindHTTPUserIDs {
			t.Fatalf("From = %q (%s)", m.From, m.Metric)
		}
	}
	return sink.metrics()
}

// idHoursEvents: user:42 は 01:40 から 2 分ごとに 12 の ID を順に開く (02:02 まで。1 時間の部品をまたぐ)。うち 10 が拒否。user:43 はふだんの閲覧。
func idHoursEvents() []cwlogstest.Event {
	var ev []cwlogstest.Event
	n := 0
	req := func(at time.Time, uri string, status int, actor string) {
		n++
		ev = append(ev, userReq(at, rid(n), "GET", uri, "192.0.2.10", status, actor)...)
	}
	for i := 0; i < 12; i++ {
		status := 403
		if i >= 10 {
			status = 200
		}
		req(day21(1, 40+2*i, 0), fmt.Sprintf("/orders/%d", 7001+i), status, "actor kind=user id=42")
	}
	req(day21(1, 59, 30), "/orders/7001", 403, "actor kind=user id=42") // 開き直し (異なりは増えない)
	req(day21(2, 30, 0), "/orders/7001", 403, "actor kind=user id=42")  // 次の部品での開き直し (和では 2 度数える)
	req(day21(1, 0, 0), "/orders/8001", 200, "actor kind=user id=43")
	req(day21(1, 1, 0), "/orders/8002", 200, "actor kind=user id=43")
	req(day21(1, 2, 0), "/items", 200, "actor kind=user id=43")
	return ev
}

func TestUserIDHoursQuery(t *testing.T) {
	src := probeSource(t)
	p, err := ProfileFor(src)
	if err != nil {
		t.Fatal(err)
	}
	q := UserIDHoursQuery(p, idHoursChecks())
	checkGolden(t, "user_id_hours_query.golden", q.Query+"\n")
	// 日次の U2 との違いは、時の軸と、最初と最後の時刻だけ
	back := strings.NewReplacer("bin(1h)", "bin(1d)", "min(rl_bin) as t,", "min(rl_bin) as day,", " by t, ", " by day, ", "min(@timestamp) as rl_first, ", "",
		", min(rl_first) as u_f, max(rl_first) as u_l", "", ", min(u_f) as u_first, max(u_l) as u_last", "").Replace(q.Query)
	if back != UserIDsQuery(p, idHoursChecks()) {
		t.Fatalf("日次の U2 と時の軸・時刻のほかが違う:\n%s", back)
	}
	src.Parts = "15m"
	p, err = ProfileFor(src)
	if err != nil {
		t.Fatal(err)
	}
	if q := UserIDHoursQuery(p, idHoursChecks()); !strings.Contains(q.Query, "bin(15m)") {
		t.Fatal("15 分の部品の軸になっていない")
	}
}

func TestUserIDHoursMetrics(t *testing.T) {
	parts := &memParts{}
	col, f := idHoursCollector(t, probeSource(t), idHoursChecks(), idHoursEvents(), parts, idHoursNeeds)
	m := readIDHours(t, col, day21(4, 3, 0))
	if n := len(f.Queries()); n != 28 {
		t.Fatalf("queries = %d, want 28 (前の日の頭から 04:00 までの部品を 1 回ずつ。形式の集計・U1・日次の U2 は流さない)", n)
	}
	const day, tpl = "2026-10-21|", "/orders/:id"
	part := func(at, field string) string {
		return day + MetricUserIDsPart + "|user:42|" + at + "|60|" + field + "|" + tpl
	}
	want := map[string]float64{
		// 01 時: 01:40〜01:58 の 10 (全部拒否)。02 時: 02:00・02:02 の成功 2 と、7001 の開き直し
		part("01:00", "n"): 10, part("01:00", "ok"): 0, part("01:00", "dn"): 10, part("01:00", "rq"): 11,
		part("01:00", "first"): float64(day21(1, 40, 0).Unix()), part("01:00", "last"): float64(day21(1, 59, 30).Unix()),
		part("02:00", "n"): 3, part("02:00", "ok"): 2, part("02:00", "dn"): 1, part("02:00", "rq"): 3,
		part("02:00", "first"): float64(day21(2, 0, 0).Unix()), part("02:00", "last"): float64(day21(2, 30, 0).Unix()),
		// 日の値は部品の和 (本当の異なりは 12)
		day + MetricUserIDs + "|user:42|" + tpl: 13, day + MetricUserIDsOK + "|user:42|" + tpl: 2, day + MetricUserIDsDenied + "|user:42|" + tpl: 11,
		day + MetricUserIDsMethods + "|user:42|" + tpl + "|GET": 14,
		day + MetricUserIDsDist + "|" + tpl + "|users":          2, day + MetricUserIDsDist + "|" + tpl + "|max": 13,
		// 読んだ部品の印と、部品で作った日の印 (4 時間だけ読んだ日)
		day + MetricUserIDsPartRead + "|02:00|60": 0, day + MetricUserProbeDays + "|" + UserProbeIDsHourly: 4,
		"2026-10-20|" + MetricUserProbeDays + "|" + UserProbeIDsHourly: 24,
	}
	for k, v := range want {
		if got, ok := m[k]; !ok || got != v {
			t.Errorf("%s = %v (ok %v), want %v", k, got, ok, v)
		}
	}
	for k := range m {
		switch {
		case strings.Contains(k, MetricUserIDsPart+"|user:43"):
			t.Errorf("線に届きえない利用者の部品の値を残した: %s", k)
		case strings.Contains(k, UserProbeIDsHourlyFull):
			t.Errorf("全部は読んでいない・行の無い日に、全部読んだ印がある: %s", k)
		case k == day+MetricUserIDsPartRead+"|04:00|60":
			t.Errorf("読んでいない部品に印がある: %s", k)
		}
	}
	// 次の回は、新しい部品だけを読む
	m = readIDHours(t, col, day21(5, 3, 0))
	if n := len(f.Queries()); n != 29 {
		t.Fatalf("queries = %d, want 29", n)
	}
	if m[day+MetricUserIDs+"|user:42|"+tpl] != 13 {
		t.Fatal("日の値を作り直していない")
	}
}

// 本物の Insights は、0 件の count(列) を結果の行に返さない (列そのものが無い)。列が無ければ 0 と読み、値は 0 で書く。
// 3xx を拒否に数えない設定で読んだ部品は、拒否の数にも 3xx を含まないので、後で設定を足しても「3xx で拒否 0」が正しい。
func TestUserIDHoursAbsentCounts(t *testing.T) {
	c := idHoursChecks()
	c.UserIDEnumeration.DeniedStatuses = []int{401, 403, 404, 302}
	parts := &memParts{}
	col, _ := idHoursCollector(t, probeSource(t), c, idHoursEvents(), parts, idHoursNeeds)
	m := readIDHours(t, col, day21(4, 3, 0))
	spans, err := parts.PartSpans(t.Context(), "web", UserIDHoursQueryName, day21(1, 0, 0), day21(2, 0, 0))
	if err != nil || len(spans) != 1 {
		t.Fatalf("%v %v", spans, err)
	}
	seen := false
	for _, r := range spans[0].Rows {
		if r["user_id"] != "42" {
			continue
		}
		seen = true
		for _, col := range []string{MetricUserIDsOK, MetricUserDeniedRedirects} {
			if v, ok := r[col]; ok && v != "" {
				t.Fatalf("偽の応答が 0 件の列を返している (本物と違う): %s = %q", col, v)
			}
		}
	}
	if !seen {
		t.Fatal("user:42 の行が無い")
	}
	for _, f := range []string{"ok", "rd"} {
		if v, ok := m["2026-10-21|"+MetricUserIDsPart+"|user:42|01:00|60|"+f+"|/orders/:id"]; !ok || v != 0 {
			t.Errorf("%s = %v (%v), want 0", f, v, ok)
		}
	}
}

// 番号 (対象の ID) は、部品の行にも日の値にも出ない (ADR 0164 の 1 節)。
func TestUserIDHoursNoTargetID(t *testing.T) {
	for _, length := range []string{"", "15m"} {
		src := probeSource(t)
		src.Parts = length
		parts := &memParts{}
		ev := idHoursEvents()
		ev = append(ev, userReq(day21(1, 45, 0), rid(900), "GET", "/users/taro/orders", "192.0.2.10", 200, "actor kind=user id=42")...)
		ev = append(ev, userReq(day21(1, 46, 0), rid(901), "GET", "/secret-token-0123456789abcdef/orders/7099", "192.0.2.10", 200, "actor kind=user id=42")...)
		col, _ := idHoursCollector(t, src, idHoursChecks(), ev, parts, idHoursNeeds)
		m := readIDHours(t, col, day21(4, 3, 0))
		spans, err := parts.PartSpans(t.Context(), "web", UserIDHoursQueryName, day21(0, 0, 0), day21(5, 0, 0))
		if err != nil || len(spans) == 0 {
			t.Fatalf("%d %v", len(spans), err)
		}
		out := dump(m)
		for _, s := range spans {
			b, err := json.Marshal(s.Rows)
			if err != nil {
				t.Fatal(err)
			}
			out += string(b)
		}
		for _, bad := range []string{"7001", "7005", "7010", "7099", "8001", "taro", "0123456789abcdef", `"tid"`, `"tpl"`} {
			if strings.Contains(out, bad) {
				t.Errorf("parts %q: %q が部品の行か日の値に出た", length, bad)
			}
		}
	}
}

// 間隔 (何回に分けて読むか) で、日の値は変わらない (受け入れ (b))。
func TestUserIDHoursInterval(t *testing.T) {
	src := probeSource(t)
	src.Parts = "15m"
	one, _ := idHoursCollector(t, src, idHoursChecks(), idHoursEvents(), &memParts{}, idHoursNeeds)
	once := readIDHours(t, one, day21(6, 3, 0))
	many, _ := idHoursCollector(t, src, idHoursChecks(), idHoursEvents(), &memParts{}, idHoursNeeds)
	var ends []time.Time
	for at := day21(0, 18, 0); !at.After(day21(6, 3, 0)); at = at.Add(15 * time.Minute) {
		ends = append(ends, at)
	}
	if got := readIDHours(t, many, ends...); dump(got) != dump(once) {
		t.Fatalf("15 分ごと:\n%s\n1 回:\n%s", dump(got), dump(once))
	}
	if once["2026-10-21|"+MetricUserIDsPart+"|user:42|01:45|15|n|/orders/:id"] == 0 {
		t.Fatalf("15 分の部品の値が無い:\n%s", dump(once))
	}
}

// 1 つの要求の行の順が入れ替わっても、値は変わらない (受け入れ (e))。
func TestUserIDHoursLineOrder(t *testing.T) {
	a, _ := idHoursCollector(t, probeSource(t), idHoursChecks(), idHoursEvents(), &memParts{}, idHoursNeeds)
	ev := idHoursEvents()
	slices.Reverse(ev)
	b, _ := idHoursCollector(t, probeSource(t), idHoursChecks(), ev, &memParts{}, idHoursNeeds)
	if x, y := readIDHours(t, a, day21(4, 3, 0)), readIDHours(t, b, day21(4, 3, 0)); dump(x) != dump(y) {
		t.Fatalf("%s\n%s", dump(x), dump(y))
	}
}

// hourly を書いたソースは、日次の U2 と部品の U2 の両方を流さない。書かなければ今までどおり日次の U2 だけ。
func TestUserIDHoursReplacesDaily(t *testing.T) {
	both := map[record.Kind]bool{record.KindHTTPAccess: true, record.KindHTTPUser: true, record.KindHTTPUserIDs: true}
	count := func(c config.Checks) (daily, hours int, kinds []record.Kind, names map[string]string, n int) {
		col, f := idHoursCollector(t, probeSource(t), c, idHoursEvents(), &memParts{}, both)
		end := day21(4, 3, 0)
		col.Now = func() time.Time { return end }
		if err := col.Collect(t.Context(), collect.Window{From: end.Add(-24 * time.Hour), To: end}, &sinkRecorder{}); err != nil {
			t.Fatal(err)
		}
		for _, q := range f.Queries() {
			if strings.Contains(q, "as "+MetricUserIDsOK) {
				if strings.Contains(q, userIDFirst) {
					hours++
				} else {
					daily++
				}
			}
		}
		return daily, hours, col.Yields(), col.Queries(), col.QueryCount()
	}
	daily, hours, kinds, names, n := count(idHoursChecks())
	if daily != 0 || hours != 28 || !slices.Contains(kinds, record.KindHTTPUserIDs) || names[UserIDHoursQueryName] == "" || names[UserProbeIDs] != "" {
		t.Fatalf("hourly あり: 日次 %d・部品 %d・%v", daily, hours, kinds)
	}
	d2, h2, k2, names2, n2 := count(probeChecks("web"))
	if d2 == 0 || h2 != 0 || slices.Contains(k2, record.KindHTTPUserIDs) || names2[UserIDHoursQueryName] != "" || names2[UserProbeIDs] == "" {
		t.Fatalf("hourly なし: 日次 %d・部品 %d・%v", d2, h2, k2)
	}
	if n != n2 {
		t.Fatalf("1 日に読む量の本数が変わった: %d / %d", n, n2)
	}
}

// 行の上限で切れた部品には印が付く。store_top を超えて残さなかった (利用者, 型) があれば、その最大も残す (「分からない」を出すため)。
func TestUserIDHoursTruncatedAndCut(t *testing.T) {
	c := idHoursChecks()
	c.UserIDEnumeration.StoreTop = 1
	col, _ := idHoursCollector(t, probeSource(t), c, nil, &memParts{}, idHoursNeeds)
	row := func(id, n string) map[string]string {
		return map[string]string{"t": "2026-10-21 01:00:00.000", "user_kind": "user", "user_id": id, userIDTpl: "/orders/:id", MetricUserIDs: n, userIDTrunc: "1"}
	}
	sink := &sinkRecorder{}
	err := col.emitUserIDHours(t.Context(), []store.PartSpan{{Start: day21(1, 0, 0), Length: time.Hour, Rows: []map[string]string{row("42", "9"), row("43", "8"), row("44", "1")}},
		{Start: day21(2, 0, 0), Length: time.Hour}}, sink)
	if err != nil {
		t.Fatal(err)
	}
	m := sink.metrics()
	for k, v := range map[string]float64{MetricUserIDsPartRead + "|01:00|60": 1, MetricUserIDsPartRead + "|02:00|60": 0, MetricUserIDsPartCut + "|01:00|60": 8,
		MetricUserIDsPart + "|user:42|01:00|60|n|/orders/:id": 9} {
		if got, ok := m["2026-10-21|"+k]; !ok || got != v {
			t.Errorf("%s = %v (%v), want %v", k, got, ok, v)
		}
	}
	if _, ok := m["2026-10-21|"+MetricUserIDsPart+"|user:43|01:00|60|n|/orders/:id"]; ok {
		t.Error("store_top を超えて残した")
	}
	if _, ok := m["2026-10-21|"+MetricUserIDsDist+"|/orders/:id|p50"]; ok {
		t.Error("切れた日に分位数を出した")
	}
}

func TestUserIDHoursAnnotateTruncated(t *testing.T) {
	col, _ := idHoursCollector(t, probeSource(t), idHoursChecks(), nil, &memParts{}, idHoursNeeds)
	rows := []map[string]string{{"t": "x", "user_kind": "user", "user_id": "42", "tpl": "/orders/?id", "extra": "1"}, {"user_kind": "user", "user_id": "a b", "tpl": "/orders/?id"}}
	if err := col.annotateUserIDs(t.Context(), time.Time{}, rows, true); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(rows) != "[map[t:x u_tpl:/orders/:id u_trunc:1 user_id:42 user_kind:user] map[u_trunc:1]]" {
		t.Fatalf("%v", rows)
	}
}

func TestUserIDWindows(t *testing.T) {
	p := func(h, m, minutes int, first, last time.Time, ids, ok, dn float64) UserIDPart {
		return UserIDPart{Start: day21(h, m, 0), Minutes: minutes, First: first, Last: last, IDs: ids, OK: ok, Denied: dn}
	}
	show := func(ws []UserIDWin) string {
		var out []string
		for _, w := range ws {
			out = append(out, fmt.Sprintf("%s+%d:%g-%g,dn%g-%g,ok%g", w.Parts[0].Start.Format("15:04"), len(w.Parts), w.Lower, w.Upper, w.LowerDenied, w.UpperDenied, w.OK))
		}
		return strings.Join(out, " ")
	}
	for _, x := range []struct {
		name string
		in   []UserIDPart
		want string
	}{
		{"1 つの部品は下限 = 上限", []UserIDPart{p(1, 0, 60, day21(1, 1, 0), day21(1, 50, 0), 9, 1, 3)}, "01:00+1:9-9,dn3-3,ok1"},
		{"正時をまたぐ", []UserIDPart{p(1, 0, 60, day21(1, 40, 0), day21(1, 59, 0), 9, 0, 9), p(2, 0, 60, day21(2, 0, 0), day21(2, 10, 0), 6, 2, 1)}, "01:00+2:9-15,dn9-10,ok2 02:00+1:6-6,dn1-1,ok2"},
		{"隣の部品でも 60 分離れていれば足さない", []UserIDPart{p(1, 0, 60, day21(1, 1, 0), day21(1, 5, 0), 9, 0, 0), p(2, 0, 60, day21(2, 5, 0), day21(2, 50, 0), 6, 0, 0)}, "01:00+1:9-9,dn0-0,ok0 02:00+1:6-6,dn0-0,ok0"},
		{"15 分の部品は 5 つまで掛かる", []UserIDPart{p(1, 0, 15, day21(1, 1, 0), day21(1, 14, 0), 1, 0, 0), p(1, 15, 15, day21(1, 15, 0), day21(1, 29, 0), 1, 0, 0),
			p(1, 30, 15, day21(1, 30, 0), day21(1, 44, 0), 1, 0, 0), p(1, 45, 15, day21(1, 45, 0), day21(1, 59, 0), 1, 0, 0), p(2, 0, 15, day21(2, 0, 0), day21(2, 14, 0), 1, 0, 0),
			p(2, 15, 15, day21(2, 15, 0), day21(2, 20, 0), 1, 0, 0)}, "01:00+5:1-5,dn0-0,ok0 01:15+5:1-5,dn0-0,ok0 01:30+4:1-4,dn0-0,ok0 01:45+3:1-3,dn0-0,ok0 02:00+2:1-2,dn0-0,ok0 02:15+1:1-1,dn0-0,ok0"},
		{"時刻の無い部品は端まであったとみなす (見落とさない側)", []UserIDPart{p(1, 0, 60, time.Time{}, time.Time{}, 3, 0, 0), p(2, 0, 60, time.Time{}, time.Time{}, 4, 0, 0)}, "01:00+2:4-7,dn0-0,ok0 02:00+1:4-4,dn0-0,ok0"},
	} {
		if got := show(UserIDWindows(x.in)); got != x.want {
			t.Errorf("%s:\n got %s\nwant %s", x.name, got, x.want)
		}
	}
}

// 新しい利用者の線を書くと、signup_waf_risk.labels が無くても登録の ID と時刻を残し、その日の印も書く。A の文と本数は変わらない。
func TestUserIDHoursKeepsSignupIDs(t *testing.T) {
	run := func(hourly config.UserIDHourly) (map[string]float64, []string) {
		c := activityChecks()
		c.UserIDEnumeration.Sources, c.UserIDEnumeration.Hourly = []string{"web"}, hourly
		f := &cwlogstest.Fake{}
		f.On("as "+activityHits, (&cwlogstest.Sim{Events: activityEvents()}).Response(nil))
		col, err := New(activitySource(), c, f)
		if err != nil {
			t.Fatal(err)
		}
		col.Sleep = func(context.Context, time.Duration) error { return nil }
		col.Now = func() time.Time { return activityNow }
		col.Parts = &memParts{}
		col.Select(map[record.Kind]bool{record.KindHTTPSignup: true})
		sink := &sinkRecorder{}
		if err := col.Collect(t.Context(), collect.Window{From: activityNow.Add(-time.Hour), To: activityNow}, sink); err != nil {
			t.Fatal(err)
		}
		return sink.metrics(), f.Queries()
	}
	without, q1 := run(config.UserIDHourly{MinDistinct: 40})
	with, q2 := run(config.UserIDHourly{MinDistinct: 40, NewUserMinDistinct: 15, NewUserWithin: "7d"})
	if !slices.Equal(q1, q2) || len(q1) == 0 {
		t.Fatalf("A の文か本数が変わった (%d / %d)", len(q1), len(q2))
	}
	const day = "2026-10-21|"
	if v := with[day+MetricSignupIDs+"|user:60|203.0.113.7"]; v != float64(day21(4, 0, 0).Unix()) || with[day+MetricSignupIDsDays+"|"] != 1 {
		t.Fatalf("登録の ID と時刻を残していない:\n%s", dump(with))
	}
	for k := range without {
		if strings.Contains(k, "|signup_ids") {
			t.Errorf("書いていないのに残した: %s", k)
		}
	}
	for k, v := range without {
		if with[k] != v {
			t.Errorf("ほかの日の値が変わった: %s", k)
		}
	}
}

// 部品の行 (ログ由来の値) と user_ids_part の key。決まり:
//   - 書く key は必ず ParseUserIDPartKey で読み戻せ、利用者と型の形に合う。値は 0 以上の有限の数
//   - 成功・拒否の数は異なる ID の数を超えず、最初と最後の時刻は部品の中で、最初 ≤ 最後
//   - 窓の下限 ≤ 上限で、下限はどの部品の値より小さくない
func FuzzUserIDParts(f *testing.F) {
	f.Add("2026-10-21 01:00:00.000", "user", "42", "/orders/:id", "9", "3", "9", "2026-10-21 01:40:00.000", "2026-10-21 01:59:30.000", false)
	f.Add("2026-10-21 01:00:00.000", "user", "42", "/orders/:id", "9", "3", "12", "1792546800000", "1792547800000", false)
	f.Add("2026-10-21 01:00:00.000", "user", "4|2", "/orders/7001|x", "1e309", "-1", "NaN", "0", "x", true)
	f.Add("2026-10-21 02:30:00.000", "user", "42", "/:id/…", "5", "9", "9", "1e13", "-5", false)
	f.Fuzz(func(t *testing.T, at, kind, id, tpl, n, ok, dn, first, last string, quarter bool) {
		length := time.Hour
		if quarter {
			length = store.PartQuarter
		}
		r := map[string]string{"t": at, "user_kind": kind, "user_id": id, userIDTpl: tpl, MetricUserIDs: n, MetricUserIDsOK: ok, MetricUserIDsDenied: dn, "u_rq": n, userIDFirst: first, userIDLast: last}
		c := &Collector{src: config.Source{ID: "web"}, checks: idHoursChecks()}
		c.checks.UserIDEnumeration.Hourly.MinDistinct = 1
		sink := &sinkRecorder{}
		if err := c.emitUserIDHours(t.Context(), []store.PartSpan{{Start: day21(1, 0, 0), Length: length, Rows: []map[string]string{r, r}}, {Start: day21(2, 0, 0), Length: length, Rows: []map[string]string{r}}}, sink); err != nil {
			t.Fatal(err)
		}
		parts := map[string]*UserIDPart{}
		for _, rec := range sink.recs {
			m := rec.(record.Metric)
			if !(m.Value >= 0) || math.IsInf(m.Value, 0) || strings.ContainsAny(m.Key, "\n\r") {
				t.Fatalf("%+v", m)
			}
			if m.Metric != MetricUserIDsPart {
				continue
			}
			k, ok := ParseUserIDPartKey(m.Key)
			if !ok || !pathids.ValidTemplate(k.Template) || k.User != kind+":"+id {
				t.Fatalf("読み戻せない key: %q", m.Key)
			}
			p := parts[k.At]
			if p == nil {
				p = &UserIDPart{Minutes: int(length / time.Minute)}
				p.Start, _ = time.Parse("2006-01-02 15:04", m.Date+" "+k.At[:5])
				parts[k.At] = p
			}
			k.Set(p, m.Value)
		}
		var list []UserIDPart
		for _, p := range parts {
			if p.OK > p.IDs || p.Denied > p.IDs || p.First.Before(p.Start) || p.Last.Before(p.First) || !p.Last.Before(p.End()) {
				t.Fatalf("%+v", *p)
			}
			list = append(list, *p)
		}
		for _, w := range UserIDWindows(list) {
			if w.Lower > w.Upper || w.LowerDenied > w.UpperDenied || len(w.Parts) == 0 || w.Parts[0].IDs > w.Lower {
				t.Fatalf("%+v", w)
			}
		}
	})
}

// ストアの key (信用しない) は、形の違うものを読まない。
func FuzzParseUserIDPartKey(f *testing.F) {
	f.Add("user:42|01:00|60|n|/orders/:id")
	f.Add("user:42|01:00|60|n|/orders/7001?x=1")
	f.Add("user:42||||")
	f.Fuzz(func(t *testing.T, key string) {
		k, ok := ParseUserIDPartKey(key)
		if !ok {
			return
		}
		if k.User+"|"+k.At+"|"+k.field+"|"+k.Template != key || !strings.Contains(k.Template, "/"+pathids.ID) || strings.ContainsAny(k.Template, "?#|\n") {
			t.Fatalf("%q → %+v", key, k)
		}
	})
}
