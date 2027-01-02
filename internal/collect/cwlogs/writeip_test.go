package cwlogs

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// 番号の無い書き込みを送り元で数える (ADR 0154)。値はすべて架空 (198.51.100.0/24・2001:db8::/32 は文書用)。実 AWS には接続しない。

const webhookEndpoint = "POST /webhooks/pay"

// ipPlan は、通知の受け口を外し、198.51.100.64 (既知の送り元の役) を数えない指定。線は利用者の単位の試験と同じ。
func ipPlan() *WritePlan {
	return &WritePlan{
		Repeat:  &WriteRepeatIPPlan{Counts: func(ep string) bool { return ep != webhookEndpoint }, SubjectMin: 20, StoreMin: 10, CandidateMin: 20},
		Long:    &LongActivityIPPlan{Excluded: func(ep string) bool { return ep == webhookEndpoint }, ActiveWrites: 20},
		Counted: func(ip netip.Addr, _ time.Time) bool { return ip.String() != "198.51.100.64" },
	}
}

// ipEvents は番号の無い書き込みと、番号のある書き込みの混ざったログ。
func ipEvents(withUsers bool) []cwlogstest.Event {
	var ev []cwlogstest.Event
	n := 70000
	add := func(at time.Time, method, uri, ip string, status int, extra ...string) {
		n++
		if !withUsers {
			extra = nil
		}
		ev = append(ev, userReq(at, rid(n), method, uri, ip, status, extra...)...)
	}
	for i := 0; i < 30; i++ { // 1 つの送り元が、番号なしでログインの口を 30 回 (どれも断られた)
		add(day21(2, i, 1), "POST", "/login", "198.51.100.60", 422)
	}
	for i := 0; i < 25; i++ { // IPv6 は /64 でまとめる (2 つのアドレスで 15 回と 10 回。通った)
		add(day21(2, i, 2), "POST", "/login?next=/", []string{"2001:db8:1:2::a", "2001:db8:1:2:ffff::b"}[i%5/3], 200)
	}
	if withUsers {
		for i := 0; i < 40; i++ { // 番号のある要求は、送り元では数えない
			add(day21(2, i, 3), "POST", "/login", "198.51.100.61", 200, "actor kind=user id=500")
		}
	}
	for i := 0; i < 50; i++ { // 外のサービスからの通知の受け口 (外す)
		add(day21(3, i, 4), "POST", "/webhooks/pay", "198.51.100.62", 200)
	}
	for i := 0; i < 22; i++ { // auth の行だけがある要求 (ログインの失敗) は、番号の無い側
		add(day21(3, i, 5), "POST", "/password", "198.51.100.63", 422, "auth result=failure kind=user id=501 via=password")
	}
	for i := 0; i < 35; i++ { // 数えない送り元 (allowlist の source_ips の役)
		add(day21(4, i, 6), "POST", "/login", "198.51.100.64", 200)
	}
	for i := 0; i < 9; i++ { // 線に届かない
		add(day21(4, i, 7), "POST", "/login", "198.51.100.60", 200)
	}
	for i := 0; i < 60; i++ { // 書き込みでない要求は数えない
		add(day21(4, i, 8), "GET", "/login", "198.51.100.65", 200)
	}
	if !withUsers {
		// 最後の行 (ステータス) の無い要求: 送った回数には入れ、通った書き込みには入れない。
		// 利用者を読むソースの A では試さない (A の concat(method, " ", status) は欠けた項目を包んでおらず、偽の Insights が受け付けない。文は変えない)
		for i := 0; i < 24; i++ {
			add(day21(5, i, 9), "DELETE", fmt.Sprintf("/carts/%d", i), "198.51.100.66", 0)
		}
	}
	sort.SliceStable(ev, func(i, j int) bool { return ev[i].Time.Before(ev[j].Time) })
	return ev
}

func ipMetrics(s *sinkRecorder) map[string]float64 {
	out := map[string]float64{}
	for k, v := range s.metrics() {
		if rest, ok := strings.CutPrefix(k, "2026-10-21|"); ok && (strings.HasPrefix(rest, "write_repeat_ip_") || strings.HasPrefix(rest, "long_activity_ip_")) {
			out[rest] = v
		}
	}
	return out
}

// wantIP は ipEvents の、送り元の単位の日の値 (carts は、最後の行の無い要求を入れたときだけ)。
func wantIP(carts bool) map[string]float64 {
	want := map[string]float64{
		"write_repeat_ip_peak|POST /login": 30, "write_repeat_ip_peak|POST /password": 22,
		"write_repeat_ip_subjects|POST /login": 2, "write_repeat_ip_subjects|POST /password": 1,
		"write_repeat_ip_floor|peak": 10, "write_repeat_ip_floor|subjects": 0,
		"write_repeat_ip_hour|198.51.100.60|02|n|POST /login": 30, "write_repeat_ip_hour|198.51.100.60|02|paths|POST /login": 1, "write_repeat_ip_hour|198.51.100.60|02|s4|POST /login": 30,
		"write_repeat_ip_hour|2001:db8:1:2::/64|02|n|POST /login": 25, "write_repeat_ip_hour|2001:db8:1:2::/64|02|paths|POST /login": 1,
		"write_repeat_ip_hour|198.51.100.63|03|n|POST /password": 22, "write_repeat_ip_hour|198.51.100.63|03|paths|POST /password": 1, "write_repeat_ip_hour|198.51.100.63|03|s4|POST /password": 22,
		"long_activity_ip_hour|2001:db8:1:2::/64|02": 25, "long_activity_ip_top|2001:db8:1:2::/64|02|POST /login": 25,
	}
	if carts {
		want["write_repeat_ip_peak|DELETE /carts/:id"], want["write_repeat_ip_subjects|DELETE /carts/:id"] = 24, 1
		want["write_repeat_ip_hour|198.51.100.66|05|n|DELETE /carts/:id"], want["write_repeat_ip_hour|198.51.100.66|05|paths|DELETE /carts/:id"] = 24, 24
	}
	for h := 0; h <= 8; h++ {
		want[fmt.Sprintf("write_repeat_ip_hours_read|%02d", h)] = 0
		want[fmt.Sprintf("long_activity_ip_hours_read|%02d", h)] = 0
	}
	return want
}

// 指定が無ければ A の文は変わらない。指定があれば、filter に条件が 1 つ足されるだけ (口の軸と列は write_repeat と共有する)。
func TestActivityQueryAnon(t *testing.T) {
	for name, base := range map[string]func() config.Checks{"after_reset": afterChecks, "contention": contentionChecks, "write_repeat": writeChecks} {
		col := contentionCollector(t, base())
		want, err := col.activityQuery()
		if err != nil {
			t.Fatal(err)
		}
		col.Write = &WritePlan{} // 何も数えない指定は、無いのと同じ
		if got, _ := col.activityQuery(); got.Query != want.Query || fmt.Sprint(got.Stamp) != fmt.Sprint(want.Stamp) {
			t.Errorf("%s: 数えない指定で A が変わった", name)
		}
		col.Write = ipPlan()
		got, err := col.activityQuery()
		if err != nil {
			t.Fatal(err)
		}
		// 口の軸と列のある A (write_repeat を書いた A) と比べる
		wc := base()
		wc.WriteRepeat = writeRepeatCfg()
		withAxis, err := contentionCollector(t, wc).activityQuery()
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Query) != len(withAxis.Query)+len(anonWriteCond) || strings.Replace(got.Query, anonWriteCond, "", 1) != withAxis.Query {
			t.Errorf("%s: filter の条件のほかが変わった\n%s", name, got.Query)
		}
		if !strings.Contains(got.Query, "\n| filter ispresent(a_any)"+anonWriteCond+"\n") {
			t.Errorf("%s: filter が広がっていない", name)
		}
		if got.Stamp[activityIPRead] != "1" || got.Stamp[activityWriteRead] != "1" {
			t.Errorf("%s: 部品の印が無い: %v", name, got.Stamp)
		}
	}
	if len(anonWriteCond) != 45 {
		t.Fatalf("filter に足す条件の長さが変わった (%d)。A の文の長さの残りは少ない", len(anonWriteCond))
	}
}

// (a) 利用者を読むソース: 番号の無い書き込みを送り元で数える。番号のある要求は送り元に入らず、外した口・数えない送り元は日の値に残らない。IPv6 は /64 でまとめる。
func TestCollectWriteIP(t *testing.T) {
	for name, base := range map[string]func() config.Checks{"contention": contentionChecks, "write_repeat": writeChecks} {
		for _, step := range []time.Duration{time.Hour, 3 * time.Hour} {
			sink := collectWritePlan(t, base(), ipPlan(), ipEvents(true), step)
			if got, want := ipMetrics(sink), wantIP(false); fmt.Sprint(got) != fmt.Sprint(want) {
				t.Fatalf("%s step %v:\n got %v\nwant %v", name, step, got, want)
			}
			all := sink.metrics()
			if name == "write_repeat" && (all["2026-10-21|write_repeat_hour|user:500|02|n|POST /login"] != 40 || all["2026-10-21|write_repeat_peak|POST /login"] != 40) {
				t.Fatalf("利用者の単位の値が違う (送り元の値と混ざった): %v", writeMetrics(sink))
			}
			for k := range all {
				own := strings.Contains(k, "|write_repeat_ip_") || strings.Contains(k, "|long_activity_ip_")
				if own && (strings.Contains(k, "198.51.100.61") || strings.Contains(k, "198.51.100.62") || strings.Contains(k, "198.51.100.64") || strings.Contains(k, "webhooks")) {
					t.Fatalf("残さないはずの値がある: %s", k)
				}
			}
			if all["2026-10-21|"+record.MetricUserIPRecorded+"|"] != 1 {
				t.Fatalf("期限のある表の、記録し終えた印が無い")
			}
		}
	}
	// 数える口だけ・線だけの指定
	only := &WritePlan{Long: &LongActivityIPPlan{ActiveWrites: 20}}
	got := ipMetrics(collectWritePlan(t, contentionChecks(), only, ipEvents(true), time.Hour))
	for k := range got {
		if strings.HasPrefix(k, "write_repeat_ip_") {
			t.Fatalf("write_repeat の指定が無いのに値がある: %s", k)
		}
	}
	if got["long_activity_ip_hour|198.51.100.62|03"] != 50 || got["long_activity_ip_hour|198.51.100.64|04"] != 35 || got["long_activity_ip_hour|2001:db8:1:2::/64|02"] != 25 {
		t.Fatalf("外さない・どれも数える指定の値が違う: %v", got)
	}
}

// 番号の無い行を足しても、今までの読み手の日の値は 1 つも変わらない (同じログで、指定あり・なしを比べる)。
func TestWriteIPKeepsOtherMetrics(t *testing.T) {
	ev := append(equivalentEvents(), ipEvents(true)...)
	sort.SliceStable(ev, func(i, j int) bool { return ev[i].Time.Before(ev[j].Time) })
	for name, base := range map[string]func() config.Checks{"contention": contentionChecks, "write_repeat": writeChecks, "long_activity": func() config.Checks {
		c := writeChecks()
		c.LongActivity = longActivityCfg()
		return c
	}} {
		with, without := collectWritePlan(t, base(), ipPlan(), ev, time.Hour).metrics(), collectWrite(t, base(), ev, time.Hour).metrics()
		own := 0
		for k, v := range with {
			if strings.Contains(k, "|write_repeat_ip_") || strings.Contains(k, "|long_activity_ip_") {
				own++
				continue
			}
			if w, ok := without[k]; !ok || w != v {
				t.Errorf("%s: %s: 指定あり %v、なし %v (%v)", name, k, v, w, ok)
			}
		}
		for k := range without {
			if _, ok := with[k]; !ok || strings.Contains(k, "_ip_hour") {
				t.Errorf("%s: %s: 指定が無いのにある・指定したら消えた", name, k)
			}
		}
		if own < 10 || len(without) < 20 {
			t.Errorf("%s: 比べになっていない (%d / %d)", name, own, len(without))
		}
	}
}

// (b) 利用者を読まないソース: 短い問い合わせ 1 本だけを流し、同じ形の日の値を作る。ほかの問い合わせは流さない。
func TestCollectWriteIPStandalone(t *testing.T) {
	src := railsSource()
	p, err := ProfileFor(src)
	if err != nil {
		t.Fatal(err)
	}
	q, err := WriteIPQuery(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"\n| filter method in [\"POST\",\"PUT\",\"PATCH\",\"DELETE\"]\n", " by t, ip, " + activityWriteKey + "\n", "count(*) as a_n, count(a_w) as a_n_w, "} {
		if !strings.Contains(q.Query, want) {
			t.Fatalf("問い合わせに %q が無い:\n%s", want, q.Query)
		}
	}
	if strings.Contains(q.Query, "actor") || len(q.Query) > 3000 {
		t.Fatalf("短い問い合わせになっていない (%d 文字)", len(q.Query))
	}
	for _, step := range []time.Duration{time.Hour, 3 * time.Hour} {
		f := &cwlogstest.Fake{}
		f.On("as "+activityHits, (&cwlogstest.Sim{Events: ipEvents(false)}).Response(nil))
		col, err := New(src, checksCfg(), f)
		if err != nil {
			t.Fatal(err)
		}
		col.Parts, col.Write = &memParts{}, ipPlan()
		col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true})
		if got := kindsOf(col); got != string(record.KindHTTPUserActivity) {
			t.Fatalf("出す種類: %s", got)
		}
		sink := &sinkRecorder{}
		for at := day21(9, 3, 0).Add(-2 * step); !at.After(day21(9, 3, 0)); at = at.Add(step) {
			col.Now = func() time.Time { return at }
			if err := col.Collect(t.Context(), collect.Window{From: at.Add(-24 * time.Hour), To: at}, sink); err != nil {
				t.Fatal(err)
			}
		}
		want := wantIP(true)
		// このソースは auth の行を読まないが、数え方は同じ (番号の無い書き込み)
		if got := ipMetrics(sink); fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("step %v:\n got %v\nwant %v", step, got, want)
		}
		for k := range sink.metrics() {
			if !strings.Contains(k, "_ip_") && !strings.Contains(k, record.MetricUserIPRecorded) && !strings.Contains(k, "|"+MetricIngestLagMax+"|") {
				t.Fatalf("送り元の単位のほかの日の値が出た: %s", k)
			}
		}
		for _, text := range f.Queries() {
			if !strings.Contains(text, "as "+activityHits) {
				t.Fatalf("ほかの問い合わせを流した:\n%s", text)
			}
		}
	}
	// 指定の無い収集は、今までどおり (この種類を出さず、問い合わせも足さない)
	col, err := New(src, checksCfg(), &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	before := col.QueryCount()
	col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true})
	if kindsOf(col) != "" || col.Queries()[WriteIPPartsQuery] != "" {
		t.Fatalf("指定が無いのに動く: %q", kindsOf(col))
	}
	col.Write = ipPlan()
	if col.QueryCount() != before+1 || dropLagColumns(col.Queries()[WriteIPPartsQuery]) != q.Query {
		t.Fatalf("問い合わせの本数が 1 本増えていない")
	}
}

// 口の軸の無い旧い部品・番号の無い書き込みを読んでいない旧い部品は、送り元の単位では「読んでいない時」。行の上限で切れた時は印を 1 にする。
func TestWriteIPOldParts(t *testing.T) {
	col := contentionCollector(t, writeChecks())
	col.Write = ipPlan()
	parts := &memParts{}
	col.Parts = parts
	row := func(h int, extra ...string) map[string]string {
		r := map[string]string{"t": fmt.Sprintf("2026-10-21 %02d:00:00.000", h), "ip": "198.51.100.60", activityHits: "40", activityWrites: "40", activityWriteKey: "POST /login", activityWritePath: "1"}
		for i := 0; i+1 < len(extra); i += 2 {
			r[extra[i]] = extra[i+1]
		}
		return r
	}
	stamp := func(h int, cols ...string) map[string]string {
		r := map[string]string{"t": fmt.Sprintf("2026-10-21 %02d:00:00.000", h)}
		for _, c := range cols {
			r[c] = "1"
		}
		return r
	}
	put := func(h int, rows ...map[string]string) {
		if err := parts.PutPart(t.Context(), "web", ActivityPartsQuery, day21(h, 0, 0), time.Hour, rows, 30); err != nil {
			t.Fatal(err)
		}
	}
	put(1, row(1))                                                                                   // 印の無い部品 (口も読んでいない)
	put(2, row(2), stamp(2, activityWriteRead))                                                      // 口は読んだが、番号の無い書き込みは読んでいない
	put(3, row(3), stamp(3, activityWriteRead, activityIPRead))                                      // 読んだ
	put(4, row(4, activityTrunc, "1"), stamp(4, activityWriteRead, activityIPRead))                  // 切れた
	put(5, row(5, "user_kind", "user", "user_id", "9"), stamp(5, activityWriteRead, activityIPRead)) // 番号のある行
	spans, err := parts.PartSpans(t.Context(), "web", ActivityPartsQuery, day21(0, 0, 0), day21(6, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	sink := &sinkRecorder{}
	if err := col.emitWriteIP(t.Context(), day21(0, 0, 0), day21(6, 0, 0), spans, sink); err != nil {
		t.Fatal(err)
	}
	got := ipMetrics(sink)
	for _, k := range []string{"write_repeat_ip_hours_read|01", "write_repeat_ip_hours_read|02", "long_activity_ip_hours_read|02", "write_repeat_ip_hour|198.51.100.60|01|n|POST /login",
		"write_repeat_ip_hour|198.51.100.60|02|n|POST /login", "long_activity_ip_hour|198.51.100.60|02", "write_repeat_ip_hour|198.51.100.60|05|n|POST /login"} {
		if _, ok := got[k]; ok {
			t.Errorf("読んでいない時・番号のある行の値がある: %s", k)
		}
	}
	for k, want := range map[string]float64{"write_repeat_ip_hours_read|03": 0, "write_repeat_ip_hours_read|04": 1, "long_activity_ip_hours_read|04": 1, "write_repeat_ip_hours_read|05": 0,
		"write_repeat_ip_hour|198.51.100.60|03|n|POST /login": 40, "long_activity_ip_hour|198.51.100.60|04": 40} {
		if v, ok := got[k]; !ok || v != want {
			t.Errorf("%s = %v (%v)、期待 %v", k, v, ok, want)
		}
	}
	// 今までの読み手に渡す行からは、番号の無い行だけを外す。外した行だけが切れた印を持っていた部品には、印だけの行を残す
	stripped := stripAnonSpans(spans)
	for i, p := range stripped {
		for _, r := range p.Rows {
			if pureAnonRow(r) {
				t.Errorf("部品 %d に番号の無い行が残った: %v", i, r)
			}
		}
	}
	if n := len(stripped[4].Rows); n != 2 {
		t.Errorf("番号のある行を外した: %v", stripped[4].Rows)
	}
	cut := false
	for _, r := range stripped[3].Rows {
		cut = cut || r[activityTrunc] == "1" && r[activityAnonCut] == "1"
	}
	if !cut {
		t.Errorf("切れた印が消えた: %v", stripped[3].Rows)
	}
	if same := stripAnonSpans(stripped); &same[0] != &stripped[0] {
		t.Errorf("外す行が無いのに作り直した")
	}
}

func TestWriteIPSubject(t *testing.T) {
	for in, want := range map[string]string{"198.51.100.7": "198.51.100.7", "::ffff:198.51.100.7": "198.51.100.7", "2001:db8:1:2:3:4:5:6": "2001:db8:1:2::/64",
		"2001:DB8:1:2::1": "2001:db8:1:2::/64", "::1": "::/64"} {
		got, ok := WriteIPSubject(netip.MustParseAddr(in))
		if !ok || got != want || !ValidWriteIPSubject(got) {
			t.Errorf("%s → %q (%v)、期待 %q", in, got, ok, want)
		}
	}
	if _, ok := WriteIPSubject(netip.MustParseAddr("fe80::1%eth0")); ok {
		t.Errorf("zone の付いたアドレスを受けた")
	}
	for _, bad := range []string{"", "x", "198.51.100.7/32", "198.51.100.007", "2001:db8:1:2::1", "2001:db8:1:2::/63", "2001:db8:1:2::1/64", "2001:DB8:1:2::/64", "::ffff:198.51.100.7", "198.51.100.7|02", "fe80::%eth0/64"} {
		if ValidWriteIPSubject(bad) {
			t.Errorf("%q を送り元の値として受けた", bad)
		}
	}
}

// 送り元の値は、どんな文字列から作っても正規の形 (ADR 0041)。
func FuzzWriteIPSubject(f *testing.F) {
	for _, s := range []string{"198.51.100.7", "::ffff:198.51.100.7", "2001:db8:1:2:3:4:5:6", "fe80::1%eth0", "", "192.0.2.4|x", "2001:db8::/64"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if ip, err := netip.ParseAddr(s); err == nil {
			if got, ok := WriteIPSubject(ip); ok && (!ValidWriteIPSubject(got) || strings.ContainsAny(got, "| \n")) {
				t.Fatalf("%q → %q は正規の形でない", s, got)
			}
		}
		if ValidWriteIPSubject(s) {
			if strings.ContainsAny(s, "| \n%") || len(s) > 43 {
				t.Fatalf("%q を受けた", s)
			}
			if p, err := netip.ParsePrefix(s); err == nil {
				if got, ok := WriteIPSubject(p.Addr()); !ok || got != s {
					t.Fatalf("%q は不動点でない (%q)", s, got)
				}
			}
		}
	})
}

// 部品の行はログ由来の値 (ADR 0041)。どんな行からも: 日の値は形に合う key だけ、値は有限の数。番号のある行・数えない送り元・外した口は残らない。
func FuzzWriteIPRows(f *testing.F) {
	f.Add("2026-10-21 02:00:00.000", "198.51.100.60", "30", "25", "POST /login", "1", "3", "2", "", "")
	f.Add("2026-10-21 02:59:59.999", "2001:db8:1:2::a", "1e400", "NaN", "POST /webhooks/pay", "-1", "x", "9e99", "7", "1")
	f.Add("", "x|y", "", "", "GET /", "", "", "", "", "")
	f.Add("2026-10-21 03:00:00.000", "198.51.100.64", "50", "50", "DELETE /a/:id", "50", "0", "0", "", "1")
	keyRe := regexp.MustCompile(`^2026-10-21\|(write_repeat_ip_(peak|subjects)\|(POST|PUT|PATCH|DELETE) /[^|0-9 ]*|write_repeat_ip_floor\|(peak|subjects)|(write_repeat|long_activity)_ip_hours_read\|([01][0-9]|2[0-3])|` +
		`(write_repeat|long_activity)_ip_dropped\|(peak|subjects|hour)|write_repeat_ip_hour\|[0-9a-f.:/]+\|([01][0-9]|2[0-3])\|(n|paths|s4|s5)\|(POST|PUT|PATCH|DELETE) /[^|0-9 ]*|long_activity_ip_hour\|[0-9a-f.:/]+\|([01][0-9]|2[0-3])|long_activity_ip_top\|[0-9a-f.:/]+\|([01][0-9]|2[0-3])\|(POST|PUT|PATCH|DELETE) /[^|0-9 ]*)$`)
	f.Fuzz(func(t *testing.T, at, ip, n, w, ep, paths, s4, s5, user, trunc string) {
		col := contentionCollector(t, writeChecks())
		col.Write = ipPlan()
		parts := &memParts{}
		rows := []map[string]string{
			{"t": at, "ip": ip, activityHits: n, activityWrites: w, activityWriteKey: ep, activityWritePath: paths, activityWrite4xx: s4, activityWrite5xx: s5, "user_id": user, activityTrunc: trunc},
			{"t": "2026-10-21 02:00:00.000", "ip": "198.51.100.64", activityHits: "99", activityWrites: "99", activityWriteKey: "POST /login"},
			{"t": "2026-10-21 02:00:00.000", "ip": ip, activityHits: "99", activityWrites: "99", activityWriteKey: webhookEndpoint},
			{"t": "2026-10-21 02:00:00.000", activityWriteRead: "1", activityIPRead: "1"},
		}
		if err := parts.PutPart(t.Context(), "web", ActivityPartsQuery, day21(2, 0, 0), time.Hour, rows, 30); err != nil {
			t.Fatal(err)
		}
		spans, err := parts.PartSpans(t.Context(), "web", ActivityPartsQuery, day21(0, 0, 0), day21(4, 0, 0))
		if err != nil {
			t.Fatal(err)
		}
		sink := &sinkRecorder{}
		if err := col.emitWriteIP(t.Context(), day21(0, 0, 0), day21(4, 0, 0), spans, sink); err != nil {
			t.Fatal(err)
		}
		for k, v := range sink.metrics() {
			if !keyRe.MatchString(k) || !(v >= 0) || v > maxRequestCount {
				t.Fatalf("日の値 %q = %v", k, v)
			}
			if strings.Contains(k, "198.51.100.64") || strings.Contains(k, "webhooks") {
				t.Fatalf("数えない送り元・外した口が残った: %s", k)
			}
			p := strings.Split(k, "|")
			if (strings.HasSuffix(p[1], "_ip_hour") || strings.HasSuffix(p[1], "_ip_top")) && !ValidWriteIPSubject(p[2]) {
				t.Fatalf("送り元の値が正規の形でない: %s", k)
			}
			if p[1] == "write_repeat_ip_hour" && (user != "" || !ValidWriteEndpoint(p[5])) {
				t.Fatalf("番号のある行・形の違う口が残った: %s", k)
			}
			if p[1] == "long_activity_ip_top" && (user != "" || !ValidWriteEndpoint(p[4])) {
				t.Fatalf("番号のある行・形の違う口が残った: %s", k)
			}
			if p[1] == "long_activity_ip_hour" && (user != "" || v < 20) {
				t.Fatalf("番号のある行・線に届かない時が残った: %s = %v", k, v)
			}
		}
	})
}

// yields: http_user_activity のソース (ADR 0154) は、番号の無い書き込みを数える問い合わせ 1 本だけを流す。形式のクエリ (解釈率・http_access の集計) は作らない。
func TestWriteIPOnlyYields(t *testing.T) {
	checks := checksCfg()
	checks.WriteRepeat = config.WriteRepeat{Sources: []string{railsSource().ID}, Subjects: []string{config.WriteSubjectIP}, SubjectMin: 20, StoreMin: 10, MinCount: 100, HighCount: 300}
	only := railsSource()
	only.Yields = config.YieldsHTTPUserActivity
	for _, sel := range []map[record.Kind]bool{nil, {record.KindHTTPUserActivity: true, record.KindHTTPAccess: true, record.KindHTTPUser: true}} {
		f := &cwlogstest.Fake{}
		f.On("as "+activityHits, (&cwlogstest.Sim{Events: ipEvents(false)}).Response(nil))
		col, err := New(only, checks, f)
		if err != nil {
			t.Fatal(err)
		}
		if col.Write == nil || col.Write.Repeat == nil || col.Write.Long != nil {
			t.Fatalf("設定から計画が作られていない: %+v", col.Write)
		}
		col.Parts = &memParts{}
		if sel != nil {
			col.Select(sel)
		}
		if got := kindsOf(col); got != string(record.KindHTTPUserActivity) {
			t.Fatalf("出す種類: %q", got)
		}
		qs := col.Queries()
		if n := col.QueryCount(); n != 1 || len(qs) != 1 || qs[WriteIPPartsQuery] == "" {
			t.Fatalf("問い合わせは write_ip の 1 本だけ: QueryCount %d, Queries %v", n, qs)
		}
		at := day21(9, 3, 0)
		col.Now = func() time.Time { return at }
		if err := col.Collect(t.Context(), collect.Window{From: at.Add(-time.Hour), To: at}, &sinkRecorder{}); err != nil {
			t.Fatal(err)
		}
		if len(f.Queries()) == 0 {
			t.Fatal("問い合わせを流していない")
		}
		for _, text := range f.Queries() {
			if text != qs[WriteIPPartsQuery] {
				t.Fatalf("write_ip のほかの問い合わせを流した:\n%s", text)
			}
		}
	}
	// yields を書かない同じソースは、今までどおり形式のクエリも流す (write_ip が 1 本増えるだけ)
	plain, err := New(railsSource(), checks, &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	none, err := New(railsSource(), checksCfg(), &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	if plain.QueryCount() != none.QueryCount()+1 || none.QueryCount() == 0 || none.Write != nil {
		t.Fatalf("yields なし: %d 本 (検査なし %d 本)", plain.QueryCount(), none.QueryCount())
	}
	// 送り元の単位を選ばない検査では、計画を作らない (クエリの文も変わらない)
	checks.WriteRepeat.Subjects = []string{config.WriteSubjectUser}
	if p := WritePlanOf(checks, railsSource().ID); p != nil {
		t.Fatalf("user だけなのに計画がある: %+v", p)
	}
	// 行にだけ ip を書いても集める。数えるのは、ip を選んだ口だけ
	checks.WriteRepeat.Overrides = []config.WriteRepeatOverride{{Path: "/carts", Methods: []string{"POST"}, Subjects: []string{config.WriteSubjectIP}}, {Path: "/hooks/pay", Exclude: true}}
	p := WritePlanOf(checks, railsSource().ID)
	if p == nil || p.Repeat == nil || !p.Repeat.Counts("POST /carts") || p.Repeat.Counts("POST /orders") || p.Repeat.Counts("POST /hooks/pay") {
		t.Fatalf("行の subjects: %+v", p)
	}
	if WritePlanOf(checks, "other") != nil {
		t.Fatal("sources に無いソースに計画がある")
	}
}
