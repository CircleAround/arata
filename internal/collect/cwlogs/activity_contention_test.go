package cwlogs

import (
	"fmt"
	"maps"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/ipranges"
	"github.com/CircleAround/arata/internal/record"
)

// 再設定を取り合いで見る材料 (ADR 0150)。値はすべて架空。実 AWS には接続しない (cwlogstest.Sim)。

func contentionConfig() config.ResetContention {
	return config.ResetContention{IPv4Prefix: 16, IPv6Prefix: 48, SurgeBaselineDays: 7, SurgeMinBaselineDays: 5, SurgeFactor: 3, SurgeMin: 5}
}

func contentionChecks() config.Checks {
	c := afterChecks()
	c.UserInactiveAccess.AfterReset.PayoutChange = []config.Endpoint{{Methods: []string{"PUT", "PATCH"}, Path: "/account/payout", AnyExtension: true}}
	c.UserInactiveAccess.AfterReset.AccountClose = []config.Endpoint{{Method: "POST", Path: "/account/close"}}
	c.UserInactiveAccess.Contention = contentionConfig()
	return c
}

func contentionCollector(t testing.TB, c config.Checks, rejected ...string) *Collector {
	t.Helper()
	src := signalSource()
	req := *src.Request
	req.RejectedPaths = rejected
	src.Request = &req
	col, err := New(src, c, &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	return col
}

func contentionQuery(t testing.TB, c config.Checks, rejected ...string) string {
	t.Helper()
	q, err := contentionCollector(t, c, rejected...).activityQuery()
	if err != nil {
		t.Fatal(err)
	}
	return q.Query
}

// 書かない設定の A は 1 文字も変わらない: 今の golden (TestActivityQueryAfterReset など) と同じ文で、部品の印の行も足さない。
func TestActivityQueryWithoutContentionUnchanged(t *testing.T) {
	col := contentionCollector(t, afterChecks())
	q, err := col.activityQuery()
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("testdata/activity_after_query.golden")
	if err != nil || q.Query+"\n" != string(want) || q.Stamp != nil {
		t.Fatalf("contention の無い A が変わった (%v, stamp %v)", err, q.Stamp)
	}
	// auth を読まないソースは、書いても今の文のまま
	src := activitySource()
	a, err := New(src, contentionChecks(), &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	c := contentionChecks()
	c.UserInactiveAccess.Contention = config.ResetContention{}
	b, err := New(src, c, &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	qa, _ := a.activityQuery()
	qb, _ := b.activityQuery()
	if qa.Query != qb.Query || qa.Stamp != nil {
		t.Fatal("auth を読まないソースの A が変わった")
	}
}

func TestActivityQueryContention(t *testing.T) {
	q := contentionQuery(t, contentionChecks())
	checkGolden(t, "activity_contention_query.golden", q+"\n")
	if len(q) > UserQueryLen {
		t.Fatalf("len %d", len(q))
	}
	old := contentionChecks()
	old.UserInactiveAccess.Contention = config.ResetContention{}
	if long := contentionQuery(t, old); len(q) >= len(long) {
		t.Fatalf("短い形 %d が今の形 %d より長い", len(q), len(long))
	}
}

// equivalentEvents は、メソッド・パス (問い合わせ・拡張子・似た名前)・ステータス・利用者の状態・認証・登録の組を並べる。
func equivalentEvents() []cwlogstest.Event {
	ev := signalEvents()
	n := 1000
	paths := []string{"/messages", "/messages?x=1", "/messages#a", "/messages/1", "/api/v1/messages", "/account/email", "/account/email?back=/messages", "/account/payout", "/account/payout.json?a=1",
		"/account/payouts", "/account/close", "/items?next=/account/payout", "/unauthenticated", "/api/app/version", "/"}
	extras := [][]string{nil, {"actor kind=user id=80"}, {"actor kind=user id=81 state=withdrawn"}, {"actor kind=user id=82 state=unconfirmed"}, {"auth result=success kind=user id=80 via=reset"},
		{"auth result=success kind=user id=83 via=password", "actor kind=user id=83"}, {"signup result=success kind=user id=84 via=form", "actor kind=user id=84"}, {"auth result=success kind=user id=85 via=reset by=staff:5"}}
	for i, p := range paths {
		for j, method := range []string{"GET", "POST", "PUT", "PATCH"} {
			for k, status := range []int{200, 302, 404, 422} {
				for l, e := range extras {
					n++
					ev = append(ev, userReq(day21(1+(i+l)%6, (j*17+k*5+l)%60, i), rid(n), method, p, fmt.Sprintf("198.51.100.%d", 1+(i+j+k)%5), status, e...)...)
				}
			}
		}
	}
	return ev
}

// 短くした文は今の文と同じ意味: 同じログを両方の文に通し、共通の列 (取り合いの列を除く全部) が、行ごとに一致する。
// 取り合いの文だけにある行は、失敗の相手の行だけ。
func TestCompactActivityQuerySameRows(t *testing.T) {
	ev := equivalentEvents()
	failures := append(slices.Clone(ev),
		userReq(day21(2, 0, 1), rid(9001), "POST", "/users/sign_in", "192.0.2.77", 422, "auth result=failure kind=user id=80 via=password reason=invalid")...)
	from, to := day21(0, 0, 0), day21(8, 0, 0)
	rows := func(q string, ev []cwlogstest.Event) []string {
		var out []string
		for _, r := range (&cwlogstest.Sim{Events: ev}).Rows(strings.ReplaceAll(q, "limit 10000", "limit 1000000"), from, to, nil) {
			if r["a_fid"] != "" {
				continue
			}
			var l []string
			for _, k := range slices.Sorted(maps.Keys(r)) {
				if k != "a_n_f" && k != "a_rk" {
					l = append(l, k+"="+r[k])
				}
			}
			out = append(out, strings.Join(l, " "))
		}
		sort.Strings(out)
		return out
	}
	for name, mod := range map[string]func(*config.Checks){
		"after_reset": func(*config.Checks) {},
		"passed_exempt": func(c *config.Checks) {
			c.UserInactiveAccess.PassedExempt = exemptChecks().UserInactiveAccess.PassedExempt
		},
		"signup なし": func(c *config.Checks) { c.SignupBurst = config.SignupBurst{} },
	} {
		for _, rejected := range [][]string{nil, {"/unauthenticated"}} {
			t.Run(fmt.Sprintf("%s/rejected=%d", name, len(rejected)), func(t *testing.T) {
				c := contentionChecks()
				mod(&c)
				old := c
				old.UserInactiveAccess.Contention = config.ResetContention{}
				short, long := contentionQuery(t, c, rejected...), contentionQuery(t, old, rejected...)
				want := rows(long, ev)
				if len(want) < 50 {
					t.Fatalf("行が少ない: %d", len(want))
				}
				if got := rows(short, ev); !slices.Equal(got, want) {
					for i := range max(len(got), len(want)) {
						if i >= len(got) || i >= len(want) || got[i] != want[i] {
							t.Fatalf("行が違う (%d, %d 行):\n短い形 %s\n今の形 %s", len(got), len(want), at(got, i), at(want, i))
						}
					}
				}
				if got := rows(short, failures); !slices.Equal(got, want) {
					t.Fatal("失敗の行を足すと、ほかの行が変わる")
				}
			})
		}
	}
}

func at(l []string, i int) string {
	if i < len(l) {
		return l[i]
	}
	return "(無し)"
}

// 失敗の相手の列: 失敗だけ、none (利用者を引けなかった失敗) は行にしない。
func TestActivityQueryFailureRows(t *testing.T) {
	var ev []cwlogstest.Event
	for i, id := range []string{"80", "none", "nine", "nonet", "no", "a-b_c"} {
		ev = append(ev, userReq(day21(2, i, 0), rid(i+1), "POST", "/users/sign_in", "192.0.2.77", 422, "auth result=failure kind=user id="+id+" via=password reason=invalid")...)
	}
	ev = append(ev, userReq(day21(2, 30, 0), rid(50), "POST", "/users/sign_in", "192.0.2.77", 422, "auth result=failure kind=user id=81 reason=invalid")...) // 手段なし
	ev = append(ev, userReq(day21(2, 31, 0), rid(51), "POST", "/users/sign_in", "192.0.2.77", 302, "auth result=success kind=user id=82 via=password")...)
	got := map[string]bool{}
	for _, raw := range (&cwlogstest.Sim{Events: ev}).Rows(contentionQuery(t, contentionChecks()), day21(0, 0, 0), day21(8, 0, 0), nil) {
		if r, ok := readActivityRow(raw); ok && r.fail != "" {
			if r.auth != "" {
				t.Errorf("失敗の行が成功の相手を持つ: %+v", raw)
			}
			got[r.fail] = true
		}
	}
	if s := strings.Join(slices.Sorted(maps.Keys(got)), ","); s != "user:80,user:81,user:a-b_c,user:nine,user:no,user:nonet" {
		t.Fatal(s)
	}
}

// 行の上限に当たっても、再設定の成功 → 失敗 → ふつうの行の順に残る (失敗が多くても再設定を押し出さない)。
func TestActivityQueryContentionKeepsResets(t *testing.T) {
	var ev []cwlogstest.Event
	add := func(i int, ip, line string) {
		ev = append(ev, userReq(day21(2, 0, i%60), rid(i), "POST", "/users/sign_in", ip, 302, line)...)
	}
	for i := 1; i <= 20; i++ {
		add(i, fmt.Sprintf("192.0.2.%d", i), "auth result=failure kind=user id=80 via=password")
		add(100+i, fmt.Sprintf("203.0.113.%d", i), "actor kind=user id=90")
	}
	add(200, "198.51.100.30", "auth result=success kind=user id=80 via=reset")
	q := strings.Replace(contentionQuery(t, contentionChecks()), "limit 10000", "limit 5", 1)
	resets, fails := 0, 0
	rows := (&cwlogstest.Sim{Events: ev}).Rows(q, day21(0, 0, 0), day21(8, 0, 0), nil)
	for _, raw := range rows {
		if r, ok := readActivityRow(raw); ok && r.auth != "" {
			resets++
		} else if ok && r.fail != "" {
			fails++
		}
	}
	if len(rows) != 5 || resets != 1 || fails != 4 {
		t.Fatalf("%d 行、再設定 %d、失敗 %d", len(rows), resets, fails)
	}
}

// contentionRun は、ログ → A → 部品 → 日の値を通し、10-21 の出来事を「種類 まとまり HH:MM:SS 数」で返す。
func contentionRun(t *testing.T, ev []cwlogstest.Event, now time.Time, parts *memParts) map[string]float64 {
	t.Helper()
	return contentionRunWith(t, contentionChecks(), ev, now, parts)
}

func contentionRunWith(t *testing.T, checks config.Checks, ev []cwlogstest.Event, now time.Time, parts *memParts) map[string]float64 {
	t.Helper()
	sim := &cwlogstest.Sim{Events: ev}
	f := &cwlogstest.Fake{}
	f.On("as "+activityHits, sim.Response(nil))
	src := signalSource()
	col, err := New(src, checks, f)
	if err != nil {
		t.Fatal(err)
	}
	tb, err := ipranges.Parse(strings.NewReader(ipranges.Header + "\n#source\ticloud_relay\tfetched=2026-10-01\t2026-10-01\tegress-ip-ranges.csv\t" + strings.Repeat("a", 64) + "\nicloud_relay\tJP\t10.0.0.0/8\n"))
	if err != nil {
		t.Fatal(err)
	}
	col.Now = func() time.Time { return now }
	col.Parts, col.GroupWith, col.SourceGroup = parts, tb.GroupWith, tb.SourceGroup
	col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true})
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: now.Add(-time.Hour), To: now}, sink); err != nil {
		t.Fatal(err)
	}
	return sink.metrics()
}

// 再設定の入口が after_reset のアカウントの変更にも当たる設定: 再設定の要求そのもの (と登録の要求) は変更に数えない。別の要求の変更は数える。
func TestCollectContentionResetIsNotAChange(t *testing.T) {
	c := contentionChecks()
	c.UserInactiveAccess.AfterReset.PasswordChange = []config.Endpoint{{Method: "PUT", Path: "/password/reset"}, {Method: "PUT", Path: "/settings/password"}}
	var ev []cwlogstest.Event
	add := func(at time.Time, i int, uri, ip string, lines ...string) {
		ev = append(ev, userReq(at, rid(i), "PUT", uri, ip, 302, append(lines, "actor kind=user id=70")...)...)
	}
	add(day21(2, 0, 0), 1, "/password/reset", "172.20.100.30", "auth result=success kind=user id=70 via=reset")
	add(day21(3, 0, 0), 2, "/password/reset", "192.168.2.1", "auth result=success kind=user id=70 via=reset")
	add(day21(4, 0, 0), 3, "/settings/password", "192.168.2.1", "signup result=success kind=user id=70 via=form") // 登録の要求 (今までの見方と同じく利用に数えない)
	want := "user:70 reset 172.20.0.0/16 21T02:00:00 1\nuser:70 reset 192.168.0.0/16 21T03:00:00 1"
	if got := strings.Join(resetEventsOf(contentionRunWith(t, c, ev, activityNow, &memParts{}), "2026-10-21"), "\n"); got != want {
		t.Fatalf("再設定・登録の要求を変更に数えた:\n%s", got)
	}
	add(day21(5, 0, 0), 4, "/settings/password", "192.168.2.1")
	if got := strings.Join(resetEventsOf(contentionRunWith(t, c, ev, activityNow, &memParts{}), "2026-10-21"), "\n"); got != "user:70 password_change 192.168.0.0/16 21T05:00:00 1\n"+want {
		t.Fatalf("本当の変更:\n%s", got)
	}
}

func resetEventsOf(m map[string]float64, date string) []string {
	var out []string
	for k, v := range m {
		rest, ok := strings.CutPrefix(k, date+"|"+MetricResetEvents+"|")
		if !ok {
			continue
		}
		p := strings.Split(rest, "|")
		from, _ := strconv.ParseInt(p[2], 10, 64)
		out = append(out, fmt.Sprintf("%s %s %s %s %v", p[0], p[1], p[4], time.Unix(from, 0).UTC().Format("02T15:04:05"), v))
	}
	sort.Strings(out)
	return out
}

func TestCollectContention(t *testing.T) {
	var ev []cwlogstest.Event
	n := 0
	add := func(at time.Time, method, uri, ip string, status int, extra ...string) {
		n++
		ev = append(ev, userReq(at, rid(n), method, uri, ip, status, extra...)...)
	}
	fail := func(at time.Time, ip, id string) {
		add(at, "POST", "/users/sign_in", ip, 422, "auth result=failure kind=user id="+id+" via=password reason=invalid")
	}
	reset := func(at time.Time, ip, id string) {
		add(at, "PUT", "/password/reset", ip, 302, "auth result=success kind=user id="+id+" via=reset")
	}
	reset(day21(2, 10, 5), "172.20.100.30", "70")
	fail(day21(2, 5, 0), "192.168.2.1", "70") // 再設定より前だけの失敗は残さない
	fail(day21(3, 0, 1), "192.168.2.1", "70")
	fail(day21(3, 0, 9), "192.168.9.9", "70") // 同じ /16・同じ時はまとめる
	fail(day21(3, 1, 0), "172.21.113.9", "none")
	add(day21(3, 5, 0), "PATCH", "/account/payout.json", "10.1.2.3", 200, "actor kind=user id=70") // 中継の出口
	add(day21(3, 6, 0), "PATCH", "/account/payout", "10.1.2.3", 422, "actor kind=user id=70")      // 通っていない
	add(day21(3, 7, 0), "POST", "/account/close", "2001:db8:1:2::3", 302, "actor kind=user id=70")
	fail(day21(3, 0, 0), "192.168.2.1", "71") // 再設定の無い利用者は残さない
	parts := &memParts{}
	m := contentionRun(t, ev, activityNow, parts)
	want := []string{
		"user:70 account_close 2001:db8:1::/48 21T03:07:00 1",
		"user:70 fail 192.168.0.0/16 21T03:00:01 2",
		"user:70 payout_change relay:icloud_relay 21T03:05:00 1",
		"user:70 reset 172.20.0.0/16 21T02:10:05 1",
	}
	if got := resetEventsOf(m, "2026-10-21"); !slices.Equal(got, want) {
		t.Fatalf("出来事:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if m["2026-10-21|"+MetricResetReadHours+"|"] != m["2026-10-21|"+MetricActivityHours+"|"] || m["2026-10-21|"+MetricResetReadHours+"|"] == 0 {
		t.Fatalf("読めた時の数 %v / %v", m["2026-10-21|"+MetricResetReadHours+"|"], m["2026-10-21|"+MetricActivityHours+"|"])
	}
	for k := range m {
		if strings.Contains(k, MetricResetEvents) && (strings.Contains(k, "192.168.2.1") || strings.Contains(k, "10.1.2.3")) {
			t.Errorf("日の値に IP: %s", k)
		}
	}
	// 新しい見方の前に読んだ部品 (印の行が無い) は、読めた時に数えない
	for _, byHour := range parts.m {
		for h, p := range byHour {
			p.rows = slices.DeleteFunc(slices.Clone(p.rows), func(r map[string]string) bool { return r[activityContentionRead] != "" })
			byHour[h] = p
		}
	}
	m = contentionRun(t, ev, activityNow.Add(time.Hour), parts)
	if got, hours := m["2026-10-21|"+MetricResetReadHours+"|"], m["2026-10-21|"+MetricActivityHours+"|"]; got != 1 || hours != 10 {
		t.Fatalf("印の無い部品: 読めた時 %v / %v", got, hours)
	}
}

// 日をまたぐ: 前の日の再設定に、次の日の出来事が、次の日の run で付く。次の日の再設定には、前の日の別の再設定が付く。
func TestCollectContentionAcrossDays(t *testing.T) {
	var ev []cwlogstest.Event
	add := func(at time.Time, i int, ip string, line string) {
		ev = append(ev, userReq(at, rid(i), "POST", "/users/sign_in", ip, 302, line)...)
	}
	add(day21(23, 30, 0), 1, "172.20.100.30", "auth result=success kind=user id=70 via=reset")
	parts := &memParts{}
	contentionRun(t, ev, time.Date(2026, 10, 22, 0, 5, 0, 0, time.UTC), parts)
	next := time.Date(2026, 10, 22, 2, 0, 0, 0, time.UTC)
	add(next, 2, "192.168.2.1", "auth result=failure kind=user id=70 via=password")
	add(next.Add(time.Minute), 3, "172.21.113.9", "auth result=success kind=user id=70 via=reset")
	m := contentionRun(t, ev, time.Date(2026, 10, 22, 4, 5, 0, 0, time.UTC), parts)
	if got := strings.Join(resetEventsOf(m, "2026-10-21"), "\n"); got != "user:70 fail 192.168.0.0/16 22T02:00:00 1\nuser:70 reset 172.20.0.0/16 21T23:30:00 1\nuser:70 reset 172.21.0.0/16 22T02:01:00 1" {
		t.Fatalf("前の日:\n%s", got)
	}
	// 次の日の再設定 (02:01) には、前の日の再設定が付く
	if got := strings.Join(resetEventsOf(m, "2026-10-22"), "\n"); !strings.Contains(got, "reset 172.20.0.0/16 21T23:30:00") || !strings.Contains(got, "reset 172.21.0.0/16 22T02:01:00") {
		t.Fatalf("次の日:\n%s", got)
	}
}

// 多数の送り元からの失敗で、別の種類 (変更・再設定) の出来事や、別の場所の失敗を押し出せない。
func TestContentionFloodKeepsChanges(t *testing.T) {
	col := contentionCollector(t, contentionChecks())
	parts := &memParts{}
	col.Parts = parts
	hour := day21(2, 0, 0)
	row := func(at time.Time, ip string, kv ...string) map[string]string {
		m := map[string]string{"t": hour.Format("2006-01-02 15:04:05.000"), "a_t": strconv.FormatInt(at.UnixMilli(), 10), "a_t2": strconv.FormatInt(at.UnixMilli(), 10), "ip": ip, activityHits: "1"}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	rows := []map[string]string{row(hour.Add(time.Minute), "172.20.100.30", "a_akind", "user", "a_aid", "70", "a_avia", "reset"),
		row(hour.Add(50*time.Minute), "192.168.2.1", "user_kind", "user", "user_id", "70", AfterCol("payout_change"), "1", "a_n_ok", "1")}
	for i := 0; i < 200; i++ {
		rows = append(rows, row(hour.Add(2*time.Minute), netip.AddrFrom4([4]byte{10, byte(i), 0, 1}).String(), "a_fid", "user 70"))
	}
	if err := parts.PutParts(t.Context(), col.src.ID, ActivityPartsQuery, hour, rows, 0); err != nil {
		t.Fatal(err)
	}
	sink := &sinkRecorder{}
	if err := col.emitContention(t.Context(), day21(0, 0, 0), day21(23, 0, 0), sink); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, l := range resetEventsOf(sink.metrics(), "2026-10-21") {
		kinds[strings.Fields(l)[1]]++
	}
	if kinds["payout_change"] != 1 || kinds["reset"] != 1 || kinds["fail"] != maxResetEvents {
		t.Fatalf("%v", kinds)
	}
}

// 失敗の相手はログ由来の値 (ADR 0041)。どんな行からも、形に合い none でない利用者だけを読み、時刻はその時の中で前後が正しい。
func FuzzActivityFailure(f *testing.F) {
	f.Add("2026-10-21 02:00:00.000", "1792548600000", "1792549200000", "user 70")
	f.Add("2026-10-21 02:00:00.000", "1792549200000", "1792548600000", "user none")
	f.Add("2026-10-21 02:00:00.000", "x", "-1", "User a|b")
	f.Fuzz(func(t *testing.T, at, first, last, fid string) {
		r, ok := readActivityRow(map[string]string{"t": at, "a_t": first, "a_t2": last, "ip": "192.168.2.1", activityHits: "1", "a_fid": fid})
		if !ok {
			return
		}
		if r.fail != "" {
			k, id, _ := strings.Cut(r.fail, ":")
			if !ValidUserKind(k) || !ValidUserID(id) || id == "none" || fid != k+" "+id {
				t.Fatalf("fail %q from %q", r.fail, fid)
			}
		}
		if r.auth != "" || r.user != "" {
			t.Fatalf("失敗から成功を作った: %+v", r)
		}
		if r.first.IsZero() != r.last.IsZero() || r.last.Before(r.first) || !r.first.IsZero() && !r.first.Truncate(time.Hour).Equal(r.last.Truncate(time.Hour)) {
			t.Fatalf("時刻 %v %v", r.first, r.last)
		}
	})
}
