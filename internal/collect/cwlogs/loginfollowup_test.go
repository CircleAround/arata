package cwlogs

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/iporgs"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// login_followup の材料 (ADR 0163 の 2 節・3 節)。値はすべて架空。実 AWS には接続しない。

func followupCfg(marks ...string) config.LoginFollowup {
	f := config.DefaultChecks().LoginFollowup
	f.Sources, f.Marks, f.Heavy = []string{"web"}, marks, []string{"email_change"}
	f.Light = []config.LoginFollowupLight{{Name: "cancel", Path: "/orders/:id", Methods: []string{"DELETE"}, MinCount: 3, SkipKnown: true}}
	return f
}

func followupChecks(marks ...string) config.Checks {
	c := writeChecks()
	c.LoginFollowup = followupCfg(marks...)
	return c
}

// followupOrgs は架空の会社の表: 198.51.100.0/24 は AS64500、203.0.113.0/24 は AS64501、10.1.0.0/24 は会社なし。
func followupOrgs(t testing.TB) *iporgs.Table {
	t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n# %s\n", iporgs.Header, iporgs.Attribution)
	for _, d := range []string{iporgs.DatasetASN, iporgs.DatasetCountry} {
		fmt.Fprintf(&b, "#source\t%s\t2026-10\t%s-2026-10.csv.gz\t%s\n", d, d, strings.Repeat("a", 64))
	}
	b.WriteString("#names\n64500\tExample Net A\n64501\tExample Net B\n#ipv4\n10.1.0.0\t\tJP\n10.1.1.0\t\t\n198.51.100.0\t64500\tJP\n198.51.100.255\t\t\n203.0.113.0\t64501\tUS\n203.0.113.255\t\t\n#ipv6\n2001:db8::\t64500\tJP\n2001:db9::\t\t\n")
	tb, err := iporgs.Parse(strings.NewReader(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	return tb
}

type memSources struct {
	seen [][]store.UserSourceSeen
	opts store.UserSourceOptions
}

func (m *memSources) TouchUserSources(_ context.Context, _ string, seen []store.UserSourceSeen, o store.UserSourceOptions) error {
	m.seen, m.opts = append(m.seen, seen), o
	return nil
}

// 書いても、A の文は 1 文字も変わらない。signup_waf の文は、new_device を書いた時だけ変わる。
func TestFollowupKeepsQueries(t *testing.T) {
	for name, base := range map[string]func() config.Checks{"contention": contentionChecks, "write_repeat": writeChecks} {
		want, err := contentionCollector(t, base()).activityQuery()
		if err != nil {
			t.Fatal(err)
		}
		c := base()
		c.LoginFollowup = followupCfg(config.LoginFollowupMarks...)
		got, err := contentionCollector(t, c).activityQuery()
		if err != nil {
			t.Fatal(err)
		}
		if got.Query != want.Query || fmt.Sprint(got.Stamp) != fmt.Sprint(want.Stamp) {
			t.Errorf("%s: login_followup を書いたら A が変わった", name)
		}
	}
	p, _ := ProfileFor(wafSource())
	for name, base := range map[string]func() config.Checks{"signup": signupWAFChecks, "login": loginWAFChecks} {
		want, err := SignupWAFQuery(p, base())
		if err != nil {
			t.Fatal(err)
		}
		c := base()
		c.LoginFollowup = followupCfg(config.MarkForeign, config.MarkNewSource, config.MarkDormant, config.MarkAfterFailures, config.MarkLeaked, config.MarkSharedLogin, config.MarkHosting)
		if got, err := SignupWAFQuery(p, c); err != nil || got.Query != want.Query {
			t.Errorf("%s: new_device を書いていないのに signup_waf が変わった: %v", name, err)
		}
		// login_waf_risk を書いていない設定では、new_device を書いても変わらない (設定の検査が止める組。借りるログインのパスが無い)
		c.LoginFollowup.Marks = config.LoginFollowupMarks
		got, err := SignupWAFQuery(p, c)
		if err != nil {
			t.Fatal(err)
		}
		if changed := got.Query != want.Query; changed != (name == "login") {
			t.Errorf("%s: 文が変わったか = %v", name, changed)
		}
	}
}

// new_device を書いた時の文: ログインの POST を全部残し、今までも残していた行を先に並べてから行の上限を当てる。
func TestFollowupWAFQuery(t *testing.T) {
	p, _ := ProfileFor(wafSource())
	c := loginWAFChecks()
	c.LoginFollowup = followupCfg(config.MarkNewDevice)
	q, err := SignupWAFQuery(p, c)
	if err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "signup_waf_followup_query.golden", strings.ReplaceAll(q.Query, uncaptureGroups(idSegment), "<:id>")+"\n")
	if strings.Contains(q.Query, `ispresent(sw_login) and @message like`) || !strings.Contains(q.Query, " or ispresent(sw_login)") {
		t.Fatalf("ログインの POST を全部は残していない:\n%s", q.Query)
	}
	sortAt, limitAt := strings.Index(q.Query, "\n| sort "+followupOldCount+" desc"), strings.Index(q.Query, "\n| limit ")
	if sortAt < 0 || limitAt < sortAt || !strings.Contains(q.Query, "count("+followupOld+") as "+followupOldCount) {
		t.Fatalf("並べ替えが行の上限の前に無い:\n%s", q.Query)
	}
	// 今までの行の印は、今までの filter の条件を全部含む (登録・罠・WAF で数える入口・印の付いたログイン)
	for _, name := range []string{"sw_create", "sw_trap", "sw_account_update", "sw_account_change", "sw_withdraw", "sw_email_confirm", followupLabeled} {
		if !strings.Contains(q.Query, name+",") && !strings.Contains(q.Query, name+")") {
			t.Errorf("今までの行の印に %s が無い", name)
		}
	}
}

// 行の上限に当たっても、足したログインの行が 1 つでも残っていれば、今までの読み手 (登録・印の付いたログイン・見張り) には「切れた」と伝えない。
// 今までの行だけで上限に当たった時は、今までどおり伝える。
func TestFollowupWAFTruncation(t *testing.T) {
	old := func() map[string]string {
		r := lwRow("2026-10-21 10:00:00.000", "198.51.100.7", "POST", "ALLOW", loginPostColumn, "", 1, compromised)
		r[followupOldCount] = "1"
		return r
	}
	// 足したログインの行には、列 so そのものが無い。Logs Insights は、数が 0 の count(列) を結果の行に返さない ("0" を返すと読むと、足した行を見落とす)
	added := func() map[string]string {
		return lwRow("2026-10-21 10:01:00.000", "198.51.100.8", "POST", "ALLOW", loginPostColumn, "", 1)
	}
	for _, x := range []struct {
		name      string
		rows      []map[string]string
		device    bool
		truncated bool
		want      string
	}{
		{"上限に当たっていない", []map[string]string{old(), added()}, true, false, ""},
		{"列の無い行が残っている (足した行だけが落ちた)", []map[string]string{old(), added()}, true, true, wafLoginCut},
		{"残ったのが足した行だけ", []map[string]string{added(), added()}, true, true, wafLoginCut},
		{"全部の行に 1 以上の so がある (今までの行も落ちた)", []map[string]string{old(), old()}, true, true, wafSignupTrunc + "," + wafLoginCut},
		{"new_device を書かない設定の行 (今までどおり)", []map[string]string{lwRow("2026-10-21 10:00:00.000", "198.51.100.7", "POST", "ALLOW", loginPostColumn, "", 1, compromised)}, false, true, wafSignupTrunc},
	} {
		if err := annotateSignupWAF(x.device)(t.Context(), time.Time{}, x.rows, x.truncated); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, name := range []string{wafSignupTrunc, wafLoginCut} {
			n := 0
			for _, r := range x.rows {
				if r[name] == "1" {
					n++
				}
			}
			if n == len(x.rows) {
				got = append(got, name)
			} else if n != 0 {
				t.Errorf("%s: 印 %s が一部の行にだけ付いた (%d/%d)", x.name, name, n, len(x.rows))
			}
		}
		if strings.Join(got, ",") != x.want {
			t.Errorf("%s: 印 = %v, want %s", x.name, got, x.want)
		}
	}
	// 上限に当たり、足した行だけが落ちた部品: 今までの検査の日の値は、new_device を書かない設定で同じ行 (足した行なし) を読んだ時と同じ
	rows := []map[string]string{
		lwRow("2026-10-21 10:00:00.000", "198.51.100.7", "POST", "ALLOW", loginPostColumn, "", 2, compromised),
		swRow("2026-10-21 10:02:00.000", "198.51.100.9", swJA4Tool, "POST", "1", "0", 3),
		lwRow("2026-10-21 10:05:00.000", "198.51.100.7", "POST", "ALLOW", loginWAFColumns["account_change"], "", 1),
	}
	want := putWAFParts(t, loginWAFChecks(), rows)
	with := loginWAFChecks()
	with.LoginFollowup = followupCfg(config.MarkNewDevice)
	var cut []map[string]string
	for _, r := range rows {
		c := map[string]string{followupOldCount: "1"}
		for k, v := range r {
			c[k] = v
		}
		cut = append(cut, c)
	}
	cut = append(cut, added())
	if err := annotateSignupWAF(true)(t.Context(), time.Time{}, cut, true); err != nil {
		t.Fatal(err)
	}
	got := putWAFParts(t, with, cut)
	for k, v := range want {
		if got[k] != v {
			t.Errorf("今までの日の値 %s = %v, want %v", k, got[k], v)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok && !strings.Contains(k, "|followup_") {
			t.Errorf("今までに無い日の値が増えた: %s", k)
		}
	}
	if got["2026-10-21|"+MetricWAFSignupTruncated+"|"] != 0 || got["2026-10-21|"+MetricWAFFollowupCut+"|"+strconv.FormatInt(day21(10, 0, 0).Unix(), 10)] != 1 {
		t.Fatalf("切れた印: %v", got)
	}
}

// 端末の形: WAF が通したログインの POST の JA4 を、送り元と分ごとに、要約にして残す。JA4 そのものは残さない。
func TestEmitFollowupWAF(t *testing.T) {
	c := loginWAFChecks()
	c.LoginFollowup = followupCfg(config.MarkNewDevice)
	rows := []map[string]string{
		lwRow("2026-10-21 10:00:00.000", "198.51.100.7", "POST", "ALLOW", loginPostColumn, "", 2),
		lwRow("2026-10-21 10:00:00.000", "198.51.100.7", "POST", "BLOCK", loginPostColumn, "", 5), // 止めた POST はログインにならない
		lwRow("2026-10-21 10:03:00.000", "bad", "POST", "ALLOW", loginPostColumn, "", 1),
		swRow("2026-10-21 10:04:00.000", "198.51.100.9", swJA4Tool, "POST", "1", "0", 3), // 登録の POST
	}
	noJA4 := lwRow("2026-10-21 10:06:00.000", "198.51.100.7", "POST", "ALLOW", loginPostColumn, "", 1)
	noJA4["ja4"] = "not-a-ja4"
	m := putWAFParts(t, c, append(rows, noJA4))
	key := "2026-10-21|" + MetricWAFFollowupJA4 + "|198.51.100.7|" + strconv.FormatInt(day21(10, 0, 0).Unix(), 10) + "|" + DeviceKey(swJA4Tool)
	n := 0
	for k := range m {
		if strings.Contains(k, "|"+MetricWAFFollowupJA4+"|") {
			n++
		}
		if strings.Contains(k, "|followup_") && strings.Contains(k, swJA4Tool) {
			t.Errorf("JA4 そのものを残した: %s", k)
		}
	}
	if n != 1 || m[key] != 2 || m["2026-10-21|"+MetricWAFFollowupParts+"|"+strconv.FormatInt(day21(10, 0, 0).Unix(), 10)] != 60 {
		t.Fatalf("%d 個: %v", n, m)
	}
	if len(DeviceKey(swJA4Tool)) != 16 || DeviceKey(swJA4Tool) == DeviceKey(swJA4Tool+"x") {
		t.Fatalf("端末の形の鍵: %s", DeviceKey(swJA4Tool))
	}
	// leaked だけの設定: 読んだ部品は残す (チェックが WAF を読み終えたかを決める) が、端末の形は残さない
	c.LoginFollowup = followupCfg(config.MarkLeaked)
	m = putWAFParts(t, c, rows)
	for k := range m {
		if strings.Contains(k, "|"+MetricWAFFollowupJA4+"|") {
			t.Fatalf("new_device を書かずに残した: %s", k)
		}
	}
	if m["2026-10-21|"+MetricWAFFollowupParts+"|"+strconv.FormatInt(day21(10, 0, 0).Unix(), 10)] != 60 {
		t.Fatalf("読んだ部品が無い: %v", m)
	}
	// login_followup を書かない設定には何も足さない
	for k := range putWAFParts(t, loginWAFChecks(), rows) {
		if strings.Contains(k, "|followup_") {
			t.Fatalf("書かずに残した: %s", k)
		}
	}
}

// followupEvents は試しのログ。swapped なら、1 つの要求の中の行を逆の順にする (時刻は入れ替えない。アプリの行が要求の終わりの行より後に届いたログ)。
func followupEvents(swapped bool) []cwlogstest.Event {
	var ev []cwlogstest.Event
	n := 70000
	add := func(at time.Time, method, uri, ip string, status int, extra ...string) {
		n++
		req := userReq(at, rid(n), method, uri, ip, status, extra...)
		if swapped {
			for i, j := 0, len(req)-1; i < j; i, j = i+1, j-1 {
				req[i].Fields, req[j].Fields = req[j].Fields, req[i].Fields
			}
		}
		ev = append(ev, req...)
	}
	// user:80: 失敗 2 回の後にログインし、7 秒後にメールを変え、注文を 3 つ取り消す (1 つは断られた)
	add(day21(2, 9, 10), "POST", "/login", "198.51.100.30", 401, "auth result=failure kind=user id=80 via=password")
	add(day21(2, 9, 40), "POST", "/login", "198.51.100.30", 401, "auth result=failure kind=user id=80 via=password")
	add(day21(2, 10, 3), "POST", "/login", "198.51.100.30", 302, "auth result=success kind=user id=80 via=password")
	add(day21(2, 10, 10), "PATCH", "/account/email", "198.51.100.30", 200, "actor kind=user id=80")
	add(day21(2, 11, 0), "DELETE", "/orders/101", "198.51.100.30", 302, "actor kind=user id=80")
	add(day21(2, 11, 5), "DELETE", "/orders/102", "198.51.100.30", 302, "actor kind=user id=80")
	add(day21(2, 11, 9), "DELETE", "/orders/103", "198.51.100.30", 422, "actor kind=user id=80")
	add(day21(2, 12, 0), "GET", "/items", "203.0.113.5", 200, "actor kind=user id=80")
	// user:81: ログインしていない利用者の操作と失敗は残さない (表には当てる)
	add(day21(2, 20, 0), "PATCH", "/account/email", "10.1.0.9", 200, "actor kind=user id=81")
	add(day21(2, 21, 0), "POST", "/login", "10.1.0.9", 401, "auth result=failure kind=user id=81 via=password")
	// user:82: 再設定はログインに数えない
	add(day21(3, 10, 0), "PUT", "/password/reset", "198.51.100.31", 302, "auth result=success kind=user id=82 via=reset")
	// user:83: 次の時のログイン
	add(day21(3, 40, 20), "POST", "/login", "198.51.100.32", 302, "auth result=success kind=user id=83 via=password")
	sort.SliceStable(ev, func(i, j int) bool { return ev[i].Time.Before(ev[j].Time) })
	return ev
}

// swapOrder は、試しのログの 1 つの要求の中の行を逆の順にするか (TestEmitFollowupLineOrder)。
var swapOrder bool

func followupCollect(t *testing.T, c config.Checks, orgs *iporgs.Table) (map[string]float64, *memSources) {
	t.Helper()
	sim := &cwlogstest.Sim{Events: followupEvents(swapOrder)}
	f := &cwlogstest.Fake{}
	f.On("as "+activityHits, sim.Response(nil))
	col, err := New(signalSource(), c, f)
	if err != nil {
		t.Fatal(err)
	}
	col.Now = func() time.Time { return activityNow }
	src := &memSources{}
	col.Parts, col.LastSeen = &memParts{}, &memLastSeen{since: "2026-01-01", last: map[string]string{"user:80": "2026-09-01"}, prev: map[string]string{}}
	col.Sources, col.SourceOrgs, col.SourceOptions = src, orgs, store.UserSourceOptions{Now: activityNow.Unix(), Retention: 90 * 86400, MaxPerUser: 32}
	col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true})
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: activityNow.Add(-time.Hour), To: activityNow}, sink); err != nil {
		t.Fatal(err)
	}
	return sink.metrics(), src
}

func TestEmitFollowup(t *testing.T) {
	// 書かない設定には何も足さず、ほかの日の値も変わらない
	base, none := followupCollect(t, writeChecks(), followupOrgs(t))
	for k := range base {
		if strings.Contains(k, "|followup_") {
			t.Fatalf("書かずに残した: %s", k)
		}
	}
	if len(none.seen) != 0 {
		t.Fatalf("書かずに表に当てた: %v", none.seen)
	}
	m, src := followupCollect(t, followupChecks(config.MarkNewSource), followupOrgs(t))
	for k, v := range base {
		if m[k] != v {
			t.Errorf("ほかの日の値 %s が変わった: %v → %v", k, v, m[k])
		}
	}
	u := func(h, min, s int) string { return strconv.FormatInt(day21(h, min, s).Unix(), 10) }
	day := "2026-10-21|"
	want := map[string]float64{
		// 時刻は秒。値は行の最後の秒
		day + MetricFollowupLogins + "|user:80|198.51.100.30|" + u(2, 10, 3):                     float64(day21(2, 10, 3).Unix()),
		day + MetricFollowupLogins + "|user:83|198.51.100.32|" + u(3, 40, 20):                    float64(day21(3, 40, 20).Unix()),
		day + MetricFollowupHeavy + "|user:80|email_change|" + u(2, 10, 10) + "|" + u(2, 10, 10): 1,
		// 軽い操作: 断られた書き込み (422) は数えない
		day + MetricFollowupLight + "|user:80|cancel|" + u(2, 11, 0) + "|" + u(2, 11, 9): 2,
		day + MetricFollowupFails + "|user:80|" + u(2, 9, 10) + "|" + u(2, 9, 40):        2,
		day + MetricFollowupPrev + "|user:80":                                            float64(time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC).Unix()),
	}
	n := 0
	for k, v := range m {
		if !strings.Contains(k, "|followup_") || strings.Contains(k, "|"+MetricFollowupHours+"|") || strings.Contains(k, "|"+MetricFollowupParts+"|") {
			continue
		}
		n++
		if w, ok := want[k]; !ok || w != v {
			t.Errorf("%s = %v, want %v", k, v, want[k])
		}
	}
	if n != len(want) || !(m[day+MetricFollowupHours+"|"] >= 2) || m[day+MetricFollowupParts+"|"+u(2, 0, 0)] != 60 || m[day+record.MetricUserIPRecorded+"|"] != 1 {
		t.Fatalf("%d 個, want %d; %v", n, len(want), m)
	}
	// ログイン中の要求は、(利用者, 回線の会社) にまとめて表に当てる。IP は渡さない。会社の分からない送り元は /16 の塊
	last := src.seen[len(src.seen)-1]
	got := map[string]store.UserSourceSeen{}
	for _, s := range last {
		got[s.User+"|"+s.Org] = s
	}
	if len(got) != 3 || got["user:80|as64500"].First != day21(2, 10, 10).Unix() || got["user:80|as64500"].Last != day21(2, 11, 9).Unix() ||
		got["user:80|as64501"].First != day21(2, 12, 0).Unix() || got["user:81|net:10.1.0.0/16"].First != day21(2, 20, 0).Unix() || src.opts.MaxPerUser != 32 {
		t.Fatalf("表に当てた行: %+v %+v", last, src.opts)
	}
	// 会社の表を読めない回は当てない (日の値は出す)
	m, src = followupCollect(t, followupChecks(config.MarkNewSource), nil)
	if len(src.seen) != 0 || m[day+MetricFollowupLogins+"|user:80|198.51.100.30|"+u(2, 10, 3)] == 0 {
		t.Fatalf("表の無い回: %v", src.seen)
	}
	// 上限: 早いログインから残し、超えた数を残す
	c := followupChecks(config.MarkNewSource)
	c.LoginFollowup.MaxLoginsPerDay = 1
	m, _ = followupCollect(t, c, followupOrgs(t))
	if m[day+MetricFollowupLoginsDropped+"|"] != 1 || m[day+MetricFollowupLogins+"|user:80|198.51.100.30|"+u(2, 10, 3)] == 0 {
		t.Fatalf("上限: %v", m)
	}
}

// 部品の長さが 15 分でも 1 時間でも、ログインと操作の日の値は同じ (秒の時刻は部品の長さに依らない)。違うのは、行の幅 (最初と最後) が部品ごとに分かれる所だけ。
func TestEmitFollowupPartLength(t *testing.T) {
	m, _ := followupCollect(t, followupChecks(config.MarkNewSource), followupOrgs(t))
	c := followupChecks(config.MarkNewSource)
	sim := &cwlogstest.Sim{Events: followupEvents(swapOrder)}
	f := &cwlogstest.Fake{}
	f.On("as "+activityHits, sim.Response(nil))
	quarter := signalSource()
	quarter.Parts = "15m"
	col, err := New(quarter, c, f)
	if err != nil {
		t.Fatal(err)
	}
	col.Now = func() time.Time { return activityNow }
	col.Parts, col.LastSeen = &memParts{}, &memLastSeen{since: "2026-01-01", last: map[string]string{"user:80": "2026-09-01"}, prev: map[string]string{}}
	col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true})
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: activityNow.Add(-time.Hour), To: activityNow}, sink); err != nil {
		t.Fatal(err)
	}
	q := sink.metrics()
	for k, v := range m {
		if strings.Contains(k, "|"+MetricFollowupLogins+"|") || strings.Contains(k, "|"+MetricFollowupHeavy+"|") || strings.Contains(k, "|"+MetricFollowupLight+"|") {
			if q[k] != v {
				t.Errorf("15 分の部品で %s = %v, want %v", k, q[k], v)
			}
		}
	}
	if q["2026-10-21|"+MetricFollowupParts+"|"+strconv.FormatInt(day21(2, 0, 0).Unix(), 10)] != 15 {
		t.Fatalf("部品の長さ: %v", q)
	}
}

// A の行も signup_waf の行もログ由来 (ADR 0041)。任意の行から login_followup の日の値と、表に当てる行を作る。
// 守る規則:
//   - 日の値の key は決まった形だけ (利用者は <種類>:<ID>、時刻は 10 桁の秒、操作の名前は設定に書いた語)。値は有限で 0 以上 (前の活動の日の「分からない」だけ -1)
//   - 利用者と IP の両方を持つ key は、期限のある表に置く名前だけ (ADR 0131)
//   - 表に当てる行は、形の正しい利用者と会社の鍵だけで、IP そのものを持たない。最初の時刻は最後の時刻を超えない
//   - 端末の形は 16 桁の要約だけ (JA4 そのものを残さない)
func FuzzFollowupRows(f *testing.F) {
	f.Add("2026-10-21 02:00:00.000", "1792548603000", "1792548669000", "198.51.100.30", "3", "user", "80", "password", "user 80", "user", "80", "2", "DELETE /orders/:id", "t13d1516h2_aaaaaaaaaaaa_cccccccccccc")
	f.Add("2026-10-21 02:59:59.999", "x", "-1", "bad", "1e400", "user|x", "8 0", "reset", "user|80", "us er", "", "NaN", "GET /a|b", "x|y")
	f.Add("2026-10-21 02:00:00.000", "1792548603000", "1792548000000", "2001:db8::1", "1", "user", "80", "", "", "user", "198.51.100.30", "1", "POST /pay", "")
	f.Add("", "", "", "", "", "", "", "", "", "", "", "", "", "")
	second := `[0-9]{10}`
	user := `[a-z_]{1,32}:[A-Za-z0-9_-]{1,64}`
	keyRe := regexp.MustCompile(`^2026-10-21\|followup_(?:logins\|` + user + `\|[0-9a-f.:]+\|` + second + `|logins_dropped\||heavy\|` + user + `\|email_change\|` + second + `\|` + second +
		`|light\|` + user + `\|cancel\|` + second + `\|` + second + `|fails\|` + user + `\|` + second + `\|` + second + `|prev\|` + user + `|hours\||parts\|` + second + `|truncated\|` + second +
		`|waf_ja4\|[0-9a-f.:]+\|` + second + `\|[0-9a-f]{16}|waf_dropped\||waf_parts\|` + second + `|waf_cut\|` + second + `)$`)
	orgs := followupOrgs(f)
	f.Fuzz(func(t *testing.T, at, first, last, ip, n, akind, aid, via, fid, kind, id, after, ep, ja4 string) {
		c := followupChecks(config.LoginFollowupMarks...)
		c.LoginWAFRisk = loginRisk()
		c.SignupWAF = signupWAFChecks().SignupWAF
		col := contentionCollector(t, c)
		src := &memSources{}
		col.Sources, col.SourceOrgs = src, orgs
		parts := &memParts{}
		rows := []map[string]string{
			{"t": at, "a_t": first, "a_t2": last, "ip": ip, activityHits: n, "a_akind": akind, "a_aid": aid, "a_avia": via, "a_fid": fid},
			{"t": at, "a_t": first, "a_t2": last, "ip": ip, activityHits: n, "a_n_ok": n, "user_kind": kind, "user_id": id, AfterCol("email_change"): after, activityWriteKey: ep, activityTrunc: via},
			{"t": at, "a_t": last, "a_t2": first, "ip": ip, activityHits: after, "a_fid": fid, "user_kind": akind, "user_id": aid},
		}
		if err := parts.PutPart(t.Context(), "web", ActivityPartsQuery, day21(2, 0, 0), time.Hour, rows, 30); err != nil {
			t.Fatal(err)
		}
		spans, _ := parts.PartSpans(t.Context(), "web", ActivityPartsQuery, day21(0, 0, 0), day21(4, 0, 0))
		sink := &sinkRecorder{}
		if err := col.emitFollowup(t.Context(), day21(0, 0, 0), day21(4, 0, 0), spans, sink); err != nil {
			t.Fatal(err)
		}
		waf := []map[string]string{{"t": at, "ip": ip, "ja4": ja4, "action": via, "method": "POST", "cp": "0", "tp": "0", "n": n, loginPostColumn: after}, lwRow(at, ip, "POST", "ALLOW", loginPostColumn, "", 1)}
		waf[1]["ja4"] = ja4
		for day, m := range followupWAFDays(waf) {
			for k, v := range m {
				if err := sink.Emit(t.Context(), record.Metric{Date: day, Metric: MetricWAFFollowupJA4, Key: k, Value: v}); err != nil {
					t.Fatal(err)
				}
			}
		}
		for _, r := range sink.recs {
			m := r.(record.Metric)
			k := m.Date + "|" + m.Metric + "|" + m.Key
			if !keyRe.MatchString(k) || !(m.Value >= 0 || m.Metric == MetricFollowupPrev && m.Value == -1) || m.Value > 1e13 || ja4 != "" && len(ja4) > 16 && strings.Contains(k, ja4) {
				t.Fatalf("%q = %v", k, m.Value)
			}
			if err := checkUserIPKey(r); err != nil {
				t.Fatal(err)
			}
		}
		for _, seen := range src.seen {
			for _, s := range seen {
				if !store.ValidUserSource(s.User, s.Org, "") || s.First > s.Last || s.First <= 0 || ip != "" && len(ip) > 6 && strings.Contains(s.Org, ip) {
					t.Fatalf("表に当てる行: %+v", s)
				}
			}
		}
	})
}

// 1 つの要求の行の順が入れ替わったログでも、日の値と表に当てる行は同じ (Issue の受け入れの条件 e)。行は request_id で結ぶので、順に依らない。
func TestEmitFollowupLineOrder(t *testing.T) {
	want, wantSrc := followupCollect(t, followupChecks(config.MarkNewSource), followupOrgs(t))
	swapOrder = true
	defer func() { swapOrder = false }()
	got, gotSrc := followupCollect(t, followupChecks(config.MarkNewSource), followupOrgs(t))
	n := 0
	for k, v := range want {
		if strings.Contains(k, "|followup_") {
			n++
			if got[k] != v {
				t.Errorf("%s = %v, want %v", k, got[k], v)
			}
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok && strings.Contains(k, "|followup_") {
			t.Errorf("増えた: %s", k)
		}
	}
	if n < 8 || fmt.Sprint(gotSrc.seen) != fmt.Sprint(wantSrc.seen) {
		t.Fatalf("%d 個。表: %v\nwant %v", n, gotSrc.seen, wantSrc.seen)
	}
}

type memSignups struct{ calls []string }

func (m *memSignups) TouchSignups(_ context.Context, _, date string, created, lookup []string, keep string) (map[string]string, string, error) {
	m.calls = append(m.calls, fmt.Sprintf("%s|%s|%s", date, strings.Join(created, ","), keep))
	return map[string]string{"user:81": "2026-10-02"}, "2026-10-01", nil
}

// 記録の無い利用者 (#406): 登録の日が残っていれば、それを前の活動の日と読む。書き添える前に読んだ部品は「分からない」。
// dormant を書かない・登録の行を読まない設定では、何も足さない。
func TestEmitFollowupSignupDate(t *testing.T) {
	day := time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC)
	row := func(kv ...string) map[string]string {
		r := map[string]string{"t": "2026-10-21 02:00:00.000", "ip": "198.51.100.30", activityHits: "1"}
		for i := 0; i < len(kv); i += 2 {
			r[kv[i]] = kv[i+1]
		}
		return r
	}
	rowsFor := func() []map[string]string {
		var out []map[string]string
		for _, id := range []string{"80", "81", "82"} {
			out = append(out, row("a_akind", "user", "a_aid", id, "a_avia", "password"), row("user_kind", "user", "user_id", id))
		}
		return append(out, row("a_skind", "user", "a_sid", "90"))
	}
	run := func(edit func(*config.Checks), marks ...string) (map[string]float64, []string) {
		t.Helper()
		c := followupChecks(marks...)
		if edit != nil {
			edit(&c)
		}
		col, err := New(signalSource(), c, &cwlogstest.Fake{})
		if err != nil {
			t.Fatal(err)
		}
		signups := &memSignups{}
		col.LastSeen = &memLastSeen{since: "2026-01-01", last: map[string]string{"user:80": "2026-09-01"}, prev: map[string]string{}}
		col.Signups = signups
		old := []map[string]string{row("a_akind", "user", "a_aid", "83"), row("user_kind", "user", "user_id", "83", activityPrev, "", activitySince, "2026-01-01")}
		rows := rowsFor()
		if err := col.annotateActivity(t.Context(), day.Add(2*time.Hour), rows, false); err != nil {
			t.Fatal(err)
		}
		sink := &sinkRecorder{}
		if err := col.emitFollowup(t.Context(), day, day.AddDate(0, 0, 1), []store.PartSpan{{Start: day.Add(time.Hour), Length: time.Hour, Rows: old}, {Start: day.Add(2 * time.Hour), Length: time.Hour, Rows: rows}}, sink); err != nil {
			t.Fatal(err)
		}
		got := map[string]float64{}
		for k, v := range sink.metrics() {
			k = strings.TrimPrefix(k, "2026-10-21|")
			if strings.HasPrefix(k, MetricFollowupPrev) || strings.Contains(k, "_since|") {
				got[k] = v
			}
		}
		return got, signups.calls
	}
	unix := func(m time.Month, d int) float64 { return float64(time.Date(2026, m, d, 0, 0, 0, 0, time.UTC).Unix()) }
	want := map[string]float64{"followup_prev|user:80": unix(9, 1), "followup_prev|user:81": unix(10, 2), "followup_prev|user:82": 0, "followup_prev|user:83": -1,
		"followup_record_since|": unix(1, 1), "followup_signup_since|": unix(10, 1)}
	got, calls := run(nil, config.MarkDormant)
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("%v\nwant %v", got, want)
	}
	// 残すのは dormant_days (30) と 7 日
	if fmt.Sprint(calls) != "[2026-10-21|user:90|2026-09-14]" {
		t.Errorf("登録の残し方: %v", calls)
	}
	plain := map[string]float64{"followup_prev|user:80": unix(9, 1), "followup_prev|user:81": 0, "followup_prev|user:82": 0, "followup_prev|user:83": 0}
	for name, r := range map[string]func() (map[string]float64, []string){
		"dormant を書かない": func() (map[string]float64, []string) { return run(nil, config.MarkNewSource) },
		"登録の行を読まないソース": func() (map[string]float64, []string) {
			return run(func(c *config.Checks) { c.SignupBurst.Sources = nil }, config.MarkDormant)
		},
	} {
		if got, calls := r(); fmt.Sprint(got) != fmt.Sprint(plain) || len(calls) != 0 {
			t.Errorf("%s: %v %v", name, got, calls)
		}
	}
}

// 再設定の成功 (login_followup.reset。ADR 0172): ログインとは別の日の値に置き、ほかの日の値は 1 つも変えない。再設定の要求そのものが当たった操作を、別に残す。
func TestEmitFollowupResets(t *testing.T) {
	day := time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC)
	email := AfterCol("email_change")
	row := func(sec int, kv ...string) map[string]string {
		ms := strconv.FormatInt(day.Add(2*time.Hour+time.Duration(sec)*time.Second).UnixMilli(), 10)
		r := map[string]string{"t": "2026-10-21 02:00:00.000", "a_t": ms, "a_t2": ms, "ip": "198.51.100.30", activityHits: "1"}
		for i := 0; i < len(kv); i += 2 {
			r[kv[i]] = kv[i+1]
		}
		return r
	}
	rows := []map[string]string{
		row(10, "a_akind", "user", "a_aid", "80", "a_avia", "password"),
		row(20, "a_akind", "user", "a_aid", "81", "a_avia", "reset", "user_kind", "user", "user_id", "81", "a_n_ok", "1", email, "1"),
		row(30, "a_akind", "user", "a_aid", "82", "a_avia", "reset"),
		row(40, "user_kind", "user", "user_id", "81", "a_n_ok", "1", email, "1"),
		row(50, "user_kind", "user", "user_id", "80", "a_n_ok", "1", email, "1"),
	}
	run := func(reset bool) map[string]float64 {
		t.Helper()
		c := followupChecks(config.MarkNewSource)
		c.LoginFollowup.Reset, c.LoginFollowup.MaxLoginsPerDay = reset, 1
		col, err := New(signalSource(), c, &cwlogstest.Fake{})
		if err != nil {
			t.Fatal(err)
		}
		sink := &sinkRecorder{}
		if err := col.emitFollowup(t.Context(), day, day.AddDate(0, 0, 1), []store.PartSpan{{Start: day.Add(2 * time.Hour), Length: time.Hour, Rows: rows}}, sink); err != nil {
			t.Fatal(err)
		}
		return sink.metrics()
	}
	with, without := run(true), run(false)
	at := func(s int) string {
		return strconv.FormatInt(day.Add(2*time.Hour+time.Duration(s)*time.Second).Unix(), 10)
	}
	added := map[string]float64{}
	for k, v := range with {
		if w, ok := without[k]; !ok {
			added[strings.TrimPrefix(k, "2026-10-21|")] = v
		} else if w != v {
			t.Errorf("%s が変わった: %v → %v", k, w, v)
		}
	}
	// ログインの側の上限 (1) は、再設定に使われない
	if _, ok := with["2026-10-21|followup_logins|user:80|198.51.100.30|"+at(10)]; !ok || with["2026-10-21|followup_logins_dropped|"] != 0 {
		t.Errorf("再設定がログインを押し出した: %v", with)
	}
	resetSec, _ := strconv.ParseFloat(at(20), 64)
	want := map[string]float64{"followup_resets|user:81|198.51.100.30|" + at(20): resetSec, "followup_resets_dropped|": 1,
		"followup_reset_self|user:81|email_change|" + at(20) + "|" + at(20): 1, "followup_prev|user:81": -1,
		"followup_heavy|user:81|email_change|" + at(20) + "|" + at(20): 1, "followup_heavy|user:81|email_change|" + at(40) + "|" + at(40): 1}
	if fmt.Sprint(added) != fmt.Sprint(want) {
		t.Errorf("足した日の値\n%v\nwant\n%v", added, want)
	}
}
