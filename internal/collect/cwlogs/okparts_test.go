package cwlogs

import (
	"context"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// 部品ごとのログイン・登録の成功の数 (login_signup_stop の段 1。ADR 0148)。値はすべて架空。実 AWS には接続しない (cwlogstest.Sim)。

// okSplit は日の値を、ADR 0148 の 2 つ ("<日>|<名前>|<key>") とほかに分ける。
func okSplit(m map[string]float64) (ok, rest map[string]float64) {
	ok, rest = map[string]float64{}, map[string]float64{}
	for k, v := range m {
		switch strings.SplitN(k, "|", 3)[1] {
		case MetricLoginOKPart, MetricSignupOKPart:
			ok[k] = v
		default:
			rest[k] = v
		}
	}
	return ok, rest
}

func okEvents() []cwlogstest.Event {
	var ev []cwlogstest.Event
	n := 0
	add := func(at time.Time, ip string, extra ...string) {
		n++
		ev = append(ev, userReq(at, rid(n), "POST", "/login", ip, 302, extra...)...)
	}
	login := func(id int, via string) string {
		if via != "" {
			via = " via=" + via
		}
		return fmt.Sprintf("auth result=success kind=user id=%d%s", id, via)
	}
	// 02 時: 同じ利用者が同じ送り元からくり返しても 1。送り元が違えば別に数える
	add(day21(2, 1, 0), "198.51.100.30", login(70, "password"))
	add(day21(2, 2, 0), "198.51.100.30", login(70, "password"))
	add(day21(2, 20, 0), "198.51.100.31", login(70, "password"))
	add(day21(2, 21, 0), "198.51.100.32", login(71, "google"))
	add(day21(2, 40, 0), "198.51.100.32", login(71, "password")) // 同じ組の別の手段: 全体では 1
	add(day21(2, 41, 0), "198.51.100.33", login(72, ""))         // 手段の無い成功
	// 数えない: 再設定・代わりの操作・失敗
	add(day21(2, 42, 0), "198.51.100.34", login(73, "reset"))
	add(day21(2, 43, 0), "198.51.100.34", login(74, "password")+" by=staff:5")
	add(day21(2, 44, 0), "198.51.100.34", "auth result=failure kind=user id=75 via=password")
	// 04 時: 登録 (61 は 2 回)
	add(day21(4, 0, 0), "203.0.113.7", "signup result=success kind=user id=60 via=form")
	add(day21(4, 1, 0), "203.0.113.7", "signup result=success kind=user id=61 via=form")
	add(day21(4, 2, 0), "203.0.113.7", "signup result=success kind=user id=61 via=form")
	add(day21(4, 20, 0), "203.0.113.8", "signup result=success kind=user id=62")
	for i := range 3 {
		add(day21(4, 30+i, 0), "192.0.2.10", "actor kind=user id=42")
	}
	// 行の順が入れ替わる要求: auth と actor の行が、要求の最初の行より前に来る。05 時と 06 時の境目をまたぐ
	n++
	at := day21(6, 0, 0)
	ev = append(ev, railsLine(at.Add(-4*time.Millisecond), "", rid(n), "actor kind=user id=77"), railsLine(at.Add(-3*time.Millisecond), "", rid(n), login(77, "password")))
	ev = append(ev, railsReq(at.Add(time.Millisecond), "", rid(n), "POST", "/login", "198.51.100.40", 302)...)
	return ev
}

func okChecks(on bool) config.Checks {
	c := activityChecks()
	if on {
		c.LoginSignupStop = config.LoginSignupStop{LoginSources: []string{"web"}, SignupSources: []string{"web"}}
	}
	return c
}

func okCollector(t *testing.T, parts *memParts, on bool, length string, at time.Time) (*Collector, *cwlogstest.Fake) {
	t.Helper()
	f := &cwlogstest.Fake{}
	f.On("as "+activityHits, (&cwlogstest.Sim{Events: okEvents()}).Response(nil))
	col, err := New(signalSource(), okChecks(on), f)
	if err != nil {
		t.Fatal(err)
	}
	setParts(col, length)
	col.Sleep = func(context.Context, time.Duration) error { return nil }
	col.Now = func() time.Time { return at }
	col.Parts = parts
	col.LastSeen = &memLastSeen{since: "2026-06-01"}
	col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true, record.KindHTTPSignup: true})
	return col, f
}

// okCollect は、時刻 ats の順に同じ部品の置き場で回した後の日の値 (後の値が前の値を置き換える。ストアと同じ) と、流したクエリ。
func okCollect(t *testing.T, on bool, length string, ats ...time.Time) (map[string]float64, []string) {
	t.Helper()
	parts, all := &memParts{}, map[string]float64{}
	var queries []string
	for _, at := range ats {
		col, f := okCollector(t, parts, on, length, at)
		sink := &sinkRecorder{}
		if err := col.Collect(t.Context(), collect.Window{From: at.Add(-time.Hour), To: at}, sink); err != nil {
			t.Fatal(err)
		}
		maps.Copy(all, sink.metrics())
		for _, in := range f.Started {
			queries = append(queries, fmt.Sprintf("%d-%d\n%s", *in.StartTime, *in.EndTime, *in.QueryString))
		}
	}
	return all, queries
}

func TestOKPartsFromActivity(t *testing.T) {
	all, _ := okCollect(t, true, "", activityNow)
	got, _ := okSplit(all)
	const d = "2026-10-21|"
	want := map[string]float64{
		d + MetricLoginOKPart + "|*|02:00|60":        4, // (70, .30) (70, .31) (71, .32) (72, .33)
		d + MetricLoginOKPart + "|password|02:00|60": 3,
		d + MetricLoginOKPart + "|google|02:00|60":   1,
		d + MetricLoginOKPart + "|-|02:00|60":        1,
		// 境目をまたぐ要求は、最初の行のある部品に 1 度だけ
		d + MetricLoginOKPart + "|*|05:00|60":        1,
		d + MetricLoginOKPart + "|password|05:00|60": 1,
		d + MetricSignupOKPart + "|*|04:00|60":       3,
		d + MetricSignupOKPart + "|form|04:00|60":    2,
		d + MetricSignupOKPart + "|-|04:00|60":       1,
	}
	// 読んで 0 の部品も、全体の行を 0 で残す。まだ読んでいない 09 時は無い
	for h := range 9 {
		for _, m := range []string{MetricLoginOKPart, MetricSignupOKPart} {
			k := fmt.Sprintf("%s%s|*|%02d:00|60", d, m, h)
			if _, ok := want[k]; !ok {
				want[k] = 0
			}
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got\n%s\nwant\n%s", dump(got), dump(want))
	}
}

// 設定に書かなければ何も増えない。書いても、クエリの文・本数・範囲と、ほかの日の値は変わらない。
func TestOKPartsChangeNothingElse(t *testing.T) {
	off, qOff := okCollect(t, false, "", activityNow)
	on, qOn := okCollect(t, true, "", activityNow)
	if ok, _ := okSplit(off); len(ok) != 0 {
		t.Fatalf("書いていないのに残した: %v", ok)
	}
	if !slices.Equal(qOff, qOn) || len(qOn) == 0 {
		t.Fatalf("クエリが変わった: %d 本 → %d 本", len(qOff), len(qOn))
	}
	if _, rest := okSplit(on); !reflect.DeepEqual(rest, off) || len(off) == 0 {
		t.Fatalf("ほかの日の値が変わった:\n%s\n→\n%s", dump(off), dump(rest))
	}
}

// 同じログなら、回す間隔を変えても (毎時・まとめて・同じ時を 2 度) 同じ値になる。
func TestOKPartsIndependentOfInterval(t *testing.T) {
	for _, length := range []string{"", config.PartsQuarter} {
		want, _ := okSplit(first(okCollect(t, true, length, activityNow)))
		var hourly []time.Time
		for h := 1; h <= 9; h++ {
			hourly = append(hourly, day21(h, 3, 0))
		}
		for name, ats := range map[string][]time.Time{
			"毎時":       hourly,
			"数時間まとめて":  {day21(3, 3, 0), day21(3, 40, 0), activityNow},
			"同じ時を 2 度": {day21(5, 3, 0), day21(5, 3, 0), activityNow, activityNow},
		} {
			got, _ := okSplit(first(okCollect(t, true, length, ats...)))
			if !reflect.DeepEqual(got, want) || len(got) == 0 {
				t.Errorf("parts %q %s: got\n%s\nwant\n%s", length, name, dump(got), dump(want))
			}
		}
	}
}

func first(m map[string]float64, _ []string) map[string]float64 { return m }

// 15 分の部品でも定義は同じ (部品の中の異なる組の数) で、刻みだけが細かくなる。
func TestOKPartsQuarter(t *testing.T) {
	got, _ := okSplit(first(okCollect(t, true, config.PartsQuarter, activityNow)))
	const d = "2026-10-21|"
	for k, want := range map[string]float64{
		MetricLoginOKPart + "|*|02:00|15":        1,
		MetricLoginOKPart + "|*|02:15|15":        2,
		MetricLoginOKPart + "|*|02:30|15":        2,
		MetricLoginOKPart + "|*|02:45|15":        0,
		MetricLoginOKPart + "|password|02:30|15": 1,
		MetricLoginOKPart + "|*|05:45|15":        1,
		MetricLoginOKPart + "|*|06:00|15":        0,
		MetricSignupOKPart + "|*|04:00|15":       2,
		MetricSignupOKPart + "|*|04:15|15":       1,
	} {
		if v, ok := got[d+k]; !ok || v != want {
			t.Errorf("%s = %v (ok %v), want %v", k, v, ok, want)
		}
	}
	for k := range got {
		if strings.HasSuffix(k, "|60") {
			t.Errorf("15 分の部品に 1 時間の key: %s", k)
		}
	}
}

// key に利用者の番号と IP を残さない。
func TestOKPartsKeepNoIDs(t *testing.T) {
	got, _ := okSplit(first(okCollect(t, true, "", activityNow)))
	for k := range got {
		if key := strings.SplitN(k, "|", 3)[2]; !okKey.MatchString(key) {
			t.Errorf("key の形: %s", key)
		}
	}
}

var okKey = regexp.MustCompile(`^(?:[*!-]|[a-z_]{1,32})\|(?:[01]\d|2[0-3]):(?:00\|60|(?:00|15|30|45)\|15)$`)

// 行の上限で切れた部品: ログイン・登録の行が落ちえたときだけ印 (!) を付け、数は下限として残す。
// A はこれらの行を先に並べるので、ふつうの利用者の行が残っていれば、落ちたのはふつうの行だけ。
func TestOKPartsTruncated(t *testing.T) {
	auth := func(id string) map[string]string {
		return cwlogstest.Rows("t", "2026-10-21 02:00:00.000", "ip", "198.51.100.30", activityHits, "1", "a_mark", "1", "a_akind", "user", "a_aid", id, "a_avia", "password", activityTrunc, "1")
	}
	plain := cwlogstest.Rows("t", "2026-10-21 02:00:00.000", "ip", "192.0.2.10", activityHits, "5", "user_kind", "user", "user_id", "42", activityTrunc, "1")
	at := func(rows ...map[string]string) []store.PartSpan {
		return []store.PartSpan{{Start: day21(2, 0, 0), Length: time.Hour, Rows: rows}}
	}
	for _, tc := range []struct {
		name  string
		spans []store.PartSpan
		login map[string]float64
	}{
		{"ログインの行だけが残った", at(auth("70"), auth("71")), map[string]float64{"*|02:00|60": 2, "password|02:00|60": 2, "!|02:00|60": 1}},
		{"ふつうの行も残った", at(auth("70"), plain), map[string]float64{"*|02:00|60": 1, "password|02:00|60": 1}},
		{"切れていない 0 行", at(), map[string]float64{"*|02:00|60": 0}},
	} {
		got := activityOKParts(tc.spans)
		if !reflect.DeepEqual(got.login["2026-10-21"], tc.login) {
			t.Errorf("%s: login %v", tc.name, got.login)
		}
	}
}

// 切れた印・全体・手段なしの key は、手段の名前になりえない (ログに via=! などと書かれても、手段の無い成功に数える)。
func TestOKPartsReservedKeys(t *testing.T) {
	for _, v := range []string{okAll, okNoVia, okCut} {
		if validAuthVia(v) || validSignupVia(v) {
			t.Errorf("%q が手段の名前の形に合う", v)
		}
		r := cwlogstest.Rows("t", "2026-10-21 02:00:00.000", "ip", "198.51.100.30", activityHits, "1", "a_akind", "user", "a_aid", "70", "a_avia", v, "a_skind", "user", "a_sid", "80", "signup_via", v)
		got := activityOKParts([]store.PartSpan{{Start: day21(2, 0, 0), Length: time.Hour, Rows: []map[string]string{r}}})
		want := map[string]float64{"*|02:00|60": 1, "-|02:00|60": 1}
		if !reflect.DeepEqual(got.login["2026-10-21"], want) || !reflect.DeepEqual(got.signup["2026-10-21"], want) {
			t.Errorf("via=%s: %+v", v, got)
		}
	}
}

// 読む側: 印の行は Cut にだけ入り、全体にも手段ごとの数にも足さない。全体の行の無い部品は「読んでいない」。
func TestReadOKParts(t *testing.T) {
	m := func(key string, v float64) record.Metric {
		return record.Metric{Date: "2026-10-21", Source: "web", Metric: MetricLoginOKPart, Key: key, Value: v}
	}
	got := ReadOKParts([]record.Metric{m("*|03:00|60", 0), m("!|02:00|60", 1), m("password|02:00|60", 3), m("*|02:00|60", 4), m("-|02:00|60", 1),
		m("!|05:00|60", 1), m("*|04:15|15", 2), m("*|04:15|60", 9), m("*|25:00|60", 9), m("*|06:00|30", 9), m("x", 9)})
	want := []OKPart{
		{Start: day21(2, 0, 0), Length: time.Hour, Total: 4, Via: map[string]float64{"password": 3, "-": 1}, Cut: true},
		{Start: day21(3, 0, 0), Length: time.Hour, Via: map[string]float64{}},
		{Start: day21(4, 15, 0), Length: 15 * time.Minute, Total: 2, Via: map[string]float64{}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
}

// 切れた印を省けるのは、A がログイン・登録の成功の行を、ほかの行より先に並べるから。並べ方が変わったら、ここで落ちる。
func TestActivityQueryPutsSuccessFirst(t *testing.T) {
	ev := okEvents()
	// 件数の多いふつうの利用者と、件数の多いログインの失敗・番号の無い書き込み (件数で並べたら先に来る)
	for i := range 30 {
		ev = append(ev, userReq(day21(2, 30, i), rid(500+i), "GET", "/items", "192.0.2.50", 200, "actor kind=user id=90")...)
		ev = append(ev, userReq(day21(2, 31, i), rid(600+i), "POST", "/login", "192.0.2.51", 200, "auth result=failure kind=user id=91 via=password")...)
		ev = append(ev, userReq(day21(2, 32, i), rid(700+i), "POST", "/items", "192.0.2.52", 200)...)
		ev = append(ev, userReq(day21(4, 30, i), rid(800+i), "GET", "/items", "192.0.2.50", 200, "actor kind=user id=90")...)
	}
	anon := writeChecks()
	anon.WriteRepeat.Subjects = []string{"user", "ip"}
	for name, c := range map[string]config.Checks{"ふつう": activityChecks(), "取り合い": contentionChecks(), "書き込みの口": writeChecks(), "番号の無い書き込み": anon} {
		src := signalSource()
		col, err := New(src, c, &cwlogstest.Fake{})
		if err != nil {
			t.Fatal(err)
		}
		q, err := col.activityQuery()
		if err != nil {
			t.Fatal(err)
		}
		if name == "取り合い" && !col.contention() || name == "番号の無い書き込み" && !col.anonCovered() {
			t.Fatalf("%s: 見たい形になっていない", name)
		}
		for _, h := range []int{2, 4} {
			var pred func(map[string]string) bool
			if col.anonCovered() {
				pred = func(map[string]string) bool { return true }
			}
			rows := (&cwlogstest.Sim{Events: ev}).Rows(q.Query, day21(h, 0, 0), day21(h+1, 0, 0), pred)
			success, plain := 0, 0
			for _, r := range rows {
				if r["a_aid"] == "" && r["a_sid"] == "" {
					if !(num(r["a_mark"]) >= 1) {
						plain++
					}
					continue
				}
				success++
				if !(num(r["a_mark"]) >= 1) || plain > 0 {
					t.Errorf("%s %02d 時: 成功の行に印が無いか、印の無い行の後に並んだ: %v", name, h, r)
				}
			}
			if success == 0 || plain == 0 {
				t.Errorf("%s %02d 時: 比べる行が無い (成功 %d、ほか %d)", name, h, success, plain)
			}
		}
	}
}

// B も、登録の成功の行を束の拒否 (と 5xx) の行より先に並べる。
func TestBQueryPutsSignupFirst(t *testing.T) {
	both := deniedChecks(true)
	withErrors := deniedChecks(true)
	withErrors.EndpointErrorSpike = config.EndpointErrorSpike{ErrorStatuses: []int{500, 503}}
	for name, c := range map[string]config.Checks{"拒否": both, "拒否と 5xx": withErrors} {
		p, err := ProfileFor(nginxSource())
		if err != nil {
			t.Fatal(err)
		}
		q, err := BQuery(p, "web", c)
		if err != nil {
			t.Fatal(err)
		}
		ev := append(deniedEvents(), nginxEv(day21(10, 30, 0), "203.0.113.99", "POST", "/users/sign_in", 401, "Browser/1", 500))
		pred := deniedPred(c, "status")
		if name != "拒否" {
			if !c.CountsErrors("web") {
				t.Fatal("5xx を数える形になっていない")
			}
			ev = append(ev, nginxEv(day21(10, 31, 0), "203.0.113.98", "POST", "/users/sign_in", 503, "Browser/1", 500))
			pred = func(r map[string]string) bool { return deniedPred(c, "status")(r) || r["status"] == "503" }
		}
		signup, other := 0, 0
		for _, r := range (&cwlogstest.Sim{Events: ev}).Rows(q.Query, day21(10, 0, 0), day21(11, 0, 0), pred) {
			if !isSignupRow(r) {
				other++
				continue
			}
			if signup++; other > 0 {
				t.Errorf("%s: 登録の行が後に並んだ: %v", name, r)
			}
		}
		if signup == 0 || other == 0 {
			t.Errorf("%s: 比べる行が無い (登録 %d、ほか %d)", name, signup, other)
		}
	}
}

// 送り元が読めない成功も数える (IP の取り出し方が変わっただけで 0 にしない)。
func TestOKPartsWithoutIP(t *testing.T) {
	r := cwlogstest.Rows("t", "2026-10-21 02:00:00.000", "ip", "broken", activityHits, "1", "a_akind", "user", "a_aid", "70", "a_skind", "user", "a_sid", "80")
	got := activityOKParts([]store.PartSpan{{Start: day21(2, 0, 0), Length: time.Hour, Rows: []map[string]string{r}}})
	if got.login["2026-10-21"]["*|02:00|60"] != 1 || got.signup["2026-10-21"]["*|02:00|60"] != 1 {
		t.Fatalf("%+v", got)
	}
}

// 登録をパスで数えるソース (クエリ B) は、成功の要求の数。手段は分からないので全体の行だけ。
func TestOKPartsFromSignupPaths(t *testing.T) {
	run := func(on bool, ats ...time.Time) (map[string]float64, []string) {
		parts, all := &memParts{}, map[string]float64{}
		var queries []string
		for _, at := range ats {
			col, f := signupCollector(t, &cwlogstest.Sim{Events: signupEvents()}, parts, at)
			if on {
				col.checks.LoginSignupStop.SignupSources = []string{"web"}
			}
			sink := &sinkRecorder{}
			if err := col.Collect(t.Context(), collect.Window{From: at.Add(-time.Hour), To: at}, sink); err != nil {
				t.Fatal(err)
			}
			maps.Copy(all, sink.metrics())
			queries = append(queries, f.Queries()...)
		}
		return all, queries
	}
	on, qOn := run(true, signupNow)
	off, qOff := run(false, signupNow)
	got, rest := okSplit(on)
	if !reflect.DeepEqual(rest, off) || !slices.Equal(qOn, qOff) {
		t.Fatal("ほかの日の値かクエリが変わった")
	}
	want := map[string]float64{}
	for h := range 8 {
		want[fmt.Sprintf("2026-10-21|%s|*|%02d:00|60", MetricSignupOKPart, h)] = 0
	}
	want["2026-10-21|"+MetricSignupOKPart+"|*|02:00|60"] = 5
	want["2026-10-21|"+MetricSignupOKPart+"|*|03:00|60"] = 1
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got\n%s\nwant\n%s", dump(got), dump(want))
	}
	if again, _ := okSplit(first(run(true, day21(3, 30, 0), day21(4, 30, 0), signupNow, signupNow))); !reflect.DeepEqual(again, want) {
		t.Fatalf("間隔を変えると変わった:\n%s", dump(again))
	}
}

// B の部品が上限で切れたときも印が残る (後の run で、部品の行から作り直しても)。束の拒否の行が残っていれば、登録の行は落ちていない。
func TestOKPartsSignupPathsTruncated(t *testing.T) {
	f := &cwlogstest.Fake{}
	f.On("as "+signupHits, cwlogstest.Response{RowsFor: func(in *cwl.StartQueryInput) []map[string]string {
		if start := time.Unix(*in.StartTime, 0).UTC(); start.Hour() != 2 {
			return nil
		}
		rows := make([]map[string]string, MaxRows)
		for i := range rows {
			rows[i] = signupRow("2026-10-21 02:00:00.000", "203.0.113."+strconv.Itoa(i%250), 1)
		}
		rows[0]["t"] = "2026-10-21 03:00:10.000" // 余白の行は捨てるので、残る行の数は上限より少ない
		return rows
	}})
	c := signupChecks()
	c.LoginSignupStop.SignupSources = []string{"web"}
	col, err := New(nginxSource(), c, f)
	if err != nil {
		t.Fatal(err)
	}
	col.Sleep = func(context.Context, time.Duration) error { return nil }
	col.Parts = &memParts{}
	col.Select(map[record.Kind]bool{record.KindHTTPSignup: true})
	for _, at := range []time.Time{day21(3, 30, 0), day21(4, 30, 0)} {
		col.Now = func() time.Time { return at }
		sink := &sinkRecorder{}
		if err := col.Collect(t.Context(), collect.Window{From: at.Add(-time.Hour), To: at}, sink); err != nil {
			t.Fatal(err)
		}
		m := sink.metrics()
		if m["2026-10-21|"+MetricSignupOKPart+"|!|02:00|60"] != 1 || m["2026-10-21|"+MetricSignupOKPart+"|*|02:00|60"] != MaxRows-1 {
			t.Fatalf("%s: %v", at, m)
		}
	}
	denied := map[string]string{"t": "2026-10-21 02:00:00.000", "ip": "192.0.2.1", "status": "401", "ed0": "/", signupHits: "9", deniedTrunc: "1"}
	signup := signupRow("2026-10-21 02:00:00.000", "203.0.113.7", 2)
	signup[signupMark], signup[deniedTrunc] = "2", "1"
	got, _ := signupPathOKParts([]store.PartSpan{{Start: day21(2, 0, 0), Length: time.Hour, Rows: []map[string]string{signup, denied}}})
	if want := map[string]float64{"*|02:00|60": 2}; !reflect.DeepEqual(got["2026-10-21"], want) {
		t.Fatalf("%v", got)
	}
}

// FuzzOKParts は部品の行 (信用しない入力) から作る値の規則: key は決めた形だけで、利用者の番号も IP も任意の文字列も入らない。
// 全体の行がいつもあり、手段ごとの数は 1 以上で全体を超えず、手段の数には上限がある。
func FuzzOKParts(f *testing.F) {
	f.Add("198.51.100.30", "user", "70", "password", "80", "form", "3", "1")
	f.Add("x|y", "us|er", "*", "!", "-", "*|02:00|60", "NaN", "")
	f.Fuzz(func(t *testing.T, ip, kind, id, via, sid, svia, n, trunc string) {
		var rows []map[string]string
		for i := range maxUserKeys + 5 {
			v := via
			if i > 0 {
				v = "via_" + strings.Repeat("a", i%25) + strings.Repeat("b", i/25)
			}
			rows = append(rows, map[string]string{"t": "2026-10-21 02:00:00.000", "ip": ip, "user_kind": kind, "user_id": id, "a_akind": kind, "a_aid": id, "a_avia": v,
				"a_skind": kind, "a_sid": sid, "signup_via": svia, activityHits: n, activityTrunc: trunc, signupHits: n})
		}
		spans := []store.PartSpan{{Start: day21(2, 0, 0), Length: time.Hour, Rows: rows}, {Start: day21(3, 15, 0), Length: 15 * time.Minute}}
		a := activityOKParts(spans)
		byPath, spread := signupPathOKParts(spans)
		for _, m := range []dayCounts{a.spread, spread} {
			if x := ReadOKSpread(okMetrics(m)); len(m["2026-10-21"]) != 4 || len(x) != 2 {
				t.Fatalf("散り具合: %v %v", m, x)
			}
			for id, x := range ReadOKSpread(okMetrics(m)) {
				if x.Sources > 1 || x.Top < x.Sources || id.Length == store.PartQuarter && x.Sources != 0 {
					t.Fatalf("送り元は 1 つまで: %v %+v", id, x)
				}
			}
		}
		for _, m := range []dayCounts{a.login, a.signup, byPath} {
			day := m["2026-10-21"]
			if len(m) != 1 || len(day) > 2*(maxUserKeys+4) {
				t.Fatalf("日か key の数: %v", m)
			}
			all, ok := day["*|02:00|60"]
			if z, ok2 := day["*|03:15|15"]; !ok || !ok2 || z != 0 {
				t.Fatalf("全体の行が無い: %v", day)
			}
			for k, v := range day {
				if !okKey.MatchString(k) || !(v >= 0) || v > float64(len(rows))*maxRequestCount {
					t.Fatalf("%q = %v", k, v)
				}
				if strings.HasSuffix(k, "|02:00|60") && k[0] != '*' && k[0] != '!' && !strings.HasPrefix(k, otherKey+"|") && (v < 1 || v > all) {
					t.Fatalf("手段の数 %q = %v (全体 %v)", k, v, all)
				}
			}
		}
	})
}

func okMetrics(m dayCounts) (out []record.Metric) {
	for day, ks := range m {
		for k, v := range ks {
			out = append(out, record.Metric{Date: day, Key: k, Value: v})
		}
	}
	return out
}

// signup_burst.total_surge を書いたソースだけ、部品ごとの送り元の散り具合を数だけ残す (ADR 0176)。クエリは変わらない。
func TestSignupOKSpread(t *testing.T) {
	run := func(total bool) (map[string]float64, []string) {
		f := &cwlogstest.Fake{}
		f.On("as "+activityHits, (&cwlogstest.Sim{Events: okEvents()}).Response(nil))
		c := okChecks(true)
		c.SignupBurst.Sources = []string{"web"}
		if total {
			c.SignupBurst.TotalSources = []string{"web"}
		}
		col, err := New(signalSource(), c, f)
		if err != nil {
			t.Fatal(err)
		}
		col.Sleep = func(context.Context, time.Duration) error { return nil }
		col.Now = func() time.Time { return activityNow }
		col.Parts, col.LastSeen = &memParts{}, &memLastSeen{since: "2026-06-01"}
		col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true, record.KindHTTPSignup: true})
		sink := &sinkRecorder{}
		if err := col.Collect(t.Context(), collect.Window{From: activityNow.Add(-time.Hour), To: activityNow}, sink); err != nil {
			t.Fatal(err)
		}
		var qs []string
		for _, in := range f.Started {
			qs = append(qs, *in.QueryString)
		}
		return sink.metrics(), qs
	}
	off, q1 := run(false)
	on, q2 := run(true)
	if !slices.Equal(q1, q2) {
		t.Error("クエリが変わった")
	}
	const d = "2026-10-21|" + MetricSignupOKSpread + "|"
	for k, want := range map[string]float64{d + "ips|04:00|60": 2, d + "top|04:00|60": 2, d + "ips|03:00|60": 0, d + "top|03:00|60": 0} {
		if v, ok := on[k]; !ok || v != want {
			t.Errorf("%s = %v (%v), want %v", k, v, ok, want)
		}
	}
	for k := range on {
		if _, ok := off[k]; !ok && !strings.HasPrefix(k, "2026-10-21|"+MetricSignupOKSpread) && !strings.Contains(k, MetricSignupOKSpread) {
			t.Errorf("ほかの値が増えた: %s", k)
		}
	}
	for k := range off {
		if strings.Contains(k, MetricSignupOKSpread) {
			t.Errorf("書いていないのに残した: %s", k)
		}
	}
	// B のソース: 送り元の読めない行は、数には入り、散り具合には入らない
	rows := []map[string]string{signupRow("2026-10-21 02:00:00.000", "203.0.113.7", 2), signupRow("2026-10-21 02:05:00.000", "203.0.113.7", 3), signupRow("2026-10-21 02:05:00.000", "203.0.113.8", 1), signupRow("2026-10-21 02:05:00.000", "-", 9)}
	n, spread := signupPathOKParts([]store.PartSpan{{Start: day21(2, 0, 0), Length: time.Hour, Rows: rows}})
	if n["2026-10-21"]["*|02:00|60"] != 15 || !reflect.DeepEqual(spread["2026-10-21"], map[string]float64{"ips|02:00|60": 2, "top|02:00|60": 5}) {
		t.Errorf("%v %v", n, spread)
	}
	// A のソースも同じ
	row := func(ip, id string) map[string]string {
		return map[string]string{"t": "2026-10-21 02:00:00.000", "ip": ip, "a_skind": "user", "a_sid": id, activityHits: "1"}
	}
	a := activityOKParts([]store.PartSpan{{Start: day21(2, 0, 0), Length: time.Hour, Rows: []map[string]string{row("203.0.113.7", "60"), row("-", "61"), row("-", "62")}}})
	if a.signup["2026-10-21"]["*|02:00|60"] != 3 || !reflect.DeepEqual(a.spread["2026-10-21"], map[string]float64{"ips|02:00|60": 1, "top|02:00|60": 1}) {
		t.Errorf("%v %v", a.signup, a.spread)
	}
	// 読む側: 片方の欠けた部品・在りえない組は返さない
	ms := []record.Metric{{Date: "2026-10-21", Key: "ips|02:00|60", Value: 2}, {Date: "2026-10-21", Key: "top|02:00|60", Value: 5}, {Date: "2026-10-21", Key: "ips|03:00|60", Value: 2},
		{Date: "2026-10-21", Key: "ips|04:00|60", Value: 2}, {Date: "2026-10-21", Key: "top|04:00|60", Value: 0}, {Date: "2026-10-21", Key: "ips|05:10|60", Value: 2}, {Date: "2026-10-21", Key: "top|05:10|60", Value: 2}}
	if got := ReadOKSpread(ms); len(got) != 1 || got[OKPartID{day21(2, 0, 0), time.Hour}] != (OKSpread{2, 5}) {
		t.Errorf("%v", got)
	}
}
