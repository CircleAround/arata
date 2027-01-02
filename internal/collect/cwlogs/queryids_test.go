package cwlogs

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// query の番号 (user_id_enumeration.query_ids。ADR 0169)。値はすべて架空。

func queryEndpoint(name, param string, line float64, entries ...config.Endpoint) config.QueryIDEndpoint {
	return config.QueryIDEndpoint{Name: name, Param: param, MinDistinct: line, Entries: entries}
}

func messageNew(line float64) config.QueryIDEndpoint {
	return queryEndpoint("message_new", "recipient_id", line, config.Endpoint{Method: "GET", Path: "/messages/new"})
}

func withQueryIDs(c config.Checks, eps ...config.QueryIDEndpoint) config.Checks {
	c.UserIDEnumeration.QueryEndpoints = eps
	return c
}

// readerChecks は signup_waf の今までの読み手 (登録・罠・ログイン・見張り・端末の形) を全部書いた設定。
func readerChecks(device bool) config.Checks {
	c := loginWAFChecks()
	c.UserWatch = watchWAFChecks().UserWatch
	if device {
		c.LoginFollowup = followupCfg(config.MarkNewDevice)
	}
	return c
}

func TestQueryIDsQuery(t *testing.T) {
	p, _ := ProfileFor(wafSource())
	for _, x := range []struct {
		name, golden string
		c            config.Checks
	}{
		{"登録だけ", "signup_waf_query_ids.golden", withQueryIDs(signupWAFChecks(), messageNew(20))},
		{"全部入り", "signup_waf_query_ids_all.golden", withQueryIDs(readerChecks(true), messageNew(20),
			queryEndpoint("memo_edit", "memo-id", 5, config.Endpoint{Methods: []string{"PUT", "POST"}, Path: "/memos/edit", AnyExtension: true}, config.Endpoint{Method: "GET", Path: "/memos/:id"}))},
	} {
		q, err := SignupWAFQuery(p, x.c)
		if err != nil {
			t.Fatal(err)
		}
		checkGolden(t, x.golden, strings.ReplaceAll(q.Query, uncaptureGroups(idSegment), "<:id>")+"\n")
		without := x.c
		without.UserIDEnumeration.QueryEndpoints = nil
		base, err := SignupWAFQuery(p, without)
		if err != nil || strings.Contains(base.Query, "args") || base.fold != nil {
			t.Fatalf("%s: 書かない設定が query を読む: %v\n%s", x.name, err, base.Query)
		}
	}
	// ほかのクエリは、書いても query を読まない
	c := withQueryIDs(wafChecks(), messageNew(20))
	c.SignupWAF = signupWAFChecks().SignupWAF
	for _, q := range WAFQueries(p, c) {
		if strings.Contains(q.Query, "args") {
			t.Errorf("%s が query を読む", q.Name)
		}
	}
}

// 取り出す値: 入口は大小文字を問わず、名前は区別する。形の違う値・別の名前・別の入口は取らない。
func TestQueryIDsMatch(t *testing.T) {
	parts := queryIDParts([]config.QueryIDEndpoint{messageNew(20)}, true)
	re := func(line string) *regexp.Regexp {
		_, body, _ := strings.Cut(line, " /")
		return regexp.MustCompile(strings.TrimSuffix(body, "/"))
	}
	flag, value := re(parts.parse[1]), re(parts.parse[2])
	for _, x := range []struct {
		in, want string
		named    bool
	}{
		{"GET /messages/new?recipient_id=42", "42", true},
		{"get /Messages/New/?recipient_id=42", "42", true},
		{"GET /messages/new?a=1&recipient_id=user_7-x&b=2", "user_7-x", true},
		{"GET /messages/new?recipient_id=1&recipient_id=2", "2", true},
		{"GET /messages/new?recipient_id=", "", true},
		{"GET /messages/new?recipient_id=a%20b", "", true},
		{"GET /messages/new?recipient_id=" + strings.Repeat("9", 65), "", true},
		{"GET /messages/new?Recipient_id=42", "", false},
		{"GET /messages/new?xrecipient_id=42", "", false},
		{"GET /messages/new?recipient_ids=42", "", false},
		{"GET /messages/new", "", false},
		{"GET /messages/new/extra?recipient_id=42", "", false},
		{"POST /messages/new?recipient_id=42", "", false},
	} {
		got := ""
		if m := value.FindStringSubmatch(x.in); m != nil {
			got = m[1]
		}
		if flag.MatchString(x.in) != x.named || got != x.want {
			t.Errorf("%s: 名前 %v・値 %q (want %v・%q)", x.in, flag.MatchString(x.in), got, x.named, x.want)
		}
	}
}

// qev は WAF のログの要求 1 行。
func qev(at time.Time, ip, method, path, args, action string, labels ...string) cwlogstest.Event {
	f := map[string]string{"action": action, "httpRequest.clientIp": ip, "httpRequest.uri": path, "httpRequest.httpMethod": method, "ja4Fingerprint": swJA4Tool,
		"webaclId": "arn:aws:wafv2:ap-northeast-1:ffffffffffff:regional/webacl/prod/x"}
	msg := `{"labels":[`
	for _, l := range labels {
		msg += `{"name":"` + l + `"}`
	}
	f["@message"] = msg + "]}"
	if args != "" {
		f["httpRequest.args"] = args // query の無い要求には列が無い
	}
	return cwlogstest.Event{Time: at, Fields: f}
}

// readerEvents は、今までの読み手が数える要求。q なら、同じ要求のいくつかに、番号の名前の query を足す (入口も重ねる)。
func readerEvents() []cwlogstest.Event {
	at := func(m, s int) time.Time { return day21(10, m, s) }
	var ev []cwlogstest.Event
	for i := range 6 { // 登録 (query に番号があっても、登録の数は割れない)
		ev = append(ev, qev(at(1, i), fmt.Sprintf("203.0.113.%d", 7+i%3), "POST", "/users", fmt.Sprintf("recipient_id=%d", 900+i), "ALLOW", riskHigh))
	}
	ev = append(ev,
		qev(at(2, 0), "203.0.113.20", "GET", "/fake-admin", "recipient_id=910", "BLOCK"),
		qev(at(2, 1), "203.0.113.20", "GET", "/fake-admin", "recipient_id=911", "BLOCK"),
		qev(at(3, 0), "203.0.113.30", "POST", "/login", "", "ALLOW", compromised),
		qev(at(3, 9), "203.0.113.30", "POST", "/login", "next=x", "ALLOW"),
		qev(at(4, 0), "203.0.113.30", "POST", "/settings/bank_account", "recipient_id=920", "ALLOW"),
		qev(at(4, 1), "203.0.113.30", "POST", "/settings/bank_account", "recipient_id=921", "ALLOW"),
		qev(at(5, 0), "203.0.113.40", "GET", "/admin/members/export", "recipient_id=930", "ALLOW"),
		qev(at(5, 1), "203.0.113.40", "GET", "/admin/members/export", "recipient_id=931", "ALLOW"),
		qev(at(6, 0), "203.0.113.50", "GET", "/users", "recipient_id=940", "ALLOW"), // 作成のパスへの GET は登録でない
	)
	return ev
}

// signupWAFCond は signup_waf の filter を Go で当てる (Sim は filter の行を読まない)。
func signupWAFCond(c config.Checks) func(map[string]string) bool {
	return func(f map[string]string) bool {
		if f["method"] == "POST" && f["sw_create"] != "" || f["sw_trap"] != "" {
			return true
		}
		if f["sw_login"] != "" && (followupDevice(c) || strings.Contains(f["@message"], compromised)) {
			return true
		}
		for k, v := range f {
			if v != "" && (strings.HasPrefix(k, "sw_ua_") || strings.HasPrefix(k, "sw_q_") || slices.Contains([]string{"sw_account_update", "sw_account_change", "sw_withdraw", "sw_email_confirm"}, k)) {
				return true
			}
		}
		return false
	}
}

type queryRun struct {
	metrics map[string]float64
	parts   *memParts
	log     string
	raw     []map[string]string // Insights の応答
}

func collectQueryIDs(t *testing.T, c config.Checks, ev []cwlogstest.Event) queryRun {
	t.Helper()
	return collectWAFRows(t, c, ev, signupWAFCond(c))
}

// collectWAFRows は signup_waf を 1 回集めた結果。cond は文の filter を Go で書いた物。
func collectWAFRows(t *testing.T, c config.Checks, ev []cwlogstest.Event, cond func(map[string]string) bool) queryRun {
	t.Helper()
	sim := &cwlogstest.Sim{Events: ev}
	f := &cwlogstest.Fake{}
	f.On("sw_create", sim.Response(cond))
	col, err := New(wafSource(), c, f)
	if err != nil {
		t.Fatal(err)
	}
	now := day21(12, 30, 0)
	var log bytes.Buffer
	col.Logger = slog.New(slog.NewJSONHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	col.Now = func() time.Time { return now }
	parts := &memParts{}
	col.Parts = parts
	col.Select(map[record.Kind]bool{record.KindWAFSignup: true})
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: now.Add(-time.Hour), To: now}, sink); err != nil {
		t.Fatal(err)
	}
	p, _ := ProfileFor(wafSource())
	q, err := SignupWAFQuery(p, c)
	if err != nil {
		t.Fatal(err)
	}
	return queryRun{sink.metrics(), parts, log.String(), sim.Rows(q.Query, day21(0, 0, 0), now, cond)}
}

func isQueryIDMetric(k string) bool { return strings.Contains(k, "|query_id") }

// この変更でいちばん大事な約束: query_ids を書いても、登録・罠・ログイン・見張りの読む行と日の値は 1 つも変わらない。
func TestQueryIDsKeepOtherReaders(t *testing.T) {
	// 今までの読み手の入口に、番号の口を丸ごと重ねる
	over := []config.QueryIDEndpoint{
		messageNew(2),
		queryEndpoint("over_signup", "recipient_id", 2, config.Endpoint{Methods: []string{"GET", "POST"}, Path: "/users"}),
		queryEndpoint("over_trap", "recipient_id", 2, config.Endpoint{Method: "GET", Path: "/fake-admin"}),
		queryEndpoint("over_bank", "recipient_id", 2, config.Endpoint{Method: "POST", Path: "/settings/bank_account"}),
		queryEndpoint("over_export", "recipient_id", 2, config.Endpoint{Method: "GET", Path: "/admin/members/export"}),
	}
	ev := readerEvents()
	for i := range 40 {
		ev = append(ev, qev(day21(11, 0, i), "198.51.100.9", "GET", "/messages/new", fmt.Sprintf("recipient_id=%d", 5000+i), "ALLOW"))
	}
	// 15 の違いが見えるように、読み手ごとの日の値が実際に出ている事も確かめる
	readers := map[string]string{"登録": MetricWAFSignupPostsTotal, "罠": MetricWAFSignupTrapJA4, "ログイン": "login_waf", "見張り": MetricUserWatchWAF}
	for _, device := range []bool{false, true} {
		c := readerChecks(device)
		want, got := collectQueryIDs(t, c, ev), collectQueryIDs(t, withQueryIDs(c, over...), ev)
		for name, m := range readers {
			if !slices.ContainsFunc(slices.Collect(maps.Keys(want.metrics)), func(k string) bool { return strings.Contains(k, "|"+m) }) {
				t.Errorf("device=%v: %s の日の値が試しのログから出ていない (%s): %v", device, name, m, slices.Sorted(maps.Keys(want.metrics)))
			}
		}
		for k := range got.metrics {
			if isQueryIDMetric(k) {
				delete(got.metrics, k)
			}
		}
		if !maps.Equal(want.metrics, got.metrics) {
			t.Errorf("device=%v: 日の値が変わった\n want %v\n got  %v", device, want.metrics, got.metrics)
		}
		rows := func(r queryRun) []string {
			var out []string
			for at, p := range r.parts.m["waf|"+WAFSignupPartsQuery] {
				for _, x := range p.rows {
					if x[qiEndpoint] != "" {
						continue
					}
					b, _ := json.Marshal(x)
					out = append(out, at.Format("15:04 ")+string(b))
				}
			}
			slices.Sort(out)
			return out
		}
		if a, b := rows(want), rows(got); len(a) == 0 || !slices.Equal(a, b) {
			t.Errorf("device=%v: 部分の行が変わった\n want %s\n got  %s", device, strings.Join(a, "\n      "), strings.Join(b, "\n      "))
		}
	}
}

func TestEmitQueryIDs(t *testing.T) {
	var ev []cwlogstest.Event
	get := func(m, s int, ip, args, action string) {
		ev = append(ev, qev(day21(10, m, s), ip, "GET", "/messages/new", args, action))
	}
	for i := range 5 {
		get(10+i, 0, "198.51.100.9", fmt.Sprintf("recipient_id=%d", 7000+i), "ALLOW")
		get(10+i, 30, "198.51.100.9", fmt.Sprintf("recipient_id=%d", 7000+i), "ALLOW") // 同じ番号の開き直しは 1 つ
		get(20, i, "198.51.100.8", fmt.Sprintf("recipient_id=%d", 7000+i), "BLOCK")    // 止めた分だけで線に届いても残さない
		get(21, i, "198.51.100.7", fmt.Sprintf("recipient_id=%%20%d", i), "ALLOW")     // 形の違う値は異なりに数えない
	}
	get(15, 0, "198.51.100.9", "recipient_id=%2520", "ALLOW")
	get(16, 0, "198.51.100.9", "recipient_id=9999", "BLOCK")
	get(17, 0, "198.51.100.6", "recipient_id=1", "ALLOW") // 線に届かない
	get(18, 0, "198.51.100.6", "other=1", "ALLOW")
	r := collectQueryIDs(t, withQueryIDs(signupWAFChecks(), messageNew(5)), ev)
	got := map[string]float64{}
	for k, v := range r.metrics {
		if rest, ok := strings.CutPrefix(k, "2026-10-21|"); ok && isQueryIDMetric(k) && !strings.Contains(k, MetricQueryIDsPartRead) {
			got[rest] = v
		}
	}
	key := func(f string) string { return MetricQueryIDsPart + "|198.51.100.9|10:00|60|" + f + "|message_new" }
	want := map[string]float64{key("n"): 5, key("rq"): 11, key("bad"): 1, key("stop"): 1, key("first"): float64(day21(10, 10, 0).Unix()), key("last"): float64(day21(10, 15, 59).Unix()),
		MetricQueryIDRequests + "|message_new|all": 23, MetricQueryIDRequests + "|message_new|malformed": 6}
	if !maps.Equal(got, want) {
		t.Fatalf("got  %v\nwant %v", got, want)
	}
	for h := range 12 {
		k := fmt.Sprintf("2026-10-21|%s|%02d:00|60|message_new", MetricQueryIDsPartRead, h)
		if v, ok := r.metrics[k]; !ok || v != QueryIDsRead {
			t.Errorf("%s = %v %v", k, v, ok)
		}
	}
}

// 値は、部分の行・日の値・ログのどこにも出ない。目印の値が Insights の応答には在ることも確かめる (試しが空振りしていない)。
func TestQueryIDsValuesStayInMemory(t *testing.T) {
	const mark = "CANARY-7f3a"
	var ev []cwlogstest.Event
	for i := range 30 {
		ev = append(ev, qev(day21(10, i, 0), "198.51.100.9", "GET", "/messages/new", fmt.Sprintf("recipient_id=%s%d&other=%s", mark, i, mark), "ALLOW"),
			qev(day21(11, i, 0), "198.51.100.9", "POST", "/users", fmt.Sprintf("recipient_id=%s%d", mark, i), "ALLOW"))
	}
	c := withQueryIDs(readerChecks(true), messageNew(2), queryEndpoint("over_signup", "recipient_id", 2, config.Endpoint{Method: "POST", Path: "/users"}))
	r := collectQueryIDs(t, c, ev)
	if !strings.Contains(fmt.Sprint(r.raw), mark) {
		t.Fatal("応答に目印が無い (試しになっていない)")
	}
	if r.metrics["2026-10-21|"+MetricQueryIDsPart+"|198.51.100.9|10:00|60|n|message_new"] != 30 {
		t.Fatalf("数えていない: %v", r.metrics)
	}
	for name, s := range map[string]string{"部分の行": fmt.Sprintf("%v", r.parts.m), "日の値": fmt.Sprint(r.metrics), "ログ": r.log} {
		if strings.Contains(s, mark) {
			t.Errorf("%s に値が出た", name)
		}
	}
}

// 行の上限: 番号だけの行が残っていれば、落ちたのは番号の行だけ。今までの読み手には「切れた」と伝えない。
func TestQueryIDsTruncation(t *testing.T) {
	old := func() map[string]string {
		r := swRow("2026-10-21 10:00:00.000", "203.0.113.7", swJA4Tool, "POST", "1", "0", 1)
		r[followupOldCount] = "1"
		return r
	}
	login := func() map[string]string {
		r := lwRow("2026-10-21 10:01:00.000", "203.0.113.8", "POST", "ALLOW", loginPostColumn, "", 1)
		r[queryIDLoginCount] = "1"
		return r
	}
	ids := func() map[string]string { // 列 so も sl も無い
		r := swRow("2026-10-21 10:02:00.000", "203.0.113.9", swJA4Tool, "GET", "0", "0", 1)
		r["q_message_new"], r["qv_message_new"] = "1", "42"
		return r
	}
	for _, x := range []struct {
		name      string
		rows      []map[string]string
		device    bool
		truncated bool
		marks     string
		cut       bool
	}{
		{"上限に当たっていない", []map[string]string{old(), ids()}, false, false, "", false},
		{"番号の行が残った", []map[string]string{old(), ids()}, false, true, "", true},
		{"番号の行が全部落ちた", []map[string]string{old(), old()}, false, true, wafSignupTrunc, true},
		{"端末の形も読む: 番号の行が残った", []map[string]string{old(), login(), ids()}, true, true, "", true},
		{"端末の形も読む: ログインの行まで残った", []map[string]string{old(), login()}, true, true, wafLoginCut, true},
		{"端末の形も読む: 今までの行だけ残った", []map[string]string{old()}, true, true, wafSignupTrunc + "," + wafLoginCut, true},
	} {
		out := foldQueryIDs(withQueryIDs(readerChecks(x.device), messageNew(20)), day21(10, 0, 0), x.rows, x.truncated)
		var marks []string
		cut := false
		for _, name := range []string{wafSignupTrunc, wafLoginCut} {
			if slices.ContainsFunc(out, func(r map[string]string) bool { return r[name] == "1" }) {
				marks = append(marks, name)
			}
		}
		for _, r := range out {
			cut = cut || r[qiCut] == "1"
		}
		if strings.Join(marks, ",") != x.marks || cut != x.cut {
			t.Errorf("%s: 印 %v・番号の印 %v (want %q・%v)", x.name, marks, cut, x.marks, x.cut)
		}
	}
}

// 口や名前を変えた部品は「分からない」。線だけを変えた部品・ほかの口を足した部品は、そのまま使う。
func TestQueryIDsDefinition(t *testing.T) {
	row := swRow("2026-10-21 10:02:00.000", "203.0.113.9", swJA4Tool, "GET", "0", "0", 1)
	row["q_message_new"], row["qv_message_new"] = "1", "42"
	rows := foldQueryIDs(withQueryIDs(signupWAFChecks(), messageNew(20)), day21(10, 0, 0), []map[string]string{row}, false)
	span := store.PartSpan{Start: day21(10, 0, 0), Length: time.Hour, Rows: rows}
	param, path := messageNew(20), messageNew(20)
	param.Param = "to"
	path.Entries = []config.Endpoint{{Method: "GET", Path: "/messages/create"}}
	for _, x := range []struct {
		name string
		e    config.QueryIDEndpoint
		want int
	}{{"同じ", messageNew(20), QueryIDsRead}, {"線だけ", messageNew(3), QueryIDsRead}, {"名前", param, QueryIDsUndefined}, {"入口", path, QueryIDsUndefined},
		{"足した口", queryEndpoint("memo", "id", 5, config.Endpoint{Method: "GET", Path: "/memo"}), QueryIDsUndefined}} {
		got, mark := readQueryIDSpan(span, x.e)
		if mark != x.want || (len(got) == 1) != (x.want == QueryIDsRead) {
			t.Errorf("%s: %d %v", x.name, mark, got)
		}
	}
	// 書く前に読んだ部品 (印が無い) も「分からない」
	if _, mark := readQueryIDSpan(store.PartSpan{Start: day21(10, 0, 0), Length: time.Hour}, messageNew(20)); mark != QueryIDsUndefined {
		t.Errorf("印の無い部品: %d", mark)
	}
}

func TestQueryIDsStoreTop(t *testing.T) {
	var ev []cwlogstest.Event
	for ip := range 4 {
		for i := range 5 + ip {
			ev = append(ev, qev(day21(10, i, 0), fmt.Sprintf("198.51.100.%d", ip+1), "GET", "/messages/new", fmt.Sprintf("recipient_id=%d", i), "ALLOW"))
		}
	}
	c := withQueryIDs(signupWAFChecks(), messageNew(5))
	c.UserIDEnumeration.StoreTop = 2
	r := collectQueryIDs(t, c, ev)
	if v := r.metrics["2026-10-21|"+MetricQueryIDsPartCut+"|10:00|60|message_new"]; v != 6 {
		t.Fatalf("落とした最大 = %v: %v", v, r.metrics)
	}
}

func TestQueryIDsLongQuery(t *testing.T) {
	c := signupWAFChecks()
	var eps []config.QueryIDEndpoint
	for i := range config.MaxQueryIDs {
		var es []config.Endpoint
		for j := range 20 {
			es = append(es, config.Endpoint{Method: "GET", Path: "/" + strings.Repeat("a", 60) + strconv.Itoa(i*100+j)})
		}
		eps = append(eps, queryEndpoint(fmt.Sprintf("e%d", i), "id", 5, es...))
	}
	c = withQueryIDs(c, eps...)
	p, _ := ProfileFor(wafSource())
	if _, err := SignupWAFQuery(p, c); err == nil {
		t.Fatal("長すぎる文を送る")
	}
	col := &Collector{src: wafSource(), prof: p, checks: c}
	if s := col.signupWAFLong(); !strings.Contains(s, "query_ids") {
		t.Fatalf("%q", s)
	}
}

// FuzzFoldQueryIDs は Insights の応答 (信用できない入力) を畳む。守る規則:
//   - どの行にも値の列が残らず、値そのものも出ない
//   - 番号の行は数の列 n を持たない (今までの読み手が読み飛ばす)
//   - 異なりの数は、行の数も、通した要求の数も超えない
//   - 番号の印の無い行は、そのまま残る
func FuzzFoldQueryIDs(f *testing.F) {
	f.Add("198.51.100.9", "42", "ALLOW", "GET", "1", "1", "2026-10-21 10:02:00.000", true)
	f.Add("2001:db8::1", "a b", "BLOCK", "POST", "0", "NaN", "x", false)
	f.Add("::ffff:198.51.100.9", "", "ALLOW", "POST", "true", "-3", "2026-10-21 10:59:59.000", true)
	f.Add("bad|ip", "qi_def", "ALLOW", "GET", "1", "1e300", "2026-10-21 10:02:00.000", false)
	f.Fuzz(func(t *testing.T, ip, value, action, method, flag, n, at string, truncated bool) {
		c := withQueryIDs(readerChecks(true), messageNew(2))
		mk := func(v string) map[string]string {
			return map[string]string{"t": at, "ip": ip, "action": action, "method": method, "cp": "0", "tp": "0", "n": n, "q_message_new": flag, "qv_message_new": v}
		}
		plain := map[string]string{"t": at, "ip": "203.0.113.7", "action": "ALLOW", "method": "POST", "cp": "1", "tp": "0", "n": "1", "q_message_new": "0", followupOldCount: "1"}
		const marker = "CANARY-marker-value"
		out := foldQueryIDs(c, day21(10, 0, 0), []map[string]string{mk(value), mk(marker), plain}, truncated)
		if s := fmt.Sprint(out); strings.Contains(s, marker) {
			t.Fatalf("値が残った: %s", s)
		}
		kept := false
		for _, r := range out {
			for k := range r {
				if strings.HasPrefix(k, "q_") || strings.HasPrefix(k, "qv_") || k == queryIDLoginCount {
					t.Fatalf("列 %s が残った: %v", k, r)
				}
			}
			if r[qiEndpoint] != "" {
				if _, ok := r["n"]; ok {
					t.Fatalf("番号の行に n がある: %v", r)
				}
				if d := num(r[qiDistinct]); d > 2 || d > num(r[qiRequests]) {
					t.Fatalf("異なりが多すぎる: %v", r)
				}
			} else if r["ip"] == "203.0.113.7" {
				kept = true
			}
		}
		if !kept {
			t.Fatalf("番号の印の無い行が消えた: %v", out)
		}
		rows, _ := readQueryIDSpan(store.PartSpan{Start: day21(10, 0, 0), Length: time.Hour, Rows: out}, messageNew(2))
		for k, p := range rows {
			if p.IDs < 0 || p.IDs > p.Requests || p.First.Before(p.Start) || !p.Last.Before(p.End()) || p.Last.Before(p.First) {
				t.Fatalf("%s: %+v", k, p)
			}
			key := strings.Join([]string{k, "10:00", "60", "n", "message_new"}, "|")
			if x, ok := ParseQueryIDPartKey(key); !ok || x.IP != k || x.Endpoint != "message_new" {
				t.Fatalf("自分で作った key を読めない: %q", key)
			}
		}
	})
}
