package cwlogs

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// 罠の当たりの行 (ADR 0106 の 1 節)。値はすべて架空。実 AWS には接続しない (cwlogstest.Sim)。

const (
	trapRegex = ` -- : \[[A-Za-z0-9_@-]{1,255}\] trap result=(?P<trap_result>[a-z_]{1,32}) name=(?P<trap_name>[a-z0-9_-]{1,64}) kind=(?P<trap_kind>[a-z_]{1,32}) id=(?P<trap_id>[A-Za-z0-9_-]{1,64})(?: reason=(?P<trap_reason>[a-z_]{1,64}))?$`
	// 緩い設定 (値の形を絞らない)。arata の側の規則が効くことを確かめるのに使う
	looseTrap = `\] trap result=(?P<trap_result>\S*) name=(?P<trap_name>\S*) kind=(?P<trap_kind>\S*) id=(?P<trap_id>\S*?)(?: reason=(?P<trap_reason>\S*))?$`
)

func TestTrapQueries(t *testing.T) {
	src := userSource(actorStateRegex, "")
	src.Request.Trap = &config.RequestTrap{Regex: trapRegex}
	col, err := New(src, checksCfg(), &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	var lines string
	for _, q := range col.queries() {
		(&cwlogstest.Sim{}).Rows(q.Query, now, now, nil) // 同じ一時フィールドを 2 度定義していない
		if q.Name == httpLines {
			lines = q.Query
		}
	}
	for _, want := range []string{
		// 値の形 (result・kind・reason は値の一覧ではなく形で受ける。寄せは Go の側)
		`| parse rl_trap_result /^(?<rl_v_trap_result>[a-z_]{1,32})$/`,
		`| parse rl_trap_name /^(?<rl_v_trap_name>[a-z0-9_-]{1,64})$/`,
		`| parse rl_trap_id /^(?<rl_v_trap_id>[A-Za-z0-9_-]{1,64})$/`,
		// 罠の行の印と、5 つの組 (どれかが形に合わなければ組にならない)
		"(?<rl_kt>", "count(rl_kt) as rl_trap_lines", "count(rl_v_trap) as rl_traps", "latest(rl_v_trap) as rl_trap",
		"parse @message /(?<rl_lt>trap result=)/", "sum(rl_trap_lines) as rl_kind_trap",
	} {
		if !strings.Contains(lines, want) {
			t.Errorf("解釈率のクエリに %q が無い:\n%s", want, lines)
		}
	}
}

func TestTrapCollect(t *testing.T) {
	var ev []cwlogstest.Event
	n := 0
	add := func(count int, extra ...string) {
		for i := 0; i < count; i++ {
			n++
			ev = append(ev, userReq(day21(1, n/60, n%60), rid(n), "GET", "/admin", "198.51.100.7", 404, extra...)...)
		}
	}
	add(2, "trap result=lock name=fake_admin kind=path id=42")
	add(1, "actor kind=user id=43", "trap result=record name=hidden_field kind=form id=43 reason=mode")
	add(1, "trap result=skip name=fake_admin kind=path id=5 reason=staff")
	add(1, "trap result=boom name=fake_admin kind=path id=6")            // 知らない結果は other (trap_unknown)
	add(1, "trap result=record name=x kind=weird id=7 reason=mode")      // 知らない種類も trap_unknown (結果は record のまま)
	add(1, "trap result=lock name=Fake kind=path id=8")                  // 形に合わない名前 (捨てる)
	add(1, "trap result=lock name=fake_admin kind=path id=a@b")          // 形に合わない ID (捨てる)
	add(1, "trap result=record name=fake_admin kind=form id=9 reason=M") // 形に合わない理由 (捨てる)
	add(1, "trap  result=lock name=fake_admin kind=path id=10")          // 設定の正規表現に当たらない (緩い形も当たらない)
	src := userSource(actorRegex, "")
	src.Request.Trap = &config.RequestTrap{Regex: looseTrap}
	sink, col, _, err := collectRequests(t, src, checksCfg(), ev, userWindow)
	if err != nil {
		t.Fatal(err)
	}
	tr := col.FormatStats().Requests.Traps
	if tr == nil || tr.Total != 6 || tr.Unknown != 2 || tr.Invalid != 3 || fmt.Sprint(tr.ByResult) != "map[lock:2 other:1 record:2 skip:1]" {
		t.Fatalf("traps: %+v", tr)
	}
	m := sink.metrics()
	for k, want := range map[string]float64{
		"2026-10-21|trap_hits|lock|fake_admin": 2, "2026-10-21|trap_hits|record|hidden_field": 1, "2026-10-21|trap_hits|record|x": 1,
		"2026-10-21|trap_hits|skip|fake_admin": 1, "2026-10-21|trap_hits|other|fake_admin": 1,
		"2026-10-21|trap_skip|fake_admin|staff": 1, "2026-10-21|trap_invalid|": 3, "2026-10-21|trap_unknown|": 2,
	} {
		if got, ok := m[k]; !ok || got != want {
			t.Errorf("%s = %v (%v), want %v", k, got, ok, want)
		}
	}
	for _, r := range sink.recs {
		if mt := r.(record.Metric); strings.HasPrefix(mt.Metric, "trap_") && mt.From != record.KindHTTPUser {
			t.Errorf("%s の From が %s", mt.Metric, mt.From)
		}
	}
	sum, err := col.RequestSummary(t.Context(), userWindow.From, userWindow.To)
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, k := range sum.Kinds {
		if k.Name == KindNameTrap {
			kinds = append(kinds, fmt.Sprintf("%s=%d/%d", k.Name, k.Lines, k.Loose))
		}
	}
	if got := strings.Join(kinds, " "); got != "trap=9/9" {
		t.Fatalf("行の種類 (当たった/緩い形): %s", got)
	}
}

// 罠の名前の key は MaxTrapNames 個までで、超えた名前は other にまとめる (ログ由来の値で key を増やし続けない)。
func TestTrapNamesCapped(t *testing.T) {
	var ev []cwlogstest.Event
	for i := 0; i < config.MaxTrapNames+5; i++ {
		ev = append(ev, userReq(day21(2, i/60, i%60), rid(i), "GET", "/x", "198.51.100.7", 404, fmt.Sprintf("trap result=record name=t%03d kind=path id=none reason=mode", i))...)
	}
	src := userSource(actorRegex, "")
	src.Request.Trap = &config.RequestTrap{Regex: trapRegex}
	sink, _, _, err := collectRequests(t, src, checksCfg(), ev, userWindow)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for k, v := range sink.metrics() {
		if rest, ok := strings.CutPrefix(k, "2026-10-21|trap_hits|record|"); ok {
			names[rest] = true
			if rest == otherKey && v != 5 {
				t.Errorf("other = %v, want 5", v)
			}
		}
	}
	if len(names) != config.MaxTrapNames+1 || !names[otherKey] {
		t.Fatalf("名前の数 %d (other: %v)", len(names), names[otherKey])
	}
}

// 罠の当たりは A に混ぜて、送り元ごとの日の値にする (ADR 0106 の 1 節。Insights を増やさない)。
func trapActivityEvents() []cwlogstest.Event {
	var ev []cwlogstest.Event
	n := 0
	add := func(at time.Time, ip string, extra ...string) {
		n++
		ev = append(ev, userReq(at, rid(n), "GET", "/admin", ip, 404, extra...)...)
	}
	add(day21(1, 0, 0), "203.0.113.7", "actor kind=user id=42", "trap result=lock name=fake_admin kind=path id=42")
	add(day21(1, 5, 0), "203.0.113.7", "trap result=record name=hidden_field kind=form id=none reason=mode")
	add(day21(2, 0, 0), "203.0.113.7", "actor kind=user id=43", "trap result=lock name=fake_admin kind=path id=43")
	add(day21(3, 0, 0), "203.0.113.8", "actor kind=staff id=5", "trap result=skip name=fake_admin kind=path id=5 reason=staff") // skip は送り元ごとに数えない
	add(day21(4, 0, 0), "198.51.100.9", "trap result=record name=hidden_field kind=form id=none reason=mode")
	add(day21(4, 30, 0), "198.51.100.9", "trap result=boom name=hidden_field kind=form id=none") // 知らない結果は other
	add(day21(5, 0, 0), "198.51.100.9", "actor kind=user id=44")                                 // 罠の無い要求は行にしない
	return ev
}

func trapChecks() config.Checks {
	c := checksCfg()
	c.TrapHit = config.TrapHit{Sources: []string{"web"}}
	return c
}

func TestActivityQueryTrapOnly(t *testing.T) {
	src := userSource(actorRegex, "")
	src.Request.Trap = &config.RequestTrap{Regex: trapRegex}
	col, err := New(src, trapChecks(), &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	q, err := ActivityQuery(col.prof, nil)
	if err != nil {
		t.Fatal(err)
	}
	(&cwlogstest.Sim{}).Rows(q.Query, now, now, nil)
	for _, want := range []string{
		"| filter ispresent(trap_name)",
		"max(rl_first) as a_t2",
		"by t, ip, trap_result, trap_name, trap_kind, trap_id, trap_reason",
	} {
		if !strings.Contains(q.Query, want) {
			t.Errorf("A に %q が無い:\n%s", want, q.Query)
		}
	}
}

func TestCollectTrapActivity(t *testing.T) {
	src := userSource(actorRegex, "")
	src.Request.Trap = &config.RequestTrap{Regex: trapRegex}
	f := &cwlogstest.Fake{}
	f.On("as "+activityHits, (&cwlogstest.Sim{Events: trapActivityEvents()}).Response(nil))
	col, err := New(src, trapChecks(), f)
	if err != nil {
		t.Fatal(err)
	}
	col.Sleep = func(context.Context, time.Duration) error { return nil }
	col.Now = func() time.Time { return activityNow }
	col.Parts = &memParts{}
	col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true})
	if got := kindsOf(col); got != "http_user_activity" {
		t.Fatalf("種類: %s", got)
	}
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: activityNow.Add(-time.Hour), To: activityNow}, sink); err != nil {
		t.Fatal(err)
	}
	day := "2026-10-21"
	m := sink.metrics()
	want := map[string]float64{
		day + "|" + MetricTrapIPHits + "|203.0.113.7|lock|fake_admin|path":      2,
		day + "|" + MetricTrapIPHits + "|203.0.113.7|record|hidden_field|form":  1,
		day + "|" + MetricTrapIPHits + "|198.51.100.9|record|hidden_field|form": 1,
		day + "|" + MetricTrapIPHits + "|198.51.100.9|other|hidden_field|form":  1,
		day + "|" + MetricTrapIPIDs + "|203.0.113.7|42":                         float64(day21(1, 0, 0).Unix()),
		day + "|" + MetricTrapIPIDs + "|203.0.113.7|43":                         float64(day21(2, 0, 0).Unix()),
		day + "|" + MetricTrapIPFirst + "|203.0.113.7":                          float64(day21(1, 0, 0).Unix()),
		day + "|" + MetricTrapIPLast + "|203.0.113.7":                           float64(day21(2, 0, 0).Unix()),
		day + "|" + MetricTrapIPReasons + "|203.0.113.7|mode":                   1,
		day + "|" + MetricTrapIPReasons + "|198.51.100.9|mode":                  1,
		day + "|" + MetricTrapIPHours + "|":                                     9,
	}
	for k, w := range want {
		if got, ok := m[k]; !ok || got != w {
			t.Errorf("%s = %v (ok %v), want %v", k, got, ok, w)
		}
	}
	for k := range m {
		if strings.Contains(k, "203.0.113.8") || strings.Contains(k, "|none") || strings.Contains(k, "user:44") {
			t.Errorf("残すべきでない key: %s", k)
		}
		if strings.HasPrefix(strings.SplitN(k, "|", 3)[1], "inactive_") || strings.HasPrefix(strings.SplitN(k, "|", 3)[1], "signup_") {
			t.Errorf("罠だけのソースで別の日の値: %s", k)
		}
	}
	for _, r := range sink.recs {
		if mt := r.(record.Metric); mt.From != record.KindHTTPUserActivity {
			t.Errorf("%s の From が %s", mt.Metric, mt.From)
		}
	}
}

// state を読むソースに罠を足しても、S の日の値は変わらない (罠の軸で行が割れても足し上げる)。
func TestCollectTrapWithState(t *testing.T) {
	ev := activityEvents()
	ev = append(ev, userReq(day21(2, 40, 0), rid(900), "GET", "/admin", "198.51.100.8", 200, "actor kind=user id=50 state=withdrawn", "trap result=lock name=fake_admin kind=path id=50")...)
	src := activitySource()
	src.Request.Trap = &config.RequestTrap{Regex: trapRegex}
	c := activityChecks()
	c.TrapHit = config.TrapHit{Sources: []string{"web"}}
	f := &cwlogstest.Fake{}
	f.On("as "+activityHits, (&cwlogstest.Sim{Events: ev}).Response(nil))
	col, err := New(src, c, f)
	if err != nil {
		t.Fatal(err)
	}
	col.Sleep = func(context.Context, time.Duration) error { return nil }
	col.Now = func() time.Time { return activityNow }
	col.Parts = &memParts{}
	col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true})
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: activityNow.Add(-time.Hour), To: activityNow}, sink); err != nil {
		t.Fatal(err)
	}
	m := sink.metrics()
	day := "2026-10-21"
	if m[day+"|"+MetricInactiveRequests+"|user:50|withdrawn"] != 4 || m[day+"|"+MetricInactivePassed+"|user:50|withdrawn"] != 3 ||
		m[day+"|"+MetricTrapIPHits+"|198.51.100.8|lock|fake_admin|path"] != 1 || m[day+"|"+MetricTrapIPIDs+"|198.51.100.8|50"] == 0 {
		t.Fatalf("%s", dump(m))
	}
}

// 罠の行の値はログ由来 (ADR 0041)。組を読む関数 (ParseTrap) と、A の行から送り元ごとの値を作る関数に任意の値を渡す。
// 守る規則:
//   - ParseTrap が受ける組は、クエリの中で組にする形 (trapTuplePattern) に全体一致するものと同じ (Insights と Go で同じものを受ける)
//   - 受けた値の result は lock・record・skip・other、kind は form・path・api・id・other のどれか。寄せたときだけ Unknown
//   - 値に区切り (| と空白) を含まない (日の値の key に置く)。reason の "-" は空 (理由なし) に読む
//   - 送り元ごとの値は skip を数えず、ID に none を置かず、数は件数を超えない
func FuzzTrapTuple(f *testing.F) {
	f.Add("lock", "fake_admin", "path", "42", "-", "203.0.113.7", "2")
	f.Add("record", "hidden-field", "form", "none", "mode", "2001:db8::1", "1")
	f.Add("skip", "fake_admin", "path", "5", "staff", "198.51.100.8", "1")
	f.Add("boom", "x", "weird", "7", "-", "fe80::1%eth0", "1e308")
	f.Add("Lock", "a|b", "path", "a@b", "M", "::ffff:192.0.2.1", "NaN")
	f.Add("lock", "fake admin", "path", "1", "", "192.0.2.1", "-1")
	re := regexp.MustCompile(`^(?:` + trapTuplePattern + `)$`)
	f.Fuzz(func(t *testing.T, result, name, kind, id, reason, ip, n string) {
		s := strings.Join([]string{result, name, kind, id, reason}, " ")
		tr, ok := ParseTrap(s)
		if ok != re.MatchString(s) {
			t.Fatalf("Go (%v) とクエリの形 (%v) が違う: %q", ok, re.MatchString(s), s)
		}
		if !ok {
			return
		}
		if !trapResults[tr.Result] && tr.Result != otherKey || !trapKinds[tr.Kind] && tr.Kind != otherKey {
			t.Fatalf("寄せ %+v", tr)
		}
		if tr.Unknown != (tr.Result != result || tr.Kind != kind) {
			t.Fatalf("Unknown %+v (%q %q)", tr, result, kind)
		}
		for _, v := range []string{tr.Result, tr.Name, tr.Kind, tr.ID, tr.Reason} {
			if strings.ContainsAny(v, "| \n") {
				t.Fatalf("区切りを含む %+v", tr)
			}
		}
		if tr.Reason == "-" || reason == "-" && tr.Reason != "" {
			t.Fatalf("理由 %+v", tr)
		}
		row := map[string]string{"t": "2026-10-21 01:00:00.000", "ip": ip, activityHits: n,
			"trap_result": result, "trap_name": name, "trap_kind": kind, "trap_id": id, "trap_reason": reason}
		r, good := readActivityRow(row)
		if !good {
			return
		}
		if r.trap == nil || *r.trap != tr {
			t.Fatalf("A の行の罠 %+v, want %+v", r.trap, tr)
		}
		m := map[string]map[string]*trapIP{}
		addTrapIP(m, "2026-10-21", r)
		for _, v := range m["2026-10-21"] {
			if tr.Result == TrapSkip {
				t.Fatalf("skip を数えた %+v", v)
			}
			if _, has := v.ids["none"]; has {
				t.Fatal("none を ID にした")
			}
			if v.total > r.n || v.lock > v.total {
				t.Fatalf("数 %+v (%v)", v, r.n)
			}
		}
	})
}

// actor (state・by)・auth・signup・罠・凍結を全部読むソースでも、A は長さの上限に収まる (超えれば config check と doctor が ng にする)。
func TestActivityQueryAllLinesLength(t *testing.T) {
	src := activitySource()
	src.Request.Auth = &config.RequestAuth{Regex: authViaRegex}
	src.Request.Trap = &config.RequestTrap{Regex: trapRegex}
	src.Request.Suspension = &config.RequestSuspension{Regex: suspensionRegex}
	c := activityChecks()
	c.TrapHit = config.TrapHit{Sources: []string{"web"}}
	col, err := New(src, c, &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	q, err := col.activityQuery()
	if err != nil {
		t.Fatal(err)
	}
	(&cwlogstest.Sim{}).Rows(q.Query, now, now, nil)
	if len(q.Query) > UserQueryLen || len(col.LongQueries()) > 0 {
		t.Fatalf("A の長さ %d (上限 %d): %v", len(q.Query), UserQueryLen, col.LongQueries())
	}
	t.Logf("A の長さ %d", len(q.Query))
}
