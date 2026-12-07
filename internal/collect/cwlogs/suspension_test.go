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

// 凍結の行 (ADR 0106 の 2 節) と、罠の lock に凍結の行が無い要求 (lock_without_suspension)。値はすべて架空。実 AWS には接続しない (cwlogstest.Sim)。

const (
	suspensionRegex = ` -- : \[[A-Za-z0-9_@-]{1,255}\] suspension action=(?P<susp_action>[a-z_]{1,32}) id=(?P<susp_id>[A-Za-z0-9_-]{1,64}) by=(?P<susp_by_kind>[a-z_]{1,32}):(?P<susp_by_id>[A-Za-z0-9_-]{1,64})$`
	// 緩い設定 (値の形を絞らない)。arata の側の規則が効くことを確かめるのに使う
	looseSuspension = `\] suspension action=(?P<susp_action>\S*) id=(?P<susp_id>\S*) by=(?P<susp_by_kind>[^:\s]*):(?P<susp_by_id>\S*)$`
)

func TestSuspensionQueries(t *testing.T) {
	src := userSource(actorStateRegex, "")
	src.Request.Suspension = &config.RequestSuspension{Regex: suspensionRegex}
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
		// 値をつないだ組に形を 1 度だけ当てる (値ごとの parse は置かない。A の長さ)
		`| parse rl_sx /^(?<rl_v_susp>[a-z_]{1,32} [A-Za-z0-9_-]{1,64} [a-z_]{1,32} [A-Za-z0-9_-]{1,64})$/`,
		"(?<rl_kp>", "count(rl_kp) as rl_susp_lines", "count(rl_v_susp) as rl_susps", "latest(rl_v_susp) as rl_susp",
		"parse @message /(?<rl_lp>suspension action=)/", "sum(rl_susp_lines) as rl_kind_susp",
	} {
		if !strings.Contains(lines, want) {
			t.Errorf("解釈率のクエリに %q が無い:\n%s", want, lines)
		}
	}
	// 解釈率のクエリは凍結の対象と操作者の ID を軸にしない (行を増やさない)
	if strings.Contains(lines, "rl_v_susp_action") {
		t.Errorf("値ごとの parse を置いた:\n%s", lines)
	}
	by := lines[strings.LastIndex(lines, " by "):]
	if !strings.Contains(by, "susp_action, susp_by_kind") || strings.Contains(by, "susp_id") || strings.Contains(by, "susp_by_id") {
		t.Errorf("2 段目の軸: %s", by)
	}
}

func TestSuspensionCollect(t *testing.T) {
	var ev []cwlogstest.Event
	n := 0
	add := func(count int, extra ...string) {
		for i := 0; i < count; i++ {
			n++
			ev = append(ev, userReq(day21(1, n/60, n%60), rid(n), "POST", "/admin/users/lock", "198.51.100.7", 200, extra...)...)
		}
	}
	add(2, "actor kind=staff id=7", "suspension action=lock id=42 by=admin:7")
	add(1, "suspension action=lock id=43 by=api_key:3")
	add(1, "suspension action=release id=42 by=admin:7")
	add(1, "suspension action=freeze id=44 by=admin:7") // 知らない action は other (suspension_unknown)
	add(1, "suspension action=lock id=45 by=robot:1")   // 知らない種類も other
	add(1, "suspension action=lock id=a@b by=admin:7")  // 形に合わない ID (捨てる)
	add(1, "suspension action=Lock id=46 by=admin:7")   // 形に合わない action (捨てる)
	add(1, "suspension  action=lock id=47 by=admin:7")  // 設定の正規表現に当たらない (緩い形も当たらない)
	src := userSource(actorRegex, "")
	src.Request.Suspension = &config.RequestSuspension{Regex: looseSuspension}
	sink, col, _, err := collectRequests(t, src, checksCfg(), ev, userWindow)
	if err != nil {
		t.Fatal(err)
	}
	sp := col.FormatStats().Requests.Suspensions
	if sp == nil || sp.Total != 6 || sp.Unknown != 2 || sp.Invalid != 2 || sp.LockWithoutSuspension != nil ||
		fmt.Sprint(sp.Events) != "map[lock|admin:2 lock|api_key:1 lock|other:1 other|admin:1 release|admin:1]" {
		t.Fatalf("suspensions: %+v", sp)
	}
	m := sink.metrics()
	for k, want := range map[string]float64{
		"2026-10-21|suspension_events|lock|admin": 2, "2026-10-21|suspension_events|lock|api_key": 1, "2026-10-21|suspension_events|release|admin": 1,
		"2026-10-21|suspension_events|other|admin": 1, "2026-10-21|suspension_events|lock|other": 1,
		"2026-10-21|suspension_invalid|": 2, "2026-10-21|suspension_unknown|": 2,
	} {
		if got, ok := m[k]; !ok || got != want {
			t.Errorf("%s = %v (%v), want %v", k, got, ok, want)
		}
	}
	// 罠の行を読まないソースは lock_without_suspension を出さない (数えられない)
	if _, ok := m["2026-10-21|"+MetricTrapLockNoSuspension+"|"]; ok {
		t.Error("罠を読まないソースで lock_without_suspension を出した")
	}
	for _, r := range sink.recs {
		if mt := r.(record.Metric); strings.HasPrefix(mt.Metric, "suspension_") && mt.From != record.KindHTTPUser {
			t.Errorf("%s の From が %s", mt.Metric, mt.From)
		}
	}
	sum, err := col.RequestSummary(t.Context(), userWindow.From, userWindow.To)
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, k := range sum.Kinds {
		if k.Name == KindNameSuspension {
			kinds = append(kinds, fmt.Sprintf("%s=%d/%d", k.Name, k.Lines, k.Loose))
		}
	}
	if got := strings.Join(kinds, " "); got != "suspension=8/8" {
		t.Fatalf("行の種類 (当たった/緩い形): %s", got)
	}
}

// 罠の lock (ADR 0106 の 1 節) は、同じ request_id に `suspension action=lock by=system:…` の行が出る。無ければ lock_without_suspension に数える。
func lockEvents() []cwlogstest.Event {
	var ev []cwlogstest.Event
	n := 0
	add := func(at time.Time, ip string, extra ...string) {
		n++
		ev = append(ev, userReq(at, rid(n), "GET", "/admin", ip, 404, extra...)...)
	}
	// 凍結の行のある lock (数えない)
	add(day21(1, 0, 0), "203.0.113.7", "actor kind=user id=42", "trap result=lock name=fake_admin kind=path id=42", "suspension action=lock id=42 by=system:fake_admin")
	// 凍結の行の無い lock (数える)
	add(day21(1, 10, 0), "203.0.113.7", "actor kind=user id=43", "trap result=lock name=fake_admin kind=path id=43")
	// 凍結の行はあるが、system の lock でない (数える)
	add(day21(2, 0, 0), "198.51.100.9", "actor kind=user id=44", "trap result=lock name=fake_admin kind=path id=44", "suspension action=lock id=44 by=admin:7")
	// 凍結の行が形に合わない (捨てた行として数え、lock_without_suspension には数えない)
	add(day21(2, 10, 0), "198.51.100.9", "actor kind=user id=45", "trap result=lock name=fake_admin kind=path id=45", "suspension action=lock id=a@b by=system:fake_admin")
	// record は凍結しないので数えない
	add(day21(3, 0, 0), "198.51.100.9", "trap result=record name=hidden_field kind=form id=none reason=mode")
	// 罠の無い凍結 (担当の操作)
	add(day21(4, 0, 0), "192.0.2.10", "actor kind=staff id=7", "suspension action=lock id=46 by=admin:7")
	return ev
}

func TestSuspensionLockWithoutSuspension(t *testing.T) {
	src := userSource(actorRegex, "")
	src.Request.Trap = &config.RequestTrap{Regex: trapRegex}
	src.Request.Suspension = &config.RequestSuspension{Regex: looseSuspension} // 形に合わない値は arata の側で捨てる
	sink, col, _, err := collectRequests(t, src, checksCfg(), lockEvents(), userWindow)
	if err != nil {
		t.Fatal(err)
	}
	sp := col.FormatStats().Requests.Suspensions
	if sp == nil || sp.LockWithoutSuspension == nil || *sp.LockWithoutSuspension != 2 || sp.Invalid != 1 {
		t.Fatalf("suspensions: %+v", sp)
	}
	m := sink.metrics()
	if got := m["2026-10-21|"+MetricTrapLockNoSuspension+"|"]; got != 2 {
		t.Fatalf("lock_without_suspension = %v\n%s", got, dump(m))
	}
	if m["2026-10-21|suspension_events|lock|system"] != 1 || m["2026-10-21|suspension_events|lock|admin"] != 2 {
		t.Fatalf("%s", dump(m))
	}
}

// A では、罠の当たった要求の凍結の有無を送り元ごとに数える (trap_hit の data)。
func TestSuspensionActivity(t *testing.T) {
	src := userSource(actorRegex, "")
	src.Request.Trap = &config.RequestTrap{Regex: trapRegex}
	src.Request.Suspension = &config.RequestSuspension{Regex: looseSuspension}
	f := &cwlogstest.Fake{}
	f.On("as "+activityHits, (&cwlogstest.Sim{Events: lockEvents()}).Response(nil))
	col, err := New(src, trapChecks(), f)
	if err != nil {
		t.Fatal(err)
	}
	q, err := col.activityQuery()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"by t, ip, trap_result, trap_name, trap_kind, trap_id, trap_reason, susp_action, susp_by_kind", "sum(rl_susp_lines) as a_susp_lines"} {
		if !strings.Contains(q.Query, want) {
			t.Errorf("A に %q が無い:\n%s", want, q.Query)
		}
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
	for k, want := range map[string]float64{
		day + "|" + MetricTrapIPNoSuspension + "|203.0.113.7":               1,
		day + "|" + MetricTrapIPNoSuspension + "|198.51.100.9":              1,
		day + "|" + MetricTrapIPHits + "|203.0.113.7|lock|fake_admin|path":  2, // 凍結の軸で行が割れても足し上げる
		day + "|" + MetricTrapIPHits + "|198.51.100.9|lock|fake_admin|path": 2,
	} {
		if got, ok := m[k]; !ok || got != want {
			t.Errorf("%s = %v (ok %v), want %v\n%s", k, got, ok, want, dump(m))
		}
	}
	if _, ok := m[day+"|"+MetricTrapIPNoSuspension+"|192.0.2.10"]; ok {
		t.Error("罠の無い凍結の送り元を数えた")
	}
}

// 凍結の行を読まないソース・凍結の列の無い旧い部品の行では、lock_without_suspension を数えない (分からないものを 0 件にも「無い」にもしない)。
func TestSuspensionActivityOldParts(t *testing.T) {
	row := map[string]string{"t": "2026-10-21 01:00:00.000", "ip": "203.0.113.7", activityHits: "1",
		"trap_result": "lock", "trap_name": "fake_admin", "trap_kind": "path", "trap_id": "42", "trap_reason": "-"}
	r, ok := readActivityRow(row)
	if !ok || r.lockNoSusp {
		t.Fatalf("旧い部品の行: %+v", r)
	}
	row[activitySuspLines] = "0"
	if r, _ := readActivityRow(row); !r.lockNoSusp {
		t.Fatal("凍結の行の無い lock を数えない")
	}
	row["susp_action"], row["susp_by_kind"] = "lock", "system"
	if r, _ := readActivityRow(row); r.lockNoSusp {
		t.Fatal("凍結の行のある lock を数えた")
	}
	// 凍結の行がある (lines > 0) が形に合わない: 数えない
	row["susp_action"], row["susp_by_kind"], row[activitySuspLines] = "", "", "1"
	if r, _ := readActivityRow(row); r.lockNoSusp {
		t.Fatal("形に合わない凍結の行の lock を数えた")
	}
}

// 凍結の行の値はログ由来 (ADR 0041)。組を読む関数 (ParseSuspension) に任意の値を渡す。
// 守る規則:
//   - ParseSuspension が受ける組は、クエリの中で組にする形 (suspTuplePattern) に全体一致するものと同じ (Insights と Go で同じものを受ける)
//   - 受けた値の action は lock・release・other、by の種類は admin・api_key・system・other のどれか。寄せたときだけ Unknown
//   - 値に区切り (| と空白と :) を含まない (日の値の key に置く。操作者は <種類>:<ID> にする)
//   - lock_without_suspension は、罠の結果が lock で、凍結の行を読んだ行だけで決まり、system の lock があれば数えない
func FuzzSuspensionTuple(f *testing.F) {
	f.Add("lock", "42", "admin", "7", "lock", "1")
	f.Add("release", "42", "api_key", "3", "record", "0")
	f.Add("lock", "42", "system", "fake_admin", "lock", "1")
	f.Add("freeze", "a@b", "robot", "1", "lock", "NaN")
	f.Add("Lock", "x y", "sys:tem", "a|b", "", "-1")
	re := regexp.MustCompile(`^(?:` + suspTuplePattern + `)$`)
	f.Fuzz(func(t *testing.T, action, id, byKind, byID, trapResult, lines string) {
		s := strings.Join([]string{action, id, byKind, byID}, " ")
		sp, ok := ParseSuspension(s)
		if ok != re.MatchString(s) {
			t.Fatalf("Go (%v) とクエリの形 (%v) が違う: %q", ok, re.MatchString(s), s)
		}
		if ok {
			if !suspActions[sp.Action] && sp.Action != otherKey || !suspByKinds[sp.ByKind] && sp.ByKind != otherKey {
				t.Fatalf("寄せ %+v", sp)
			}
			if sp.Unknown != (sp.Action != action || sp.ByKind != byKind) {
				t.Fatalf("Unknown %+v (%q %q)", sp, action, byKind)
			}
			for _, v := range []string{sp.Action, sp.ID, sp.ByKind, sp.ByID} {
				if strings.ContainsAny(v, "|: \n") {
					t.Fatalf("区切りを含む %+v", sp)
				}
			}
		}
		row := map[string]string{"t": "2026-10-21 01:00:00.000", "ip": "203.0.113.7", activityHits: "1",
			"trap_result": trapResult, "trap_name": "fake_admin", "trap_kind": "path", "trap_id": "42", "trap_reason": "-",
			"susp_action": action, "susp_by_kind": byKind, activitySuspLines: lines}
		r, good := readActivityRow(row)
		if !good {
			return
		}
		if r.lockNoSusp && (r.trap == nil || r.trap.Result != TrapLock) {
			t.Fatalf("lock でない行を数えた %+v", r)
		}
		if r.lockNoSusp && ok && sp.Action == "lock" && sp.ByKind == "system" {
			t.Fatalf("system の lock のある行を数えた %+v", r)
		}
	})
}
