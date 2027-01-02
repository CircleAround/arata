package cwlogs

import (
	"context"
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// action_surge (ADR 0170) の材料。値はすべて架空。実 AWS には接続しない (cwlogstest.Sim)。

func surgeChecks(window time.Duration) config.Checks {
	c := writeChecks()
	c.ActionSurge = config.ActionSurge{Sources: []string{"web"}, BaselineDays: 14, MinBaselineDays: 7,
		Matches: []config.PaymentMatch{{Name: "close", At: []config.WriteRepeatOverride{{Path: "/account", Methods: []string{"DELETE"}}}}},
		Rows:    []config.ActionSurgeLine{{Name: "close", Window: window, MinUsers: 3, Factor: 2, Severity: "high", Sig: "ab12"}}}
	return c
}

func surgeEvents() []cwlogstest.Event {
	var ev []cwlogstest.Event
	n := 500
	add := func(at time.Time, method, uri, user string, status int) {
		n++
		ev = append(ev, userReq(at, rid(n), method, uri, "203.0.113."+fmt.Sprint(1+n%3), status, "actor kind=user id="+user)...)
	}
	for i := 0; i < 4; i++ {
		add(day21(5, 10+i, 0), "DELETE", "/account", fmt.Sprint(41+i), 200)
	}
	add(day21(5, 30, 0), "DELETE", "/account", "41", 302)
	add(day21(5, 31, 0), "DELETE", "/account", "46", 422) // 断られた
	add(day21(5, 32, 0), "GET", "/account", "47", 200)    // 見ただけ
	add(day21(5, 33, 0), "POST", "/items", "48", 200)     // 別の口
	return ev
}

func TestActionSurgeKeepsTheQuery(t *testing.T) {
	if a, b := contentionQuery(t, writeChecks()), contentionQuery(t, surgeChecks(time.Hour)); a != b {
		t.Fatalf("A が変わった:\n%s", b)
	}
	c := surgeChecks(time.Hour)
	c.WriteRepeat = config.WriteRepeat{}
	if contentionCollector(t, c).activitySurge() {
		t.Error("口を集めないソースで数えようとした")
	}
}

func TestActionSurgeDayValues(t *testing.T) {
	off := contentionRunWith(t, writeChecks(), surgeEvents(), day21(7, 0, 0), &memParts{})
	checks := surgeChecks(time.Hour)
	checks.ActionSurge.ExemptUsers = []config.UserExempt{{User: "user:44", Reason: "batch", Expires: "2026-10-21"}}
	on := contentionRunWith(t, checks, surgeEvents(), day21(7, 0, 0), &memParts{})
	users, extra := map[string]bool{}, 0
	for k, v := range on {
		if !strings.Contains(k, "action_surge") {
			if w, ok := off[k]; !ok || w != v {
				t.Errorf("ほかの値が変わった: %s %v → %v", k, w, v)
			}
			continue
		}
		extra++
		if strings.Contains(k, "203.0.113") {
			t.Errorf("送り元が残った: %s", k)
		}
		if f := strings.SplitN(k, "|", 3); f[1] == MetricActionSurgeOp {
			name, sig, part, c, ok := ParseSurgeCell(day21(0, 0, 0), f[2], v)
			if !ok || name != "close" || sig != "ab12" || part != "05:00|60" {
				t.Fatalf("読めない key: %s", k)
			}
			users[c.User] = true
			if c.User == "user:41" && (c.N != 2 || len(c.Sure) != 2) {
				t.Errorf("41: %+v", c)
			}
		}
	}
	if len(on)-extra != len(off) {
		t.Errorf("%d (うち action_surge %d)、書かない時 %d", len(on), extra, len(off))
	}
	if len(users) != 4 || !users["user:44"] {
		t.Errorf("数えた人: %v (断られた・見ただけ・別の口は数えない。除いた人の時刻は残す)", users)
	}
	if v := on["2026-10-21|"+MetricActionSurgePeak+"|close|60m|ab12"]; v != 3 {
		t.Errorf("窓の最大 %v, want 3 (除いた 1 人は数えない)", v)
	}
	if v, ok := on["2026-10-21|"+MetricActionSurgeRead+"|05:00|60"]; !ok || v != 0 {
		t.Error("読んだ部品の印が無い")
	}
}

func surgeRaw(user, at, at2, n string, more ...string) map[string]string {
	r := map[string]string{"t": "2026-10-21 05:00:00.000", "a_t": at, "a_t2": at2, activityHits: n, "user_kind": "user", "user_id": user, "ip": "203.0.113.1", activityWriteKey: "DELETE /account"}
	for i := 0; i+1 < len(more); i += 2 {
		r[more[i]] = more[i+1]
	}
	return r
}

func TestSurgeRow(t *testing.T) {
	h := day21(5, 0, 0)
	at := func(ms int64) int64 { return h.UnixMilli() + ms }
	const a, b = "2026-10-21 05:10:00.000", "2026-10-21 05:20:00.500"
	for _, x := range []struct {
		name               string
		a, b               string
		n, passed, unknown float64
		sure               string
		possible           [2]int64
		ok                 bool
	}{
		{"全部通った: 最初と最後がちょうどの時刻", a, b, 3, 3, 0, "600000-600000 1200500-1200500", [2]int64{600000, 1200500}, true},
		{"1 件だけなら最初が最後", a, "", 1, 1, 0, "600000-600000", [2]int64{600000, 600000}, true},
		{"最後の列が無い", a, "", 2, 2, 0, "600000-600000", [2]int64{600000, 3599999}, true},
		{"断りが混ざる: どれが通ったか分からない", a, b, 3, 1, 0, "600000-1200500", [2]int64{600000, 1200500}, true},
		{"通ったか分からない", a, b, 3, 0, 1, "", [2]int64{600000, 1200500}, true},
		{"全部断られた", a, b, 3, 0, 0, "", [2]int64{}, false},
		{"秒までの時刻", "2026-10-21 05:10:00", "", 1, 1, 0, "600000-600999", [2]int64{600000, 600999}, true},
		{"時刻が読めない", "x", "y", 2, 2, 0, "0-3599999", [2]int64{0, 3599999}, true},
		{"部品の外の時刻", "2026-10-21 04:10:00.000", b, 2, 2, 0, "1200500-1200500", [2]int64{0, 1200500}, true},
	} {
		sure, possible, ok := surgeRow(map[string]string{"a_t": x.a, "a_t2": x.b}, x.n, x.passed, x.unknown, h, time.Hour)
		var l []string
		for _, s := range sure {
			l = append(l, fmt.Sprintf("%d-%d", s.From-at(0), s.To-at(0)))
		}
		if ok != x.ok || strings.Join(l, " ") != x.sure || ok && possible != (SurgeSpan{at(x.possible[0]), at(x.possible[1])}) {
			t.Errorf("%s: %v %v %v", x.name, l, possible, ok)
		}
	}
}

// surgeSink は日の値を貯める。
type surgeSink struct{ m map[string]float64 }

func (s surgeSink) Emit(_ context.Context, r record.Record) error {
	if m, ok := r.(record.Metric); ok && strings.HasPrefix(m.Metric, "action_surge") {
		s.m[m.Date+"|"+m.Metric+"|"+m.Key] = m.Value
	}
	return nil
}

// 上限は行の名前の間で等しく分け、早いほうを残す。1 つの操作が多くても、ほかの操作の組は押し出されない。遅い分が増えても、前に残した組は変わらない。
func TestActionSurgeStoreLimit(t *testing.T) {
	checks := surgeChecks(3 * time.Hour)
	a := &checks.ActionSurge
	a.Matches = append(a.Matches, config.PaymentMatch{Name: "quit", At: []config.WriteRepeatOverride{{Path: "/quit", Methods: []string{"POST"}}}})
	quit := a.Rows[0]
	quit.Name = "quit"
	a.Rows = append(a.Rows, quit)
	c := contentionCollector(t, checks)
	part := func(hour, n int) store.PartSpan {
		rows := []map[string]string{{activityWriteRead: "1"}}
		for i := 0; i < n; i++ {
			at := day21(hour, 0, 0).Add(time.Duration(i) * time.Second).Format("2006-01-02 15:04:05.000")
			rows = append(rows, surgeRaw(fmt.Sprint(hour*10000+i), at, at, "1", "a_n_ok", "1"))
			rows[len(rows)-1]["t"] = day21(hour, 0, 0).Format("2006-01-02 15:04:05.000")
		}
		if hour == 7 {
			at := "2026-10-21 07:10:00.000"
			rows = append(rows, surgeRaw("1", at, at, "1", "a_n_ok", "1", activityWriteKey, "POST /quit", "t", "2026-10-21 07:00:00.000"))
		}
		return store.PartSpan{Start: day21(hour, 0, 0), Length: time.Hour, Rows: rows}
	}
	run := func(parts ...store.PartSpan) map[string]float64 {
		s := surgeSink{map[string]float64{}}
		if err := c.emitActionSurge(t.Context(), day21(0, 0, 0), day21(8, 0, 0), day21(0, 0, 0).Add(-24*time.Hour), parts, s); err != nil {
			t.Fatal(err)
		}
		return s.m
	}
	ops := func(m map[string]float64, name string) (out []string) {
		for k := range m {
			if strings.Contains(k, MetricActionSurgeOp+"|"+name) {
				out = append(out, k)
			}
		}
		sort.Strings(out)
		return out
	}
	two, three := run(part(5, 1500), part(6, 1400)), run(part(5, 1500), part(6, 1400), part(7, 1500))
	if n := len(ops(three, "close")); n != surgeStoreTop/2 || strings.Join(ops(two, "close"), " ") != strings.Join(ops(three, "close"), " ") {
		t.Errorf("close の組 %d (後の時刻の分で変わらない)", n)
	}
	if n := len(ops(three, "quit")); n != 1 {
		t.Errorf("quit の組 %d: ほかの操作に押し出された", n)
	}
	day := "2026-10-21|"
	if a, b := two[day+MetricActionSurgeCut+"|close|ab12"], three[day+MetricActionSurgeCut+"|close|ab12"]; a != 400 || b != 1900 {
		t.Errorf("落とした数 %v %v", a, b)
	}
	if v := three[day+MetricActionSurgePeak+"|close|180m|ab12"]; v != 4400 {
		t.Errorf("窓の最大 %v: 上限で落とす前の行から作る", v)
	}
}

// 24 時間の窓は、手元の部品を前の日までさかのぼって数える。切れた部品・口を読んだ印の無い部品も見分ける。
func TestActionSurgeLooksBack(t *testing.T) {
	c := contentionCollector(t, surgeChecks(24*time.Hour))
	row := func(hour time.Time, user string) store.PartSpan {
		at := hour.Add(10 * time.Minute).Format("2006-01-02 15:04:05.000")
		return store.PartSpan{Start: hour, Length: time.Hour, Rows: []map[string]string{{activityWriteRead: "1"},
			surgeRaw(user, at, at, "1", "a_n_ok", "1", "t", hour.Format("2006-01-02 15:04:05.000"))}}
	}
	parts := &memParts{}
	for _, p := range []store.PartSpan{row(day21(0, 0, 0).Add(-6*time.Hour), "1"), row(day21(0, 0, 0).Add(-30*time.Hour), "9")} {
		if err := parts.PutPart(t.Context(), "web", ActivityPartsQuery, p.Start, p.Length, p.Rows, 3); err != nil {
			t.Fatal(err)
		}
	}
	c.Parts = parts
	cut := row(day21(3, 0, 0), "2")
	cut.Rows[1][activityTrunc] = "1"
	old := row(day21(4, 0, 0), "3")
	old.Rows = old.Rows[1:]
	s := surgeSink{map[string]float64{}}
	if err := c.emitActionSurge(t.Context(), day21(0, 0, 0), day21(8, 0, 0), day21(0, 0, 0), []store.PartSpan{cut, old}, s); err != nil {
		t.Fatal(err)
	}
	if v := s.m["2026-10-21|"+MetricActionSurgePeak+"|close|1440m|ab12"]; v != 2 {
		t.Errorf("窓の最大 %v, want 2 (前の日の 18 時の 1 人と、今日の 1 人)", v)
	}
	for k, v := range s.m {
		if !strings.HasPrefix(k, "2026-10-21") || strings.Contains(k, MetricActionSurgeRead) && (!strings.HasSuffix(k, "03:00|60") || v != 1) {
			t.Errorf("%s %v", k, v)
		}
	}
}

// 乱数の要求を、利用者・送り元・部品で束ねた行から数えた窓の最大は、1 件ずつ数えた本当の最大を超えない。全部が通ってばらけていれば一致する。
func TestSurgePeakNeverOverTheTruth(t *testing.T) {
	cfg := surgeChecks(time.Hour).ActionSurge
	for seed := int64(1); seed <= 300; seed++ {
		r := rand.New(rand.NewSource(seed))
		length := time.Hour
		if seed%2 == 0 {
			length = 15 * time.Minute
		}
		type row struct {
			part       int64
			user, addr int
		}
		type count struct {
			first, last int64
			n, passed   int
		}
		base, size := day21(0, 0, 0).UnixMilli(), length.Milliseconds()
		rows := map[row]*count{}
		type pass struct {
			user int
			at   int64
		}
		var passes []pass
		allPass := seed%3 == 0
		for i := 0; i < 1+r.Intn(120); i++ {
			at, user := base+r.Int63n(4*3600_000), r.Intn(20)
			k := row{(at - base) / size, user, r.Intn(3)}
			v := rows[k]
			if v == nil {
				v = &count{first: at, last: at}
				rows[k] = v
			}
			v.first, v.last, v.n = min(v.first, at), max(v.last, at), v.n+1
			if allPass || r.Intn(3) > 0 {
				v.passed++
				passes = append(passes, pass{user, at})
			}
		}
		parts := map[int64]*store.PartSpan{}
		text := func(ms int64) string { return time.UnixMilli(ms).UTC().Format("2006-01-02 15:04:05.000") }
		for k, v := range rows {
			start := time.UnixMilli(base + k.part*size).UTC()
			if parts[k.part] == nil {
				parts[k.part] = &store.PartSpan{Start: start, Length: length, Rows: []map[string]string{{activityWriteRead: "1"}}}
			}
			parts[k.part].Rows = append(parts[k.part].Rows, surgeRaw(fmt.Sprint(k.user), text(v.first), text(v.last), fmt.Sprint(v.n),
				"a_n_ok", fmt.Sprint(v.passed), activityWrite4xx, fmt.Sprint(v.n-v.passed), "t", text(start.Truncate(time.Hour).UnixMilli())))
		}
		var spans []store.PartSpan
		for _, p := range parts {
			spans = append(spans, *p)
		}
		in := readSurge(cfg, false, day21(0, 0, 0), day21(4, 0, 0), spans)
		var cells []SurgeCell
		for p, m := range in.cells {
			for k, c := range m {
				_, _, part, back, ok := ParseSurgeCell(p.start, surgeCellKey(k.name, "ab12", p, *c), c.N)
				if !ok || part != p.key() || fmt.Sprint(back) != fmt.Sprint(*c) {
					t.Fatalf("種 %d: 書いて読むと変わった: %+v %+v", seed, *c, back)
				}
				cells = append(cells, *c)
			}
		}
		for _, w := range []int64{15 * 60_000, 3600_000, 3 * 3600_000} {
			most := 0
			for _, end := range passes {
				in := map[int]bool{}
				for _, p := range passes {
					if p.at > end.at-w && p.at <= end.at {
						in[p.user] = true
					}
				}
				most = max(most, len(in))
			}
			got := SurgePeak(cells, w, base, base+24*3600_000)
			if got > most || allPass && w >= size && got < most*2/3 || len(passes) > 0 && w >= size && got == 0 {
				t.Fatalf("種 %d、窓 %d 分: 下限 %d、本当 %d", seed, w/60_000, got, most)
			}
		}
	}
}

// 部品の行 (ログ由来の値) と key をどう壊しても、パニックせず、幅は部品の中に収まり、確かな幅は在りうる幅の中に在る。書いた key は同じ物に読める。
func FuzzSurgeRows(f *testing.F) {
	f.Add("2026-10-21 05:10:00.000", "2026-10-21 05:20:00.000", "6", "6", "", "42", "close|ab12|user:42|05:00|60|1-1||1-1", false)
	f.Add("2026-10-21 05:10:00", "", "1", "1", "", "42", "close|ab12|user:42|05:00|15|0-9|899999-899999|0-899999", true)
	f.Add("1792559400000", "9e99", "1e300", "NaN", "-4", "a|b", "close|ab12|user:42|05:15|60|9-1||0--1", false)
	cfg := surgeChecks(time.Hour).ActionSurge
	h := day21(5, 0, 0)
	check := func(t *testing.T, c SurgeCell, lo, hi int64) {
		for _, s := range append([]SurgeSpan{c.Possible}, c.Sure...) {
			if s.From < lo || s.To >= hi || s.From > s.To || s.From < c.Possible.From || s.To > c.Possible.To {
				t.Fatalf("幅 %+v が [%d, %d) の外", c, lo, hi)
			}
		}
		if len(c.Sure) > 2 || (len(c.Sure) > 0) != (c.N >= 1) || !(c.N >= 0) || c.N > maxRequestCount {
			t.Fatalf("%+v", c)
		}
	}
	f.Fuzz(func(t *testing.T, a, b, n, ok, s4, user, key string, quarter bool) {
		length := time.Hour
		if quarter {
			length = 15 * time.Minute
		}
		raw := func(a, b string) map[string]string {
			r := surgeRaw(user, a, b, n, "a_n_ok", ok, activityWrite4xx, s4)
			r[activityWriteRead] = "1"
			return r
		}
		in := readSurge(cfg, false, day21(0, 0, 0), day21(7, 0, 0), []store.PartSpan{{Start: h, Length: length, Rows: []map[string]string{raw(a, b), raw(b, a), raw(a, a)}}})
		for p, m := range in.cells {
			for k, c := range m {
				check(t, *c, h.UnixMilli(), h.Add(length).UnixMilli())
				if _, _, _, back, ok := ParseSurgeCell(p.start, surgeCellKey(k.name, "ab12", p, *c), c.N); !ok || fmt.Sprint(back) != fmt.Sprint(*c) {
					t.Fatalf("書いて読むと変わった: %+v %+v %v", *c, back, ok)
				}
				SurgePeak([]SurgeCell{*c}, 3600_000, day21(0, 0, 0).UnixMilli(), day21(7, 0, 0).UnixMilli())
			}
		}
		if _, _, _, c, ok := ParseSurgeCell(day21(0, 0, 0), key, num(n)); ok {
			check(t, c, day21(0, 0, 0).UnixMilli(), day21(0, 0, 0).AddDate(0, 0, 1).UnixMilli())
		}
	})
}
