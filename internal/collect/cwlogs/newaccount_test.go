package cwlogs

import (
	"context"
	"fmt"
	"math"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// new_account_activity (ADR 0174) の材料。値はすべて架空。実 AWS には接続しない (cwlogstest.Sim)。

func newAccChecks(within time.Duration, min int) config.Checks {
	c := writeChecks()
	c.SignupBurst.Sources = []string{"web"}
	c.NewAccountActivity = config.NewAccountActivity{Sources: []string{"web"}, MaxFindingsPerDay: 50,
		Matches: []config.PaymentMatch{{Name: "payout", At: []config.WriteRepeatOverride{{Path: "/payouts", Methods: []string{"POST"}}}}},
		Rows:    []config.NewAccountLine{{Name: "payout", Within: within, MinCount: min, Severity: "high", Sig: "ab12"}}}
	return c
}

func newAccEvents() []cwlogstest.Event {
	var ev []cwlogstest.Event
	n := 700
	add := func(at time.Time, uri, line string, status int) {
		n++
		ev = append(ev, userReq(at, rid(n), "POST", uri, "203.0.113.7", status, line)...)
	}
	signup := func(at time.Time, user int) {
		add(at, "/users", fmt.Sprintf("signup result=success kind=user id=%d via=form", user), 302)
	}
	act := func(at time.Time, uri string, user, status int) {
		add(at, uri, fmt.Sprintf("actor kind=user id=%d", user), status)
	}
	signup(day21(3, 50, 0), 41)
	act(day21(3, 55, 0), "/payouts", 41, 200)
	act(day21(4, 5, 0), "/payouts", 41, 200)
	signup(day21(3, 10, 0), 42) // 断られただけ
	act(day21(3, 11, 0), "/payouts", 42, 422)
	act(day21(3, 12, 0), "/payouts", 42, 422)
	signup(day21(3, 20, 0), 43) // 別の口
	act(day21(3, 21, 0), "/items", 43, 200)
	act(day21(3, 30, 0), "/payouts", 44, 200) // 前からいる人
	act(day21(3, 31, 0), "/payouts", 44, 200)
	return ev
}

func TestNewAccountKeepsTheQuery(t *testing.T) {
	base := newAccChecks(time.Hour, 2)
	base.NewAccountActivity = config.NewAccountActivity{}
	if a, b := contentionQuery(t, base), contentionQuery(t, newAccChecks(time.Hour, 2)); a != b {
		t.Fatalf("A が変わった:\n%s", b)
	}
	c := newAccChecks(time.Hour, 2)
	c.WriteRepeat = config.WriteRepeat{}
	d := newAccChecks(time.Hour, 2)
	d.SignupBurst.Sources = nil
	if contentionCollector(t, c).activityNewAccount() || contentionCollector(t, d).activityNewAccount() {
		t.Error("材料の片方が無いソースで数えようとした")
	}
}

func TestNewAccountDayValues(t *testing.T) {
	base := newAccChecks(time.Hour, 2)
	base.NewAccountActivity = config.NewAccountActivity{}
	off := contentionRunWith(t, base, newAccEvents(), day21(7, 0, 0), &memParts{})
	on := contentionRunWith(t, newAccChecks(time.Hour, 2), newAccEvents(), day21(7, 0, 0), &memParts{})
	var hits []string
	stored := map[string]float64{}
	for k, v := range on {
		if !strings.Contains(k, "|new_account_") {
			if w, ok := off[k]; !ok || w != v {
				t.Errorf("ほかの値が変わった: %s %v → %v", k, w, v)
			}
			continue
		}
		if f := strings.SplitN(k, "|", 3); f[1] == MetricNewAccountHit {
			stored[f[2]] = v
		}
	}
	for k, h := range NewAccountHits(day21(0, 0, 0), stored) {
		hits = append(hits, fmt.Sprintf("%s %s %s %s %s %v-%v", k.Name, k.User, h.IP, time.UnixMilli(h.Signup).UTC().Format("15:04"), time.UnixMilli(h.Reached).UTC().Format("15:04"), h.N, h.Max))
	}
	if len(stored) != 4 {
		t.Errorf("残した値: %v", stored)
	}
	if got := strings.Join(hits, "\n"); got != "payout user:41 203.0.113.7 03:50 04:05 2-2" {
		t.Errorf("届いた人:\n%s", got)
	}
	if v, ok := on["2026-10-21|"+MetricNewAccountRows+"|payout|ab12"]; !ok || v != 1 {
		t.Errorf("数えた印: %v %v", v, ok)
	}
	if v, ok := on["2026-10-21|"+MetricNewAccountRead+"|03:00|60"]; !ok || v != 0 {
		t.Error("読んだ部品の印が無い")
	}
}

func newAccPart(start time.Time, rows ...map[string]string) store.PartSpan {
	for _, r := range rows {
		r["t"] = start.Truncate(time.Hour).Format("2006-01-02 15:04:05.000")
	}
	return store.PartSpan{Start: start, Length: time.Hour, Rows: append([]map[string]string{{activityWriteRead: "1"}}, rows...)}
}

func newAccText(at time.Time) string { return at.Format("2006-01-02 15:04:05.000") }

func newAccSignupRow(user string, at time.Time) map[string]string {
	return map[string]string{"a_t": newAccText(at), "a_t2": newAccText(at), activityHits: "1", "a_n_ok": "1", "a_skind": "user", "a_sid": user, "ip": "203.0.113.1", activityWriteKey: "POST /users"}
}

func newAccOpRow(user string, first, last time.Time, n int, more ...string) map[string]string {
	return surgeRaw(user, newAccText(first), newAccText(last), fmt.Sprint(n), append([]string{"a_n_ok", fmt.Sprint(n), activityWriteKey, "POST /payouts"}, more...)...)
}

// newAccEmit は、部品 parts から [from, to) の日の値を作る。
func newAccEmit(t *testing.T, c *Collector, from, to time.Time, parts ...store.PartSpan) map[string]float64 {
	t.Helper()
	m := map[string]float64{}
	if err := c.emitNewAccount(t.Context(), from, to, parts, collect.SinkFunc(func(_ context.Context, r record.Record) error {
		if v, ok := r.(record.Metric); ok {
			m[v.Date+"|"+v.Metric+"|"+v.Key] = v.Value
		}
		return nil
	})); err != nil {
		t.Fatal(err)
	}
	return m
}

// 登録の次の日の操作も、登録の日の値に入る。過ぎた日だけを作り直す時は、その先の手元の部品まで読むので、数が減らない。
func TestNewAccountAcrossMidnight(t *testing.T) {
	c := contentionCollector(t, newAccChecks(2*time.Hour, 2))
	c.Parts = &memParts{}
	mid := day21(0, 0, 0).AddDate(0, 0, 1)
	night := newAccPart(mid.Add(-time.Hour), newAccSignupRow("41", mid.Add(-30*time.Minute)), newAccOpRow("41", mid.Add(-20*time.Minute), mid.Add(-20*time.Minute), 1))
	next := newAccPart(mid, newAccOpRow("41", mid.Add(10*time.Minute), mid.Add(10*time.Minute), 1))
	count := func(m map[string]float64) (out string) {
		for k, v := range m {
			if strings.Contains(k, MetricNewAccountHit) && strings.HasSuffix(k, "|n") {
				out += fmt.Sprintf("%s=%v ", k[:10], v)
			}
		}
		return strings.TrimSpace(out)
	}
	if got := count(newAccEmit(t, c, day21(0, 0, 0), mid, night)); got != "" {
		t.Errorf("1 回だけなのに出た: %s", got)
	}
	both := newAccEmit(t, c, day21(0, 0, 0), mid.Add(time.Hour), night, next)
	if got := count(both); got != "2026-10-21=2" {
		t.Errorf("次の日の操作を足した値: %s", got)
	}
	if err := c.Parts.PutPart(t.Context(), "web", ActivityPartsQuery, next.Start, next.Length, next.Rows, 3); err != nil {
		t.Fatal(err)
	}
	again := newAccEmit(t, c, day21(0, 0, 0), mid, night)
	if got := count(again); got != "2026-10-21=2" {
		t.Errorf("過ぎた日だけを作り直した値: %s", got)
	}
	for k := range again {
		if strings.HasPrefix(k, "2026-10-22") {
			t.Errorf("作り直す範囲の外の日の値を出した: %s", k)
		}
	}
}

// 数え方: 登録より前・within より後は数えない。断りの混ざった行・境にかかる行は、確かな数と在りうる数に分ける。
func TestCountNewAccount(t *testing.T) {
	up := day21(5, 10, 0)
	at := SurgeSpan{up.UnixMilli(), up.UnixMilli()}
	m := func(i int) time.Time { return up.Add(time.Duration(i) * time.Minute) }
	read := func(rows ...map[string]string) (out []writeAction) {
		by := map[time.Time][]map[string]string{}
		for _, r := range rows {
			s, _ := parseTime(r["a_t"])
			by[s.Truncate(time.Hour)] = append(by[s.Truncate(time.Hour)], r)
		}
		for h, l := range by {
			eachWriteAction(func(string) string { return "payout" }, false, day21(0, 0, 0), day21(23, 0, 0), []store.PartSpan{newAccPart(h, l...)}, func(a writeAction) { out = append(out, a) })
		}
		return out
	}
	for _, x := range []struct {
		name    string
		ops     []writeAction
		need    int
		n, most float64
		reached int // 登録からの分。-1 は届かない
	}{
		{"無い", nil, 1, 0, 0, -1},
		{"1 回", read(newAccOpRow("1", m(5), m(5), 1)), 1, 1, 1, 5},
		{"登録より前", read(newAccOpRow("1", m(-5), m(-5), 1)), 1, 0, 0, -1},
		{"境のちょうど外", read(newAccOpRow("1", m(60), m(60), 1)), 1, 0, 0, -1},
		{"境の 1 ミリ秒内", read(newAccOpRow("1", m(60).Add(-time.Millisecond), m(60).Add(-time.Millisecond), 1)), 1, 1, 1, 59},
		{"5 回のうち 1 回目", read(newAccOpRow("1", m(5), m(15), 5)), 1, 5, 5, 5},
		{"5 回のうち 2 回目は、行の最後の時刻", read(newAccOpRow("1", m(5), m(15), 5)), 2, 5, 5, 15},
		{"部品をまたぐ", read(newAccOpRow("1", m(5), m(15), 2), newAccOpRow("1", m(52), m(53), 2)), 3, 4, 4, 52},
		{"境にかかる行", read(newAccOpRow("1", m(52), m(70), 5)), 2, 1, 4, -1},
		{"最後の 1 回が境のちょうど外", read(newAccOpRow("1", m(52), m(60), 3)), 3, 1, 2, -1},
		{"断りの混ざった行の 1 回目は、行の最後の時刻", read(newAccOpRow("1", m(5), m(15), 5, "a_n_ok", "2", activityWrite4xx, "3")), 1, 2, 2, 15},
		{"断りの混ざった行", read(newAccOpRow("1", m(5), m(15), 5, "a_n_ok", "2", activityWrite4xx, "3")), 2, 2, 2, 15},
		{"断りが混ざって境にかかる行", read(newAccOpRow("1", m(52), m(70), 5, "a_n_ok", "2", activityWrite4xx, "3")), 1, 0, 2, -1},
		{"通ったか分からない", read(newAccOpRow("1", m(5), m(15), 5, "a_n_ok", "0")), 1, 0, 5, -1},
	} {
		n, most, reached := countNewAccount(x.ops, at, time.Hour.Milliseconds(), x.need)
		got := -1
		if reached > 0 {
			got = int((reached - at.From) / 60_000)
		}
		if n != x.n || most != x.most || got != x.reached {
			t.Errorf("%s: %v〜%v %d 分, want %v〜%v %d 分", x.name, n, most, got, x.n, x.most, x.reached)
		}
	}
}

// 乱数の要求を部品の行に束ねて数えた下限と上限は、1 件ずつ数えた本当の数をはさむ。届いた時刻は、本当に届いた時刻より早くならない。
// 後の要求が増えても、前に届いた時刻は変わらない。
func TestCountNewAccountBounds(t *testing.T) {
	for seed := int64(1); seed <= 400; seed++ {
		r := rand.New(rand.NewSource(seed))
		size := []int64{3600_000, 900_000}[seed%2]
		base, w, need := day21(0, 0, 0).UnixMilli(), int64(15+r.Intn(200))*60_000, 1+r.Intn(5)
		up := base + r.Int63n(3600_000)
		type req struct {
			at int64
			ok bool
		}
		var reqs []req
		for i := 0; i < r.Intn(25); i++ {
			reqs = append(reqs, req{up + r.Int63n(4*3600_000), r.Intn(4) > 0})
		}
		count := func(limit int64) (n, most float64, reached int64) {
			type row struct {
				first, last int64
				n, ok       int
			}
			rows := map[int64]*row{}
			for _, q := range reqs {
				k := (q.at - base) / size
				if k >= limit {
					continue
				}
				if rows[k] == nil {
					rows[k] = &row{first: q.at, last: q.at}
				}
				v := rows[k]
				if v.first, v.last, v.n = min(v.first, q.at), max(v.last, q.at), v.n+1; q.ok {
					v.ok++
				}
			}
			var ops []writeAction
			for k, v := range rows {
				start := time.UnixMilli(base + k*size).UTC()
				raw := newAccOpRow("1", time.UnixMilli(v.first).UTC(), time.UnixMilli(v.last).UTC(), v.n, "a_n_ok", fmt.Sprint(v.ok), activityWrite4xx, fmt.Sprint(v.n-v.ok))
				p := newAccPart(start, raw)
				p.Length = time.Duration(size) * time.Millisecond
				eachWriteAction(func(string) string { return "payout" }, false, day21(0, 0, 0), day21(23, 0, 0), []store.PartSpan{p}, func(a writeAction) { ops = append(ops, a) })
			}
			return countNewAccount(ops, SurgeSpan{up, up}, w, need)
		}
		truth, when := 0, int64(0)
		var times []int64
		for _, q := range reqs {
			if q.ok && q.at < up+w {
				truth++
				times = append(times, q.at)
			}
		}
		for _, x := range times {
			k := 0
			for _, y := range times {
				if y <= x {
					k++
				}
			}
			if k >= need && (when == 0 || x < when) {
				when = x
			}
		}
		n, most, reached := count(1 << 40)
		if n > float64(truth) || most < float64(truth) || (reached > 0) != (n >= float64(need)) || reached > 0 && reached < when {
			t.Fatalf("seed %d: %v〜%v (本当は %d)、届いた %d (本当は %d)", seed, n, most, truth, reached, when)
		}
		for limit := int64(1); limit < 20; limit++ {
			if _, _, early := count(limit); early > 0 && early != reached {
				t.Fatalf("seed %d: 後の要求で、届いた時刻が %d から %d に変わった", seed, early, reached)
			}
		}
	}
}

// 登録の要求そのものは、操作に書いた口でも数えない (登録と同時にログインした行は、利用者の番号も持つ)。
func TestNewAccountSkipsTheSignupItself(t *testing.T) {
	c := contentionCollector(t, newAccChecks(time.Hour, 1))
	c.Parts = &memParts{}
	up := newAccSignupRow("41", day21(5, 10, 0))
	up["user_kind"], up["user_id"], up[activityWriteKey] = "user", "41", "POST /payouts"
	if m := newAccEmit(t, c, day21(0, 0, 0), day21(6, 0, 0), newAccPart(day21(5, 0, 0), up)); m["2026-10-21|"+MetricNewAccountRows+"|payout|ab12"] != 0 || len(m) != 4 {
		t.Errorf("登録だけの人: %v", m)
	}
}

// 読んだ部品の印: 行の上限で切れた部品は 1、口の列の無い旧い部品には印を付けない (読んでいないのと同じに見せる)。
func TestNewAccountReadMarks(t *testing.T) {
	c := contentionCollector(t, newAccChecks(time.Hour, 1))
	c.Parts = &memParts{}
	cut, old := newAccPart(day21(4, 0, 0), newAccSignupRow("41", day21(4, 10, 0))), newAccPart(day21(5, 0, 0), newAccSignupRow("42", day21(5, 10, 0)))
	cut.Rows[1][activityTrunc] = "1"
	old.Rows = old.Rows[1:]
	m := newAccEmit(t, c, day21(0, 0, 0), day21(7, 0, 0), newAccPart(day21(3, 0, 0)), cut, old)
	got := ""
	for _, h := range []string{"03", "04", "05"} {
		v, ok := m["2026-10-21|"+MetricNewAccountRead+"|"+h+":00|60"]
		got += fmt.Sprintf("%s:%v/%v ", h, ok, v)
	}
	if got != "03:true/0 04:true/1 05:false/0 " {
		t.Errorf("印: %s", got)
	}
}

// 1 日の上限: 確かに届いた人を先に、早い順に残す。残さなかった数は、届いた日ごとに出す。ほかの操作の枠は押し出さない。
func TestNewAccountStoreLimit(t *testing.T) {
	checks := newAccChecks(time.Hour, 1)
	a := &checks.NewAccountActivity
	a.Matches = append(a.Matches, config.PaymentMatch{Name: "card", At: []config.WriteRepeatOverride{{Path: "/cards", Methods: []string{"POST"}}}})
	card := a.Rows[0]
	card.Name = "card"
	a.Rows = append(a.Rows, card)
	c := contentionCollector(t, checks)
	c.Parts = &memParts{}
	var rows []map[string]string
	for i := 0; i < 2600; i++ {
		at := day21(5, 0, 0).Add(time.Duration(i) * time.Second)
		rows = append(rows, newAccSignupRow(fmt.Sprint(1000+i), at), newAccOpRow(fmt.Sprint(1000+i), at.Add(time.Second), at.Add(time.Second), 1))
	}
	rows = append(rows, newAccOpRow("3599", day21(5, 50, 0), day21(5, 50, 0), 1, activityWriteKey, "POST /cards"))
	for i := 0; i < 10; i++ { // 早いが、確かには言えない人
		at := day21(5, 0, i)
		rows = append(rows, newAccSignupRow(fmt.Sprint(900+i), at), newAccOpRow(fmt.Sprint(900+i), at, at.Add(time.Second), 2, "a_n_ok", "0"))
	}
	maybe := newAccOpRow("1000", day21(5, 1, 0), day21(5, 2, 0), 3, "a_n_ok", "0", activityWriteKey, "POST /cards")
	m := newAccEmit(t, c, day21(0, 0, 0), day21(6, 0, 0), newAccPart(day21(5, 0, 0), append(rows, maybe)...))
	n := map[string]int{}
	for k := range m {
		if f := strings.Split(k, "|"); f[1] == MetricNewAccountHit && f[5] == "n" {
			n[f[2]]++
			if f[2] == "payout" && (f[4] >= "user:3500" || len(f[4]) < len("user:1000")) {
				t.Fatalf("遅い人を残した: %s", k)
			}
		}
	}
	if n["payout"] != 2500 || n["card"] != 2 || m["2026-10-21|"+MetricNewAccountCut+"|payout|ab12|2026-10-21"] != 100 || m["2026-10-21|"+MetricNewAccountCut+"|payout|ab12|"] != 10 || m["2026-10-21|"+MetricNewAccountRows+"|payout|ab12"] != 2600 {
		t.Errorf("残した数 %v、落とした数と届いた人の数が違う", n)
	}
}

// 後の部品で数や時刻が変わっても、key は変わらない (日の値は上書きされるだけなので、key が変わると古い値が残る)。もっと早い登録が遅れて届けば、早いほうを使う。
func TestNewAccountKeyIsStable(t *testing.T) {
	k, day := NewAccountKey{"payout", "ab12", "user:41"}, day21(0, 0, 0)
	at := day21(5, 0, 0).UnixMilli()
	stored := map[string]float64{}
	for _, h := range []NewAccountHit{{IP: "203.0.113.7", Signup: at, N: 0, Max: 2}, {IP: "203.0.113.7", Signup: at, N: 3, Max: 4, Reached: at + 60_000}, {IP: "2001:db8::1", Signup: at - 9, N: 4, Max: 4, Reached: at + 50_000, Low: at + 20_000, Group: at + 30_000, GroupN: 3}} {
		for key, v := range newAccountFields(k, h, true) {
			stored[key] = v
		}
		if got := NewAccountHits(day, stored); len(got) != 1 || got[k] != h {
			t.Fatalf("%+v を足した後: %+v", h, got)
		}
	}
	delete(stored, "payout|ab12|user:41|max")
	if got := NewAccountHits(day, stored); len(got) != 0 {
		t.Errorf("欄の欠けた物を読んだ: %+v", got)
	}
}

func FuzzNewAccountHit(f *testing.F) {
	f.Add("user:41", "from=203.0.113.7", 1792562400000.0, 2.0, 2.0, 1792562700000.0, 1792562500000.0, 1792562600000.0, 3.0)
	f.Add("user:41", "from=", 1792562400000.0, 0.0, 3.0, 0.0, 0.0, 0.0, 0.0)
	f.Add("user:41|x", "from=x", -1.0, math.NaN(), math.Inf(1), 1.0, 1e300, -5.0, 1.5)
	f.Fuzz(func(t *testing.T, user, from string, signup, n, most, reached, low, group, people float64) {
		day, at := day21(0, 0, 0), "payout|ab12|"+user+"|"
		for k, h := range NewAccountHits(day, map[string]float64{at + from: signup, at + "n": n, at + "max": most, at + "reached": reached, at + "low": low, at + "group": group, at + "group_n": people}) {
			if h.Signup < day.UnixMilli() || h.Signup >= day.AddDate(0, 0, 1).UnixMilli() || h.Reached != 0 && (h.Reached < h.Signup || h.Reached >= h.Signup+24*3600_000 || h.N < 1) || !(h.N >= 0 && h.Max >= h.N && h.Max >= 1) {
				t.Fatalf("範囲の外の値: %+v %+v", k, h)
			}
			for _, v := range []int64{h.Low, h.Group} {
				if v != 0 && (v < h.Signup || v >= h.Signup+24*3600_000) {
					t.Fatalf("集まりの時刻が範囲の外: %+v %+v", k, h)
				}
			}
			if h.Low > 0 && h.N < 1 || h.Group > 0 && h.GroupN < 2 {
				t.Fatalf("在りえない集まり: %+v %+v", k, h)
			}
			if again := NewAccountHits(day, newAccountFields(k, h, true)); len(again) != 1 || again[k] != h {
				t.Fatalf("書いた物が同じに読めない: %+v %+v → %+v", k, h, again)
			}
		}
	})
}
