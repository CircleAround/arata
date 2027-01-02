package checks

import (
	"context"
	"fmt"
	"math"
	"math/rand"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/report/schema"
	"github.com/CircleAround/arata/internal/store"
)

// 見張りの一覧の例外 (except。ADR 0166 の 4 節)。値はすべて架空。

// exceptSeed は、手で並べた日の値 (ストアを開かない)。
type exceptSeed struct {
	onlyMetrics
	known []store.UserSource
}

func (q *exceptSeed) UserSources(context.Context, string, []string) ([]store.UserSource, int64, error) {
	return q.known, sec(0) - 60*86400, nil
}

func (q *exceptSeed) put(at time.Time, source, metric, key string, v float64) {
	q.ms = append(q.ms, record.Metric{Date: at.UTC().Format(record.DateLayout), Source: source, Metric: metric, Key: key, Value: v})
}

func (q *exceptSeed) write(at time.Time, user, ep string, n float64) {
	hh := at.Format("15")
	q.put(at, "web", cwlogs.MetricWriteRepeatHour, user+"|"+hh+"|"+cwlogs.WriteRepeatN+"|"+ep, n)
	q.put(at, "web", cwlogs.MetricWriteRepeatHour, user+"|"+hh+"|"+cwlogs.WriteRepeatPaths+"|"+ep, 1)
	q.put(at, "web", cwlogs.MetricWriteRepeatHoursRead, hh, 0)
}

// long は稼働した 1 時間。ops は口の内訳。
func (q *exceptSeed) long(at time.Time, user string, total float64, ops map[string]float64) {
	hh := at.Format("15")
	q.put(at, "web", cwlogs.MetricLongActivityHoursRead, hh, 0)
	q.put(at, "web", cwlogs.MetricLongActivityHour, user+"|"+hh, total)
	for ep, n := range ops {
		q.put(at, "web", cwlogs.MetricLongActivityTop, user+"|"+hh+"|"+ep, n)
	}
}

func (q *exceptSeed) pay(form, name, user string, n float64, first, last time.Time) {
	h := first.Truncate(time.Hour)
	low := math.Ceil(n / float64(last.Sub(first)/(10*time.Minute)+1)) // 散らばっていれば、1 つの窓に必ず入るのは一部だけ
	for f, v := range map[string]float64{"n": n, "low": low, "high": n, "first": float64(first.UnixMilli()), "last": float64(last.UnixMilli())} {
		q.put(h, "web", cwlogs.MetricPaymentCell, strings.Join([]string{form, name, user, h.Format("15:04"), "60", f}, "|"), v)
	}
	q.put(h, "web", cwlogs.MetricPaymentRead, h.Format("15:04")+"|60", 0)
}

func (q *exceptSeed) done(user string, at time.Time) {
	h := at.Truncate(time.Hour)
	for f, v := range map[string]float64{"ok": 1, "first": float64(at.UnixMilli()), "last": float64(at.UnixMilli()), "from": float64(at.UnixMilli()), "to": float64(at.UnixMilli())} {
		q.put(h, "web", cwlogs.MetricPaymentCell, strings.Join([]string{cwlogs.PaymentDoneForm, "card", user, h.Format("15:04"), "60", f}, "|"), v)
	}
}

func (q *exceptSeed) direct(at time.Time, ip string, ok, s4 float64) {
	h := at.Truncate(time.Hour)
	v := map[string]float64{"ok": ok, "s4": s4, "s5": 0, "first": float64(at.UnixMilli()), "last": float64(at.UnixMilli())}
	if ok > 0 {
		v["pass"] = v["first"]
	}
	for f, x := range v {
		q.put(h, "web", cwlogs.MetricPaymentDirect, strings.Join([]string{"hook", ip, h.Format("15:04"), "60", f}, "|"), x)
	}
	q.put(h, "web", cwlogs.MetricPaymentDirectRead, h.Format("15:04")+"|60", 0)
}

func (q *exceptSeed) login(at time.Time, user, ip string) {
	q.put(at, "app", cwlogs.MetricFollowupLogins, fmt.Sprintf("%s|%s|%d", user, ip, at.Unix()), float64(at.Unix()))
}

func (q *exceptSeed) op(metric string, at time.Time, user, name string, n float64) {
	q.put(at, "app", metric, fmt.Sprintf("%s|%s|%d|%d", user, name, at.Unix(), at.Unix()), n)
}

func exceptHit(use, ep string) (bool, bool) { hit := use == "pay" && ep == wrPay; return hit, hit }

func exc(id, target, use string, from, to time.Time) Exception {
	return Exception{ID: id, Target: target, Use: use, From: from, Expires: to}
}

func sevs(obs []Observation) string {
	var out []string
	for _, o := range obs {
		out = append(out, o.Key+" "+string(o.Severity))
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}

func applyEx(t testing.TB, c Excepter, q store.Query, w collect.Window, xs ...Exception) (raw, kept []Observation, rows []schema.WatchExcepted) {
	t.Helper()
	al := &allowlist.List{}
	raw, _, err := c.EvaluateWithNotes(context.Background(), q, w, al)
	if err != nil {
		t.Fatal(err)
	}
	kept, rows, err = ApplyExceptions(context.Background(), c, &ExceptInput{ByCheck: map[string][]Exception{c.Name(): xs}, Hit: exceptHit}, raw, q, w, al)
	if err != nil {
		t.Fatal(err)
	}
	return raw, kept, rows
}

func exHour(day, h int) time.Time { return time.Date(2026, 10, day, h, 0, 0, 0, time.UTC) }

// 書いた口だけが消え、ほかの口・ほかの人は残る。1 時間ごとの数なので、期間に全部入る時だけ外す。
func TestExceptWriteRepeat(t *testing.T) {
	q := &exceptSeed{}
	q.write(exHour(21, 5), "user:42", wrPay, 400)
	q.write(exHour(21, 6), "user:42", wrPay, 400)
	q.write(exHour(21, 6), "user:42", wrCard, 400)
	q.write(exHour(21, 6), "user:43", wrPay, 400)
	w := collect.Window{From: exHour(21, 6), To: exHour(21, 9)}
	both := exc("e-1", "user:42", "pay", exHour(21, 0), exHour(21, 7))
	_, kept, rows := applyEx(t, writeRepeatCheck(), q, w, both)
	if got := sevs(kept); got != wrOne("user:42", wrCard)+" high\n"+wrOne("user:43", wrPay)+" high" {
		t.Errorf("%s", got)
	}
	if len(rows) != 1 || rows[0] != (schema.WatchExcepted{ID: "e-1", Check: "write_repeat", Operations: 800, Findings: 1}) {
		t.Errorf("%+v", rows)
	}
	for name, x := range map[string]struct {
		change func(*Exception)
		ops    float64
		over   string
	}{
		"時の途中から":      {func(e *Exception) { e.From = exHour(21, 5).Add(time.Second) }, 400, ""},
		"時の途中まで":      {func(e *Exception) { e.Expires = exHour(21, 7).Add(-time.Second) }, 400, ""},
		"ほかの人":        {func(e *Exception) { e.Target = "user:44" }, 0, ""},
		"見張りが 6 時から":  {func(e *Exception) { e.Watched = []ExceptPeriod{{exHour(21, 6), exHour(22, 0)}} }, 400, "watch"},
		"見張りは終わっている":  {func(e *Exception) { e.Watched = []ExceptPeriod{{exHour(19, 0), exHour(21, 0)}} }, 800, ""},
		"見張りの行に誤りがある": {func(e *Exception) { e.BadWatch = true }, 0, "bad_watch_row"},
	} {
		e := both
		x.change(&e)
		_, kept, rows := applyEx(t, writeRepeatCheck(), q, w, e)
		if len(rows) != 1 || rows[0].Operations != x.ops || rows[0].Overridden != x.over || rows[0].Findings != 0 && x.ops == 0 {
			t.Errorf("%s: %+v", name, rows)
		}
		if gone := !strings.Contains(sevs(kept), wrOne("user:42", wrPay)); gone != (x.ops == 800) {
			t.Errorf("%s: %s", name, sevs(kept))
		}
	}
	// 期間の終わった行は出さず、例外の無い検査は元の判定のまま
	raw, kept, rows := applyEx(t, writeRepeatCheck(), q, w, exc("e-1", "user:42", "pay", exHour(10, 0), exHour(20, 0)))
	if len(rows) != 0 || !reflect.DeepEqual(sevs(raw), sevs(kept)) {
		t.Errorf("%+v", rows)
	}
}

// 多くの人の指摘は、外した人を人数から除いて数え直す。
func TestExceptManySubjects(t *testing.T) {
	q := &exceptSeed{}
	for d := 10; d <= 21; d++ {
		q.put(exHour(d, 0), "web", cwlogs.MetricWriteRepeatFloor, cwlogs.WriteRepeatPeakOf, 10)
		q.put(exHour(d, 0), "web", cwlogs.MetricWriteRepeatFloor, cwlogs.WriteRepeatSubjOf, 0)
	}
	for _, u := range []string{"user:1", "user:2", "user:3"} {
		q.write(exHour(21, 6), u, wrPay, 25)
	}
	w := collect.Window{From: exHour(21, 6), To: exHour(21, 9)}
	raw, kept, rows := applyEx(t, writeRepeatCheck(), q, w, exc("e-1", "user:2", "pay", exHour(21, 0), exHour(22, 0)))
	if sevs(raw) != wrMany(wrPay)+" high" || len(kept) != 0 || rows[0].Operations != 25 || rows[0].Findings != 1 {
		t.Errorf("%s / %s / %+v", sevs(raw), sevs(kept), rows)
	}
}

// 連続が割れても 1 件のまま、Key は元の始まり。内訳に無い口は引けず、その時を unknown_hours に出す。
func TestExceptLongActivity(t *testing.T) {
	w := collect.Window{From: exHour(21, 0), To: exHour(21, 21)}
	fill := func(listed bool) *exceptSeed {
		q := &exceptSeed{}
		for h := 0; h <= 20; h++ {
			ops := map[string]float64{wrCard: 30}
			if h <= 1 || h == 5 {
				ops = map[string]float64{wrCard: 10, wrPay: 20}
			}
			if !listed {
				delete(ops, wrPay)
			}
			q.long(exHour(21, h), "user:42", 30, ops)
		}
		return q
	}
	e := exc("e-1", "user:42", "pay", exHour(21, 0), exHour(22, 0))
	raw, kept, rows := applyEx(t, longActivityCheck(), fill(true), w, e)
	if len(raw) != 1 || len(kept) != 1 || raw[0].Key != kept[0].Key || !strings.HasSuffix(kept[0].Key, "2026-10-21T00") {
		t.Fatalf("%s / %s", sevs(raw), sevs(kept))
	}
	d := kept[0].Data
	if d["hours"] != 15 || d["first_time"] != "2026-10-21T06:00:00Z" || d["run_start"] != "2026-10-21T00:00:00Z" || d["run_end"] != "2026-10-21T20:59:59Z" || d["excepted_hours"] != 6 {
		t.Errorf("%v", d)
	}
	if rows[0].Operations != 60 || rows[0].Findings != 0 || rows[0].UnknownHours != 0 {
		t.Errorf("%+v", rows)
	}
	if _, ok := raw[0].Data["run_start"]; ok {
		t.Error("例外の無い判定の data が変わった")
	}
	_, kept, rows = applyEx(t, longActivityCheck(), fill(false), w, e)
	if kept[0].Data["hours"] != 21 || rows[0].Operations != 0 || rows[0].UnknownHours != 3 {
		t.Errorf("内訳に無い: %v %+v", kept[0].Data["hours"], rows)
	}
}

// 操作だけを外し、印は外さない。いつもの送り元の表は、例外の無い判定と同じに育つ。
func TestExceptLoginFollowup(t *testing.T) {
	at := time.Unix(sec(0), 0).UTC()
	q := &exceptSeed{known: []store.UserSource{usRow("user:42", homeOrg, "", sec(0)-60*86400, sec(0)-86400)}}
	q.login(at, "user:42", foreignIP)
	q.op(cwlogs.MetricFollowupHeavy, at.Add(5*time.Minute), "user:42", "email_change", 1)
	q.op(cwlogs.MetricFollowupHeavy, at.Add(6*time.Minute), "user:42", "password_change", 1)
	// 同じ送り元からの、次の日のログイン。1 つ目を「いつもの」と覚えていれば、知らせない
	q.login(at.Add(25*time.Hour), "user:42", foreignIP)
	q.op(cwlogs.MetricFollowupHeavy, at.Add(25*time.Hour+time.Minute), "user:42", "email_change", 1)
	for h := 0; h < 48; h++ {
		q.put(exHour(21, h), "app", cwlogs.MetricFollowupParts, fmt.Sprint(exHour(21, h).Unix()), 60)
	}
	w := collect.Window{From: exHour(21, 9), To: exHour(23, 0)}
	c := followCheck(t, "foreign", "new_source")
	email := exc("e-1", "user:42", "email_change", exHour(21, 0), exHour(22, 0))
	raw, kept, rows := applyEx(t, c, q, w, email)
	if len(raw) != 2 || len(kept) != 2 || rows[0].Operations != 1 || rows[0].Findings != 0 {
		t.Fatalf("%s / %s / %+v", sevs(raw), sevs(kept), rows)
	}
	for _, o := range kept {
		if o.Key == followKey && strings.Join(o.Data["actions"].([]string), ",") != "password_change" {
			t.Errorf("%v", o.Data["actions"])
		}
	}
	password := exc("e-2", "user:42", "password_change", exHour(21, 0), exHour(22, 0))
	_, kept, rows = applyEx(t, c, q, w, email, password)
	if sevs(kept) != "user:42|2026-10-22 high" || rows[0].Findings != 1 || rows[1].Findings != 1 {
		t.Errorf("%s / %+v", sevs(kept), rows)
	}
}

// 外した部品も窓の幅には残す。除くと窓が縮み、窓の中で確定に進んだ人が「進んでいない」と読まれて、例外を足したせいで指摘が出る。
func TestExceptPaymentKeepsWindows(t *testing.T) {
	q := &exceptSeed{}
	for h := 0; h < 9; h++ {
		q.put(exHour(21, h), "web", cwlogs.MetricPaymentRead, exHour(21, h).Format("15:04")+"|60", 0)
	}
	// 05 時に散らばった 9 回と 06 時の 1 回。確定は 06 時の 1 回の後で、05 時の最後からは 10 分を超えて離れている
	q.pay("flows", "card", "user:42", 9, payAt(21, 5, 0, 0), payAt(21, 5, 55, 0))
	q.pay("flows", "card", "user:42", 1, payAt(21, 6, 1, 0), payAt(21, 6, 4, 0))
	q.done("user:42", payAt(21, 6, 10, 0))
	// 確定しない人
	q.pay("flows", "card", "user:43", 9, payAt(21, 5, 0, 0), payAt(21, 5, 5, 0))
	w := collect.Window{From: exHour(21, 5), To: exHour(21, 9)}
	raw, kept, rows := applyEx(t, payCheck(), q, w, exc("e-1", "user:42", "card", exHour(21, 6), exHour(21, 7)), exc("e-2", "user:43", "card", exHour(21, 5), exHour(21, 7)))
	if sevs(raw) != "flows|web|user:43|2026-10-21|card high" || len(kept) != 0 {
		t.Errorf("元:\n%s\n残り:\n%s", sevs(raw), sevs(kept))
	}
	if rows[0].Operations != 1 || rows[0].Findings != 0 || rows[1].Operations != 9 || rows[1].Findings != 1 {
		t.Errorf("%+v", rows)
	}
}

// 1 件ずつの席が空いても、まとめの送り元は繰り上がらない。通った分だけを外した送り元は、元の席で medium になる。
func TestExceptDirectKeepsSeats(t *testing.T) {
	q := &exceptSeed{}
	ip := func(i int) string { return fmt.Sprintf("198.51.100.%d", i) }
	for i := 1; i <= 5; i++ {
		q.direct(payAt(21, 5, i, 0), ip(i), 1, 0)
	}
	q.direct(payAt(21, 6, 0, 0), ip(2), 0, 3)
	w := collect.Window{From: exHour(21, 5), To: exHour(21, 7)}
	hour := func(id string, i int) Exception {
		return exc(id, "ip:"+ip(i), "hook", exHour(21, 5), exHour(21, 6))
	}
	raw, kept, rows := applyEx(t, directCheck(), q, w, hour("e-1", 1), hour("e-2", 2), hour("e-4", 4))
	noWorse(t, raw, kept)
	key := func(who string) string { return "direct|web|" + who + "|2026-10-21|hook" }
	if got := sevs(kept); got != key("ip:"+ip(2))+" medium\n"+key("ip:"+ip(3))+" high\n"+key("others")+" high" {
		t.Errorf("%s", got)
	}
	for _, o := range kept {
		if o.Data["bundle"] == directOthers && o.Data["ips"] != 1 {
			t.Errorf("まとめの送り元: %v", o.Data["ips"])
		}
	}
	if rows[0].Findings != 1 || rows[1].Findings != 1 || rows[2].Findings != 0 {
		t.Errorf("%+v", rows)
	}
}

// noWorse は「例外を足しても、新しい Key は出ず、重大度も上がらない」。
func noWorse(t testing.TB, raw, kept []Observation) {
	t.Helper()
	was := map[string]Severity{}
	for _, o := range raw {
		was[o.Key] = o.Severity
	}
	seen := map[string]bool{}
	for _, o := range kept {
		if s, ok := was[o.Key]; !ok || o.Severity.Rank() > s.Rank() || seen[o.Key] {
			t.Fatalf("例外で増えた・重くなった: %s %s (元は %q)\n元:\n%s", o.Key, o.Severity, s, sevs(raw))
		}
		seen[o.Key] = true
	}
}

// 守る規則: 例外を足しても、新しい Key は出ず、重大度も上がらない。例外の対象でない人の指摘は変わらない。外した数は元の数を超えない。効かせない例外では何も変わらない。
func FuzzExceptions(f *testing.F) {
	for i := int64(0); i < 200; i++ {
		f.Add(i, uint8(i%5))
	}
	for _, i := range []int64{1952, 2248} { // 外した部品を窓から除くと、確定に進んだ人が鳴る
		f.Add(i, uint8(3))
	}
	orgs := followCheck(f)
	f.Fuzz(func(t *testing.T, seed int64, kind uint8) {
		r := rand.New(rand.NewSource(seed)) // #nosec G404 -- テストの入力を作るだけ
		users, eps := []string{"user:1", "user:2", "user:3", "user:4"}, []string{wrPay, wrCard, "POST /notes"}
		at := func() time.Time { return exHour(20, 12).Add(time.Duration(r.Intn(33*3600)) * time.Second) }
		q := &exceptSeed{}
		var c Excepter
		uses, total := []string{"pay"}, 0.0
		target := func() string { return users[r.Intn(len(users))] }
		switch kind % 5 {
		case 0:
			c = writeRepeatCheck()
			if r.Intn(2) == 0 {
				for d := 10; d <= 21; d++ {
					q.put(exHour(d, 0), "web", cwlogs.MetricWriteRepeatFloor, cwlogs.WriteRepeatPeakOf, 10)
					q.put(exHour(d, 0), "web", cwlogs.MetricWriteRepeatFloor, cwlogs.WriteRepeatSubjOf, 0)
				}
			}
			for i := 0; i < 30; i++ {
				n := float64(r.Intn(500))
				total += n
				q.write(at(), target(), eps[r.Intn(3)], n)
			}
		case 1:
			c = longActivityCheck()
			for _, u := range users {
				for h := 0; h < 33; h++ {
					if r.Intn(12) == 0 {
						continue
					}
					a, b, rest := float64(r.Intn(60)), float64(r.Intn(12)), float64(r.Intn(8))
					total += a + b + rest
					q.long(exHour(20, 12+h), u, a+b+rest, map[string]float64{wrPay: a, wrCard: b})
				}
			}
		case 2:
			c, uses = orgs, []string{"email_change", "password_change", "payment", "cancel"}
			for i := 0; i < 12; i++ {
				u, l := target(), at()
				q.login(l, u, []string{homeIP, newIP, foreignIP, newHostingIP}[r.Intn(4)])
				for j := 0; j < 3; j++ {
					k, n := r.Intn(4), float64(1+r.Intn(8))
					total += n
					q.op([]string{cwlogs.MetricFollowupHeavy, cwlogs.MetricFollowupHeavy, cwlogs.MetricFollowupLight, cwlogs.MetricFollowupLight}[k], l.Add(time.Duration(r.Intn(5400))*time.Second), u, uses[k], n)
				}
			}
			for h := 0; h < 36; h++ {
				q.put(exHour(20, 12+h), "app", cwlogs.MetricFollowupParts, fmt.Sprint(exHour(20, 12+h).Unix()), 60)
			}
		case 3:
			c, uses = payCheck(), []string{"card", "pay"}
			for i := 0; i < 20; i++ {
				a := exHour(21, 6+r.Intn(8)).Add(time.Duration(r.Intn(3000)) * time.Second)
				n, form, name := float64(1+r.Intn(20)), "flows", "card"
				if r.Intn(3) == 0 {
					form, name = "repeats", "pay"
				}
				total += n
				u := target()
				last := a.Add(time.Duration(r.Intn(590)) * time.Second)
				if r.Intn(2) == 0 { // 部品の終わり近くまで散らばる
					a, last = a.Truncate(time.Hour), a.Truncate(time.Hour).Add(time.Duration(3000+r.Intn(599))*time.Second)
				}
				q.pay(form, name, u, n, a, last)
				if next := last.Truncate(time.Hour).Add(time.Hour); form == "flows" && r.Intn(2) == 0 { // 次の部品の初めに少しだけ続き、その後に確定する
					end := next.Add(time.Duration(r.Intn(300)) * time.Second)
					total++
					q.pay(form, name, u, 1, next, end)
					q.done(u, end.Add(time.Duration(r.Intn(600))*time.Second))
				}
				if r.Intn(3) == 0 {
					q.done(u, last.Add(time.Duration(r.Intn(900))*time.Second))
				}
			}
		default:
			c, uses = directCheck(), []string{"hook"}
			for i := range users {
				users[i] = fmt.Sprintf("ip:198.51.100.%d", i+1)
			}
			users = append(users, "ip:198.51.100.5", "ip:198.51.100.6")
			for i := 0; i < 12; i++ {
				ok, s4 := float64(r.Intn(3)), float64(r.Intn(3))
				total += ok + s4
				q.direct(at(), strings.TrimPrefix(target(), "ip:"), ok, s4)
			}
		}
		var xs []Exception
		named := map[string]bool{}
		for i := 0; i < 1+r.Intn(4); i++ {
			from := at()
			x := exc(fmt.Sprintf("e-%d", i), target(), uses[r.Intn(len(uses))], from, from.Add(time.Duration(1+r.Intn(30))*time.Hour))
			if r.Intn(4) == 0 {
				x.Watched = []ExceptPeriod{{at(), exHour(22, 0)}}
			}
			x.BadWatch = r.Intn(5) == 0
			named[x.Target] = true
			xs = append(xs, x)
		}
		w := collect.Window{From: exHour(21, 9), To: exHour(21, 22)}
		raw, kept, rows := applyEx(t, c, q, w, xs...)
		noWorse(t, raw, kept)
		t.Logf("種類 %d: 元 %d 件、残り %d 件、軽くなったか消えた %t", kind%5, len(raw), len(kept), sevs(raw) != sevs(kept))
		left := map[string]Observation{}
		for _, o := range kept {
			left[o.Key] = o
		}
		for _, o := range raw {
			who, _ := o.Data["user"].(string)
			if ip, ok := o.Data["ip"].(string); ok && who == "" {
				who = "ip:" + ip
			}
			if who != "" && !named[who] && !reflect.DeepEqual(left[o.Key].Data, o.Data) {
				t.Fatalf("対象でない人の指摘が変わった: %s", o.Key)
			}
		}
		sum := 0.0
		for _, x := range rows {
			sum += x.Operations
			if x.Operations < 0 || x.Operations == 0 && x.Findings != 0 || x.Overridden == "bad_watch_row" && x.Operations != 0 {
				t.Fatalf("%+v", x)
			}
		}
		if sum > total {
			t.Fatalf("外した数 %v が元の数 %v を超えた", sum, total)
		}
		off := slices.Clone(xs)
		for i := range off {
			off[i].BadWatch = true
		}
		if _, same, _ := applyEx(t, c, q, w, off...); sevs(same) != sevs(raw) {
			t.Fatal("効かせない例外で判定が変わった")
		}
	})
}
