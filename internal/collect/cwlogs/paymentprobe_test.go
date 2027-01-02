package cwlogs

import (
	"fmt"
	"math"
	"math/rand"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/store"
)

// payment_probe (カード・支払いの試し。ADR 0165) の材料。値はすべて架空。実 AWS には接続しない (cwlogstest.Sim)。

func paymentChecks(flowLine, repeatLine int) config.Checks {
	c := writeChecks()
	at := func(path string) []config.WriteRepeatOverride {
		return []config.WriteRepeatOverride{{Path: path, Methods: []string{"POST"}}}
	}
	c.PaymentProbe = config.PaymentProbe{Sources: []string{"web"}, Window: "10m", CompletedFactor: 3,
		Flows:         []config.PaymentFlow{{Register: "card", Complete: "pay", MaxWithoutComplete: flowLine}},
		Repeats:       []config.PaymentRepeat{{Use: config.Names{"pay"}, MaxPerUser: repeatLine, Severity: "medium"}},
		Registers:     []config.PaymentMatch{{Name: "card", At: at("/cards")}},
		Completes:     []config.PaymentMatch{{Name: "pay", At: at("/orders/:id/pay")}},
		RepeatMatches: []config.PaymentMatch{{Name: "pay", At: at("/orders/:id/pay")}},
		RepeatRows:    []config.PaymentRepeatRow{{Name: "pay", MaxPerUser: repeatLine, Severity: "medium"}}}
	return c
}

// trueMax は、時刻 (ミリ秒) の列を 1 件ずつ数えた、長さ w の窓 (始まりを含み終わりを含まない) の最大の件数。
func trueMax(at []int64, w int64) (n float64, start int64) {
	sort.Slice(at, func(i, j int) bool { return at[i] < at[j] })
	j := 0
	for i := range at {
		for j < len(at) && at[j] < at[i]+w {
			j++
		}
		if float64(j-i) > n {
			n, start = float64(j-i), at[i]
		}
	}
	return n, start
}

// 乱数の要求の列を、送り元と部品で束ねた行から出した下限と上限は、1 件ずつ数えた本当の最大を必ず挟む。
// 要求は、窓の長さちょうど・1 ミリ秒の前後・部品の境・秒の境に寄せる。時刻の書式は、ミリ秒・秒まで・UNIX ミリ秒・最後の列なしを混ぜる。
func TestPaymentBoundsHoldTheTrueMax(t *testing.T) {
	rnd := rand.New(rand.NewSource(369))
	base := time.Date(2026, 10, 21, 22, 0, 0, 0, time.UTC)
	tight, exactAll := 0, 0
	for i := 0; i < 20000; i++ {
		w := []time.Duration{time.Minute, 10 * time.Minute, 17 * time.Minute, time.Hour}[rnd.Intn(4)]
		length := []time.Duration{15 * time.Minute, time.Hour}[rnd.Intn(2)]
		form := rnd.Intn(5)
		type slot struct {
			part time.Time
			ip   int
		}
		rows := map[slot][]int64{}
		var all []int64
		at := base.Add(time.Duration(rnd.Int63n(int64(3*time.Hour)/1e6)) * time.Millisecond)
		for k := 1 + rnd.Intn(14); k > 0 && at.Before(base.Add(4*time.Hour)); k-- {
			p := slot{at.Truncate(length), rnd.Intn(3)}
			rows[p] = append(rows[p], at.UnixMilli())
			all = append(all, at.UnixMilli())
			switch rnd.Intn(8) {
			case 0:
				at = at.Add(w)
			case 1:
				at = at.Add(w - time.Millisecond)
			case 2:
				at = at.Add(w + time.Millisecond)
			case 3:
				at = at.Truncate(length).Add(length) // 部品の境
			case 4:
				at = at.Truncate(time.Second).Add(time.Second - time.Millisecond)
			case 5: // 同じ時刻
			default:
				at = at.Add(time.Duration(rnd.Int63n(w.Milliseconds())) * time.Millisecond)
			}
		}
		byPart := map[time.Time][]PaymentSpan{}
		text := func(ms int64) string {
			at := time.UnixMilli(ms).UTC()
			switch form {
			case 1:
				return at.Format("2006-01-02 15:04:05")
			case 2:
				return strconv.FormatInt(ms, 10)
			}
			return at.Format("2006-01-02 15:04:05.000")
		}
		for p, l := range rows {
			sort.Slice(l, func(i, j int) bool { return l[i] < l[j] })
			raw := map[string]string{"a_t": text(l[0]), "a_t2": text(l[len(l)-1])}
			if form == 3 {
				delete(raw, "a_t2")
			}
			byPart[p.part] = append(byPart[p.part], paymentRow(raw, float64(len(l)), p.part, length, w.Milliseconds()))
		}
		var cells []PaymentSpan
		for _, l := range byPart {
			cells = append(cells, mergePaymentSpans(l, w.Milliseconds()))
		}
		want, start := trueMax(all, w.Milliseconds())
		low, high, onDay := 0.0, 0.0, 0.0
		for _, x := range PaymentLows(cells, w) {
			low = math.Max(low, x.Count)
		}
		for _, x := range PaymentHighs(cells, w) {
			high = math.Max(high, x.Count)
			if x.Day == paymentDay(start) {
				onDay = math.Max(onDay, x.Count)
			}
		}
		if low > want || high < want || onDay < want || paymentHigh(cells, w.Milliseconds()) != high {
			t.Fatalf("%d 回目: 下限 %v、本当 %v、上限 %v (その日 %v) w=%s length=%s form=%d\n%v\n%+v", i, low, want, high, onDay, w, length, form, all, cells)
		}
		exactAll++
		if low == high {
			tight++
		}
	}
	if tight < exactAll/10 {
		t.Errorf("幅の無い答えが少なすぎる: %d / %d", tight, exactAll)
	}
}

func TestPaymentRowWidths(t *testing.T) {
	start := day21(5, 0, 0)
	w := (10 * time.Minute).Milliseconds()
	ms := func(h, m, s, milli int) int64 {
		return day21(h, m, s).Add(time.Duration(milli) * time.Millisecond).UnixMilli()
	}
	for name, x := range map[string]struct {
		n           float64
		first, last string
		want        PaymentSpan
	}{
		"窓に全部入る":          {6, "2026-10-21 05:10:00.000", "2026-10-21 05:19:59.999", PaymentSpan{ms(5, 10, 0, 0), ms(5, 19, 59, 999), 6, 6, 6}},
		"窓の長さちょうど離れる":     {6, "2026-10-21 05:10:00.000", "2026-10-21 05:20:00.000", PaymentSpan{ms(5, 10, 0, 0), ms(5, 20, 0, 0), 6, 3, 5}},
		"秒まででは 1 件引かない":   {6, "2026-10-21 05:10:00", "2026-10-21 05:20:00", PaymentSpan{ms(5, 10, 0, 0), ms(5, 20, 0, 999), 6, 3, 6}},
		"最後の列が無い":         {6, "2026-10-21 05:49:59.000", "", PaymentSpan{ms(5, 49, 59, 0), ms(5, 59, 59, 999), 6, 3, 6}},
		"最後の列が無くても 1 件":   {1, "2026-10-21 05:10:00.000", "", PaymentSpan{ms(5, 10, 0, 0), ms(5, 10, 0, 0), 1, 1, 1}},
		"最初が読めない":         {6, "x", "2026-10-21 05:20:00.000", PaymentSpan{ms(5, 0, 0, 0), ms(5, 20, 0, 0), 6, 2, 6}},
		"時刻が部品の外":         {6, "2026-10-21 04:59:59.999", "2026-10-21 06:00:00.000", PaymentSpan{ms(5, 0, 0, 0), ms(5, 59, 59, 999), 6, 1, 6}},
		"最後が最初より前 (壊れた行)": {6, "2026-10-21 05:20:00.000", "2026-10-21 05:10:00.000", PaymentSpan{ms(5, 20, 0, 0), ms(5, 59, 59, 999), 6, 2, 6}},
	} {
		raw := map[string]string{"a_t": x.first}
		if x.last != "" {
			raw["a_t2"] = x.last
		}
		if got := paymentRow(raw, x.n, start, time.Hour, w); got != x.want {
			t.Errorf("%s: %+v, want %+v", name, got, x.want)
		}
	}
}

// 行の多い部品でも、下限は候補を間引くだけで、本当の最大を超えない。
func TestPaymentLowManyRows(t *testing.T) {
	var rows []PaymentSpan
	var at []int64
	for i := int64(0); i < 9000; i++ {
		ms := i * 400 // 1 時間に 9000 行
		at = append(at, ms)
		rows = append(rows, PaymentSpan{First: ms, Last: ms, N: 1, Low: 1, High: 1})
	}
	began := time.Now()
	want, _ := trueMax(at, 600000)
	low, high := paymentLow(rows, 600000), paymentHigh(rows, 600000)
	if low > want || low < want*0.95 || high != want {
		t.Errorf("下限 %v、本当 %v、上限 %v", low, want, high)
	}
	if d := time.Since(began); d > 5*time.Second {
		t.Errorf("%s かかった", d)
	}
}

// クエリ A の文は、書いても 1 文字も変わらない。数えるのは、口を集めるソースだけ。
func TestPaymentProbeKeepsTheQuery(t *testing.T) {
	if a, b := contentionQuery(t, writeChecks()), contentionQuery(t, paymentChecks(4, 4)); a != b {
		t.Fatalf("A が変わった:\n%s", b)
	}
	c := paymentChecks(4, 4)
	c.WriteRepeat = config.WriteRepeat{}
	if contentionCollector(t, c).paymentCovered() {
		t.Error("口を集めないソースで数えようとした")
	}
}

// paymentEvents は架空のログ: 42 は登録だけ 6 回 (05:10〜05:15)、43 は登録 6 回の後に確定、44 は登録 2 回だけ、45 は確定を 6 回 (全部 422)。
func paymentEvents(auth bool) []cwlogstest.Event {
	var ev []cwlogstest.Event
	n := 300
	add := func(at time.Time, uri, ip string, status int, user string) {
		n++
		ev = append(ev, userReq(at, rid(n), "POST", uri, ip, status, "actor kind=user id="+user)...)
	}
	for i := 0; i < 6; i++ {
		add(day21(5, 10+i, 0), "/cards", "203.0.113."+strconv.Itoa(1+i%2), 422, "42")
		add(day21(5, 10+i, 5), "/cards", "203.0.113.9", 200, "43")
		add(day21(5, 10+i, 9), "/orders/"+strconv.Itoa(100+i)+"/pay", "203.0.113.8", 422, "45")
	}
	add(day21(5, 17, 0), "/orders/7/pay", "203.0.113.9", 302, "43")
	add(day21(5, 20, 0), "/cards", "203.0.113.7", 200, "44")
	add(day21(5, 21, 0), "/cards", "203.0.113.7", 200, "44")
	if auth {
		ev = append(ev, userReq(day21(5, 1, 0), rid(99), "POST", "/users/sign_in", "203.0.113.1", 302, "auth result=success kind=user id=42 via=password")...)
	}
	return ev
}

func TestPaymentProbeDayValues(t *testing.T) {
	got := contentionRunWith(t, paymentChecks(4, 4), paymentEvents(true), day21(7, 0, 0), &memParts{})
	users := map[string]string{}
	for k, v := range got {
		p := strings.Split(k, "|") // 日|日の値の名前|形|名前|利用者|始まり|長さ|欄
		if p[1] != MetricPaymentCell {
			continue
		}
		if strings.Contains(k, "203.0.113") {
			t.Errorf("送り元が残った: %s", k)
		}
		if p[7] == "n" || p[7] == "low" || p[7] == "high" || p[7] == "ok" {
			users[strings.Join(p[2:7], "|")] += fmt.Sprintf("%s=%.0f ", p[7], v)
		}
	}
	var names []string
	for k, v := range users {
		l := strings.Fields(v)
		sort.Strings(l)
		names = append(names, k+" "+strings.Join(l, " "))
	}
	sort.Strings(names)
	want := `done|card|user:43|05:00|60 ok=1
flows|card|user:42|05:00|60 high=6 low=6 n=6
flows|card|user:43|05:00|60 high=6 low=6 n=6
repeats|pay|user:45|05:00|60 high=6 low=6 n=6`
	if strings.Join(names, "\n") != want {
		t.Fatalf("残した人:\n%s", strings.Join(names, "\n"))
	}
	if v, ok := got["2026-10-21|"+MetricPaymentRead+"|05:00|60"]; !ok || v != 0 {
		t.Error("読んだ部品の印が無い")
	}
}

// 書かない設定の日の値は変わらない (payment_probe の名前が 1 つも出ない)。
func TestPaymentProbeOffKeepsMetrics(t *testing.T) {
	off := contentionRunWith(t, writeChecks(), paymentEvents(true), day21(7, 0, 0), &memParts{})
	on := contentionRunWith(t, paymentChecks(4, 4), paymentEvents(true), day21(7, 0, 0), &memParts{})
	extra := 0
	for k, v := range on {
		if strings.Contains(k, "payment_probe") {
			extra++
			continue
		}
		if w, ok := off[k]; !ok || w != v {
			t.Errorf("ほかの値が変わった: %s %v → %v", k, w, v)
		}
	}
	if extra == 0 || len(on)-extra != len(off) {
		t.Errorf("%d (うち payment_probe %d)、書かない時 %d", len(on), extra, len(off))
	}
}

func TestReadPayment(t *testing.T) {
	cfg := paymentChecks(4, 4).PaymentProbe
	cfg.ExemptUsers = []config.UserExempt{{User: "user:77", Reason: "sync", Expires: "2026-10-21"}}
	h := day21(5, 0, 0)
	row := func(user, ep, at, at2, n string, more ...string) map[string]string {
		r := map[string]string{"t": "2026-10-21 05:00:00.000", "a_t": "2026-10-21 05:" + at, "a_t2": "2026-10-21 05:" + at2, activityHits: n, "user_kind": "user", "user_id": user, "ip": "203.0.113.1", activityWriteKey: ep}
		for i := 0; i+1 < len(more); i += 2 {
			r[more[i]] = more[i+1]
		}
		return r
	}
	const pay = "POST /orders/:id/pay"
	rows := []map[string]string{
		{activityWriteRead: "1"},
		row("42", "POST /cards", "10:00.000", "15:00.000", "6", activityWrite4xx, "6"),
		row("42", pay, "20:00.000", "20:00.000", "1", "a_n_ok", "1"),
		row("43", pay, "20:00.000", "40:00.000", "3", activityWrite4xx, "2", "a_n_pr", "1"),
		row("44", pay, "20:00.000", "20:00.000", "1", activityWrite4xx, "1"),
		row("45", pay, "20:00.000", "20:00.000", "1"), // ステータスが分からない
		row("77", "POST /cards", "10:00.000", "15:00.000", "60"),
		row("46", "POST /items", "10:00.000", "15:00.000", "60"),
	}
	spans := []store.PartSpan{{Start: h, Length: time.Hour, Rows: rows}, {Start: day21(6, 0, 0), Length: time.Hour, Rows: rows[1:]}}
	at := paymentPart{h, time.Hour}
	for _, rejects := range []bool{false, true} {
		in := readPayment(cfg, rejects, day21(0, 0, 0), day21(7, 0, 0), spans)
		if len(in.read) != 1 || in.read[at] {
			t.Errorf("読んだ部品: %v (口を読んだ印の無い 06 時は、読んでいない)", in.read)
		}
		done := func(user string) *paymentDone { return in.done[paymentKey{PaymentDoneForm, "card", user}][at] }
		if d := done("user:42"); d == nil || d.ok != 1 || !d.sure || d.from != day21(5, 20, 0).UnixMilli() || d.to != d.from {
			t.Errorf("42 の確定: %+v", d)
		}
		if d := done("user:43"); d == nil || d.ok != 1 || d.from != day21(5, 20, 0).UnixMilli() || d.to != day21(5, 40, 0).UnixMilli() {
			t.Errorf("43 の確定 (どの 1 件か分からない): %+v", d)
		}
		if done("user:44") != nil {
			t.Error("断られた確定を数えた")
		}
		if d := done("user:45"); rejects != (d == nil) || d != nil && (d.sure || d.ok != 0) {
			t.Errorf("rejected_paths=%v: ステータスの分からない確定 %+v", rejects, d)
		}
		if len(in.counts) != 5 || in.counts[paymentKey{config.PaymentFlowForm, "card", "user:77"}] != nil {
			t.Errorf("数えた人: %v", in.counts)
		}
	}
	rows[1][activityTrunc] = "1"
	if in := readPayment(cfg, false, day21(0, 0, 0), day21(7, 0, 0), spans); !in.read[at] {
		t.Error("切れた部品の印が無い")
	}
}

// 部品の行 (ログ由来の値) をどう壊しても、パニックせず、幅は部品の中に収まり、1 <= 下限 <= 上限 <= 件数。確定の範囲は在りうる範囲の中。
func FuzzPaymentRows(f *testing.F) {
	f.Add("2026-10-21 05:10:00.000", "2026-10-21 05:20:00.000", "6", "1", "2", "", "POST /cards", "42", false)
	f.Add("2026-10-21 05:10:00", "", "1", "1", "", "", "POST /orders/:id/pay", "42", true)
	f.Add("1792559400000", "9e99", "1e300", "NaN", "-4", "Inf", "POST /orders/:id/pay", "a|b", false)
	cfg := paymentChecks(1, 1).PaymentProbe
	h := day21(5, 0, 0)
	f.Fuzz(func(t *testing.T, a, b, n, ok, s4, s5, ep, user string, quarter bool) {
		length := time.Hour
		if quarter {
			length = 15 * time.Minute
		}
		raw := func(a, b string) map[string]string {
			return map[string]string{"t": "2026-10-21 05:00:00.000", "a_t": a, "a_t2": b, activityHits: n, "a_n_ok": ok, activityWrite4xx: s4, activityWrite5xx: s5,
				"user_kind": "user", "user_id": user, activityWriteKey: ep, activityWriteRead: "1"}
		}
		in := readPayment(cfg, false, day21(0, 0, 0), day21(7, 0, 0), []store.PartSpan{{Start: h, Length: length, Rows: []map[string]string{raw(a, b), raw(b, a), raw(a, a)}}})
		lo, hi := h.UnixMilli(), h.Add(length).UnixMilli()
		inside := func(a, b int64) bool { return lo <= a && a <= b && b < hi }
		for k, parts := range in.counts {
			if strings.Contains(k.user, "|") || k.form != config.PaymentFlowForm && k.form != config.PaymentRepeatForm {
				t.Fatalf("鍵 %+v", k)
			}
			for _, rows := range parts {
				s := mergePaymentSpans(rows, in.w)
				if !inside(s.First, s.Last) || !(1 <= s.Low && s.Low <= s.High && s.High <= s.N && s.N <= maxRequestCount) {
					t.Fatalf("%+v", s)
				}
			}
		}
		for _, parts := range in.done {
			for _, d := range parts {
				if !inside(d.first, d.last) || d.sure != (d.ok >= 1) || d.sure && (d.from < d.first || d.to > d.last || d.from > d.to) {
					t.Fatalf("%+v", d)
				}
			}
		}
	})
}
