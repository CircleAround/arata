package checks

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// payment_probe (カード・支払いの試し。ADR 0165)。値はすべて架空。

func payCheck() PaymentProbe {
	return PaymentProbe{Config: config.PaymentProbe{Sources: []string{"web"}, Window: "10m", CompletedFactor: 3,
		Flows:      []config.PaymentFlow{{Register: "card", Complete: "pay", MaxWithoutComplete: 4}},
		RepeatRows: []config.PaymentRepeatRow{{Name: "pay", MaxPerUser: 4, Severity: "medium"}}}}
}

func payAt(day, hour, min, sec int) time.Time {
	return time.Date(2026, 10, day, hour, min, sec, 0, time.UTC)
}

func (m metricSeed) payPart(start time.Time, minutes int, metric, key string, v float64) {
	m.put(start.Format(record.DateLayout), "web", metric, fmt.Sprintf("%s%s|%d", key, start.Format("15:04"), minutes), v)
}

// payRead は [from, to) の 1 時間の部品を読んだ印にする。
func (m metricSeed) payRead(from, to time.Time) {
	for h := from; h.Before(to); h = h.Add(time.Hour) {
		m.payPart(h, 60, cwlogs.MetricPaymentRead, "", 0)
	}
}

// payCell は 1 つの部品 (1 時間) の、登録かくり返しの幅。
func (m metricSeed) payCell(form, name, user string, n, low, high float64, first, last time.Time) {
	m.payFields(form, name, user, first, map[string]float64{"n": n, "low": low, "high": high, "first": float64(first.UnixMilli()), "last": float64(last.UnixMilli())})
}

func (m metricSeed) payFields(form, name, user string, at time.Time, vals map[string]float64) {
	start := at.Truncate(time.Hour)
	for f, v := range vals {
		m.put(start.Format(record.DateLayout), "web", cwlogs.MetricPaymentCell, strings.Join([]string{form, name, user, start.Format("15:04"), "60", f}, "|"), v)
	}
}

// payDone は 1 つの部品の確定。ok 件が通り、[first, last] のどこかに在る。
func (m metricSeed) payDone(user string, ok float64, first, last time.Time) {
	v := map[string]float64{"ok": ok, "first": float64(first.UnixMilli()), "last": float64(last.UnixMilli())}
	if ok >= 1 {
		v["from"], v["to"] = v["first"], v["last"]
	}
	m.payFields(cwlogs.PaymentDoneForm, "card", user, first, v)
}

func runPay(t *testing.T, m metricSeed, c PaymentProbe, from, to time.Time) (string, string, map[string]Observation) {
	t.Helper()
	obs, notes, err := c.EvaluateWithNotes(context.Background(), m.st, collect.Window{From: from, To: to}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	got := map[string]Observation{}
	for _, o := range obs {
		s := o.Key + ":" + string(o.Severity)
		if v, ok := o.Data["completed"]; ok {
			s += ":" + v.(string)
		}
		out = append(out, s)
		got[o.Key] = o
	}
	sort.Strings(out)
	return strings.Join(out, " "), strings.Join(notes, "\n"), got
}

func TestPaymentProbeBasics(t *testing.T) {
	c := payCheck()
	if c.Disabled() != "" || c.Name() != "payment_probe" || c.Cadence() != Hourly || c.Mode() != ModeEvent || fmt.Sprint(c.Needs()) != "[http_user_activity]" {
		t.Fatal("チェックの性質が違う")
	}
	if (PaymentProbe{}).Disabled() == "" {
		t.Fatal("sources が無いのに動く")
	}
}

// flows の表 (ADR 0165 の 3 節)。登録は 05:10〜05:15 (窓 1 つに入る) か、幅のある行。05 時と 06 時は読んである。
func TestPaymentProbeFlows(t *testing.T) {
	const key = "flows|web|user:42|2026-10-21|card"
	for name, x := range map[string]struct {
		low, high float64
		done      func(m metricSeed)
		want      string
	}{
		"線ちょうどは出さない":                 {4, 4, nil, ""},
		"線を超え、確定が無い":                 {5, 5, nil, key + ":high:none"},
		"上限だけが超え、確定が無い":              {2, 5, nil, key + ":medium:none"},
		"確定が在り、3 倍に届かない":             {12, 12, func(m metricSeed) { m.payDone("user:42", 1, payAt(21, 5, 18, 0), payAt(21, 5, 18, 0)) }, ""},
		"確定が在っても 3 倍を超える":            {13, 13, func(m metricSeed) { m.payDone("user:42", 1, payAt(21, 5, 18, 0), payAt(21, 5, 18, 0)) }, key + ":high:yes"},
		"確定が在り、上限だけが 3 倍を超える":        {6, 13, func(m metricSeed) { m.payDone("user:42", 1, payAt(21, 5, 18, 0), payAt(21, 5, 18, 0)) }, key + ":medium:yes"},
		"登録の前の確定も、window の中なら在る":     {9, 9, func(m metricSeed) { m.payDone("user:42", 1, payAt(21, 5, 0, 0), payAt(21, 5, 0, 0)) }, ""},
		"確定が window の外 (1 秒先)":       {9, 9, func(m metricSeed) { m.payDone("user:42", 1, payAt(21, 5, 25, 1), payAt(21, 5, 25, 1)) }, key + ":high:none"},
		"確定の行の幅が範囲に重なるだけ":            {9, 9, func(m metricSeed) { m.payDone("user:42", 2, payAt(21, 5, 20, 0), payAt(21, 5, 50, 0)) }, key + ":medium:maybe"},
		"ステータスの分からない確定だけ":            {9, 9, func(m metricSeed) { m.payDone("user:42", 0, payAt(21, 5, 18, 0), payAt(21, 5, 18, 0)) }, key + ":medium:maybe"},
		"分からない確定が在っても、3 倍を超えれば high": {13, 13, func(m metricSeed) { m.payDone("user:42", 0, payAt(21, 5, 18, 0), payAt(21, 5, 18, 0)) }, key + ":high:maybe"},
		"別の人の確定":                     {9, 9, func(m metricSeed) { m.payDone("user:43", 1, payAt(21, 5, 18, 0), payAt(21, 5, 18, 0)) }, key + ":high:none"},
	} {
		m := metricSeed{newStore(t), t}
		m.payRead(payAt(21, 0, 0, 0), payAt(21, 7, 0, 0))
		m.payCell("flows", "card", "user:42", x.high, x.low, x.high, payAt(21, 5, 10, 0), payAt(21, 5, 15, 0))
		if x.done != nil {
			x.done(m)
		}
		got, notes, obs := runPay(t, m, payCheck(), payAt(21, 6, 0, 0), payAt(21, 7, 0, 0))
		if got != x.want || notes != "" {
			t.Errorf("%s: %q, want %q\n%s", name, got, x.want, notes)
		}
		if o, ok := obs[key]; ok && (o.Data["count_min"] != x.low || o.Data["count_max"] != x.high || o.Data["line"] != 4.0 || o.Data["window"] != "10m" ||
			o.Data["first_time"] != "2026-10-21T05:10:00Z" || o.Data["last_time"] != "2026-10-21T05:15:00Z" || o.Data["complete"] != "pay") {
			t.Errorf("%s: data %v", name, o.Data)
		}
	}
}

// 登録の後の window をまだ読み終えていなければ、決めずに保留し、数だけを注記する。3 倍を超えれば待たない。
func TestPaymentProbeHolds(t *testing.T) {
	const key = "flows|web|user:42|2026-10-21|card"
	seed := func(n float64) metricSeed {
		m := metricSeed{newStore(t), t}
		m.payRead(payAt(21, 0, 0, 0), payAt(21, 6, 0, 0))
		m.payCell("flows", "card", "user:42", n, n, n, payAt(21, 5, 52, 0), payAt(21, 5, 58, 0))
		return m
	}
	m := seed(9)
	got, notes, _ := runPay(t, m, payCheck(), payAt(21, 5, 0, 0), payAt(21, 6, 0, 0))
	if got != "" || !strings.Contains(notes, "1 人の登録が線を超えうる") {
		t.Fatalf("保留: %q\n%s", got, notes)
	}
	if got, notes, _ := runPay(t, seed(13), payCheck(), payAt(21, 5, 0, 0), payAt(21, 6, 0, 0)); got != key+":high:maybe" || notes != "" {
		t.Errorf("待たない件数: %q\n%s", got, notes)
	}
	// 次の部品で決まる
	m.payRead(payAt(21, 6, 0, 0), payAt(21, 7, 0, 0))
	if got, notes, _ := runPay(t, m, payCheck(), payAt(21, 6, 0, 0), payAt(21, 7, 0, 0)); got != key+":high:none" || notes != "" {
		t.Errorf("続きを読んだ後: %q\n%s", got, notes)
	}
	m.payDone("user:42", 1, payAt(21, 6, 3, 0), payAt(21, 6, 3, 0))
	if got, _, _ := runPay(t, m, payCheck(), payAt(21, 6, 0, 0), payAt(21, 7, 0, 0)); got != "" {
		t.Errorf("続きに確定が在った: %q", got)
	}
	// 続きは読んでいないが、その先は読んだ (穴): 待っても決まらないので medium まで
	m = seed(9)
	m.payRead(payAt(21, 7, 0, 0), payAt(21, 8, 0, 0))
	got, notes, _ = runPay(t, m, payCheck(), payAt(21, 7, 0, 0), payAt(21, 8, 0, 0))
	if got != key+":medium:maybe" || !strings.Contains(notes, "06:00〜07:00 を読んでいない") || strings.Contains(notes, "まだ読み終えていない") {
		t.Errorf("穴: %q\n%s", got, notes)
	}
	// 続きの部品が行の上限で切れた
	m = seed(9)
	m.payPart(payAt(21, 6, 0, 0), 60, cwlogs.MetricPaymentRead, "", 1)
	got, notes, _ = runPay(t, m, payCheck(), payAt(21, 6, 0, 0), payAt(21, 7, 0, 0))
	if got != key+":medium:maybe" || !strings.Contains(notes, "06:00 からの部品は行の上限で切れた") {
		t.Errorf("切れ: %q\n%s", got, notes)
	}
}

// どの時刻の登録も、部品がそこで来なくなっても、窓の日が判定の範囲から外れる前に決まる (保留のまま残らない)。
func TestPaymentProbeNeverHeldForever(t *testing.T) {
	for _, step := range []time.Duration{time.Hour, 24 * time.Hour} {
		for _, at := range []time.Time{payAt(20, 0, 5, 0), payAt(20, 12, 59, 0), payAt(20, 22, 55, 0), payAt(20, 23, 59, 59)} {
			m := metricSeed{newStore(t), t}
			m.payRead(payAt(19, 0, 0, 0), at.Truncate(time.Hour).Add(time.Hour))
			m.payCell("flows", "card", "user:42", 9, 9, 9, at, at)
			last, heldAtEnd := "", false
			// 部品はこれ以上来ない。回の窓の終わりを進め、最後にこの日を評価する回まで見る
			for to := at.Truncate(time.Hour).Add(time.Hour); to.Before(payAt(23, 0, 0, 0)); to = to.Add(step) {
				w := collect.Window{From: to.Add(-step), To: to}
				in := false
				for _, d := range hourlyDates(w) {
					in = in || d == "2026-10-20"
				}
				if !in {
					break
				}
				got, notes, _ := runPay(t, m, payCheck(), w.From, w.To)
				last, heldAtEnd = got, strings.Contains(notes, "まだ読み終えていない")
			}
			want := "flows|web|user:42|2026-10-20|card:medium:maybe"
			if at.Hour() == 0 {
				want = "flows|web|user:42|2026-10-20|card:high:none" // 範囲が読んだ部品に収まる
			}
			if last != want || heldAtEnd {
				t.Errorf("%s ごと、登録 %s: %q (保留 %v)", step, at.Format("15:04:05"), last, heldAtEnd)
			}
		}
	}
}

// 部品をまたぐ窓・日をまたぐ窓 (始まりの日の指摘になり、1 つだけ)。
func TestPaymentProbeAcrossParts(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.payRead(payAt(20, 0, 0, 0), payAt(21, 3, 0, 0))
	m.payCell("flows", "card", "user:42", 3, 3, 3, payAt(20, 23, 56, 0), payAt(20, 23, 59, 0))
	m.payCell("flows", "card", "user:42", 3, 3, 3, payAt(21, 0, 1, 0), payAt(21, 0, 4, 0))
	m.payCell("flows", "card", "user:43", 3, 3, 3, payAt(21, 0, 50, 0), payAt(21, 0, 55, 0)) // 11 分離れる
	m.payCell("flows", "card", "user:43", 3, 3, 3, payAt(21, 1, 6, 0), payAt(21, 1, 9, 0))
	got, notes, obs := runPay(t, m, payCheck(), payAt(21, 2, 0, 0), payAt(21, 3, 0, 0))
	const key = "flows|web|user:42|2026-10-20|card"
	if got != key+":high:none" || notes != "" || obs[key].Data["count_min"] != 6.0 {
		t.Errorf("%q %v\n%s", got, obs[key].Data, notes)
	}
}

func TestPaymentProbeRepeats(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.payRead(payAt(21, 0, 0, 0), payAt(21, 7, 0, 0))
	m.payCell("repeats", "pay", "user:42", 5, 5, 5, payAt(21, 5, 52, 0), payAt(21, 5, 59, 0)) // 確定の有無を見ないので、続きを待たない
	m.payCell("repeats", "pay", "user:43", 9, 2, 9, payAt(21, 5, 0, 0), payAt(21, 5, 59, 0))
	m.payCell("repeats", "pay", "user:44", 4, 4, 4, payAt(21, 5, 0, 0), payAt(21, 5, 1, 0))
	m.payCell("repeats", "gone", "user:45", 99, 99, 99, payAt(21, 5, 0, 0), payAt(21, 5, 1, 0)) // 今の設定に無い名前
	got, notes, _ := runPay(t, m, payCheck(), payAt(21, 5, 0, 0), payAt(21, 6, 0, 0))
	if got != "repeats|web|user:42|2026-10-21|pay:medium" || !strings.Contains(notes, "線を超えうる人が 1 人いる") {
		t.Errorf("%q\n%s", got, notes)
	}
	c := payCheck()
	c.Config.RepeatRows[0].Severity = "high"
	if got, _, _ := runPay(t, m, c, payAt(21, 5, 0, 0), payAt(21, 6, 0, 0)); !strings.HasSuffix(got, ":high") {
		t.Errorf("設定の重大度: %q", got)
	}
	// 何も読んでいない
	if got, notes, _ := runPay(t, metricSeed{newStore(t), t}, c, payAt(21, 5, 0, 0), payAt(21, 6, 0, 0)); got != "" || !strings.Contains(notes, "読んだ部品が無い") {
		t.Errorf("%q\n%s", got, notes)
	}
}

// 15 分の部品に変えた後に、前の 1 時間の部品と重なる値が残っていても、二重に数えない。
func TestPaymentProbeOverlappingParts(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.payRead(payAt(21, 0, 0, 0), payAt(21, 7, 0, 0))
	m.payCell("flows", "card", "user:42", 3, 3, 3, payAt(21, 5, 1, 0), payAt(21, 5, 4, 0))
	m.payPart(payAt(21, 5, 0, 0), 15, cwlogs.MetricPaymentRead, "", 0)
	for f, v := range map[string]float64{"n": 3, "low": 3, "high": 3, "first": float64(payAt(21, 5, 1, 0).UnixMilli()), "last": float64(payAt(21, 5, 4, 0).UnixMilli())} {
		m.put("2026-10-21", "web", cwlogs.MetricPaymentCell, "flows|card|user:42|05:00|15|"+f, v)
	}
	if got, _, _ := runPay(t, m, payCheck(), payAt(21, 5, 0, 0), payAt(21, 7, 0, 0)); got != "" {
		t.Errorf("二重に数えた: %q", got)
	}
}

// ストアの値 (ログ由来の key と値) をどう壊しても、パニックせず、出る観測は今の設定の名前・形に合う利用者・評価する日だけ。回数の幅は逆転しない。
func FuzzPaymentProbe(f *testing.F) {
	f.Add("flows|card|user:42|05:00|60|", "2026-10-21", 9.0, 9.0, 9.0, 1792559400000.0, 1792559460000.0, 1.0)
	f.Add("repeats|pay|user:42|05:00|60|", "2026-10-21", 9.0, 9.0, 9.0, 1792559400000.0, 1792559460000.0, 0.0)
	f.Add("done|card|a|b|05:00|60|", "x", math.Inf(1), -1.0, math.NaN(), 0.0, 1e300, 5.0)
	c := payCheck()
	w := collect.Window{From: payAt(21, 5, 0, 0), To: payAt(21, 7, 0, 0)}
	f.Fuzz(func(t *testing.T, key, date string, n, low, high, first, last, ok float64) {
		var ms []record.Metric
		put := func(metric, key string, v float64) {
			ms = append(ms, record.Metric{Date: date, Source: "web", Metric: metric, Key: key, Value: v})
		}
		p := strings.Split(strings.TrimSuffix(key, "|"), "|")
		if len(p) >= 2 {
			put(cwlogs.MetricPaymentRead, p[len(p)-2]+"|"+p[len(p)-1], 0)
		}
		vals := map[string]float64{"n": n, "low": low, "high": high, "first": first, "last": last, "ok": ok, "from": last, "to": first}
		for _, name := range []string{"n", "low", "high", "first", "last", "ok", "from", "to"} {
			put(cwlogs.MetricPaymentCell, key+name, vals[name])
			put(cwlogs.MetricPaymentCell, strings.Replace(key, "flows", "done", 1)+name, vals[name])
		}
		obs, _, err := c.EvaluateWithNotes(context.Background(), onlyMetrics{ms: ms}, w, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range obs {
			k := strings.Split(o.Key, "|")
			if len(k) != 5 || k[0] != "flows" && k[0] != "repeats" || k[0] == "flows" && k[4] != "card" || k[0] == "repeats" && k[4] != "pay" || !validOperator(k[2]) ||
				k[3] != "2026-10-20" && k[3] != "2026-10-21" || o.Severity != High && o.Severity != Medium {
				t.Fatalf("%s %s", o.Key, o.Severity)
			}
			lo, hi := o.Data["count_min"].(float64), o.Data["count_max"].(float64)
			if !(lo <= hi && hi > 4) {
				t.Fatalf("%v〜%v", lo, hi)
			}
		}
	})
}
