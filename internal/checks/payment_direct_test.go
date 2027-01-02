package checks

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// payment_probe の direct (番号の無い書き込み。ADR 0165 の 6 節)。値はすべて架空。

func directCheck() PaymentProbe {
	return PaymentProbe{Config: config.PaymentProbe{Sources: []string{"web"}, Window: "10m", DirectRows: []config.PaymentDirectRow{{Name: "hook", Severity: "high"}}}}
}

func (m metricSeed) directRead(from, to time.Time) {
	for h := from; h.Before(to); h = h.Add(time.Hour) {
		m.payPart(h, 60, cwlogs.MetricPaymentDirectRead, "", 0)
	}
}

func (m metricSeed) direct(ip string, at time.Time, ok, s4, s5 float64) {
	v := map[string]float64{"ok": ok, "s4": s4, "s5": s5, "first": float64(at.UnixMilli()), "last": float64(at.UnixMilli())}
	if ok > 0 {
		v["pass"] = v["first"]
	}
	h := at.Truncate(time.Hour)
	for f, x := range v {
		m.put(h.Format(record.DateLayout), "web", cwlogs.MetricPaymentDirect, strings.Join([]string{"hook", ip, h.Format("15:04"), "60", f}, "|"), x)
	}
}

func runDirect(t *testing.T, m metricSeed, al *allowlist.List, from, to time.Time) (string, string, map[string]Observation) {
	t.Helper()
	obs, notes, err := directCheck().EvaluateWithNotes(context.Background(), m.st, collect.Window{From: from, To: to}, al)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	got := map[string]Observation{}
	for _, o := range obs {
		out = append(out, fmt.Sprintf("%s:%s:%v/%v/%v", o.Key, o.Severity, o.Data["passed"], o.Data["status_4xx"], o.Data["status_5xx"]))
		got[o.Key] = o
	}
	return strings.Join(out, "\n"), strings.Join(notes, "\n"), got
}

// 断られた送り元が 100 来た後に通った送り元が 1 つ来れば、それが 1 件の新しい指摘になる。断られた側は 1 件のまま。
func TestPaymentDirectPassedAfterRefused(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.directRead(payAt(21, 0, 0, 0), payAt(21, 7, 0, 0))
	for i := 1; i <= 100; i++ {
		m.direct(fmt.Sprintf("198.51.100.%d", i), payAt(21, 5, i%60, 0), 0, float64(1+i%7), 0)
	}
	got, notes, obs := runDirect(t, m, nil, payAt(21, 5, 0, 0), payAt(21, 6, 0, 0))
	const refused = "direct|web|refused|2026-10-21|hook"
	if !strings.HasPrefix(got, refused+":medium:0/") || strings.Contains(got, "\n") || notes != "" {
		t.Fatalf("断られただけ:\n%s\n%s", got, notes)
	}
	d := obs[refused].Data
	if top := d["top_ips"].([]map[string]any); d["ips"] != 100 || len(top) != 5 || top[0]["requests"] != 7.0 || d["bundle"] != "refused" {
		t.Errorf("まとめの中身: %v", d)
	}
	// 前に断られた送り元 (198.51.100.9) が、後で通る
	m.direct("198.51.100.9", payAt(21, 6, 10, 0), 1, 0, 0)
	got, _, obs = runDirect(t, m, nil, payAt(21, 6, 0, 0), payAt(21, 7, 0, 0))
	if !strings.Contains(got, "direct|web|ip:198.51.100.9|2026-10-21|hook:high:1/") || len(obs) != 2 || obs[refused].Data["ips"] != 99 {
		t.Fatalf("後で通った:\n%s", got)
	}
}

// 通った送り元は早く通った順に 3 つまで 1 件ずつ、その先は 1 件。口ごと・日ごとに最大 5 件。後の回で、先の指摘の Key は変わらない。
func TestPaymentDirectBundles(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.directRead(payAt(21, 0, 0, 0), payAt(21, 9, 0, 0))
	solo := func(n int) string { return fmt.Sprintf("direct|web|ip:198.51.100.%d|2026-10-21|hook", n) }
	m.direct("198.51.100.99", payAt(21, 4, 0, 0), 0, 500, 0)
	var seen []string
	for i := 1; i <= 8; i++ { // 番号の大きい順に通る
		m.direct(fmt.Sprintf("198.51.100.%d", 10-i), payAt(21, i, 0, 0), float64(i), 0, 1)
		_, _, obs := runDirect(t, m, nil, payAt(21, i, 0, 0), payAt(21, i+1, 0, 0))
		if len(obs) > 5 {
			t.Fatalf("%d 件", len(obs))
		}
		for _, k := range seen {
			if _, ok := obs[k]; !ok {
				t.Errorf("%d 回目で %s が消えた", i, k)
			}
		}
		if i <= 3 {
			seen = append(seen, solo(10-i))
		}
	}
	_, _, obs := runDirect(t, m, nil, payAt(21, 8, 0, 0), payAt(21, 9, 0, 0))
	o, ok := obs["direct|web|others|2026-10-21|hook"]
	if !ok || len(obs) != 5 || o.Severity != High || o.Data["ips"] != 5 || o.Data["passed"] != 30.0 || o.Data["status_5xx"] != 5.0 {
		t.Fatalf("まとめ: %v %+v", ok, o)
	}
	if top := o.Data["top_ips"].([]map[string]any); top[0]["ip"] != "198.51.100.2" || top[0]["passed"] != 8.0 {
		t.Errorf("多い順: %v", top)
	}
	if _, ok := o.Data["ip"]; ok {
		t.Error("まとめに ip がある")
	}
	// 次の日は別の指摘。前の日の分も同じ Key で出る
	m.directRead(payAt(22, 0, 0, 0), payAt(22, 1, 0, 0))
	m.direct("198.51.100.9", payAt(22, 0, 30, 0), 1, 0, 0)
	if _, _, obs := runDirect(t, m, nil, payAt(22, 0, 0, 0), payAt(22, 1, 0, 0)); len(obs) != 6 {
		t.Errorf("次の日: %d 件", len(obs))
	}
}

func TestPaymentDirectNotesAndAllowlist(t *testing.T) {
	m := metricSeed{newStore(t), t}
	if got, notes, _ := runDirect(t, m, nil, payAt(21, 5, 0, 0), payAt(21, 6, 0, 0)); got != "" || !strings.Contains(notes, "読んだ部品が無い") {
		t.Errorf("読んでいない: %q %q", got, notes)
	}
	m.directRead(payAt(21, 0, 0, 0), payAt(21, 3, 0, 0))
	m.payPart(payAt(21, 4, 0, 0), 60, cwlogs.MetricPaymentDirectRead, "", 1)
	for k, n := range map[string]float64{cwlogs.PaymentSkippedUnknown: 7, cwlogs.PaymentSkippedBoundary: 2, cwlogs.PaymentSkippedDropped: 3} {
		m.put("2026-10-21", "web", cwlogs.MetricPaymentDirectSkipped, k, n)
	}
	m.direct("198.51.100.1", payAt(21, 2, 0, 0), 1, 0, 0)
	m.direct("198.51.100.2", payAt(21, 2, 0, 0), 1, 0, 0)
	m.direct("198.51.100.3", payAt(21, 3, 30, 0), 1, 0, 0) // 読んだ印の無い部品の値は使わない
	al, err := allowlist.Parse([]byte("source_ips:\n  - cidr: 198.51.100.1/32\n    note: 架空の拠点\nshared_sources:\n  - cidr: 198.51.100.2/32\n    note: 架空の会場\n    approved_by: alice\n    approved_at: 2026-10-01\n"))
	if err != nil {
		t.Fatal(err)
	}
	got, notes, obs := runDirect(t, m, al, payAt(21, 4, 0, 0), payAt(21, 5, 0, 0))
	if got != "direct|web|ip:198.51.100.2|2026-10-21|hook:high:1/0/0" || obs["direct|web|ip:198.51.100.2|2026-10-21|hook"].Data["shared"] != true {
		t.Errorf("source_ips は外し、shared_sources は印だけ:\n%s", got)
	}
	for _, want := range []string{"03:00〜04:00 を読んでいない", "04:00 からの部品は行の上限", "7 件は、ステータスが分からない", "2 件は、部品の境", "3 組を残していない"} {
		if !strings.Contains(notes, want) {
			t.Errorf("注記に %q が無い:\n%s", want, notes)
		}
	}
	// 前の日の分の注記は、その日の回が出したので出さない
	m.directRead(payAt(22, 0, 0, 0), payAt(22, 1, 0, 0))
	if _, notes, _ := runDirect(t, m, al, payAt(22, 0, 0, 0), payAt(22, 1, 0, 0)); notes != "" {
		t.Errorf("次の日の注記: %s", notes)
	}
}

// ストアの値をどう壊しても、パニックせず、Key は設定の名前・正しい形の送り元かまとめ・評価する日だけで、口ごと・日ごとに 5 件まで。
func FuzzPaymentDirect(f *testing.F) {
	f.Add("hook|198.51.100.1|05:00|60|", "05:00|60", 1.0, 2.0, 0.0, int64(600000), int64(0))
	f.Add("hook|2001:db8:1:2::/64|05:15|15|", "05:15|15", 0.0, 1.0, 9.0, int64(900000), int64(1))
	f.Add("nope|x|99:00|7|", "99:00|7", -1.0, 1e308, 1e308, int64(-5), int64(9e15))
	f.Fuzz(func(t *testing.T, key, part string, ok, s4, s5 float64, at, span int64) {
		var ms []record.Metric
		base := payAt(21, 5, 0, 0).UnixMilli()
		put := func(metric, k string, v float64) {
			ms = append(ms, record.Metric{Date: "2026-10-21", Source: "web", Metric: metric, Key: k, Value: v})
		}
		put(cwlogs.MetricPaymentDirectRead, part, 0)
		for k, v := range map[string]float64{"ok": ok, "s4": s4, "s5": s5, "first": float64(base + at), "last": float64(base + at + span), "pass": float64(base + at)} {
			put(cwlogs.MetricPaymentDirect, key+k, v)
		}
		obs, _, err := directCheck().EvaluateWithNotes(context.Background(), onlyMetrics{ms: ms}, collect.Window{From: payAt(21, 5, 0, 0), To: payAt(21, 6, 0, 0)}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(obs) > 5 {
			t.Fatalf("%d 件", len(obs))
		}
		for _, o := range obs {
			k := o.Key
			p := strings.Split(k, "|")
			ip, solo := strings.CutPrefix(p[2], "ip:")
			if len(p) != 5 || p[0] != "direct" || p[1] != "web" || p[3] != "2026-10-21" || p[4] != "hook" || solo && !cwlogs.ValidWriteIPSubject(ip) || !solo && p[2] != "refused" {
				t.Fatalf("Key %q", k)
			}
			if solo != (o.Severity == High) || solo != (o.Data["passed"].(float64) >= 1) || !reflect.DeepEqual(o.Data["date"], "2026-10-21") {
				t.Fatalf("%+v", o)
			}
		}
	})
}
