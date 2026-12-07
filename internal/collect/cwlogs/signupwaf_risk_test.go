package cwlogs

import (
	"context"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/ja4"
	"github.com/CircleAround/arata/internal/record"
)

// 危険のラベルの付いた作成の POST の日の値 (signup_waf_risk の材料。ADR 0106 の 3 節の 3 段目)。値はすべて架空。

const riskBot = "awswaf:managed:aws:acfp:signal:automated_browser"

func riskLabels() map[string]string {
	return map[string]string{signupWAFColumn(riskHigh): riskHigh, signupWAFColumn(riskBot): riskBot}
}

func riskRow(at, ip, ja4, method, cp string, n int, labels map[string]int) map[string]string {
	r := swRow(at, ip, ja4, method, cp, "0", n)
	for l, v := range labels {
		r[signupWAFColumn(l)] = strconv.Itoa(v)
	}
	return r
}

func TestSignupWAFRiskMinutes(t *testing.T) {
	rows := []map[string]string{
		// 10:00 に 198.51.100.7 から作成の POST が 3 件、うち 2 件に risk_score:high、1 件に automated_browser (JA4 は 2 種類)
		riskRow("2026-10-21 10:00:00.000", "198.51.100.7", swJA4Tool, "POST", "1", 2, map[string]int{riskHigh: 2, riskBot: 1}),
		riskRow("2026-10-21 10:00:00.000", "198.51.100.7", swJA4Other, "POST", "1", 1, nil),
		// ラベルの無い作成の POST・罠の入口・GET・知らない列は残さない
		riskRow("2026-10-21 10:01:00.000", "198.51.100.8", swJA4Tool, "POST", "1", 4, map[string]int{riskHigh: 0}),
		riskRow("2026-10-21 10:02:00.000", "198.51.100.9", swJA4Tool, "GET", "1", 1, map[string]int{riskHigh: 1}),
		riskRow("2026-10-21 10:03:00.000", "198.51.100.10", swJA4Tool, "POST", "0", 1, map[string]int{riskHigh: 1}),
		// IPv6 の送り元は正規の形に。JA4 の無い POST もラベルがあれば残す
		riskRow("2026-10-21 23:59:00.000", "2001:DB8::0001", "", "POST", "1", 1, map[string]int{riskBot: 1}),
	}
	rows[0]["rl_ffffffffffff"] = "9"
	days := signupWAFRiskMinutes(rows, riskLabels())
	d := days["2026-10-21"]
	if len(days) != 1 || len(d) != 2 {
		t.Fatalf("%+v", days)
	}
	m := d[riskMinuteKey("198.51.100.7", time.Date(2026, 10, 21, 10, 0, 0, 0, time.UTC))]
	if m == nil || m.risky != 2 || m.posts != 3 || m.labels[riskHigh] != 2 || m.labels[riskBot] != 1 || len(m.labels) != 2 ||
		m.ja4[swJA4Tool] != 2 || len(m.ja4) != 1 {
		t.Fatalf("%+v", m)
	}
	v6 := d[riskMinuteKey("2001:db8::1", time.Date(2026, 10, 21, 23, 59, 0, 0, time.UTC))]
	if v6 == nil || v6.risky != 1 || len(v6.ja4) != 0 {
		t.Fatalf("%+v", d)
	}
}

func TestEmitSignupWAFRisk(t *testing.T) {
	parts := &memParts{}
	at := time.Date(2026, 10, 21, 10, 0, 0, 0, time.UTC)
	rows := []map[string]string{
		riskRow("2026-10-21 10:00:00.000", "198.51.100.7", swJA4Tool, "POST", "1", 2, map[string]int{riskHigh: 2}),
		riskRow("2026-10-21 10:00:00.000", "198.51.100.7", swJA4Other, "POST", "1", 1, nil),
	}
	if err := parts.PutPart(context.Background(), "waf", WAFSignupPartsQuery, at, time.Hour, rows, 3); err != nil {
		t.Fatal(err)
	}
	c := signupWAFChecks()
	col := &Collector{src: wafSource(), checks: c, Parts: parts}
	sink := &sinkRecorder{}
	if err := col.emitSignupWAF(t.Context(), at, at.Add(24*time.Hour), sink); err != nil {
		t.Fatal(err)
	}
	m := sink.metrics()
	key := "198.51.100.7|" + strconv.FormatInt(at.Unix(), 10)
	day := "2026-10-21|"
	for k, want := range map[string]float64{
		day + MetricWAFSignupRiskPosts + "|" + key:                   2,
		day + MetricWAFSignupRiskMinutePosts + "|" + key:             3,
		day + MetricWAFSignupRiskLabels + "|" + key + "|" + riskHigh: 2,
		day + MetricWAFSignupRiskJA4 + "|" + key + "|" + swJA4Tool:   2,
	} {
		if got, ok := m[k]; !ok || got != want {
			t.Errorf("%s = %v (ok %v), want %v", k, got, ok, want)
		}
	}
	if _, ok := m[day+MetricWAFSignupRiskDropped+"|"]; ok {
		t.Fatal("dropped without overflow")
	}
}

// 1 日に残す組は signupWAFRiskTop まで。危険な POST の多い順に残し、超えた数を dropped に。
func TestEmitSignupWAFRiskTop(t *testing.T) {
	parts := &memParts{}
	at := time.Date(2026, 10, 21, 10, 0, 0, 0, time.UTC)
	var rows []map[string]string
	for i := 0; i < signupWAFRiskTop+3; i++ {
		ts := at.Add(time.Duration(i%60) * time.Minute).Format("2006-01-02 15:04:05.000")
		n := 1
		if i == signupWAFRiskTop+2 {
			n = 5 // 最後の組が最も多い: 残る
		}
		rows = append(rows, riskRow(ts, "198.51.100."+strconv.Itoa(i/60+1), swJA4Tool, "POST", "1", n, map[string]int{riskHigh: n}))
	}
	if err := parts.PutPart(context.Background(), "waf", WAFSignupPartsQuery, at, time.Hour, rows, 3); err != nil {
		t.Fatal(err)
	}
	col := &Collector{src: wafSource(), checks: signupWAFChecks(), Parts: parts}
	sink := &sinkRecorder{}
	if err := col.emitSignupWAF(t.Context(), at, at.Add(24*time.Hour), sink); err != nil {
		t.Fatal(err)
	}
	var kept int
	var top bool
	for k := range sink.metrics() {
		if strings.HasPrefix(k, "2026-10-21|"+MetricWAFSignupRiskPosts+"|") {
			kept++
			top = top || strings.HasSuffix(k, "|"+strconv.FormatInt(at.Add(time.Duration((signupWAFRiskTop+2)%60)*time.Minute).Unix(), 10)) &&
				strings.Contains(k, "|198.51.100."+strconv.Itoa((signupWAFRiskTop+2)/60+1)+"|")
		}
	}
	if kept != signupWAFRiskTop || !top || sink.metrics()["2026-10-21|"+MetricWAFSignupRiskDropped+"|"] != 3 {
		t.Fatalf("kept %d top %v dropped %v", kept, top, sink.metrics()["2026-10-21|"+MetricWAFSignupRiskDropped+"|"])
	}
}

// 行は WAF のログ由来 (ADR 0041)。任意の値で危険な分を作る。
// 守る規則:
//   - key の送り元は IP の正規の形、分は分の頭で、その日の中
//   - risky は 1 以上で posts 以下。ラベルは設定した名前だけで、どれも risky 以下。JA4 は JA4 の形だけ
func FuzzSignupWAFRiskMinutes(f *testing.F) {
	f.Add("2026-10-21 10:00:00.000", "198.51.100.7", swJA4Tool, "POST", "1", "3", "2", "1")
	f.Add("2026-10-21 23:59:59.999", "2001:db8::1%eth0", "x", "post", "true", "1e308", "NaN", "-1")
	f.Fuzz(func(t *testing.T, at, ip, fp, method, cp, n, l1, l2 string) {
		rows := []map[string]string{{"t": at, "ip": ip, "ja4": fp, "method": method, "cp": cp, "tp": "0", "n": n,
			signupWAFColumn(riskHigh): l1, signupWAFColumn(riskBot): l2}}
		for day, d := range signupWAFRiskMinutes(rows, riskLabels()) {
			for key, m := range d {
				ipPart, minute, ok := strings.Cut(key, "|")
				a, err := netip.ParseAddr(ipPart)
				sec, err2 := strconv.ParseInt(minute, 10, 64)
				if !ok || err != nil || a.String() != ipPart || err2 != nil || sec%60 != 0 || time.Unix(sec, 0).UTC().Format(record.DateLayout) != day {
					t.Fatalf("key %q on %s", key, day)
				}
				if !(m.risky >= 1) || m.risky > m.posts || math.IsInf(m.posts, 0) {
					t.Fatalf("%+v", m)
				}
				for l, v := range m.labels {
					if l != riskHigh && l != riskBot || !(v >= 1) || v > m.risky {
						t.Fatalf("label %q %v", l, v)
					}
				}
				for k := range m.ja4 {
					if !ja4.Valid(k) {
						t.Fatalf("ja4 %q", k)
					}
				}
			}
		}
	})
}
