package cwlogs

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/ja4"
	"github.com/CircleAround/arata/internal/record"
)

// WAF との突き合わせのクエリ signup_waf (ADR 0106 の 3 節の 3 段目・4 節・1 節)。値はすべて架空。

const (
	swJA4Tool  = "t13d1516h2_aaaaaaaaaaaa_cccccccccccc" // 同じ道具
	swJA4Other = "t13d1516h2_aaaaaaaaaaaa_dddddddddddd"
	riskHigh   = "awswaf:managed:aws:acfp:risk_score:high"
)

func signupWAFChecks() config.Checks {
	c := config.DefaultChecks()
	c.SignupWAF = config.SignupWAF{Sources: []string{"waf"}, CreationPaths: []string{"/users", "/api/signup"}}
	c.SignupWAFRisk.Labels = []string{riskHigh}
	c.TrapHit.WAFPaths = []string{"/fake-admin"}
	return c
}

func TestSignupWAFQuery(t *testing.T) {
	p, _ := ProfileFor(wafSource())
	q, err := SignupWAFQuery(p, signupWAFChecks())
	if err != nil {
		t.Fatal(err)
	}
	if q.Name != WAFSignupPartsQuery {
		t.Fatal(q.Name)
	}
	col := signupWAFColumn(riskHigh)
	for _, want := range []string{
		`| parse path /(?i)^(?<sw_create>(?:\/users|\/api\/signup))/`,
		`| parse path /(?i)^(?<sw_trap>(?:\/fake-admin))/`,
		`| filter (method = "POST" and ispresent(sw_create)) or ispresent(sw_trap)`,
		`| fields ispresent(sw_create) as cp, ispresent(sw_trap) as tp, strcontains(@message, '"name":"` + riskHigh + `"') as ` + signupWAFField(col),
		`| stats count(*) as n, sum(` + signupWAFField(col) + `) as ` + col + ` by bin(1m) as t, ip, ja4Fingerprint as ja4, action, method, cp, tp`,
		`| limit 10000`,
	} {
		if !strings.Contains(q.Query, want) {
			t.Errorf("missing %q in\n%s", want, q.Query)
		}
	}
	// 罠の入口と危険のラベルが無ければ、その印を作らない
	c := signupWAFChecks()
	c.TrapHit.WAFPaths, c.SignupWAFRisk.Labels = nil, nil
	q, err = SignupWAFQuery(p, c)
	if err != nil || strings.Contains(q.Query, "sw_trap") || strings.Contains(q.Query, "strcontains") ||
		!strings.Contains(q.Query, `| filter method = "POST" and ispresent(sw_create)`) || !strings.Contains(q.Query, `| fields ispresent(sw_create) as cp, 0 as tp`) {
		t.Fatalf("%v\n%s", err, q.Query)
	}
	// 作成のパスが無ければ流さない
	c.SignupWAF.CreationPaths = nil
	if _, err := SignupWAFQuery(p, c); err == nil {
		t.Fatal("作成のパスが無い")
	}
}

func swRow(at, ip, ja4, method, cp, tp string, n int) map[string]string {
	return cwlogstest.Rows("t", at, "ip", ip, "ja4", ja4, "action", "ALLOW", "method", method, "cp", cp, "tp", tp, "n", strconv.Itoa(n))
}

func TestSignupWAFDays(t *testing.T) {
	rows := []map[string]string{
		// 同じ JA4 の 3 つの送り元から 10 分に 6 件の作成の POST (10:00〜10:08)
		swRow("2026-10-21 10:00:00.000", "203.0.113.7", swJA4Tool, "POST", "1", "0", 2),
		swRow("2026-10-21 10:03:00.000", "198.51.100.8", swJA4Tool, "POST", "1", "0", 2),
		swRow("2026-10-21 10:08:00.000", "192.0.2.9", swJA4Tool, "POST", "true", "false", 2),
		swRow("2026-10-21 10:30:00.000", "192.0.2.9", swJA4Tool, "POST", "1", "0", 1),
		// 1 つの送り元だけの JA4 は束ねない (割合の材料には数える)
		swRow("2026-10-21 11:00:00.000", "203.0.113.20", swJA4Other, "POST", "1", "0", 4),
		// JA4 の無い作成の POST は合計にだけ数える。形の合わない JA4 も
		swRow("2026-10-21 11:00:00.000", "203.0.113.21", "", "POST", "1", "0", 3),
		swRow("2026-10-21 11:00:00.000", "203.0.113.22", "not-a-ja4", "POST", "1", "0", 1),
		// 罠の入口の要求は作成の POST に数えない
		swRow("2026-10-21 12:00:00.000", "203.0.113.30", swJA4Tool, "GET", "0", "1", 5),
		swRow("2026-10-21 12:01:00.000", "203.0.113.31", swJA4Tool, "GET", "1", "0", 5),
	}
	d := signupWAFDays(rows, 10*time.Minute)["2026-10-21"]
	if d.total != 15 || d.posts[swJA4Tool] != 7 || d.posts[swJA4Other] != 4 || len(d.posts) != 2 {
		t.Fatalf("%+v", d)
	}
	w, ok := d.ja4[swJA4Tool]
	if !ok || len(d.ja4) != 1 || w.max != 6 || w.ips != 3 || !w.at.Equal(time.Date(2026, 10, 21, 10, 0, 0, 0, time.UTC)) || w.count != 7 || w.byIP["192.0.2.9"] != 3 {
		t.Fatalf("%+v", d.ja4)
	}
}

func TestEmitSignupWAF(t *testing.T) {
	parts := &memParts{}
	at := time.Date(2026, 10, 21, 10, 0, 0, 0, time.UTC)
	rows := []map[string]string{
		swRow("2026-10-21 10:00:00.000", "203.0.113.7", swJA4Tool, "POST", "1", "0", 2),
		swRow("2026-10-21 10:03:00.000", "198.51.100.8", swJA4Tool, "POST", "1", "0", 1),
		// 2 つの送り元だが窓の中は 1 件ずつ (窓の値は 2 件から残す。signupStoreMin)
		swRow("2026-10-21 10:00:00.000", "198.51.100.20", swJA4Other, "POST", "1", "0", 1),
		swRow("2026-10-21 10:50:00.000", "198.51.100.21", swJA4Other, "POST", "1", "0", 1),
	}
	if err := parts.PutPart(context.Background(), "waf", WAFSignupPartsQuery, at, time.Hour, rows, 3); err != nil {
		t.Fatal(err)
	}
	c := signupWAFChecks()
	col := &Collector{src: wafSource(), checks: c, Parts: parts}
	sink := &sinkRecorder{}
	if err := col.emitSignupWAF(t.Context(), at.AddDate(0, 0, -1), at.Add(24*time.Hour), sink); err != nil {
		t.Fatal(err)
	}
	m := sink.metrics()
	day := "2026-10-21|"
	for k, want := range map[string]float64{
		day + MetricWAFSignupHours + "|":                               1,
		day + MetricWAFSignupPostsTotal + "|":                          5,
		day + MetricWAFSignupPosts + "|" + swJA4Tool:                   3,
		day + MetricWAFSignupJA4WindowMax + "|" + swJA4Tool:            3,
		day + MetricWAFSignupJA4WindowIPs + "|" + swJA4Tool:            2,
		day + MetricWAFSignupJA4WindowAt + "|" + swJA4Tool:             float64(at.Unix()),
		day + MetricWAFSignupJA4Count + "|" + swJA4Tool:                3,
		day + MetricWAFSignupJA4IPs + "|" + swJA4Tool + "|203.0.113.7": 2,
	} {
		if got, ok := m[k]; !ok || got != want {
			t.Errorf("%s = %v (ok %v), want %v", k, got, ok, want)
		}
	}
	if _, ok := m[day+MetricWAFSignupJA4WindowMax+"|"+swJA4Other]; ok {
		t.Errorf("a window of 1 was stored")
	}
	for _, r := range sink.recs {
		if mm, ok := r.(record.Metric); ok && (mm.From != record.KindWAFSignup || mm.Date != "2026-10-21") {
			t.Fatalf("From or an unread day: %+v", mm)
		}
	}
}

// signup_waf の行は WAF のログ由来 (ADR 0041)。任意の値で日の値を作る。
// 守る規則:
//   - JA4 の key は JA4 の形だけで、窓の送り元はどれも IP の形で 2 つ以上。窓の最大は 1 以上で、その日の作成の POST の数以下。窓の始まりはその日
//   - 合計は JA4 ごとの数の和以上
func FuzzSignupWAFDays(f *testing.F) {
	f.Add("2026-10-21 10:00:00.000", "203.0.113.7", swJA4Tool, "POST", "1", "0", "3", "198.51.100.8")
	f.Add("2026-10-21 23:59:00.000", "2001:db8::1", swJA4Tool, "post", "true", "1", "1e308", "x")
	f.Add("bad", "", "", "", "", "", "-1", "")
	f.Fuzz(func(t *testing.T, at, ip, fp, method, cp, tp, n, ip2 string) {
		rows := []map[string]string{
			cwlogstest.Rows("t", at, "ip", ip, "ja4", fp, "method", method, "cp", cp, "tp", tp, "n", n),
			cwlogstest.Rows("t", at, "ip", ip2, "ja4", fp, "method", "POST", "cp", "1", "tp", "0", "n", n),
		}
		for day, d := range signupWAFDays(rows, 10*time.Minute) {
			var sum float64
			for k, v := range d.posts {
				if !ja4.Valid(k) || !(v > 0) {
					t.Fatalf("posts %q %v", k, v)
				}
				sum += v
			}
			if d.total < sum {
				t.Fatalf("total %v < %v", d.total, sum)
			}
			for k, w := range d.ja4 {
				if !ja4.Valid(k) || len(w.byIP) < 2 || w.ips < 1 || !(w.max >= 1) || w.max > w.count || w.at.Format(record.DateLayout) != day {
					t.Fatalf("%q %+v", k, w)
				}
				for ip := range w.byIP {
					if a, err := netip.ParseAddr(ip); err != nil || a.String() != ip {
						t.Fatalf("ip %q", ip)
					}
				}
			}
		}
	})
}
