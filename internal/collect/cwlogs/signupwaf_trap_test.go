package cwlogs

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/ja4"
	"github.com/CircleAround/arata/internal/record"
)

// 罠の入口のパスへの要求の JA4 (trap_hit の related の材料。ADR 0106 の 1 節)。値はすべて架空。

func TestSignupWAFTrapJA4(t *testing.T) {
	rows := []map[string]string{
		swRow("2026-10-21 10:00:00.000", "198.51.100.7", swJA4Tool, "GET", "0", "1", 2),
		swRow("2026-10-21 10:00:00.000", "198.51.100.7", swJA4Tool, "POST", "0", "1", 1), // メソッドを問わない
		swRow("2026-10-21 10:05:00.000", "2001:DB8::0001", swJA4Tool, "GET", "0", "1", 1),
		// 作成の POST・JA4 の無い・形の合わない要求は残さない
		swRow("2026-10-21 10:06:00.000", "198.51.100.8", swJA4Tool, "POST", "1", "0", 1),
		swRow("2026-10-21 10:07:00.000", "198.51.100.9", "", "GET", "0", "1", 1),
		swRow("2026-10-21 10:08:00.000", "198.51.100.10", "x", "GET", "0", "1", 1),
	}
	days := signupWAFTrapJA4(rows)
	d := days["2026-10-21"]
	k := func(ip string, h, m int) string {
		return ip + "|" + strconv.FormatInt(time.Date(2026, 10, 21, h, m, 0, 0, time.UTC).Unix(), 10) + "|" + swJA4Tool
	}
	if len(days) != 1 || len(d) != 2 || d[k("198.51.100.7", 10, 0)] != 3 || d[k("2001:db8::1", 10, 5)] != 1 {
		t.Fatalf("%v", days)
	}
}

func TestEmitSignupWAFTrapJA4(t *testing.T) {
	parts := &memParts{}
	at := time.Date(2026, 10, 21, 10, 0, 0, 0, time.UTC)
	var rows []map[string]string
	for i := 0; i < signupWAFTrapTop+2; i++ {
		n := 1
		if i == signupWAFTrapTop+1 {
			n = 9 // 最も多い組は残る
		}
		rows = append(rows, swRow(at.Add(time.Duration(i%60)*time.Minute).Format("2006-01-02 15:04:05.000"), "198.51.100."+strconv.Itoa(i/60+1), swJA4Tool, "GET", "0", "1", n))
	}
	if err := parts.PutPart(context.Background(), "waf", WAFSignupPartsQuery, at, time.Hour, rows, 3); err != nil {
		t.Fatal(err)
	}
	col := &Collector{src: wafSource(), checks: signupWAFChecks(), Parts: parts}
	sink := &sinkRecorder{}
	if err := col.emitSignupWAF(t.Context(), at, at.Add(24*time.Hour), sink); err != nil {
		t.Fatal(err)
	}
	m := sink.metrics()
	var kept int
	var top bool
	for k, v := range m {
		if strings.HasPrefix(k, "2026-10-21|"+MetricWAFSignupTrapJA4+"|") {
			kept++
			top = top || v == 9
		}
	}
	if kept != signupWAFTrapTop || !top || m["2026-10-21|"+MetricWAFSignupTrapDropped+"|"] != 2 {
		t.Fatalf("kept %d top %v dropped %v", kept, top, m["2026-10-21|"+MetricWAFSignupTrapDropped+"|"])
	}
}

// 行は WAF のログ由来 (ADR 0041)。守る規則: key は <IP の正規の形>|<分の頭でその日の中>|<JA4 の形>、値は 1 以上。
func FuzzSignupWAFTrapJA4(f *testing.F) {
	f.Add("2026-10-21 10:00:00.000", "198.51.100.7", swJA4Tool, "GET", "1", "2")
	f.Add("2026-10-21 23:59:59.999", "2001:db8::1%eth0", "x|y", "", "true", "NaN")
	f.Fuzz(func(t *testing.T, at, ip, fp, method, tp, n string) {
		rows := []map[string]string{{"t": at, "ip": ip, "ja4": fp, "method": method, "cp": "0", "tp": tp, "n": n}}
		for day, d := range signupWAFTrapJA4(rows) {
			for key, v := range d {
				parts := strings.Split(key, "|")
				if len(parts) != 3 {
					t.Fatalf("key %q", key)
				}
				a, err := netip.ParseAddr(parts[0])
				sec, err2 := strconv.ParseInt(parts[1], 10, 64)
				if err != nil || a.String() != parts[0] || err2 != nil || sec%60 != 0 || time.Unix(sec, 0).UTC().Format(record.DateLayout) != day ||
					!ja4.Valid(parts[2]) || !(v >= 1) {
					t.Fatalf("%q %v on %s", key, v, day)
				}
			}
		}
	})
}
