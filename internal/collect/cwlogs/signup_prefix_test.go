package cwlogs

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/record"
)

// 送り元の束 (IPv4 の /24・IPv6 の /48) と登録の方法 (ADR 0106 の 4 節)。値はすべて架空。

func signupViaRow(at, ip, via string) map[string]string {
	return cwlogstest.Rows("t", at, "ip", ip, signupHits, "1", "via", via)
}

func TestSignupPrefixWindows(t *testing.T) {
	rows := []map[string]string{
		// 203.0.113.0/24 の 3 つの送り元から 10 分に 5 件 (10:00〜10:09)。10:20 の 1 件は窓の外
		signupViaRow("2026-10-21 10:00:00.000", "203.0.113.7", "form"),
		signupViaRow("2026-10-21 10:02:00.000", "203.0.113.8", "form"),
		signupViaRow("2026-10-21 10:05:00.000", "203.0.113.9", "app"),
		signupViaRow("2026-10-21 10:07:00.000", "203.0.113.9", "app"),
		signupViaRow("2026-10-21 10:09:00.000", "203.0.113.7", "form"),
		signupViaRow("2026-10-21 10:20:00.000", "203.0.113.8", ""),
		// 1 つの送り元だけの束は数えない (送り元の判定が受け持つ)
		signupRow("2026-10-21 11:00:00.000", "198.51.100.5", 9),
		// IPv6 は /48
		signupRow("2026-10-21 12:00:00.000", "2001:db8:1:2::1", 1),
		signupRow("2026-10-21 12:01:00.000", "2001:db8:1:3::1", 1),
		signupRow("2026-10-21 12:02:00.000", "2001:db8:2::1", 1),
	}
	got := signupPrefixWindows(rows, 10*time.Minute)
	d := got["2026-10-21"]
	if len(d) != 2 {
		t.Fatalf("%+v", got)
	}
	p := d["203.0.113.0/24"]
	if p.max != 5 || p.ips != 3 || !p.at.Equal(time.Date(2026, 10, 21, 10, 0, 0, 0, time.UTC)) || p.count != 6 ||
		p.byIP["203.0.113.7"] != 2 || p.byIP["203.0.113.8"] != 2 || p.byIP["203.0.113.9"] != 2 || p.via["form"] != 3 || p.via["app"] != 2 || len(p.via) != 2 {
		t.Fatalf("%+v", p)
	}
	if v6 := d["2001:db8:1::/48"]; v6.max != 2 || v6.ips != 2 {
		t.Fatalf("%+v", d)
	}
}

func TestEmitSignupPrefixAndVia(t *testing.T) {
	parts := &memParts{}
	at := time.Date(2026, 10, 21, 10, 0, 0, 0, time.UTC)
	if err := parts.PutPart(context.Background(), "web", SignupPartsQuery, at, time.Hour, nil, 3); err != nil {
		t.Fatal(err)
	}
	col := &Collector{src: nginxSource(), Parts: parts}
	rows := []map[string]string{
		signupViaRow("2026-10-21 10:00:00.000", "203.0.113.7", "form"),
		signupViaRow("2026-10-21 10:02:00.000", "203.0.113.8", "form"),
		signupViaRow("2026-10-21 11:05:00.000", "203.0.113.9", "app"),
	}
	sink := &sinkRecorder{}
	if err := col.emitSignupDays(t.Context(), at, at.Add(24*time.Hour), 10*time.Minute, rows, SignupPartsQuery, nil, sink); err != nil {
		t.Fatal(err)
	}
	m := sink.metrics()
	day := "2026-10-21|"
	for k, want := range map[string]float64{
		day + MetricSignupPrefixWindowMax + "|203.0.113.0/24":       2,
		day + MetricSignupPrefixWindowIPs + "|203.0.113.0/24":       2,
		day + MetricSignupPrefixWindowAt + "|203.0.113.0/24":        float64(at.Unix()),
		day + MetricSignupPrefixCount + "|203.0.113.0/24":           3,
		day + MetricSignupPrefixIPs + "|203.0.113.0/24|203.0.113.7": 1,
		day + MetricSignupPrefixIPs + "|203.0.113.0/24|203.0.113.9": 1,
		day + MetricSignupPrefixVia + "|203.0.113.0/24|form":        2,
		day + MetricSignupPrefixVia + "|203.0.113.0/24|app":         1,
		day + MetricSignupViaHour + "|form|10":                      2,
		day + MetricSignupViaHour + "|app|11":                       1,
	} {
		if got, ok := m[k]; !ok || got != want {
			t.Errorf("%s = %v (ok %v), want %v", k, got, ok, want)
		}
	}
	for k := range m {
		if k == day+MetricSignupViaHour+"||10" {
			t.Errorf("方法の無い登録を数えた: %s", k)
		}
	}
}

// B (と A の登録) の結果の行はログ由来 (ADR 0041)。任意の行から束の値を作る。
// 守る規則:
//   - 束の key は IPv4 の /24 か IPv6 の /48 の正規の形で、その日の送り元はどれも束の中にあり、2 つ以上
//   - 窓の最大は 1 以上で、窓の始まりはその日。窓の中の送り元の数は 1 以上
//   - 方法の key は方法の形 ([a-z_]{1,32}) だけ
func FuzzSignupPrefixWindows(f *testing.F) {
	f.Add("2026-10-21 10:00:00.000", "203.0.113.7", "2", "form", "2026-10-21 10:05:00.000", "203.0.113.8", "1", "app")
	f.Add("2026-10-21 23:59:00.000", "2001:db8::1", "1e308", "x|y", "2026-10-22 00:01:00.000", "2001:db8::2", "NaN", "")
	f.Add("2026-10-21 10:00:00.000", "::ffff:203.0.113.7", "1", "FORM", "2026-10-21 10:00:00.000", "fe80::1%eth0", "3", "a b")
	f.Fuzz(func(t *testing.T, t1, ip1, n1, via1, t2, ip2, n2, via2 string) {
		rows := []map[string]string{
			cwlogstest.Rows("t", t1, "ip", ip1, signupHits, n1, "via", via1),
			cwlogstest.Rows("t", t2, "ip", ip2, signupHits, n2, "via", via2),
			cwlogstest.Rows("t", t1, "ip", ip2, signupHits, n1, "via", via2),
		}
		for day, m := range signupPrefixWindows(rows, 10*time.Minute) {
			for key, v := range m {
				p, err := netip.ParsePrefix(key)
				if err != nil || p.String() != key || p.Addr().Is4() && p.Bits() != 24 || !p.Addr().Is4() && p.Bits() != 48 || p != p.Masked() {
					t.Fatalf("束 %q", key)
				}
				if len(v.byIP) < 2 {
					t.Fatalf("送り元 %v", v.byIP)
				}
				for ip := range v.byIP {
					if a, err := netip.ParseAddr(ip); err != nil || !p.Contains(a) {
						t.Fatalf("束 %s の外の送り元 %q", key, ip)
					}
				}
				if !(v.max >= 1) || v.ips < 1 || v.at.Format(record.DateLayout) != day {
					t.Fatalf("%s %+v", key, v)
				}
				for via := range v.via {
					if !signupViaRe.MatchString(via) {
						t.Fatalf("方法 %q", via)
					}
				}
			}
		}
	})
}
