package ipranges

import (
	"net/netip"
	"strings"
	"testing"
)

func TestSourceGroup(t *testing.T) {
	sha := strings.Repeat("a", 64)
	tb, err := Parse(strings.NewReader(Header + "\n" +
		"#source\ticloud_relay\tfetched=2026-10-01\t2026-10-01\tegress-ip-ranges.csv\t" + sha + "\n" +
		"icloud_relay\tJP\t10.0.0.0/8\n"))
	if err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]string{
		"192.0.2.9":        "192.0.2.0/24",
		"::ffff:192.0.2.9": "192.0.2.0/24",
		"2001:db8:1:2::5":  "2001:db8:1:2::/64",
		"10.1.2.3":         "relay:icloud_relay",
		"fe80::1%eth0":     "",
	} {
		a, _ := netip.ParseAddr(ip)
		if got := tb.SourceGroup(a); got != want {
			t.Errorf("%s: %q, want %q", ip, got, want)
		}
		if want != "" && !ValidSourceGroup(want) {
			t.Errorf("ValidSourceGroup(%q) = false", want)
		}
	}
	if got := (*Table)(nil).SourceGroup(netip.MustParseAddr("10.1.2.3")); got != "10.1.2.0/24" {
		t.Errorf("nil table: %q", got)
	}
	for _, s := range []string{"", "192.0.2.9", "192.0.2.9/24", "192.0.2.0/32", "10.0.0.0/16", "2001:db8::/48", "::ffff:192.0.2.0/120", "relay:", "relay:aws", "relay:x|y", "192.0.2.00/24"} {
		if ValidSourceGroup(s) {
			t.Errorf("ValidSourceGroup(%q) = true", s)
		}
	}
}

// まとまりの key (日の値。信用できない入力) の形の規則 (ADR 0041)。受けた値は SourceGroup の返す形で、正規の形に戻すと同じ文字列。
func FuzzValidSourceGroup(f *testing.F) {
	for _, s := range []string{"192.0.2.0/24", "2001:db8:1:2::/64", "relay:icloud_relay", "relay:", "192.0.2.1/24", "::ffff:192.0.2.0/120", "192.0.2.0/24|x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if !ValidSourceGroup(s) {
			return
		}
		if strings.Contains(s, "|") {
			t.Fatalf("区切りの | を含む: %q", s)
		}
		if p, ok := strings.CutPrefix(s, "relay:"); ok {
			if !IsRelay(p) {
				t.Fatalf("中継の事業者でない: %q", s)
			}
			return
		}
		pf := netip.MustParsePrefix(s)
		if got := (*Table)(nil).SourceGroup(pf.Addr()); got != s {
			t.Fatalf("SourceGroup(%s) = %q, want %q", pf.Addr(), got, s)
		}
	})
}
