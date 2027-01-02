package allowlist

import (
	"net/netip"
	"testing"
	"time"
)

// 範囲の一部でもかかれば真。期限の切れた shared_sources は使わない。値はすべて架空。
func TestTouchesSource(t *testing.T) {
	l, err := Parse([]byte("source_ips:\n  - { cidr: '2001:db8:0:5::1/128', note: office }\n  - { cidr: 203.0.113.0/28, note: office }\nshared_sources:\n  - { cidr: 198.51.100.0/24, note: school, expires: 2026-10-21 }\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		p    string
		day  int
		want bool
	}{
		{"2001:db8:0:5::/64", 21, true}, {"2001:db8:0:6::/64", 21, false}, {"203.0.113.9/32", 21, true}, {"203.0.113.16/32", 21, false},
		{"198.51.100.7/32", 21, true}, {"198.51.100.7/32", 22, false}, {"::/0", 21, true},
	} {
		if got := l.TouchesSource(netip.MustParsePrefix(x.p), time.Date(2026, 10, x.day, 0, 0, 0, 0, time.UTC)); got != x.want {
			t.Errorf("%s %d 日: %v", x.p, x.day, got)
		}
	}
}
