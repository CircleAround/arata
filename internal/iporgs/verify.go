package iporgs

import (
	"fmt"
	"net/netip"
)

// KnownAnswer は、持ち主が公式の頁に書いている IP と、その AS 番号 (と国)。build が、まとめた表で引いて確かめる (ADR 0129 の 5 節)。
type KnownAnswer struct {
	IP      string
	ASN     uint32
	Country string // 空なら比べない
	Owner   string // 人向け
}

// KnownAnswers は答えの分かっている IP (2026-12-17 に持ち主の公式の頁で IP を確かめた)。
//
// 決定 (ADR 0129 の 5 節):
//   - 会社名は表記が変わりうるので AS 番号で比べる
//   - 公開の DNS は anycast で国が揺れる (2026 年 11 月版と 12 月版の間でも変わった IP がある) ので、国は比べない。国は NIST の時刻サーバー (1 つの場所にある) で見る
//   - 持ち主の AS が変わって正しく外れたら、人が確かめて --force で通し、この表を直した版の arata に上げる
var KnownAnswers = []KnownAnswer{
	{"8.8.8.8", 15169, "", "Google Public DNS"},                          // https://developers.google.com/speed/public-dns/docs/using
	{"2001:4860:4860::8888", 15169, "", "Google Public DNS"},             //
	{"1.1.1.1", 13335, "", "Cloudflare 1.1.1.1"},                         // https://developers.cloudflare.com/1.1.1.1/ip-addresses/
	{"2606:4700:4700::1111", 13335, "", "Cloudflare 1.1.1.1"},            //
	{"9.9.9.9", 19281, "", "Quad9"},                                      // https://quad9.net/service/service-addresses-and-features/
	{"2620:fe::fe", 19281, "", "Quad9"},                                  //
	{"129.6.15.28", 49, "US", "NIST time server (Gaithersburg)"},         // https://tf.nist.gov/tf-cgi/servers.cgi
	{"2610:20:6f15:15::27", 49, "US", "NIST time server (Gaithersburg)"}, //
}

// Check は確かめ 1 つの結果 (人向けの行と、合ったか)。
type Check struct {
	OK     bool
	Detail string
}

// CheckKnown は答えの分かっている IP を引いて比べる。
func (t *Table) CheckKnown(known []KnownAnswer) []Check {
	out := make([]Check, 0, len(known))
	for _, k := range known {
		ip, err := netip.ParseAddr(k.IP)
		if err != nil {
			out = append(out, Check{Detail: k.IP + ": not an IP address"})
			continue
		}
		asn, _, cc := t.LookupASN(ip)
		want, got := fmt.Sprintf("AS%d", k.ASN), fmt.Sprintf("AS%d", asn)
		if k.Country != "" {
			want, got = want+" "+k.Country, got+" "+cc
		}
		out = append(out, Check{OK: want == got, Detail: fmt.Sprintf("%s (%s): want %s, got %s", k.IP, k.Owner, want, got)})
	}
	return out
}

// MaxChangePercent は、前の表からの数の変わり方の上限 (超えたら build は書かない)。
//
// 決定 (ADR 0129 の 5 節): 1 か月の差分は十数万行で、人は中身を読めない。壊れた版で組織や国が少なく数えられると黙って軽くなるので、数の急な変化で止める。
const MaxChangePercent = 20

// CheckChange は前の表 old からの数の変わり方を比べる。
func (t *Table) CheckChange(old *Table) []Check {
	a, b := old.Counts(), t.Counts()
	var out []Check
	for _, x := range []struct {
		name     string
		was, now int
	}{{"AS", a.Names, b.Names}, {"companies", a.Orgs, b.Orgs}, {"countries", a.Countries, b.Countries}, {"IPv4 ranges", a.IPv4, b.IPv4}, {"IPv6 ranges", a.IPv6, b.IPv6}} {
		d := x.now - x.was
		ok := max(d, -d)*100 <= x.was*MaxChangePercent
		out = append(out, Check{OK: ok, Detail: fmt.Sprintf("%s: %d -> %d (%+d)", x.name, x.was, x.now, d)})
	}
	return out
}
