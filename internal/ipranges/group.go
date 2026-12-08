package ipranges

import (
	"net/netip"
	"strings"
)

// 送り元のまとまり (ADR 0107 の 3 節・ADR 0115)。再設定の流れの段と、再設定の後のアカウントの変更の送り元を、再設定の送り元と比べる単位。
//
// 決定:
//   - 中継の出口は事業者で 1 つ ("relay:<事業者>")、そうでなければ IPv4 は /24、IPv6 は /64 (ホスト部を 0 にした正規の形)。読めない送り元は空
//   - 日の値 (ストアに 400 日残る) の key には IP でなくまとまりを書く (ADR 0115。利用者 ID と IP の組を長く持たない)

// SourceGroup は ip のまとまり。nil の Table では中継に当たらない (IPv4 は /24、IPv6 は /64)。
func (t *Table) SourceGroup(ip netip.Addr) string {
	if !ip.IsValid() || ip.Zone() != "" {
		return ""
	}
	ip = ip.Unmap()
	if e, ok := t.LookupRelay(ip); ok {
		return "relay:" + e.Provider
	}
	bits := 64
	if ip.Is4() {
		bits = 24
	}
	p, err := ip.Prefix(bits)
	if err != nil {
		return ""
	}
	return p.String()
}

// ValidSourceGroup は s が SourceGroup の返す形か (中継の事業者の名前、または正規の /24・/64)。日の値の key (信用できない入力) を読むときに使う。
func ValidSourceGroup(s string) bool {
	if p, ok := strings.CutPrefix(s, "relay:"); ok {
		return IsRelay(p)
	}
	pf, err := netip.ParsePrefix(s)
	if err != nil || pf.Addr().Zone() != "" || pf != pf.Masked() || pf.String() != s {
		return false
	}
	return pf.Addr().Is4() && pf.Bits() == 24 || pf.Addr().Is6() && !pf.Addr().Is4In6() && pf.Bits() == 64
}
