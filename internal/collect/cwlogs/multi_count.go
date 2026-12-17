package cwlogs

import (
	"net/netip"
	"time"
)

// 広い送り元の数え直し (ADR 0099・0104)。収集が日の値に残す窓を選ぶときと、チェックが判定するときに、同じ関数で数える
// (決定: ADR 0104 の 2026-12-17 の追記。別々に数えると、時間の選び方で重い判定が落ちることがある)。

// MultiCounter は広い送り元の数え方。どちらも nil なら、IP の広い送り元をそのまま数える。
type MultiCounter struct {
	// Allowed は allowlist の source_ips の送り元か (数えない)。
	Allowed func(netip.Addr) bool
	// Relay は中継の出口の事業者 (同じ事業者の出口をまとめて 1 つに数える)。relay_ranges を書いたときだけ渡す。
	Relay func(netip.Addr) (provider string, ok bool)
}

// Count は、残した IP (kept)・IP の数 (ips)・まとめる前の広い送り元の数 (wide) から、数え直した広い送り元の数と、
// まとめた中継の事業者ごとの数 (ips・wide。まとめないときは nil) を返す。
//
// 決定 (ADR 0104 の 3 節):
//   - 残した IP が全部 (IP の数 ≦ 残した数) なら数え直す: 中継の出口は "事業者" を 1 つの送り元に、ほかは広い送り元 (/16・/32) に
//   - 全部は残していなければ、収集の値から、残した IP のうち中継の出口だけがいる広い送り元の数を引き、中継の事業者の数を足す
//     (残さなかった IP の中の中継の出口は引けないので、多めに数える向き。allowlist の除き方は今までどおり、全部を残したときだけ)
//   - まとめて数を増やさない (中継の出口とほかの送り元が同じ広い送り元にいるとき)
func (c MultiCounter) Count(kept []netip.Addr, ips, wide int) (int, map[string]map[string]int) {
	all := len(kept) > 0 && len(kept) >= ips
	plain, relayWide := map[netip.Prefix]bool{}, map[netip.Prefix]bool{}
	relayIPs, relayByProvider := map[string]int{}, map[string]map[netip.Prefix]bool{}
	allowed := false
	for _, a := range kept {
		a = a.Unmap()
		if all && c.Allowed != nil && c.Allowed(a) {
			allowed = true
			continue
		}
		p := widePrefix(a)
		if c.Relay != nil {
			if prov, ok := c.Relay(a); ok {
				relayIPs[prov]++
				if relayByProvider[prov] == nil {
					relayByProvider[prov] = map[netip.Prefix]bool{}
				}
				relayByProvider[prov][p] = true
				relayWide[p] = true
				continue
			}
		}
		plain[p] = true
	}
	counted := len(plain) + len(relayIPs) // 数え直した送り元 (広い送り元か中継の事業者)
	if len(relayIPs) == 0 {
		if all && allowed {
			return counted, nil
		}
		return wide, nil
	}
	relay := map[string]map[string]int{}
	for prov, n := range relayIPs {
		relay[prov] = map[string]int{"ips": n, "wide": len(relayByProvider[prov])}
	}
	only := 0 // 中継の出口だけがいる広い送り元
	for p := range relayWide {
		if !plain[p] {
			only++
		}
	}
	if all {
		// まとめて数を増やさない (中継の出口とほかの送り元が同じ広い送り元にいれば、まとめる前の方が少ないことがある)
		return min(counted, len(plain)+only), relay
	}
	return min(max(wide-only+len(relay), counted), wide), relay
}

// MultiPick は、利用者のその日の窓の 1 つ。日の値に残す窓を選ぶ順を決める。
type MultiPick struct {
	Start time.Time
	N     int // 数え直した広い送り元の数 (MultiCounter.Count)
	Wide  int // まとめる前の数
}

// Before は p を o より先に選ぶか: 数え直した数の多い方、まとめる前の数の多い方、早い方。
func (p MultiPick) Before(o MultiPick) bool {
	if p.N != o.N {
		return p.N > o.N
	}
	if p.Wide != o.Wide {
		return p.Wide > o.Wide
	}
	return p.Start.Before(o.Start)
}

// MultiDay は利用者 1 人の、その日の値に残す窓。
type MultiDay struct {
	Best MultiPick
	// NewID は作ったばかり (new_id) に当たる窓のうち、一番先に選ぶもの (無ければ nil)。
	//
	// 決定: 印のうち new_id だけが窓に依る (state と R・N・D はその日の印)。Best が当たらない窓でも印を落とさないよう、別に残す。
	// critical_wide は overrides で変えられるので、ここでは閾値と比べず、数を残してチェックが比べる
	NewID *MultiPick
}

// Add は窓 p を加えた後の値を返す。newID はその窓が作ったばかりに当たるか (MultiNewID)。
func (d MultiDay) Add(p MultiPick, newID bool) MultiDay {
	if d.Best.Start.IsZero() || p.Before(d.Best) {
		d.Best = p
	}
	if newID && (d.NewID == nil || p.Before(*d.NewID)) {
		d.NewID = &p
	}
	return d
}

// MultiNewID は、登録の時刻 created の利用者が、start からの 1 時間の窓で「作ったばかり」か (窓の終わりから within の中の登録)。
func MultiNewID(created, start time.Time, within time.Duration) bool {
	end := start.Add(time.Hour)
	return created.Before(end) && !created.Before(end.Add(-within))
}
