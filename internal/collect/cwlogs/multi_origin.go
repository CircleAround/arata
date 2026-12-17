package cwlogs

import (
	"context"
	"net/netip"
	"slices"
	"time"

	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// user_multi_source の組織と国の判定 (ADR 0129) の材料。日の値は広い送り元の最も多い窓だけを残すので、国内だけの 7 か所の窓に、
// 海外の混じる 5 か所の窓が隠れる。判定はどれも IP が増えて軽くなることが無いので、ほかの窓に丸ごと含まれる窓だけを除き、残りを全部残す。

// MultiWindowStore は利用者ごとの窓と IP の置き場所 (store.Store.ReplaceMultiWindows。ADR 0129 の 3 節)。
type MultiWindowStore interface {
	ReplaceMultiWindows(ctx context.Context, source, date string, users []store.MultiWindowUser, keepFrom string) error
}

// maxWindowIPs は利用者 1 人・1 日に残す IP の数の上限 (超えたら Cut)。
const maxWindowIPs = 64

// ipWindow は窓 1 つと、その中の IP。
type ipWindow struct {
	start time.Time
	ips   []netip.Addr
}

// packWindows は窓を IP の多い順 (同じなら早い順) に見て、残した窓に含まれるものを落とし、IP ごとの窓の番号にまとめる。番号は始点の順。
func packWindows(user string, in []ipWindow) store.MultiWindowUser {
	out := store.MultiWindowUser{User: user}
	ws := slices.Clone(in)
	slices.SortStableFunc(ws, func(a, b ipWindow) int {
		if len(a.ips) != len(b.ips) {
			return len(b.ips) - len(a.ips)
		}
		return a.start.Compare(b.start)
	})
	var kept []ipWindow
	var sets []map[netip.Addr]bool
	for _, w := range ws {
		if slices.ContainsFunc(sets, func(s map[netip.Addr]bool) bool {
			return !slices.ContainsFunc(w.ips, func(a netip.Addr) bool { return !s[a] })
		}) {
			continue
		}
		if len(kept) == store.MaxMultiWindows {
			out.Cut = true
			break
		}
		s := make(map[netip.Addr]bool, len(w.ips))
		for _, a := range w.ips {
			s[a] = true
		}
		kept, sets = append(kept, w), append(sets, s)
	}
	slices.SortStableFunc(kept, func(a, b ipWindow) int { return a.start.Compare(b.start) })
	bits := map[netip.Addr]uint64{}
	for i, w := range kept {
		out.Starts = append(out.Starts, w.start)
		for _, a := range w.ips {
			if _, ok := bits[a]; !ok && len(bits) == maxWindowIPs {
				out.Cut = true
				continue
			}
			bits[a] |= 1 << i
		}
	}
	addrs := make([]netip.Addr, 0, len(bits))
	for a := range bits {
		addrs = append(addrs, a)
	}
	slices.SortFunc(addrs, netip.Addr.Compare)
	for _, a := range addrs {
		out.IPs = append(out.IPs, store.MultiWindowIP{IP: a.String(), Windows: bits[a]})
	}
	return out
}

// putMultiWindows は日 d の利用者 users (日の値に残すのと同じ人) の窓と IP を置き換える (置き場所があるときだけ)。
func (c *Collector) putMultiWindows(ctx context.Context, d time.Time, users []string, wins map[string][]*multiWindow, g *multiGrid) error {
	if c.MultiWindows == nil {
		return nil
	}
	rows := make([]store.MultiWindowUser, 0, len(users))
	for _, u := range users {
		in := make([]ipWindow, 0, len(wins[u]))
		for _, w := range wins[u] {
			iw := ipWindow{start: w.start}
			for a := range g.ips(w, u) {
				iw.ips = append(iw.ips, a)
			}
			slices.SortFunc(iw.ips, netip.Addr.Compare)
			in = append(in, iw)
		}
		rows = append(rows, packWindows(u, in))
	}
	keep := d.AddDate(0, 0, -config.MultiWindowKeepDays).Format(record.DateLayout)
	return c.MultiWindows.ReplaceMultiWindows(ctx, c.src.ID, d.Format(record.DateLayout), rows, keep)
}
