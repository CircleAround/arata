package checks

import (
	"net/netip"
	"sort"
	"time"

	"github.com/CircleAround/arata/internal/ipranges"
	"github.com/CircleAround/arata/internal/record"
)

// 別のまとまりのリンク (link_elsewhere。ADR 0125)。
//
// 決定 (ADR 0125):
//   - flow.link_near を書いたときだけ見る。書かなければ、読むもの (reset_flow_dropped を読まない)・印・data・注記は今のまま (ADR 0014)
//   - 再設定のまとまり U にリンクが無い (no_link の形) とき、次のすべてを満たせば救う:
//     (1) 起点は、window の中で U から来た最初の更新の分 (無ければ再設定の分)
//     (2) U と別のまとまり L からのリンクが [起点 − link_near, 起点] にある (分の箱なので、本当の間隔は最大で link_near + 59 秒)
//     (3) そのリンクの分以前 (再設定の分 − link_window 以後) に、U か L からの申し込みがある
//     (4a) そのリンクの後 window の中に、L からの更新が無い (あれば L の人の流れのリンク。claimed)
//     (4b) [起点 − link_near, 起点 + link_near] の中の、リンクの無い更新のまとまりの数が、(4a) を満たすリンクの数を超えない。
//     さらに、同じリンクを 2 人以上の再設定 (R の候補) が使うなら、そのリンクでは救わない (crowded)。多くのアカウントに一度に更新だけを送る攻撃を、1 つの空いたリンクでまとめて救わない
//     (5) 窓にかかる日に、日の上限で捨てた行が無い (dropped)、窓の後ろまで C を読んでいる (unread)。捨てた更新でリンクが空いて見えるのを防ぐ
//   - 救った形の扱いは linkElsewhereTreatment の 1 か所で決める (今は本人の形にし、印にしない。ADR 0125 の 2 節)
//   - data の flow に link_elsewhere (救った)・link_elsewhere_lag_seconds (起点までの秒。分の単位の概数)・link_elsewhere_rejected (候補のリンクはあったが救わなかった理由) を書く。
//     リンクの送り元・まとまりは書かない

// linkElsewhereTreatment は救った形 (link_elsewhere) の扱い (ADR 0125 の 2 節)。救った形をどう扱うかは、ここだけで決める。
// mark は印の強さ ("" は印にしない)、owner は本人の形の条件 1・2 (リンクと、その前の申し込み) を満たしたものとして扱うか。
// 今の決定 (案 B): 本人の形にし、印にしない。案 A (弱い印にし、本人の形にしない) に替えるなら strengthWeak, false を返す。
func linkElsewhereTreatment() (mark string, owner bool) { return "", true }

// link_elsewhere を救わなかった理由 (data の flow.link_elsewhere_rejected)。
const (
	linkRejectClaimed   = "claimed"    // リンクのまとまりから、その後に更新がある (4a)
	linkRejectNoRequest = "no_request" // 申し込みが、更新のまとまりからもリンクのまとまりからも、リンクの前に無い (3)
	linkRejectCrowded   = "crowded"    // リンクの無い更新が近くに多い、か、同じリンクを 2 人以上の再設定が使う (4b)
	linkRejectDropped   = "dropped"    // 窓にかかる日に、日の上限で捨てた行がある (5)
	linkRejectUnread    = "unread"     // 窓の後ろまで C を読んでいない (5)
)

// linkKey はリンク 1 つ (分, 送り元)。
type linkKey struct {
	t  time.Time
	ip netip.Addr
}

// linkCandidate は再設定 1 つの、別のまとまりのリンクの候補。
type linkCandidate struct {
	applies  bool // 候補のリンクがあった (data に書く)
	anchor   time.Time
	usable   []linkKey
	rejected string
}

// linkOutcome は救ったかの結果。
type linkOutcome struct {
	applies  bool
	rescued  bool
	lag      float64 // 秒
	rejected string
}

// linkElsewhereCandidate は、no_link の形の再設定 (分 at、まとまり r.group) の、別のまとまりのリンクの候補を探す (ADR 0125 の (1)〜(5))。
// near が 0 か、流れが分からないか、同じまとまりのリンクがあれば、何もしない (applies が false)。
func (in *flowInput) linkElsewhereCandidate(r flowResult, at time.Time, window, linkWindow, near time.Duration, ranges *ipranges.Table) linkCandidate {
	if near <= 0 || !r.known || r.link > 0 || r.group == "" {
		return linkCandidate{}
	}
	at = at.UTC().Truncate(time.Minute)
	lw := max(window, linkWindow)
	// (1) 起点
	anchor := at
	for _, h := range in.hits {
		if h.step == "update" && !h.t.Before(at.Add(-window)) && !h.t.After(at) && h.t.Before(anchor) && flowGroup(h.ip, ranges) == r.group {
			anchor = h.t
		}
	}
	// (2) 候補のリンク (送り元ごとに 1 つ。分, 送り元の順)
	var links []linkKey
	seen := map[linkKey]bool{}
	for _, h := range in.hits {
		if h.step != "link" || h.t.Before(anchor.Add(-near)) || h.t.After(anchor) {
			continue
		}
		if g := flowGroup(h.ip, ranges); g == "" || g == r.group {
			continue
		}
		k := linkKey{h.t, h.ip}
		if !seen[k] {
			seen[k] = true
			links = append(links, k)
		}
	}
	if len(links) == 0 {
		return linkCandidate{}
	}
	sort.Slice(links, func(i, j int) bool {
		if !links[i].t.Equal(links[j].t) {
			return links[i].t.Before(links[j].t)
		}
		return links[i].ip.Less(links[j].ip)
	})
	out := linkCandidate{applies: true, anchor: anchor}
	// (5) 材料が欠けていないか: 申し込みを遡る始まりから、横取りを見る窓の終わりまで
	start, end := at.Add(-lw), anchor.Add(window)
	for d := start.Truncate(24 * time.Hour); !d.After(end); d = d.AddDate(0, 0, 1) {
		day := d.Format(record.DateLayout)
		if in.dropped[day] {
			out.rejected = linkRejectDropped
			return out
		}
		if !in.known[day] {
			out.rejected = linkRejectUnread
			return out
		}
	}
	if in.hours[end.Format(record.DateLayout)] < float64(end.Hour()+1) {
		out.rejected = linkRejectUnread // 時は 0 時から順に読む前提 (読み始めの日は少なく見え、救わない向き)
		return out
	}
	// (3)・(4a)
	free := 0.0
	claimed := false
	for _, k := range links {
		lg := flowGroup(k.ip, ranges)
		req, taken := false, false
		var n float64
		for _, h := range in.hits {
			switch {
			case h.step == "request" && !h.t.Before(start) && !h.t.After(k.t):
				if g := flowGroup(h.ip, ranges); g == r.group || g == lg {
					req = true
				}
			case h.step == "update" && !h.t.Before(k.t) && !h.t.After(k.t.Add(window)) && flowGroup(h.ip, ranges) == lg:
				taken = true
			case h.step == "link" && h.t.Equal(k.t) && h.ip == k.ip:
				n += h.n
			}
		}
		if taken {
			claimed = true
			continue
		}
		free += n
		if req {
			out.usable = append(out.usable, k)
		}
	}
	if len(out.usable) == 0 {
		out.rejected = linkRejectNoRequest
		if claimed {
			out.rejected = linkRejectClaimed
		}
		return out
	}
	// (4b) リンクの無い更新のまとまり (U を含む) の数
	orphans := map[string]bool{r.group: true}
	for _, h := range in.hits {
		if h.step != "update" || h.t.Before(anchor.Add(-near)) || h.t.After(anchor.Add(near)) {
			continue
		}
		g := flowGroup(h.ip, ranges)
		if g == "" || orphans[g] {
			continue
		}
		if !in.hasLink(g, h.t.Add(-lw), h.t, ranges) {
			orphans[g] = true
		}
	}
	if float64(len(orphans)) > free {
		out.usable, out.rejected = nil, linkRejectCrowded
	}
	return out
}

// hasLink はまとまり g からのリンクが [from, to] にあるか。
func (in *flowInput) hasLink(g string, from, to time.Time, ranges *ipranges.Table) bool {
	for _, h := range in.hits {
		if h.step == "link" && !h.t.Before(from) && !h.t.After(to) && flowGroup(h.ip, ranges) == g {
			return true
		}
	}
	return false
}

// resolveLinkElsewhere は、再設定 (key) ごとの候補から、救ったかを決める。
// 同じリンクを 2 人以上の再設定が使うなら、そのリンクでは救わない。ほかに自分だけのリンクがあれば、それで救う (起点に近いもの)。
func resolveLinkElsewhere(cands map[string]linkCandidate) map[string]linkOutcome {
	users := map[linkKey]int{}
	for _, c := range cands {
		for _, k := range c.usable {
			users[k]++
		}
	}
	out := map[string]linkOutcome{}
	for key, c := range cands {
		if !c.applies {
			continue
		}
		o := linkOutcome{applies: true, rejected: c.rejected}
		var best linkKey
		for _, k := range c.usable {
			if users[k] == 1 && (best.ip == (netip.Addr{}) || k.t.After(best.t) || k.t.Equal(best.t) && k.ip.Less(best.ip)) {
				best = k
			}
		}
		switch {
		case best.ip.IsValid():
			o.rescued, o.rejected, o.lag = true, "", c.anchor.Sub(best.t).Seconds()
		case len(c.usable) > 0:
			o.rejected = linkRejectCrowded
		}
		out[key] = o
	}
	return out
}

// applyLinkElsewhere は結果を流れの形に付け、data の flow に書く (flowData が nil なら書かない)。
func applyLinkElsewhere(r *flowResult, o linkOutcome, flowData map[string]any) {
	if !o.applies {
		return
	}
	r.linkElsewhere = o.rescued
	if flowData == nil {
		return
	}
	if o.rescued {
		flowData["link_elsewhere"] = true
		flowData["link_elsewhere_lag_seconds"] = o.lag
		return
	}
	flowData["link_elsewhere_rejected"] = o.rejected
}
