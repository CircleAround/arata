package checks

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// CloudFront の配信に付く WebACL の付け外し (defense_evasion.waf の detached・changed。ADR 0184)。
//
// 決定:
//   - 専用の外す操作 (Disassociate…) は 1 件で「外した」と言える。UpdateDistribution は配信の全部の設定を送る操作なので、前の変更と比べる
//   - 前の変更は版の印 (返事の eTag = 次の要求の ifMatch) で探す。つながらなければ、90 日の中で最後に WebACL を読めた記録と比べ、
//     「この変更か、間の変更かは分からない」と添える。同じ秒の変更の順が決まらなければ比べず、注記に回す
//   - 前の記録が無い・WebACL を読めない時は、知らせずに注記に件数を出す
const srcCloudFront = "cloudfront.amazonaws.com"

// cfEvent は配信の変更 1 件。
type cfEvent struct {
	record.TrailEvent
	c record.WAFChange
}

func (e cfEvent) day() string { return e.Time.UTC().Format(record.DateLayout) }

func (e cfEvent) target() string {
	if e.c.Name == "" {
		return "?"
	}
	return e.c.Kind + "/" + e.c.Name
}

// 前の変更と比べられなかった理由。
const (
	cfNoPrevious = iota + 1 // 前の記録が無い
	cfUnread                // この記録の WebACL か配信の ID を読めない
	cfNoOrder               // 同じ秒の変更の順が決まらない
)

// cfJudgement は変更 1 件の判定。kind が空なら知らせない。unknown は注記に数える理由。
type cfJudgement struct {
	kind    string
	sev     Severity
	text    string
	unknown int
	between bool // 間の変更を見ていないかもしれない
}

func (j cfJudgement) key(e cfEvent) string {
	if j.kind == "" {
		return ""
	}
	return wafKeyPrefix + j.kind + "|" + e.PrincipalARN + "|" + e.target() + "|" + e.day()
}

// cfHistory は配信ごとの変更 (時刻・event_id の順)。
type cfHistory map[string][]cfEvent

func newCFHistory(evs []record.TrailEvent) cfHistory {
	h := cfHistory{}
	for _, raw := range evs {
		if c, ok := record.WAFChangeOf(raw); ok && raw.ErrorCode == "" {
			e := cfEvent{raw, c}
			h[e.target()] = append(h[e.target()], e)
		}
	}
	for _, l := range h {
		sort.SliceStable(l, func(i, j int) bool {
			if !l[i].Time.Equal(l[j].Time) {
				return l[i].Time.Before(l[j].Time)
			}
			return l[i].EventID < l[j].EventID
		})
	}
	return h
}

// cfFollows は、b が版の印で a のすぐ後につながるか。
func cfFollows(a, b cfEvent) bool {
	return a.EventID != b.EventID && a.c.Next != "" && a.c.Next == b.c.Lock
}

// sameSecond は CloudTrail の時刻の刻み (秒) で同じ時か。
func sameSecond(a, b time.Time) bool { return a.Unix() == b.Unix() }

// previous は e の前に付いていた WebACL。between は、e のすぐ前だと言えない時。unknown は分からない理由。
func (h cfHistory) previous(e cfEvent) (acl string, between bool, unknown int) {
	if e.c.Name == "" {
		return "", false, cfUnread
	}
	l := h[e.target()]
	for _, p := range l {
		if p.c.ACLRead && cfFollows(p, e) {
			return p.c.WebACL, false, 0
		}
	}
	for _, p := range l {
		if p.EventID != e.EventID && sameSecond(p.Time, e.Time) && !cfFollows(e, p) {
			return "", false, cfNoOrder
		}
	}
	for i := len(l) - 1; i >= 0; i-- {
		if p := l[i]; p.c.ACLRead && p.Time.Before(e.Time) && !sameSecond(p.Time, e.Time) {
			return h.lastOf(l, p)
		}
	}
	return "", false, cfNoPrevious
}

// lastOf は、p と同じ秒の変更のうち最後の物の WebACL。最後が 1 つに決まらず、値も違えば、分からない。
func (h cfHistory) lastOf(l []cfEvent, p cfEvent) (string, bool, int) {
	acls := map[string]bool{}
	for _, x := range l {
		if !sameSecond(x.Time, p.Time) {
			continue
		}
		if slices.ContainsFunc(l, func(y cfEvent) bool { return sameSecond(y.Time, p.Time) && cfFollows(x, y) }) {
			continue // 同じ秒に、すぐ後の変更がある
		}
		if !x.c.ACLRead {
			return "", false, cfNoOrder
		}
		acls[x.c.WebACL] = true
	}
	if len(acls) != 1 {
		return "", false, cfNoOrder
	}
	for acl := range acls {
		return acl, true, 0
	}
	return "", false, cfNoOrder
}

func (c DefenseEvasion) judgeCF(e cfEvent, h cfHistory) cfJudgement {
	cfg := c.Config.WAF
	out := func(kind, sev, text string, between bool) cfJudgement {
		if sev == "" {
			return cfJudgement{}
		}
		return cfJudgement{kind: kind, sev: Severity(sev), text: text, between: between}
	}
	switch {
	case strings.HasPrefix(e.Name, "Disassociate"):
		return out(wafDetached, cfg.Detached, "WebACL を外す操作", false)
	case strings.HasPrefix(e.Name, "Associate"):
		return out(wafChanged, cfg.Changed, "WebACL を付けた: "+orUnknown(e.c.WebACL), false)
	case strings.HasPrefix(e.Name, "Create"), e.Name == "CopyDistribution":
		return cfJudgement{} // 新しい配信。次の変更と比べる元にするだけ
	case !e.c.ACLRead || e.c.Name == "":
		return cfJudgement{unknown: cfUnread}
	case e.c.WebACL == "" && cfg.Detached == "", e.c.WebACL != "" && cfg.Changed == "":
		return cfJudgement{}
	}
	prev, between, unknown := h.previous(e)
	switch {
	case unknown == cfNoPrevious && e.c.WebACL != "":
		return cfJudgement{} // 外れてはいない。ふつうの更新のたびに注記を出さない
	case unknown != 0:
		return cfJudgement{unknown: unknown}
	case prev == e.c.WebACL:
		return cfJudgement{}
	case e.c.WebACL == "":
		return out(wafDetached, cfg.Detached, "WebACL が外れた: "+prev, between)
	case prev == "":
		return out(wafChanged, cfg.Changed, "WebACL を付けた: "+e.c.WebACL, between)
	}
	return out(wafChanged, cfg.Changed, "WebACL を替えた: "+prev+" → "+e.c.WebACL, between)
}

// affected は、遅れて届いた e のために判定し直す、同じ配信の後の変更 (次に WebACL を読めた秒まで)。
func (h cfHistory) affected(e cfEvent) []cfEvent {
	var out []cfEvent
	var stop time.Time
	for _, x := range h[e.target()] {
		if x.EventID == e.EventID || x.Time.Before(e.Time) && !sameSecond(x.Time, e.Time) {
			continue
		}
		if !stop.IsZero() && !sameSecond(x.Time, stop) {
			break
		}
		if x.c.ACLRead && !sameSecond(x.Time, e.Time) {
			stop = x.Time
		}
		out = append(out, x)
	}
	return out
}

func (c DefenseEvasion) evaluateCloudFront(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []string, error) {
	names := c.Config.WAF.CloudFrontNames()
	if len(names) == 0 {
		return nil, nil, nil
	}
	filter := store.EventFilter{EventSources: []string{srcCloudFront}, Names: names, WriteOnly: true}
	evs, err := windowEvents(ctx, q, w, filter)
	if err != nil || len(evs) == 0 {
		return nil, nil, err
	}
	first := evs[0].Time
	for _, e := range evs {
		if e.Time.Before(first) {
			first = e.Time
		}
	}
	all, err := q.Events(ctx, dayOf(first).AddDate(0, 0, -wafLookbackDays), w.To, filter)
	if err != nil {
		return nil, nil, err
	}
	hist := newCFHistory(all)

	touched := map[string]bool{}
	unknown := map[int]int{}
	linked := []string{}
	for _, raw := range evs {
		wc, ok := record.WAFChangeOf(raw)
		if !ok || raw.ErrorCode != "" {
			continue
		}
		e := cfEvent{raw, wc}
		if e.Time.Before(w.From) {
			for _, x := range hist.affected(e) {
				touched[c.judgeCF(x, hist).key(x)] = true
			}
		}
		j := c.judgeCF(e, hist)
		if isServiceLinkedRole(e.PrincipalARN) {
			if j.kind != "" {
				linked = append(linked, e.target())
			}
			continue
		}
		if j.unknown != 0 {
			unknown[j.unknown]++
		}
		touched[j.key(e)] = true
	}
	delete(touched, "")

	tr := &originTracer{}
	found := map[string]*wafFinding{}
	between := map[string]bool{}
	for _, target := range sortedMapKeys(hist) {
		for _, e := range hist[target] {
			j := c.judgeCF(e, hist)
			k := j.key(e)
			if !touched[k] || isServiceLinkedRole(e.PrincipalARN) {
				continue
			}
			f := found[k]
			if f == nil {
				f = &wafFinding{agg: newEventAgg(), kind: j.kind, principal: e.PrincipalARN, target: e.target(), day: e.day(), sev: j.sev, unknown: map[string]int{}}
				f.agg.extra["principal_kind"] = string(e.PrincipalKind)
				if knownDeploy(al, e.PrincipalARN, w.To) {
					f.sev, f.deploy = lowerOne(j.sev), true
				}
				found[k] = f
			}
			f.agg.add(e.Time, e.Name, e.IP)
			f.agg.uses = append(f.agg.uses, tr.note(e.TrailEvent))
			f.others = append(f.others, j.text)
			between[k] = between[k] || j.between
		}
	}
	if err := tr.load(ctx, q); err != nil {
		return nil, nil, err
	}
	var obs []Observation
	for k, f := range found {
		tr.attach(f.agg.extra, f.agg.uses)
		if between[k] {
			f.agg.extra["previous_not_adjacent"] = true
		}
		o := f.observation(c.Name(), k)
		if between[k] {
			o.Summary += "。すぐ前の変更の記録とつながらないので、この変更か、間の変更かは分からない"
		}
		obs = append(obs, o)
	}
	var notes []string
	for _, x := range []struct {
		why  int
		text string
	}{{cfNoPrevious, "WebACL の付いていない設定でしたが、前の記録が無く、今外れたのか前から無いのか分かりません"},
		{cfUnread, "配信の設定か ID を記録から読めず (大きすぎると CloudTrail が落とします)、WebACL が外れたか分かりません"},
		{cfNoOrder, "同じ秒に別の変更があって順が決まらず、WebACL が外れたか・替わったか分かりません"}} {
		if n := unknown[x.why]; n > 0 {
			notes = append(notes, fmt.Sprintf("defense_evasion: CloudFront の配信の変更 %d 件は、%s", n, x.text))
		}
	}
	if len(linked) > 0 {
		n := len(linked)
		slices.Sort(linked)
		notes = append(notes, fmt.Sprintf("defense_evasion: AWS のサービスにリンクされたロールによる、CloudFront の WebACL の付け外し %d 件は、指摘にしていません。対象: %s", n, listHead(slices.Compact(linked), maxWAFChangeTexts)))
	}
	return obs, notes, nil
}
