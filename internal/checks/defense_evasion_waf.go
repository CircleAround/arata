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

// WAF の中身の変更 (defense_evasion.waf。ADR 0180)。
//
// 決定:
//   - Key は `wafv2:<種類>|<主体>|<対象>|<日 (UTC)>`。1 日に 1 件にまとめ、その日の分は窓に依らず全部を数える
//   - 前の変更は lockToken で探す (次の変更の要求の値が、前の変更の返事の値に等しい)。時刻の順では探さない。見つからなければ「分からない」
//   - 弱めた (weakened) と言うのは、ルールの要約の差だけで言える物に限る。条件の中身の変更は、広げたか狭めたか分からない
//   - changed・ip_sets は、片付けた後、同じ日には出直さない (evidence.go)。detached・weakened は、新しい操作があれば出直す
const (
	wafDetached = "detached"
	wafWeakened = "weakened"
	wafChanged  = "changed"
	wafIPSets   = "ip_sets"

	wafKeyPrefix = "wafv2:"
	// wafLookbackDays は、前の変更を探す日数 (events の保持の既定に合わせる)。
	wafLookbackDays = 90
	// maxWAFChangeTexts は data に残す変更の文の数の上限。
	maxWAFChangeTexts = 20
)

// 前の変更と比べられなかった理由 (data の unknown の鍵)。
const (
	wafUnknownPrevious = "no_previous" // 前の変更の記録が無い (最初の 1 回・間の変更を見ていない)
	wafUnknownOmitted  = "omitted"     // 要求の内容が記録に無い (100 KB を超えると CloudTrail が落とす)
	wafUnknownShape    = "unreadable"  // ルールの形を読めない
	wafUnknownRegex    = "regex_set"   // 正規表現の一覧の変更 (中身は残さないので、比べない)
)

var wafUnknownText = map[string]string{
	wafUnknownPrevious: "前の変更の記録が無い",
	wafUnknownOmitted:  "要求の内容が記録に無い (大きすぎると CloudTrail が落とす)",
	wafUnknownShape:    "ルールの形を読めない",
	wafUnknownRegex:    "正規表現の一覧の中身は比べていない",
}

// wafDiff は、前の変更との差。文は人向け。
type wafDiff struct {
	weakened []string
	others   []string
	unknown  string
}

func (d wafDiff) empty() bool { return len(d.weakened) == 0 && len(d.others) == 0 && d.unknown == "" }

// wafStopping は要求を止めうる動作か (ルールグループの NONE は、中のルールが止める)。
func wafStopping(a string) bool {
	return a == "BLOCK" || a == "CAPTCHA" || a == "CHALLENGE" || a == "NONE"
}

// compareWAF は前 a から後 b への差。どちらかのルールを読めていなければ unknown。
func compareWAF(a, b record.WAFChange) wafDiff {
	switch {
	case a.Omitted || b.Omitted:
		return wafDiff{unknown: wafUnknownOmitted}
	case !a.RulesRead || !b.RulesRead:
		return wafDiff{unknown: wafUnknownShape}
	}
	var d wafDiff
	weak := func(f string, x ...any) { d.weakened = append(d.weakened, fmt.Sprintf(f, x...)) }
	other := func(f string, x ...any) { d.others = append(d.others, fmt.Sprintf(f, x...)) }
	if a.Default != b.Default {
		if b.Default == "ALLOW" {
			weak("既定の動作 %s → %s", a.Default, b.Default)
		} else {
			other("既定の動作 %s → %s", a.Default, b.Default)
		}
	}
	before, after := map[string]record.WAFChangeRule{}, map[string]record.WAFChangeRule{}
	for _, r := range a.Rules {
		before[r.Name] = r
	}
	for _, r := range b.Rules {
		after[r.Name] = r
	}
	// 名前だけを変えたルールは、消えたとも足されたとも言わない
	same := func(x, y record.WAFChangeRule) bool {
		return x.Action == y.Action && x.Group == y.Group && x.Statement == y.Statement && x.Limit == y.Limit && slices.Equal(x.Loosened, y.Loosened)
	}
	renamed := map[string]bool{}
	for _, r := range a.Rules {
		if _, ok := after[r.Name]; ok {
			continue
		}
		to := ""
		for _, n := range b.Rules {
			if _, ok := before[n.Name]; !ok && !renamed[n.Name] && same(r, n) {
				to = n.Name
				break
			}
		}
		switch {
		case to != "":
			renamed[to] = true
			other("ルール %s の名前を %s に変えた", r.Name, to)
		case wafStopping(r.Action):
			weak("止めるルール %s が消えた", r.Name)
		default:
			other("ルール %s (%s) が消えた", r.Name, r.Action)
		}
	}
	for _, r := range b.Rules {
		p, ok := before[r.Name]
		if !ok {
			switch {
			case renamed[r.Name]:
			case r.Action == "ALLOW":
				weak("通すルール %s を足した", r.Name)
			default:
				other("ルール %s (%s) を足した", r.Name, r.Action)
			}
			continue
		}
		if p.Action != r.Action {
			if wafStopping(p.Action) && !wafStopping(r.Action) || r.Action == "ALLOW" {
				weak("ルール %s の動作 %s → %s", r.Name, p.Action, r.Action)
			} else {
				other("ルール %s の動作 %s → %s", r.Name, p.Action, r.Action)
			}
		}
		var more []string
		for _, n := range r.Loosened {
			if !slices.Contains(p.Loosened, n) {
				more = append(more, n)
			}
		}
		if len(more) > 0 && p.Group == r.Group {
			weak("ルール %s の中の %s を、数える・通すだけにした", r.Name, listHead(more, 5))
		}
		if len(p.Loosened) > len(r.Loosened)-len(more) {
			other("ルール %s の中の、数える・通すだけのルールを減らした", r.Name)
		}
		if p.Limit > 0 && r.Limit > p.Limit && p.Statement == r.Statement {
			weak("ルール %s の回数の上限 %d → %d", r.Name, p.Limit, r.Limit)
		} else if p.Limit != r.Limit {
			other("ルール %s の回数の上限 %d → %d", r.Name, p.Limit, r.Limit)
		}
		if p.Statement != r.Statement || p.Group != r.Group {
			other("ルール %s の条件を変えた (広げたか狭めたかは分からない)", r.Name)
		}
		if p.Priority != r.Priority {
			other("ルール %s の順番 %d → %d", r.Name, p.Priority, r.Priority)
		}
		if p.Other != r.Other {
			other("ルール %s のほかの設定を変えた", r.Name)
		}
	}
	if a.Rest != b.Rest {
		other("WebACL・ルールグループのほかの設定を変えた")
	}
	return d
}

// listHead は先頭の n 個をつなげる。残りは数だけ。
func listHead(l []string, n int) string {
	if len(l) <= n {
		return strings.Join(l, "・")
	}
	return fmt.Sprintf("%s ほか %d 個", strings.Join(l[:n], "・"), len(l)-n)
}

// wafEvent は変更の記録 1 件と要約。
type wafEvent struct {
	record.TrailEvent
	c record.WAFChange
}

func (e wafEvent) day() string { return e.Time.UTC().Format(record.DateLayout) }

// object は、変更した物 (WebACL・ルールグループ・IP の一覧) の識別。lockToken の照合を同じ物の中に閉じる。
func (e wafEvent) object() string {
	return e.c.Kind + "/" + e.c.Scope + "/" + e.Region + "/" + e.c.Name
}

// target は Key と見出しの対象。付けた・外した操作は資源の ARN。
func (e wafEvent) target() string {
	if strings.HasSuffix(e.Name, "ssociateWebACL") {
		if e.c.Resource == "" {
			return "?"
		}
		return e.c.Resource
	}
	if e.c.Name == "" {
		return "?"
	}
	return e.object()
}

// wafFinding は 1 つの Key に集まった変更。
type wafFinding struct {
	agg                     *eventAgg
	kind, principal, target string
	day                     string
	sev                     Severity
	deploy                  bool
	weakened, others        []string
	unknown                 map[string]int
	notBroken               bool // 弱めた変更の全部を、同じ日のうちに戻している
}

func (c DefenseEvasion) evaluateWAF(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []string, error) {
	cfg := c.Config.WAF
	if !cfg.Enabled() {
		return nil, nil, nil
	}
	var notes []string
	if c.WAFGlobalUnread {
		notes = append(notes, "defense_evasion: CloudFront 用の WAF の変更は us-east-1 に残りますが、CloudTrail のソースが us-east-1 を読んでいません (regions に足すと見えます)")
	}
	filter := store.EventFilter{EventSources: []string{srcWAFv2}, Names: cfg.EventNames(), WriteOnly: true}
	evs, err := windowEvents(ctx, q, w, filter)
	if err != nil || len(evs) == 0 {
		return nil, notes, err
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
	hist := newWAFHistory(all)

	// 鳴らす Key は、窓の変更と、遅れて届いた変更のすぐ後の変更 (比べる元が後から届いた物) だけ。中身はその日の全部で数える
	touched := map[string]bool{}
	uncompared, linked := 0, 0
	var linkedDetached []string
	for _, raw := range evs {
		e, ok := wafEventOf(raw)
		if !ok {
			continue
		}
		// 前後の変更は、主体が違っても判定し直す (この変更が、サービスにリンクされたロールの物でも)
		for _, p := range hist.before(e) { // 戻した事 (restored) を、同じ日に弱めた指摘にも書く
			if pj := c.judgeWAF(p, hist); pj.kind == wafWeakened {
				touched[pj.key(p)] = true
			}
		}
		if e.Time.Before(w.From) {
			if next, ok := hist.next(e); ok {
				touched[c.judgeWAF(next, hist).key(next)] = true
			}
		}
		if isServiceLinkedRole(e.PrincipalARN) {
			linked++
			if wafEventKind(e.Name) == wafDetached {
				linkedDetached = append(linkedDetached, e.target())
			}
			continue
		}
		j := c.judgeWAF(e, hist)
		if j.skipped {
			uncompared++
		}
		touched[j.key(e)] = true
	}
	delete(touched, "")

	tr := &originTracer{}
	found := map[string]*wafFinding{}
	for _, e := range hist.events {
		if isServiceLinkedRole(e.PrincipalARN) {
			continue
		}
		j := c.judgeWAF(e, hist)
		k := j.key(e)
		if !touched[k] {
			continue
		}
		f := found[k]
		if f == nil {
			f = &wafFinding{agg: newEventAgg(), kind: j.kind, principal: e.PrincipalARN, target: e.target(), day: e.day(), sev: j.sev, unknown: map[string]int{}, notBroken: true}
			f.agg.extra["principal_kind"] = string(e.PrincipalKind)
			if knownDeploy(al, e.PrincipalARN, w.To) {
				f.sev, f.deploy = lowerOne(j.sev), true
			}
			found[k] = f
		}
		f.agg.add(e.Time, e.Name, e.IP)
		f.agg.uses = append(f.agg.uses, tr.note(e.TrailEvent))
		f.weakened = append(f.weakened, j.diff.weakened...)
		f.others = append(f.others, j.diff.others...)
		if j.diff.unknown != "" {
			f.unknown[j.diff.unknown]++
		}
		if j.kind == wafWeakened && !hist.restored(e) {
			f.notBroken = false
		}
	}
	if err := tr.load(ctx, q); err != nil { // OIDC の手がかり (ADR 0081)
		return nil, nil, err
	}
	var obs []Observation
	for k, f := range found {
		tr.attach(f.agg.extra, f.agg.uses)
		obs = append(obs, f.observation(c.Name(), k))
	}
	if uncompared > 0 {
		notes = append(notes, fmt.Sprintf("defense_evasion: WAF の変更 %d 件は、前の変更と比べられず、弱めたか分かりません (checks.defense_evasion.waf.changed を書くと指摘に出ます)", uncompared))
	}
	if linked > 0 {
		s := fmt.Sprintf("defense_evasion: AWS のサービスにリンクされたロールによる WAF の変更 %d 件は、指摘にしていません", linked)
		if len(linkedDetached) > 0 {
			slices.Sort(linkedDetached)
			s += "。外した・消した対象: " + listHead(slices.Compact(linkedDetached), maxWAFChangeTexts)
		}
		notes = append(notes, s)
	}
	return obs, notes, nil
}

func wafEventOf(e record.TrailEvent) (wafEvent, bool) {
	c, ok := record.WAFChangeOf(e)
	return wafEvent{e, c}, ok && e.ErrorCode == ""
}

func wafEventKind(name string) string {
	switch name {
	case "DisassociateWebACL", "DeleteWebACL", "DeleteRuleGroup":
		return wafDetached
	case "UpdateIPSet":
		return wafIPSets
	case "UpdateWebACL", "UpdateRuleGroup", "AssociateWebACL", "UpdateRegexPatternSet":
		return wafChanged
	}
	return ""
}

// wafJudgement は変更 1 件の判定。kind が空なら知らせない。
type wafJudgement struct {
	kind string
	sev  Severity
	diff wafDiff
	// skipped は、比べられなかったのに changed を書いていないので出さない変更 (注記に数を出す)。
	skipped bool
}

func (j wafJudgement) key(e wafEvent) string {
	if j.kind == "" {
		return ""
	}
	return wafKeyPrefix + j.kind + "|" + e.PrincipalARN + "|" + e.target() + "|" + e.day()
}

func (c DefenseEvasion) judgeWAF(e wafEvent, hist *wafHistory) wafJudgement {
	cfg := c.Config.WAF
	out := func(kind, sev string, d wafDiff) wafJudgement {
		if sev == "" {
			return wafJudgement{skipped: kind == wafChanged && d.unknown != ""}
		}
		return wafJudgement{kind: kind, sev: Severity(sev), diff: d}
	}
	switch kind := wafEventKind(e.Name); {
	case kind == wafDetached:
		return out(kind, cfg.Detached, wafDiff{})
	case kind == wafIPSets:
		return out(kind, cfg.IPSets, wafDiff{})
	case kind == "":
		return wafJudgement{}
	case e.Name == "AssociateWebACL":
		return out(kind, cfg.Changed, wafDiff{others: []string{"WebACL を付けた: " + orUnknown(e.c.WebACL)}})
	}
	d := hist.diff(e)
	if e.Name == "UpdateRegexPatternSet" {
		// 決定: 一覧を何にも当たらない物に変えれば、WebACL を触らずに止めるルールを無力にできる。中身は残さず、いつも「分からない」とする
		d = wafDiff{unknown: wafUnknownRegex}
	}
	switch {
	case d.empty(): // 同じ中身の書き直し
		return wafJudgement{}
	case len(d.weakened) > 0 && cfg.Weakened != "":
		return out(wafWeakened, cfg.Weakened, d)
	}
	return out(wafChanged, cfg.Changed, d)
}

func orUnknown(s string) string {
	if s == "" {
		return "(不明)"
	}
	return s
}

// wafHistory は変更の記録を、lockToken の鎖でたどれるようにした物。
type wafHistory struct {
	events []wafEvent // 時刻・event_id の順
	byNext map[string]wafEvent
	byLock map[string]wafEvent
}

func newWAFHistory(evs []record.TrailEvent) *wafHistory {
	h := &wafHistory{byNext: map[string]wafEvent{}, byLock: map[string]wafEvent{}}
	for _, raw := range evs {
		if e, ok := wafEventOf(raw); ok {
			h.events = append(h.events, e)
		}
	}
	sort.SliceStable(h.events, func(i, j int) bool {
		a, b := h.events[i], h.events[j]
		if !a.Time.Equal(b.Time) {
			return a.Time.Before(b.Time)
		}
		return a.EventID < b.EventID
	})
	for _, e := range h.events {
		if e.c.Next != "" {
			h.byNext[e.object()+"|"+e.c.Next] = e
		}
		if e.c.Lock != "" && wafEventKind(e.Name) == wafChanged {
			h.byLock[e.object()+"|"+e.c.Lock] = e
		}
	}
	return h
}

// diff は e と、その 1 つ前の変更との差。
func (h *wafHistory) diff(e wafEvent) wafDiff {
	if e.c.Omitted {
		return wafDiff{unknown: wafUnknownOmitted}
	}
	prev, ok := h.byNext[e.object()+"|"+e.c.Lock]
	if !ok || prev.EventID == e.EventID {
		return wafDiff{unknown: wafUnknownPrevious}
	}
	return compareWAF(prev.c, e.c)
}

// next は e のすぐ後の変更。
func (h *wafHistory) next(e wafEvent) (wafEvent, bool) {
	if e.c.Next == "" {
		return wafEvent{}, false
	}
	n, ok := h.byLock[e.object()+"|"+e.c.Next]
	return n, ok && n.EventID != e.EventID
}

// before は、同じ日の、e までの変更 (e は含まない)。
func (h *wafHistory) before(e wafEvent) []wafEvent {
	var out []wafEvent
	for cur := e; len(out) < len(h.events); {
		p, ok := h.byNext[cur.object()+"|"+cur.c.Lock]
		if !ok || p.EventID == cur.EventID || p.day() != e.day() {
			break
		}
		out, cur = append(out, p), p
	}
	return out
}

// restored は、弱めた変更 e の後、同じ日のうちに、e の前と比べて弱くない中身に戻したか (誰が戻したかは問わない)。
func (h *wafHistory) restored(e wafEvent) bool {
	prev, ok := h.byNext[e.object()+"|"+e.c.Lock]
	if !ok {
		return false
	}
	last := e
	for range h.events {
		n, ok := h.next(last)
		if !ok || n.day() != e.day() {
			break
		}
		last = n
	}
	d := compareWAF(prev.c, last.c)
	return last.EventID != e.EventID && d.unknown == "" && len(d.weakened) == 0
}

var wafHeads = map[string]string{
	wafDetached: "WAF を外した・消した",
	wafWeakened: "WAF を弱めた",
	wafChanged:  "WAF の中身を変えた",
	wafIPSets:   "WAF の IP の一覧を変えた",
}

func (f *wafFinding) observation(check, key string) Observation {
	d := f.agg.extra
	d["waf_kind"], d["principal"], d["target"], d["date"] = f.kind, f.principal, f.target, f.day
	shown := f.target
	if shown == "?" {
		shown = "(対象は不明)"
	}
	s := fmt.Sprintf("%s: %s → %s (%s、%d 件)", wafHeads[f.kind], record.PrincipalLabel(f.principal, record.PrincipalKind(fmt.Sprint(d["principal_kind"]))), shown, f.day, f.agg.count)
	weakened, others := uniqSorted(f.weakened), uniqSorted(f.others)
	if len(weakened) > 0 {
		d["weakened"], d["weakened_total"] = headOf(weakened), len(weakened)
		s += "。" + listHead(weakened, 3)
	}
	if len(others) > 0 {
		d["changes"], d["changes_total"] = headOf(others), len(others)
		if len(weakened) == 0 {
			s += "。" + listHead(others, 3)
		}
	}
	if len(f.unknown) > 0 {
		d["unknown"] = f.unknown
		n, why := 0, []string{}
		for _, k := range []string{wafUnknownPrevious, wafUnknownOmitted, wafUnknownShape, wafUnknownRegex} {
			if f.unknown[k] > 0 {
				n, why = n+f.unknown[k], append(why, wafUnknownText[k])
			}
		}
		s += fmt.Sprintf("。%d 件は弱めたか分からない (%s)", n, strings.Join(why, "・"))
	}
	if f.kind == wafWeakened {
		d["restored"] = f.notBroken
		if f.notBroken {
			s += "。同じ日のうちに戻している"
		}
	}
	if f.deploy {
		d["known_deploy_principal"] = true
	}
	data := f.agg.data()
	// 件数と最後の時刻も入れる: 開いている間に増えた分・戻した事を data に書き直すため (証拠には使わない。evidence.go)
	return Observation{Check: check, Key: key, Severity: f.sev, Summary: s, Data: data,
		Fingerprint: fingerprint(f.sev, f.agg.ips, f.target, f.agg.count, f.agg.last.UTC().Format(time.RFC3339), strings.Join(weakened, ";"), f.kind == wafWeakened && f.notBroken)}
}

func headOf(l []string) []string { return l[:min(len(l), maxWAFChangeTexts)] }
