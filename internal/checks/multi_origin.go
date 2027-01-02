package checks

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/iporgs"
	"github.com/CircleAround/arata/internal/ipranges"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// user_multi_source の high を、送り元の組織 (AS の会社名)・国・クラウド・Tor で絞る判定 (ADR 0129)。high_countries と high_orgs を書いたときだけ使う。
//
// 決定 (ADR 0129 の 1 節・2 節):
//   - 60 分の窓ごとに判定し、最も重い結果を採る。どの条件も IP が増えて軽くなることは無い
//   - 組織 ≧ high_orgs なら high (広い送り元が high_wide 未満でも)。広い送り元 ≧ high_wide なら、クラウドか Tor があるか国 ≧ high_countries で high、どれでもなければ medium
//   - high_hosting を書けば、広い送り元 ≧ high_wide で、ホスティングの事業者の AS 番号の IP が 1 つでもあれば high (ADR 0130)。中継の事業者の番号は数えない
//   - 材料が 1 つでも欠けたら、広い送り元 ≧ high_wide は high のまま (今までの判定)。理由を data の origin.fallback・見出し・coverage.notes に出す
//   - 中継の出口は全部で 1 組織で、国にもクラウドにも数えない (relay_ranges に依らない)。Tor の一覧にもあれば Tor と数える

// 材料が欠けた理由 (data の origin.fallback)。
const (
	originOrgsMissing      = "orgs_missing"
	originOrgsUnreadable   = "orgs_unreadable"
	originOrgsStale        = "orgs_stale"
	originUnresolved       = "ip_unresolved"
	originRangesMissing    = "ranges_missing"
	originRangesIncomplete = "ranges_incomplete"
	originRangesStale      = "ranges_stale"
	originIPsCut           = "ips_cut"
	originWindowsMissing   = "windows_missing"
	originRowsTruncated    = "rows_truncated"
	originHosting          = "hosting_unreadable"
)

var originFallbackLabels = map[string]string{
	originOrgsMissing:      "組織と国の表 (ip_orgs) が無い",
	originOrgsUnreadable:   "組織と国の表 (ip_orgs) が読めない",
	originOrgsStale:        "組織と国の表 (ip_orgs) が古い",
	originUnresolved:       "組織か国の分からない IP がある",
	originRangesMissing:    "クラウドと Tor の一覧 (ip_ranges) が無い",
	originRangesIncomplete: "ip_ranges にクラウドの 4 社か Tor の一覧がそろっていない",
	originRangesStale:      "ip_ranges の Tor の一覧が古い",
	originIPsCut:           "IP が全部は残っていない",
	originWindowsMissing:   "その日の 1 時間ごとの IP が残っていない",
	originRowsTruncated:    "クエリが行の上限に当たり、送り元が全部は見えていない",
	originHosting:          "ホスティングの事業者の一覧 (arata に埋め込んだ物) が読めない",
}

// OriginWarnDays は、組織と国の表の月の 1 日からこの日数を過ぎたら、期限 (origin_max_age) の前に知らせる日数 (ADR 0129 の 2 節)。
const OriginWarnDays = 45

// OriginAgeDays は from (表の月の 1 日、Tor の一覧を取った日) から at までの日数。
func OriginAgeDays(from, at time.Time) int { return int(at.Sub(from) / (24 * time.Hour)) }

// originJudge は 1 回の評価の判定。nil なら使わない (設定を書いていない)。
type originJudge struct {
	c         UserMultiSource
	al        *allowlist.List
	orgs      *iporgs.Table // 使える表だけ (古い・無いなら nil)
	missing   []string      // この評価の全部に効く、欠けた材料
	windows   map[string]store.MultiWindowUser
	truncated map[string]bool
	soon      string         // 期限が近い知らせ
	held      map[string]int // 理由 → それで high のままにした利用者・日の数
}

func originKey(source, date, user string) string { return source + "|" + date + "|" + user }

func (c UserMultiSource) originJudge(ctx context.Context, q store.Query, w collect.Window, dates []string, al *allowlist.List, truncated map[string]bool) (*originJudge, error) {
	if !c.Config.OriginEnabled() {
		return nil, nil
	}
	j := &originJudge{c: c, al: al, windows: map[string]store.MultiWindowUser{}, truncated: truncated, held: map[string]int{}}
	limit := c.Config.OriginMaxAgeDays()
	switch {
	case c.Orgs == nil && c.OrgsUnreadable:
		j.missing = append(j.missing, originOrgsUnreadable)
	case c.Orgs == nil:
		j.missing = append(j.missing, originOrgsMissing)
	default:
		age := OriginAgeDays(c.Orgs.Month(), w.To)
		if age > limit {
			j.missing = append(j.missing, originOrgsStale)
			break
		}
		j.orgs = c.Orgs
		if age > OriginWarnDays {
			j.soon = fmt.Sprintf("user_multi_source: 組織と国の表 (ip_orgs) は %s の版で、あと %d 日で期限 (origin_max_age) が切れ、今までの判定 (high) に戻る。新しい版を取り込む (arata help ai ip_orgs)", c.Orgs.Month().Format("2006-01"), limit-age)
		}
	}
	if s := originRangesState(c.Ranges, w.To, limit); s != "" {
		j.missing = append(j.missing, s)
	}
	if c.Config.HighHosting && c.Hosting.Len() == 0 {
		j.missing = append(j.missing, originHosting)
	}
	rows, err := q.MultiWindows(ctx, dates[0], dates[len(dates)-1])
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		j.windows[originKey(r.Source, r.Date, r.User)] = r
	}
	return j, nil
}

// originRangesState は ip_ranges がクラウドと Tor の判定に足りるか (足りれば空)。
// 古さは Tor の一覧を取った日で見る: クラウドの版の日は事業者が一覧を変えた日で、取ってからの長さを表さない。1 つのファイルは 1 回の build で作る。
func originRangesState(t *ipranges.Table, at time.Time, limit int) string {
	if t == nil {
		return originRangesMissing
	}
	has := map[string]bool{}
	for _, r := range t.Ranges() {
		has[r.Provider] = true
	}
	for _, p := range append(slices.Clone(ipranges.Providers), ipranges.TorExit) {
		if !has[p] {
			return originRangesIncomplete
		}
	}
	for _, s := range t.Sources() {
		if s.Provider != ipranges.TorExit {
			continue
		}
		if d, err := time.Parse(record.DateLayout, s.Date); err != nil || OriginAgeDays(d, at) > limit {
			return originRangesStale
		}
	}
	return ""
}

// originSpan は窓 1 つの数え。
type originSpan struct {
	source          string
	start           time.Time
	n               int
	wide            []string // 広い送り元か relay:<事業者> (昇順)
	orgs, countries []string
	cloud, tor      bool
	hosting         []uint32 // ホスティングの事業者の AS 番号 (昇順。high_hosting のときだけ)
	unresolved      bool
}

// originVerdict は利用者 1 人・1 日の判定。
type originVerdict struct {
	j        *originJudge
	w        originSpan
	sev      Severity // 空なら、この判定では報告しない
	by       []string // high を決めたもの (cloud・tor・hosting・countries・orgs・fallback)
	fallback []string // 欠けていた材料
	windows  int      // 見た窓の数
	// overlap は、印 N に重なる出どころ (cloud・tor・hosting・countries・orgs。どれかの窓で当たったものの和。originOverlapOrder の順)。
	// ADR 0099 の追記。critical の下限 (critical_wide) の窓から見る。材料の欠け (fallback) は数えない
	overlap []string
	// complete は、どのソースのどの窓でも材料が欠けていなかったか (overlap に無い物が「無かった」と言える。ADR 0186)
	complete bool
}

// originOverlapOrder は出どころの条件の名前 (decided_by と同じ語)。
var originOverlapOrder = []string{"cloud", "tor", "hosting", "countries", "orgs"}

// look は窓の IP を数える (allowlist の source_ips の送り元は除く)。
func (j *originJudge) look(source string, start time.Time, ips []netip.Addr) originSpan {
	w := originSpan{source: source, start: start}
	group := j.c.Config.RelayRanges && j.c.Ranges.HasRelay()
	wide, raw, orgs, ccs := map[string]bool{}, map[netip.Prefix]bool{}, map[string]bool{}, map[string]bool{}
	for _, a := range ips {
		a = a.Unmap()
		if j.al != nil && j.al.SourceIPAllowed(a.String()) {
			continue
		}
		p := widePrefix(a)
		raw[p] = true
		relay, isRelay := j.c.Ranges.LookupRelay(a)
		if isRelay && group {
			wide["relay:"+relay.Provider] = true
		} else {
			wide[p.String()] = true
		}
		if r, ok := j.c.Ranges.LookupAnonymous(a); ok && r.Provider == ipranges.TorExit {
			w.tor = true
		}
		if isRelay {
			orgs["relay:"+relay.Provider] = true
			continue
		}
		if _, ok := j.c.Ranges.Lookup(a); ok {
			w.cloud = true
		}
		if j.orgs == nil {
			continue
		}
		asn, org, cc := j.orgs.LookupASN(a)
		if j.c.Config.HighHosting && j.c.Hosting.Has(asn) && !slices.Contains(w.hosting, asn) {
			w.hosting = append(w.hosting, asn)
		}
		if org != "" {
			orgs[org] = true
		}
		if cc != "" {
			ccs[cc] = true
		}
		w.unresolved = w.unresolved || org == "" || cc == ""
	}
	slices.Sort(w.hosting)
	w.n = min(len(wide), len(raw)) // まとめて数を増やさない (wideCount と同じ)
	w.wide, w.orgs, w.countries = sortedMapKeys(wide), sortedMapKeys(orgs), sortedMapKeys(ccs)
	return w
}

// hits は窓 w が当たる出どころの条件。wide は、会社の数 (high_orgs) のほかの条件を見る広い送り元の下限。
func (j *originJudge) hits(w originSpan, wide int) []string {
	cfg := j.c.Config
	var by []string
	if w.n >= wide {
		if w.cloud {
			by = append(by, "cloud")
		}
		if w.tor {
			by = append(by, "tor")
		}
		if len(w.hosting) > 0 {
			by = append(by, "hosting")
		}
		if j.orgs != nil && len(w.countries) >= cfg.HighCountries {
			by = append(by, "countries")
		}
	}
	if j.orgs != nil && len(w.orgs) >= cfg.HighOrgs {
		by = append(by, "orgs")
	}
	return by
}

// judge は窓 1 つの重大度。missing は窓の外で欠けた材料。
func (j *originJudge) judge(w originSpan, missing []string) originVerdict {
	cfg := j.c.Config
	v := originVerdict{j: j, w: w, by: j.hits(w, cfg.HighWide), fallback: slices.Clone(missing)}
	if w.unresolved {
		v.fallback = append(v.fallback, originUnresolved)
	}
	wideEnough := w.n >= cfg.HighWide
	switch {
	case len(v.by) > 0:
		v.sev = High
	case wideEnough && len(v.fallback) > 0:
		v.sev, v.by = High, []string{"fallback"}
	case wideEnough:
		v.sev = Medium
	}
	return v
}

// user は利用者 user の date の判定。counts はソースごとの、今までの数え方の広い送り元の数 (日の値)。
func (j *originJudge) user(date, user string, counts map[string]int) *originVerdict {
	if j == nil {
		return nil
	}
	var best *originVerdict
	total := 0
	overlap, low := map[string]bool{}, min(j.c.Config.CriticalWide, j.c.Config.HighWide)
	meet := func(w originSpan) {
		for _, h := range j.hits(w, low) {
			overlap[h] = true
		}
	}
	complete := true
	take := func(v originVerdict) {
		complete = complete && len(v.fallback) == 0
		if best == nil || v.heavier(*best) {
			best = &v
		}
	}
	for _, src := range sortedMapKeys(counts) {
		missing := slices.Clone(j.missing)
		row, ok := j.windows[originKey(src, date, user)]
		if !ok || len(row.Starts) == 0 {
			missing = append(missing, originWindowsMissing)
		} else if row.Cut {
			missing = append(missing, originIPsCut)
		}
		if j.truncated[src+"|"+date] {
			missing = append(missing, originRowsTruncated)
		}
		var most originSpan
		for i, at := range row.Starts {
			var ips []netip.Addr
			for _, r := range row.IPs {
				if r.Windows&(1<<i) == 0 {
					continue
				}
				if a, err := netip.ParseAddr(r.IP); err == nil {
					ips = append(ips, a)
				}
			}
			w := j.look(src, at, ips)
			total++
			meet(w)
			take(j.judge(w, missing))
			if i == 0 || w.n > most.n {
				most = w
			}
		}
		// 日の値が high_wide に届くのに、どの窓も届かない (窓が無い・欠けた、allowlist の除き方の違い): 日の値の数で判定し、軽くしない
		if n := counts[src]; n >= j.c.Config.HighWide && most.n < j.c.Config.HighWide {
			most.source, most.n = src, n
			take(j.judge(most, missing))
		}
		most.n = max(most.n, counts[src])
		meet(most)
	}
	if best == nil { // 窓が無く、日の値も届かない: 出どころの分かる物は無い
		return &originVerdict{j: j}
	}
	best.windows, best.complete = total, complete
	for _, h := range originOverlapOrder {
		if overlap[h] {
			best.overlap = append(best.overlap, h)
		}
	}
	return best
}

// heavier は v を b より先に採るか: 重い方、材料の欠けでなく中身で決まった方、広い送り元の多い方、組織の多い方、早い方。
func (v originVerdict) heavier(b originVerdict) bool {
	if a, c := v.sev.Rank(), b.sev.Rank(); a != c {
		return a > c
	}
	if a, c := v.held(), b.held(); a != c {
		return c
	}
	if v.w.n != b.w.n {
		return v.w.n > b.w.n
	}
	if len(v.w.orgs) != len(b.w.orgs) {
		return len(v.w.orgs) > len(b.w.orgs)
	}
	return v.w.start.Before(b.w.start)
}

// held は、材料が欠けたので今までの判定のままにしたか。
func (v originVerdict) held() bool { return len(v.by) == 1 && v.by[0] == "fallback" }

func (v *originVerdict) count() {
	if v.held() {
		for _, r := range v.fallback {
			v.j.held[r]++
		}
	}
}

// data は finding の data の origin (ADR 0129 の 9 節)。引けなかった値は出さない (「0」「false」と読み違えさせない)。
func (v *originVerdict) data() map[string]any {
	list := func(l []string) []string { return append([]string{}, l...) }
	out := map[string]any{"decided_by": list(v.by), "fallback": list(v.fallback), "windows": v.windows}
	if v.w.source == "" {
		return out
	}
	out["source"], out["wide_sources"] = v.w.source, v.w.n
	if v.w.start.IsZero() {
		return out
	}
	out["hour"], out["sources"] = v.w.start.Format(time.RFC3339), list(v.w.wide)
	if v.j.c.Ranges != nil {
		out["cloud"], out["tor"] = v.w.cloud, v.w.tor
	}
	if v.j.orgs != nil {
		out["orgs"], out["countries"] = len(v.w.orgs), len(v.w.countries)
		out["org_names"], out["country_codes"] = list(v.w.orgs), list(v.w.countries)
		out["attribution"] = iporgs.Attribution
		if v.j.c.Config.HighHosting && v.j.c.Hosting.Len() > 0 {
			out["hosting"], out["hosting_asns"] = len(v.w.hosting) > 0, append([]uint32{}, v.w.hosting...)
		}
	}
	return out
}

// text は見出しに足す文。source と hour は見出しの窓。会社名は出さない (外から来る文字列。data にだけ出す)。
func (v *originVerdict) text(source string, hour time.Time) string {
	var b strings.Builder
	if !v.w.start.IsZero() {
		var parts []string
		if v.j.orgs != nil {
			parts = append(parts, fmt.Sprintf("組織 %d・国 %d (DB-IP.com)", len(v.w.orgs), len(v.w.countries)))
		}
		if v.w.cloud {
			parts = append(parts, "クラウドの IP を含む")
		}
		if v.w.tor {
			parts = append(parts, "Tor の出口を含む")
		}
		if len(v.w.hosting) > 0 {
			parts = append(parts, "ホスティングの IP を含む")
		}
		if len(parts) > 0 {
			b.WriteString("。")
			if v.w.source != source || !v.w.start.Equal(hour) {
				fmt.Fprintf(&b, "%s からの 1 時間 (広い送り元 %d) は", v.w.start.Format("2006-01-02 15:04Z"), v.w.n)
			}
			b.WriteString(strings.Join(parts, "、"))
		}
	}
	if v.held() {
		var why []string
		for _, r := range v.fallback {
			why = append(why, originFallbackLabels[r])
		}
		b.WriteString("。" + strings.Join(why, "、") + "ので、今までの判定 (high) のまま")
	}
	return b.String()
}

// notes は coverage.notes に出す注記 (評価の全部に効く欠けた材料は、利用者が 0 でも出す)。
func (j *originJudge) notes() []string {
	if j == nil {
		return nil
	}
	var out []string
	if j.soon != "" {
		out = append(out, j.soon)
	}
	for _, r := range sortedMapKeys(originFallbackLabels) {
		global := slices.Contains(j.missing, r)
		if n := j.held[r]; n > 0 || global {
			out = append(out, fmt.Sprintf("user_multi_source: %sので、組織と国で high を絞らず、今までの判定 (high) のままにした: %d 人 (%s。arata help ai ip_orgs)", originFallbackLabels[r], n, r))
		}
	}
	return out
}
