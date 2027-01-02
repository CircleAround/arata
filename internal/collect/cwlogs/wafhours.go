package cwlogs

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/store"
)

// 行の多い WAF のクエリ (waf_blocks・waf_challenges) を時の中で分けて読み、1 時間の部品にまとめる (collect: hourly だけ。ADR 0132 の 2・3 節)。
//
// 決定:
//   - 初めの幅は、同じクエリの前の時の行数で選ぶ (firstWidth)。行数の上限に当たった区間だけを半分に割って引き直す
//   - 引き直しはクエリと時ごとに合計 subHourReread まで、区間は subHourMin まで。使い切っても当たる区間は、切れたまま使って報告する
//   - 保存する部品は今までどおり 1 時間に 1 つ。waf_blocks は軸が全部同じ行の件数を足す。waf_challenges は日の値に使う組と IP の集合だけにする

const (
	subHourFew    = 2000             // 前の時がこの行数より少なければ 60 分で読む
	subHourMany   = 20000            // 前の時がこの行数以上なら 5 分で読む
	subHourMin    = 75 * time.Second // 割る区間の下限
	subHourReread = 20 * time.Minute // 引き直す範囲の、クエリと時ごとの合計の上限

	widthWide   = time.Hour
	widthMiddle = 10 * time.Minute
	widthNarrow = 5 * time.Minute
)

// partRows は、印の行 (partTruncated) に書き添える「この時に読んだ行の数」の列 (まとめる前。次の時の幅を選ぶ)。
const partRows = "_rows"

// hourMarker は時の中を分けて読んだ部品の印の行。切れていなくても書く (まとめた部品は行が上限の数を超えうるので、行数から切れたと読ませない)。
func hourMarker(cut time.Duration, rows int) map[string]string {
	m := truncatedMarker(ceilMinutes(cut))
	m[partRows] = strconv.Itoa(rows)
	return m
}

// ceilMinutes は切れた範囲の長さを分に切り上げる (1 分 15 秒の区間を 0 や 1 に丸めて小さく見せない)。
func ceilMinutes(d time.Duration) int { return int(math.Ceil(d.Minutes())) }

// firstWidth は、前の時の部品 (無ければ空) から初めの幅を選ぶ。
func firstWidth(prev []store.PartSpan) time.Duration {
	if len(prev) == 0 {
		return widthMiddle
	}
	var n float64
	for _, s := range prev {
		if partTruncatedMinutes(s.Rows, s.Length) > 0 {
			return widthNarrow
		}
		read, marked := 0.0, false
		for _, r := range s.Rows {
			if v, ok := r[partRows]; ok {
				read, marked = read+num(v), true
			}
		}
		if !marked {
			read = float64(len(s.Rows)) // 前の版の部品
		}
		n += read
	}
	switch {
	case n < subHourFew:
		return widthWide
	case n < subHourMany:
		return widthMiddle
	}
	return widthNarrow
}

// fetchSubHours は q を [from, to) の時ごとに、時の中を分けて流し、1 時間の部品にまとめて残す。
func (c *Collector) fetchSubHours(ctx context.Context, q MergedQuery, from, to time.Time) error {
	for h := from; h.Before(to); h = h.Add(time.Hour) {
		early, extra, done, err := c.finishEarly(ctx, q, h)
		if err != nil {
			return err
		}
		rows, read, cut := early.rows, early.read, early.cut
		if !done {
			prev, err := c.Parts.PartSpans(ctx, c.src.ID, q.Name, h.Add(-time.Hour), h)
			if err != nil {
				return err
			}
			if rows, cut, err = c.querySubHour(ctx, q, h, firstWidth(prev)); err != nil {
				return err
			}
			read = len(rows)
		}
		if cut > 0 {
			for _, m := range q.Metrics {
				c.stats.AddTruncated(m)
			}
		}
		// 流した時の外の行 (時の軸が読めない・別の時) は putHours が捨てる (Insights の結果は信用できない入力。ADR 0037)
		if err := c.putHours(ctx, q.Name, c.compactHour(q.Name, rows), h, h.Add(time.Hour), append(extra, hourMarker(cut, read))...); err != nil {
			return err
		}
		if done {
			if err := c.dropEarly(ctx, q, h); err != nil {
				return err
			}
		}
	}
	return nil
}

// querySubHour は q を 1 時間 [h, h+1h) に、width ずつ流す。cut は上限に当たったまま使った範囲の長さ。
func (c *Collector) querySubHour(ctx context.Context, q MergedQuery, h time.Time, width time.Duration) (rows []map[string]string, cut time.Duration, err error) {
	return c.querySpan(ctx, q, h, h.Add(time.Hour), width, subHourReread)
}

// querySpan は q を [h, end) に、width ずつ流す (1 時間か、先に読む 15 分)。budget は引き直す範囲の合計の上限。
func (c *Collector) querySpan(ctx context.Context, q MergedQuery, h, end time.Time, width, budget time.Duration) (rows []map[string]string, cut time.Duration, err error) {
	if end.Sub(h) < time.Hour && width > widthNarrow {
		width = time.Hour // 15 分は 10 分で割り切れない。行が多くない時は 1 本で読む
	}
	if width >= end.Sub(h) {
		rows, err = c.queryWindow(ctx, q, h, end)
		if err != nil {
			return nil, 0, err
		}
		if len(rows) < MaxRows {
			c.accept(q, h, end, rows)
			return rows, 0, nil
		}
		// 前の時が少なく、この時だけ増えた。半分ずつ割るより、10 分ずつの方が読み直しが 1 回で済む
		c.reread(q, h, end)
		rows, width = nil, widthMiddle
		if end.Sub(h) < time.Hour {
			width = widthNarrow
		}
	}
	var queue []readSpan
	for t := h; t.Before(end); t = t.Add(width) {
		queue = append(queue, readSpan{t, t.Add(width)})
	}
	// 割った半分は列の後ろに足す。広い区間を先に全部割る方が、1 つの区間を細かく割り続けるより、同じ予算で多くの行を救える
	for ; len(queue) > 0; queue = queue[1:] {
		w := queue[0]
		r, err := c.queryWindow(ctx, q, w.from, w.to)
		if err != nil {
			return nil, 0, err
		}
		span := w.to.Sub(w.from)
		if len(r) >= MaxRows && span/2 >= subHourMin && budget >= span {
			budget -= span
			c.reread(q, w.from, w.to)
			mid := w.from.Add(span / 2)
			queue = append(queue, readSpan{w.from, mid}, readSpan{mid, w.to})
			continue
		}
		if c.accept(q, w.from, w.to, r) {
			cut += span
		}
		rows = append(rows, r...)
	}
	return rows, cut, nil
}

// queryWindow は q を [from, to) に流す。ロググループの作成より前・保持期間の外の区間は「行なし」にする
// (1 時間をまとめて流せば受理される範囲でも、時の中を分けると、初めの区間だけが外に出ることがある)。
func (c *Collector) queryWindow(ctx context.Context, q MergedQuery, from, to time.Time) ([]map[string]string, error) {
	rows, err := c.query(ctx, q, from, to)
	if errors.Is(err, ErrOutOfRange) {
		return nil, nil
	}
	return rows, err
}

// reread は、結果を捨てて引き直す範囲を数える。
func (c *Collector) reread(q MergedQuery, from, to time.Time) {
	c.Logger.Info("aggregate hit row limit; splitting the range", "source", c.src.ID, "query", q.Name, "from", from.Format(time.RFC3339), "to", to.Format(time.RFC3339))
	c.use(q).addReread(readSpan{from, to})
}

// compactHour は 1 時間の中の区間ごとの行を、保存する形にまとめる。まとめた行から作る日の値は、まとめる前と同じ。
func (c *Collector) compactHour(name string, rows []map[string]string) []map[string]string {
	if name == wafChallenges {
		return c.compactChallenges(rows)
	}
	return mergeCounts(rows)
}

// mergeCounts は、件数 (waf_actions) のほかの列が全部同じ行の件数を足す (初めに出た順)。
func mergeCounts(rows []map[string]string) []map[string]string {
	at := map[string]int{}
	sums := []float64{}
	var out []map[string]string
	for _, r := range rows {
		cols := make([]string, 0, len(r))
		for k := range r {
			if k != wafActions {
				cols = append(cols, k)
			}
		}
		sort.Strings(cols)
		var b strings.Builder
		for _, k := range cols {
			// 値に区切りの文字が入っても別の組と取り違えないよう、引用符で囲む
			b.WriteString(strconv.Quote(k) + strconv.Quote(r[k]))
		}
		n := math.Min(num(r[wafActions]), maxRequestCount)
		key := b.String()
		i, ok := at[key]
		if !ok {
			at[key] = len(out)
			cp := make(map[string]string, len(r))
			for k, v := range r {
				cp[k] = v
			}
			out, sums = append(out, cp), append(sums, n)
			continue
		}
		sums[i] += n
	}
	for i := range out {
		out[i][wafActions] = countText(sums[i])
	}
	return out
}

func countText(n float64) string { return strconv.FormatFloat(n, 'f', -1, 64) }

// Challenge / CAPTCHA の部品のまとめた行の列。chForm のある行だけがまとめた行 (前の版の部品の行には無いので、行ごとに見分ける)。
const (
	chForm = "_ch"  // chIssued・chSolved・chLimit
	chKey  = "_key" // 日の値の集計の key (challengeAgg)
	chIPs  = "_ips" // IP の集合 (JSON の配列)

	chIssued = "issued" // 出した (waf_actions が件数)。印のある組は chSessIssued にも書く (wafcollateral.go)
	chSolved = "solved" // トークンが受理された
	chLimit  = "limit"  // 配列の位置の上限を超えた (waf_actions が件数)
)

// challengeAgg は Challenge / CAPTCHA の行の集計。日の値を作るときと、部品にまとめるときで同じ物を使う (値がずれない)。
type challengeAgg struct {
	issued pathAgg                               // <WebACL>|<種類>|<ルール>|<method>|<パス>
	solved map[string]map[string]map[string]bool // 日 → <WebACL>|<種類>|<method>|<パス> → トークンが受理された IP
	limits dayCounts                             // <WebACL>|ruleGroupList
}

func newChallengeAgg(limits dayCounts) *challengeAgg {
	return &challengeAgg{issued: pathAgg{}, solved: map[string]map[string]map[string]bool{}, limits: limits}
}

func (a *challengeAgg) addSolved(day, key string, ips ...string) {
	if a.solved[day] == nil {
		a.solved[day] = map[string]map[string]bool{}
	}
	if a.solved[day][key] == nil {
		a.solved[day][key] = map[string]bool{}
	}
	for _, ip := range ips {
		a.solved[day][key][ip] = true
	}
}

// issuedKey は、CAPTCHA・Challenge を出した行の組 (<WebACL>|<種類>|<ルール>[/<グループの中のルール>]|<method>|<正規化パス>)。出した行でなければ ok = false。
func (c *Collector) issuedKey(r map[string]string) (string, bool) {
	action := r["action"]
	if action != "CHALLENGE" && action != "CAPTCHA" {
		return "", false
	}
	rule := r["rule"]
	if inner, _ := blockInner(r); inner != "" {
		rule += "/" + inner
	}
	return r["acl"] + "|" + strings.ToLower(action) + "|" + rule + "|" + r["method"] + "|" + c.normalize(r["path"]), true
}

// addQueried はクエリの行を 1 つ足す (正規の送信元は呼ぶ側で除く)。
func (a *challengeAgg) addQueried(c *Collector, day string, r map[string]string, n float64) {
	ip, path := r["ip"], c.normalize(r["path"])
	if k, ok := c.issuedKey(r); ok {
		if _, limited := blockInner(r); limited {
			a.limits.add(day, r["acl"]+"|ruleGroupList", n)
		}
		a.issued.add(day, k, ip, n)
	}
	if tokenRow(r) {
		for k := range solvedKinds(r) {
			a.addSolved(day, r["acl"]+"|"+k+"|"+r["method"]+"|"+path, ip)
		}
	}
}

// addCompact は部品のまとめた行を 1 つ足す。読めない IP の並びは空とみなす。
func (a *challengeAgg) addCompact(day string, r map[string]string) {
	key, n := r[chKey], num(r[wafActions])
	var ips []string
	if s := r[chIPs]; s != "" && json.Unmarshal([]byte(s), &ips) != nil {
		ips = nil
	}
	switch r[chForm] {
	case chIssued:
		a.issued.add(day, key, "", n)
		for _, ip := range ips {
			a.issued.add(day, key, ip, 0)
		}
	case chSolved:
		a.addSolved(day, key, ips...)
	case chLimit:
		a.limits.add(day, key, n)
	}
}

// compactChallenges は、出した・解いたの組ごとの件数と IP の集合にする。IP ごとの件数・生のパス・解いた時刻・配列の位置の列は日の値に使わないので捨てる。
// 決定: 上位だけに切り詰めない (時ごとの上位と日の上位は違う)。正規の送信元の除外とパスの正規化は、読んだ時の設定で決まる。
func (c *Collector) compactChallenges(rows []map[string]string) []map[string]string {
	a := newChallengeAgg(dayCounts{})
	sess := pathAgg{} // 印のある要求に出した組 (waf_collateral.session。ADR 0142 の 4 節。日の値には使わない)
	trusted := parseCIDRs(c.checks.WAFReview.TrustedCIDRs)
	for _, r := range rows {
		if _, ok := rowTime(r); ok && !inCIDRs(r["ip"], trusted) {
			n := math.Min(num(r[wafActions]), maxRequestCount)
			a.addQueried(c, r["day"], r, n)
			if k, ok := c.issuedKey(r); ok && flagOn(r[wcMark]) {
				sess.add(r["day"], k, r["ip"], n)
			}
		}
	}
	var out []map[string]string
	for _, at := range sortedDays(a.issued) {
		for _, k := range sortedDays(a.issued[at]) {
			v := a.issued[at][k]
			out = append(out, map[string]string{"day": at, chForm: chIssued, chKey: k, wafActions: countText(v.n), chIPs: ipList(v.ips)})
		}
	}
	for _, at := range sortedDays(a.solved) {
		for _, k := range sortedDays(a.solved[at]) {
			out = append(out, map[string]string{"day": at, chForm: chSolved, chKey: k, chIPs: ipList(a.solved[at][k])})
		}
	}
	for _, at := range sortedDays(sess) {
		for _, k := range sortedDays(sess[at]) {
			v := sess[at][k]
			out = append(out, map[string]string{"day": at, chForm: chSessIssued, chKey: k, wafActions: countText(v.n), chIPs: ipList(v.ips)})
		}
	}
	for _, at := range sortedDays(a.limits) {
		for _, k := range sortedNames(a.limits[at]) {
			out = append(out, map[string]string{"day": at, chForm: chLimit, chKey: k, wafActions: countText(a.limits[at][k])})
		}
	}
	return out
}

func ipList(set map[string]bool) string {
	b, err := json.Marshal(sortedDays(set))
	if err != nil {
		return "[]"
	}
	return string(b)
}
