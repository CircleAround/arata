package cwlogs

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/ja4"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// 公開の画面の大量の読み取り (page_harvest。ADR 0183) の材料。
//
// ふるい: レートの度数の部品 (waf_ip_rate_hist。毎時すでに引いている) から、1 つの送り元の 5 分の件数の上限を時間ごとに出す。
// 上限 × 窓の刻みの数が min_count に届かない時間には、線に届く送り元は居ない。届く時間だけ、次の文を 1 時間に流す:
//
//	<wafHead> | filter action = "ALLOW" and method = "GET" [and <trusted_cidrs の外>]
//	| parse path /(?i)^(?<ph_page>(?:<画面のパス>|…))([?#].*)?$/ | filter ispresent(ph_page)
//	[| parse @message /"labels":\[[^\]]*"name":"(?<x_waf_label>(?:<ラベル>|…))"/ | fields ispresent(x_waf_label) as x_label]
//	| stats count(*) as n, sum((toMillis(@timestamp) % 3600000) < 300000) as c0, … (55 分未満まで 11 列), latest(ja4Fingerprint) as ja4, count_distinct(ja4Fingerprint) as ja4s by ip [, x_label]
//	| sort n desc | limit 2001
//
// 決定 (ADR 0183 の実装):
//   - 引くかは部品だけで決め、日の中の時刻の順に引く。決めた事 (静か・引いた・上限で引けない) は時ごとの部品 (page_harvest) に残し、後の回で決め直さない。
//     1 日の上限 (max_lookups) は、残した「引いた」の数で数える (回し方を変えても超えない)
//   - 度数は止めた要求も含む。止めた攻撃だけで上限を使い切りうるので、引けなかった時間はその印を残す
//   - 送り元の多い時間は、件数の多い 2,000 までを残し、残さなかった送り元の件数の上限 (cut) を残す。文の中では件数で落とさない
//   - 窓は始まった日に数える。夜中をまたぐ窓は、次の日の 0 時台を読んだ回に前の日の値を作り直す
//   - 値は「少なくとも」の数。隣の時間を引いていない時は、隣のふるいの上限を足した数 (page_harvest_upper) も残す
const (
	HarvestPartsQuery = "page_harvest"

	MetricHarvestHour   = "page_harvest_hour"   // key = <時 (00〜23)>|<数え方の要約>。その時間の扱い (HarvestQuiet など)
	MetricHarvestCut    = "page_harvest_cut"    // key は同じ。引いた時間の、残さなかった送り元の件数の上限 (0 なら全部残した)
	MetricHarvestBots   = "page_harvest_bots"   // key は同じ。引いた時間の、外したラベルの付いた要求の数
	MetricHarvestWindow = "page_harvest_window" // key = <送り元>|<窓の終わる時 (00〜24)>|<要約>。その時に終わる窓の、要求の数の最大 (少なくとも)
	MetricHarvestAt     = "page_harvest_at"     // key は同じ。最大の窓の始まり (UNIX 秒)
	MetricHarvestAfter  = "page_harvest_after"  // key は同じ (24 だけ)。最大の窓のうち、次の日に入った要求の数
	MetricHarvestUpper  = "page_harvest_upper"  // key は同じ。確かでない分を足した最大 (min_count に届きうる時だけ)
	MetricHarvestJA4    = "page_harvest_ja4"    // key = <送り元>|<窓の終わる時>|<要約>|<最後の JA4>。その時間の異なる JA4 の数 (概数)

	harvestTop     = 2000
	harvestBuckets = 12 // 1 時間の 5 分の刻みの数
)

// 時間の扱い (MetricHarvestHour の値)。
const (
	HarvestQuiet  = 1 // ふるいで、線に届く送り元が居ないと分かった
	HarvestLooked = 2 // 引いた
	HarvestOver   = 3 // 線に届きうるが、1 日の上限を超えたので引いていない
	HarvestUnread = 4 // ふるいの材料が無い・足りないので分からない
)

var harvestStates = map[string]float64{"quiet": HarvestQuiet, "looked": HarvestLooked, "over": HarvestOver, "unread": HarvestUnread}

// harvestOn はこのソースで page_harvest の材料を作るか。
func (c *Collector) harvestOn() bool {
	return c.HarvestCovered() && c.hourly()
}

// HarvestCovered はこのソースで引き直しうる設定か (doctor・config check も見るので、部品の置き場の有無は問わない)。
func (c *Collector) HarvestCovered() bool {
	return c.prof.Yields == record.KindWAFAction && c.src.CollectHourly() && c.checks.PageHarvest.Covers(c.src.ID)
}

// PageHarvestQuery は 1 時間を引き直す文。
func PageHarvestQuery(p Profile, c config.Checks) (string, error) {
	h := c.PageHarvest
	if len(h.Paths) == 0 {
		return "", errors.New("page_harvest: endpoints is empty")
	}
	var b strings.Builder
	b.WriteString(wafHead(p) + "\n| filter action = \"ALLOW\" and method = \"GET\"")
	if t := trustedFilter(c.WAFReview.TrustedCIDRs); t != "" {
		b.WriteString(" and " + t)
	}
	b.WriteString("\n| parse path /(?i)^(?<ph_page>" + uncaptureGroups(wafPathAlternation(h.Paths)) + ")" + endpointSuffix + "/\n| filter ispresent(ph_page)")
	by := "ip"
	for _, x := range clientExcludeParses(config.ClientMismatch{ExcludeWAFLabels: h.ExcludeWAFLabels}) {
		b.WriteString("\n" + x.parse + "\n| fields ispresent(" + x.field + ") as " + x.flag)
		by += ", " + x.flag
	}
	b.WriteString("\n| stats count(*) as n")
	for i := 1; i < harvestBuckets; i++ {
		fmt.Fprintf(&b, ", sum((toMillis(@timestamp) %% 3600000) < %d) as c%d", i*300000, i-1)
	}
	fmt.Fprintf(&b, ", latest(ja4Fingerprint) as ja4, count_distinct(ja4Fingerprint) as ja4s by %s\n| sort n desc\n| limit %d", by, harvestTop+1)
	if q := b.String(); len(q) <= ListedQueryLen {
		return q, nil
	}
	return "", fmt.Errorf("page_harvest: the query is %d characters (up to %d); write fewer or shorter paths and labels", b.Len(), ListedQueryLen)
}

// harvestSource は、引いた 1 時間の送り元 1 つ。
type harvestSource struct {
	n    [harvestBuckets]float64 // 5 分ごとの件数
	ja4  string
	ja4s float64
}

func (s harvestSource) total() float64 {
	t := 0.0
	for _, v := range s.n {
		t += v
	}
	return t
}

// harvestCount は件数の列の値 (信用しない入力。0 以上の有限の整数にする)。
func harvestCount(s string) float64 {
	v := math.Min(math.Floor(num(s)), maxRequestCount)
	if !(v > 0) {
		return 0
	}
	return v
}

func harvestIP(s string) (string, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || a.Zone() != "" {
		return "", false
	}
	return a.Unmap().String(), true
}

func harvestJA4(r map[string]string) (string, float64) {
	if !ja4.Valid(r["ja4"]) {
		return "", 0
	}
	return r["ja4"], max(1, harvestCount(r["ja4s"]))
}

// readHarvestResult は結果の 1 行を読む。列 c0〜c10 は「時の頭からその刻みの終わりまで」の累計、n は全部。
func readHarvestResult(r map[string]string) (ip string, s harvestSource, bot, ok bool) {
	if ip, ok = harvestIP(r["ip"]); !ok {
		return "", s, false, false
	}
	n := harvestCount(r["n"])
	if n < 1 {
		return "", s, false, false
	}
	prev := 0.0
	for i := range harvestBuckets {
		cum := n
		if i < harvestBuckets-1 {
			cum = min(max(harvestCount(r["c"+strconv.Itoa(i)]), prev), n)
		}
		s.n[i], prev = cum-prev, cum
	}
	s.ja4, s.ja4s = harvestJA4(r)
	return ip, s, flagOn(r["x_label"]), true
}

// harvestHour は 1 時間の扱いと、引いた時の中身。
type harvestHour struct {
	state string
	sig   string
	bound float64 // ふるい: 1 つの送り元の 5 分の件数の上限
	cut   float64 // 残さなかった送り元の件数の上限
	bots  float64
	ips   map[string]harvestSource
}

func (h *harvestHour) rows(at time.Time) []map[string]string {
	f := func(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }
	t := at.UTC().Format(time.RFC3339)
	out := []map[string]string{{"t": t, "st": h.state, "sig": h.sig, "m": f(h.bound), "cut": f(h.cut), "bots": f(h.bots)}}
	for _, ip := range sortedKeys(h.ips) {
		s := h.ips[ip]
		l := make([]string, harvestBuckets)
		for i, v := range s.n {
			l[i] = f(v)
		}
		r := map[string]string{"t": t, "ip": ip, "b": strings.Join(l, ",")}
		if s.ja4 != "" {
			r["ja4"], r["ja4s"] = s.ja4, f(s.ja4s)
		}
		out = append(out, r)
	}
	return out
}

// readHarvestHour は部品の行を読む。頭の行が無い・形が違う部品は nil (読んでいない時間と同じ)。
func readHarvestHour(rows []map[string]string) *harvestHour {
	var h *harvestHour
	for _, r := range rows {
		if _, known := harvestStates[r["st"]]; known {
			h = &harvestHour{state: r["st"], sig: r["sig"], bound: harvestCount(r["m"]), cut: harvestCount(r["cut"]), bots: harvestCount(r["bots"]), ips: map[string]harvestSource{}}
			break
		}
	}
	if h == nil || h.state != "looked" {
		return h
	}
	for _, r := range rows {
		ip, ok := harvestIP(r["ip"])
		l := strings.Split(r["b"], ",")
		if !ok || len(l) != harvestBuckets {
			continue
		}
		var s harvestSource
		for i, v := range l {
			s.n[i] = harvestCount(v)
		}
		if s.ja4, s.ja4s = harvestJA4(r); s.total() > 0 {
			h.ips[ip] = s
		}
	}
	return h
}

// harvestBound は度数の部品の行 (1 時間分) から、1 つの送り元の 5 分の件数の上限を出す: WebACL とパスの束ごとの最大の和
// (同じ送り元の要求が束に分かれていても、和を超えない)。cut は、行の上限に当たって度数の一部が無いこと。
func harvestBound(rows []map[string]string) (bound float64, cut bool) {
	peak := map[[2]string]float64{}
	n := 0
	for _, r := range rows {
		if r["n"] == "" {
			continue
		}
		n++
		k := [2]string{r["acl"], r["grp"]}
		peak[k] = max(peak[k], harvestCount(r["n"]))
	}
	for _, v := range peak {
		bound += v
	}
	return bound, n >= MaxRows
}

// foldHarvest は結果の行を 1 時間の中身にまとめる。
func foldHarvest(rows []map[string]string) (ips map[string]harvestSource, cut, bots float64) {
	type item struct {
		ip string
		s  harvestSource
	}
	all := map[string]harvestSource{}
	least := math.Inf(1)
	for _, r := range rows {
		ip, s, bot, ok := readHarvestResult(r)
		if !ok {
			continue
		}
		least = min(least, s.total())
		if bot {
			bots += s.total()
			continue
		}
		old := all[ip]
		for i := range s.n {
			old.n[i] += s.n[i]
		}
		if old.ja4 == "" {
			old.ja4, old.ja4s = s.ja4, s.ja4s
		}
		all[ip] = old
	}
	if len(rows) > harvestTop && !math.IsInf(least, 1) {
		cut = least // 行の上限で切れた: 無い送り元の件数は、いちばん少ない行を超えない
	}
	l := make([]item, 0, len(all))
	for _, ip := range sortedKeys(all) {
		l = append(l, item{ip, all[ip]})
	}
	slices.SortStableFunc(l, func(a, b item) int {
		switch x, y := a.s.total(), b.s.total(); {
		case x > y:
			return -1
		case x < y:
			return 1
		}
		return 0
	})
	ips = map[string]harvestSource{}
	for i, it := range l {
		if i >= harvestTop {
			cut = max(cut, it.s.total())
			break
		}
		ips[it.ip] = it.s
	}
	return ips, cut, bots
}

// collectHarvest は、読み終えた時間 [from, to) のうちまだ決めていない時間をふるい、届く時間だけを引いて、日の値を作り直す。
// lines は解釈率のクエリの名前 (行の無い時間には度数の部品が無いので、読んでいない時間と見分けるのに使う)。
func (c *Collector) collectHarvest(ctx context.Context, lines string, from, to time.Time, sink collect.RecordSink) error {
	if !c.harvestOn() {
		return nil
	}
	first := DayStart(from)
	// 前の日も見る: 0 時台を読んだ回に、夜中をまたぐ窓を前の日の値に足す。前の回が途中で失敗した時間もここで埋まる
	prev := first.AddDate(0, 0, -1)
	if spans, err := c.Parts.PartSpans(ctx, c.src.ID, HarvestPartsQuery, prev, first); err != nil {
		return err
	} else if len(spans) > 0 {
		first = prev
	}
	hours := map[time.Time]*harvestHour{}
	for d := first; d.Before(to); d = d.AddDate(0, 0, 1) {
		end := d.AddDate(0, 0, 1)
		if end.After(to) {
			end = to
		}
		if err := c.judgeHarvest(ctx, lines, first, d, end, hours); err != nil {
			return err
		}
	}
	for d := first; d.Before(to); d = d.AddDate(0, 0, 1) {
		if err := c.emitHarvest(ctx, d, to, hours, sink); err != nil {
			return err
		}
	}
	return nil
}

// harvestParts は [from, to) の 1 時間の部品 query を時ごとに返す。
func (c *Collector) harvestParts(ctx context.Context, query string, from, to time.Time) (map[time.Time][]map[string]string, error) {
	spans, err := c.Parts.PartSpans(ctx, c.src.ID, query, from, to)
	if err != nil {
		return nil, err
	}
	out := map[time.Time][]map[string]string{}
	for _, s := range spans {
		if s.Length == store.PartQuarter {
			continue
		}
		out[s.Start.UTC()] = s.Rows
	}
	return out, nil
}

// judgeHarvest は 1 日の時間 [d, end) を時刻の順に見て、まだ決めていない時間を決める。決めた時間は hours に入れる。
func (c *Collector) judgeHarvest(ctx context.Context, lines string, first, d, end time.Time, hours map[time.Time]*harvestHour) error {
	ph := c.checks.PageHarvest
	sig := ph.Sig(c.checks.WAFReview.TrustedCIDRs)
	done, err := c.harvestParts(ctx, HarvestPartsQuery, d, end)
	if err != nil {
		return err
	}
	used, missing := 0, false
	for h := d; h.Before(end); h = h.Add(time.Hour) {
		if st := readHarvestHour(done[h]); st != nil {
			hours[h] = st
			if st.state == "looked" {
				used++ // 設定を変える前に引いた時間も、その日の上限に数える
			}
		} else {
			missing = true
		}
	}
	if !missing {
		return nil
	}
	hist, err := c.harvestParts(ctx, wafRateHist, d, end)
	if err != nil {
		return err
	}
	lineParts, err := c.harvestParts(ctx, lines, d, end)
	if err != nil {
		return err
	}
	for h := d; h.Before(end); h = h.Add(time.Hour) {
		if hours[h] != nil {
			continue
		}
		rows, ok := hist[h]
		if l, read := lineParts[h]; !ok && !(read && !harvestHasLines(l)) {
			continue // 度数の部品が無い。後の回で埋まりうるので、決めない
		}
		bound, cut := harvestBound(rows)
		st := &harvestHour{state: "quiet", sig: sig, bound: bound}
		switch {
		case bound*float64(ph.Buckets()) < float64(ph.MinCount):
			if cut {
				st.state = "unread" // 度数の一部が無く、静かだったとは言えない
			}
		case used >= ph.MaxLookups:
			st.state = "over"
		default:
			q, err := PageHarvestQuery(c.prof, c.checks)
			if err != nil {
				return &collect.Error{Code: collect.CodeCollectFailed, Source: c.src.ID, Err: err}
			}
			res, err := c.query(ctx, MergedQuery{Name: HarvestPartsQuery, Query: q}, h, c.queryEnd(h.Add(time.Hour)))
			switch {
			case errors.Is(err, ErrOutOfRange):
				st.state = "unread"
			case err != nil:
				return err
			default:
				used++
				st.state = "looked"
				st.ips, st.cut, st.bots = foldHarvest(res)
			}
		}
		if err := c.Parts.PutParts(ctx, c.src.ID, HarvestPartsQuery, h, st.rows(h), c.partDays(first, h)); err != nil {
			return err
		}
		hours[h] = st
	}
	return nil
}

// harvestHasLines は、解釈率の部品に行の数があるか。
func harvestHasLines(rows []map[string]string) bool {
	for _, r := range rows {
		if num(r[MetricLinesTotal]) > 0 {
			return true
		}
	}
	return false
}

// harvestPeak は、ある時に終わる窓の最大。
type harvestPeak struct {
	n     float64 // 確かな数の最大
	start int     // その窓の始まり (その時の頭からの刻み。前の時間なら負)
	after float64 // その窓のうち、その時に入った数
	upper float64 // 確かでない分を足した最大
}

// harvestSide は、送り元 ip のその時間の確かな数と、確かでない分 (刻みごとの上限と、合計の上限)。
func harvestSide(h *harvestHour, ip string) (n [harvestBuckets]float64, perBucket, total float64) {
	if h == nil {
		return n, 0, 0
	}
	switch h.state {
	case "looked":
		if s, ok := h.ips[ip]; ok {
			return s.n, 0, 0
		}
		return n, h.cut, h.cut // 引いたが、行に居ない
	case "quiet":
		return n, h.bound, h.bound * harvestBuckets
	}
	return n, 0, 0 // 引けなかった・読めなかった時間は、時間の印のほうで出す
}

// harvestPeaks は、時 cur に終わる長さ k の窓の最大。crossing は前の時間から始まる窓だけを、inside はその時に始まる窓だけを数える。
func harvestPeaks(prev, cur *harvestHour, ip string, k int, crossing, inside bool) harvestPeak {
	pn, pb, pt := harvestSide(prev, ip)
	cn, cb, ct := harvestSide(cur, ip)
	out := harvestPeak{n: -1}
	for end := range harvestBuckets {
		start := end - k + 1
		if start < 0 && !crossing || start >= 0 && !inside {
			continue
		}
		var before, after, nb, na float64
		for i := start; i <= end; i++ {
			if i < 0 {
				before += pn[harvestBuckets+i]
				nb++
			} else {
				after += cn[i]
				na++
			}
		}
		if n := before + after; n > out.n {
			out.n, out.start, out.after = n, start, after
		}
		out.upper = max(out.upper, before+after+min(nb*pb, pt)+min(na*cb, ct))
	}
	return out
}

// emitHarvest は日 d の値を出す。窓は始まった日に数えるので、次の日の 0 時台 (24) まで見る。
func (c *Collector) emitHarvest(ctx context.Context, d, to time.Time, hours map[time.Time]*harvestHour, sink collect.RecordSink) error {
	ph := c.checks.PageHarvest
	sig, day := ph.Sig(c.checks.WAFReview.TrustedCIDRs), d.Format(record.DateLayout)
	emit := func(name, key string, v float64) error { return sink.Emit(ctx, c.metric(day, name, key, v)) }
	at := func(h time.Time) *harvestHour {
		if st := hours[h]; st != nil && st.sig == sig {
			return st
		}
		return nil // 読んでいない時間と、別の数え方で決めた時間
	}
	for e := 0; e <= 24; e++ {
		h := d.Add(time.Duration(e) * time.Hour)
		if !h.Before(to) {
			break
		}
		cur, prev := at(h), at(h.Add(-time.Hour))
		if e == 0 {
			prev = nil // 前の日に始まった窓は前の日に数える
		}
		if e < 24 {
			key, state := fmt.Sprintf("%02d|%s", e, sig), float64(HarvestUnread)
			if cur != nil {
				state = harvestStates[cur.state]
			}
			if err := emit(MetricHarvestHour, key, state); err != nil {
				return err
			}
			if cur != nil && cur.state == "looked" {
				if err := emit(MetricHarvestCut, key, cur.cut); err != nil {
					return err
				}
				if err := emit(MetricHarvestBots, key, cur.bots); err != nil {
					return err
				}
			}
		}
		ips := map[string]bool{}
		for _, st := range []*harvestHour{prev, cur} {
			if st != nil {
				for ip := range st.ips {
					ips[ip] = true
				}
			}
		}
		for _, ip := range sortedKeys(ips) {
			p := harvestPeaks(prev, cur, ip, ph.Buckets(), e > 0, e < 24)
			key := fmt.Sprintf("%s|%02d|%s", ip, e, sig)
			if p.upper >= float64(ph.MinCount) && p.upper > p.n {
				if err := emit(MetricHarvestUpper, key, p.upper); err != nil {
					return err
				}
			}
			var here harvestSource
			ok := false
			if cur != nil {
				here, ok = cur.ips[ip]
			}
			if !ok || p.n < ph.Floor() {
				continue // この時に要求が無い窓は、前の時に終わる窓に含まれる
			}
			vals := []struct {
				name string
				v    float64
			}{{MetricHarvestWindow, p.n}, {MetricHarvestAt, float64(h.Add(time.Duration(p.start) * config.HarvestBucket).Unix())}}
			if e == 24 {
				vals = append(vals, struct {
					name string
					v    float64
				}{MetricHarvestAfter, p.after})
			}
			for _, m := range vals {
				if err := emit(m.name, key, m.v); err != nil {
					return err
				}
			}
			if here.ja4 != "" {
				if err := emit(MetricHarvestJA4, key+"|"+here.ja4, here.ja4s); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
