package cwlogs

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// 登録の成功の集中 (signup_burst のパスで数える形。ADR 0098 の 3 節) と、クエリごとの時の部品 (5 節)。
//
// 決定:
//   - クエリ B は (1 分, 送り元) ごとの、登録のパス × メソッド × 成功のステータスの要求の数を返す。滑る窓の最大は Go で取る
//     (固定の枠は境目で集中を割る。30 秒の 4 件も、境目なら 2 件と 2 件になる)
//   - ソースの読み方 (collect: hourly か、日の頭から読み直すか) に依らず、B だけを時の単位で続きから読む。時ごとの結果の行は
//     metric_parts に (source, signup_paths, hour) で置く。同じ時を 2 度読まない (部分の行がある時は読まない)。
//     読む範囲は「窓の始まりを含む日の頭」から「今 − ingest_delay − 余白 を切り捨てた時」まで。部分の行の無い時をすべて読むので、
//     抜けた時 (前の回の失敗) も埋まる。ソースの位置 (ADR 0064) は使わず、進めもしない (engine)
//   - 時 H は [H, H + 1h + request.max_duration) を問い合わせ、余白の中で始まった要求は捨てる (request_lines。設計書 2-4 の扱いを時に下げたもの)。
//     H + 1h + 余白 が「今 − ingest_delay」を過ぎてから読む (余白を今で切らない)
//   - 日の値は、読んだ時のある日とその前の日を、その日の全部の時の部分の行から作り直す (日をまたぐ窓は始まりの日に数える。前の日の最後の窓に、
//     次の日の頭の行が入るので、前の日も作り直す)。送り元は窓の最大が signupStoreMin 以上のものを、日ごとに signupStoreTop まで残す
//   - 行数の上限 (10,000) に当たった時は割らずに WARN と truncated (ADR 0065 の queryHour と同じ。件数の多い組が残る)
//   - 送り元は netip で読める IP だけを数え、正規化した形を key にする (Insights の結果は信用しない入力。ADR 0037)
const (
	// SignupPartsQuery は B の名前 (部分の行のクエリの名前)。
	SignupPartsQuery = "signup_paths"
	// signupHits は B の件数の列。
	signupHits = "signup_hits"
	// signupStoreMin は日の値に残す、窓の最大の下限。signupStoreTop は日ごとに残す送り元の数 (窓の最大の多い順)。
	signupStoreMin = 2
	signupStoreTop = 200
)

// signup_burst の日の値 (From は http_signup)。
const (
	MetricSignupWindowMax = "signup_window_max" // key = 送り元。その日に始まる窓 (window) の中の登録の成功の数の最大
	MetricSignupWindowAt  = "signup_window_at"  // key = 送り元。最大になった窓の始まり (UNIX 秒。同じ最大なら早い方)
	MetricSignupCount     = "signup_count"      // key = 送り元。その日の登録の成功の数 (窓の最大を残した送り元だけ)
	MetricSignupTotal     = "signup_total"      // key なし。その日の登録の成功の数 (全部の送り元)
	MetricSignupHours     = "signup_hours"      // key なし。その日のうち、B の部品を読んだ時の数 (0〜24。15 分の部品が 1 つでもあれば 1)

	// 送り元の束 (IPv4 の /24・IPv6 の /48。ADR 0106 の 4 節)。その日に 2 つ以上の送り元から登録のあった束だけ、窓の最大の多い順に signupStoreTop まで
	MetricSignupPrefixWindowMax = "signup_prefix_window_max" // key = 束。その日に始まる窓の中の、束の登録の成功の数の最大
	MetricSignupPrefixWindowAt  = "signup_prefix_window_at"  // key = 束。最大になった窓の始まり (UNIX 秒。同じ最大なら早い方)
	MetricSignupPrefixWindowIPs = "signup_prefix_window_ips" // key = 束。最大になった窓の中の異なる送り元の数
	MetricSignupPrefixCount     = "signup_prefix_count"      // key = 束。その日の束の登録の成功の数
	MetricSignupPrefixIPs       = "signup_prefix_ips"        // key = <束>|<送り元>。その日の送り元ごとの数 (数の多い順に signupPrefixIPsTop まで)
	MetricSignupPrefixVia       = "signup_prefix_via"        // key = <束>|<方法>。その日の方法ごとの数 (signup の行で数える形だけ。方法の無い登録は数えない)
	// MetricSignupViaHour は key = <方法>|<時 00〜23>。登録の方法ごとの時の数 (signup の行で数える形だけ。担当が作った登録と、方法の無い登録は数えない)
	MetricSignupViaHour = "signup_via_hour"
)

// signupPrefixIPsTop は束ごとに残す送り元の数。
const signupPrefixIPsTop = 20

// SignupPathsQuery は B (登録のパス × メソッド × 成功のステータスの、(1 分, 送り元) ごとの数)。
// 送り元・パス・メソッド・ステータスを取り出さない形式なら誤り (config check が先に止める。ここでも黙って条件を落とさない)。
func SignupPathsQuery(p Profile, sb config.SignupBurst) (MergedQuery, error) {
	for _, f := range []string{"ip", "path", "method", "status"} {
		if !p.Has(f) {
			return MergedQuery{}, fmt.Errorf("signup_burst: the source does not extract %s", f)
		}
	}
	paths := make([]string, len(sb.Paths))
	for i, g := range sb.Paths {
		paths[i] = "path like /" + EndpointPathRegex(p.StripPrefix, g) + "/"
	}
	cond := and("("+strings.Join(paths, " or ")+")", inList("method", quoteAll(sb.Methods)), inList("status", intsToStrings(sb.SuccessStatuses)))
	q := p.head("1m", "t", cond, nil, false, false, false, noPaths) +
		"\n| stats " + p.count() + " as " + signupHits + " by " + p.binBy("1m", "t") + ", ip" +
		"\n| sort " + signupHits + " desc\n| limit " + fmt.Sprint(MaxRows)
	return MergedQuery{Name: SignupPartsQuery, Query: q, Metrics: []string{MetricSignupWindowMax}, Bin: p.binName("t")}, nil
}

// signupCovered はこのソースで、パスとステータスで登録の成功を数える設定か。
func (c *Collector) signupCovered() bool {
	return c.prof.Yields == record.KindHTTPAccess && c.checks.SignupBurst.CountsPaths(c.src.ID)
}

// signupSelected は B を流すか (プロファイルが http_signup を求めたときだけ。collect・init は流さない)。
func (c *Collector) signupSelected() bool {
	return c.selected[record.KindHTTPSignup] && c.signupCovered()
}

// SignupTruncated は直近の Collect で、B が行数の上限に当たった時があったか。
func (c *Collector) SignupTruncated() bool { return c.signupTruncated }

// signupMargin は B の時を読む前に待つ余白 (request_lines の max_duration)。
func (c *Collector) signupMargin() time.Duration {
	if c.prof.req == nil {
		return 0
	}
	return c.prof.req.margin
}

// collectSignup は B の読んでいない時を 1 時間ずつ読んで部分の行に残し、読んだ日 (とその前の日) の日の値を作り直す。
func (c *Collector) collectSignup(ctx context.Context, w collect.Window, sink collect.RecordSink) error {
	c.signupTruncated = false
	if c.Parts == nil {
		return &collect.Error{Code: collect.CodeCollectFailed, Source: c.src.ID, Err: errors.New("signup_burst: no store for the hourly parts")}
	}
	sb := c.checks.SignupBurst
	q, err := BQuery(c.prof, c.src.ID, c.checks)
	if err != nil {
		return &collect.Error{Code: collect.CodeCollectFailed, Source: c.src.ID, Err: err}
	}
	var annotate func(context.Context, time.Time, []map[string]string, bool) error
	if c.deniedCovered() || c.signupPathOKCovered() { // 行の上限に当たった部品の印は、登録の成功の数 (ADR 0148) も使う
		annotate = c.annotateDenied
	}
	first, to, err := c.readPartHours(ctx, w, withIngestLag(q), &c.signupTruncated, annotate)
	if err != nil || first.IsZero() {
		return err
	}
	from := DayStart(first).AddDate(0, 0, -1)
	if c.signupSelected() {
		if err := c.emitSignup(ctx, from, to, sb.WindowDuration(), sink); err != nil {
			return err
		}
	}
	// 部品ごとの登録の成功の数 (ADR 0148)
	if err := c.emitSignupPathOKParts(ctx, from, to, sink); err != nil {
		return err
	}
	if c.deniedSelected() {
		if err := c.emitDenied(ctx, from, to, sink); err != nil {
			return err
		}
		if c.checks.CountsErrors(c.src.ID) {
			if err := c.emitErrors(ctx, from, to, sink); err != nil {
				return err
			}
		}
		return c.clearRedo(ctx, SignupPartsQuery, from, to)
	}
	return nil
}

// readPartHours は、時の部品で続きから読むクエリ q (B・A・client_mix) の、部分の行の無い部品を読んで部分の行に残す。
// 部品の長さはソースの parts (1 時間か 15 分。ADR 0101 の 1 節)。
// first は初めて読んだ部品の始まり (読む部品が無ければゼロ)、to は読み終えた範囲の終わり。
// annotate (nil でなければ) は、読んだ部品の行を部分の行に置く前に書き添える (A の user_last_seen。activity.go)。truncated はその部品が行の上限に当たったか。
//
// 決定 (長さの切り替え。ADR 0101 の 1 節): 1 時間の部品のある時は読み直さない。15 分の部品のある時を 1 時間で読むときは、欠けている 15 分の部品だけを
// 15 分で読んで埋める (同じ時間に 2 つの形を置かない。ストアも拒む)。
func (c *Collector) readPartHours(ctx context.Context, w collect.Window, q MergedQuery, truncated *bool,
	annotate func(ctx context.Context, h time.Time, rows []map[string]string, truncated bool) error) (first, to time.Time, err error) {
	length := c.src.PartLength()
	from := DayStart(w.Start())
	// 決定 (ADR 0147): 前の日に部品が 1 つでもあれば、その日の欠けた時も埋める。ソースだけ失敗した後の run は窓が次の日から始まり、
	// 前の日の終わりの時を読まないまま残すため (hourly は前の日も評価する)。部品の無い日 (読み始める前の日) は読まない
	{
		prev := from.AddDate(0, 0, -1)
		spans, err := c.Parts.PartSpans(ctx, c.src.ID, q.Name, prev, from)
		if err != nil {
			return time.Time{}, time.Time{}, err
		}
		if len(spans) > 0 {
			from = prev
		}
	}
	to = w.To.UTC()
	if lim := c.Now().UTC().Add(-c.src.IngestDelay - c.signupMargin()); to.After(lim) {
		to = lim
	}
	to = to.Truncate(length)
	read := func(start time.Time, l time.Duration, redo string) error {
		partTruncated := false
		rows, err := c.partHour(ctx, q, start, l, &partTruncated)
		if err != nil {
			return err
		}
		*truncated = *truncated || partTruncated
		if annotate != nil {
			if err := annotate(ctx, start, rows, partTruncated); err != nil {
				return err
			}
		}
		if q.fold != nil {
			rows = q.fold(start, rows, partTruncated)
		}
		if stamp := q.stampRow(start, redo); stamp != nil {
			rows = append(rows, stamp)
		}
		if err := c.Parts.PutPart(ctx, c.src.ID, q.Name, start, l, rows, c.partDays(from, start)); err != nil {
			return err
		}
		if first.IsZero() {
			first = start
		}
		return nil
	}
	for h := from; h.Before(to); h = h.Add(time.Hour) {
		spans, err := c.Parts.PartSpans(ctx, c.src.ID, q.Name, h, h.Add(time.Hour))
		if err != nil {
			return time.Time{}, to, err
		}
		have := map[time.Time]bool{}
		hourPart := false
		for _, s := range spans {
			have[s.Start] = true
			hourPart = hourPart || s.Length == time.Hour
			// 印の定義の違う部品は、同じ長さで読み直す (ADR 0155)
			if !partCurrent(q.Def, s.Rows) {
				if _, err := c.rereadPart(q.Name, func() error { return read(s.Start, s.Length, partRedoAny) }); err != nil {
					return time.Time{}, to, err
				}
			}
		}
		if hourPart {
			continue
		}
		if length == time.Hour && len(spans) == 0 {
			if err := read(h, time.Hour, ""); err != nil {
				return time.Time{}, to, err
			}
			continue
		}
		for p := h; p.Before(h.Add(time.Hour)) && p.Before(to); p = p.Add(store.PartQuarter) {
			if have[p] {
				continue
			}
			if err := read(p, store.PartQuarter, ""); err != nil {
				return time.Time{}, to, err
			}
		}
	}
	return first, to, nil
}

// partTimeLayout は部品に足す行の時刻の形 (Insights の結果の時刻と同じ)。
const partTimeLayout = "2006-01-02 15:04:05.000"

// partHour は q を部品 [start, start + length) に流し、その部品の中で始まった要求の行だけを返す。範囲がロググループの外なら行なし。
func (c *Collector) partHour(ctx context.Context, q MergedQuery, start time.Time, length time.Duration, truncated *bool) ([]map[string]string, error) {
	end := start.Add(length)
	rows, err := c.query(ctx, q, start, c.queryEnd(end))
	if errors.Is(err, ErrOutOfRange) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if c.accept(q, start, end, rows) {
		*truncated = true
	}
	out := rows[:0:0]
	for _, r := range rows {
		if t, ok := parseTime(r["t"]); ok && !t.Before(start) && t.Before(end) {
			out = append(out, r)
		}
	}
	c.takeLag(q, start, length, out)
	return out, nil
}

// partDays は部分の行を残す日数 (読んでいる範囲の頭の日より前だけを消す。hourly.go の putHours と同じ考え)。
func (c *Collector) partDays(from, h time.Time) int {
	days := c.PartRetentionDays
	if days == 0 {
		days = DefaultPartRetentionDays
	}
	if n := int(DayStart(h).Sub(from)/(24*time.Hour)) + 2; n > days {
		days = n
	}
	return days
}

// emitSignup は [from, to) の部分の行から、部分の行のある日の値を作る。
func (c *Collector) emitSignup(ctx context.Context, from, to time.Time, window time.Duration, sink collect.RecordSink) error {
	all, _, err := c.Parts.Parts(ctx, c.src.ID, SignupPartsQuery, from, to)
	if err != nil {
		return err
	}
	// 束の拒否の行 (ADR 0112) は登録に数えない
	rows := all[:0:0]
	for _, r := range all {
		if isSignupRow(r) {
			rows = append(rows, r)
		}
	}
	return c.emitSignupDays(ctx, from, to, window, rows, SignupPartsQuery, nil, sink)
}

// emitSignupDays は (1 分, 送り元, 数) の行から、[from, to) のうち部分の行 (クエリ part) のある日の値を作る。
// extra は残した送り元ごとに足す日の値 (signup の行で数える形の、作った ID と経路。activity.go)。
func (c *Collector) emitSignupDays(ctx context.Context, from, to time.Time, window time.Duration, rows []map[string]string, part string,
	extra func(day, ip string) []record.Metric, sink collect.RecordSink) error {
	byDay := signupWindows(rows, window)
	prefixes := signupPrefixWindows(rows, window)
	totals := map[string]float64{}
	viaHours := map[string]map[string]float64{} // 日 → <方法>|<時> → 数
	for _, r := range rows {
		day, ip, n, ok := readSignupRow(r)
		if !ok || !ip.IsValid() {
			continue
		}
		totals[day] += n
		if via, ok := signupVia(r); ok {
			t, _ := parseTime(r["t"])
			if viaHours[day] == nil {
				viaHours[day] = map[string]float64{}
			}
			addFloatKey(viaHours[day], via+"|"+t.UTC().Format("15"), n)
		}
	}
	emit := func(day, name, key string, v float64) error {
		return sink.Emit(ctx, record.Metric{Date: day, Source: c.src.ID, From: record.KindHTTPSignup, Metric: name, Key: key, Value: v})
	}
	for d := DayStart(from); d.Before(to); d = d.AddDate(0, 0, 1) {
		_, hours, err := c.Parts.Parts(ctx, c.src.ID, part, d, d.AddDate(0, 0, 1))
		if err != nil {
			return err
		}
		if hours == 0 {
			continue // 読んでいない日は値を出さない (0 と取り違えない)
		}
		day := d.Format(record.DateLayout)
		if err := emit(day, MetricSignupHours, "", float64(hours)); err != nil {
			return err
		}
		if err := emit(day, MetricSignupTotal, "", totals[day]); err != nil {
			return err
		}
		if err := emitSignupPrefixes(day, prefixes[day], emit); err != nil {
			return err
		}
		if extra != nil { // signup の行で数える形だけ (方法の偏りの材料。ADR 0187)
			spans, err := c.Parts.PartSpans(ctx, c.src.ID, part, d, d.AddDate(0, 0, 1))
			if err != nil {
				return err
			}
			minutes := hourMinutes{}
			for _, p := range spans {
				minutes.add(p)
			}
			if err := minutes.emitDay(d, MinutesSignup, func(name, key string, v float64) error { return emit(day, name, key, v) }); err != nil {
				return err
			}
		}
		for _, k := range sortedKeys(viaHours[day]) {
			if err := emit(day, MetricSignupViaHour, k, viaHours[day][k]); err != nil {
				return err
			}
		}
		for _, ip := range topSignupIPs(byDay[day]) {
			v := byDay[day][ip]
			for _, m := range []struct {
				name string
				v    float64
			}{{MetricSignupWindowMax, v.max}, {MetricSignupWindowAt, float64(v.at.Unix())}, {MetricSignupCount, v.count}} {
				if err := emit(day, m.name, ip, m.v); err != nil {
					return err
				}
			}
			if extra == nil {
				continue
			}
			for _, m := range extra(day, ip) {
				if err := emit(day, m.Metric, m.Key, m.Value); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// topSignupIPs は窓の最大が signupStoreMin 以上の送り元を、最大の多い順 (同じなら IP の順) に signupStoreTop まで返す。
func topSignupIPs(m map[string]signupDay) []string {
	var ips []string
	for ip, v := range m {
		if v.max >= signupStoreMin {
			ips = append(ips, ip)
		}
	}
	sort.Slice(ips, func(i, j int) bool {
		if a, b := m[ips[i]].max, m[ips[j]].max; a != b {
			return a > b
		}
		return ips[i] < ips[j]
	})
	if len(ips) > signupStoreTop {
		ips = ips[:signupStoreTop]
	}
	return ips
}

// signupDay は送り元 1 つの、ある日の値。
type signupDay struct {
	max   float64   // その日に始まる窓の中の数の最大
	at    time.Time // 最大になった窓の始まり (同じ最大なら早い方)
	count float64   // その日の数
}

// readSignupRow は B の結果の 1 行を読む。時刻・数の読めない行、数が 1 未満の行は ok = false。IP は読めなければ (ゾーン付きも) ゼロ値。
// IPv4 に写した IPv6 は IPv4 にする。数は上限で丸める。
func readSignupRow(r map[string]string) (day string, ip netip.Addr, n float64, ok bool) {
	t, ok := parseTime(r["t"])
	if !ok {
		return "", netip.Addr{}, 0, false
	}
	n = math.Min(math.Floor(num(r[signupHits])), maxRequestCount)
	if !(n >= 1) {
		return "", netip.Addr{}, 0, false
	}
	ip, _ = netip.ParseAddr(strings.TrimSpace(r["ip"]))
	if ip.Zone() != "" {
		ip = netip.Addr{} // ゾーン (%eth0 など) はログ由来の任意の文字列なので key にしない
	}
	return t.Truncate(time.Minute).Format(record.DateLayout), ip.Unmap(), n, true
}

// signupWindows は B の行 (1 分, 送り元, 数) から、日 → 送り元 → その日の値を作る。窓は [始まり, 始まり + window) で、
// 始まりは行のある分 (最大はどれかの行の分から始まる窓で取れる)。日をまたぐ窓は始まりの日に数える。
func signupWindows(rows []map[string]string, window time.Duration) map[string]map[string]signupDay {
	type hit struct {
		t time.Time
		n float64
	}
	byIP := map[string]map[time.Time]float64{}
	for _, r := range rows {
		_, ip, n, ok := readSignupRow(r)
		if !ok || !ip.IsValid() {
			continue
		}
		t, _ := parseTime(r["t"])
		t = t.Truncate(time.Minute)
		k := ip.String()
		if byIP[k] == nil {
			byIP[k] = map[time.Time]float64{}
		}
		byIP[k][t] = math.Min(byIP[k][t]+n, maxRequestCount)
	}
	out := map[string]map[string]signupDay{}
	for ip, mins := range byIP {
		hits := make([]hit, 0, len(mins))
		for t, n := range mins {
			hits = append(hits, hit{t, n})
		}
		sort.Slice(hits, func(i, j int) bool { return hits[i].t.Before(hits[j].t) })
		for i, h := range hits {
			// [h.t, h.t + window) に入る行の和 (1 日の分の数は小さいので、窓ごとに足し直す)
			var sum float64
			for j := i; j < len(hits) && hits[j].t.Before(h.t.Add(window)); j++ {
				sum += hits[j].n
			}
			day := h.t.Format(record.DateLayout)
			if out[day] == nil {
				out[day] = map[string]signupDay{}
			}
			v := out[day][ip]
			if sum > v.max {
				v.max, v.at = sum, h.t
			}
			v.count += h.n
			out[day][ip] = v
		}
	}
	return out
}

// signupVia は行の登録の方法 (signup の行で数える形が書き添えた via)。無い・形の違う値は ok = false。
func signupVia(r map[string]string) (string, bool) {
	v := r["via"]
	return v, signupViaRe.MatchString(v)
}

var signupViaRe = regexp.MustCompile("^" + signupViaPattern + "$")

// signupPrefix は送り元の束 (IPv4 の /24・IPv6 の /48)。
func signupPrefix(ip netip.Addr) netip.Prefix {
	bits := 48
	if ip.Is4() {
		bits = 24
	}
	p, _ := ip.Prefix(bits)
	return p
}

// signupPrefixDay は束 1 つの、ある日の値。
type signupPrefixDay struct {
	max   float64   // その日に始まる窓の中の数の最大
	at    time.Time // 最大になった窓の始まり
	ips   int       // 最大になった窓の中の異なる送り元の数
	count float64   // その日の数
	byIP  map[string]float64
	via   map[string]float64
}

// signupPrefixWindows は B (か A の登録) の行から、日 → 束 → その日の値を作る (ADR 0106 の 4 節)。窓の数え方は signupWindows と同じ。
// 決定: その日に 1 つの送り元からしか登録の無い束は入れない (送り元の判定が受け持ち、同じ集中を 2 度報告しない)。
// 最大が同じ窓は、送り元の多い方、それも同じなら早い方。
func signupPrefixWindows(rows []map[string]string, window time.Duration) map[string]map[string]signupPrefixDay {
	byPrefix := map[string][]windowHit{}
	days := map[string]map[string]*signupPrefixDay{}
	for _, r := range rows {
		day, ip, n, ok := readSignupRow(r)
		if !ok || !ip.IsValid() {
			continue
		}
		t, _ := parseTime(r["t"])
		p := signupPrefix(ip).String()
		byPrefix[p] = append(byPrefix[p], windowHit{t.Truncate(time.Minute), ip.String(), n})
		if days[day] == nil {
			days[day] = map[string]*signupPrefixDay{}
		}
		v := days[day][p]
		if v == nil {
			v = &signupPrefixDay{byIP: map[string]float64{}, via: map[string]float64{}}
			days[day][p] = v
		}
		v.count = math.Min(v.count+n, maxRequestCount)
		addFloatKey(v.byIP, ip.String(), n)
		if via, ok := signupVia(r); ok {
			addFloatKey(v.via, via, n)
		}
	}
	for p, hits := range byPrefix {
		for day, w := range maxWindows(hits, window) {
			if v := days[day][p]; v != nil {
				v.max, v.at, v.ips = w.max, w.at, w.ips
			}
		}
	}
	out := map[string]map[string]signupPrefixDay{}
	for day, m := range days {
		for p, v := range m {
			if len(v.byIP) < 2 {
				continue
			}
			if out[day] == nil {
				out[day] = map[string]signupPrefixDay{}
			}
			out[day][p] = *v
		}
	}
	return out
}

// emitSignupPrefixes は日 day の束の日の値を出す (窓の最大が signupStoreMin 以上の束を、最大の多い順に signupStoreTop まで)。
func emitSignupPrefixes(day string, m map[string]signupPrefixDay, emit func(day, name, key string, v float64) error) error {
	var keys []string
	for p, v := range m {
		if v.max >= signupStoreMin {
			keys = append(keys, p)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		if a, b := m[keys[i]].max, m[keys[j]].max; a != b {
			return a > b
		}
		return keys[i] < keys[j]
	})
	if len(keys) > signupStoreTop {
		keys = keys[:signupStoreTop]
	}
	for _, p := range keys {
		v := m[p]
		for _, x := range []struct {
			name string
			v    float64
		}{{MetricSignupPrefixWindowMax, v.max}, {MetricSignupPrefixWindowAt, float64(v.at.Unix())}, {MetricSignupPrefixWindowIPs, float64(v.ips)}, {MetricSignupPrefixCount, v.count}} {
			if err := emit(day, x.name, p, x.v); err != nil {
				return err
			}
		}
		ips := make([]string, 0, len(v.byIP))
		for ip := range v.byIP {
			ips = append(ips, ip)
		}
		sort.Slice(ips, func(i, j int) bool {
			if a, b := v.byIP[ips[i]], v.byIP[ips[j]]; a != b {
				return a > b
			}
			return ips[i] < ips[j]
		})
		if len(ips) > signupPrefixIPsTop {
			ips = ips[:signupPrefixIPsTop]
		}
		for _, ip := range ips {
			if err := emit(day, MetricSignupPrefixIPs, p+"|"+ip, v.byIP[ip]); err != nil {
				return err
			}
		}
		for _, via := range sortedKeys(v.via) {
			if err := emit(day, MetricSignupPrefixVia, p+"|"+via, v.via[via]); err != nil {
				return err
			}
		}
	}
	return nil
}
