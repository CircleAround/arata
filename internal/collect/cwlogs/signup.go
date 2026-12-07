package cwlogs

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/codes"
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
)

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
	q, err := SignupPathsQuery(c.prof, sb)
	if err != nil {
		return &collect.Error{Code: collect.CodeCollectFailed, Source: c.src.ID, Err: err}
	}
	first, to, err := c.readPartHours(ctx, w, q, &c.signupTruncated, nil)
	if err != nil || first.IsZero() {
		return err
	}
	return c.emitSignup(ctx, DayStart(first).AddDate(0, 0, -1), to, sb.WindowDuration(), sink)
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
	to = w.To.UTC()
	if lim := c.Now().UTC().Add(-c.src.IngestDelay - c.signupMargin()); to.After(lim) {
		to = lim
	}
	to = to.Truncate(length)
	read := func(start time.Time, l time.Duration) error {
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
		}
		if hourPart {
			continue
		}
		if length == time.Hour && len(spans) == 0 {
			if err := read(h, time.Hour); err != nil {
				return time.Time{}, to, err
			}
			continue
		}
		for p := h; p.Before(h.Add(time.Hour)) && p.Before(to); p = p.Add(store.PartQuarter) {
			if have[p] {
				continue
			}
			if err := read(p, store.PartQuarter); err != nil {
				return time.Time{}, to, err
			}
		}
	}
	return first, to, nil
}

// partHour は q を部品 [start, start + length) に流し、その部品の中で始まった要求の行だけを返す。範囲がロググループの外なら行なし。
func (c *Collector) partHour(ctx context.Context, q MergedQuery, start time.Time, length time.Duration, truncated *bool) ([]map[string]string, error) {
	end := start.Add(length)
	rows, err := c.Query(ctx, q.Query, start, c.queryEnd(end))
	if errors.Is(err, ErrOutOfRange) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(rows) >= MaxRows {
		*truncated = true
		c.Logger.Warn("aggregate truncated at row limit; counts are lower bounds", "code", codes.AggregateTruncated, "source", c.src.ID, "query", q.Name,
			"metrics", strings.Join(q.Metrics, ","), "limit", MaxRows, "hour", start.Format(time.RFC3339))
	}
	out := rows[:0:0]
	for _, r := range rows {
		if t, ok := parseTime(r["t"]); ok && !t.Before(start) && t.Before(end) {
			out = append(out, r)
		}
	}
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
	rows, _, err := c.Parts.Parts(ctx, c.src.ID, SignupPartsQuery, from, to)
	if err != nil {
		return err
	}
	return c.emitSignupDays(ctx, from, to, window, rows, SignupPartsQuery, nil, sink)
}

// emitSignupDays は (1 分, 送り元, 数) の行から、[from, to) のうち部分の行 (クエリ part) のある日の値を作る。
// extra は残した送り元ごとに足す日の値 (signup の行で数える形の、作った ID と経路。activity.go)。
func (c *Collector) emitSignupDays(ctx context.Context, from, to time.Time, window time.Duration, rows []map[string]string, part string,
	extra func(day, ip string) []record.Metric, sink collect.RecordSink) error {
	byDay := signupWindows(rows, window)
	totals := map[string]float64{}
	for _, r := range rows {
		if day, ip, n, ok := readSignupRow(r); ok && ip.IsValid() {
			totals[day] += n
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
