package cwlogs

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// 入口の束ごとの拒否 (endpoint_denied_spike の材料。ADR 0112 の 2 節・5 節)。クエリ B (signup_paths) に束の拒否の行を足して、
// 同じ時の部品で続きから読む (読み取り量を増やさない)。
//
// 決定:
//   - 束を書いていないソースの B は今までの形のまま (登録の部品の行と日の値を変えない)
//   - 束の拒否の行は (1 分, 送り元, ステータス, [メソッド], 束の印) ごと。束の印は束のパスの glob のどれかに当たったら "/" を捕獲する parse で付け、
//     どの束に入れるかは Go で決める (設定の順で最初に当たった束。メソッドを書いた束はメソッドも合うこと。二重に数えない)
//   - 同じパスの一覧の束 (メソッドだけ違うなど) は印を 1 つにする (同じ正規表現の parse を 2 度当てる文は Insights が断る。shareMarks と同じ理由)
//   - 登録と束の両方を数えるソースでは、登録の成功の行の印 s_mark を付け、s_mark × 10^9 + 件数 の 1 つのキーで並べる (上限に当たったとき
//     落ちるのは束の拒否の行。signup_burst の材料を守る。A の a_mark と同じ考え)。登録の行は s_mark > 0 で見分ける
//     (印の無い部品の行は、束を足す前の形の登録の行)。2 つのキーの sort は Insights が受けたが、行の無い sandbox で順を確かめられなかったので使わない
//   - alb_access はターゲットのステータス (app_status) で数える (ADR 0112 の 3 節。"-" はターゲットに届いていない)
//   - 送り元は netip の正規の形で数える。allowlist の source_ips は数えず、shared_sources は 1 つの送り元として数える (DeniedSource。
//     日の値に IP を残さないので、収集の側で当てる。client_mismatch の ClientAllowed と同じ形)
//   - 日の値・窓の値に IP を残さない (数だけ)。窓は 60 分で、部品の長さの格子の上を滑らせる (ADR 0101 の 2 節)。正時の窓がその時の値
//   - 時の値は metrics_hourly でなく、日の値の key に始まりの時刻を入れて残す (<束>|<HH:MM>。signup_via_hour・client_mix_hour と同じ形。
//     チェックが読む Metrics は時の行を日に足すので、時ごとの値を読めない)
const (
	// deniedWindow は束の値を数える窓の長さ (ADR 0112 の 4 節)。
	deniedWindow = time.Hour
	// deniedMarkPrefix は束の印の名前の頭 (ed0, ed1, …)。signupMark は登録の成功の印の集計の列。
	deniedMarkPrefix = "ed"
	signupMark       = "s_mark"
	signupRank       = "rk"
	// deniedTrunc は行の上限に当たった部品の行に書き添える印。
	deniedTrunc = "b_trunc"
)

// endpoint_denied_spike の日の値 (From は http_denied)。key の <束> は設定の束の名前、<HH:MM> は窓の始まり (UTC)。
const (
	MetricDeniedHours           = "endpoint_denied_hours"             // key なし。その日のうち、B の部品を読んだ時の数
	MetricDeniedDay             = "endpoint_denied_day"               // key = <束>。その日の件数
	MetricDeniedSourcesDay      = "endpoint_denied_sources_day"       // key = <束>。その日の異なる送り元の数
	MetricDeniedStatus          = "endpoint_denied_status"            // key = <束>|<ステータス>。ステータスごとの件数
	MetricDeniedWindow          = "endpoint_denied_window"            // key = <束>|<HH:MM>。その時刻から 60 分の件数 (0 の窓は出さない)
	MetricDeniedWindowSources   = "endpoint_denied_window_sources"    // key = <束>|<HH:MM>。その窓の異なる送り元の数
	MetricDeniedWindowPerSource = "endpoint_denied_window_per_source" // key = <束>|<HH:MM>。その窓で 1 つの送り元からの最大の件数
	MetricDeniedWindowMax       = "endpoint_denied_window_max"        // key = <束>。その日に始まる窓の最大の件数
	MetricDeniedWindowAt        = "endpoint_denied_window_at"         // key = <束>。最大になった窓の始まり (UNIX 秒。同じ最大なら早い方)
	MetricDeniedTruncated       = "endpoint_denied_truncated"         // key なし。その日の、行の上限に当たった部品の数 (件数と送り元の数は少なめ)
)

// deniedGroup は束 1 つと、その部分ごとの印の名前。
type deniedGroup struct {
	name  string
	parts []deniedPart
}

// deniedPart は束の部分 1 つ (メソッドの組と、パスの一覧の印。ADR 0153 の 5 節)。
type deniedPart struct {
	methods []string
	mark    string
}

// deniedGroupsOf は束ごとの印を決める。同じパスの一覧の束は印を共有する。marks は parse を当てる印 (パスの一覧ごとに 1 つ)。
func deniedGroupsOf(d config.EndpointDeniedSpike) []deniedGroup {
	gs, _ := deniedMarks(d, "")
	return gs
}

func deniedMarks(d config.EndpointDeniedSpike, prefix string) ([]deniedGroup, []mark) {
	var gs []deniedGroup
	var marks []mark
	byPaths := map[string]string{}
	for _, g := range d.Groups {
		dg := deniedGroup{name: g.Name}
		for _, part := range g.PathParts() {
			k := strings.Join(part.Paths, "\n")
			if part.AnyExtension {
				k += "\n\next"
			}
			name, ok := byPaths[k]
			if !ok {
				name = deniedMarkPrefix + strconv.Itoa(len(marks))
				byPaths[k] = name
				paths, ext := part.Paths, part.AnyExtension
				marks = append(marks, mark{name, func(n string) string { return flagRegexAnyExt(n, prefix, paths, ext) }})
			}
			dg.parts = append(dg.parts, deniedPart{methods: part.Methods, mark: name})
		}
		gs = append(gs, dg)
	}
	return gs, marks
}

// deniedDef は束の印の定義 (印の番号ごとのパスの一覧と、束の部分のメソッド)。束の名前は入れない (名前だけの変更では読み直さない)。
func deniedDef(prefix string, d config.EndpointDeniedSpike) string {
	parts := []string{"denied", prefix, strconv.FormatBool(d.UsesMethods())}
	for i, dg := range deniedGroupsOf(d) {
		for j, pt := range d.Groups[i].PathParts() {
			parts = append(parts, dg.parts[j].mark, strings.Join(pt.Paths, "\n"), strconv.FormatBool(pt.AnyExtension), strings.Join(pt.Methods, ","))
		}
	}
	return defOf(parts)
}

// deniedStatusField はステータスの列 (alb_access はターゲットのステータス)。
func deniedStatusField(p Profile) string {
	if p.Has("app_status") {
		return "app_status"
	}
	return "status"
}

// BQuery はソース srcID のクエリ B。登録の成功 (signup_burst.path_sources) と束の拒否 (endpoint_denied_spike.sources) の、書いたほうの行を数える。
// 束を書いていなければ SignupPathsQuery と同じ文。
func BQuery(p Profile, srcID string, checks config.Checks) (MergedQuery, error) {
	sb, ed := checks.SignupBurst, checks.EndpointDeniedSpike
	signup := p.Yields == record.KindHTTPAccess && sb.CountsPaths(srcID)
	denied := p.Yields == record.KindHTTPAccess && ed.Covers(srcID)
	if !denied {
		return SignupPathsQuery(p, sb)
	}
	for _, f := range []string{"ip", "path", "method", "status"} {
		if !p.Has(f) {
			return MergedQuery{}, fmt.Errorf("endpoint_denied_spike: the source does not extract %s", f)
		}
	}
	statusField := deniedStatusField(p)
	gs, marks := deniedMarks(ed, p.StripPrefix)
	var conds []string
	for _, g := range ed.Groups {
		// 部分ごとの条件の or (部分が 1 つの束は、前と同じ文)
		for _, part := range g.PathParts() {
			paths := make([]string, len(part.Paths))
			for i, glob := range part.Paths {
				paths[i] = "path like /" + partPathRegex(p.StripPrefix, glob, part.AnyExtension) + "/"
			}
			conds = append(conds, "("+and("("+strings.Join(paths, " or ")+")", inList("method", quoteAll(part.Methods)))+")")
		}
	}
	es := checks.EndpointErrorSpike
	countErrors := checks.CountsErrors(srcID)
	own := countErrors && ownErrors(p, es)
	statusCond := inList(statusField, intsToStrings(ed.Statuses))
	if countErrors {
		statusCond = errorStatusCond(p, ed, es)
	}
	cond := and(statusCond, "("+strings.Join(conds, " or ")+")")
	var signupLine string
	if signup {
		paths := make([]string, len(sb.Paths))
		alts := make([]string, len(sb.Paths))
		for i, g := range sb.Paths {
			re := EndpointPathRegex(p.StripPrefix, g)
			paths[i] = "path like /" + re + "/"
			alts[i] = strings.TrimPrefix(re, "^")
		}
		signupCond := and("("+strings.Join(paths, " or ")+")", inList("method", quoteAll(sb.Methods)), inList("status", intsToStrings(sb.SuccessStatuses)))
		cond = "(" + signupCond + ") or (" + cond + ")"
		// 登録の成功の印: メソッド・ステータス・パスを 1 つの列にして、登録の条件と同じ意味の正規表現で捕獲する
		signupLine = "\n| fields concat(coalesce(method, \"\"), \" \", coalesce(status, \"\"), \" \", coalesce(path, \"\")) as s_line" +
			"\n| parse s_line /^(?<s_m>(?:" + regexAlternation(sb.Methods) + ") (?:" + regexAlternation(intsToStrings(sb.SuccessStatuses)) + ") )" +
			nameGroups("s_m", "(?:"+strings.Join(alts, "|")+")") + "/"
	}
	group := []string{"ip", statusField}
	if own {
		group = append(group, "status")
	}
	if ed.UsesMethods() {
		group = append(group, "method")
	}
	seen := map[string]bool{}
	for _, g := range gs {
		for _, pt := range g.parts {
			if !seen[pt.mark] {
				seen[pt.mark] = true
				group = append(group, pt.mark)
			}
		}
	}
	var b strings.Builder
	b.WriteString(p.head("1m", "t", cond, marks, false, false, false, noPaths))
	b.WriteString(signupLine)
	if countErrors {
		b.WriteString("\n| parse " + statusField + " /^(?<d_m>4)/")
	}
	aggs := p.count() + " as " + signupHits
	if signup {
		aggs += ", count(s_m) as " + signupMark
	}
	if countErrors {
		aggs += ", count(d_m) as " + deniedRowMark
	}
	b.WriteString("\n| stats " + aggs + " by " + p.binBy("1m", "t") + ", " + strings.Join(group, ", "))
	switch {
	case countErrors:
		b.WriteString("\n| fields " + errorRank(signup) + " as " + signupRank + "\n| sort " + signupRank + " desc")
	case signup:
		b.WriteString("\n| fields coalesce(" + signupMark + ", 0) * 1000000000 + " + signupHits + " as " + signupRank + "\n| sort " + signupRank + " desc")
	default:
		b.WriteString("\n| sort " + signupHits + " desc")
	}
	b.WriteString("\n| limit " + strconv.Itoa(MaxRows))
	q := MergedQuery{Name: SignupPartsQuery, Query: b.String(), Metrics: []string{MetricSignupWindowMax, MetricDeniedDay}, Bin: p.binName("t"), Def: deniedDef(p.StripPrefix, ed)}
	if countErrors {
		q.Metrics = append(q.Metrics, MetricErrorDay)
		q.Stamp = map[string]string{errorReadMark: strings.Join(intsToStrings(countedErrors(p, es)), ",")}
	}
	return q, nil
}

// regexAlternation は文字どおりの値の選択 (a|b)。
func regexAlternation(l []string) string {
	out := make([]string, len(l))
	for i, s := range l {
		out[i] = regexLiteral(s)
	}
	return strings.Join(out, "|")
}

// deniedCovered はこのソースで束の拒否を数える設定か。
func (c *Collector) deniedCovered() bool {
	return c.prof.Yields == record.KindHTTPAccess && c.checks.EndpointDeniedSpike.Covers(c.src.ID)
}

// deniedSelected は束の拒否の日の値を出すか (プロファイルが http_denied を求めたときだけ)。
func (c *Collector) deniedSelected() bool {
	return c.selected[record.KindHTTPDenied] && c.deniedCovered()
}

// annotateDenied は、行の上限に当たった部品の行に印を書き添える (部分の行に置く前)。
// 5xx の行は並びの最後 (errors.go) なので、5xx の行が 1 つでも残っていれば、落ちたのは 5xx の行だけ (拒否の印は付けない)。
func (c *Collector) annotateDenied(_ context.Context, _ time.Time, rows []map[string]string, truncated bool) error {
	if !truncated {
		return nil
	}
	countErrors, onlyErrors := c.checks.CountsErrors(c.src.ID), false
	if countErrors {
		statusOf := errorStatusOf(c.prof, c.checks.EndpointErrorSpike)
		for _, r := range rows {
			if _, ok := statusOf(r); ok {
				onlyErrors = true
				break
			}
		}
	}
	for _, r := range rows {
		if countErrors {
			r[errorTrunc] = "1"
		}
		if !onlyErrors {
			r[deniedTrunc] = "1"
		}
	}
	return nil
}

// isSignupRow は B の行が登録の成功の行か。s_mark が 1 以上なら登録。s_mark の無い行は、束の印も無ければ束を足す前の形の登録の行で、
// 束の印があれば束の拒否の行 (印の無い組の count(s_m) は "0" でなく列なしで返る。2026-12-10 に確かめた)。
func isSignupRow(r map[string]string) bool {
	if isStampRow(r) {
		return false // 部品の印の行 (要求の行ではない)
	}
	if v, ok := r[signupMark]; ok {
		return num(v) > 0
	}
	for k := range r {
		if isDeniedMark(k) {
			return false
		}
	}
	return true
}

// isDeniedMark は列の名前が束の印 (ed<数>) か。
func isDeniedMark(k string) bool {
	if !strings.HasPrefix(k, deniedMarkPrefix) || len(k) == len(deniedMarkPrefix) {
		return false
	}
	_, err := strconv.Atoi(k[len(deniedMarkPrefix):])
	return err == nil
}

// deniedHit は束の拒否の 1 行。
type deniedHit struct {
	t      time.Time // 分の頭
	group  string
	source string // 送り元 (netip の正規の形か、shared_sources の範囲)
	status string
	n      float64
}

// readDeniedRows は B の行から束の拒否の行を読む。Insights の結果は信用しない入力: 時刻・数・送り元の読めない行、数えるステータスでない行、
// どの束にも入らない行、登録の成功の行は捨てる。sourceKey (nil なら IP そのもの) が ok = false を返す送り元は数えない。
func readDeniedRows(rows []map[string]string, groups []deniedGroup, statusField string, statuses []int, sourceKey func(ip string, at time.Time) (string, bool)) []deniedHit {
	return readGroupRows(rows, groups, func(r map[string]string) (int, bool) {
		code, err := strconv.Atoi(strings.TrimSpace(r[statusField]))
		return code, err == nil && containsInt(statuses, code)
	}, sourceKey)
}

// readGroupRows は束の行 (拒否か 5xx) を読む。statusOf は数えるステータスを返す (数えない行は ok = false)。
func readGroupRows(rows []map[string]string, groups []deniedGroup, statusOf func(map[string]string) (int, bool), sourceKey func(ip string, at time.Time) (string, bool)) []deniedHit {
	var out []deniedHit
	for _, r := range rows {
		if v, ok := r[signupMark]; ok && num(v) > 0 {
			continue
		}
		t, ok := parseTime(r["t"])
		if !ok {
			continue
		}
		n := math.Min(math.Floor(num(r[signupHits])), maxRequestCount)
		if !(n >= 1) {
			continue
		}
		code, ok := statusOf(r)
		if !ok {
			continue
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(r["ip"]))
		if err != nil || ip.Zone() != "" {
			continue
		}
		src := ip.Unmap().String()
		if sourceKey != nil {
			k, ok := sourceKey(src, t)
			if !ok {
				continue
			}
			src = k
		}
		g, ok := deniedGroupOf(r, groups)
		if !ok {
			continue
		}
		out = append(out, deniedHit{t: t.Truncate(time.Minute), group: g, source: src, status: strconv.Itoa(code), n: n})
	}
	return out
}

func containsInt(l []int, v int) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

// deniedGroupOf は行の入る束 (設定の順で最初に、どれかの部分の印が付き、その部分のメソッドも合う束)。
func deniedGroupOf(r map[string]string, groups []deniedGroup) (string, bool) {
	for _, g := range groups {
		for _, pt := range g.parts {
			if r[pt.mark] == "" {
				continue
			}
			if len(pt.methods) > 0 && !containsStr(pt.methods, r["method"]) {
				continue
			}
			return g.name, true
		}
	}
	return "", false
}

// deniedWin は束 1 つの窓 1 つの値。
type deniedWin struct {
	count     float64
	sources   int
	perSource float64
	status    map[string]float64 // ステータスごとの件数
}

// deniedDayVal は束 1 つの、ある日の値。
type deniedDayVal struct {
	count   float64
	sources map[string]bool
	status  map[string]float64
	windows map[string]deniedWin // <HH:MM> → 窓の値
}

// deniedDays は束の拒否の行から、日 → 束 → その日の値を作る。窓は 60 分で、始まりは grid (部品の長さ) の格子。日をまたぐ窓は始まりの日に数える。
func deniedDays(hits []deniedHit, grid time.Duration) map[string]map[string]*deniedDayVal {
	out := map[string]map[string]*deniedDayVal{}
	get := func(day, g string) *deniedDayVal {
		if out[day] == nil {
			out[day] = map[string]*deniedDayVal{}
		}
		v := out[day][g]
		if v == nil {
			v = &deniedDayVal{sources: map[string]bool{}, status: map[string]float64{}, windows: map[string]deniedWin{}}
			out[day][g] = v
		}
		return v
	}
	type winKey struct {
		group string
		start time.Time
	}
	type winAcc struct {
		count    float64
		bySrc    map[string]float64
		byStatus map[string]float64
	}
	wins := map[winKey]*winAcc{}
	for _, h := range hits {
		v := get(h.t.Format(record.DateLayout), h.group)
		v.count = math.Min(v.count+h.n, maxRequestCount)
		v.sources[h.source] = true
		v.status[h.status] = math.Min(v.status[h.status]+h.n, maxRequestCount)
		for s := h.t.Truncate(grid); s.After(h.t.Add(-deniedWindow)); s = s.Add(-grid) {
			k := winKey{h.group, s}
			w := wins[k]
			if w == nil {
				w = &winAcc{bySrc: map[string]float64{}, byStatus: map[string]float64{}}
				wins[k] = w
			}
			w.count = math.Min(w.count+h.n, maxRequestCount)
			w.bySrc[h.source] = math.Min(w.bySrc[h.source]+h.n, maxRequestCount)
			w.byStatus[h.status] = math.Min(w.byStatus[h.status]+h.n, maxRequestCount)
		}
	}
	for k, w := range wins {
		var per float64
		for _, n := range w.bySrc {
			per = math.Max(per, n)
		}
		v := get(k.start.Format(record.DateLayout), k.group)
		v.windows[k.start.Format("15:04")] = deniedWin{count: w.count, sources: len(w.bySrc), perSource: per, status: w.byStatus}
	}
	// 窓だけがある束 (前の日の終わりから始まる窓が、次の日の行だけを数えることは無いが、念のため件数 0 の束を残さない)
	for day, m := range out {
		for g, v := range m {
			if v.count == 0 && len(v.windows) == 0 {
				delete(m, g)
			}
		}
		if len(m) == 0 {
			delete(out, day)
		}
	}
	return out
}

// groupMetrics は束の値 1 そろい (拒否か 5xx) の日の値の名前。windowStatus は空なら出さない。
type groupMetrics struct {
	truncated, day, sourcesDay, status, window, windowSources, windowPerSource, windowStatus, windowMax, windowAt string
}

var deniedMetrics = groupMetrics{truncated: MetricDeniedTruncated, day: MetricDeniedDay, sourcesDay: MetricDeniedSourcesDay, status: MetricDeniedStatus,
	window: MetricDeniedWindow, windowSources: MetricDeniedWindowSources, windowPerSource: MetricDeniedWindowPerSource, windowMax: MetricDeniedWindowMax, windowAt: MetricDeniedWindowAt}

// emitDenied は [from, to) の部分の行から、部分の行のある日の束の拒否の値を作る。
func (c *Collector) emitDenied(ctx context.Context, from, to time.Time, sink collect.RecordSink) error {
	ed := c.checks.EndpointDeniedSpike
	return c.emitGroups(ctx, from, to, deniedMetrics, ed.Statuses, deniedTrunc, func(rows []map[string]string) []deniedHit {
		return readDeniedRows(rows, deniedGroupsOf(ed), deniedStatusField(c.prof), ed.Statuses, c.DeniedSource)
	}, func(emit emitFunc, day string, _ []map[string]string, hours int) error {
		return emit(day, MetricDeniedHours, "", float64(hours))
	}, sink)
}

type emitFunc func(day, name, key string, v float64) error

// emitGroups は [from, to) の部分の行から、部分の行のある日の束の値を作る。trunc は行の上限に当たった部品の印の列、
// readHours はその日の読んだ時の数を出す (rows はその日の部分の行、hours は部品のある時の数)。
func (c *Collector) emitGroups(ctx context.Context, from, to time.Time, names groupMetrics, statuses []int, trunc string, read func([]map[string]string) []deniedHit,
	readHours func(emit emitFunc, day string, rows []map[string]string, hours int) error, sink collect.RecordSink) error {
	def := deniedDef(c.prof.StripPrefix, c.checks.EndpointDeniedSpike)
	spans, err := c.Parts.PartSpans(ctx, c.src.ID, SignupPartsQuery, from, to)
	if err != nil {
		return err
	}
	// 今の定義で読んだ部品だけを数える (ADR 0155)
	rows, _ := currentParts(def, spans)
	redo := redoDays(spans)
	out := newSeenSink(sink)
	grid := c.src.PartLength()
	days := deniedDays(read(rows), grid)
	truncated := map[string]map[time.Time]bool{}
	for _, r := range rows {
		if r[trunc] == "" {
			continue
		}
		if t, ok := parseTime(r["t"]); ok {
			day := t.Format(record.DateLayout)
			if truncated[day] == nil {
				truncated[day] = map[time.Time]bool{}
			}
			truncated[day][t.Truncate(grid)] = true
		}
	}
	emit := func(day, name, key string, v float64) error {
		return out.Emit(ctx, record.Metric{Date: day, Source: c.src.ID, From: record.KindHTTPDenied, Metric: name, Key: key, Value: v})
	}
	for d := DayStart(from); d.Before(to); d = d.AddDate(0, 0, 1) {
		next := d.AddDate(0, 0, 1)
		dayRows, hours := currentParts(def, spansIn(spans, d, next))
		if hours == 0 {
			continue // 読んでいない日・前の定義の部品だけの日は値を出さない (0 と取り違えない。前の値を残す)
		}
		day := d.Format(record.DateLayout)
		if err := readHours(emit, day, dayRows, hours); err != nil {
			return err
		}
		if err := emit(day, names.truncated, "", float64(len(truncated[day]))); err != nil {
			return err
		}
		for _, g := range c.checks.EndpointDeniedSpike.Groups {
			v := days[day][g.Name]
			if v == nil {
				continue
			}
			if v.count > 0 {
				if err := emit(day, names.day, g.Name, v.count); err != nil {
					return err
				}
				if err := emit(day, names.sourcesDay, g.Name, float64(len(v.sources))); err != nil {
					return err
				}
			}
			for _, st := range sortedKeys(v.status) {
				if err := emit(day, names.status, g.Name+"|"+st, v.status[st]); err != nil {
					return err
				}
			}
			starts := make([]string, 0, len(v.windows))
			for hm := range v.windows {
				starts = append(starts, hm)
			}
			sort.Strings(starts)
			var maxN float64
			var maxAt string
			for _, hm := range starts {
				w := v.windows[hm]
				for _, m := range []struct {
					name string
					v    float64
				}{{names.window, w.count}, {names.windowSources, float64(w.sources)}, {names.windowPerSource, w.perSource}} {
					if err := emit(day, m.name, g.Name+"|"+hm, m.v); err != nil {
						return err
					}
				}
				if names.windowStatus != "" {
					for _, st := range sortedKeys(w.status) {
						if err := emit(day, names.windowStatus, g.Name+"|"+hm+"|"+st, w.status[st]); err != nil {
							return err
						}
					}
				}
				if w.count > maxN {
					maxN, maxAt = w.count, hm
				}
			}
			if maxN > 0 {
				at, _ := time.Parse(record.DateLayout+" 15:04", day+" "+maxAt)
				if err := emit(day, names.windowMax, g.Name, maxN); err != nil {
					return err
				}
				if err := emit(day, names.windowAt, g.Name, float64(at.Unix())); err != nil {
					return err
				}
			}
		}
		// 日の終わりをまたぐ窓は次の日の部品も数えるので、次の日を読み直したときも消す
		if len(redo[day]) > 0 || len(redo[next.Format(record.DateLayout)]) > 0 {
			if err := c.zeroGroups(ctx, day, names, statuses, grid, out); err != nil {
				return err
			}
		}
	}
	return nil
}

// zeroGroups は、読み直した日の、値の無い束と窓に 0 を書く (前の印の番号のまま数えた値を残さない。ADR 0155)。
func (c *Collector) zeroGroups(ctx context.Context, day string, names groupMetrics, statuses []int, grid time.Duration, out *seenSink) error {
	zero := func(name, key string) error {
		return out.zero(ctx, record.Metric{Date: day, Source: c.src.ID, From: record.KindHTTPDenied, Metric: name, Key: key})
	}
	sts := intsToStrings(statuses)
	for _, g := range c.checks.EndpointDeniedSpike.Groups {
		for _, name := range []string{names.day, names.sourcesDay, names.windowMax, names.windowAt} {
			if err := zero(name, g.Name); err != nil {
				return err
			}
		}
		for _, st := range sts {
			if err := zero(names.status, g.Name+"|"+st); err != nil {
				return err
			}
		}
		for _, hm := range clockGrid(grid) {
			for _, name := range []string{names.window, names.windowSources, names.windowPerSource} {
				if err := zero(name, g.Name+"|"+hm); err != nil {
					return err
				}
			}
			if names.windowStatus == "" {
				continue
			}
			for _, st := range sts {
				if err := zero(names.windowStatus, g.Name+"|"+hm+"|"+st); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
