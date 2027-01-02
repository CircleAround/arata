package checks

import (
	"context"
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/report/schema"
	"github.com/CircleAround/arata/internal/store"
)

// SourceHourGap は、読んだ部品ごとの数を、ふだんの同じ時刻の数と比べ、欠けた時を報告する (ADR 0162)。
// ログの一部が欠けた時間の「0 件」を、無事と読み違えないためのチェック。判定は止めず、欠けた部品を報告の coverage.hours_suspect に出す。
//
// 決定 (ADR 0162):
//   - ログを引かない (Needs は空)。材料は、ほかのチェックや取得の回が読んだ部品から作った日の値 (cwlogs の hourgap.go) だけ
//   - 判定の単位は部品 (1 時間か 15 分)。平常は、同じ時刻・同じ長さの部品の、直近 baseline_days 日の中央値と、同じ曜日 weekday_weeks 週の中央値の小さいほう
//   - 欠けた部品: 数 ≤ drop_ratio × 平常。止まった部品: 数 ≤ stop_ratio × 平常。読んでいない・切れた・平常が貯まっていない・平常が少ない部品は「分からない」
//   - 欠け = 欠けた部品の一続き。間の「分からない」が 12 時間を超えるか、判定できて欠けていない部品が来たら切る。Key は <ソース>|<欠けの始まり>
//   - 指摘にするのは、欠けた部品が合わせて 60 分以上の欠けだけ。止まった部品が合わせて 60 分以上か、ほかのソースが同じ時刻に欠けていなかった
//     欠けた部品が合わせて high_after 以上で high。それ以外は medium
//   - 欠けは毎回、始まりから作り直す (部品の数は読んだ後に変わらない)。証拠は欠けた時の集合で、伸びた欠けは知らせずに data を置き換える
type SourceHourGap struct {
	Config config.SourceHourGap
}

const sourceHourGapName = "source_hour_gap"

// 数える物 (data と coverage の basis)。
const (
	gapBasisLines        = "lines"         // ログの行の数
	gapBasisUserRequests = "user_requests" // 利用者の番号のある要求の数
)

// gapReasonTruncated は、行の上限で切れたために判定しなかった部品の理由 (coverage.hours_unjudged)。
const gapReasonTruncated = "truncated"

// gapMaxDataParts は data の by_part に残す部品の数 (新しい側から)。gapMaxCount は数の上限 (ストアの値は信用しない)。
const (
	gapMaxDataParts = 96
	gapMaxCount     = 1e15
)

func (SourceHourGap) Name() string     { return sourceHourGapName }
func (SourceHourGap) Cadence() Cadence { return Hourly }
func (SourceHourGap) Mode() Mode       { return ModeEvent }

// Needs は無い。決定 (ADR 0162): このチェックは収集させず、読まれた部品の数だけを比べる (Insights の読み取りも、AWS の API も増やさない)。
func (SourceHourGap) Needs() []record.Kind { return nil }

// Disabled は sources が空 (既定) のときの理由 (ADR 0014)。
func (c SourceHourGap) Disabled() string {
	if len(c.Config.Sources) == 0 {
		return disabledSources(c.Name())
	}
	return ""
}

func (c SourceHourGap) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	obs, _, _, _, err := c.EvaluateWithHours(ctx, q, w, al)
	return obs, err
}

// EvaluateWithNotes は Evaluate と同じ観測に、coverage.notes の注記を添えて返す (Noter)。
func (c SourceHourGap) EvaluateWithNotes(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []string, error) {
	obs, notes, _, _, err := c.EvaluateWithHours(ctx, q, w, al)
	return obs, notes, err
}

// HourCoverer は、欠けた部品 (coverage.hours_suspect) と、切れたために判定しなかった部品 (coverage.hours_unjudged) も返すチェックが満たす (ADR 0162)。
// engine は EvaluateWithNotes の代わりに呼び、重大度の下限に関係なく報告に出す。
type HourCoverer interface {
	EvaluateWithHours(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []string, []schema.HourSuspect, []schema.HourUnjudged, error)
}

// gapPart は部品 1 つの数。
type gapPart struct {
	count     float64
	minutes   int
	truncated bool
}

// gapSeries は 1 つのソースの部品 (始まりの時刻 → 数)。
type gapSeries struct {
	basis string
	parts map[time.Time]gapPart
}

// gapInput はソース → 部品。
type gapInput map[string]*gapSeries

// gapState は部品 1 つの判定。
type gapState int

const (
	gapUnread gapState = iota
	gapTruncated
	gapWaiting // 平常の点が足りない
	gapLow     // 平常が少ない
	gapOK
	gapSuspect
	gapStopped
)

// gapJudged は判定した部品 1 つ。
type gapJudged struct {
	start   time.Time
	minutes int
	state   gapState
	count   float64
	base    float64
	points  int // 直近の平常に数えた日の数
}

func (j gapJudged) end() time.Time { return j.start.Add(time.Duration(j.minutes) * time.Minute) }

// gapPartData は data の by_part の 1 つ。
type gapPartData struct {
	Hour     string  `json:"hour"` // 部品の始まり (RFC 3339、UTC)
	Minutes  int     `json:"minutes"`
	Count    float64 `json:"count"`
	Baseline float64 `json:"baseline"`
	Ratio    float64 `json:"ratio"`
	Stopped  bool    `json:"stopped,omitempty"`
	// OthersOK は、同じ時刻に重なる、判定できて欠けていないほかのソースの部品があったか。
	OthersOK bool `json:"others_ok,omitempty"`
}

// hourGapResult は判定の結果。
type hourGapResult struct {
	obs      []Observation
	notes    []string
	suspect  []schema.HourSuspect
	unjudged []schema.HourUnjudged
}

// EvaluateWithHours は Evaluate と同じ観測に、注記と、欠けた部品・切れた部品を添えて返す (HourCoverer)。
func (c SourceHourGap) EvaluateWithHours(ctx context.Context, q store.Query, w collect.Window, _ *allowlist.List) ([]Observation, []string, []schema.HourSuspect, []schema.HourUnjudged, error) {
	// hourly はいつも前の日も評価する (ADR 0147)。日ごとの注記は窓の日だけ
	dates, own := hourlyDates(w), sortedKeys(ownDates(w))
	if len(dates) == 0 || len(c.Config.Sources) == 0 {
		return nil, nil, nil, nil, nil
	}
	from, err := time.Parse(record.DateLayout, dates[0])
	if err != nil {
		return nil, nil, nil, nil, nil
	}
	last, err := time.Parse(record.DateLayout, dates[len(dates)-1])
	if err != nil {
		return nil, nil, nil, nil, nil
	}
	noteFrom := from
	if len(own) > 0 {
		if t, err := time.Parse(record.DateLayout, own[0]); err == nil {
			noteFrom = t
		}
	}
	back := max(c.Config.BaselineDays, 7*c.Config.WeekdayWeeks) + config.HourGapLookbackDays
	in, err := c.load(ctx, q, from.AddDate(0, 0, -back).Format(record.DateLayout), dates[len(dates)-1])
	if err != nil {
		return nil, nil, nil, nil, err
	}
	res := c.judgeNotes(in, from, last.AddDate(0, 0, 1), noteFrom)
	return res.obs, res.notes, res.suspect, res.unjudged, nil
}

// load は [from, to] の日の値から、ソースごとの部品を作る。行の数 (waf_rule_hours_read・hour_lines) のあるソースは行の数を、
// 無いソースは利用者の動きの部品の要求の数を使う。形の違う key・範囲の外の値は読まない (ストアの値は信用しない)。
func (c SourceHourGap) load(ctx context.Context, q store.Query, from, to string) (gapInput, error) {
	type key struct {
		src   string
		basis string
	}
	parts := map[key]map[time.Time]gapPart{}
	get := func(metric, basis string, truncated bool, parse func(string) (time.Duration, int, bool)) error {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: metric, From: from, To: to, Sources: c.Config.Sources})
		if err != nil {
			return err
		}
		for _, m := range ms {
			if !c.Config.Covers(m.Source) || m.Date < from || m.Date > to || !(m.Value >= 0) || math.IsInf(m.Value, 1) {
				continue
			}
			day, err := time.Parse(record.DateLayout, m.Date)
			if err != nil {
				continue
			}
			offset, minutes, ok := parse(m.Key)
			if !ok {
				continue
			}
			k := key{m.Source, basis}
			if parts[k] == nil {
				parts[k] = map[time.Time]gapPart{}
			}
			at := day.Add(offset)
			p := parts[k][at]
			p.minutes = minutes
			if truncated {
				p.truncated = m.Value > 0
			} else {
				p.count = min(m.Value, gapMaxCount)
			}
			parts[k][at] = p
		}
		return nil
	}
	for _, x := range []struct {
		metric, basis string
		truncated     bool
		parse         func(string) (time.Duration, int, bool)
	}{
		{cwlogs.MetricWAFRuleHoursRead, gapBasisLines, false, gapHourKey},
		{cwlogs.MetricHourLines, gapBasisLines, false, gapHourKey},
		{cwlogs.MetricHourLinesTruncated, gapBasisLines, true, gapHourKey},
		{cwlogs.MetricActivityPartRequests, gapBasisUserRequests, false, gapPartKey},
		{cwlogs.MetricActivityPartTruncated, gapBasisUserRequests, true, gapPartKey},
	} {
		if err := get(x.metric, x.basis, x.truncated, x.parse); err != nil {
			return nil, err
		}
	}
	in := gapInput{}
	for _, src := range c.Config.Sources {
		for _, basis := range []string{gapBasisLines, gapBasisUserRequests} {
			if p := parts[key{src, basis}]; len(p) > 0 {
				in[src] = &gapSeries{basis: basis, parts: p}
				break
			}
		}
	}
	return in, nil
}

// gapHourKey は時の key (00〜23) を、日の頭からの時間と部品の長さ (60 分) にする。
func gapHourKey(k string) (time.Duration, int, bool) {
	if !validHour(k) {
		return 0, 0, false
	}
	h, _ := strconv.Atoi(k)
	return time.Duration(h) * time.Hour, 60, true
}

// gapPartKey は部品の key (<HH:MM>|<分>) を、日の頭からの時間と部品の長さにする。長さは 60 (MM は 00) か 15 (MM は 00・15・30・45) だけ。
func gapPartKey(k string) (time.Duration, int, bool) {
	at, length, ok := strings.Cut(k, "|")
	if !ok || len(at) != 5 || at[2] != ':' || !validHour(at[:2]) {
		return 0, 0, false
	}
	h, _ := strconv.Atoi(at[:2])
	var minutes, step int
	switch length {
	case "60":
		minutes, step = 60, 60
	case "15":
		minutes, step = 15, 15
	default:
		return 0, 0, false
	}
	mm := -1
	for _, v := range []int{0, 15, 30, 45} {
		if at[3:] == fmt.Sprintf("%02d", v) {
			mm = v
		}
	}
	if mm < 0 || mm%step != 0 {
		return 0, 0, false
	}
	return time.Duration(h)*time.Hour + time.Duration(mm)*time.Minute, minutes, true
}

// judge は、[from, to) の日を評価する (注記も同じ範囲)。
func (c SourceHourGap) judge(in gapInput, from, to time.Time) hourGapResult {
	return c.judgeNotes(in, from, to, from)
}

// judgeNotes は、[from, to) の部品を評価する。欠けの始まりは from の HourGapLookbackDays 日前の頭まで遡る。注記は [noteFrom, to) の部品だけ。
func (c SourceHourGap) judgeNotes(in gapInput, from, to, noteFrom time.Time) hourGapResult {
	cfg := c.Config
	lookFrom := from.AddDate(0, 0, -config.HourGapLookbackDays)
	judged := map[string][]gapJudged{}         // ソース → 判定した部品 (始まりの順)
	at := map[string]map[time.Time]gapJudged{} // ソース → 始まり → 判定
	for _, src := range cfg.Sources {
		s := in[src]
		if s == nil {
			continue
		}
		starts := make([]time.Time, 0, len(s.parts))
		for t := range s.parts {
			if !t.Before(lookFrom) && t.Before(to) {
				starts = append(starts, t)
			}
		}
		sort.Slice(starts, func(i, j int) bool { return starts[i].Before(starts[j]) })
		at[src] = map[time.Time]gapJudged{}
		for _, t := range starts {
			j := c.judgePart(s, t)
			judged[src] = append(judged[src], j)
			at[src][t] = j
		}
	}
	// othersOK は、部品 j に重なる、判定できて欠けていないほかのソースの部品があるか
	othersOK := func(src string, j gapJudged) bool {
		for _, other := range cfg.Sources {
			if other == src || at[other] == nil {
				continue
			}
			for t := j.start.Truncate(time.Hour); t.Before(j.end()); t = t.Add(15 * time.Minute) {
				o, ok := at[other][t]
				if ok && o.state == gapOK && o.start.Before(j.end()) && o.end().After(j.start) {
					return true
				}
			}
		}
		return false
	}
	var res hourGapResult
	note := func(format string, a ...any) {
		if n := sourceHourGapName + ": " + fmt.Sprintf(format, a...); !slices.Contains(res.notes, n) {
			res.notes = append(res.notes, n)
		}
	}
	for _, src := range cfg.Sources {
		s := in[src]
		if s == nil {
			note("%s は部品ごとの数がまだ無いので判定していない (このソースを時の単位で読むチェックが無いか、読み始める前)", src)
			continue
		}
		// 欠けのまとまり
		var gaps [][]gapJudged
		var cur []gapJudged
		truncatedStart := map[int]bool{}
		sawOK := false // 遡る上限の後に、判定できて欠けていない部品があったか (あれば、その後の欠けの始まりは分かっている)
		closeGap := func() {
			if len(cur) > 0 {
				gaps = append(gaps, cur)
				cur = nil
			}
		}
		for _, j := range judged[src] {
			switch j.state {
			case gapSuspect, gapStopped:
				if len(cur) > 0 && j.start.Sub(cur[len(cur)-1].end()) > config.HourGapMaxUnknown {
					closeGap()
				}
				if len(cur) == 0 && !sawOK && !j.start.After(lookFrom.Add(config.HourGapMaxUnknown)) {
					truncatedStart[len(gaps)] = true // 始まりが、遡る上限より前かもしれない
				}
				cur = append(cur, j)
			case gapOK:
				sawOK = true
				closeGap()
			}
		}
		closeGap()
		for i, g := range gaps {
			if g[len(g)-1].start.Before(from) {
				continue // 評価する日の前に終わった欠け
			}
			if o, ok := c.observe(src, s.basis, g, truncatedStart[i], lookFrom, func(j gapJudged) bool { return othersOK(src, j) }); ok {
				res.obs = append(res.obs, o)
			}
		}
		// coverage と注記
		waiting, minPoints, low, judgedParts, parts := 0, 0, 0, 0, 0
		for _, j := range judged[src] {
			if j.start.Before(from) {
				continue
			}
			hour := j.start.UTC().Format(time.RFC3339)
			switch j.state {
			case gapSuspect, gapStopped:
				res.suspect = append(res.suspect, schema.HourSuspect{Source: src, Hour: hour, Minutes: j.minutes, Ratio: gapRatio(j), Basis: s.basis})
			case gapTruncated:
				res.unjudged = append(res.unjudged, schema.HourUnjudged{Source: src, Hour: hour, Minutes: j.minutes, Reason: gapReasonTruncated})
			}
			if j.start.Before(noteFrom) {
				continue
			}
			parts++
			switch j.state {
			case gapWaiting:
				if waiting == 0 || j.points < minPoints {
					minPoints = j.points
				}
				waiting++
			case gapLow:
				low++
			case gapOK, gapSuspect, gapStopped:
				judgedParts++
			}
		}
		if waiting > 0 {
			need := cfg.MinBaselineDays
			note("%s は平常の蓄積待ちの部品が %d (数えた日 %d / %d。あと %d 日)", src, waiting, minPoints, need, need-minPoints)
		}
		if parts > 0 && judgedParts == 0 && low > 0 {
			note("%s はどの部品も判定していない (平常の数が min_lines (1 時間あたり %d) 未満)", src, cfg.MinLines)
		}
	}
	sort.SliceStable(res.obs, func(i, j int) bool { return res.obs[i].Key < res.obs[j].Key })
	sort.SliceStable(res.suspect, func(i, j int) bool {
		a, b := res.suspect[i], res.suspect[j]
		return a.Source < b.Source || a.Source == b.Source && a.Hour < b.Hour
	})
	sort.SliceStable(res.unjudged, func(i, j int) bool {
		a, b := res.unjudged[i], res.unjudged[j]
		return a.Source < b.Source || a.Source == b.Source && a.Hour < b.Hour
	})
	return res
}

// judgePart は、部品 t を、同じ時刻・同じ長さの平常と比べる。
func (c SourceHourGap) judgePart(s *gapSeries, t time.Time) gapJudged {
	cfg := c.Config
	p := s.parts[t]
	j := gapJudged{start: t, minutes: p.minutes, count: p.count}
	if p.truncated {
		j.state = gapTruncated
		return j
	}
	vals := func(n, step int) []float64 {
		var out []float64
		for i := 1; i <= n; i++ {
			if b, ok := s.parts[t.AddDate(0, 0, -i*step)]; ok && !b.truncated && b.minutes == p.minutes {
				out = append(out, b.count)
			}
		}
		return out
	}
	recent := vals(cfg.BaselineDays, 1)
	j.points = len(recent)
	if len(recent) < cfg.MinBaselineDays {
		j.state = gapWaiting
		return j
	}
	j.base = median(recent)
	if weekday := vals(cfg.WeekdayWeeks, 7); len(weekday) >= cfg.MinWeekdayPoints {
		j.base = math.Min(j.base, median(weekday))
	}
	switch {
	case j.base <= 0 || j.base < float64(cfg.MinLines)*float64(p.minutes)/60:
		j.state = gapLow
	case p.count <= cfg.StopRatio*j.base:
		j.state = gapStopped
	case p.count <= cfg.DropRatio*j.base:
		j.state = gapSuspect
	default:
		j.state = gapOK
	}
	return j
}

// gapRatio は部品の数の、平常に対する割合 (小数 3 桁)。
func gapRatio(j gapJudged) float64 {
	if j.base <= 0 {
		return 0
	}
	return math.Round(j.count/j.base*1000) / 1000
}

// observe は欠け g (欠けた部品の一続き) の観測を作る。欠けた部品が合わせて HourGapMinMinutes 未満なら ok=false (coverage にだけ出る)。
func (c SourceHourGap) observe(src, basis string, g []gapJudged, startTruncated bool, lookFrom time.Time, othersOK func(gapJudged) bool) (Observation, bool) {
	cfg := c.Config
	total, stopped, contrast := 0, 0, 0
	hours := []string{}
	parts := make([]gapPartData, 0, len(g))
	lowest := g[0]
	for _, j := range g {
		total += j.minutes
		d := gapPartData{Hour: j.start.UTC().Format(time.RFC3339), Minutes: j.minutes, Count: j.count, Baseline: j.base, Ratio: gapRatio(j)}
		if j.state == gapStopped {
			stopped += j.minutes
			d.Stopped = true
		}
		if othersOK(j) {
			contrast += j.minutes
			d.OthersOK = true
		}
		if gapRatio(j) < gapRatio(lowest) {
			lowest = j
		}
		if h := j.start.UTC().Format("2006-01-02T15"); !slices.Contains(hours, h) {
			hours = append(hours, h)
		}
		parts = append(parts, d)
	}
	if total < config.HourGapMinMinutes {
		return Observation{}, false
	}
	sev := Medium
	if stopped >= config.HourGapStopMinutes || time.Duration(contrast)*time.Minute >= cfg.HighAfterDuration() {
		sev = High
	}
	start, end := g[0].start, g[len(g)-1].end()
	if startTruncated {
		start = lookFrom
	}
	others := 0
	for _, s := range cfg.Sources {
		if s != src {
			others++
		}
	}
	data := map[string]any{
		"source": src, "basis": basis, "start": start.UTC().Format(time.RFC3339), "end": end.UTC().Format(time.RFC3339),
		"minutes": total, "stopped_minutes": stopped, "contrast_minutes": contrast, "other_sources": others,
		"parts": len(parts), "hours": hours, "drop_ratio": cfg.DropRatio, "stop_ratio": cfg.StopRatio, "high_after": cfg.HighAfter,
	}
	if len(parts) > gapMaxDataParts {
		data["parts_omitted"] = len(parts) - gapMaxDataParts
		parts = parts[len(parts)-gapMaxDataParts:]
	}
	data["by_part"] = parts
	cut := ""
	if startTruncated {
		data["start_truncated"] = true
		cut = fmt.Sprintf(" (始まりは %d 日より前かもしれない。遡る上限で切った)", config.HourGapLookbackDays)
	}
	what := "行の数"
	if basis == gapBasisUserRequests {
		what = "利用者の番号のある要求の数"
	}
	stop := ""
	if stopped > 0 {
		stop = fmt.Sprintf("、うち止まった %d 分", stopped)
	}
	key := src + "|" + start.UTC().Format("2006-01-02T15:04Z")
	return Observation{Check: sourceHourGapName, Key: key, Severity: sev,
		Summary: fmt.Sprintf("ソース %s の%sが平常より少なく、その時間は見えていない可能性がある: %s から合わせて %d 分%s (最も少ない部品は平常の %.0f%%)%s",
			src, what, start.UTC().Format("2006-01-02T15:04Z"), total, stop, gapRatio(lowest)*100, cut),
		Fingerprint: fingerprint(sev, nil, g[len(g)-1].start.UTC().Format("2006-01-02T15:04Z"), len(g)), Data: data}, true
}
