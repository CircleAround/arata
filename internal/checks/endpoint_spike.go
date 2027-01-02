package checks

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// 入口の束ごとの急増の判定の部品 (endpoint_denied_spike と endpoint_error_spike が使う。ADR 0112 の 4 節・追記 4 節、ADR 0145 の 1 節)。
// 窓・平常帯・超えた印・日の判定・一続きの Key は 2 つのチェックで同じ。違うのは読む日の値 (spikeSpec)・閾値 (spikeParams)・重大度の決め方だけ。

// deniedWinKey は窓の key (<束>|<HH:MM>)。HH は 00〜23、MM は 00〜59。
var deniedWinKey = regexp.MustCompile(`^([a-z0-9_]{1,32})\|([01][0-9]|2[0-3]):([0-5][0-9])$`)

// parseDeniedWindowKey は日の値の窓の key を、束 (groups にあるものだけ) と窓の始まり (UTC) に読む。形が違えば ok が false。
func parseDeniedWindowKey(date, key string, groups map[string]bool) (group string, start time.Time, ok bool) {
	p := deniedWinKey.FindStringSubmatch(key)
	if p == nil || !groups[p[1]] {
		return "", time.Time{}, false
	}
	start, err := time.Parse(record.DateLayout+" 15:04", date+" "+p[2]+":"+p[3])
	if err != nil || start.Format(record.DateLayout) != date {
		return "", time.Time{}, false
	}
	return p[1], start, true
}

// spikeWin は 1 つの窓の値。
type spikeWin struct{ n, s, per float64 }

// spikeSeries は (ソース, 束) の材料。
type spikeSeries struct {
	wins   map[time.Time]spikeWin // 窓の始まり → 値
	days   map[string]float64     // 日 → 件数
	status map[string]map[string]float64
	daySrc map[string]float64               // 日 → 異なる送り元の数 (spec.sourcesDay があるとき)
	winSt  map[time.Time]map[string]float64 // 窓の始まり → ステータス → 件数 (spec.windowStatus があるとき)
}

// spikeSpec は読む日の値と条件 (拒否か 5xx)。
type spikeSpec struct {
	sources                                                               []string
	groups                                                                []config.DeniedGroup
	statuses                                                              []int
	hours, truncated, window, windowSources, windowPerSource, day, status string
	// hoursByStatus は hours の key がステータスか (読んだ時の数は、数えるステータスの最大)。
	hoursByStatus bool
	// sourcesDay・windowStatus は空なら読まない。
	sourcesDay, windowStatus string
}

// spikeParams は系列 1 つの判定の閾値。
type spikeParams struct {
	baselineDays, minBaselineDays                                           int
	minCount, bandFactor, minSources, sourcesFactor, minDayCount, dayFactor float64
	// noFloor は件数の平常帯を 1 で下支えしない (束ごとの min_count の上書き。ADR 0145)。
	noFloor bool
}

type spikeInput struct {
	readStatus map[string]map[string]float64 // <ソース>|<ステータス> → 日 → そのステータスを数えて読んだ時の数 (hoursByStatus のときだけ)
	read       map[string]map[string]float64 // ソース → 日 → 読んだ時の数
	truncated  map[string]map[string]bool    // ソース → 日 → 上限に当たった部品があった
	series     map[string]*spikeSeries       // <ソース>:<束>
}

func finiteNonNeg(v float64) bool { return v >= 0 && !math.IsInf(v, 1) }

func (c spikeSpec) load(ctx context.Context, q store.Query, from, to string) (*spikeInput, error) {
	in := &spikeInput{readStatus: map[string]map[string]float64{}, read: map[string]map[string]float64{}, truncated: map[string]map[string]bool{}, series: map[string]*spikeSeries{}}
	groups := map[string]bool{}
	for _, g := range c.groups {
		groups[g.Name] = true
	}
	// 0 は、口の設定を変えた後に、前の数え方の値を消すために書いた値 (ADR 0155)。値の無い窓と同じに扱う
	covered := func(m record.Metric) bool {
		return m.From == record.KindHTTPDenied && slices.Contains(c.sources, m.Source) && m.Value > 0 && finiteNonNeg(m.Value)
	}
	get := func(src, g string) *spikeSeries {
		k := src + ":" + g
		s := in.series[k]
		if s == nil {
			s = &spikeSeries{wins: map[time.Time]spikeWin{}, days: map[string]float64{}, status: map[string]map[string]float64{},
				daySrc: map[string]float64{}, winSt: map[time.Time]map[string]float64{}}
			in.series[k] = s
		}
		return s
	}
	read := func(name string, fn func(m record.Metric)) error {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: name, From: from, To: to, Sources: c.sources})
		if err != nil {
			return err
		}
		for _, m := range ms {
			if covered(m) {
				fn(m)
			}
		}
		return nil
	}
	setDay := func(m map[string]map[string]float64, src, day string, v float64) {
		if m[src] == nil {
			m[src] = map[string]float64{}
		}
		m[src][day] = v
	}
	if err := read(c.hours, func(m record.Metric) {
		if m.Value <= 0 {
			return
		}
		if c.hoursByStatus {
			if code, err := strconv.Atoi(m.Key); err != nil || strconv.Itoa(code) != m.Key || !slices.Contains(c.statuses, code) {
				return
			}
			setDay(in.readStatus, m.Source+"|"+m.Key, m.Date, m.Value)
		}
		setDay(in.read, m.Source, m.Date, math.Max(m.Value, in.read[m.Source][m.Date]))
	}); err != nil {
		return nil, err
	}
	if err := read(c.truncated, func(m record.Metric) {
		if m.Value > 0 {
			if in.truncated[m.Source] == nil {
				in.truncated[m.Source] = map[string]bool{}
			}
			in.truncated[m.Source][m.Date] = true
		}
	}); err != nil {
		return nil, err
	}
	for _, name := range []string{c.window, c.windowSources, c.windowPerSource} {
		if err := read(name, func(m record.Metric) {
			g, start, ok := parseDeniedWindowKey(m.Date, m.Key, groups)
			if !ok {
				return
			}
			s := get(m.Source, g)
			v := s.wins[start]
			switch name {
			case c.window:
				v.n = m.Value
			case c.windowSources:
				v.s = m.Value
			default:
				v.per = m.Value
			}
			s.wins[start] = v
		}); err != nil {
			return nil, err
		}
	}
	if err := read(c.day, func(m record.Metric) {
		if groups[m.Key] {
			get(m.Source, m.Key).days[m.Date] = m.Value
		}
	}); err != nil {
		return nil, err
	}
	if err := read(c.status, func(m record.Metric) {
		g, st, ok := strings.Cut(m.Key, "|")
		if code, err := strconv.Atoi(st); !ok || !groups[g] || err != nil || !slices.Contains(c.statuses, code) {
			return
		}
		s := get(m.Source, g)
		if s.status[m.Date] == nil {
			s.status[m.Date] = map[string]float64{}
		}
		s.status[m.Date][st] = m.Value
	}); err != nil {
		return nil, err
	}
	if c.sourcesDay != "" {
		if err := read(c.sourcesDay, func(m record.Metric) {
			if groups[m.Key] {
				get(m.Source, m.Key).daySrc[m.Date] = m.Value
			}
		}); err != nil {
			return nil, err
		}
	}
	if c.windowStatus != "" {
		if err := read(c.windowStatus, func(m record.Metric) {
			g, start, st, ok := parseWindowStatusKey(m.Date, m.Key, groups, c.statuses)
			if !ok {
				return
			}
			s := get(m.Source, g)
			if s.winSt[start] == nil {
				s.winSt[start] = map[string]float64{}
			}
			s.winSt[start][st] = m.Value
		}); err != nil {
			return nil, err
		}
	}
	return in, nil
}

// parseWindowStatusKey は窓のステータスごとの key (<束>|<HH:MM>|<ステータス>) を読む。ステータスは statuses にあるものだけ。
func parseWindowStatusKey(date, key string, groups map[string]bool, statuses []int) (group string, start time.Time, status string, ok bool) {
	i := strings.LastIndexByte(key, '|')
	if i < 0 {
		return "", time.Time{}, "", false
	}
	status = key[i+1:]
	if code, err := strconv.Atoi(status); err != nil || strconv.Itoa(code) != status || !slices.Contains(statuses, code) {
		return "", time.Time{}, "", false
	}
	group, start, ok = parseDeniedWindowKey(date, key[:i], groups)
	return group, start, status, ok
}

// spikeBand は 1 つの時の平常帯。
type spikeBand struct {
	n, s     float64
	days     int // 平常帯に数えた読んだ日
	overDays int // 帯に入れた印のある日 (半分以上のときだけ)
}

// spikeJudge は (ソース, 束) の判定 (印を日の順に作り直しながら)。
type spikeJudge struct {
	p      spikeParams
	read   map[string]float64
	series *spikeSeries
	marks  map[time.Time]bool // 印のある時 (時の頭)
}

func hourValue(s *spikeSeries, h time.Time) spikeWin { return s.wins[h] }

// band は day の、時 h の平常帯。
func (j *spikeJudge) band(day string, h time.Time) spikeBand {
	var b spikeBand
	var marked []spikeWin
	var plain []spikeWin
	for _, bd := range baseDates(day, j.p.baselineDays) {
		if j.read[bd] <= 0 {
			continue
		}
		b.days++
		d, _ := time.Parse(record.DateLayout, bd)
		bh := d.Add(time.Duration(h.Hour()) * time.Hour)
		v := hourValue(j.series, bh)
		if j.marks[bh] {
			marked = append(marked, v)
		} else {
			plain = append(plain, v)
		}
	}
	use := plain
	if len(marked) > 0 && 2*len(marked) >= b.days {
		use = append(use, marked...)
		b.overDays = len(marked)
	}
	for _, v := range use {
		b.n, b.s = math.Max(b.n, v.n), math.Max(b.s, v.s)
	}
	return b
}

// windowBand は窓 (始まり start) の平常帯 (またいだ時の大きいほう)。
func (j *spikeJudge) windowBand(day string, start time.Time) spikeBand {
	b := j.band(day, start.Truncate(time.Hour))
	if start.Minute() != 0 {
		b2 := j.band(day, start.Truncate(time.Hour).Add(time.Hour))
		b.n, b.s = math.Max(b.n, b2.n), math.Max(b.s, b2.s)
		b.overDays = max(b.overDays, b2.overDays)
	}
	return b
}

func (j *spikeJudge) volume(v spikeWin, b spikeBand) bool {
	floor := 1.0
	if j.p.noFloor {
		floor = 0
	}
	return v.n >= j.p.minCount && v.n >= j.p.bandFactor*math.Max(b.n, floor)
}

func (j *spikeJudge) manySources(v spikeWin, b spikeBand) bool {
	return v.s >= j.p.minSources && v.s >= j.p.sourcesFactor*math.Max(b.s, 1)
}

// windowsOn は day に始まる窓の始まり (時刻の順)。
func (j *spikeJudge) windowsOn(day string) []time.Time {
	var out []time.Time
	for t := range j.series.wins {
		if t.Format(record.DateLayout) == day {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Before(out[b]) })
	return out
}

// mark は day の窓から超えた印を付ける (日の順に呼ぶ)。
func (j *spikeJudge) mark(day string) {
	for _, start := range j.windowsOn(day) {
		v := j.series.wins[start]
		if j.volume(v, j.windowBand(day, start)) {
			for h := start.Truncate(time.Hour); h.Before(start.Add(time.Hour)); h = h.Add(time.Hour) {
				j.marks[h] = true
			}
		}
	}
}

// spikeHit は超えた窓 1 つ。volume・many は当たった条件、fresh は新しい種類 (ステータス → 件数。5xx だけ)。
type spikeHit struct {
	group  string
	start  time.Time
	v      spikeWin
	band   spikeBand
	sev    Severity
	volume bool
	many   bool
	fresh  map[string]float64
}

// spikeDayTotal は日の判定に当たった日の値。
type spikeDayTotal struct{ n, median, sources float64 }

// spikeRange は判定する日。first は一続きの始まりを見るための前の日、rebuild は印を作り直す始まりの日。
type spikeRange struct {
	dates          []string
	eval           map[string]bool
	own            map[string]bool // 注記を出す日 (窓の日。hourly が足した前の日は出さない。ADR 0147)
	first, rebuild string
}

func newSpikeRange(dates []string, own map[string]bool, baselineDays int) spikeRange {
	r := spikeRange{dates: dates, eval: map[string]bool{}, own: own, first: addDays(dates[0], -1)}
	r.rebuild = addDays(r.first, -2*baselineDays)
	for _, d := range dates {
		r.eval[d] = true
	}
	return r
}

func (r spikeRange) last() string { return r.dates[len(r.dates)-1] }

// windowHits は印を日の順に作り直しながら、r の日の窓を judge に渡し、返った窓を集める。
func (j *spikeJudge) windowHits(r spikeRange, judge func(day string, start time.Time, v spikeWin, b spikeBand) (spikeHit, bool)) []spikeHit {
	for d := r.rebuild; d < r.first; d = addDays(d, 1) {
		j.mark(d)
	}
	var hits []spikeHit
	for d := r.first; d <= r.last(); d = addDays(d, 1) {
		for _, start := range j.windowsOn(d) {
			v := j.series.wins[start]
			if h, ok := judge(d, start, v, j.windowBand(d, start)); ok {
				hits = append(hits, h)
			}
		}
		j.mark(d)
	}
	return hits
}

// dayTotals は読み終えた日 (24 時) の件数が、下限と平常の中央値の倍率を超えた日。
func (j *spikeJudge) dayTotals(dates []string) map[string]spikeDayTotal {
	out := map[string]spikeDayTotal{}
	for _, d := range dates {
		if j.read[d] < 24 {
			continue // 読み終えていない日は日の判定をしない
		}
		var vals []float64
		for _, bd := range baseDates(d, j.p.baselineDays) {
			if j.read[bd] > 0 {
				vals = append(vals, j.series.days[bd])
			}
		}
		if len(vals) < j.p.minBaselineDays {
			continue
		}
		n, med := j.series.days[d], median(vals)
		if n >= j.p.minDayCount && n > j.p.dayFactor*med {
			out[d] = spikeDayTotal{n: n, median: med, sources: j.series.daySrc[d]}
		}
	}
	return out
}

// spikeRuns は始まりの差が 60 分以内で続く窓の一続きに分ける (hits は始まりの順)。
func spikeRuns(hits []spikeHit) [][]spikeHit {
	var out [][]spikeHit
	for i, h := range hits {
		if i == 0 || h.start.Sub(hits[i-1].start) > time.Hour {
			out = append(out, nil)
		}
		out[len(out)-1] = append(out[len(out)-1], h)
	}
	return out
}

// spikeByDay は一続きを、最初の窓の日にまとめる。評価する日の窓が 1 つも無い日は返さない。
func spikeByDay(hits []spikeHit, eval map[string]bool) map[string][]spikeHit {
	out := map[string][]spikeHit{}
	for _, run := range spikeRuns(hits) {
		d := run[0].start.Format(record.DateLayout)
		out[d] = append(out[d], run...)
	}
	for d, hs := range out {
		if !slices.ContainsFunc(hs, func(h spikeHit) bool { return eval[h.start.Format(record.DateLayout)] }) {
			delete(out, d)
		}
	}
	return out
}

// spikeDays は窓か日の判定に当たった日 (日の順)。
func spikeDays(byDay map[string][]spikeHit, totals map[string]spikeDayTotal) []string {
	days := map[string]bool{}
	for d := range byDay {
		days[d] = true
	}
	for d := range totals {
		days[d] = true
	}
	return sortedKeys(days)
}

// spikeWaiting は平常帯の蓄積待ちの注記。
func spikeWaiting(check, day, src, what string, have, need int) string {
	return fmt.Sprintf("%s: %s の %s の %s は平常帯の蓄積待ち (読んだ日 %d / %d。あと %d 日)", check, day, src, what, have, need, need-have)
}

// spikeHour は窓の始まりの書き方 (Key の日と違う日の窓だけ日付付き)。
func spikeHour(start time.Time, day string) string {
	if start.Format(record.DateLayout) != day {
		return start.Format("2006-01-02T15:04")
	}
	return start.Format("15:04")
}

// spikeObserve は (ソース, 束, 日) の観測を作る。title は summary の頭。
func spikeObserve(check, title, src, group, day string, hits []spikeHit, total spikeDayTotal, p spikeParams, in *spikeInput) Observation {
	sev := Severity("")
	reasons := map[string]bool{}
	var hours []string
	var worst *spikeHit
	for i, h := range hits {
		if h.volume {
			reasons[deniedReasonVolume] = true
		}
		if h.many {
			reasons[deniedReasonSources] = true
		}
		if len(h.fresh) > 0 {
			reasons[errorReasonNewStatus] = true
		}
		if h.sev.Rank() > sev.Rank() {
			sev = h.sev
		}
		hours = append(hours, spikeHour(h.start, day))
		if worst == nil || h.sev.Rank() > worst.sev.Rank() || h.sev == worst.sev && h.v.n > worst.v.n {
			worst = &hits[i]
		}
	}
	if total.n > 0 {
		reasons[deniedReasonDay] = true
		if sev == "" {
			sev = Medium
		}
	}
	sort.Strings(hours)
	rs := sortedKeys(reasons)
	data := map[string]any{"source": src, "group": group, "date": day, "reasons": rs,
		"min_count": p.minCount, "band_factor": p.bandFactor, "min_sources": p.minSources, "sources_factor": p.sourcesFactor,
		"baseline_days": p.baselineDays}
	if len(hours) > 0 {
		data["hours"] = hours
	}
	if st := in.series[src+":"+group].status[day]; len(st) > 0 {
		data["statuses"] = st
	}
	if in.truncated[src][day] {
		data["truncated"] = true
	}
	summary := fmt.Sprintf("%s: %s の束 %s (%s)", title, day, group, src)
	if worst != nil {
		v, b := worst.v, worst.band
		data["window_start"] = worst.start.Format(time.RFC3339)
		data["window_end"] = worst.start.Add(time.Hour).Format(time.RFC3339)
		data["count"], data["sources"], data["max_per_source"] = v.n, v.s, v.per
		if v.s > 0 {
			data["per_source"] = math.Round(v.n/v.s*10) / 10
		}
		data["band_count"], data["band_sources"], data["band_days"] = b.n, b.s, b.days
		if b.overDays > 0 {
			data["band_over_days"] = b.overDays
		}
		summary += fmt.Sprintf("。%s からの 60 分に %.0f 件・送り元 %.0f (平常帯 %.0f 件・%.0f)", worst.start.Format("2006-01-02 15:04"), v.n, v.s, b.n, b.s)
	}
	if total.n > 0 {
		data["day_count"], data["day_median"], data["min_day_count"], data["day_factor"] = total.n, total.median, p.minDayCount, p.dayFactor
		summary += fmt.Sprintf("。日の件数 %.0f (平常の中央値 %.0f)", total.n, total.median)
	}
	return Observation{Check: check, Key: src + ":" + group + "|" + day, Severity: sev, Summary: summary,
		Fingerprint: fingerprint(sev, nil, strings.Join(rs, ",")), Data: data, grow: replaceSameDay("date")}
}
