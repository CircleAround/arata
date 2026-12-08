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

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// EndpointDeniedSpike は、入口の束ごとの拒否の急増を、件数と異なる送り元の数で、時間帯ごとの平常帯と比べて報告する (ADR 0112)。
// 材料は cwlogs の http_denied の日の値 (クエリ B の束の拒否の行。60 分の窓を部品の格子で滑らせた値)。Insights は流さない。
//
// 決定 (ADR 0112 の 4 節・追記 3 節):
//   - 系列は (ソース, 束)。窓の件数 n が min_count 以上かつ平常帯 B_n の band_factor 倍以上 (B_n は 1 で下支え) → medium (volume)。
//     加えて窓の送り元の数 s が min_sources 以上かつ B_s の sources_factor 倍以上 → high (many_sources)
//   - 平常帯 B_n(h)・B_s(h) は、直近 baseline_days のうち B を読んだ日の、同じ UTC の時 h の値 (正時の窓) の最大。正時をまたぐ窓は 2 つの時の大きいほう
//   - 超えた印: ある時に触れる窓のどれかが medium の件数の条件を満たしたら、その時に印を付ける。印のある日の同じ時は平常帯から外す。
//     ただし印のある日が平常帯の日の半分以上なら入れる (新しいふだん。data に band_over_days)。印は finding・片付けに依らず、
//     日の値から日の順に作り直す (baseline_days の 2 倍の日を読む。それより前の日は印が無いものとして扱う。config check が保持の長さを確かめる)
//   - 日の判定: 読み終えた日 (B を 24 時読んだ日) の件数が min_day_count 以上かつ、平常帯の日の件数の中央値の day_factor 倍を超えたら medium (day_total)。印は見ない
//   - Key は <ソース>:<束>|<日>。超えた窓の一続き (始まりの差が 60 分以内で続くもの) は、最初の窓の日の Key に入れる (ADR 0103 の 5 節)
//   - IP は読まない・書かない (日の値に無い)
type EndpointDeniedSpike struct {
	Config config.EndpointDeniedSpike
}

const endpointDeniedSpikeName = "endpoint_denied_spike"

// 理由 (data の reasons)。
const (
	deniedReasonVolume  = "volume"
	deniedReasonSources = "many_sources"
	deniedReasonDay     = "day_total"
)

func (EndpointDeniedSpike) Name() string         { return endpointDeniedSpikeName }
func (EndpointDeniedSpike) Cadence() Cadence     { return Hourly }
func (EndpointDeniedSpike) Mode() Mode           { return ModeEvent }
func (EndpointDeniedSpike) Needs() []record.Kind { return []record.Kind{record.KindHTTPDenied} }

// Disabled は、数えるソース・束・ステータスが無いとき (既定) に理由を返す (ADR 0014)。
func (c EndpointDeniedSpike) Disabled() string {
	if len(c.Config.Sources) == 0 || len(c.Config.Groups) == 0 || len(c.Config.Statuses) == 0 {
		return "checks." + endpointDeniedSpikeName + ".sources, statuses or groups is empty (nothing to count; see `arata help ai playbook " + endpointDeniedSpikeName + "`)"
	}
	return ""
}

func (c EndpointDeniedSpike) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	obs, _, err := c.EvaluateWithNotes(ctx, q, w, al)
	return obs, err
}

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

// deniedWinVal は 1 つの窓の値。
type deniedWinVal struct{ n, s, per float64 }

// deniedSeries は (ソース, 束) の材料。
type deniedSeries struct {
	wins   map[time.Time]deniedWinVal // 窓の始まり → 値
	days   map[string]float64         // 日 → 件数
	status map[string]map[string]float64
}

type deniedInput struct {
	read      map[string]map[string]float64 // ソース → 日 → 読んだ時の数
	truncated map[string]map[string]bool    // ソース → 日 → 上限に当たった部品があった
	series    map[string]*deniedSeries      // <ソース>:<束>
}

func finiteNonNeg(v float64) bool { return v >= 0 && !math.IsInf(v, 1) }

func (c EndpointDeniedSpike) load(ctx context.Context, q store.Query, from, to string) (*deniedInput, error) {
	in := &deniedInput{read: map[string]map[string]float64{}, truncated: map[string]map[string]bool{}, series: map[string]*deniedSeries{}}
	groups := map[string]bool{}
	for _, g := range c.Config.Groups {
		groups[g.Name] = true
	}
	covered := func(m record.Metric) bool {
		return m.From == record.KindHTTPDenied && slices.Contains(c.Config.Sources, m.Source) && finiteNonNeg(m.Value)
	}
	get := func(src, g string) *deniedSeries {
		k := src + ":" + g
		s := in.series[k]
		if s == nil {
			s = &deniedSeries{wins: map[time.Time]deniedWinVal{}, days: map[string]float64{}, status: map[string]map[string]float64{}}
			in.series[k] = s
		}
		return s
	}
	read := func(name string, fn func(m record.Metric)) error {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: name, From: from, To: to, Sources: c.Config.Sources})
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
	if err := read(cwlogs.MetricDeniedHours, func(m record.Metric) {
		if m.Value > 0 {
			setDay(in.read, m.Source, m.Date, m.Value)
		}
	}); err != nil {
		return nil, err
	}
	if err := read(cwlogs.MetricDeniedTruncated, func(m record.Metric) {
		if m.Value > 0 {
			if in.truncated[m.Source] == nil {
				in.truncated[m.Source] = map[string]bool{}
			}
			in.truncated[m.Source][m.Date] = true
		}
	}); err != nil {
		return nil, err
	}
	for _, name := range []string{cwlogs.MetricDeniedWindow, cwlogs.MetricDeniedWindowSources, cwlogs.MetricDeniedWindowPerSource} {
		if err := read(name, func(m record.Metric) {
			g, start, ok := parseDeniedWindowKey(m.Date, m.Key, groups)
			if !ok {
				return
			}
			s := get(m.Source, g)
			v := s.wins[start]
			switch name {
			case cwlogs.MetricDeniedWindow:
				v.n = m.Value
			case cwlogs.MetricDeniedWindowSources:
				v.s = m.Value
			default:
				v.per = m.Value
			}
			s.wins[start] = v
		}); err != nil {
			return nil, err
		}
	}
	if err := read(cwlogs.MetricDeniedDay, func(m record.Metric) {
		if groups[m.Key] {
			get(m.Source, m.Key).days[m.Date] = m.Value
		}
	}); err != nil {
		return nil, err
	}
	if err := read(cwlogs.MetricDeniedStatus, func(m record.Metric) {
		g, st, ok := strings.Cut(m.Key, "|")
		if code, err := strconv.Atoi(st); !ok || !groups[g] || err != nil || !slices.Contains(c.Config.Statuses, code) {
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
	return in, nil
}

// deniedBand は 1 つの時の平常帯。
type deniedBand struct {
	n, s     float64
	days     int // 平常帯に数えた読んだ日
	overDays int // 帯に入れた印のある日 (半分以上のときだけ)
}

// deniedJudge は (ソース, 束) の判定 (印を日の順に作り直しながら)。
type deniedJudge struct {
	cfg    config.EndpointDeniedSpike
	read   map[string]float64
	series *deniedSeries
	marks  map[time.Time]bool // 印のある時 (時の頭)
}

func hourValue(s *deniedSeries, h time.Time) deniedWinVal { return s.wins[h] }

// band は day の、時 h の平常帯。
func (j *deniedJudge) band(day string, h time.Time) deniedBand {
	var b deniedBand
	var marked []deniedWinVal
	var plain []deniedWinVal
	for _, bd := range baseDates(day, j.cfg.BaselineDays) {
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
func (j *deniedJudge) windowBand(day string, start time.Time) deniedBand {
	b := j.band(day, start.Truncate(time.Hour))
	if start.Minute() != 0 {
		b2 := j.band(day, start.Truncate(time.Hour).Add(time.Hour))
		b.n, b.s = math.Max(b.n, b2.n), math.Max(b.s, b2.s)
		b.overDays = max(b.overDays, b2.overDays)
	}
	return b
}

func (j *deniedJudge) volume(v deniedWinVal, b deniedBand) bool {
	return v.n >= j.cfg.MinCount && v.n >= j.cfg.BandFactor*math.Max(b.n, 1)
}

func (j *deniedJudge) manySources(v deniedWinVal, b deniedBand) bool {
	return v.s >= j.cfg.MinSources && v.s >= j.cfg.SourcesFactor*math.Max(b.s, 1)
}

// windowsOn は day に始まる窓の始まり (時刻の順)。
func (j *deniedJudge) windowsOn(day string) []time.Time {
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
func (j *deniedJudge) mark(day string) {
	for _, start := range j.windowsOn(day) {
		v := j.series.wins[start]
		if j.volume(v, j.windowBand(day, start)) {
			for h := start.Truncate(time.Hour); h.Before(start.Add(time.Hour)); h = h.Add(time.Hour) {
				j.marks[h] = true
			}
		}
	}
}

// deniedHit は超えた窓 1 つ。
type deniedHit struct {
	start time.Time
	v     deniedWinVal
	band  deniedBand
	sev   Severity
}

// EvaluateWithNotes は Evaluate と同じ観測に、coverage.notes の注記 (平常帯の蓄積待ち) を添えて返す (Noter)。
func (c EndpointDeniedSpike) EvaluateWithNotes(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []string, error) {
	dates := windowDates(w)
	if len(dates) == 0 || c.Disabled() != "" {
		return nil, nil, nil
	}
	first := addDays(dates[0], -1) // 前の日から続く一続きの始まりを見る
	rebuild := addDays(first, -c.Config.RebuildDays())
	in, err := c.load(ctx, q, addDays(rebuild, -c.Config.BaselineDays), dates[len(dates)-1])
	if err != nil {
		return nil, nil, err
	}
	evalDates := map[string]bool{}
	for _, d := range dates {
		evalDates[d] = true
	}
	keys := make([]string, 0, len(in.series))
	for k := range in.series {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var obs []Observation
	var notes []string
	for _, k := range keys {
		src, group, _ := strings.Cut(k, ":")
		j := &deniedJudge{cfg: c.Config, read: in.read[src], series: in.series[k], marks: map[time.Time]bool{}}
		// 印を日の順に作り直す (判定する日の前の日まで)
		for d := rebuild; d < first; d = addDays(d, 1) {
			j.mark(d)
		}
		var hits []deniedHit
		for d := first; d <= dates[len(dates)-1]; d = addDays(d, 1) {
			for _, start := range j.windowsOn(d) {
				v := j.series.wins[start]
				b := j.windowBand(d, start)
				if !j.volume(v, b) {
					continue
				}
				if b.days < c.Config.MinBaselineDays {
					if evalDates[d] {
						note := fmt.Sprintf("%s: %s の %s の %s は平常帯の蓄積待ち (読んだ日 %d / %d。あと %d 日)", endpointDeniedSpikeName, d, src, group, b.days, c.Config.MinBaselineDays, c.Config.MinBaselineDays-b.days)
						if !slices.Contains(notes, note) {
							notes = append(notes, note)
						}
					}
					continue
				}
				sev := Medium
				if j.manySources(v, b) {
					sev = High
				}
				hits = append(hits, deniedHit{start: start, v: v, band: b, sev: sev})
			}
			j.mark(d)
		}
		byDay := map[string][]deniedHit{}
		var runDay string
		var last time.Time
		for _, h := range hits {
			if runDay == "" || h.start.Sub(last) > time.Hour {
				runDay = h.start.Format(record.DateLayout)
			}
			last = h.start
			byDay[runDay] = append(byDay[runDay], h)
		}
		days := map[string]bool{}
		for d, hs := range byDay {
			for _, h := range hs {
				if evalDates[h.start.Format(record.DateLayout)] {
					days[d] = true
				}
			}
		}
		dayTotals := map[string][2]float64{}
		for _, d := range dates {
			if j.read[d] < 24 {
				continue // 読み終えていない日は日の判定をしない
			}
			var vals []float64
			for _, bd := range baseDates(d, c.Config.BaselineDays) {
				if j.read[bd] > 0 {
					vals = append(vals, j.series.days[bd])
				}
			}
			if len(vals) < c.Config.MinBaselineDays {
				continue
			}
			n, med := j.series.days[d], median(vals)
			if n >= c.Config.MinDayCount && n > c.Config.DayFactor*med {
				dayTotals[d] = [2]float64{n, med}
				days[d] = true
			}
		}
		ds := make([]string, 0, len(days))
		for d := range days {
			ds = append(ds, d)
		}
		sort.Strings(ds)
		for _, d := range ds {
			obs = append(obs, c.observe(src, group, d, byDay[d], dayTotals[d], in))
		}
	}
	return obs, notes, nil
}

func (c EndpointDeniedSpike) observe(src, group, day string, hits []deniedHit, dayTotal [2]float64, in *deniedInput) Observation {
	sev := Severity("")
	reasons := map[string]bool{}
	var hours []string
	var worst *deniedHit
	for i, h := range hits {
		reasons[deniedReasonVolume] = true
		if h.sev == High {
			reasons[deniedReasonSources] = true
		}
		if h.sev.Rank() > sev.Rank() {
			sev = h.sev
		}
		hm := h.start.Format("15:04")
		if h.start.Format(record.DateLayout) != day {
			hm = h.start.Format("2006-01-02T15:04")
		}
		hours = append(hours, hm)
		if worst == nil || h.sev.Rank() > worst.sev.Rank() || h.sev == worst.sev && h.v.n > worst.v.n {
			worst = &hits[i]
		}
	}
	if dayTotal[0] > 0 {
		reasons[deniedReasonDay] = true
		if sev == "" {
			sev = Medium
		}
	}
	sort.Strings(hours)
	rs := sortedKeys(reasons)
	data := map[string]any{"source": src, "group": group, "date": day, "reasons": rs,
		"min_count": c.Config.MinCount, "band_factor": c.Config.BandFactor, "min_sources": c.Config.MinSources, "sources_factor": c.Config.SourcesFactor,
		"baseline_days": c.Config.BaselineDays}
	if len(hours) > 0 {
		data["hours"] = hours
	}
	if st := in.series[src+":"+group].status[day]; len(st) > 0 {
		data["statuses"] = st
	}
	if in.truncated[src][day] {
		data["truncated"] = true
	}
	summary := fmt.Sprintf("入口の拒否の急増: %s の束 %s (%s)", day, group, src)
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
	if dayTotal[0] > 0 {
		data["day_count"], data["day_median"], data["min_day_count"], data["day_factor"] = dayTotal[0], dayTotal[1], c.Config.MinDayCount, c.Config.DayFactor
		summary += fmt.Sprintf("。日の件数 %.0f (平常の中央値 %.0f)", dayTotal[0], dayTotal[1])
	}
	return Observation{Check: endpointDeniedSpikeName, Key: src + ":" + group + "|" + day, Severity: sev, Summary: summary,
		Fingerprint: fingerprint(sev, nil, strings.Join(rs, ",")), Data: data}
}
