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
	"github.com/CircleAround/arata/internal/store"
)

// EndpointErrorSpike は、入口の束ごとの 5xx の急増と新しい種類を報告する (ADR 0145)。
// ソースと束は endpoint_denied_spike のもの。窓・平常帯・超えた印・日の判定・Key の部品も同じ (endpoint_spike.go)。
//
// 決定 (ADR 0145):
//   - 件数の条件 → medium、送り元の数も超えれば high。endpoint_error_spike.endpoints の行に severity を書いた束は、件数の条件だけでその重大度 (送り元の数を問わない)
//   - endpoint_error_spike.endpoints の行に min_count を書いた束だけ、平常帯の 1 の下支えを外す (平常帯が 0 なら min_count の件数で鳴る)
//   - 新しい種類: 平常帯の日に 1 度も出ていないステータスが窓に new_status_min_count 件以上 → medium。そのステータスを数えて読んだ日が
//     min_baseline_days に満たない間は鳴らさない (後から error_statuses に足したステータスも、足した日から数え直す)
//   - 同じソースの同じ窓で merge_min_groups 以上の束が超えたら、Key <ソース>:*|<日> の 1 つにまとめる。まとめた窓に入った束の、
//     その窓に続く (始まりの差が 60 分以内の) 前後の窓も、まとめに入れる (同じ障害の始まりと終わりを束ごとに出さない)
//   - data と summary に、件数と送り元の数を必ず両方出す
type EndpointErrorSpike struct {
	Config config.EndpointErrorSpike
	Denied config.EndpointDeniedSpike
}

const (
	endpointErrorSpikeName = "endpoint_error_spike"
	errorReasonNewStatus   = "new_status"
	errorMergedGroup       = "*" // まとめの束の名前 (設定の束の名前には使えない文字)
	errorSpikeTitle        = "入口の 5xx の急増"
)

func (EndpointErrorSpike) Name() string         { return endpointErrorSpikeName }
func (EndpointErrorSpike) Cadence() Cadence     { return Hourly }
func (EndpointErrorSpike) Mode() Mode           { return ModeEvent }
func (EndpointErrorSpike) Needs() []record.Kind { return []record.Kind{record.KindHTTPDenied} }

// Disabled は、error_statuses を書いていないとき (既定) に理由を返す (ADR 0014)。
func (c EndpointErrorSpike) Disabled() string {
	if len(c.Config.ErrorStatuses) == 0 || len(c.Denied.Sources) == 0 || len(c.Denied.Groups) == 0 {
		return "checks." + endpointErrorSpikeName + ".error_statuses is empty (nothing to count; see `arata help ai playbook " + endpointErrorSpikeName + "`)"
	}
	return ""
}

func (c EndpointErrorSpike) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	obs, _, err := c.EvaluateWithNotes(ctx, q, w, al)
	return obs, err
}

// statuses は日の値に出うるステータス (alb_own_errors なら ALB 自身の 502・503・504 も)。
func (c EndpointErrorSpike) statuses() []int {
	out := slices.Clone(c.Config.ErrorStatuses)
	if c.Config.ALBOwnErrors {
		out = append(out, config.ALBOwnErrorStatuses...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (c EndpointErrorSpike) spec() spikeSpec {
	return spikeSpec{sources: c.Denied.Sources, groups: c.Denied.Groups, statuses: c.statuses(), hoursByStatus: true,
		hours: cwlogs.MetricErrorHours, truncated: cwlogs.MetricErrorTruncated, window: cwlogs.MetricErrorWindow, windowSources: cwlogs.MetricErrorWindowSources,
		windowPerSource: cwlogs.MetricErrorWindowPerSource, day: cwlogs.MetricErrorDay, status: cwlogs.MetricErrorStatus,
		sourcesDay: cwlogs.MetricErrorSourcesDay, windowStatus: cwlogs.MetricErrorWindowStatus}
}

// params は束の閾値 (上書きを当てたもの)。
func (c EndpointErrorSpike) params(group string) spikeParams {
	d := c.Config
	p := spikeParams{baselineDays: d.BaselineDays, minBaselineDays: d.MinBaselineDays, minCount: d.MinCount, bandFactor: d.BandFactor,
		minSources: d.MinSources, sourcesFactor: d.SourcesFactor, minDayCount: d.MinDayCount, dayFactor: d.DayFactor}
	if o, ok := d.Override(group); ok && o.MinCount > 0 {
		p.minCount, p.noFloor = o.MinCount, true
	}
	return p
}

// errorSeries は (ソース, 束) の判定の途中の結果。
type errorSeries struct {
	group  string
	hits   []spikeHit
	totals map[string]spikeDayTotal
}

// EvaluateWithNotes は Evaluate と同じ観測に、coverage.notes の注記 (平常帯の蓄積待ち、行の上限) を添えて返す (Noter)。
func (c EndpointErrorSpike) EvaluateWithNotes(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []string, error) {
	// hourly はいつも前の日も評価する (ADR 0147)。注記は窓の日だけ (r.own)
	dates, own := hourlyDates(w), ownDates(w)
	if len(dates) == 0 || c.Disabled() != "" {
		return nil, nil, nil
	}
	r := newSpikeRange(dates, own, c.Config.BaselineDays)
	in, err := c.spec().load(ctx, q, addDays(r.rebuild, -c.Config.BaselineDays), r.last())
	if err != nil {
		return nil, nil, err
	}
	var obs []Observation
	var notes []string
	note := func(s string) {
		if !slices.Contains(notes, s) {
			notes = append(notes, s)
		}
	}
	sources := slices.Clone(c.Denied.Sources)
	sort.Strings(sources)
	for _, src := range sources {
		for _, d := range dates {
			if in.truncated[src][d] && own[d] {
				note(fmt.Sprintf("%s: %s の %s は行の上限に当たった部品がある (5xx の件数と送り元の数は下限)", endpointErrorSpikeName, d, src))
			}
		}
		var series []errorSeries
		for _, g := range c.Denied.Groups {
			if s := in.series[src+":"+g.Name]; s != nil {
				series = append(series, c.judge(src, g.Name, r, in, note))
			}
		}
		sort.Slice(series, func(a, b int) bool { return series[a].group < series[b].group })
		obs = append(obs, c.report(src, series, r, in)...)
	}
	return obs, notes, nil
}

func (c EndpointErrorSpike) judge(src, group string, r spikeRange, in *spikeInput, note func(string)) errorSeries {
	p := c.params(group)
	over, _ := c.Config.Override(group)
	j := &spikeJudge{p: p, read: in.read[src], series: in.series[src+":"+group], marks: map[time.Time]bool{}}
	hits := j.windowHits(r, func(day string, start time.Time, v spikeWin, b spikeBand) (spikeHit, bool) {
		h := spikeHit{group: group, start: start, v: v, band: b, sev: Medium}
		waiting := func(what string, have int) {
			if r.own[day] {
				note(spikeWaiting(endpointErrorSpikeName, day, src, what, have, p.minBaselineDays))
			}
		}
		if j.volume(v, b) {
			if b.days < p.minBaselineDays {
				waiting(group, b.days)
			} else {
				h.volume, h.many = true, j.manySources(v, b)
				switch {
				case over.Severity != "":
					h.sev = Severity(over.Severity)
				case h.many:
					h.sev = High
				}
			}
		}
		for _, st := range sortedStatuses(j.series.winSt[start]) {
			n := j.series.winSt[start][st]
			if n < c.Config.NewStatusMinCount {
				continue
			}
			have, seen := 0, false
			for _, bd := range baseDates(day, p.baselineDays) {
				if in.readStatus[src+"|"+st][bd] > 0 {
					have++
					seen = seen || j.series.status[bd][st] > 0
				}
			}
			switch {
			case seen:
			case have < p.minBaselineDays:
				waiting(group+" の新しい種類 ("+st+")", have)
			default:
				if h.fresh == nil {
					h.fresh = map[string]float64{}
				}
				h.fresh[st] = n
			}
		}
		return h, h.volume || len(h.fresh) > 0
	})
	return errorSeries{group: group, hits: hits, totals: j.dayTotals(r.dates)}
}

func sortedStatuses(m map[string]float64) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// report はソース 1 つの観測を作る (多くの束のまとめを含む。ADR 0145 の 4 節)。
func (c EndpointErrorSpike) report(src string, series []errorSeries, r spikeRange, in *spikeInput) []Observation {
	groupsAt := map[time.Time]int{}
	for _, s := range series {
		for _, h := range s.hits {
			groupsAt[h.start]++
		}
	}
	wide := func(h spikeHit) bool { return groupsAt[h.start] >= c.Config.MergeMinGroups }
	var merged []spikeHit
	for i := range series {
		var own []spikeHit
		for _, run := range spikeRuns(series[i].hits) {
			if slices.ContainsFunc(run, wide) {
				merged = append(merged, run...)
			} else {
				own = append(own, run...)
			}
		}
		series[i].hits = own
	}
	sort.SliceStable(merged, func(a, b int) bool { return merged[a].start.Before(merged[b].start) })
	mergedDays := spikeByDay(merged, r.eval)

	var obs []Observation
	inMerged := map[string]map[string]bool{} // 日 → まとめに入った束
	for d, hs := range mergedDays {
		inMerged[d] = map[string]bool{}
		for _, h := range hs {
			inMerged[d][h.group] = true
		}
	}
	mergedTotals := map[string]map[string]spikeDayTotal{}
	for _, s := range series {
		byDay := spikeByDay(s.hits, r.eval)
		for _, d := range spikeDays(byDay, s.totals) {
			if len(byDay[d]) == 0 && inMerged[d][s.group] {
				// その日の急増はまとめが受け持つ。日の判定だけを束ごとに出し直さない
				if mergedTotals[d] == nil {
					mergedTotals[d] = map[string]spikeDayTotal{}
				}
				mergedTotals[d][s.group] = s.totals[d]
				continue
			}
			obs = append(obs, c.observe(src, s.group, d, byDay[d], s.totals[d], in))
		}
	}
	for _, d := range spikeDays(mergedDays, nil) {
		obs = append(obs, c.observeMerged(src, d, mergedDays[d], mergedTotals[d], in))
	}
	return obs
}

func (c EndpointErrorSpike) observe(src, group, day string, hits []spikeHit, total spikeDayTotal, in *spikeInput) Observation {
	o := spikeObserve(endpointErrorSpikeName, errorSpikeTitle, src, group, day, hits, total, c.params(group), in)
	fresh := map[string]float64{}
	for _, h := range hits {
		for st, n := range h.fresh {
			fresh[st] = math.Max(fresh[st], n)
		}
		if in.truncated[src][h.start.Format(record.DateLayout)] {
			o.Data["truncated"] = true
		}
	}
	if per, ok := o.Data["max_per_source"]; ok {
		o.Summary += fmt.Sprintf("。1 つの送り元の最大 %.0f 件", per)
	}
	if total.n > 0 {
		o.Data["day_sources"] = total.sources
		o.Summary += fmt.Sprintf("。日の送り元 %.0f", total.sources)
	}
	if len(fresh) > 0 {
		o.Data["new_statuses"], o.Data["new_status_min_count"] = fresh, c.Config.NewStatusMinCount
		o.Summary += "。新しい種類 " + strings.Join(sortedStatuses(fresh), "・")
	}
	if o.Data["truncated"] == true {
		o.Summary += "。行の上限に当たったので件数と送り元の数は下限"
	}
	return o
}

// observeMerged は多くの束をまとめた観測。count は最も多い窓の束の合計、sources は束の中の最大
// (束をまたいだ異なる送り元の数は日の値から分からないので、下限)。束ごとの値は groups に並べる。
func (c EndpointErrorSpike) observeMerged(src, day string, hits []spikeHit, totals map[string]spikeDayTotal, in *spikeInput) Observation {
	byGroup := map[string][]spikeHit{}
	byStart := map[time.Time][]spikeHit{}
	hours := map[string]bool{}
	for _, h := range hits {
		byGroup[h.group] = append(byGroup[h.group], h)
		byStart[h.start] = append(byStart[h.start], h)
		hours[spikeHour(h.start, day)] = true
	}
	var worst time.Time
	var count, sources, per float64
	for _, h := range hits { // 始まりの順。同じ合計なら早い方
		at := byStart[h.start]
		if len(at) < c.Config.MergeMinGroups {
			continue
		}
		var n, s, m float64
		for _, x := range at {
			n, s, m = n+x.v.n, math.Max(s, x.v.s), math.Max(m, x.v.per)
		}
		if n > count {
			worst, count, sources, per = h.start, n, s, m
		}
	}
	names := make([]string, 0, len(byGroup))
	for g := range byGroup {
		names = append(names, g)
	}
	sort.Strings(names)
	sev := Severity("")
	reasons := map[string]bool{}
	statuses := map[string]float64{}
	truncated := false
	groups := make([]map[string]any, 0, len(names))
	parts := make([]string, 0, len(names))
	for _, g := range names {
		o := c.observe(src, g, day, byGroup[g], totals[g], in)
		if o.Severity.Rank() > sev.Rank() {
			sev = o.Severity
		}
		row := map[string]any{"group": g, "severity": string(o.Severity)}
		for _, k := range []string{"count", "sources", "max_per_source", "band_count", "band_sources", "window_start", "reasons", "new_statuses", "day_count", "day_sources", "day_median"} {
			if v, ok := o.Data[k]; ok {
				row[k] = v
			}
		}
		groups = append(groups, row)
		for _, x := range o.Data["reasons"].([]string) {
			reasons[x] = true
		}
		if st, ok := o.Data["statuses"].(map[string]float64); ok {
			for k, n := range st {
				statuses[k] += n
			}
		}
		truncated = truncated || o.Data["truncated"] == true
		parts = append(parts, fmt.Sprintf("%s %.0f 件・送り元 %.0f", g, o.Data["count"], o.Data["sources"]))
	}
	rs := sortedKeys(reasons)
	data := map[string]any{"source": src, "group": errorMergedGroup, "date": day, "reasons": rs, "hours": sortedKeys(hours), "groups": groups,
		"window_start": worst.Format(time.RFC3339), "window_end": worst.Add(time.Hour).Format(time.RFC3339),
		"count": count, "sources": sources, "max_per_source": per, "merge_min_groups": c.Config.MergeMinGroups, "baseline_days": c.Config.BaselineDays}
	if len(statuses) > 0 {
		data["statuses"] = statuses
	}
	summary := fmt.Sprintf("%s: %s の %s 個の束 (%s)。%s からの 60 分に合わせて %.0f 件・送り元 %.0f 以上。束ごとの最も重い窓: %s", errorSpikeTitle, day, strconv.Itoa(len(names)), src,
		worst.Format("2006-01-02 15:04"), count, sources, strings.Join(parts, "、"))
	if truncated {
		data["truncated"] = true
		summary += "。行の上限に当たったので件数と送り元の数は下限"
	}
	return Observation{Check: endpointErrorSpikeName, Key: src + ":" + errorMergedGroup + "|" + day, Severity: sev, Summary: summary,
		Fingerprint: fingerprint(sev, nil, strings.Join(rs, ",")), Data: data, grow: replaceSameDay("date")}
}
