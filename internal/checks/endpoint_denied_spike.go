package checks

import (
	"context"
	"slices"
	"sort"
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

func (c EndpointDeniedSpike) spec() spikeSpec {
	return spikeSpec{sources: c.Config.Sources, groups: c.Config.Groups, statuses: c.Config.Statuses,
		hours: cwlogs.MetricDeniedHours, truncated: cwlogs.MetricDeniedTruncated, window: cwlogs.MetricDeniedWindow, windowSources: cwlogs.MetricDeniedWindowSources,
		windowPerSource: cwlogs.MetricDeniedWindowPerSource, day: cwlogs.MetricDeniedDay, status: cwlogs.MetricDeniedStatus}
}

func (c EndpointDeniedSpike) params() spikeParams {
	d := c.Config
	return spikeParams{baselineDays: d.BaselineDays, minBaselineDays: d.MinBaselineDays, minCount: d.MinCount, bandFactor: d.BandFactor,
		minSources: d.MinSources, sourcesFactor: d.SourcesFactor, minDayCount: d.MinDayCount, dayFactor: d.DayFactor}
}

// EvaluateWithNotes は Evaluate と同じ観測に、coverage.notes の注記 (平常帯の蓄積待ち) を添えて返す (Noter)。
func (c EndpointDeniedSpike) EvaluateWithNotes(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []string, error) {
	// hourly はいつも前の日も評価する (ADR 0147)。注記は窓の日だけ (r.own)
	dates, own := hourlyDates(w), ownDates(w)
	if len(dates) == 0 || c.Disabled() != "" {
		return nil, nil, nil
	}
	p := c.params()
	r := newSpikeRange(dates, own, p.baselineDays)
	in, err := c.spec().load(ctx, q, addDays(r.rebuild, -p.baselineDays), r.last())
	if err != nil {
		return nil, nil, err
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
		j := &spikeJudge{p: p, read: in.read[src], series: in.series[k], marks: map[time.Time]bool{}}
		hits := j.windowHits(r, func(day string, start time.Time, v spikeWin, b spikeBand) (spikeHit, bool) {
			if !j.volume(v, b) {
				return spikeHit{}, false
			}
			if b.days < p.minBaselineDays {
				if note := spikeWaiting(endpointDeniedSpikeName, day, src, group, b.days, p.minBaselineDays); r.own[day] && !slices.Contains(notes, note) {
					notes = append(notes, note)
				}
				return spikeHit{}, false
			}
			h := spikeHit{group: group, start: start, v: v, band: b, sev: Medium, volume: true, many: j.manySources(v, b)}
			if h.many {
				h.sev = High
			}
			return h, true
		})
		byDay, totals := spikeByDay(hits, r.eval), j.dayTotals(dates)
		for _, d := range spikeDays(byDay, totals) {
			obs = append(obs, spikeObserve(endpointDeniedSpikeName, "入口の拒否の急増", src, group, d, byDay[d], totals[d], p, in))
		}
	}
	return obs, notes, nil
}
