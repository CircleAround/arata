package checks

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/iporgs"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// signup_burst の登録の全体の急な増え (total_surge。ADR 0176)。材料は cwlogs の signup_ok_part・signup_ok_spread (クエリは変えない)。
//
// 決定:
//   - 窓は読む単位 (部品) ずつずらし、全部の部品を読めた窓だけを見る。窓は始まりの日に属する
//   - 平常は、同じ時刻の直近 14 日の中央値 (7 日に満たなければ判定しない) と、同じ曜日・同じ時刻の 4 週の中央値 (2 週に満たなければ使わない) の**大きいほう**
//   - medium だけ。Key は `total=<ソース>|<日>`。1 つの時 (窓の始まりの時) には、**最初に超えた窓**を 1 つ残す。
//     窓は始まりの順に読み終わるので、回す間隔を変えても同じ窓になる (いちばん多い窓にすると、途中で知らせた回の数が残り、間隔で変わる)
//   - 行の上限で切れた窓は、数が下限なので判定には使い (truncated)、平常には使わない

// signupTotalKeyPrefix は全体の増えの Key の接頭辞。
const signupTotalKeyPrefix = "total="

const (
	totalByFactor   = "factor"
	totalByMinCount = "min_count"
	// maxRelatedKeys は data に並べる、同じ日のほかの指摘の数。
	maxRelatedKeys = 10
)

// totalVia は 1 つの方法の、窓の数と平常。
type totalVia struct {
	Count    float64 `json:"count"`
	Baseline float64 `json:"baseline"`
}

// totalHour は、1 つの時に始まる窓のうち、最初に超えた窓。
type totalHour struct {
	Count     float64 `json:"count"`
	Baseline  float64 `json:"baseline"`
	Threshold float64 `json:"threshold"`
	Start     string  `json:"window_start"`
	// DecidedBy は、倍率で決まったか (factor)、平常が小さく下限だけで決まったか (min_count)。
	DecidedBy string `json:"decided_by"`
	Days      int    `json:"baseline_days"`
	Weeks     int    `json:"weekday_weeks"` // 0 は、同じ曜日の平常を使っていない
	Truncated bool   `json:"truncated,omitempty"`
	// Via は方法ごと (方法の無い登録は "-")。パスで数えるソースには無い。
	Via map[string]totalVia `json:"via,omitempty"`
	// 送り元の数。窓は部品をまたぐので、少なくとも (部品ごとの最大) と、多くても (部品ごとの和) で出す。分からなければ無い。
	SourcesMin float64 `json:"sources_min,omitempty"`
	SourcesMax float64 `json:"sources_max,omitempty"`
	TopMin     float64 `json:"top_source_min,omitempty"` // 1 つの送り元が、少なくともこの数を登録した
	// Origin は国外からの登録の数、OriginUnknown はそれが分からない理由 (countries を書いた時だけ、どちらか 1 つ。ADR 0179)。
	Origin        *totalOrigin `json:"origin,omitempty"`
	OriginUnknown string       `json:"origin_unknown,omitempty"`
}

func validTotalHour(h totalHour) bool {
	at, err := time.Parse(time.RFC3339, h.Start)
	if err != nil || at.UTC().Format(time.RFC3339) != h.Start || h.DecidedBy != totalByFactor && h.DecidedBy != totalByMinCount {
		return false
	}
	for v := range h.Via {
		if !cwlogs.ValidOKVia(v) {
			return false
		}
	}
	return h.OriginUnknown == "" || originReasons[h.OriginUnknown] != ""
}

// totalSeries は 1 つのソースの部品。同じ時に 2 つの長さがあれば (設定を変えた日)、1 時間のほうを使う。
type totalSeries struct {
	parts  map[time.Time]cwlogs.OKPart
	spread map[cwlogs.OKPartID]cwlogs.OKSpread
}

func newTotalSeries(parts []cwlogs.OKPart, spread map[cwlogs.OKPartID]cwlogs.OKSpread) totalSeries {
	s := totalSeries{parts: map[time.Time]cwlogs.OKPart{}, spread: spread}
	hours := map[time.Time]bool{}
	for _, p := range parts {
		if p.Length == store.PartHour {
			hours[p.Start] = true
		}
	}
	for _, p := range parts {
		if p.Length == store.PartHour || !hours[p.Start.Truncate(time.Hour)] {
			s.parts[p.Start] = p
		}
	}
	return s
}

// totalSum は 1 つの窓の和。
type totalSum struct {
	n                     float64
	cut, spread           bool
	via                   map[string]float64
	ipsMin, ipsMax, topIP float64
}

// sum は窓 [at, at+w) の和。読んでいない部品があれば ok=false。
func (s totalSeries) sum(at time.Time, w time.Duration) (v totalSum, ok bool) {
	v.via, v.spread = map[string]float64{}, true
	for end := at.Add(w); at.Before(end); {
		p, in := s.parts[at]
		if !in {
			return totalSum{}, false
		}
		v.n += p.Total
		v.cut = v.cut || p.Cut
		for k, n := range p.Via {
			v.via[k] += n
		}
		if x, in := s.spread[p.ID()]; in {
			v.ipsMin, v.ipsMax, v.topIP = math.Max(v.ipsMin, x.Sources), v.ipsMax+x.Sources, math.Max(v.topIP, x.Top)
		} else {
			v.spread = false
		}
		at = at.Add(p.Length)
	}
	return v, true
}

// judge は at に始まる窓 v を平常と比べる。days は平常に使えた日数 (足りなければ over=false)。
func (s totalSeries) judge(c config.SignupSurge, at time.Time, v totalSum) (h totalHour, days int, over bool) {
	w := c.WindowDuration()
	base := func(step, n int) []totalSum {
		var out []totalSum
		for i := 1; i <= n; i++ {
			if b, ok := s.sum(at.AddDate(0, 0, -step*i), w); ok && !b.cut {
				out = append(out, b)
			}
		}
		return out
	}
	mid := func(l []totalSum, get func(totalSum) float64) float64 {
		vals := make([]float64, len(l))
		for i, b := range l {
			vals[i] = get(b)
		}
		return median(vals)
	}
	daily, weekly := base(1, config.SignupSurgeBaselineDays), base(7, config.SignupSurgeWeeks)
	if len(daily) < config.SignupSurgeMinDays {
		return totalHour{}, len(daily), false
	}
	if len(weekly) < config.SignupSurgeMinWeeks {
		weekly = nil
	}
	normal := func(get func(totalSum) float64) float64 { return math.Max(mid(daily, get), mid(weekly, get)) }
	h = totalHour{Count: v.n, Baseline: normal(func(b totalSum) float64 { return b.n }), Start: at.UTC().Format(time.RFC3339), DecidedBy: totalByFactor,
		Days: len(daily), Weeks: len(weekly), Truncated: v.cut}
	h.Threshold = h.Baseline * c.Factor
	if h.Threshold < c.MinCount {
		h.DecidedBy, h.Threshold = totalByMinCount, c.MinCount
	}
	for k, n := range v.via {
		if h.Via == nil {
			h.Via = map[string]totalVia{}
		}
		h.Via[k] = totalVia{n, normal(func(b totalSum) float64 { return b.via[k] })}
	}
	if v.spread {
		h.SourcesMin, h.SourcesMax, h.TopMin = v.ipsMin, v.ipsMax, v.topIP
	}
	return h, len(daily), v.n >= c.MinCount && v.n > h.Baseline*c.Factor
}

// totalFinding は 1 つのソースの、1 日の結果。
type totalFinding struct {
	source, date string
	hours        map[string]totalHour
}

func (f totalFinding) key() string { return signupTotalKeyPrefix + f.source + "|" + f.date }

// evaluateTotal は登録の全体の増えを判定する。注記は own の日だけ。
func (c SignupBurst) evaluateTotal(ctx context.Context, q store.Query, dates []string, own map[string]bool) ([]totalFinding, []string, error) {
	if c.Config.TotalSurge == nil {
		return nil, nil, nil
	}
	cfg := *c.Config.TotalSurge
	counts, spreads := map[string][]record.Metric{}, map[string][]record.Metric{}
	for _, x := range []struct {
		name string
		into map[string][]record.Metric
	}{{cwlogs.MetricSignupOKPart, counts}, {cwlogs.MetricSignupOKSpread, spreads}} {
		// 終わりの日の窓は、次の日の部品にかかる
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: x.name, From: addDays(dates[0], -7*config.SignupSurgeWeeks), To: addDays(dates[len(dates)-1], 1)})
		if err != nil {
			return nil, nil, err
		}
		for _, m := range ms {
			if m.Value >= 0 && !math.IsInf(m.Value, 1) {
				x.into[m.Source] = append(x.into[m.Source], m)
			}
		}
	}
	origins, err := c.loadOrigins(ctx, q, dates[0], addDays(dates[len(dates)-1], 1))
	if err != nil {
		return nil, nil, err
	}
	var out []totalFinding
	var notes []string
	for _, src := range c.Config.TotalSources {
		s := newTotalSeries(cwlogs.ReadOKParts(counts[src]), cwlogs.ReadOKSpread(spreads[src]))
		note := func(f string, a ...any) { notes = append(notes, signupBurstName+": "+src+": "+fmt.Sprintf(f, a...)) }
		starts := map[string][]time.Time{}
		for at := range s.parts {
			starts[at.Format(record.DateLayout)] = append(starts[at.Format(record.DateLayout)], at)
		}
		for _, d := range dates {
			l, found := starts[d], totalFinding{src, d, map[string]totalHour{}}
			sort.Slice(l, func(i, j int) bool { return l[i].Before(l[j]) })
			young, fewest := 0, config.SignupSurgeMinDays
			for _, at := range l {
				v, ok := s.sum(at, cfg.WindowDuration())
				if !ok {
					continue // まだ先の部品を読んでいないか、読んでいない時にかかる (下の注記)
				}
				h, days, over := s.judge(cfg, at, v)
				if days < config.SignupSurgeMinDays {
					young, fewest = young+1, min(fewest, days)
				}
				if !over {
					continue
				}
				if hour := at.Format("15"); found.hours[hour].Start == "" {
					if o := origins[src]; o != nil {
						h.Origin, h.OriginUnknown = o.window(at, cfg.WindowDuration(), v.n, cfg.Countries)
					}
					found.hours[hour] = h
				}
			}
			if len(found.hours) > 0 {
				out = append(out, found)
			}
			if !own[d] {
				continue
			}
			if len(l) == 0 {
				note("%s の登録の全体の数を読んだ部品が無いので、急な増えを見ていない", d)
				continue
			}
			if gaps := totalGaps(s, l); len(gaps) > 0 {
				note("%s の %s 時 (UTC) に読んでいない部品があるので、そこにかかる窓の、登録の全体の急な増えを見ていない", d, strings.Join(gaps, "・"))
			}
			if young > 0 {
				note("%s の登録の全体の急な増えは、平常に使える日が %d 日に満たない窓 %d 個を判定していない (いちばん少ない窓で %d 日。あと %d 日)", d,
					config.SignupSurgeMinDays, young, fewest, config.SignupSurgeMinDays-fewest)
			}
		}
	}
	return out, notes, nil
}

// totalGaps は、部品の始まり l (1 日分。並んでいる) の日の、読んでいない部品のある時。最後に読んだ部品より後は、まだ読む前なので入れない。
func totalGaps(s totalSeries, l []time.Time) []string {
	var out []string
	last := l[len(l)-1]
	for h := dayOf(l[0]); !h.After(last); h = h.Add(time.Hour) {
		for at := h; at.Before(h.Add(time.Hour)) && !at.After(last); {
			p, ok := s.parts[at]
			if !ok {
				out = append(out, h.Format("15"))
				break
			}
			at = at.Add(p.Length)
		}
	}
	return out
}

// observeTotal は全体の増えの観測。related は同じ日のほかの指摘の Key。
func (c SignupBurst) observeTotal(f totalFinding, related []string) Observation {
	cfg, hours := c.Config.TotalSurge, sortedHours(f.hours)
	top := f.hours[hours[0]]
	for _, h := range hours[1:] {
		if f.hours[h].Count > top.Count {
			top = f.hours[h]
		}
	}
	data := map[string]any{"source": f.source, "date": f.date, "hours": hours, "by_hour": f.hours, "window": cfg.Window, "factor": cfg.Factor, "min_count": cfg.MinCount,
		"window_start": top.Start, "count": top.Count, "baseline": top.Baseline, "threshold": top.Threshold, "decided_by": top.DecidedBy}
	how := fmt.Sprintf("平常 %.4g 件の %.4g 倍を超えた", top.Baseline, cfg.Factor)
	if top.DecidedBy == totalByMinCount {
		how = fmt.Sprintf("平常 %.4g 件が小さいので、倍率でなく下限 %.0f 件だけで決まった", top.Baseline, cfg.MinCount)
	}
	if top.Truncated {
		data["truncated"] = true
		how += "。行の上限で切れた部品があり、数は少なくともこれだけ"
	}
	if len(top.Via) > 0 {
		data["via"] = top.Via
	}
	if top.SourcesMax > 0 {
		data["sources_min"], data["sources_max"], data["top_source_min"] = top.SourcesMin, top.SourcesMax, top.TopMin
		how += fmt.Sprintf("。異なる送り元は %.0f〜%.0f、いちばん多い送り元は少なくとも %.0f 件", top.SourcesMin, top.SourcesMax, top.TopMin)
	}
	if top.Origin != nil {
		data["origin"], data["attribution"] = top.Origin, iporgs.Attribution // 国の表の出典 (user_watch と同じ)
	} else if top.OriginUnknown != "" {
		data["origin_unknown"] = top.OriginUnknown
	}
	if len(cfg.Countries) > 0 {
		data["countries"] = cfg.Countries
	}
	how += originText(top)
	if len(related) > 0 {
		data["related_findings"] = related
	}
	summary := fmt.Sprintf("登録の全体の急な増え: %s で %s から %s の間に %.0f 件の登録の成功 (%s)。告知や広告による正規の増えのこともある", f.source, top.Start, cfg.Window, top.Count, how)
	return Observation{Check: signupBurstName, Key: f.key(), Severity: Medium, Summary: summary, Fingerprint: fingerprint(Medium, nil, "total"), Data: data,
		grow: growHours(f.hours, validTotalHour, func(all map[string]totalHour) Observation {
			return c.observeTotal(totalFinding{f.source, f.date, all}, related)
		})}
}

// relatedKeys は、日 date の観測の Key を並べる (多い時は前から maxRelatedKeys 件)。
func relatedKeys(obs []Observation, date string) []string {
	var out []string
	for _, o := range obs {
		if strings.HasSuffix(o.Key, "|"+date) {
			out = append(out, o.Key)
		}
	}
	sort.Strings(out)
	return out[:min(len(out), maxRelatedKeys)]
}
