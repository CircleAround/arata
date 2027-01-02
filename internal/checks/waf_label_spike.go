package checks

import (
	"context"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// WAFLabelSpike は、WAF のマネージドのルールグループのラベル (ATP・ACFP など) の時の数の急増を報告する (ADR 0106 の 3 節の 2 段目)。
// 材料は cwlogs の waf_label_hour (key = <WebACL>|<ラベル>|<時>。waf_managed_labels の collect: hourly のソースだけ)。Insights は流さない。
//
// 決定 (ADR 0106 の 3 節・6 節・追記):
//   - ラベルごとに、時の数 v (WebACL をまたいで足す) が、直近 baseline_days のうち平常帯に数える日の、同じ UTC の時の値の中央値 × factor
//     (下限 min_count) を超えた (v > しきい値) → medium。Key `<ラベル>|<日>`。証拠は超えた時 (hours)
//   - 平常帯に数える日: waf_managed_labels のソースを読んだ日 (lines_total。ADR 0090) のうち、そのソースが時の値を書き始めた日 (どれかのラベルの
//     waf_label_hour の最初の日) 以後で、かつラベルの名前空間 (awswaf:managed:aws:<atp|acfp|…>:) のどれかのラベルが初めて付いた日以後
//     (グループを入れる前の 0 で平常を下げない)。名前空間の無いラベル (token など) は、数えるどれかのラベルが初めて付いた日から。
//     数えた日が min_baseline_days に満たない間は判定せず、下限を超える時があれば coverage.notes に残りの日数を出す
//   - 同じ日に signup_burst の finding があれば related に signup_burst。ACFP のラベルなら data に with_signup_burst: true
//     (signup_waf_risk は段 6 で足す)。重大度は上げない (Count で入れた直後のラベルの数は、アプリの作りで大きく揺れる)
type WAFLabelSpike struct {
	Config  config.WAFLabelSpike
	Managed config.WAFManagedLabels
	// Signup は signup_burst の設定 (同じ日の登録の集中を related で指す)。sources も path_sources も空なら指さない。
	Signup config.SignupBurst
}

const wafLabelSpikeName = "waf_label_spike"

func (WAFLabelSpike) Name() string         { return wafLabelSpikeName }
func (WAFLabelSpike) Cadence() Cadence     { return Hourly }
func (WAFLabelSpike) Mode() Mode           { return ModeEvent }
func (WAFLabelSpike) Needs() []record.Kind { return []record.Kind{record.KindWAFAction} }

// Disabled は、判定するラベルが無いとき (既定) に理由を返す (ADR 0014)。
func (c WAFLabelSpike) Disabled() string {
	if len(c.Config.Labels) == 0 {
		return "checks." + wafLabelSpikeName + ".labels is empty (nothing to judge; see `arata help ai playbook " + wafLabelSpikeName + "`)"
	}
	return ""
}

func (c WAFLabelSpike) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	obs, _, err := c.EvaluateWithNotes(ctx, q, w, al)
	return obs, err
}

// wafLabelNamespace はラベルの名前空間 (awswaf:managed:aws:<名前空間>: の名前空間。無ければ "")。
func wafLabelNamespace(label string) string {
	const p = "awswaf:managed:aws:"
	if !strings.HasPrefix(label, p) {
		return ""
	}
	ns, _, ok := strings.Cut(strings.TrimPrefix(label, p), ":")
	if !ok {
		return ""
	}
	return ns
}

// labelSpikeInput は判定の材料。
type labelSpikeInput struct {
	hours     series            // 日 → <ラベル>|<時> → 数 (WebACL をまたいで足す)
	read      map[string]bool   // ソースを読み、そのソースが時の値を書き始めた後の日
	nsStart   map[string]string // 名前空間 → どれかのラベルが初めて付いた日 ("" は数えるどれかのラベル)
	collected map[string]map[string]bool
	sources   []string // ラベルの時の値を書いたソース
	parts     wafHours
}

func (c WAFLabelSpike) load(ctx context.Context, q store.Query, to string) (*labelSpikeInput, error) {
	in := &labelSpikeInput{hours: series{}, read: map[string]bool{}, nsStart: map[string]string{}, collected: map[string]map[string]bool{}}
	// 始まりの日を知るため、時の値は始めから読む (数えるラベルの時の値だけで、日に高々 60 × 24 × WebACL の数)
	hs, err := q.Metrics(ctx, store.MetricFilter{Metric: cwlogs.MetricWAFLabelHour, To: to})
	if err != nil {
		return nil, err
	}
	srcStart := map[string]string{}
	earlier := func(m map[string]string, k, d string) {
		if s, ok := m[k]; !ok || d < s {
			m[k] = d
		}
	}
	for _, m := range hs {
		if !c.Managed.Covers(m.Source) || !(m.Value > 0) || math.IsInf(m.Value, 1) {
			continue
		}
		p := strings.Split(m.Key, "|")
		if len(p) != 3 || !config.ValidWAFManagedLabel(p[1]) || !validHour(p[2]) {
			continue
		}
		earlier(srcStart, m.Source, m.Date)
		earlier(in.nsStart, "", m.Date)
		if ns := wafLabelNamespace(p[1]); ns != "" {
			earlier(in.nsStart, ns, m.Date)
		}
		if slices.Contains(c.Config.Labels, p[1]) {
			if in.hours[m.Date] == nil {
				in.hours[m.Date] = map[string]float64{}
			}
			in.hours[m.Date][p[1]+"|"+p[2]] += m.Value
		}
	}
	lt, err := q.Metrics(ctx, store.MetricFilter{Metric: cwlogs.MetricLinesTotal, To: to})
	if err != nil {
		return nil, err
	}
	for _, m := range lt {
		if s, ok := srcStart[m.Source]; ok && c.Managed.Covers(m.Source) && m.Date >= s && m.Value > 0 {
			in.read[m.Date] = true
		}
	}
	in.sources = sortedMapKeys(srcStart)
	return in, nil
}

// collectedFor は名前空間 ns の平常帯に数える日。
func (in *labelSpikeInput) collectedFor(ns string) (map[string]bool, string) {
	start, ok := in.nsStart[ns]
	if !ok {
		start = in.nsStart[""]
	}
	if m, ok := in.collected[ns]; ok {
		return m, start
	}
	m := map[string]bool{}
	for d := range in.read {
		if start != "" && d >= start {
			m[d] = true
		}
	}
	in.collected[ns] = m
	return m, start
}

// EvaluateWithNotes は Evaluate と同じ観測に、coverage.notes の注記 (平常帯の蓄積待ち) を添えて返す (Noter)。
func (c WAFLabelSpike) EvaluateWithNotes(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []string, error) {
	// hourly はいつも前の日も評価する (ADR 0147)。注記は窓の日だけ (own)
	dates, own := hourlyDates(w), ownDates(w)
	if len(dates) == 0 || len(c.Config.Labels) == 0 {
		return nil, nil, nil
	}
	in, err := c.load(ctx, q, dates[len(dates)-1])
	if err != nil {
		return nil, nil, err
	}
	if in.parts, err = loadWAFHours(ctx, q, cwlogs.MinutesWAFLines, dates[0], dates[len(dates)-1]); err != nil {
		return nil, nil, err
	}
	burst, err := c.signupDates(ctx, q, w, al)
	if err != nil {
		return nil, nil, err
	}
	b := c.Config.Baseline
	labels := append([]string(nil), c.Config.Labels...)
	sort.Strings(labels)
	var obs []Observation
	var notes []string
	for _, d := range dates {
		bds := baseDates(d, b.BaselineDays)
		waiting := map[string]bool{} // 名前空間 → 下限を超える時があるのに蓄積待ち
		for _, label := range labels {
			ns := wafLabelNamespace(label)
			collected, start := in.collectedFor(ns)
			var withData int
			for _, bd := range bds {
				if collected[bd] {
					withData++
				}
			}
			over := map[string]hourBand{}
			for k, v := range in.hours[d] {
				l, hour, _ := strings.Cut(k, "|")
				if l != label {
					continue
				}
				if withData < b.MinBaselineDays {
					if v > b.MinCount {
						waiting[ns] = true
					}
					continue
				}
				med := median(collectedVals(bds, collected, func(bd string) float64 { return in.hours[bd][k] }))
				thr := math.Max(med*b.Factor, b.MinCount)
				if v > thr {
					over[hour] = hourBand{Count: v, Median: med, Threshold: thr, hourPart: in.parts.of(d, hour, in.sources)}
				}
			}
			if withData < b.MinBaselineDays && waiting[ns] && own[d] {
				name := ns
				if name == "" {
					name = "名前空間の無いラベル"
				}
				note := fmt.Sprintf("%s: %s の %s のラベルの急増は平常帯の蓄積待ち (数えた日 %d / %d。あと %d 日)", wafLabelSpikeName, d, name, withData, b.MinBaselineDays, b.MinBaselineDays-withData)
				if !slices.Contains(notes, note) {
					notes = append(notes, note)
				}
			}
			if len(over) > 0 {
				obs = append(obs, c.observe(label, ns, d, start, over, burst[d]))
			}
		}
	}
	return obs, notes, nil
}

// signupDates は signup_burst の finding のある日。
func (c WAFLabelSpike) signupDates(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) (map[string]bool, error) {
	out := map[string]bool{}
	sb := SignupBurst{Config: c.Signup}
	if len(c.Signup.Sources) == 0 && len(c.Signup.PathSources) == 0 {
		return out, nil
	}
	obs, err := sb.Evaluate(ctx, q, w, al)
	if err != nil {
		return nil, err
	}
	for _, o := range obs {
		if d, ok := o.Data["date"].(string); ok {
			out[d] = true
		}
	}
	return out, nil
}

func (c WAFLabelSpike) observe(label, ns, date, start string, over map[string]hourBand, burst bool) Observation {
	hours := make([]string, 0, len(over))
	var total float64
	for h, b := range over {
		hours = append(hours, h)
		total += b.Count
	}
	sort.Strings(hours)
	b := c.Config.Baseline
	data := map[string]any{"label": label, "date": date, "hours": hours, "by_hour": over, "baseline_start": start,
		"factor": b.Factor, "min_count": b.MinCount, "baseline_days": b.BaselineDays}
	if ns != "" {
		data["namespace"] = ns
	}
	summary := fmt.Sprintf("WAF のラベルの急増: %s に %s の付いた要求が時間帯の平常帯を超えた (時 %s、超えた時の計 %.0f)", date, label, strings.Join(hours, "・"), total) + partialText(over)
	if burst {
		data["related"] = []string{signupBurstName}
		summary += "。同じ日に登録の集中がある (signup_burst)"
		if ns == "acfp" {
			data["with_signup_burst"] = true
		}
	}
	return Observation{Check: wafLabelSpikeName, Key: label + "|" + date, Severity: Medium, Summary: summary, Fingerprint: fingerprint(Medium, nil), Data: data,
		grow: growHours(over, nil, func(all map[string]hourBand) Observation { return c.observe(label, ns, date, start, all, burst) })}
}
