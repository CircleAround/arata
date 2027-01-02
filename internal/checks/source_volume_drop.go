package checks

import (
	"context"
	"fmt"
	"math"
	"sort"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/collect/cwmetrics"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// SourceVolumeDrop は cloudwatch-logs のソースの日の行の数が、平常から大きく減った日を報告する (ADR 0109)。
// ログの出力の停止・形の変更・書く側の権限の外れで、黙って見えなくなる形を拾う。
//
// 決定 (ADR 0109):
//   - 系列はソースごとの日の行の数 (lines_total)。評価する日は窓に重なる日のうち、読み終えた日 (lines_hours が 24) の最も新しい日。
//     その日に lines_total が無ければ 0 行 (行の無い日は Insights の結果に行が出ない)
//   - 平常帯は、前の baseline_days 日 (M14) と、同じ曜日の前の weekday_weeks 週 (MW) の、どちらも読み終えた日だけの中央値。
//     読み終えていない日は母数から外す (ADR 0090 と同じ考え)。比べるのは小さいほう (曜日の差の大きいアプリで週末に鳴らさない。見落とす向き)
//   - 行の数が平常帯の stop_ratio 以下で high (止まった)、drop_ratio 以下で medium。読み終えた日が 3 日から high、7 日から medium も判定する。
//     同じ曜日の点が min_weekday_points 未満の間は M14 だけと比べる (data.weekday が false)
//   - 平常帯が min_lines 未満のソースは判定しない
//   - モードは state で Key はソースの ID。Fingerprint は重大度だけ (続く間は still_open で、毎日は鳴らさない)。
//     判定できない (読み終えていない・平常帯が貯まっていない・少ない) ときは、開いている finding を観測し直して保つ
//     (読めなかったことを「戻った」と誤らない。posture と同じ。止まったまま中央値が下がっても resolved にしない)
type SourceVolumeDrop struct {
	Config config.SourceVolumeDrop
	// SameGroup は、量を比べないソース → 同じロググループを IncomingLogEvents で見るソース (engine が渡す。ADR 0154)。
	// 同じ指標を 2 つのソースで比べると、同じ急落が 2 件になるため。
	SameGroup map[string]string
}

// RiseKeyPrefix は急増の finding の Key の接頭辞 (rise:<ソース>。ADR 0138)。止まった・減ったの Key (ソースの名前) と別に開く。
const RiseKeyPrefix = "rise:"

func (SourceVolumeDrop) Name() string     { return "source_volume_drop" }
func (SourceVolumeDrop) Cadence() Cadence { return Daily }
func (SourceVolumeDrop) Mode() Mode       { return ModeState }

// Needs は無い。決定 (ADR 0109): このチェックは収集させず、ほかのチェックが形式の集計を流したときに残る日の値 (lines_total・lines_hours) を読む
// (Insights の読み取りを増やさない)。どのチェックも読まないソースは読み終えた日が無く、coverage.notes に出る
func (SourceVolumeDrop) Needs() []record.Kind { return nil }

// Disabled は sources が空 (既定) のときの理由 (Disabler。engine が skip にして coverage.checks_skipped に出す)。
func (c SourceVolumeDrop) Disabled() string {
	if len(c.Config.Sources) == 0 {
		return disabledSources(c.Name())
	}
	return ""
}

func (c SourceVolumeDrop) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	obs, _, err := c.EvaluateWithNotes(ctx, q, w, al)
	return obs, err
}

// volumeDay は 1 つのソースの 1 日の値。
type volumeDay struct {
	lines    float64
	complete bool
}

// EvaluateWithNotes は Evaluate と同じ観測に、coverage.notes の注記 (判定しなかったソースと理由) を添えて返す (Noter)。
func (c SourceVolumeDrop) EvaluateWithNotes(ctx context.Context, q store.Query, w collect.Window, _ *allowlist.List) ([]Observation, []string, error) {
	cfg := c.Config
	dates := windowDates(w)
	if len(cfg.Sources) == 0 || len(dates) == 0 {
		return nil, nil, nil
	}
	back := max(cfg.BaselineDays, 7*cfg.WeekdayWeeks)
	from, to := addDays(dates[0], -back), dates[len(dates)-1]
	days := map[string]map[string]*volumeDay{} // ソース → 日 → 値
	for _, name := range []string{cwlogs.MetricLinesTotal, cwlogs.MetricLinesHours} {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: name, From: from, To: to, Sources: cfg.Sources})
		if err != nil {
			return nil, nil, err
		}
		for _, m := range ms {
			if !cfg.Covers(m.Source) {
				continue
			}
			if days[m.Source] == nil {
				days[m.Source] = map[string]*volumeDay{}
			}
			d := days[m.Source][m.Date]
			if d == nil {
				d = &volumeDay{}
				days[m.Source][m.Date] = d
			}
			if name == cwlogs.MetricLinesTotal {
				d.lines += m.Value
			} else if m.Value >= 24 {
				d.complete = true
			}
		}
	}
	// 決定 (ADR 0136): 日の行の数 (lines_total) が残らないソースは、ロググループに届いた行の数 (incoming_events。CloudWatch の
	// IncomingLogEvents を engine が書く) で同じ判定をする。値のある日は読み終えた日 (engine は読み終えた日だけを書く)
	incoming := map[string]map[string]*volumeDay{}
	ims, err := q.Metrics(ctx, store.MetricFilter{Metric: cwmetrics.MetricIncomingEvents, From: from, To: to, Sources: cfg.Sources})
	if err != nil {
		return nil, nil, err
	}
	for _, m := range ims {
		if !cfg.Covers(m.Source) {
			continue
		}
		if incoming[m.Source] == nil {
			incoming[m.Source] = map[string]*volumeDay{}
		}
		incoming[m.Source][m.Date] = &volumeDay{lines: m.Value, complete: true}
	}
	prev, err := q.Findings(ctx, c.Name(), []string{store.FindingOpen, store.FindingAcked, store.FindingSnoozed})
	if err != nil {
		return nil, nil, err
	}
	prevByKey := map[string]store.Finding{}
	for _, f := range prev {
		prevByKey[f.Key] = f
	}
	var obs []Observation
	var notes []string
	keep := func(src string) {
		for _, key := range []string{src, RiseKeyPrefix + src} {
			if f, ok := prevByKey[key]; ok {
				obs = append(obs, Observation{Check: c.Name(), Key: key, Severity: Severity(f.Severity), Summary: f.Summary, Fingerprint: f.Fingerprint, Data: f.Data})
			}
		}
	}
	sources := append([]string(nil), cfg.Sources...)
	sort.Strings(sources)
	for _, src := range sources {
		if first, ok := c.SameGroup[src]; ok && days[src] == nil {
			notes = append(notes, fmt.Sprintf("source_volume_drop: ソース %s は %s と同じロググループなので、量は %s で見る", src, first, first))
			continue
		}
		per := days[src]
		day := ""
		for i := len(dates) - 1; i >= 0; i-- {
			if d := per[dates[i]]; d != nil && d.complete {
				day = dates[i]
				break
			}
		}
		basis, unit := "lines", "行の数"
		if day == "" {
			if inc := incoming[src]; inc != nil {
				for i := len(dates) - 1; i >= 0; i-- {
					if inc[dates[i]] != nil {
						day, per, basis, unit = dates[i], inc, "incoming_events", "届いた行の数"
						break
					}
				}
			}
		}
		if day == "" {
			notes = append(notes, fmt.Sprintf("source_volume_drop: ソース %s は窓の中に読み終えた日が無く、量を比べていない", src))
			keep(src)
			continue
		}
		vals := func(dates []string) []float64 {
			var out []float64
			for _, d := range dates {
				if v := per[d]; v != nil && v.complete {
					out = append(out, v.lines)
				}
			}
			return out
		}
		recent := vals(baseDates(day, cfg.BaselineDays))
		var weekDates []string
		for k := 1; k <= cfg.WeekdayWeeks; k++ {
			weekDates = append(weekDates, addDays(day, -7*k))
		}
		weekly := vals(weekDates)
		if len(recent) < config.VolumeMinBaselineDays {
			notes = append(notes, fmt.Sprintf("source_volume_drop: ソース %s は量の比較の平常帯の蓄積待ち (あと %d 日)", src, config.VolumeMinBaselineDays-len(recent)))
			keep(src)
			continue
		}
		m14 := median(recent)
		base, mw, weekday := m14, any(nil), false
		if len(recent) >= config.VolumeFullBaselineDays && len(weekly) >= cfg.MinWeekdayPoints {
			w := median(weekly)
			base, mw, weekday = math.Min(m14, w), w, true
		}
		if base < float64(cfg.MinLines) {
			notes = append(notes, fmt.Sprintf("source_volume_drop: ソース %s は平常の行の数 (%s) が min_lines (%d) 未満で、量を比べていない", src, countDigits(base), cfg.MinLines))
			keep(src)
			continue
		}
		v := per[day].lines
		ratio := v / base
		var sev Severity
		switch {
		case ratio <= cfg.StopRatio:
			sev = High
		case ratio <= cfg.DropRatio && len(recent) >= config.VolumeFullBaselineDays:
			sev = Medium
		}
		if sev != "" {
			pct := int(math.Round(ratio * 100))
			summary := fmt.Sprintf("ソース %s の %s の%sが平常の %d%% (%s 行、平常 %s 行)", src, day, unit, pct, countDigits(v), countDigits(base))
			if v == 0 {
				summary = fmt.Sprintf("ソース %s の %s に行が無い (平常 %s 行。ログの出力が止まった疑い)", src, day, countDigits(base))
			}
			obs = append(obs, Observation{Check: c.Name(), Key: src, Severity: sev, Summary: summary, Fingerprint: fingerprint(sev, nil),
				Data: map[string]any{"source": src, "date": day, "lines": v, "baseline_14d": m14, "baseline_weekday": mw, "ratio": math.Round(ratio*1000) / 1000,
					"collected_days": len(recent), "weekday": weekday, "basis": basis, "direction": "drop"}})
		}
		// 決定 (ADR 0138): 急増は、rise_ratio を書いたときだけ、直近と同じ曜日の中央値の大きいほうと比べる (ふだん多い曜日で鳴らさない)。
		// 減る方と逆に、平常帯を 7 日そろえてから見る。重大度は medium だけ。Key は rise:<ソース> (止まったの finding と別に開く)
		if cfg.RiseRatio > 0 && len(recent) >= config.VolumeFullBaselineDays {
			hi := m14
			if weekday {
				hi = math.Max(m14, mw.(float64))
			}
			if hi >= float64(cfg.MinLines) && hi > 0 && v/hi >= cfg.RiseRatio {
				up := v / hi
				summary := fmt.Sprintf("ソース %s の %s の%sが平常の %.1f 倍 (%s 行、平常 %s 行。攻撃・ボット・消し忘れたデバッグのログの疑い)", src, day, unit, math.Floor(up*10)/10, countDigits(v), countDigits(hi))
				obs = append(obs, Observation{Check: c.Name(), Key: RiseKeyPrefix + src, Severity: Medium, Summary: summary, Fingerprint: fingerprint(Medium, nil),
					Data: map[string]any{"source": src, "date": day, "lines": v, "baseline": hi, "baseline_14d": m14, "baseline_weekday": mw, "ratio": math.Round(up*1000) / 1000,
						"collected_days": len(recent), "weekday": weekday, "basis": basis, "direction": "rise"}})
			}
		}
	}
	return obs, notes, nil
}

// countDigits は行の数を 3 桁ごとに区切った文字列 (見出し用。四捨五入)。
func countDigits(v float64) string { return groupDigits(int64(math.Round(v))) }
