package checks

import (
	"context"
	"fmt"
	"math"
	"regexp"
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

// WAFRuleShift は、WAF の終了ルールごとの時の数の増え・減りを、同じ UTC の時の平常と比べて報告する (ADR 0141)。
// 材料は cwlogs の waf_rule_hour と waf_rule_hours_read (collect: hourly の wafv2 のソースだけ)。Insights は流さない。
//
// 決定 (ADR 0141 の 1 節):
//   - 時の数は WebACL と action をまたいで足す。平常は baseline_days のうち、その時を読み終えた日の中央値 (ルールの行が無ければ 0)
//   - 増え (rise): 時の数 > max(中央値 × factor, min_count)。減り (drop): 中央値 ≥ drop_min_median で、時の数 ≤ 中央値 × drop_ratio
//   - 読み終えた印の無い時 (読んでいない・行数の上限で切れた) は、平常に数えず、減りを判定しない。増えは判定する (数は下限なので、超えていれば超えている)。15 分の部品で途中まで読んだ時は、途中の印を付けて読み終えるまで新しくする (ADR 0187)
//   - Key は `<ルール>|<日>|<rise か drop>`。重大度は設定に書いた値のまま
//   - since より前の日は平常に数えない。平常に数える日が min_baseline_days に満たない間は判定せず、超えた時があれば coverage.notes に残りの日数を出す
//
// 決定 (実装): wafv2 のソースが 2 つ以上あるときは、そのルールの行が出るソースの全部が読み終えた時だけを「読み終えた」とする
// (片方のソースの読み遅れを、もう片方の印で 0 と数えると、減りと取り違える)。
type WAFRuleShift struct {
	Config config.WAFRuleShift
	// Sources は時の単位で読む wafv2 のソースの ID (config.Config.HourlyWAFSources。Registry.SetHourlyWAFSources)。
	Sources []string
}

const wafRuleShiftName = "waf_rule_shift"

func (WAFRuleShift) Name() string         { return wafRuleShiftName }
func (WAFRuleShift) Cadence() Cadence     { return Hourly }
func (WAFRuleShift) Mode() Mode           { return ModeEvent }
func (WAFRuleShift) Needs() []record.Kind { return []record.Kind{record.KindWAFAction} }

// Disabled は、見るルールが無いとき (既定) に理由を返す (ADR 0014)。
func (c WAFRuleShift) Disabled() string {
	if len(c.Config.Rules) == 0 {
		return "checks." + wafRuleShiftName + ".rules is empty (nothing to judge; see `arata help ai playbook " + wafRuleShiftName + "`)"
	}
	return ""
}

func (c WAFRuleShift) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	obs, _, err := c.EvaluateWithNotes(ctx, q, w, al)
	return obs, err
}

// ruleHour は超えた時 1 つの数と平常。
type ruleHour struct {
	Count     float64            `json:"count"`
	Median    float64            `json:"baseline_median"`
	Threshold float64            `json:"threshold"`
	Actions   map[string]float64 `json:"actions,omitempty"` // action ごとの数
	// Lines はその時のログの行の数 (全部のルール)。ルールだけが減ったのか、ログごと減ったのかを読む。読み終えていない時は無い。
	Lines      float64 `json:"lines,omitempty"`
	LowerBound bool    `json:"lower_bound,omitempty"` // 読み終えていない・行数の上限で切れた時 (数は下限)
	hourPart
}

// maxRuleHourCount は時の数の上限 (ストアの値は信用しない。足しても JSON に書ける範囲に収める)。
const maxRuleHourCount = 1e15

// shiftSlot は (日, 時)。
type shiftSlot struct{ date, hour string }

// shiftInput は判定の材料。
type shiftInput struct {
	counts map[string]map[string]map[shiftSlot]map[string]float64 // ルール → ソース → (日, 時) → action → 数
	read   map[string]map[shiftSlot]float64                       // ソース → 読み終えた (日, 時) → 行の数
	parts  wafHours
}

var wafActionName = regexp.MustCompile(`^[A-Z_]{1,32}$`)

// wafActionOther は、形の違う action をまとめる名前 (ログ由来の文字列を報告に写さない)。
const wafActionOther = "OTHER"

func (c WAFRuleShift) load(ctx context.Context, q store.Query, from, to string) (*shiftInput, error) {
	in := &shiftInput{counts: map[string]map[string]map[shiftSlot]map[string]float64{}, read: map[string]map[shiftSlot]float64{}}
	watched := map[string]bool{}
	for _, r := range c.Config.Rules {
		watched[r.Rule] = true
	}
	get := func(metric string, fn func(m record.Metric)) error {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: metric, From: from, To: to, Sources: c.Sources})
		if err != nil {
			return err
		}
		for _, m := range ms {
			if slices.Contains(c.Sources, m.Source) && m.Date >= from && m.Date <= to && m.Value >= 0 && !math.IsInf(m.Value, 1) {
				m.Value = min(m.Value, maxRuleHourCount)
				fn(m)
			}
		}
		return nil
	}
	if err := get(cwlogs.MetricWAFRuleHoursRead, func(m record.Metric) {
		if !validHour(m.Key) {
			return
		}
		if in.read[m.Source] == nil {
			in.read[m.Source] = map[shiftSlot]float64{}
		}
		in.read[m.Source][shiftSlot{m.Date, m.Key}] = m.Value
	}); err != nil {
		return nil, err
	}
	err := get(cwlogs.MetricWAFRuleHour, func(m record.Metric) {
		p := strings.Split(m.Key, "|")
		if len(p) != 4 || !watched[p[1]] || !validHour(p[3]) || m.Value == 0 {
			return
		}
		action := p[2]
		if !wafActionName.MatchString(action) {
			action = wafActionOther
		}
		if in.counts[p[1]] == nil {
			in.counts[p[1]] = map[string]map[shiftSlot]map[string]float64{}
		}
		src := in.counts[p[1]][m.Source]
		if src == nil {
			src = map[shiftSlot]map[string]float64{}
			in.counts[p[1]][m.Source] = src
		}
		at := shiftSlot{m.Date, p[3]}
		if src[at] == nil {
			src[at] = map[string]float64{}
		}
		src[at][action] += m.Value
	})
	return in, err
}

// sources は、from 以後にルールの行が出たソース (名前順)。
func (in *shiftInput) sources(rule, from string) []string {
	var out []string
	for src, slots := range in.counts[rule] {
		for at := range slots {
			if at.date >= from {
				out = append(out, src)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// readAll は、srcs の全部がその時を読み終えたかと、行の数の和。
func (in *shiftInput) readAll(srcs []string, at shiftSlot) (lines float64, ok bool) {
	for _, s := range srcs {
		n, done := in.read[s][at]
		if !done {
			return 0, false
		}
		lines += n
	}
	return lines, len(srcs) > 0
}

// count は、srcs の action ごとの数と和。
func (in *shiftInput) count(rule string, srcs []string, at shiftSlot) (total float64, actions map[string]float64) {
	for _, s := range srcs {
		for a, n := range in.counts[rule][s][at] {
			if actions == nil {
				actions = map[string]float64{}
			}
			actions[a] += n
			total += n
		}
	}
	return total, actions
}

// hoursOfDay は 00〜23。
var hoursOfDay = func() []string {
	out := make([]string, 24)
	for h := range out {
		out[h] = fmt.Sprintf("%02d", h)
	}
	return out
}()

// EvaluateWithNotes は Evaluate と同じ観測に、coverage.notes の注記 (平常の蓄積待ち、ルールの名前がログに無い) を添えて返す (Noter)。
func (c WAFRuleShift) EvaluateWithNotes(ctx context.Context, q store.Query, w collect.Window, _ *allowlist.List) ([]Observation, []string, error) {
	// hourly はいつも前の日も評価する (ADR 0147)。日ごとの注記は窓の日だけ (own)
	dates, own := hourlyDates(w), ownDates(w)
	if len(dates) == 0 || len(c.Config.Rules) == 0 || len(c.Sources) == 0 {
		return nil, nil, nil
	}
	first, last := addDays(dates[0], -c.Config.Baseline.BaselineDays), dates[len(dates)-1]
	in, err := c.load(ctx, q, first, last)
	if err != nil {
		return nil, nil, err
	}
	if len(in.read) == 0 {
		return nil, nil, nil // 記録がまだ 1 時も無い (版を入れた直後)
	}
	if in.parts, err = loadWAFHours(ctx, q, cwlogs.MinutesWAFLines, dates[0], last); err != nil {
		return nil, nil, err
	}
	var obs []Observation
	var notes []string
	note := func(format string, a ...any) {
		if n := wafRuleShiftName + ": " + fmt.Sprintf(format, a...); !slices.Contains(notes, n) {
			notes = append(notes, n)
		}
	}
	for _, r := range c.Config.Rules {
		if r.Since > last {
			note("%s は since (%s) が評価する日より後なので判定しない", r.Rule, r.Since)
			continue
		}
		from := max(first, r.Since)
		srcs := in.sources(r.Rule, from)
		if len(srcs) == 0 {
			note("ルールの名前がログに無い: %s (%s から %s の終了ルールに 1 度も出ていない。名前の書き誤りか、ルールを消した・止まったかを確かめる)", r.Rule, from, last)
			continue
		}
		for _, d := range dates {
			if d < r.Since {
				continue
			}
			for _, dir := range r.Directions() {
				over, waiting := c.judge(in, r, srcs, dir, d)
				if waiting >= 0 && own[d] {
					need, reset := c.Config.Baseline.MinBaselineDays, ""
					if r.Since != "" {
						reset = "。since " + r.Since + " から数えている"
					}
					note("%s の %s (%s) は平常の蓄積待ち (数えた日 %d / %d。あと %d 日%s)", d, r.Rule, dir, waiting, need, need-waiting, reset)
				}
				if len(over) > 0 {
					obs = append(obs, c.observe(r, dir, d, over))
				}
			}
		}
	}
	return obs, notes, nil
}

// judge は日 d の、向き dir に超えた時を返す。waiting は、超えていそうなのに平常の日が足りず判定しなかった時の、数えた日の数の最小 (無ければ -1)。
func (c WAFRuleShift) judge(in *shiftInput, r config.WAFRuleShiftRule, srcs []string, dir, d string) (over map[string]ruleHour, waiting int) {
	b := c.Config.Baseline
	over, waiting = map[string]ruleHour{}, -1
	for _, h := range hoursOfDay {
		at := shiftSlot{d, h}
		lines, read := in.readAll(srcs, at)
		v, actions := in.count(r.Rule, srcs, at)
		if !read && (dir == config.WAFRuleDrop || v == 0) {
			continue
		}
		var vals []float64
		for _, bd := range baseDates(d, b.BaselineDays) {
			if bd < r.Since {
				continue
			}
			if _, ok := in.readAll(srcs, shiftSlot{bd, h}); ok {
				n, _ := in.count(r.Rule, srcs, shiftSlot{bd, h})
				vals = append(vals, n)
			}
		}
		med := median(vals)
		thr, hit := math.Max(med*b.Factor, b.MinCount), false
		if dir == config.WAFRuleDrop {
			thr = med * c.Config.DropRatio
			hit = med >= c.Config.DropMinMedian && v <= thr
		} else {
			hit = v > thr
		}
		if !hit {
			continue
		}
		if len(vals) < b.MinBaselineDays {
			if waiting < 0 || len(vals) < waiting {
				waiting = len(vals)
			}
			continue
		}
		over[h] = ruleHour{Count: v, Median: med, Threshold: thr, Actions: actions, Lines: lines, LowerBound: !read, hourPart: in.parts.of(d, h, srcs)}
	}
	return over, waiting
}

func (c WAFRuleShift) observe(r config.WAFRuleShiftRule, dir, date string, over map[string]ruleHour) Observation {
	hours := make([]string, 0, len(over))
	var total float64
	for h, b := range over {
		hours = append(hours, h)
		total += b.Count
	}
	sort.Strings(hours)
	b := c.Config.Baseline
	data := map[string]any{"rule": r.Rule, "direction": dir, "date": date, "hours": hours, "by_hour": over, "baseline_days": b.BaselineDays}
	if r.Since != "" {
		data["since"] = r.Since
	}
	what := "増えた"
	if dir == config.WAFRuleDrop {
		what = "減った"
		data["drop_ratio"], data["drop_min_median"] = c.Config.DropRatio, c.Config.DropMinMedian
	} else {
		data["factor"], data["min_count"] = b.Factor, b.MinCount
	}
	sev := Severity(r.Severity)
	return Observation{Check: wafRuleShiftName, Key: r.Rule + "|" + date + "|" + dir, Severity: sev,
		Summary:     fmt.Sprintf("WAF のルールの数が平常より%s: %s の %s (時 %s、その時の計 %.0f)", what, date, r.Rule, strings.Join(hours, "・"), total) + partialText(over),
		Fingerprint: fingerprint(sev, nil), Data: data,
		grow: growHours(over, nil, func(all map[string]ruleHour) Observation { return c.observe(r, dir, date, all) })}
}
