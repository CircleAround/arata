package checks

import (
	"context"
	"fmt"
	"maps"
	"math"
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

// WAFRuleExpect は、WAF のルールが想定と違う物を止めた (巻き添え)・止めるはずの物を通した (すり抜け) を報告する (ADR 0178)。
// 材料は cwlogs の waf_expect_rule_hour・waf_expect_pass_hour・waf_expect_hours_read (collect: hourly の wafv2 のソースだけ)。Insights は流さない。
//
// 決定 (ADR 0178):
//   - 1 時間ごとに、その時で終わる window の数を足し、min_count 以上なら知らせる。足すのは WebACL とソースをまたいだ数。その時に 1 件も増えていない窓は見ない
//   - 前の日にまたがる窓は、前の日の側がもう知らせている時は、その日の分だけで数える (同じ要求を 2 日に分けて二度知らせない)
//   - 読み終えた印の無い時 (読んでいない・切れた・条件を書く前に読んだ) の数は下限。超えていれば知らせ (lower_bound)、超えていなければ「分からない」と注記する
//   - Key は `rule=<ルール>|<日>`・`pass=<名前>|<日>`。重大度は設定に書いた値のまま。過ぎた行 (expires) は判定せず注記する
type WAFRuleExpect struct {
	Config config.WAFRuleExpect
	// Families は client_mismatch.families (条件の clients が引く)。
	Families []config.ClientFamily
	// Sources は時の単位で読む wafv2 のソースの ID (Registry.SetHourlyWAFSources)。
	Sources []string
}

const (
	wafRuleExpectName = "waf_rule_expect"
	expectRulePrefix  = "rule="
	expectPassPrefix  = "pass="
	// expectSeenDays は「ルールの名前がログに 1 度も無い」を見る日数。
	expectSeenDays = 7
)

func (WAFRuleExpect) Name() string         { return wafRuleExpectName }
func (WAFRuleExpect) Cadence() Cadence     { return Hourly }
func (WAFRuleExpect) Mode() Mode           { return ModeEvent }
func (WAFRuleExpect) Needs() []record.Kind { return []record.Kind{record.KindWAFAction} }

// Disabled は、見る行が無いとき (既定) に理由を返す (ADR 0014)。
func (c WAFRuleExpect) Disabled() string {
	if !c.Config.Enabled() {
		return "checks." + wafRuleExpectName + " has no rules and no must_stop (nothing to judge; see `arata help ai playbook " + wafRuleExpectName + "`)"
	}
	return ""
}

func (c WAFRuleExpect) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	obs, _, err := c.EvaluateWithNotes(ctx, q, w, al)
	return obs, err
}

// expectHour は、線を超えた窓 (終わりの時) 1 つの数。
type expectHour struct {
	Count      float64            `json:"count"`                 // 窓の中の、想定の外を止めた数・通った数
	Expected   float64            `json:"expected"`              // 窓の中の、想定の内を止めた数・同じ形で止めた数
	Actions    map[string]float64 `json:"actions,omitempty"`     // count の action ごとの数 (巻き添えだけ。CAPTCHA・CHALLENGE は出した数)
	LowerBound bool               `json:"lower_bound,omitempty"` // 読み終えていない時を含む (数は下限)
	hourPart                      // 窓の終わりの時の、途中の印
}

// expectTarget は、見る行 1 つ。
type expectTarget struct {
	prefix, name, mark, severity, expires string
	min                                   int
	cond                                  config.WAFExpectIf
}

func (c WAFRuleExpect) targets() []expectTarget {
	var out []expectTarget
	for _, r := range c.Config.Rules {
		out = append(out, expectTarget{expectRulePrefix, r.Rule, cwlogs.WAFExpectMark(r.MayStop, c.Families), r.Severity, r.Expires, r.MinCount, r.MayStop})
	}
	for _, r := range c.Config.MustStop {
		out = append(out, expectTarget{expectPassPrefix, r.Name, cwlogs.WAFExpectMark(r.Match, c.Families), r.Severity, r.Expires, r.MinCount, r.Match})
	}
	return out
}

// id は expectInput.counts の鍵。
func (t expectTarget) id() string {
	if t.prefix == expectRulePrefix {
		return t.prefix + t.name + "|" + t.mark
	}
	return t.prefix + t.mark
}

// expectInput は判定の材料。
type expectInput struct {
	counts map[string]map[shiftSlot]expectHour      // 行 → (日, 時) → その 1 時間の数 (ソースの和)
	marks  map[string]map[string]map[shiftSlot]bool // ソース → 印 → 読み終えた (日, 時)
	read   map[string]map[shiftSlot]bool            // ソース → waf_lines を読み終えた (日, 時)
	rows   map[string]map[shiftSlot]bool            // ソース → 行のある (日, 時) (切れた時も入る)
	last   map[string]shiftSlot                     // ソース → 読んだ最後の (日, 時)
	rules  map[string]bool                          // ログに出た終了ルール
	parts  wafHours
}

func (s shiftSlot) after(o shiftSlot) bool {
	return s.date > o.date || s.date == o.date && s.hour > o.hour
}

// back は n 時間前の (日, 時)。
func (s shiftSlot) back(n int) shiftSlot {
	t, err := time.Parse(record.DateLayout+" 15", s.date+" "+s.hour)
	if err != nil {
		return s
	}
	t = t.Add(-time.Duration(n) * time.Hour)
	return shiftSlot{t.Format(record.DateLayout), t.Format("15")}
}

func markSlot(m map[string]map[shiftSlot]bool, k string, at shiftSlot) {
	if m[k] == nil {
		m[k] = map[shiftSlot]bool{}
	}
	m[k][at] = true
}

func (c WAFRuleExpect) load(ctx context.Context, q store.Query, first, seen, last string) (*expectInput, error) {
	in := &expectInput{counts: map[string]map[shiftSlot]expectHour{}, marks: map[string]map[string]map[shiftSlot]bool{}, read: map[string]map[shiftSlot]bool{},
		rows: map[string]map[shiftSlot]bool{}, last: map[string]shiftSlot{}, rules: map[string]bool{}}
	get := func(metric, from string, parts int, fn func(m record.Metric, p []string, at shiftSlot)) error {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: metric, From: from, To: last, Sources: c.Sources})
		if err != nil {
			return err
		}
		for _, m := range ms {
			p := strings.Split(m.Key, "|")
			if !slices.Contains(c.Sources, m.Source) || m.Date < from || m.Date > last || !(m.Value >= 0) || math.IsInf(m.Value, 1) || len(p) != parts || !validHour(p[parts-1]) {
				continue
			}
			m.Value = min(m.Value, maxRuleHourCount)
			at := shiftSlot{m.Date, p[parts-1]}
			if prev, ok := in.last[m.Source]; !ok || at.after(prev) {
				in.last[m.Source] = at
			}
			fn(m, p, at)
		}
		return nil
	}
	add := func(id string, at shiftSlot, fn func(*expectHour)) {
		if in.counts[id] == nil {
			in.counts[id] = map[shiftSlot]expectHour{}
		}
		h := in.counts[id][at]
		fn(&h)
		in.counts[id][at] = h
	}
	for _, x := range []struct {
		metric, from string
		parts        int
		fn           func(m record.Metric, p []string, at shiftSlot)
	}{
		{cwlogs.MetricWAFExpectHoursRead, first, 2, func(m record.Metric, p []string, at shiftSlot) {
			if in.marks[m.Source] == nil {
				in.marks[m.Source] = map[string]map[shiftSlot]bool{}
			}
			markSlot(in.marks[m.Source], p[0], at)
		}},
		{cwlogs.MetricWAFRuleHoursRead, first, 1, func(m record.Metric, _ []string, at shiftSlot) { markSlot(in.read, m.Source, at) }},
		{cwlogs.MetricWAFRuleHour, seen, 4, func(m record.Metric, p []string, at shiftSlot) {
			if m.Value > 0 {
				in.rules[p[1]] = true
				markSlot(in.rows, m.Source, at)
			}
		}},
		{cwlogs.MetricWAFExpectRuleHour, first, 5, func(m record.Metric, p []string, at shiftSlot) {
			if !slices.Contains(cwlogs.WAFExpectActions, p[2]) || m.Value == 0 {
				return
			}
			add(expectRulePrefix+p[0]+"|"+p[1], at, func(h *expectHour) {
				switch p[3] {
				case cwlogs.WAFExpectIn:
					h.Expected += m.Value
				case cwlogs.WAFExpectOut:
					h.Count += m.Value
					if h.Actions == nil {
						h.Actions = map[string]float64{}
					}
					h.Actions[p[2]] += m.Value
				}
			})
		}},
		{cwlogs.MetricWAFExpectPassHour, first, 3, func(m record.Metric, p []string, at shiftSlot) {
			add(expectPassPrefix+p[0], at, func(h *expectHour) {
				switch p[1] {
				case cwlogs.WAFExpectPass:
					h.Count += m.Value
				case cwlogs.WAFExpectStop:
					h.Expected += m.Value
				}
			})
		}},
	} {
		if err := get(x.metric, x.from, x.parts, x.fn); err != nil {
			return nil, err
		}
	}
	return in, nil
}

// window は、at で終わる n 時間の数の和。
func (c WAFRuleExpect) window(in *expectInput, t expectTarget, at shiftSlot, n int) expectHour {
	out := expectHour{}
	for i := 0; i < n; i++ {
		s := at.back(i)
		h := in.counts[t.id()][s]
		out.Count += h.Count
		out.Expected += h.Expected
		for a, v := range h.Actions {
			if out.Actions == nil {
				out.Actions = map[string]float64{}
			}
			out.Actions[a] += v
		}
		for _, src := range c.Sources {
			out.LowerBound = out.LowerBound || !in.marks[src][t.mark][s]
		}
	}
	return out
}

// judge は、日 d の、線を超えた窓 (終わりの時 → 数)。
func (c WAFRuleExpect) judge(in *expectInput, t expectTarget, d string) map[string]expectHour {
	n := c.Config.WindowHours()
	hit := func(at shiftSlot) bool {
		return in.counts[t.id()][at].Count > 0 && c.window(in, t, at, n).Count >= float64(t.min)
	}
	over := map[string]expectHour{}
	for i, h := range hoursOfDay {
		at := shiftSlot{d, h}
		if in.counts[t.id()][at].Count <= 0 {
			continue
		}
		length := n
		for b := i + 1; b < n; b++ {
			if hit(at.back(b)) { // 前の日の側がもう知らせている
				length = i + 1
				break
			}
		}
		if x := c.window(in, t, at, length); x.Count >= float64(t.min) {
			x.hourPart = in.parts.of(d, h, c.Sources)
			over[h] = x
		}
	}
	return over
}

// EvaluateWithNotes は Evaluate と同じ観測に、coverage.notes の注記 (過ぎた行、ログに無いルール、分からない時) を添えて返す (Noter)。
func (c WAFRuleExpect) EvaluateWithNotes(ctx context.Context, q store.Query, w collect.Window, _ *allowlist.List) ([]Observation, []string, error) {
	dates, own := hourlyDates(w), ownDates(w)
	if len(dates) == 0 || !c.Config.Enabled() || len(c.Sources) == 0 {
		return nil, nil, nil
	}
	last := dates[len(dates)-1]
	// 窓は 24 時間までなので、評価する最初の日の 2 日前までで足りる (前の日の側がもう知らせたかを見るのに、その前の日も要る)
	in, err := c.load(ctx, q, addDays(dates[0], -2), min(addDays(last, 1-expectSeenDays), dates[0]), last)
	if err != nil {
		return nil, nil, err
	}
	if in.parts, err = loadWAFHours(ctx, q, cwlogs.MinutesWAFLines, dates[0], last); err != nil {
		return nil, nil, err
	}
	var notes []string
	note := func(format string, a ...any) {
		if n := wafRuleExpectName + ": " + fmt.Sprintf(format, a...); !slices.Contains(notes, n) {
			notes = append(notes, n)
		}
	}
	for _, src := range c.Sources {
		if _, ok := in.last[src]; !ok {
			note("ソース %s の時の値がまだ無いので分からない", src)
		}
	}
	var obs []Observation
	unknown := map[string][]string{} // 注記の文の前半 → 行の名前
	for _, t := range c.targets() {
		if t.expires != "" && t.expires < last {
			note("%s は expires (%s) を過ぎたので、後の日は判定していない (要るなら日付を延ばし、要らなければ行を消す)", t.name, t.expires)
		}
		if t.prefix == expectRulePrefix && len(in.last) > 0 && !in.rules[t.name] && !(t.expires != "" && t.expires < last) {
			note("ルールの名前が直近 %d 日の終了ルールに 1 度も無い: %s (ルールが無い・名前が変わったか、当たった要求が無かっただけ。WebACL の設定で名前を確かめる)", expectSeenDays, t.name)
		}
		for _, d := range dates {
			if t.expires != "" && d > t.expires {
				continue
			}
			if over := c.judge(in, t, d); len(over) > 0 {
				obs = append(obs, c.observe(t, d, over))
			}
			if own[d] {
				for _, s := range c.unknownHours(in, t, d) {
					unknown[s] = append(unknown[s], t.name)
				}
			}
		}
	}
	for _, s := range slices.Sorted(maps.Keys(unknown)) {
		note("%s: %s", s, strings.Join(unknown[s], "・"))
	}
	return obs, notes, nil
}

// unknownHours は、日 d のうち、収集が通り過ぎたのに、この行の数を読み終えていない時 (理由ごとに 1 つの文)。まだ来ていない時は書かない。
func (c WAFRuleExpect) unknownHours(in *expectInput, t expectTarget, d string) []string {
	var out []string
	for _, src := range c.Sources {
		end, ok := in.last[src]
		if !ok {
			continue
		}
		why := map[string][]string{}
		for _, h := range hoursOfDay {
			at := shiftSlot{d, h}
			if at.after(end) || in.marks[src][t.mark][at] {
				continue
			}
			reason, partial := "まだ読んでいない", in.parts.of(d, h, []string{src}).Partial
			if partial && at == end {
				continue // 読んでいる途中の時 (1 時間の部品なら、まだ来ていない)
			}
			switch {
			case partial:
				reason = "途中までしか読んでいない。数は下限"
			case in.read[src][at]:
				reason = "条件を書く前か、変える前に読んだ"
			case in.rows[src][at]:
				reason = "行数の上限で切れた。数は下限"
			}
			why[reason] = append(why[reason], h)
		}
		for _, r := range slices.Sorted(maps.Keys(why)) {
			out = append(out, fmt.Sprintf("%s の時 %s は分からない (ソース %s。%s)", d, strings.Join(why[r], "・"), src, r))
		}
	}
	return out
}

func (c WAFRuleExpect) observe(t expectTarget, date string, over map[string]expectHour) Observation {
	hours := make([]string, 0, len(over))
	most, asked := 0.0, false
	for h, x := range over {
		hours = append(hours, h)
		most = max(most, x.Count)
		asked = asked || x.Actions["CAPTCHA"] > 0 || x.Actions["CHALLENGE"] > 0
	}
	sort.Strings(hours)
	data := map[string]any{"date": date, "hours": hours, "by_hour": over, "window": c.Config.Window, "min_count": t.min}
	what := ""
	if t.prefix == expectRulePrefix {
		data["kind"], data["rule"], data["may_stop"] = "rule", t.name, t.cond
		what = "WAF のルールが、想定と違う要求を止めた"
		if asked {
			what += " (CAPTCHA・Challenge は出した数で、後で解いた人も入る)"
		}
	} else {
		data["kind"], data["name"], data["match"] = "pass", t.name, t.cond
		what = "止めるはずの形の要求が WAF を通った"
	}
	if t.expires != "" {
		data["expires"] = t.expires
	}
	sev := Severity(t.severity)
	return Observation{Check: wafRuleExpectName, Key: t.prefix + t.name + "|" + date, Severity: sev,
		Summary:     fmt.Sprintf("%s: %s の %s (時 %s、%s の窓で最大 %.0f 件)", what, date, t.name, strings.Join(hours, "・"), c.Config.Window, most) + partialText(over),
		Fingerprint: fingerprint(sev, nil), Data: data,
		grow: growHours(over, nil, func(all map[string]expectHour) Observation { return c.observe(t, date, all) })}
}
