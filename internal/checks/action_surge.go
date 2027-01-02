package checks

import (
	"context"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// ActionSurge は、同じ重い操作をした異なる利用者の数が、窓の中で平常より増えた事を見る (ADR 0170)。1 人 1 回ずつでも、人数で気づく。
// 材料は cwlogs の action_surge_* の日の値 (クエリ A の口の軸の部品の行から作る。Insights は流さず、A の文も変えない)。
//
// 決定 (ADR 0170):
//   - 数えるのは、通った要求をした異なる利用者。確かな人数 (下限) が線に届いた時だけ知らせ、在りうる人数だけなら coverage.notes に「分からない」と出す
//   - Key は <ソース>|<行の名前>|<届いた日>。続きの決め方は action_surge_judge.go
//   - 平常帯を使えるまでは min_users だけで知らせ、data の baseline に「無い」ことと残りの日数を出す
//   - 人が増えただけでは知らせ直さない。片付けた後に、新しく線に届いた時刻が在れば出直す (証拠は crossed_at)
//   - 人ごとの時刻は 1 日の上限で切れる。切れた日は、落とす前の行から数えた最大の人数 (action_surge_peak) が線以上なら、時刻と利用者が分からないまま知らせる。
//     少ない人が 1 日中くり返して上限を使い切れば、後の大勢を隠せるため。見落とすより、余分に出るほうを選ぶ
//   - 除いた利用者 (exempt_users) の数は、黙って減らさず coverage.notes と data に出す
//   - hourly はいつも前の日も評価する (ADR 0147)
type ActionSurge struct {
	Config config.ActionSurge
	// Followup は、数えた人を怪しいログインの有無で分けるのに使う login_followup (Registry.SetSurgeFollowup。ADR 0173)。
	Followup LoginFollowup
}

const (
	actionSurgeName = "action_surge"
	// maxSurgeUsers は data に出す利用者の数 (早い順)。maxSurgeCrossed は線に届いた時刻の数: 最初の 1 個と、新しいほうの残り
	// (早い順だけにすると、埋まった後に届いた分が、片付けた後の新しい証拠にならない)。
	maxSurgeUsers   = 20
	maxSurgeCrossed = 20
)

func (ActionSurge) Name() string         { return actionSurgeName }
func (ActionSurge) Cadence() Cadence     { return Hourly }
func (ActionSurge) Mode() Mode           { return ModeEvent }
func (ActionSurge) Needs() []record.Kind { return []record.Kind{record.KindHTTPUserActivity} }

// Disabled は、数えるソースが無いとき (既定) に理由を返す (ADR 0014)。
func (c ActionSurge) Disabled() string {
	if !c.Config.Enabled() {
		return "checks." + actionSurgeName + ".sources is empty (nothing to count; see `arata help ai playbook " + actionSurgeName + "`)"
	}
	return ""
}

// UserIPNeeds は読む、期限のある日の値 (操作をした人ごとの時刻)。続きの始まりを、評価する日の 7 日前まで探す。
func (c ActionSurge) UserIPNeeds(w collect.Window) []UserIPNeed {
	dates := hourlyDates(w)
	if len(dates) == 0 || c.Disabled() != "" {
		return nil
	}
	return []UserIPNeed{{From: record.KindHTTPUserActivity, Read: cwlogs.MetricActionSurgePeak, Covers: c.Config.Covers, First: addDays(dates[0], -surgeLook), Last: dates[len(dates)-1],
		Effect: actionSurgeName + " はその日の操作を数えない (人数は下限。続きの始まりが分からず、同じ続きをもう一度知らせることがある)"}}
}

func (c ActionSurge) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	obs, _, err := c.EvaluateWithNotes(ctx, q, w, al)
	return obs, err
}

type surgeKey struct{ source, name string }

// surgeDayKey は (ソース, 行, 日)。
type surgeDayKey struct {
	surgeKey
	day string
}

// surgeData は日の値を読んだ物。
type surgeData struct {
	parts  map[string][]paymentPart // ソース → 読んだ部品 (始まりの順。重ならない)
	cells  map[surgeKey][]cwlogs.SurgeCell
	peaks  map[surgeKey]map[string]float64 // 日 → 窓の最大の人数
	exempt map[surgeDayKey]map[string]bool // 除いた利用者
	cut    map[surgeDayKey]float64         // 上限で落とした組の数
}

// load は、人ごとの時刻を [from, to]、平常帯の元を 2 × baseline_days 前から読む。今の設定に無い行・口の中身の違う値・形の違う key は読まない。
func (c ActionSurge) load(ctx context.Context, q store.Query, from, to string) (*surgeData, error) {
	out := &surgeData{parts: map[string][]paymentPart{}, cells: map[surgeKey][]cwlogs.SurgeCell{}, peaks: map[surgeKey]map[string]float64{},
		exempt: map[surgeDayKey]map[string]bool{}, cut: map[surgeDayKey]float64{}}
	get := func(metric, from string, fn func(m record.Metric, day time.Time)) error {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: metric, From: from, To: to, Sources: c.Config.Sources})
		if err != nil {
			return err
		}
		for _, m := range ms {
			if day, err := time.Parse(record.DateLayout, m.Date); err == nil && c.Config.Covers(m.Source) && m.Value >= 0 && !math.IsInf(m.Value, 1) {
				fn(m, day)
			}
		}
		return nil
	}
	peakOf, opOf := map[string]string{}, map[string]string{} // 今の設定の key → 行の名前
	for _, r := range c.Config.Rows {
		peakOf[strings.Join([]string{r.Name, r.WindowKey(), r.Sig}, "|")] = r.Name
		opOf[r.Name+"|"+r.Sig] = r.Name
	}
	if err := get(cwlogs.MetricActionSurgePeak, addDays(from, -2*c.Config.BaselineDays), func(m record.Metric, _ time.Time) {
		name, ok := peakOf[m.Key]
		if !ok {
			return
		}
		k := surgeKey{m.Source, name}
		if out.peaks[k] == nil {
			out.peaks[k] = map[string]float64{}
		}
		out.peaks[k][m.Date] = max(out.peaks[k][m.Date], m.Value)
	}); err != nil {
		return nil, err
	}
	if err := get(cwlogs.MetricActionSurgeRead, from, func(m record.Metric, day time.Time) {
		if p, ok := paymentPartOf(day, m.Key); ok {
			p.cut = m.Value > 0
			out.parts[m.Source] = append(out.parts[m.Source], p)
		}
	}); err != nil {
		return nil, err
	}
	known := map[string]map[paymentPart]bool{}
	for src, l := range out.parts {
		out.parts[src], known[src] = disjointParts(l)
	}
	if err := get(cwlogs.MetricActionSurgeCut, from, func(m record.Metric, _ time.Time) {
		if name, ok := opOf[m.Key]; ok && m.Value > 0 {
			out.cut[surgeDayKey{surgeKey{m.Source, name}, m.Date}] = m.Value
		}
	}); err != nil {
		return nil, err
	}
	err := get(cwlogs.MetricActionSurgeOp, from, func(m record.Metric, day time.Time) {
		name, sig, part, cell, ok := cwlogs.ParseSurgeCell(day, m.Key, m.Value)
		if !ok || opOf[name+"|"+sig] == "" {
			return
		}
		if p, ok := paymentPartOf(day, part); !ok || !known[m.Source][p] {
			return
		}
		k := surgeKey{m.Source, name}
		if c.Config.Exempt(cell.User, m.Date) {
			dk := surgeDayKey{k, m.Date}
			if out.exempt[dk] == nil {
				out.exempt[dk] = map[string]bool{}
			}
			out.exempt[dk][cell.User] = true
			return
		}
		out.cells[k] = append(out.cells[k], cell)
	})
	return out, err
}

// surgeCut は、材料の欠け方。
type surgeCut struct {
	lower bool // 読んでいない・切れた部品か、上限で落とした組がある (人数は下限)
	peak  int  // 上限で落とした日の、落とす前の行から数えた最大の人数 (ほかの日は 0)
}

// cutReached は、上限で落とした組のせいで人ごとの時刻から決められない日 day に、落とす前の行の人数が線に届いているか。
// 前の日だけが切れた時も、日をまたぐ山の前の日の側が落ちているかもしれないので同じに見る。ただし、前の日の人数が線に届いていれば、
// 前の日の Key で必ず知らせているので、窓に残る人だけでは出さない。
func (d *surgeData) cutReached(k surgeKey, day string, line func(day string) int) bool {
	reached := func(day string) bool { return d.peaks[k][day] >= float64(line(day)) }
	before := addDays(day, -1)
	return reached(day) && (d.cut[surgeDayKey{k, day}] > 0 || d.cut[surgeDayKey{k, before}] > 0 && !reached(before))
}

// EvaluateWithNotes は Evaluate と同じ観測に、coverage.notes の注記を添えて返す (Noter)。
func (c ActionSurge) EvaluateWithNotes(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []string, error) {
	dates, own := hourlyDates(w), ownDates(w)
	if len(dates) == 0 || c.Disabled() != "" {
		return nil, nil, nil
	}
	in, err := c.load(ctx, q, addDays(dates[0], -surgeLook), dates[len(dates)-1])
	if err != nil {
		return nil, nil, err
	}
	var notes []string
	out := map[string]Observation{}
	for _, src := range c.Config.Sources {
		note := func(format string, a ...any) {
			notes = append(notes, actionSurgeName+": "+src+": "+fmt.Sprintf(format, a...))
		}
		parts := in.parts[src]
		if len(parts) == 0 {
			note("口ごとの行を読んだ部品が無い (判定していない。0 件を「無かった」と読まない)")
			continue
		}
		broken := map[string]bool{} // 人数が下限になる日
		for _, day := range dates {
			holes, cuts := partGaps(parts, day)
			broken[day] = len(holes)+len(cuts) > 0
			if !own[day] {
				continue
			}
			if len(holes) > 0 {
				note("%s の %s を読んでいない (その間の操作は数えていない。人数は下限)", day, strings.Join(holes, "・"))
			}
			if len(cuts) > 0 {
				note("%s の %s からの部品は行の上限で切れた (人数は下限。線に届かなかった操作を「増えていない」と読まない)", day, strings.Join(cuts, "・"))
			}
		}
		for _, row := range c.Config.Rows {
			k := surgeKey{src, row.Name}
			bands := map[string]surgeBand{}
			band := func(day string) surgeBand {
				if _, ok := bands[day]; !ok {
					bands[day] = bandOf(c.Config, row, in.peaks[k], day)
				}
				return bands[day]
			}
			for _, day := range dates {
				dk := surgeDayKey{k, day}
				line := func(d string) int { return surgeLine(c.Config, row, band(d)) }
				hit, unknown := judgeSurge(in.cells[k], row.Window, day, line)
				cut := surgeCut{lower: broken[day] || in.cut[dk] > 0}
				if in.cut[dk] > 0 {
					cut.peak = int(min(in.peaks[k][day], maxWriteCount))
				}
				if hit == nil && in.cutReached(k, day, line) {
					hit, unknown = &surgeHit{line: line(day), peak: int(min(in.peaks[k][day], maxWriteCount))}, false
					cut.lower = true
				}
				if hit != nil {
					o := c.observe(k, row, day, hit, band(day), len(in.exempt[dk]), cut)
					marks, err := c.marksOf(ctx, q, al, src, hit, in, k, row.Window)
					if err != nil {
						return nil, nil, err
					}
					marks.put(o.Data)
					o.Summary += marks.line()
					out[o.Key] = o
				}
				if !own[day] {
					continue
				}
				if unknown {
					note("%s の %s は、人数が線に届いたかもしれないが、確かには言えない (行には最初と最後の時刻しか無い。知らせていない)", day, row.Name)
				}
				if n := in.cut[dk]; n > 0 {
					note("%s の %s は人ごとの時刻が上限を超え、遅いほうの %.0f 組を残していない (届いた時刻と利用者は分からないことがある。人数が線に届いたかは、落とす前の行で見ている)", day, row.Name, n)
				}
				if n := len(in.exempt[dk]); n > 0 {
					note("%s の %s は、exempt_users の %d 人を数えていない", day, row.Name, n)
				}
			}
		}
	}
	return sortedObs(out), notes, nil
}

// observe は 1 つの Key の観測。
func (c ActionSurge) observe(k surgeKey, row config.ActionSurgeLine, day string, h *surgeHit, b surgeBand, exempt int, cut surgeCut) Observation {
	rfc := func(ms int64) string { return time.UnixMilli(ms).UTC().Format(time.RFC3339Nano) }
	crossed := []string{}
	for i, t := range h.crossed {
		if i == 0 || i > len(h.crossed)-maxSurgeCrossed {
			crossed = append(crossed, rfc(t))
		}
	}
	baseline := map[string]any{"days": b.days}
	if b.usable(c.Config) {
		baseline["max_users"], baseline["over_days"] = b.max, b.over
	} else {
		baseline["none"], baseline["days_left"] = true, c.Config.MinBaselineDays-b.days
	}
	data := map[string]any{"source": k.source, "action": k.name, "date": day, "window": row.WindowKey(), "crossed_at": crossed, "line": h.line, "min_users": row.MinUsers, "factor": row.Factor,
		"users_min": h.peak, "baseline": baseline, "continuation": h.continuation, "exempt_users": exempt}
	known := len(h.crossed) > 0 // 届いた時刻と利用者が分かるか
	if known {
		data["users_max"], data["users"], data["repeat_users"] = h.possible, h.users[:min(len(h.users), maxSurgeUsers)], h.repeat
		data["window_start"], data["window_end"] = rfc(h.start), rfc(h.peakAt)
	} else {
		data["details_unknown"] = true
	}
	if cut.peak > 0 {
		data["day_peak_users"] = cut.peak
	}
	count := fmt.Sprintf("%d", h.peak)
	if known && h.possible != h.peak {
		count = fmt.Sprintf("%d〜%d", h.peak, h.possible)
	}
	usual := fmt.Sprintf("平常帯は最大 %.0f 人", b.max)
	if !b.usable(c.Config) {
		usual = fmt.Sprintf("平常帯なし (あと %d 日)", c.Config.MinBaselineDays-b.days)
	}
	who := "異なる利用者"
	if h.continuation {
		data["continued_from"], data["counted_before"] = h.began, len(h.before)
		who = fmt.Sprintf("%s から続く動きで、まだ数えていなかった利用者", h.began)
	}
	if cut.lower {
		data["lower_bound"] = true
		usual += "、人数は下限"
	}
	when := "人ごとの時刻が 1 日の上限を超えたので、届いた時刻と利用者は分からない"
	if known {
		when = rfc(h.crossed[0]) + " に線へ届いた"
	}
	summary := fmt.Sprintf("%s の %s を、%s が %s のうちに %s 人した (線 %d 人、%s)。%s", k.source, k.name, who, row.WindowKey(), count, h.line, usual, when)
	return Observation{Check: actionSurgeName, Key: strings.Join([]string{k.source, k.name, day}, "|"), Severity: Severity(row.Severity), Summary: summary,
		Fingerprint: fingerprint(Severity(row.Severity), nil), Data: data, grow: replaceSameDay("date")}
}
