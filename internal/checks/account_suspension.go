package checks

import (
	"context"
	"fmt"
	"math"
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

// AccountSuspension は、アプリの凍結 (suspension の行) の急増と、API の鍵による凍結を報告する (ADR 0106 の 2 節)。
// 材料は cwlogs の suspension_events_hour・suspension_by_operator・suspension_by_operator_hour (http_user。解釈率のクエリから作る日の値。案 C)。
// Insights は流さない。解除されないまま残る凍結は state 型なので、別のチェック account_suspension_open が受け持つ。
//
// 決定 (ADR 0106 の 2 節・6 節・追記):
//   - 急増: by の種類 (admin・api_key・system) ごとの時の凍結 (lock) の数 v が、直近 baseline_days のうち凍結の行を読んだ日の、
//     同じ UTC の時の値の中央値 × factor (下限 min_count) を超えた (v > しきい値)。読んだ日が min_baseline_days に満たない間は判定せず、
//     coverage.notes に残りの日数を出す。finding は (種類, 日) ごと (Key `spike|<種類>|<日>`)。medium。証拠は超えた時 (hours)
//   - API の鍵: 鍵ごとの日の凍結の数が、その鍵の平常帯 (日の値の中央値 × factor、下限 min_count) を超えたか、時の数が同じ時の平常帯を超えた。
//     baseline_days に凍結の無い鍵 (平常の無い鍵) は、日の数が api_key_min_count 以上のとき。high (Key `api_key|<鍵の ID>|<日>`)。
//     証拠は凍結のあった時 (hours) と、日の数がしきい値の何段目か (count)
//   - 「凍結の行を読んだ日」は、ソースの lines_total のある日のうち、表 suspension_open の始まりの日 (時ごとの値を書き始めた日) 以後
//     (ADR 0090。行を読んで凍結の無い日は 0。始まりの前の日は数えない)
//   - 複数のソースの値は足す。system の急増は、同じ日に罠の lock の当たりがあれば trap_hit を related に添える
type AccountSuspension struct {
	Config config.AccountSuspension
}

const (
	accountSuspensionName     = "account_suspension"
	accountSuspensionOpenName = "account_suspension_open"
	// maxSuspensionIDs は data に添える対象の ID の数の上限。maxSuspensionOperators は上位の操作者の数の上限 (ADR 0106 の 2 節)。
	maxSuspensionIDs       = 20
	maxSuspensionOperators = 10
)

// suspensionKinds は急増を見る by の種類 (other は見ない。ADR 0106 の 2 節)。
var suspensionKinds = []string{"admin", "api_key", "system"}

func (AccountSuspension) Name() string         { return accountSuspensionName }
func (AccountSuspension) Cadence() Cadence     { return Hourly }
func (AccountSuspension) Mode() Mode           { return ModeEvent }
func (AccountSuspension) Needs() []record.Kind { return []record.Kind{record.KindHTTPUser} }

// Disabled は、判定するソースが無いとき (既定) に理由を返す (ADR 0014)。
func (c AccountSuspension) Disabled() string {
	return suspensionDisabled(c.Config, accountSuspensionName)
}

func suspensionDisabled(cfg config.AccountSuspension, name string) string {
	if len(cfg.Sources) == 0 {
		return "checks." + accountSuspensionName + ".sources is empty (nothing to judge; see `arata help ai playbook " + name + "`)"
	}
	return ""
}

func (c AccountSuspension) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	obs, _, err := c.EvaluateWithNotes(ctx, q, w, al)
	return obs, err
}

// suspensionInput は判定の材料 (covered のソースを足したもの)。
type suspensionInput struct {
	hours     series          // 日 → <種類>|<時> → lock の数
	ops       series          // 日 → <種類>:<ID> → lock の数
	opHours   series          // 日 → <種類>:<ID>|<時> → lock の数
	collected map[string]bool // 凍結の行を読んだ日
	open      []store.SuspensionOpen
	trapLock  map[string]bool // 罠の lock の当たりのあった日
}

// EvaluateWithNotes は Evaluate と同じ観測に、coverage.notes の注記 (急増の平常帯の蓄積待ち) を添えて返す (Noter)。
func (c AccountSuspension) EvaluateWithNotes(ctx context.Context, q store.Query, w collect.Window, _ *allowlist.List) ([]Observation, []string, error) {
	// hourly はいつも前の日も評価する (ADR 0147)。注記は窓の日だけ (own)
	dates, own := hourlyDates(w), ownDates(w)
	if len(dates) == 0 || len(c.Config.Sources) == 0 {
		return nil, nil, nil
	}
	b := c.Config.Baseline
	in, err := c.load(ctx, q, addDays(dates[0], -b.BaselineDays), dates[len(dates)-1])
	if err != nil {
		return nil, nil, err
	}
	var obs []Observation
	var notes []string
	for _, d := range dates {
		bds := baseDates(d, b.BaselineDays)
		var withData int
		for _, bd := range bds {
			if in.collected[bd] {
				withData++
			}
		}
		if withData < b.MinBaselineDays {
			if hasLock(in.hours[d]) && own[d] {
				notes = append(notes, fmt.Sprintf("%s: %s の凍結の急増は平常帯の蓄積待ち (凍結の行を読んだ日 %d / %d。あと %d 日)", accountSuspensionName, d, withData, b.MinBaselineDays, b.MinBaselineDays-withData))
			}
		} else {
			for _, kind := range suspensionKinds {
				if o, ok := c.spike(in, d, kind, bds); ok {
					obs = append(obs, o)
				}
			}
		}
		obs = append(obs, c.apiKeys(in, d, bds)...)
	}
	return obs, notes, nil
}

func hasLock(m map[string]float64) bool {
	for _, v := range m {
		if v > 0 {
			return true
		}
	}
	return false
}

func (c AccountSuspension) load(ctx context.Context, q store.Query, from, to string) (*suspensionInput, error) {
	in := &suspensionInput{hours: series{}, ops: series{}, opHours: series{}, collected: map[string]bool{}, trapLock: map[string]bool{}}
	since := map[string]string{}
	for _, src := range c.Config.Sources {
		rows, s, err := q.OpenSuspensions(ctx, src)
		if err != nil {
			return nil, err
		}
		in.open = append(in.open, rows...)
		since[src] = s
	}
	add := func(s series, date, key string, v float64) {
		if s[date] == nil {
			s[date] = map[string]float64{}
		}
		s[date][key] += v
	}
	for _, m := range []struct {
		name string
		into func(record.Metric)
	}{
		{cwlogs.MetricLinesTotal, func(m record.Metric) {
			if s := since[m.Source]; s != "" && m.Date >= s && m.Value > 0 {
				in.collected[m.Date] = true
			}
		}},
		{cwlogs.MetricSuspensionEventsHour, func(m record.Metric) {
			p := strings.Split(m.Key, "|")
			if len(p) == 3 && p[0] == cwlogs.SuspLock && validHour(p[2]) {
				add(in.hours, m.Date, p[1]+"|"+p[2], m.Value)
			}
		}},
		{cwlogs.MetricSuspensionByOperator, func(m record.Metric) {
			if validOperator(m.Key) {
				add(in.ops, m.Date, m.Key, m.Value)
			}
		}},
		{cwlogs.MetricSuspensionByOperatorH, func(m record.Metric) {
			if op, hour, ok := strings.Cut(m.Key, "|"); ok && validOperator(op) && validHour(hour) {
				add(in.opHours, m.Date, m.Key, m.Value)
			}
		}},
		{cwlogs.MetricTrapIPHits, func(m record.Metric) {
			if p := strings.Split(m.Key, "|"); len(p) == 4 && p[1] == cwlogs.TrapLock {
				in.trapLock[m.Date] = true
			}
		}},
	} {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: m.name, From: from, To: to})
		if err != nil {
			return nil, err
		}
		for _, r := range ms {
			if c.Config.Covers(r.Source) && r.Value > 0 && !math.IsInf(r.Value, 1) {
				m.into(r)
			}
		}
	}
	return in, nil
}

// validHour は時の key (00〜23 の 2 桁) か。日の値の key はログ由来なので、形の違うものは読まない (ADR 0041)。
func validHour(h string) bool {
	return len(h) == 2 && h >= "00" && h <= "23" && h[0] <= '2' && h[1] >= '0' && h[1] <= '9'
}

// validOperator は操作者の key (<種類>:<ID の形>) か。
func validOperator(k string) bool {
	kind, id, ok := strings.Cut(k, ":")
	return ok && kind != "" && !strings.ContainsAny(kind, "|:") && cwlogs.ValidUserID(id)
}

// hourBand は時の値 1 つの平常帯。
type hourBand struct {
	Count     float64 `json:"count"`
	Median    float64 `json:"baseline_median"`
	Threshold float64 `json:"threshold"`
	hourPart
}

func (c AccountSuspension) band(vals []float64) (med, thr float64) {
	med = median(vals)
	return med, math.Max(med*c.Config.Baseline.Factor, c.Config.Baseline.MinCount)
}

// spike は種類 kind の日 d の急増 (超えた時が無ければ false)。
func (c AccountSuspension) spike(in *suspensionInput, d, kind string, bds []string) (Observation, bool) {
	over := map[string]hourBand{}
	var total float64
	for k, v := range in.hours[d] {
		kd, hour, _ := strings.Cut(k, "|")
		if kd != kind {
			continue
		}
		total += v
		med, thr := c.band(collectedVals(bds, in.collected, func(bd string) float64 { return in.hours[bd][k] }))
		if v > thr {
			over[hour] = hourBand{Count: v, Median: med, Threshold: thr}
		}
	}
	if len(over) == 0 {
		return Observation{}, false
	}
	hours := make([]string, 0, len(over))
	for h := range over {
		hours = append(hours, h)
	}
	sort.Strings(hours)
	ops := map[string]float64{}
	for k, v := range in.ops[d] {
		if kd, id, ok := strings.Cut(k, ":"); ok && kd == kind {
			ops[id] = v
		}
	}
	top := map[string]float64{}
	for _, id := range topKeys(ops, maxSuspensionOperators, 0) {
		top[id] = ops[id]
	}
	var ids []string
	for _, r := range in.open {
		if r.ByKind == kind && r.LockedAt.UTC().Format(record.DateLayout) == d && len(ids) < maxSuspensionIDs {
			ids = append(ids, r.ID)
		}
	}
	data := map[string]any{"by_kind": kind, "date": d, "hours": hours, "by_hour": over, "count": total, "operators": top, "open_ids": ids,
		"factor": c.Config.Baseline.Factor, "min_count": c.Config.Baseline.MinCount, "baseline_days": c.Config.Baseline.BaselineDays}
	summary := fmt.Sprintf("凍結の急増: %s に %s による凍結が時間帯の平常帯を超えた (時 %s、その日の凍結 %.0f", d, kind, strings.Join(hours, "・"), total)
	if len(ids) > 0 {
		summary += fmt.Sprintf("。解除されていない対象 %d", len(ids))
	}
	summary += ")"
	if kind == "system" && in.trapLock[d] {
		data["related"] = []string{trapHitName}
		summary += "。同じ日に罠の lock の当たりがある (trap_hit)"
	}
	return Observation{Check: accountSuspensionName, Key: "spike|" + kind + "|" + d, Severity: Medium, Summary: summary,
		Fingerprint: fingerprint(Medium, nil), Data: data, grow: replaceSameDay("date")}, true
}

// 鍵の判定の理由 (data の reason)。
const (
	reasonAPIKeyDay  = "above_baseline"      // 日の数がその鍵の平常帯を超えた
	reasonAPIKeyHour = "above_hour_baseline" // 時の数がその鍵の同じ時の平常帯を超えた
	reasonAPIKeyNew  = "new_operator"        // 平常の無い鍵が api_key_min_count 以上
)

// apiKeys は日 d の API の鍵ごとの判定。
func (c AccountSuspension) apiKeys(in *suspensionInput, d string, bds []string) []Observation {
	var out []Observation
	keys := make([]string, 0, len(in.ops[d]))
	for k := range in.ops[d] {
		if strings.HasPrefix(k, "api_key:") {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := in.ops[d][k]
		seen := false
		for _, bd := range bds {
			if in.ops[bd][k] > 0 {
				seen = true
			}
		}
		byHour := map[string]float64{}
		for hk, hv := range in.opHours[d] {
			if op, hour, ok := strings.Cut(hk, "|"); ok && op == k {
				byHour[hour] = hv
			}
		}
		hours := make([]string, 0, len(byHour))
		for h := range byHour {
			hours = append(hours, h)
		}
		sort.Strings(hours)
		var reason string
		var med, thr float64
		overHours := []string{}
		if seen {
			med, thr = c.band(collectedVals(bds, in.collected, func(bd string) float64 { return in.ops[bd][k] }))
			for _, h := range hours {
				_, hthr := c.band(collectedVals(bds, in.collected, func(bd string) float64 { return in.opHours[bd][k+"|"+h] }))
				if byHour[h] > hthr {
					overHours = append(overHours, h)
				}
			}
			switch {
			case v > thr:
				reason = reasonAPIKeyDay
			case len(overHours) > 0:
				reason = reasonAPIKeyHour
			}
		} else if thr = c.Config.APIKeyMinCount; v >= thr {
			reason = reasonAPIKeyNew
		}
		if reason == "" {
			continue
		}
		id := strings.TrimPrefix(k, "api_key:")
		steps := int64(math.Min(1e6, math.Max(1, math.Floor(v/math.Max(thr, 1))))) // 段は 1〜1e6 (壊れた値で桁あふれしない)
		data := map[string]any{"by_id": id, "date": d, "count": v, "threshold": thr, "baseline_median": med, "reason": reason, "hours": hours,
			"by_hour": byHour, "count_steps": steps}
		if len(overHours) > 0 {
			data["over_hours"] = overHours
		}
		summary := fmt.Sprintf("API の鍵による凍結: 鍵 %s が %s に %.0f 件を凍結した (しきい値 %.0f", id, d, v, thr)
		switch reason {
		case reasonAPIKeyNew:
			summary += "。直近に凍結の無い鍵"
		case reasonAPIKeyHour:
			summary += "。時 " + strings.Join(overHours, "・") + " がその鍵の時間帯の平常帯を超えた"
		}
		summary += ")"
		out = append(out, Observation{Check: accountSuspensionName, Key: "api_key|" + id + "|" + d, Severity: High, Summary: summary,
			Fingerprint: fingerprint(High, nil), Data: data, grow: replaceSameDay("date")})
	}
	return out
}

// AccountSuspensionOpen は、解除されないまま open_days を過ぎた凍結が、by の種類ごとの max_open を超えたことを報告する (ADR 0106 の 2 節)。
// 材料は表 suspension_open (収集が当てる)。state 型 (ADR 0005): 数が上限以下に戻れば resolved。
//
// 決定 (ADR 0106 の 2 節・追記):
//   - 1 つのチェックは 1 つの Mode なので、急増と API の鍵 (event 型) の account_suspension から分けた。設定は checks.account_suspension を読む
//   - Key は `open|<種類>`。重大度は low、system (罠の凍結) は medium
//   - Fingerprint は重大度だけ (数・ID の出入りで changed にしない。数と ID は data)
//   - 表を作る前からの凍結は見えないので、data に表の始まりの日 (since) を添える
type AccountSuspensionOpen struct {
	Config config.AccountSuspension
}

func (AccountSuspensionOpen) Name() string         { return accountSuspensionOpenName }
func (AccountSuspensionOpen) Cadence() Cadence     { return Daily }
func (AccountSuspensionOpen) Mode() Mode           { return ModeState }
func (AccountSuspensionOpen) Needs() []record.Kind { return []record.Kind{record.KindHTTPUser} }

// Disabled は、判定するソースが無いとき (既定) に理由を返す (ADR 0014)。
func (c AccountSuspensionOpen) Disabled() string {
	return suspensionDisabled(c.Config, accountSuspensionOpenName)
}

func (c AccountSuspensionOpen) Evaluate(ctx context.Context, q store.Query, w collect.Window, _ *allowlist.List) ([]Observation, error) {
	cutoff := w.To.AddDate(0, 0, -c.Config.OpenDays)
	old := map[string][]store.SuspensionOpen{}
	var since string
	for _, src := range c.Config.Sources {
		rows, s, err := q.OpenSuspensions(ctx, src)
		if err != nil {
			return nil, err
		}
		if s != "" && (since == "" || s < since) {
			since = s
		}
		for _, r := range rows {
			if r.LockedAt.Before(cutoff) {
				old[r.ByKind] = append(old[r.ByKind], r)
			}
		}
	}
	kinds := make([]string, 0, len(old))
	for k := range old {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	var obs []Observation
	for _, kind := range kinds {
		rows, limit := old[kind], c.Config.MaxOpenFor(kind)
		if len(rows) <= limit {
			continue
		}
		sort.Slice(rows, func(i, j int) bool {
			if !rows[i].LockedAt.Equal(rows[j].LockedAt) {
				return rows[i].LockedAt.Before(rows[j].LockedAt)
			}
			return rows[i].ID < rows[j].ID
		})
		var ids []string
		for _, r := range rows {
			if len(ids) < maxSuspensionIDs {
				ids = append(ids, r.ID)
			}
		}
		sev := Low
		if kind == "system" {
			sev = Medium
		}
		data := map[string]any{"by_kind": kind, "count": len(rows), "max_open": limit, "open_days": c.Config.OpenDays, "ids": ids,
			"oldest_locked_at": rows[0].LockedAt.UTC().Format(time.RFC3339), "since": since}
		summary := fmt.Sprintf("解除されないまま残る凍結: %s による凍結のうち %d 日を過ぎて解除されていないものが %d 件 (上限 %d。%s からの記録)",
			kind, c.Config.OpenDays, len(rows), limit, since)
		obs = append(obs, Observation{Check: accountSuspensionOpenName, Key: "open|" + kind, Severity: sev, Summary: summary,
			Fingerprint: fingerprint(sev, nil), Data: data})
	}
	return obs, nil
}
