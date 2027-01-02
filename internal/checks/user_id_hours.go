package checks

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// user_id_enumeration の毎時の判定 (hourly。ADR 0164 の 1 節・4 節)。材料は時の部品の値 (cwlogs の useridhours.go) で、Insights は流さない。
//
// 決定:
//   - 60 分の窓に掛かる部品から、異なる ID の数の下限 (部品の最大) と上限 (和) を出す。下限が線に届き、拒否のあった ID の下限が high_min_denied 以上で、
//     成功が 1 つ以上なら high。上限だけが線に届くか、拒否の条件に届かなければ medium
//   - 日をまたぐ窓は始まりの部品の日に数える。Key は hourly|<ソース>|<利用者>|<日>|<型>。同じ日の窓は 1 つにまとめ、重いほうにする
//   - 同じ (利用者, 型, 日) の毎時の重大度が、日の判定の重大度以上のときだけ、日の判定からその型を外す (重いほうを落とさない)
//   - 数は毎回、その日の部品の値から作り直す。未対応の finding の data は、分類と重大度を変えずに置き換える (途中の数を残さない)
//   - 切れた・読んでいない・上位から落ちた部品、登録の記録の無い日は「分からない」として注記に出す (0 件と言わない)
const (
	reasonAboveHourlyLine = "above_hourly_line" // 60 分の窓の異なる ID の数が線以上
	reasonNewUserLine     = "new_user_line"     // 新しい利用者の線 (new_user_min_distinct) を当てた
)

// idHourPart は data の by_part の 1 つ。
type idHourPart struct {
	Hour      string   `json:"hour"` // 部品の始まり (RFC 3339、UTC)
	Minutes   int      `json:"minutes"`
	IDs       float64  `json:"ids"`
	OK        float64  `json:"ids_ok"`
	Denied    float64  `json:"ids_denied"`
	Redirects *float64 `json:"denied_redirects,omitempty"`
	Requests  float64  `json:"requests"`
	First     string   `json:"first_time"`
	Last      string   `json:"last_time"`
}

// idHourKey は毎時の判定の単位。
type idHourKey struct{ source, user, day, template string }

// idHourWin は線に届いた窓 1 つ。
type idHourWin struct {
	cwlogs.UserIDWin
	line     float64
	newUser  bool
	severity Severity
}

func (a idHourWin) better(b idHourWin) bool {
	if a.severity != b.severity {
		return a.severity.Rank() > b.severity.Rank()
	}
	if a.Lower != b.Lower {
		return a.Lower > b.Lower
	}
	if a.Upper != b.Upper {
		return a.Upper > b.Upper
	}
	return a.Parts[0].Start.Before(b.Parts[0].Start)
}

// hourlySeverities は (利用者, 型, 日) → 毎時の判定の重大度 (ソースをまたいで重いほう)。
type hourlySeverities map[string]Severity

func hourlySeverityKey(user, tpl, day string) string { return user + "|" + day + "|" + tpl }

// without は、毎時の判定が同じ重さ以上で出した (型, 日) を日の判定から外す。型の残らない利用者は出さない。
func (s hourlySeverities) without(hits map[string][]enumHit) map[string][]enumHit {
	out := map[string][]enumHit{}
	for user, hs := range hits {
		for _, h := range hs {
			if sev, ok := s[hourlySeverityKey(user, h.template, h.day)]; ok && sev.Rank() >= h.severity.Rank() {
				continue
			}
			out[user] = append(out[user], h)
		}
	}
	return out
}

// replaceSameDay は、未対応の finding の data を今回の観測で置き換える grow (ADR 0164 の 4 節)。
// 置き換えるのは、同じ日 (data の key) の数を作り直したときか、Fingerprint が変わったとき (今までの書き直しの決まり)。軽い観測では置き換えない
// (finding の重大度は下がらないので、重大度と data が食い違う)。
func replaceSameDay(key string) func(store.Finding, Observation) (Observation, bool) {
	return func(f store.Finding, o Observation) (Observation, bool) {
		if o.Severity.Rank() < Severity(f.Severity).Rank() {
			return o, false
		}
		return o, evStr(f.Data, key) == evStr(o.Data, key) || o.Fingerprint != f.Fingerprint
	}
}

// newUsers は登録の時刻 (<kind>:<id> → 最初の登録) と、記録の分からない日。
type newUsers struct {
	at     map[string]time.Time
	within time.Duration
}

// isNew は、時刻 t が登録から within の中か (登録の前の要求も新しい利用者とみなす)。
func (n newUsers) isNew(user string, t time.Time) bool {
	at, ok := n.at[user]
	return ok && t.Sub(at) < n.within
}

// loadNewUsers は、dates を評価するのに要る日の登録を読む。unknown は own の日のために要る日のうち、登録の記録の無い日の数、cut は上限で切れた日の数。
func (c UserIDEnumeration) loadNewUsers(ctx context.Context, q store.Query, dates, own []string) (n newUsers, unknown, cut int, err error) {
	h := c.All.UserIDEnumeration.Hourly
	n = newUsers{at: map[string]time.Time{}, within: h.NewUserWithinDuration()}
	if !h.ReadsSignups() || len(dates) == 0 {
		return n, 0, 0, nil
	}
	back := -int(n.within / (24 * time.Hour))
	from, to := addDays(dates[0], back), dates[len(dates)-1]
	ids, err := loadSignupIDs(ctx, q, from, to)
	if err != nil {
		return n, 0, 0, err
	}
	for _, s := range ids {
		if at, ok := n.at[s.id]; !ok || s.at.Before(at) {
			n.at[s.id] = s.at
		}
	}
	if len(own) == 0 {
		return n, 0, 0, nil
	}
	sources := c.pathSources(c.All.UserIDEnumeration.Sources)
	ms, err := q.Metrics(ctx, store.MetricFilter{Metric: cwlogs.MetricSignupIDsDays, From: from, To: to, Sources: sources})
	if err != nil {
		return n, 0, 0, err
	}
	marks := map[string]float64{}
	for _, m := range ms {
		marks[m.Date+"|"+m.Source] = m.Value
	}
	for d := addDays(own[0], back); d <= own[len(own)-1]; d = addDays(d, 1) {
		missing, over := false, false
		for _, s := range sources {
			v := marks[d+"|"+s]
			missing, over = missing || v == 0, over || v > 1
		}
		switch {
		case missing:
			unknown++
		case over:
			cut++
		}
	}
	return n, unknown, cut, nil
}

// UserIPNeeds は読む組 (登録の ID と送り元。新しい利用者の線を書いたときだけ)。
func (c UserIDEnumeration) UserIPNeeds(w collect.Window) []UserIPNeed {
	h := c.All.UserIDEnumeration.Hourly
	dates := hourlyDates(w)
	if !h.ReadsSignups() || len(dates) == 0 {
		return nil
	}
	sources := c.pathSources(c.All.UserIDEnumeration.Sources)
	return []UserIPNeed{{From: record.KindHTTPSignup, Read: cwlogs.MetricSignupIDsDays, Covers: func(s string) bool { return containsStr(sources, s) },
		First: addDays(dates[0], -int(h.NewUserWithinDuration()/(24*time.Hour))), Last: dates[len(dates)-1],
		Effect: "新しい利用者を見分けられず、ふつうの線 (hourly.min_distinct) で判定する"}}
}

// evaluateHours は毎時の判定。観測 (Key の順)・日の判定から外すための重大度・注記を返す。
func (c UserIDEnumeration) evaluateHours(ctx context.Context, q store.Query, w collect.Window) ([]Observation, hourlySeverities, []string, error) {
	cfg := c.All.UserIDEnumeration
	sources := c.pathSources(cfg.Sources)
	// hourly はいつも前の日も評価する (ADR 0147)。注記は窓の日だけ
	dates, own := hourlyDates(w), sortedKeys(ownDates(w))
	if len(dates) == 0 || len(sources) == 0 {
		return nil, nil, nil, nil
	}
	parts, err := loadIDParts(ctx, q, dates[0], dates[len(dates)-1], sources)
	if err != nil {
		return nil, nil, nil, err
	}
	newcomers, unknown, cut, err := c.loadNewUsers(ctx, q, dates, own)
	if err != nil {
		return nil, nil, nil, err
	}
	wins := map[idHourKey][]idHourWin{}
	for k, ps := range parts {
		if excludedTemplate(cfg.ExcludeTemplates, k.template) {
			continue
		}
		for _, win := range cwlogs.UserIDWindows(ps) {
			x := idHourWin{UserIDWin: win, line: cfg.Hourly.MinDistinct, severity: Medium}
			if cfg.Hourly.ReadsSignups() && newcomers.isNew(k.user, win.Parts[0].First) {
				x.line, x.newUser = cfg.Hourly.NewUserMinDistinct, true
			}
			if win.Upper < x.line {
				continue
			}
			if win.Lower >= x.line && win.LowerDenied >= cfg.HighMinDenied && win.OK >= 1 {
				x.severity = High
			}
			key := k
			key.day = win.Parts[0].Start.Format(record.DateLayout)
			wins[key] = append(wins[key], x)
		}
	}
	out, seen := map[string]Observation{}, hourlySeverities{}
	for k, ws := range wins {
		o := c.observeHours(k, ws)
		out[o.Key] = o
		sk := hourlySeverityKey(k.user, k.template, k.day)
		if prev, ok := seen[sk]; !ok || o.Severity.Rank() > prev.Rank() {
			seen[sk] = o.Severity
		}
	}
	notes, err := c.hourNotes(ctx, q, own, sources)
	if err != nil {
		return nil, nil, nil, err
	}
	if unknown > 0 || cut > 0 {
		notes = append(notes, fmt.Sprintf("%s: 登録の記録の無い日が %d、上限で切れた日が %d あり、その日に登録した利用者を見分けられない。ふつうの線 (%.0f) で判定した", userIDEnumerationName, unknown, cut, cfg.Hourly.MinDistinct))
	}
	return sortedObs(out), seen, notes, nil
}

// loadIDParts は [from, to] の日の部品の値を、(ソース, 利用者, 型) ごとに読む。形の違う key・日の外の値は読まない (ストアの値は信用しない)。
func loadIDParts(ctx context.Context, q store.Query, from, to string, sources []string) (map[idHourKey][]cwlogs.UserIDPart, error) {
	ms, err := q.Metrics(ctx, store.MetricFilter{Metric: cwlogs.MetricUserIDsPart, From: from, To: to, Sources: sources})
	if err != nil {
		return nil, err
	}
	byStart := map[idHourKey]map[time.Time]*cwlogs.UserIDPart{}
	for _, m := range ms {
		k, ok := cwlogs.ParseUserIDPartKey(m.Key)
		if !ok {
			continue
		}
		day, err := time.Parse(record.DateLayout, m.Date)
		offset, minutes, okAt := gapPartKey(k.At)
		if err != nil || !okAt {
			continue
		}
		key, start := idHourKey{source: m.Source, user: k.User, template: k.Template}, day.Add(offset)
		if byStart[key] == nil {
			byStart[key] = map[time.Time]*cwlogs.UserIDPart{}
		}
		p := byStart[key][start]
		if p == nil {
			p = &cwlogs.UserIDPart{Start: start, Minutes: minutes}
			byStart[key][start] = p
		}
		k.Set(p, m.Value)
	}
	out := map[idHourKey][]cwlogs.UserIDPart{}
	for k, ps := range byStart {
		for _, p := range ps {
			if p.IDs >= 1 {
				out[k] = append(out[k], *p)
			}
		}
	}
	return out, nil
}

// observeHours は (ソース, 利用者, 日, 型) の、線に届いた窓を 1 つの観測にまとめる。
func (c UserIDEnumeration) observeHours(k idHourKey, ws []idHourWin) Observation {
	top := ws[0]
	parts := map[time.Time]cwlogs.UserIDPart{}
	reasons := map[string]bool{reasonAboveHourlyLine: true}
	for _, w := range ws {
		if w.better(top) {
			top = w
		}
		if w.newUser {
			reasons[reasonNewUserLine] = true
		}
		switch {
		case w.severity == High:
			reasons[reasonSuccessAmidDenied] = true
		case w.OK >= 1:
			reasons[reasonSuccessOnly] = true
		}
		for _, p := range w.Parts {
			parts[p.Start] = p
		}
	}
	if reasons[reasonSuccessAmidDenied] {
		delete(reasons, reasonSuccessOnly)
	}
	list := make([]cwlogs.UserIDPart, 0, len(parts))
	for _, p := range parts {
		list = append(list, p)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Start.Before(list[j].Start) })
	rfc := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	var hours []string
	var byPart []idHourPart
	for _, p := range list {
		hours = append(hours, rfc(p.Start))
		x := idHourPart{Hour: rfc(p.Start), Minutes: p.Minutes, IDs: p.IDs, OK: p.OK, Denied: p.Denied, Requests: p.Requests, First: rfc(p.First), Last: rfc(p.Last)}
		if p.HasRedirects {
			r := p.Redirects
			x.Redirects = &r
		}
		byPart = append(byPart, x)
	}
	first, last := top.Parts[0], top.Parts[len(top.Parts)-1]
	window := map[string]any{"first_time": rfc(first.First), "last_time": rfc(last.Last), "parts": len(top.Parts), "ids_min": top.Lower, "ids_max": top.Upper,
		"ids_denied_min": top.LowerDenied, "ids_denied_max": top.UpperDenied, "ids_ok_min": top.OK, "approx": top.Lower != top.Upper, "min_distinct": top.line}
	data := map[string]any{"user": userOf(k.user), "source": k.source, "date": k.day, "template": k.template, "hours": hours, "by_part": byPart, "window": window,
		"reasons": sortedKeys(reasons), "high_min_denied": c.All.UserIDEnumeration.HighMinDenied}
	count := fmt.Sprintf("%.0f", top.Lower)
	if top.Lower != top.Upper {
		count = fmt.Sprintf("%.0f〜%.0f", top.Lower, top.Upper)
	}
	summary := fmt.Sprintf("%s が %s で 60 分の窓に %s の異なる ID を開いた (線 %.0f。拒否 %.0f 以上・成功 %.0f 以上。%s から %s UTC)", k.user, k.template, count, top.line,
		top.LowerDenied, top.OK, first.First.UTC().Format("2006-01-02 15:04"), last.Last.UTC().Format("15:04"))
	if top.newUser {
		summary += "。登録して間もない利用者"
	}
	return Observation{Check: c.Name(), Key: strings.Join([]string{"hourly", k.source, k.user, k.day, k.template}, "|"), Severity: top.severity, Summary: summary,
		Fingerprint: fingerprint(top.severity, nil, strings.Join(sortedKeys(reasons), ",")), Data: data, grow: replaceSameDay("date")}
}

// hourNotes は、own の日の、分からない部品の注記。
func (c UserIDEnumeration) hourNotes(ctx context.Context, q store.Query, own, sources []string) ([]string, error) {
	if len(own) == 0 {
		return nil, nil
	}
	load := func(metric string) ([]record.Metric, error) {
		return q.Metrics(ctx, store.MetricFilter{Metric: metric, From: own[0], To: own[len(own)-1], Sources: sources})
	}
	read, err := load(cwlogs.MetricUserIDsPartRead)
	if err != nil {
		return nil, err
	}
	cuts, err := load(cwlogs.MetricUserIDsPartCut)
	if err != nil {
		return nil, err
	}
	marks, err := load(cwlogs.MetricUserProbeDays)
	if err != nil {
		return nil, err
	}
	base, err := time.Parse(record.DateLayout, own[0])
	if err != nil {
		return nil, nil
	}
	var notes []string
	note := func(format string, a ...any) {
		notes = append(notes, userIDEnumerationName+": "+fmt.Sprintf(format, a...))
	}
	at := func(m record.Metric) (time.Time, int, bool) {
		day, err := time.Parse(record.DateLayout, m.Date)
		offset, minutes, ok := gapPartKey(m.Key)
		return day.Add(offset), minutes, ok && err == nil
	}
	line := c.All.UserIDEnumeration.Hourly.Line()
	for _, src := range sources {
		covered, truncated, dropped := 0, 0, 0
		var end time.Time
		for _, m := range read {
			start, minutes, ok := at(m)
			if m.Source != src || !ok {
				continue
			}
			covered += minutes
			if m.Value > 0 {
				truncated++
			}
			if e := start.Add(time.Duration(minutes) * time.Minute); e.After(end) {
				end = e
			}
		}
		for _, m := range cuts {
			_, minutes, ok := at(m)
			// 落とした値が、窓に掛かる部品の数だけ足しても線に届かないなら、判定は変わらない
			if m.Source == src && ok && m.Value*math.Ceil(60/float64(minutes)+1) >= line {
				dropped++
			}
		}
		if covered == 0 {
			note("%s は %s からの部品をまだ読んでいないので、毎時の判定をしていない", src, own[0])
			continue
		}
		if miss := int(end.Sub(base)/time.Minute) - covered; miss > 0 {
			note("%s は読んでいない部品が %d 分あり、その時間の番号を替えた読みは分からない", src, miss)
		}
		if truncated > 0 {
			note("%s は行の上限 (%d) で切れた部品が %d あり、落ちた利用者の番号を替えた読みは分からない", src, cwlogs.MaxRows, truncated)
		}
		if dropped > 0 {
			note("%s は store_top (%d) を超えて残さなかった (利用者, 型) のある部品が %d あり、残さなかった分は分からない", src, c.All.UserIDEnumeration.StoreTop, dropped)
		}
		full, rows := map[string]bool{}, map[string]bool{}
		for _, m := range marks {
			if m.Source != src {
				continue
			}
			switch m.Key {
			case cwlogs.UserProbeIDsHourly:
				full[m.Date] = m.Value >= 24
			case cwlogs.UserProbeIDsHourlyFull:
				rows[m.Date] = true
			}
		}
		for _, d := range own {
			if full[d] && !rows[d] {
				note("%s は %s の利用者の番号と型のある要求が 1 つも無い (利用者の ID か path_ids を取り出せていないことがある)。0 件とはみなさない", src, d)
			}
		}
	}
	return notes, nil
}

// hourlyWaitNotes は、部品で作った日の値の蓄積待ちの注記。
func (c UserIDEnumeration) hourlyWaitNotes(wait enumWait) []string {
	cfg := c.All.UserIDEnumeration
	switch {
	case wait.day > 0:
		return []string{fmt.Sprintf("%s: 日の判定は平常帯の蓄積待ち (数えた日 %d / %d。あと %d 日。hourly を書いた後の、24 時間の全部を読んだ日だけを数える)。窓 (%s) の判定はあと %d 日。毎時の判定は続けている",
			userIDEnumerationName, cfg.MinBaselineDays-wait.day, cfg.MinBaselineDays, wait.day, cfg.Window, max(wait.window, wait.day))}
	case wait.window > 0:
		return []string{fmt.Sprintf("%s: 窓 (%s) の判定は平常帯の蓄積待ち (あと %d 日)。1 日の判定と毎時の判定は続けている", userIDEnumerationName, cfg.Window, wait.window)}
	}
	return nil
}
