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
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/ipranges"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/report/schema"
	"github.com/CircleAround/arata/internal/store"
)

// 再設定を「アカウントの取り合い」と「別の場所からのアカウントの変更」で見る (ADR 0150。contention を書いた設定だけ)。
//
// 決定 (ADR 0150):
//   - high: 取り合い (再設定と別の場所からの、後 24 時間のログインの失敗か、前後 24 時間の別の再設定の成功) と、後 24 時間のアカウントの変更か退会。
//     または、再設定と別の場所からのアカウントの変更 (退会は入れない)
//   - medium: 取り合いと送信だけ
//   - 匿名の出口と reset_many の組は、今までの重さのまま残す (addSignals が決める)
//   - ほかは 1 件ずつ出さず、日ごとの数と一覧 (coverage.resets) にする。S・N+D・ほかのチェックは変えない
//   - 失敗した側が本人か相手かは決めつけない。読めない送り元は、別の場所とも同じ場所とも言わない (数だけ data に出す)
//   - 失敗と再設定は実際の時刻 (秒) で比べる。変更・退会・送信は A の行の幅で重ねる概数 (見落とさない向き)

// 取り合いの見方で指摘にした形 (data の contention.shapes)。
const (
	shapeContentionChange   = "contention_change"
	shapeContentionClose    = "contention_close"
	shapeChangeElsewhere    = "change_elsewhere"
	shapeContentionOutbound = "contention_outbound"
)

// 件数の側の印のうち、出来事から決めるもの (ほかは今までの印と X の理由の名前)。
const (
	countContention    = "contention"
	countChange        = "change"
	countClose         = "account_close"
	countOutbound      = "outbound"
	countUnknownSource = "unknown_source"
)

// resetSurgeKeyPrefix は急増の finding の key の頭。
const resetSurgeKeyPrefix = "reset_surge="

// maxOtherGroups は data に出す別の場所の数。
const maxOtherGroups = 5

// resetEvent は再設定のあった利用者の出来事 1 つ (収集の inactive_reset_events)。group は空なら読めない送り元。
type resetEvent struct {
	kind     string
	from, to int64
	group    string
	n        float64
}

// parseResetEvent は inactive_reset_events の key と値を読む。日の値はログ由来なので、決まった形だけを受ける:
// 種類は reset・fail・after_reset の種類、時刻は 1 時間の中で前後が正しい秒、まとまりは今の粒度の正規の形か "-"、数は 1 以上の有限の値。
func parseResetEvent(key string, v float64, ct config.ResetContention) (user string, e resetEvent, ok bool) {
	ks := strings.Split(key, "|")
	if len(ks) != 5 || !validUserKey(ks[0]) || !(v >= 1) || math.IsInf(v, 0) {
		return "", resetEvent{}, false
	}
	if ks[1] != cwlogs.ResetEventReset && ks[1] != cwlogs.ResetEventFail && !slices.Contains(config.AfterResetKinds, ks[1]) {
		return "", resetEvent{}, false
	}
	from, err1 := strconv.ParseInt(ks[2], 10, 64)
	to, err2 := strconv.ParseInt(ks[3], 10, 64)
	if err1 != nil || err2 != nil || from <= 0 || to < from || to-from > 3600 {
		return "", resetEvent{}, false
	}
	e = resetEvent{kind: ks[1], from: from, to: to, group: ks[4], n: math.Floor(v)}
	if e.group == cwlogs.ResetNoGroup {
		e.group = ""
	} else if !ipranges.ValidGroupWith(e.group, ct.IPv4Prefix, ct.IPv6Prefix) {
		return "", resetEvent{}, false
	}
	return ks[0], e, true
}

// resetVerdict は再設定 1 つの判定。
type resetVerdict struct {
	at                        int64
	group                     string
	sev                       Severity
	shapes                    []string
	fails                     float64 // 別の場所からの失敗 (再設定の後)
	before, after             int     // 別の場所からの別の再設定 (前 24 時間・後 24 時間)
	changes, changesElsewhere map[string]float64
	closes, outbound          float64
	unknownSource             float64
	crossFamily               bool
	others                    map[string]bool // 別の場所
}

func (v resetVerdict) contention() bool { return v.fails > 0 || v.before > 0 || v.after > 0 }

// judgeReset は、時刻 at・まとまり group の再設定を、同じ利用者の出来事 events から判定する。
func judgeReset(at int64, group string, events []resetEvent) resetVerdict {
	w := int64(config.ResetContentionWindow / time.Second)
	v := resetVerdict{at: at, group: group, changes: map[string]float64{}, changesElsewhere: map[string]float64{}, others: map[string]bool{}}
	elsewhere := func(e resetEvent) bool {
		if e.group == "" {
			v.unknownSource += e.n
		}
		differ, cross := ipranges.GroupsDiffer(group, e.group)
		if differ {
			v.others[e.group] = true
			v.crossFamily = v.crossFamily || cross
		}
		return differ
	}
	for _, e := range events {
		switch {
		case e.kind == cwlogs.ResetEventReset:
			before, after := inResetWindow(e, at-w, at), inResetWindow(e, at, at+w)
			if e.group == group || !before && !after || !elsewhere(e) {
				continue
			}
			if before {
				v.before++
			}
			if after {
				v.after++
			}
		case e.kind == cwlogs.ResetEventFail:
			// 失敗は再設定より後だけ (同じ秒は後と言えない)。最初と最後はどちらも実際の失敗の時刻
			if e.to > at && e.from <= at+w && elsewhere(e) {
				v.fails += e.n
			}
		case e.to < at || e.from > at+w:
		case slices.Contains(config.AccountChangeKinds, e.kind):
			v.changes[e.kind] += e.n
			if elsewhere(e) {
				v.changesElsewhere[e.kind] += e.n
			}
		case e.kind == "account_close":
			v.closes += e.n
		case e.kind == "outbound":
			v.outbound += e.n
		}
	}
	if v.contention() && len(v.changes) > 0 {
		v.shapes = append(v.shapes, shapeContentionChange)
	}
	if v.contention() && v.closes > 0 {
		v.shapes = append(v.shapes, shapeContentionClose)
	}
	if len(v.changesElsewhere) > 0 {
		v.shapes = append(v.shapes, shapeChangeElsewhere)
	}
	switch {
	case len(v.shapes) > 0:
		v.sev = High
	case v.contention() && v.outbound > 0:
		v.sev, v.shapes = Medium, []string{shapeContentionOutbound}
	}
	return v
}

// inResetWindow は、再設定の行 e の最初か最後 (どちらも実際の再設定の時刻) が [lo, hi] にあるか。
func inResetWindow(e resetEvent, lo, hi int64) bool {
	return e.from >= lo && e.from <= hi || e.to >= lo && e.to <= hi
}

// userReset は、ある日の利用者 1 人の判定。
type userReset struct {
	best  resetVerdict
	marks map[string]bool // 件数の側の印
}

// judgeUser は、その日 [lo, hi) の再設定を全部判定し、いちばん重いもの (同じなら形の多いもの、早いもの) を返す。その日の再設定が無ければ ok = false。
func judgeUser(lo, hi int64, events []resetEvent) (userReset, bool) {
	out := userReset{marks: map[string]bool{}}
	found := false
	for _, r := range events {
		if r.kind != cwlogs.ResetEventReset {
			continue
		}
		for i, at := range []int64{r.from, r.to} {
			if at < lo || at >= hi || i == 1 && r.to == r.from {
				continue
			}
			v := judgeReset(at, r.group, events)
			for m, on := range map[string]bool{countContention: v.contention(), countChange: len(v.changes) > 0, countClose: v.closes > 0,
				countOutbound: v.outbound > 0, countUnknownSource: v.unknownSource > 0 || r.group == ""} {
				if on {
					out.marks[m] = true
				}
			}
			b := out.best
			if !found || v.sev.Rank() > b.sev.Rank() || v.sev == b.sev && (len(v.shapes) > len(b.shapes) || len(v.shapes) == len(b.shapes) && v.at < b.at) {
				out.best, found = v, true
			}
		}
	}
	return out, found
}

// resetDay は、ある日・あるソースの読めた時の数。
type resetDay struct{ hours, read float64 }

// resetJudge は取り合いの見方の判定の途中。
type resetJudge struct {
	c       UserInactiveAccess
	users   map[string]map[string]*userReset // 日 → 利用者
	hours   map[string]map[string]*resetDay  // 日 → ソース
	dropped map[string]float64
	kept    map[string]bool           // <日>|<利用者>。今までの重さのまま指摘にした組 (匿名の出口・reset_many)
	flow    map[string]map[string]int // 日 → no_link・update_repeat → 利用者の数 (再設定の後に使われた組)
}

// newResetJudge は dates の材料を読んで判定する。contention を書いていなければ nil。
func (c UserInactiveAccess) newResetJudge(ctx context.Context, q store.Query, dates []string) (*resetJudge, error) {
	if !c.Config.Contention.Enabled() {
		return nil, nil
	}
	rs := &resetJudge{c: c, users: map[string]map[string]*userReset{}, dropped: map[string]float64{}, kept: map[string]bool{}, flow: map[string]map[string]int{}}
	var err error
	if rs.hours, err = c.resetHours(ctx, q, dates[0], dates[len(dates)-1]); err != nil {
		return nil, err
	}
	events := map[string]map[string][]resetEvent{}
	for _, name := range []string{cwlogs.MetricResetEvents, cwlogs.MetricResetDropped} {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: name, From: dates[0], To: dates[len(dates)-1]})
		if err != nil {
			return nil, err
		}
		for _, m := range ms {
			if !c.Config.Covers(m.Source) {
				continue
			}
			if name == cwlogs.MetricResetDropped {
				rs.dropped[m.Date] += max(0, m.Value)
				continue
			}
			user, e, ok := parseResetEvent(m.Key, m.Value, c.Config.Contention)
			if !ok || e.kind != cwlogs.ResetEventReset && e.kind != cwlogs.ResetEventFail && len(c.Config.AfterReset.Endpoints(e.kind)) == 0 {
				continue // 設定から外した種類の、前に貯めた値は読まない
			}
			if events[m.Date] == nil {
				events[m.Date] = map[string][]resetEvent{}
			}
			events[m.Date][user] = append(events[m.Date][user], e)
		}
	}
	for date, us := range events {
		d, err := time.Parse(record.DateLayout, date)
		if err != nil {
			continue
		}
		rs.users[date] = map[string]*userReset{}
		for user, es := range us {
			if u, ok := judgeUser(d.Unix(), d.AddDate(0, 0, 1).Unix(), es); ok {
				rs.users[date][user] = &u
			}
		}
	}
	return rs, nil
}

// resetHours は、ログを読んだ時の数と、そのうち取り合いの見方で読めた時の数 (日 → ソース)。
func (c UserInactiveAccess) resetHours(ctx context.Context, q store.Query, first, last string) (map[string]map[string]*resetDay, error) {
	out := map[string]map[string]*resetDay{}
	for _, name := range []string{cwlogs.MetricActivityHours, cwlogs.MetricResetReadHours} {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: name, From: first, To: last})
		if err != nil {
			return nil, err
		}
		for _, m := range ms {
			if !c.Config.Covers(m.Source) {
				continue
			}
			if out[m.Date] == nil {
				out[m.Date] = map[string]*resetDay{}
			}
			h := out[m.Date][m.Source]
			if h == nil {
				h = &resetDay{}
				out[m.Date][m.Source] = h
			}
			if name == cwlogs.MetricActivityHours {
				h.hours = m.Value
			} else {
				h.read = m.Value
			}
		}
	}
	return out, nil
}

// unknownHours は、その日の、ログは読んだが取り合いの見方では読めていない時の数。
func (rs *resetJudge) unknownHours(date string) int {
	n := 0.0
	for _, h := range rs.hours[date] {
		n += max(0, h.hours-h.read)
	}
	return int(n)
}

// legacy は、今までの印 (marks) と X の理由 (x) を、件数の側の印に足し、流れの印を日ごとに数える (addSignals が R の候補ごとに呼ぶ)。
func (rs *resetJudge) legacy(date, user string, marks map[string]string, x map[string][]string) {
	for _, m := range []string{markNoLink, markUpdateRepeat} {
		if marks[m] != "" {
			if rs.flow[date] == nil {
				rs.flow[date] = map[string]int{}
			}
			rs.flow[date][m]++
		}
	}
	u := rs.users[date][user]
	if u == nil {
		return
	}
	for m := range marks {
		if m != markX && m != markSensitiveAfter { // X は理由の名前で、書き込みは出来事の印で数える
			u.marks[m] = true
		}
	}
	for _, reasons := range x {
		for _, r := range reasons {
			u.marks[r] = true
		}
	}
}

// apply は、指摘にする判定を obs に足す (同じ利用者・同じ日の観測があればまとめる)。
func (rs *resetJudge) apply(obs []Observation, byKey map[string]int) []Observation {
	for _, date := range sortedMapKeys(rs.users) {
		for _, user := range sortedMapKeys(rs.users[date]) {
			v := rs.users[date][user].best
			if v.sev == "" {
				continue
			}
			o := rs.observe(user, date, v)
			if i, ok := byKey[o.Key]; ok {
				obs[i] = mergeContention(obs[i], o)
				continue
			}
			byKey[o.Key] = len(obs)
			obs = append(obs, o)
		}
	}
	return obs
}

func (rs *resetJudge) observe(user, date string, v resetVerdict) Observation {
	ct := rs.c.Config.Contention
	at := time.Unix(v.at, 0).UTC().Format(time.RFC3339)
	d := map[string]any{"shapes": v.shapes, "window": "24h", "reset_at": at, "reset_group": v.group, "ipv4_prefix": ct.IPv4Prefix, "ipv6_prefix": ct.IPv6Prefix,
		"failures_elsewhere": v.fails, "resets_elsewhere_before": v.before, "resets_elsewhere_after": v.after,
		"changes": v.changes, "changes_elsewhere": v.changesElsewhere, "account_close": v.closes, "outbound": v.outbound, "approx": true}
	if v.before > 0 && v.after == 0 && v.fails == 0 {
		d["previous_reset_only"] = true // 取り合いが、前の別の再設定だけで成り立つ
	}
	if v.crossFamily {
		d["cross_family"] = true
	}
	if v.unknownSource > 0 {
		d["unknown_source"] = v.unknownSource
	}
	if n := rs.unknownHours(date) + rs.unknownHours(addDays(date, 1)); n > 0 {
		d["unknown_hours"] = n
	}
	others := sortedKeys(v.others)
	if len(others) > maxOtherGroups {
		others = others[:maxOtherGroups]
	}
	if len(others) > 0 {
		d["other_groups"] = others
	}
	var parts []string
	num := func(f float64) string { return strconv.FormatFloat(f, 'f', 0, 64) }
	if v.fails > 0 {
		parts = append(parts, "後に別の場所からログインの失敗 "+num(v.fails)+" 件")
	}
	if v.before+v.after > 0 {
		parts = append(parts, fmt.Sprintf("前後に別の場所から再設定 %d 件", v.before+v.after))
	}
	for _, k := range sortedMapKeys(v.changes) {
		p := afterKindLabels[k] + " " + num(v.changes[k]) + " 件"
		if n := v.changesElsewhere[k]; n > 0 {
			p += " (別の場所から " + num(n) + " 件)"
		}
		parts = append(parts, p)
	}
	if v.closes > 0 {
		parts = append(parts, afterKindLabels["account_close"]+" "+num(v.closes)+" 件")
	}
	if v.outbound > 0 {
		parts = append(parts, afterKindLabels["outbound"]+" "+num(v.outbound)+" 件")
	}
	head := "アカウントの取り合い"
	if !v.contention() {
		head = "再設定と別の場所からのアカウントの変更"
	}
	summary := fmt.Sprintf("%s: %s (再設定 %s。%s)", head, user, at, strings.Join(parts, "、"))
	return Observation{Check: rs.c.Name(), Key: user + "|" + date, Severity: v.sev, Summary: summary, Fingerprint: fingerprint(v.sev, nil, "contention", strings.Join(v.shapes, ",")),
		Data: map[string]any{"user": user, "date": date, "signals": []string{"R"}, "contention": d}}
}

// mergeContention は、同じ利用者・同じ日の観測 s (S・N+D・残した R の組) に、取り合いの観測 o をまとめる。重大度は重い方。
func mergeContention(s, o Observation) Observation {
	flags := map[string]bool{}
	for _, l := range [][]string{evStrings(s.Data["signals"]), evStrings(o.Data["signals"])} {
		for _, f := range l {
			flags[f] = true
		}
	}
	s.Data["signals"] = orderedSignals(flags)
	s.Data["contention"] = o.Data["contention"]
	if o.Severity.Rank() > s.Severity.Rank() {
		s.Severity = o.Severity
	}
	s.Summary += "。" + o.Summary
	s.Fingerprint = fingerprint(s.Severity, nil, s.Fingerprint, o.Fingerprint)
	return s
}

// counts は dates の、1 件ずつ出さなかった再設定の数と一覧。ログを読んでいない日は出さない。
func (rs *resetJudge) counts(dates []string) []schema.ResetCount {
	var out []schema.ResetCount
	for _, date := range dates {
		if len(rs.hours[date]) == 0 {
			continue
		}
		r := schema.ResetCount{Check: rs.c.Name(), Date: date, Users: len(rs.users[date]), Marks: map[string]int{}, List: []schema.CountedReset{},
			NoLink: rs.flow[date][markNoLink], UpdateRepeat: rs.flow[date][markUpdateRepeat], UnknownHours: rs.unknownHours(date), Dropped: int(rs.dropped[date])}
		for _, user := range sortedMapKeys(rs.users[date]) {
			u := rs.users[date][user]
			if u.best.sev != "" || rs.kept[date+"|"+user] {
				r.Reported++
				continue
			}
			r.Counted++
			marks := sortedKeys(u.marks)
			for _, m := range marks {
				r.Marks[m]++
			}
			r.List = append(r.List, schema.CountedReset{User: user, Marks: marks})
		}
		out = append(out, r)
	}
	return out
}

// surges は、dates の no_link・update_repeat の数を、過去の日の最大と別々に比べ、急に増えた日の観測を返す (medium)。
// 基準の日は、全部の時 (24) を取り合いの見方で読めて、流れの段と利用者の送り元の組もある日だけ。足りなければ判定せず、注記を返す。
func (rs *resetJudge) surges(ctx context.Context, q store.Query, al *allowlist.List, dates []string) ([]Observation, []string, error) {
	c, ct := rs.c, rs.c.Config.Contention
	if !c.Config.Flow.Enabled() || len(dates) == 0 {
		return nil, nil, nil
	}
	last := addDays(dates[len(dates)-1], -1)
	var past []string
	for d := addDays(dates[0], -ct.SurgeBaselineDays); d <= last; d = addDays(d, 1) {
		past = append(past, d)
	}
	hours, err := c.resetHours(ctx, q, past[0], last)
	if err != nil {
		return nil, nil, err
	}
	recorded := map[string]bool{}
	ms, err := q.Metrics(ctx, store.MetricFilter{Metric: record.MetricUserIPRecorded, From: past[0], To: last})
	if err != nil {
		return nil, nil, err
	}
	for _, m := range ms {
		if m.From == record.KindHTTPUserActivity && c.Config.Covers(m.Source) {
			recorded[m.Date+"|"+m.Source] = true
		}
	}
	flowIn, err := c.flowSteps(ctx, q, past)
	if err != nil {
		return nil, nil, err
	}
	cands, _, err := c.candidates(ctx, q, past)
	if err != nil {
		return nil, nil, err
	}
	known, counts := map[string]bool{}, map[string]map[string]int{}
	for _, d := range past {
		known[d] = len(hours[d]) > 0 && flowIn.known[d]
		for src, h := range hours[d] {
			known[d] = known[d] && h.hours >= 24 && h.read >= 24 && recorded[d+"|"+src]
		}
		if !known[d] {
			continue
		}
		counts[d] = map[string]int{}
		for _, v := range cands[d] {
			if !v.flags["R"] {
				continue
			}
			for m := range flowMarks(c.flowOf(flowIn, v, al), c.Config.Flow.MaxUpdateAttempts) {
				counts[d][m]++
			}
		}
	}
	var obs []Observation
	var notes []string
	for _, date := range dates {
		days, most := 0, map[string]int{}
		for _, d := range baseDates(date, ct.SurgeBaselineDays) {
			if !known[d] {
				continue
			}
			days++
			for m, n := range counts[d] {
				most[m] = max(most[m], n)
			}
		}
		if days < ct.SurgeMinBaselineDays {
			notes = append(notes, fmt.Sprintf("%s: %s の no_link・update_repeat の急増は分からない (全部の時を読めた過去の日が %d 日。%d 日要る)", c.Name(), date, days, ct.SurgeMinBaselineDays))
			continue
		}
		for _, m := range []string{markNoLink, markUpdateRepeat} {
			n := rs.flow[date][m]
			if n < ct.SurgeMin || n < most[m]*ct.SurgeFactor {
				continue
			}
			obs = append(obs, Observation{Check: c.Name(), Key: resetSurgeKeyPrefix + m + "|" + date, Severity: Medium,
				Summary:     fmt.Sprintf("再設定の「%s」が急に増えた: %s に %d 人 (過去 %d 日の最大 %d 人)。再設定の流れを迂回する攻撃か、入口の変更を確かめる", markLabels[m], date, n, days, most[m]),
				Fingerprint: fingerprint(Medium, nil, "reset_surge", m),
				Data: map[string]any{"date": date, "reset_surge": m, "count": n, "baseline_max": most[m], "baseline_days_with_data": days,
					"threshold": max(ct.SurgeMin, most[m]*ct.SurgeFactor)}})
		}
	}
	sort.Strings(notes)
	return obs, notes, nil
}

// legacyInactive は、contention を書いた設定の、今までの見方 (contention だけを外したもの)。書いていなければ nil (ほかのチェックは finding を読むだけで足りる)。
func legacyInactive(c config.Checks) *UserInactiveAccess {
	if !c.UserInactiveAccess.Contention.Enabled() {
		return nil
	}
	u := UserInactiveAccess{Config: c.UserInactiveAccess, Signup: c.SignupBurst, Multi: c.UserMultiSource}
	u.Config.Contention = config.ResetContention{}
	return &u
}
