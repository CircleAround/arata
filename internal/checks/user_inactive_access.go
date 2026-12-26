package checks

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/ipranges"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/report/schema"
	"github.com/CircleAround/arata/internal/store"
)

// UserInactiveAccess は、有効でない利用者 (アプリが actor の行に state= を付けた身元) の要求を報告する (ADR 0098 の 2 節)。
// 材料は cwlogs の inactive_requests・inactive_passed・inactive_first・inactive_state_requests (http_user_activity。A を時の単位で続きから読んで作る日の値)。
//
// 決定 (ADR 0098 の実装の 2 段目。印 S。R・N・D・X の組は 3 段目で足した。user_inactive_signals.go):
//   - 学習しない。states にある状態で、通った要求 (2xx、GET・HEAD 以外の 3xx) が 1 件以上なら critical、すべて拒まれたら medium
//   - finding は (利用者, 日) ごとに 1 つ (key は `<kind>:<id>|<日>`)。同じ日の複数のソース・複数の state は 1 つにまとめる
//     (同じ要求を 2 つのソースが数えることは無い: A は request_lines のソースだけで、同じロググループを 2 つのソースに書くことは無い前提で足す)
//   - states にも ignore_states にも無い state は、値ごと・日ごとに 1 つの medium (key は `unknown_state=<値>|<日>`。`=` は利用者の key に入らない)。
//     黙って捨てると、アプリが新しい状態を足した日に S が見えなくなる
//   - 片付け: critical は ack できない (ADR 0068)。medium は ack できる (triage.go)
//   - passed_exempt (ADR 0105): 除外の入口に当たって通った要求 (inactive_passed_exempt) は passed に数えず、data の passed_exempt に残す。
//     除外の分しか通っていない組は、すべて拒まれたのと同じ medium (fingerprint も同じ)。除外の外で 1 件でも通れば今どおり critical
//   - relogin (ADR 0123): 外部の ID の連携で入り直した後に通った要求 (inactive_passed_relogin。除外の分を引いた残りで数えてある) も passed に数えず、
//     data の passed_relogin に残す。除外と入り直しの後のほかに 1 件でも通れば critical。fingerprint と証拠は passed_exempt と同じ扱い
//   - hourly と daily の両方に入る。hourly は high 以上だけを記録・通知するので、medium は daily に残る (ADR 0082)
type UserInactiveAccess struct {
	Config config.UserInactiveAccess
	// Signup は signup_burst の設定 (印 X の「同じ日の signup_burst の送り元」と related)。
	Signup config.SignupBurst
	// IPList は怪しい IP の一覧の設定 (ADR 0069)、Ranges はクラウドの事業者の範囲 (ADR 0095) と中継の出口 (ADR 0104)。どちらも nil なら X に使わない。
	IPList *config.IPList
	Ranges *ipranges.Table
	// Multi は user_multi_source の設定 (印 X の multi_source。ADR 0099 の 6 節)。同じソースを読むときだけ、critical_wide を使う。
	Multi config.UserMultiSource
}

// flowNoteLabels は本人の形の値の、注記の言葉。
var flowNoteLabels = map[string]string{ownerShapeYes: "本人の形", ownerShapeNo: "本人の形でない", ownerShapeUnknown: "流れを見ていない"}

const (
	userInactiveAccessName = "user_inactive_access"
	unknownStateKeyPrefix  = "unknown_state="
)

func (UserInactiveAccess) Name() string         { return userInactiveAccessName }
func (UserInactiveAccess) Cadence() Cadence     { return Hourly }
func (UserInactiveAccess) Mode() Mode           { return ModeEvent }
func (UserInactiveAccess) Needs() []record.Kind { return []record.Kind{record.KindHTTPUserActivity} }

// Disabled は、数えるソースが無いとき (既定) に理由を返す (Insights も流さない。ADR 0014)。
func (c UserInactiveAccess) Disabled() string {
	if len(c.Config.Sources) == 0 {
		return "checks." + userInactiveAccessName + ".sources is empty (nothing to read; see `arata help ai playbook " + userInactiveAccessName + "`)"
	}
	return ""
}

// inactiveUser は利用者 1 人の、ある日の値 (ソースと state をまたいで足したもの)。
type inactiveUser struct {
	n, passed float64
	exempt    float64 // passed のうち除外の入口に当たった数 (ADR 0105)
	relogin   float64 // passed のうち、除外の外で、入り直しの後の数 (ADR 0123)
	states    map[string]bool
	first     float64
	ip        string
}

func (c UserInactiveAccess) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	obs, _, err := c.EvaluateWithNotes(ctx, q, w, al)
	return obs, err
}

// EvaluateWithNotes は Evaluate と同じ観測に、coverage.notes の注記を添えて返す (Noter)。
// 決定 (ADR 0098 の 2 節・4 節): D (休眠) だけの利用者は報告せず、数を注記に出す (組み合わせを実データで見直す材料)。
// D の分からない間 (user_last_seen の始まりの日から dormant_days が過ぎるまで) は、その日と残りの日数を、行の上限に当たった日はそのことを出す。
func (c UserInactiveAccess) EvaluateWithNotes(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []string, error) {
	obs, notes, _, err := c.EvaluateWithResets(ctx, q, w, al)
	return obs, notes, err
}

// EvaluateWithResets は EvaluateWithNotes と同じ観測と注記に、1 件ずつ出さなかった再設定の日ごとの数と一覧を添えて返す (ResetCounter。ADR 0150)。
// 取り合いの見方 (contention) を選んでいなければ、数は nil。
func (c UserInactiveAccess) EvaluateWithResets(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []string, []schema.ResetCount, error) {
	// hourly はいつも前の日も評価する (ADR 0147)。注記は窓の日だけ (own)
	dates, own := hourlyDates(w), ownDates(w)
	if len(dates) == 0 {
		return nil, nil, nil, nil
	}
	obs, err := c.evaluate(ctx, q, dates)
	if err != nil {
		return nil, nil, nil, err
	}
	rs, err := c.newResetJudge(ctx, q, dates)
	if err != nil {
		return nil, nil, nil, err
	}
	obs, combos, err := c.addSignals(ctx, q, w, al, dates, own, obs, rs)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := c.addSuspendedBy(ctx, q, obs); err != nil {
		return nil, nil, nil, err
	}
	notes, err := c.notes(ctx, q, sortedMapKeys(own))
	for _, src := range sortedMapKeys(combos) {
		var parts, marks, flows []string
		for _, k := range sortedMapKeys(combos[src]) {
			if m, ok := strings.CutPrefix(k, marksNotePrefix); ok {
				marks = append(marks, fmt.Sprintf("%s %.0f 人", m, combos[src][k]))
				continue
			}
			if m, ok := strings.CutPrefix(k, flowNotePrefix); ok {
				flows = append(flows, fmt.Sprintf("%s %.0f 人", flowNoteLabels[m], combos[src][k]))
				continue
			}
			parts = append(parts, fmt.Sprintf("%s %.0f 人", k, combos[src][k]))
		}
		if len(parts) > 0 {
			notes = append(notes, fmt.Sprintf("user_inactive_access: %s の X を足した組 (窓の中の日の和): %s", src, strings.Join(parts, "、")))
		}
		if len(marks) > 0 {
			// 印の強弱を実データで見直す材料 (ADR 0107 の 5 節。報告した組の、印=強さごとの数)
			notes = append(notes, fmt.Sprintf("user_inactive_access: %s の報告した組の印 (窓の中の日の和): %s", src, strings.Join(marks, "、")))
		}
		if len(flows) > 0 {
			// 本人の形の数と、流れを見ていない数 (ADR 0107 の 3 節。flow を書いていないか、C を読んでいない日の再設定は「分からない」)
			note := fmt.Sprintf("user_inactive_access: %s の再設定 (R) の流れの形 (窓の中の日の和): %s", src, strings.Join(flows, "、"))
			if !c.Config.Flow.Enabled() {
				note += "。flow を書いていないので、本人の形・no_link・update_repeat を見ていない (arata help ai playbook user_inactive_access)"
			}
			notes = append(notes, note)
		}
	}
	if c.Config.CloudRanges && c.Ranges == nil {
		notes = append(notes, "user_inactive_access: cloud_ranges を書いたが ip_ranges が無いので、X にクラウドの事業者の範囲を使っていない (arata help ai ip_ranges)")
	}
	if c.Config.RelayRanges && !c.Ranges.HasRelay() {
		notes = append(notes, "user_inactive_access: relay_ranges を書いたが ip_ranges に中継の出口の一覧 (icloud_relay) が無いので、X から中継の出口を外していない (arata help ai ip_ranges)")
	}
	if c.Config.Anonymous && !c.Ranges.HasAnonymous() {
		notes = append(notes, "user_inactive_access: anonymous を書いたが ip_ranges に匿名のネットワークの出口の一覧 (tor_exit) が無いので、X に匿名のネットワークを使っていない (arata help ai ip_ranges)")
	}
	if c.Config.Relogin.Enabled() && len(c.Config.AfterReset.LinkChange) == 0 {
		notes = append(notes, "user_inactive_access: relogin を書いたが after_reset.link_change が無いので、直前に連携が変わった利用者を見分けず、入り直しの後の要求を medium に下げている (arata help ai playbook user_inactive_access)")
	}
	if len(c.Config.SuspectIPReasons) > 0 && c.IPList == nil {
		notes = append(notes, "user_inactive_access: suspect_ip_reasons を書いたが ip_list が無いので、X に怪しい IP の一覧を使っていない")
	}
	if err != nil || rs == nil {
		return obs, notes, nil, err
	}
	surges, surgeNotes, err := rs.surges(ctx, q, al, sortedMapKeys(own))
	if err != nil {
		return nil, nil, nil, err
	}
	return append(obs, surges...), append(notes, surgeNotes...), rs.counts(sortedMapKeys(own)), nil
}

// notes はソースごとの D の注記。
func (c UserInactiveAccess) notes(ctx context.Context, q store.Query, dates []string) ([]string, error) {
	type srcNotes struct {
		since     float64 // 最後の日の始まりの日
		unknown   float64 // 最後の日の分からない数
		signals   map[string]float64
		truncated map[string]float64
	}
	per := map[string]*srcNotes{}
	get := func(src string) *srcNotes {
		if per[src] == nil {
			per[src] = &srcNotes{signals: map[string]float64{}, truncated: map[string]float64{}}
		}
		return per[src]
	}
	last := dates[len(dates)-1]
	for _, name := range []string{cwlogs.MetricLastSeenSince, cwlogs.MetricInactiveDormantUnknown, cwlogs.MetricInactiveSignals, cwlogs.MetricActivityTruncated} {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: name, From: dates[0], To: last})
		if err != nil {
			return nil, err
		}
		for _, m := range ms {
			if !c.Config.Covers(m.Source) {
				continue
			}
			s := get(m.Source)
			switch name {
			case cwlogs.MetricLastSeenSince:
				if m.Date == last {
					s.since = m.Value
				}
			case cwlogs.MetricInactiveDormantUnknown:
				if m.Date == last {
					s.unknown = m.Value
				}
			case cwlogs.MetricInactiveSignals:
				s.signals[m.Key] += m.Value
			case cwlogs.MetricActivityTruncated:
				s.truncated[m.Date] += m.Value
			}
		}
	}
	lastDay, _ := time.Parse(record.DateLayout, last)
	var out []string
	for _, src := range sortedMapKeys(per) {
		s := per[src]
		if s.since > 0 {
			since := time.Unix(int64(s.since), 0).UTC()
			until := since.AddDate(0, 0, c.Config.DormantDays)
			if until.After(lastDay) {
				out = append(out, fmt.Sprintf("user_inactive_access: %s の D (休眠) は %s まで分からない (user_last_seen の始まりの日 %s から dormant_days %d 日。あと %d 日)",
					src, until.Format(record.DateLayout), since.Format(record.DateLayout), c.Config.DormantDays, int(until.Sub(lastDay).Hours()/24)))
			}
		}
		if s.unknown > 0 {
			out = append(out, fmt.Sprintf("user_inactive_access: %s の D の分からない利用者: %.0f 人 (%s)", src, s.unknown, last))
		}
		if len(s.signals) > 0 {
			var parts []string
			for _, k := range sortedMapKeys(s.signals) {
				parts = append(parts, fmt.Sprintf("%s %.0f 人", k, s.signals[k]))
			}
			out = append(out, fmt.Sprintf("user_inactive_access: %s の報告しない印の組 (窓の中の日の和): %s", src, strings.Join(parts, "、")))
		}
		for _, d := range sortedMapKeys(s.truncated) {
			out = append(out, fmt.Sprintf("user_inactive_access: %s の %s は A が行の上限に当たった時が %.0f つあり、D は誤りうる (落ちた利用者の最後の活動の日が進まない)", src, d, s.truncated[d]))
		}
	}
	return out, nil
}

func (c UserInactiveAccess) evaluate(ctx context.Context, q store.Query, dates []string) ([]Observation, error) {
	read := func(name string) ([]record.Metric, error) {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: name, From: dates[0], To: dates[len(dates)-1]})
		var out []record.Metric
		for _, m := range ms {
			if c.Config.Covers(m.Source) {
				out = append(out, m)
			}
		}
		return out, err
	}
	users := map[string]map[string]*inactiveUser{} // 日 → 利用者 → 値
	get := func(date, user string) *inactiveUser {
		if users[date] == nil {
			users[date] = map[string]*inactiveUser{}
		}
		v := users[date][user]
		if v == nil {
			v = &inactiveUser{states: map[string]bool{}}
			users[date][user] = v
		}
		return v
	}
	for _, name := range []string{cwlogs.MetricInactiveRequests, cwlogs.MetricInactivePassed, cwlogs.MetricInactivePassedExempt, cwlogs.MetricInactivePassedRelogin, cwlogs.MetricInactiveFirst} {
		ms, err := read(name)
		if err != nil {
			return nil, err
		}
		for _, m := range ms {
			parts := strings.SplitN(m.Key, "|", 3)
			if len(parts) < 2 || c.Config.StateClass(parts[1]) != config.StateWatched {
				continue // 設定を変えた後の古い値 (states から外した状態) は読まない
			}
			v := get(m.Date, parts[0])
			v.states[parts[1]] = true
			switch name {
			case cwlogs.MetricInactiveRequests:
				v.n += m.Value
			case cwlogs.MetricInactivePassed:
				v.passed += m.Value
			case cwlogs.MetricInactivePassedExempt:
				v.exempt += m.Value
			case cwlogs.MetricInactivePassedRelogin:
				if c.Config.Relogin.Covers(parts[1]) { // 設定から外した状態の、前に貯めた値では下げない
					v.relogin += m.Value
				}
			case cwlogs.MetricInactiveFirst:
				if ip := ""; len(parts) == 3 {
					ip = parts[2]
					if v.first == 0 || m.Value < v.first || m.Value == v.first && ip < v.ip {
						v.first, v.ip = m.Value, ip
					}
				}
			}
		}
	}
	unknown := map[string]map[string]float64{} // 日 → state → 数
	ms, err := read(cwlogs.MetricInactiveStates)
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		// 空の key (state の無い要求。#207 の前の版の収集が数えていたもの) は state ではない
		if m.Key == "" || c.Config.StateClass(m.Key) != config.StateUnknown {
			continue
		}
		if unknown[m.Date] == nil {
			unknown[m.Date] = map[string]float64{}
		}
		unknown[m.Date][m.Key] += m.Value
	}
	var obs []Observation
	for _, date := range dates {
		for _, user := range sortedMapKeys(users[date]) {
			if v := users[date][user]; v.n > 0 {
				obs = append(obs, c.observe(user, date, *v))
			}
		}
		for _, s := range sortedMapKeys(unknown[date]) {
			obs = append(obs, c.observeUnknown(s, date, unknown[date][s]))
		}
	}
	return obs, nil
}

func (c UserInactiveAccess) observe(user, date string, v inactiveUser) Observation {
	states := sortedMapKeys(v.states)
	// 除外の数は通った数を超えない (日の値の壊れ・ソースの足し合わせで超えても、通った数で止める)
	exempt := max(0, min(v.exempt, v.passed))
	relogin := max(0, min(v.relogin, v.passed-exempt))
	passed := v.passed - exempt - relogin
	data := map[string]any{"user": user, "date": date, "states": states, "requests": v.n, "passed": passed, "rejected": v.n - v.passed, "signals": []string{"S"}}
	if exempt > 0 {
		data["passed_exempt"] = exempt
	}
	if relogin > 0 {
		data["passed_relogin"] = relogin
	}
	if v.first > 0 {
		data["first_at"] = time.Unix(int64(v.first), 0).UTC().Format(time.RFC3339)
	}
	if v.ip != "" {
		data["first_ip"] = v.ip
	}
	sev := Critical
	summary := fmt.Sprintf("有効でない利用者 (%s) の身元で要求が通った: %s (通った要求 %.0f 件、拒まれた %.0f 件)", strings.Join(states, "・"), user, passed, v.n-v.passed)
	var lowered []string // passed から外した内訳
	if exempt > 0 {
		summary = strings.TrimSuffix(summary, ")") + fmt.Sprintf("、除外の入口 %.0f 件)", exempt)
		lowered = append(lowered, fmt.Sprintf("除外の入口 (passed_exempt) %.0f 件", exempt))
	}
	if relogin > 0 {
		summary = strings.TrimSuffix(summary, ")") + fmt.Sprintf("、外部の ID の連携で入り直した後 %.0f 件)", relogin)
		lowered = append(lowered, fmt.Sprintf("外部の ID の連携で入り直した後 (relogin) %.0f 件", relogin))
	}
	if passed == 0 {
		sev = Medium
		// 入り直しの後の要求は新しいセッションなので、古い cookie や token の話は、ほかに要求があるときだけ書く
		rest := "すべて拒まれた。cookie や token がまだ使われている"
		switch {
		case relogin > 0 && v.n == v.passed:
			rest = strings.Join(lowered, "と") + "だけ"
		case len(lowered) > 0:
			rest = strings.Join(lowered, "と") + "のほかは" + rest
		}
		summary = fmt.Sprintf("有効でない利用者 (%s) の身元の要求 %.0f 件: %s (%s)", strings.Join(states, "・"), v.n, user, rest)
	}
	return Observation{Check: c.Name(), Key: user + "|" + date, Severity: sev, Summary: summary, Fingerprint: fingerprint(sev, nil, strings.Join(states, ",")), Data: data}
}

func (c UserInactiveAccess) observeUnknown(state, date string, n float64) Observation {
	data := map[string]any{"state": state, "date": date, "requests": n, "unknown_state": true}
	summary := fmt.Sprintf("states にも ignore_states にも無い state %q の要求 %.0f 件 (アプリが新しい状態を出している。どちらかに書く)", state, n)
	return Observation{Check: c.Name(), Key: unknownStateKeyPrefix + state + "|" + date, Severity: Medium, Summary: summary, Fingerprint: fingerprint(Medium, nil, "unknown_state"), Data: data}
}

func sortedMapKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// addSuspendedBy は、罠で凍結した (by=system) 利用者の S に、suspended_by・suspended_at と trap_hit の related を添える (ADR 0106 の 2 節)。
// 材料は表 suspension_open (開いている凍結)。重大度は変えない (罠に当たった機械が凍結の後も叩き続けている、と読める材料)。
// 利用者の ID (<種類>:<ID> の ID) と凍結の対象の ID が同じものを同じ利用者とする。表の無いソースでは何もしない。
func (c UserInactiveAccess) addSuspendedBy(ctx context.Context, q store.Query, obs []Observation) error {
	bySystem := map[string]time.Time{}
	for _, src := range c.Config.Sources {
		rows, _, err := q.OpenSuspensions(ctx, src)
		if err != nil {
			return err
		}
		for _, r := range rows {
			if r.ByKind == "system" {
				bySystem[r.ID] = r.LockedAt
			}
		}
	}
	if len(bySystem) == 0 {
		return nil
	}
	for i, o := range obs {
		user, _ := o.Data["user"].(string)
		_, id, ok := strings.Cut(user, ":")
		if !ok || len(evStrings(o.Data["states"])) == 0 {
			continue
		}
		at, ok := bySystem[id]
		if !ok {
			continue
		}
		obs[i].Data["suspended_by"] = "system"
		obs[i].Data["suspended_at"] = at.UTC().Format(time.RFC3339)
		related := evStrings(o.Data["related"])
		if !slices.Contains(related, trapHitName) {
			obs[i].Data["related"] = append(append([]string(nil), related...), trapHitName)
		}
	}
	return nil
}
