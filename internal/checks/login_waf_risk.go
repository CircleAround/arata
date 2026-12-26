package checks

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/ipranges"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// LoginWAFRisk は、漏れたパスワードの印 (WAF のラベル) の付いたログインの成功と、その後の書き込み (ADR 0140)。
//
// 決定:
//   - 結び方は signup_waf_risk と同じ (同じ送り元で join_window の中。推定)。ログインの行は (最初の分, 最後の分) の幅を持つので、幅と重なれば結ぶ
//   - 結べただけは low。後の動きが follow_window の中に重なれば、同じ Key (<kind>:<id>|<ログインの日>) のまま上がる。同じ日のログインはまとめ、いちばん重いものを取る
//   - 時刻は分の単位。書き込みの行の幅が窓に重なれば、その行の数を全部足す (見落とさない向きの概数)
//   - 評価する日の前の日のログインから見直し、次の日の値まで読む (窓は 24h まで。前の日の全部を見直すので、同じ Key の重大度が一部のログインだけで決まらない)
//   - 分からないこと (after_reset が無い、日の値が期限で無い、上限に当たった) は later_unknown に書き、重大度は下げない
//   - allowlist の source_ips の送り元は結ばない (signup_waf_risk と同じ)
type LoginWAFRisk struct {
	Config config.LoginWAFRisk
	WAF    config.SignupWAF
	After  config.AfterReset
	// Activity はログインの成功を読むソース、Inactive は after_reset の書き込みを数えるソース。
	Activity, Inactive func(source string) bool
	Ranges             *ipranges.Table
}

const loginWAFRiskName = "login_waf_risk"

// loginAfterKinds は、後の動きとして読む after_reset の種類。
// 決定 (ADR 0150): 口座の変更 (payout_change) と退会 (account_close) は読まない。この 2 つは WAF の入口 (waf_paths) で数えていて、両方で数えると二重になる
var loginAfterKinds = []string{"outbound", "email_change", "password_change", "link_change", "account_update"}

// 後の動きの印 (data の later。この順)。
const (
	laterEmailChange    = "email_change"
	laterLinkChange     = "link_change"
	laterElsewhere      = "change_elsewhere"      // パスワードかアカウントの変更が、ログインと別の送り元から来た
	laterAccountUpdate  = "account_update"        // 項目の分からないアカウントの変更 (重大度は account_update_severity)
	laterEmailConfirm   = "email_confirm"         // アカウントの変更の後の、同じ送り元の確かめのリンク
	laterOutbound       = "outbound"              // 送信が outbound_min 以上
	laterAccountChange  = "account_change"        // 口座の変更 (WAF)
	laterWithdraw       = "withdraw"              // 退会の要求が withdraw_min 以上 (WAF)
	laterWithdrawOthers = "withdraw_other_logins" // 退会と、同じ送り元のほかの利用者のログイン
)

var loginLaterOrder = []string{laterEmailChange, laterLinkChange, laterElsewhere, laterAccountUpdate, laterEmailConfirm, laterOutbound, laterAccountChange, laterWithdraw, laterWithdrawOthers}

func (LoginWAFRisk) Name() string     { return loginWAFRiskName }
func (LoginWAFRisk) Cadence() Cadence { return Hourly }
func (LoginWAFRisk) Mode() Mode       { return ModeEvent }
func (LoginWAFRisk) Needs() []record.Kind {
	return []record.Kind{record.KindWAFSignup, record.KindHTTPUserActivity}
}

// Disabled は、ログインのパスか印のラベルか WAF のソースが空なら理由を返す。
func (c LoginWAFRisk) Disabled() string {
	if !c.Config.Enabled() || len(c.WAF.Sources) == 0 {
		return "checks." + loginWAFRiskName + ".login_paths, labels or checks.signup_waf.sources is empty (nothing to join; see `arata help ai playbook " + loginWAFRiskName + "`)"
	}
	return ""
}

func (c LoginWAFRisk) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	obs, _, err := c.EvaluateWithNotes(ctx, q, w, al)
	return obs, err
}

// UserIPNeeds は読む組 (ログインの成功と、その後の書き込み)。
func (c LoginWAFRisk) UserIPNeeds(w collect.Window) []UserIPNeed {
	dates := windowDates(w)
	if len(dates) == 0 {
		return nil
	}
	return []UserIPNeed{c.need(addDays(dates[0], -1), addDays(dates[len(dates)-1], 1))}
}

func (c LoginWAFRisk) need(first, last string) UserIPNeed {
	return UserIPNeed{From: record.KindHTTPUserActivity, Read: cwlogs.MetricLoginHours, Covers: c.Activity, First: first, Last: last,
		Effect: "印の付いたログインの成功を結べず指摘が出ない・後の書き込みが分からず軽いままのことがある"}
}

// span は最初と最後の分。
type span struct{ from, to time.Time }

// within は分 at から w の中と重なるか。
func (s span) within(at time.Time, w time.Duration) bool {
	return !s.to.Before(at) && !s.from.After(at.Add(w))
}

type loginOK struct {
	span
	user, ip, date, source string
}

type loginWrite struct {
	span
	ip, kind string
	n        float64
}

type loginPost struct {
	minute time.Time
	n      float64
	labels map[string]bool
}

type wafRequest struct {
	at    time.Time
	kind  string
	n     float64
	users map[string]bool // パスの利用者の ID (user_in_path のときだけ)
}

type loginData struct {
	logins   []loginOK
	byIP     map[string][]loginOK
	writes   map[string][]loginWrite
	posts    map[string][]*loginPost
	requests map[string][]*wafRequest
	missing  map[string]bool // ログインの組の記録が無い日
	dropped  map[string]bool // login_ids が上限に当たった日
}

// loginResult は同じ Key にまとめた結果。
type loginResult struct {
	user, date      string
	ips, labels     map[string]bool
	marks, unmarked map[string]bool
	unknown         map[string]bool // 記録の無い日
	dropped         map[string]bool
	first           time.Time
	gap             int
	logins          int
	risky           float64
	counts          map[string]float64
	ambiguous       bool
	pathSame        bool
	pathOther       bool
	kindsUnknown    bool
	relay           map[string]any
}

// EvaluateWithNotes は判定と、上限に当たった日の注記。
func (c LoginWAFRisk) EvaluateWithNotes(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []string, error) {
	// hourly はいつも前の日も評価する (ADR 0147)。前の日のログインは今までも結んでいた (日をまたぐ結び)。注記は窓の日だけ (own)
	dates, own := hourlyDates(w), ownDates(w)
	if len(dates) == 0 || c.Disabled() != "" {
		return nil, nil, nil
	}
	first, last := dates[0], dates[len(dates)-1]
	d, notes, err := c.load(ctx, q, first, last, own)
	if err != nil {
		return nil, nil, err
	}
	join := c.Config.JoinWindowDuration()
	results := map[string]*loginResult{}
	perMinute := map[*loginPost]map[string]bool{} // 印の付いた分 → 結んだ利用者
	type hit struct {
		r *loginResult
		p *loginPost
	}
	var hits []hit
	for _, l := range d.logins {
		if l.date > last || al.SourceIPAllowed(l.ip) {
			continue
		}
		matched := false
		for _, p := range d.posts[l.ip] {
			if p.minute.Add(-join).After(l.to.Add(59*time.Second)) || p.minute.Add(59*time.Second+join).Before(l.from) {
				continue
			}
			key := l.user + "|" + l.date
			r := results[key]
			if r == nil {
				r = &loginResult{user: l.user, date: l.date, ips: map[string]bool{}, labels: map[string]bool{}, marks: map[string]bool{}, unmarked: map[string]bool{},
					unknown: map[string]bool{}, dropped: map[string]bool{}, counts: map[string]float64{}}
				results[key] = r
			}
			if !matched {
				matched = true
				r.logins++
			}
			// 印の付いた POST の分を、ログインの行の幅の中に寄せたものをログインの時とみなす
			at := p.minute
			if at.Before(l.from) {
				at = l.from
			} else if at.After(l.to) {
				at = l.to
			}
			if r.first.IsZero() || at.Before(r.first) {
				r.first, r.gap = at, int(at.Sub(p.minute)/time.Second)
			}
			for x := range p.labels {
				r.labels[x] = true
			}
			r.ips[l.ip] = true
			r.risky = math.Max(r.risky, p.n)
			if perMinute[p] == nil {
				perMinute[p] = map[string]bool{}
			}
			perMinute[p][l.user] = true
			hits = append(hits, hit{r, p})
			c.follow(r, l, at, d)
		}
	}
	for _, h := range hits {
		// 決定 (ADR 0140 の 4 節): ambiguous は data に残すだけで、重大度は下げない
		if h.p.n >= 2 || len(perMinute[h.p]) >= 2 {
			h.r.ambiguous = true
		}
	}
	var obs []Observation
	for _, k := range sortedMapKeys(results) {
		obs = append(obs, c.observe(k, results[k]))
	}
	return obs, notes, nil
}

// follow はログイン l (時刻 at) の後の動きを r に足す。
func (c LoginWAFRisk) follow(r *loginResult, l loginOK, at time.Time, d *loginData) {
	follow, out := c.Config.FollowWindowDuration(), c.Config.OutboundWindowDuration()
	counts := map[string]float64{}
	var updates []time.Time // 項目の分からないアカウントの変更の、いちばん早い分
	for _, w := range d.writes[l.user] {
		if w.kind == "outbound" {
			if w.within(at, out) {
				counts["outbound"] += w.n
			}
			continue
		}
		if !w.within(at, follow) {
			continue
		}
		counts[w.kind] += w.n
		switch w.kind {
		case "email_change":
			r.marks[laterEmailChange] = true
		case "link_change":
			r.marks[laterLinkChange] = true
		case "password_change", "account_update":
			// 送り元の読めない書き込み ("-") は、別の送り元とは言えないので数だけ
			if w.ip != l.ip && w.ip != "-" {
				r.marks[laterElsewhere] = true
			}
			if w.kind == "account_update" {
				r.marks[laterAccountUpdate] = true
				updates = append(updates, latest(w.from, at))
			}
		}
	}
	if counts["outbound"] >= float64(c.Config.OutboundMin) {
		r.marks[laterOutbound] = true
	}
	relay, isRelay := c.Ranges.LookupRelayString(l.ip)
	wafMark := func(mark string) {
		// 決定 (ADR 0140 の 1 節): 中継の出口は多数の利用者が共有するので、WAF で数える要求とほかの利用者のログインを印にしない (理由を data に残す)
		if isRelay {
			r.unmarked[mark] = true
			r.relay = map[string]any{"provider": relay.Provider, "region": relay.Region}
			return
		}
		r.marks[mark] = true
	}
	_, id, _ := strings.Cut(l.user, ":")
	var confirms []time.Time
	for _, q := range d.requests[l.ip] {
		if !(span{q.at, q.at}).within(at, follow) {
			continue
		}
		counts["waf_"+q.kind] += q.n
		for u := range q.users {
			if strings.EqualFold(u, id) {
				r.pathSame = true
			} else {
				r.pathOther = true
			}
		}
		switch q.kind {
		case "account_update":
			wafMark(laterAccountUpdate)
			updates = append(updates, q.at)
		case "account_change":
			wafMark(laterAccountChange)
		case "email_confirm":
			confirms = append(confirms, q.at)
		}
	}
	// 確かめのリンクは、ログインの後 follow_window の中で、アカウントの変更より後のものだけを印にする (新規登録の確かめでも同じ入口が来る。1.1 節)
	for _, t := range confirms {
		if slices.ContainsFunc(updates, func(u time.Time) bool { return !t.Before(u) }) {
			wafMark(laterEmailConfirm)
		}
	}
	if n := counts["waf_withdraw"]; n > 0 {
		if n >= float64(c.Config.WithdrawMin) {
			wafMark(laterWithdraw)
		}
		others := map[string]bool{}
		for _, o := range d.byIP[l.ip] {
			if o.user != l.user && o.within(at, follow) {
				others[o.user] = true
			}
		}
		if len(others) > 0 {
			wafMark(laterWithdrawOthers)
			counts["other_logins"] = float64(len(others))
		}
	}
	for k, v := range counts {
		r.counts[k] = math.Max(r.counts[k], v)
	}
	for _, day := range []string{l.date, at.Add(follow).Format(record.DateLayout)} {
		if d.missing[day] {
			r.unknown[day] = true
		}
		if d.dropped[day] {
			r.dropped[day] = true
		}
	}
	if c.Inactive != nil && !c.Inactive(l.source) {
		r.kindsUnknown = true
	}
}

func latest(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// severity は印から決めた重大度。項目の分からないアカウントの変更だけなら account_update_severity。
func (c LoginWAFRisk) severity(marks map[string]bool) Severity {
	for m := range marks {
		if m != laterAccountUpdate {
			return High
		}
	}
	if marks[laterAccountUpdate] {
		return Severity(c.Config.AccountUpdateSeverity)
	}
	return Low
}

// unknownKinds は、数えていない後の動きの種類 (after_reset に書いていない。WAF で数える account_update は除く)。
func (c LoginWAFRisk) unknownKinds(r *loginResult) []string {
	var out []string
	for _, k := range loginAfterKinds {
		if (r.kindsUnknown || len(c.After.Endpoints(k)) == 0) && (k != "account_update" || len(c.Config.WAFPaths.AccountUpdate) == 0) {
			out = append(out, k)
		}
	}
	return out
}

func (c LoginWAFRisk) observe(key string, r *loginResult) Observation {
	sev := c.severity(r.marks)
	later := []string{}
	for _, m := range loginLaterOrder {
		if r.marks[m] {
			later = append(later, m)
		}
	}
	labels, ips := sortedKeys(r.labels), sortedKeys(r.ips)
	counts := map[string]any{}
	for k, v := range r.counts {
		counts[k] = v
	}
	data := map[string]any{"user": r.user, "date": r.date, "ips": ips, "login_at": r.first.Format(time.RFC3339), "gap_seconds": r.gap, "logins": r.logins,
		"labels": labels, "risky_posts": r.risky, "ambiguous": r.ambiguous, "estimated": true, "later": later, "counts": counts,
		"join_window": c.Config.JoinWindow, "follow_window": c.Config.FollowWindow, "outbound_window": c.Config.OutboundWindow,
		"account_update_ambiguous": r.counts["account_update"] > 0 || r.counts["waf_account_update"] > 0}
	summary := fmt.Sprintf("漏れたパスワードなどの印の付いた要求に結べたログイン: %s (%s から %s。%s)", r.user, strings.Join(ips, ", "), data["login_at"], strings.Join(labels, ", "))
	if len(later) > 0 {
		summary += "。後の動き: " + strings.Join(later, ", ")
	} else if r.counts["password_change"] > 0 {
		summary += "。後にパスワードの変更だけ"
	}
	if r.ambiguous {
		summary += " (同じ送り元・同じ分にログインが複数。推定)"
	}
	if r.pathSame || r.pathOther {
		data["path_user_match"] = !r.pathOther
	}
	if len(r.unmarked) > 0 {
		r.relay["unmarked"] = sortedKeys(r.unmarked)
		data["relay"] = r.relay
	}
	unknown := map[string]any{}
	if ks := c.unknownKinds(r); len(ks) > 0 {
		unknown["kinds"] = ks
		if len(ks) >= len(loginAfterKinds)-1 {
			summary += "。後の書き込みは分からない (user_inactive_access.after_reset で数えていない)"
		}
	}
	if len(r.unknown) > 0 {
		unknown["dates"] = sortedKeys(r.unknown)
		summary += "。記録の無い日の後の動きは分からない (" + strings.Join(sortedKeys(r.unknown), ", ") + ")"
	}
	if len(r.dropped) > 0 {
		unknown["login_ids_dropped"] = sortedKeys(r.dropped)
		summary += "。ログインの数が上限を超えた日は、ほかのログインが分からない (" + strings.Join(sortedKeys(r.dropped), ", ") + ")"
	}
	if len(unknown) > 0 {
		data["later_unknown"] = unknown
	}
	return Observation{Check: loginWAFRiskName, Key: key, Severity: sev, Summary: summary,
		Fingerprint: fingerprint(sev, nil, strings.Join(labels, ","), strings.Join(later, ",")), Data: data}
}

// keyMinute は key の分 (UNIX 秒) を読む。date があれば、その日の中だけ。
func keyMinute(s, date string) (time.Time, bool) {
	sec, err := strconv.ParseInt(s, 10, 64)
	t := time.Unix(sec, 0).UTC()
	return t, err == nil && sec%60 == 0 && t.Format(record.DateLayout) == date
}

func countOK(v float64) bool { return v >= 1 && !math.IsInf(v, 1) }

// load は [first, last] のログインと、その前後の材料を読む。key と値はログ由来なので、形を確かめ直す (ADR 0041)。注記は own の日だけ。
func (c LoginWAFRisk) load(ctx context.Context, q store.Query, first, last string, own map[string]bool) (*loginData, []string, error) {
	next := addDays(last, 1)
	d := &loginData{byIP: map[string][]loginOK{}, writes: map[string][]loginWrite{}, posts: map[string][]*loginPost{}, requests: map[string][]*wafRequest{},
		missing: map[string]bool{}, dropped: map[string]bool{}}
	postAt, reqAt := map[string]*loginPost{}, map[string]*wafRequest{}
	waf := c.WAF.Covers
	var notes []string
	// 上限で切れた日は、指摘が欠けうるので注記に出す
	note := func(text string) func(record.Metric) {
		return func(m record.Metric) {
			if !own[m.Date] {
				return
			}
			notes = append(notes, fmt.Sprintf("%s: %s の %s は、%s (%g)", loginWAFRiskName, m.Source, m.Date, text, m.Value))
		}
	}
	for _, x := range []struct {
		name     string
		from, to string
		covers   func(string) bool
		add      func(record.Metric)
	}{
		{cwlogs.MetricLoginIDs, first, next, c.Activity, func(m record.Metric) {
			ks := strings.Split(m.Key, "|")
			if len(ks) != 3 || !validUserKey(ks[0]) || !canonicalIP(ks[1]) || !(m.Value > 0) || m.Value > math.MaxInt32*4 {
				return
			}
			from, ok := keyMinute(ks[2], m.Date)
			to, ok2 := keyMinute(strconv.FormatInt(int64(m.Value), 10), m.Date)
			if !ok || !ok2 || to.Before(from) {
				return
			}
			l := loginOK{span: span{from, to}, user: ks[0], ip: ks[1], date: m.Date, source: m.Source}
			d.logins = append(d.logins, l)
			d.byIP[l.ip] = append(d.byIP[l.ip], l)
		}},
		{cwlogs.MetricLoginWrites, first, next, c.Activity, func(m record.Metric) {
			ks := strings.Split(m.Key, "|")
			if len(ks) != 5 || !validUserKey(ks[0]) || ks[1] != "-" && !canonicalIP(ks[1]) || !slices.Contains(loginAfterKinds, ks[2]) || !countOK(m.Value) {
				return
			}
			from, ok := keyMinute(ks[3], m.Date)
			to, ok2 := keyMinute(ks[4], m.Date)
			if ok && ok2 && !to.Before(from) {
				d.writes[ks[0]] = append(d.writes[ks[0]], loginWrite{span{from, to}, ks[1], ks[2], m.Value})
			}
		}},
		{cwlogs.MetricLoginWAFPosts, addDays(first, -1), next, waf, func(m record.Metric) {
			ip, minute, _ := strings.Cut(m.Key, "|")
			at, ok := keyMinute(minute, m.Date)
			if !ok || !canonicalIP(ip) || !countOK(m.Value) {
				return
			}
			if p := postAt[m.Key]; p != nil { // 2 つの WAF のソースに同じ分があれば、多い方
				p.n = math.Max(p.n, m.Value)
				return
			}
			p := &loginPost{minute: at, n: m.Value, labels: map[string]bool{}}
			postAt[m.Key] = p
			d.posts[ip] = append(d.posts[ip], p)
		}},
		{cwlogs.MetricLoginWAFLabels, addDays(first, -1), next, waf, func(m record.Metric) {
			if key, label, ok := cutLastSep(m.Key, "|"); ok && postAt[key] != nil && slices.Contains(c.Config.Labels, label) {
				postAt[key].labels[label] = true
			}
		}},
		{cwlogs.MetricLoginWAFWrites, first, next, waf, func(m record.Metric) {
			ks := strings.Split(m.Key, "|")
			// 通った要求 (ALLOW) だけ
			if len(ks) != 4 || !canonicalIP(ks[0]) || !slices.Contains(config.LoginWAFKinds, ks[2]) || ks[3] != "ALLOW" || !countOK(m.Value) {
				return
			}
			at, ok := keyMinute(ks[1], m.Date)
			if !ok {
				return
			}
			k := strings.Join(ks[:3], "|")
			if r := reqAt[k]; r != nil {
				r.n = math.Max(r.n, m.Value)
				return
			}
			r := &wafRequest{at: at, kind: ks[2], n: m.Value, users: map[string]bool{}}
			reqAt[k] = r
			d.requests[ks[0]] = append(d.requests[ks[0]], r)
		}},
		{cwlogs.MetricLoginWAFPathUsers, first, next, waf, func(m record.Metric) {
			if key, id, ok := cutLastSep(m.Key, "|"); ok && reqAt[key] != nil && cwlogs.ValidUserID(id) {
				reqAt[key].users[id] = true
			}
		}},
		{cwlogs.MetricLoginIDsDropped, first, next, c.Activity, func(m record.Metric) {
			d.dropped[m.Date] = true
			note("ログインの成功が max_logins_per_day を超え、残りを結んでいない")(m)
		}},
		{cwlogs.MetricLoginWAFPostsDropped, first, next, waf, note("印の付いたログインの要求が上限を超え、残りを結んでいない")},
		{cwlogs.MetricWAFSignupTruncated, first, next, waf, note("signup_waf が行の上限に当たった時があり、印の付いたログインと WAF の書き込みが欠けうる")},
		{cwlogs.MetricActivityTruncated, first, next, c.Activity, note("user_activity が行の上限に当たった時があり、後の書き込みが欠けうる")},
	} {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: x.name, From: x.from, To: x.to})
		if err != nil {
			return nil, nil, err
		}
		for _, m := range ms {
			if x.covers == nil || x.covers(m.Source) {
				x.add(m)
			}
		}
	}
	missing, err := missingUserIPs(ctx, q, c.need(first, next))
	if err != nil {
		return nil, nil, err
	}
	for _, days := range missing {
		for _, day := range days {
			d.missing[day] = true
		}
	}
	return d, notes, nil
}
