package checks

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/ja4"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// SignupWAFRisk は、危険のラベルの付いた作成の POST に結べた登録の成功 (ADR 0106 の 3 節の 3 段目・追記)。
//
// 決定:
//   - 材料は WAF のソースの signup_waf_risk_* (危険な作成の POST の (送り元, 分)) と、登録のソースの signup_ids (その日の登録の成功の全部)。
//     両方を日の値にし、ここで結ぶ (収集の時にソースをまたいで結ぶと、片方だけ読み進んだ日を作り直せない)
//   - 結び方: 同じ送り元で、登録の時刻が危険な POST の分の [始まり − join_window, 終わり + join_window] の中。WAF のログに request_id は無いので推定
//     (data の estimated)。同じ分に同じ送り元の作成の POST が 2 件以上か、同じ分に結んだ登録が 2 つ以上なら ambiguous
//   - 結べた → medium。登録の日から follow_days の間に、その利用者に後の動きの印があれば high (同じ Key のまま上がる)。
//     印は trap_hit の当たり (trap_ip_ids。ID の <kind>: の後で比べる)・user_multi_source と user_inactive_access の finding (ストアの finding。
//     前の run までに記録したもの)。client_mismatch と first_use は後の段 (ADR 0106 の追記)
//   - 取り合いの見方 (user_inactive_access.contention。ADR 0150) を書いた設定では、件数の側に入って finding にならない再設定がある。後の動きの印まで
//     減らさないように、今までの見方の観測も印に数える (Inactive)。読み切れない日は、重大度を変えずに later_unknown_inactive に書く
//   - 後の動きで上がるように、評価する日の follow_days − 1 日前の登録から見直す
//   - Key は <kind>:<id>|<登録の日>。allowlist の source_ips の送り元は結ばない (signup_burst と同じ)
type SignupWAFRisk struct {
	Config config.SignupWAFRisk
	WAF    config.SignupWAF
	// Signup は登録の行を数えるソース (signup_ids の無い日を見分けるのに使う。ADR 0131)。
	Signup config.SignupBurst
	// Inactive は、user_inactive_access の今までの見方 (contention を外した設定)。contention を書いた設定だけに入る (ADR 0150)。
	Inactive *UserInactiveAccess
}

const wafSignupRiskName = "signup_waf_risk"

// 後の動きの印 (チェックの名前)。
var signupWAFRiskLater = []string{"trap_hit", "user_inactive_access", "user_multi_source"}

func (SignupWAFRisk) Name() string     { return wafSignupRiskName }
func (SignupWAFRisk) Cadence() Cadence { return Hourly }
func (SignupWAFRisk) Mode() Mode       { return ModeEvent }
func (SignupWAFRisk) Needs() []record.Kind {
	return []record.Kind{record.KindWAFSignup, record.KindHTTPSignup}
}

// Disabled は、危険のラベルか WAF のソースが空なら理由を返す。
func (c SignupWAFRisk) Disabled() string {
	if !c.Config.Enabled() || len(c.WAF.Sources) == 0 {
		return "checks." + wafSignupRiskName + ".labels or checks.signup_waf.sources is empty (nothing to join; see `arata help ai playbook " + wafSignupRiskName + "`)"
	}
	return ""
}

// riskPost は危険な作成の POST の (送り元, 分)。
type riskPost struct {
	minute      time.Time
	risky, all  float64
	labels, fps map[string]bool
}

// signupSeenID は登録の成功 1 つ。
type signupSeenID struct {
	id, ip, date string
	at           time.Time
}

func (c SignupWAFRisk) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	dates := hourlyDates(w) // hourly はいつも前の日も評価する (ADR 0147)
	if len(dates) == 0 || c.Disabled() != "" {
		return nil, nil
	}
	first, last := addDays(dates[0], -(c.Config.FollowDays-1)), dates[len(dates)-1]
	posts, err := c.loadPosts(ctx, q, addDays(first, -1), addDays(last, 1))
	if err != nil {
		return nil, err
	}
	signups, err := loadSignupIDs(ctx, q, first, last)
	if err != nil {
		return nil, err
	}
	later, err := c.loadLater(ctx, q, first, last)
	if err != nil {
		return nil, err
	}
	if err := c.addLegacyInactive(ctx, q, w, al, first, later); err != nil {
		return nil, err
	}
	trapUnknown, err := missingUserIPs(ctx, q, c.trapNeed(first, last))
	if err != nil {
		return nil, err
	}
	inactiveUnknown := map[string][]string{}
	for i, n := range c.inactiveNeeds(first, last) {
		days, err := missingUserIPs(ctx, q, n)
		if err != nil {
			return nil, err
		}
		for src, ds := range days {
			inactiveUnknown[fmt.Sprint(i, src)] = ds
		}
	}
	join := c.Config.JoinWindowDuration()
	type match struct {
		s   signupSeenID
		gap int64
		p   []*riskPost
	}
	var matches []*match
	perMinute := map[*riskPost]int{}
	for _, s := range signups {
		if al.SourceIPAllowed(s.ip) {
			continue
		}
		var mt *match
		for _, p := range posts[s.ip] {
			if s.at.Before(p.minute.Add(-join)) || s.at.After(p.minute.Add(time.Minute-time.Second+join)) {
				continue
			}
			gap := int64(s.at.Sub(p.minute) / time.Second)
			if mt == nil {
				mt = &match{s: s, gap: gap}
			} else if abs64(gap) < abs64(mt.gap) {
				mt.gap = gap
			}
			mt.p = append(mt.p, p)
			perMinute[p]++
		}
		if mt != nil {
			matches = append(matches, mt)
		}
	}
	var obs []Observation
	for _, mt := range matches {
		labels, fps := map[string]bool{}, map[string]bool{}
		ambiguous := false
		var risky float64
		for _, p := range mt.p {
			for l := range p.labels {
				labels[l] = true
			}
			for f := range p.fps {
				fps[f] = true
			}
			risky = math.Max(risky, p.risky)
			if p.all >= 2 || perMinute[p] >= 2 {
				ambiguous = true
			}
		}
		marks := laterMarks(later, mt.s, c.Config.FollowDays)
		o := c.observe(mt.s, mt.gap, sortedKeys(labels), sortedKeys(fps), risky, ambiguous, marks)
		if days := unknownFollowDays(trapUnknown, mt.s.date, c.Config.FollowDays); len(days) > 0 && !slices.Contains(marks, trapHitName) {
			// 決定 (ADR 0131): 罠の当たりの記録が無い日があれば、重大度は変えずに「分からない」と書く (黙って「後の動きなし」にしない)
			o.Data["later_unknown"] = map[string]any{"check": trapHitName, "dates": days}
			o.Summary += "。後の罠の当たり (trap_hit) は分からない (記録の無い日: " + strings.Join(days, ", ") + ")"
		}
		if days := unknownFollowDays(inactiveUnknown, mt.s.date, c.Config.FollowDays); len(days) > 0 && !slices.Contains(marks, userInactiveAccessName) {
			o.Data["later_unknown_inactive"] = days
			o.Summary += "。後の再設定・復帰 (user_inactive_access) は読み切れていない (送り元の記録の無い日: " + strings.Join(days, ", ") + ")"
		}
		obs = append(obs, o)
	}
	sort.Slice(obs, func(i, j int) bool { return obs[i].Key < obs[j].Key })
	return obs, nil
}

// UserIPNeeds は読む組 (登録した ID の全部と、後の動きの罠の当たり)。
func (c SignupWAFRisk) UserIPNeeds(w collect.Window) []UserIPNeed {
	dates := windowDates(w)
	if len(dates) == 0 {
		return nil
	}
	first, last := addDays(dates[0], -(c.Config.FollowDays-1)), dates[len(dates)-1]
	return append([]UserIPNeed{{From: record.KindHTTPSignup, Read: cwlogs.MetricSignupHours, Covers: c.Signup.CountsLines, First: first, Last: last,
		Effect: "登録の成功と危険な作成の POST を結べず、指摘が出ない"}, c.trapNeed(first, last)}, c.inactiveNeeds(first, last)...)
}

// inactiveNeeds は、今までの見方の評価が読む組 (contention を書いた設定だけ)。読む日は登録・罠と同じ範囲なので、要る日数 (config.UserIPNeed) は増えない。
func (c SignupWAFRisk) inactiveNeeds(first, last string) []UserIPNeed {
	if c.Inactive == nil {
		return nil
	}
	const effect = "登録の後の再設定・復帰 (user_inactive_access の今までの見方) が分からず、high に上がるはずの指摘が medium のままのことがある"
	return []UserIPNeed{
		{From: record.KindHTTPUserActivity, Read: cwlogs.MetricActivityHours, Covers: c.Inactive.Config.Covers, First: first, Last: last, Effect: effect},
		{From: record.KindHTTPSignup, Read: cwlogs.MetricSignupHours, Covers: c.Inactive.Signup.CountsLines, First: first, Last: last, Effect: effect}}
}

// addLegacyInactive は、first から窓の終わりまでを user_inactive_access の今までの見方で評価し、観測を後の動きの印に足す (contention を書いた設定だけ)。
func (c SignupWAFRisk) addLegacyInactive(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List, first string, later laterIndex) error {
	if c.Inactive == nil || c.Inactive.Disabled() != "" {
		return nil
	}
	d, err := time.Parse(record.DateLayout, first)
	if err != nil {
		return err
	}
	obs, err := c.Inactive.Evaluate(ctx, q, collect.Window{From: d.AddDate(0, 0, 1), To: w.To}, al) // 窓の前の日 (first) から評価する (hourlyDates)
	if err != nil {
		return err
	}
	for _, o := range obs {
		later.addKey(userInactiveAccessName, o.Key)
	}
	return nil
}

func (c SignupWAFRisk) trapNeed(first, last string) UserIPNeed {
	return UserIPNeed{From: record.KindHTTPUserActivity, Read: cwlogs.MetricTrapIPHours, First: first, Last: last,
		Effect: "登録の後の罠の当たりが分からず、high に上がるはずの指摘が medium のままのことがある"}
}

// unknownFollowDays は、登録の日から follow 日の間の、記録の無い日。
func unknownFollowDays(missing map[string][]string, date string, follow int) []string {
	end := addDays(date, follow-1)
	set := map[string]bool{}
	for _, days := range missing {
		for _, d := range days {
			if d >= date && d <= end {
				set[d] = true
			}
		}
	}
	return sortedKeys(set)
}

func abs64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

func (c SignupWAFRisk) observe(s signupSeenID, gap int64, labels, fps []string, risky float64, ambiguous bool, later []string) Observation {
	sev := Medium
	data := map[string]any{"user": s.id, "date": s.date, "ip": s.ip, "signup_at": s.at.UTC().Format(time.RFC3339), "gap_seconds": int(gap),
		"labels": labels, "ja4": fps, "risky_posts": risky, "ambiguous": ambiguous, "estimated": true,
		"join_window": c.Config.JoinWindow, "follow_days": c.Config.FollowDays, "later": later}
	if len(later) > 0 {
		sev = High
		data["related"] = later
	}
	summary := fmt.Sprintf("危険のラベルの付いた作成の要求に結べた登録: %s (%s から %s。WAF の要求との差 %d 秒。%s)", s.id, s.ip, data["signup_at"], gap, strings.Join(labels, ", "))
	if len(later) > 0 {
		summary += "。後の動き: " + strings.Join(later, ", ")
	}
	if ambiguous {
		summary += " (同じ送り元・同じ分に作成の要求が複数。推定)"
	}
	return Observation{Check: wafSignupRiskName, Key: s.id + "|" + s.date, Severity: sev, Summary: summary,
		Fingerprint: fingerprint(sev, nil, strings.Join(labels, ","), strings.Join(later, ",")), Data: data}
}

// loadPosts は送り元 → 危険な作成の POST (数える WAF のソースだけ。同じ分は合わせる)。
func (c SignupWAFRisk) loadPosts(ctx context.Context, q store.Query, from, to string) (map[string][]*riskPost, error) {
	byKey := map[string]*riskPost{}
	get := func(key string) (*riskPost, string, string) {
		ip, minute, ok := strings.Cut(key, "|")
		sec, err := strconv.ParseInt(minute, 10, 64)
		if !ok || err != nil || sec%60 != 0 || !canonicalIP(ip) {
			return nil, "", ""
		}
		p := byKey[key]
		if p == nil {
			p = &riskPost{minute: time.Unix(sec, 0).UTC(), labels: map[string]bool{}, fps: map[string]bool{}}
			byKey[key] = p
		}
		return p, ip, minute
	}
	for _, name := range []string{cwlogs.MetricWAFSignupRiskPosts, cwlogs.MetricWAFSignupRiskMinutePosts, cwlogs.MetricWAFSignupRiskLabels, cwlogs.MetricWAFSignupRiskJA4} {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: name, From: from, To: to})
		if err != nil {
			return nil, err
		}
		for _, m := range ms {
			if !c.WAF.Covers(m.Source) || !(m.Value >= 1) || math.IsInf(m.Value, 1) {
				continue
			}
			key, rest := m.Key, ""
			if name == cwlogs.MetricWAFSignupRiskLabels || name == cwlogs.MetricWAFSignupRiskJA4 {
				var ok bool
				if key, rest, ok = cutLastSep(m.Key, "|"); !ok {
					continue
				}
			}
			p, _, _ := get(key)
			if p == nil {
				continue
			}
			switch name {
			case cwlogs.MetricWAFSignupRiskPosts:
				p.risky = math.Max(p.risky, m.Value)
			case cwlogs.MetricWAFSignupRiskMinutePosts:
				p.all = math.Max(p.all, m.Value)
			case cwlogs.MetricWAFSignupRiskLabels:
				if slices.Contains(c.Config.Labels, rest) {
					p.labels[rest] = true
				}
			case cwlogs.MetricWAFSignupRiskJA4:
				if ja4.Valid(rest) {
					p.fps[rest] = true
				}
			}
		}
	}
	out := map[string][]*riskPost{}
	keys := sortedMapKeys(byKey)
	for _, k := range keys {
		p := byKey[k]
		if !(p.risky >= 1) {
			continue
		}
		ip, _, _ := strings.Cut(k, "|")
		out[ip] = append(out[ip], p)
	}
	return out, nil
}

// parseSignupID は signup_ids の 1 行 (ID・送り元・時刻の形を確かめる)。
func parseSignupID(m record.Metric) (signupSeenID, bool) {
	id, ip, ok := cutLastSep(m.Key, "|")
	if !ok || !validUserKey(id) || !canonicalIP(ip) || !(m.Value > 0) || m.Value > math.MaxInt32*4 {
		return signupSeenID{}, false
	}
	at := time.Unix(int64(m.Value), 0).UTC()
	return signupSeenID{id: id, ip: ip, date: m.Date, at: at}, at.Format(record.DateLayout) == m.Date
}

// loadSignupIDs は [from, to] の日の登録の成功 (ID と送り元の形を確かめたもの。同じ ID は早い方)。
func loadSignupIDs(ctx context.Context, q store.Query, from, to string) ([]signupSeenID, error) {
	ms, err := q.Metrics(ctx, store.MetricFilter{Metric: cwlogs.MetricSignupIDs, From: from, To: to})
	if err != nil {
		return nil, err
	}
	seen := map[string]signupSeenID{}
	for _, m := range ms {
		x, ok := parseSignupID(m)
		if !ok {
			continue
		}
		k := x.id + "|" + x.date
		if s, ok := seen[k]; !ok || x.at.Before(s.at) {
			seen[k] = x
		}
	}
	out := make([]signupSeenID, 0, len(seen))
	for _, k := range sortedMapKeys(seen) {
		out = append(out, seen[k])
	}
	return out, nil
}

// laterIndex は後の動きの印: 印の名前 → 利用者の ID (<kind>: の後) → 印のあった日。
type laterIndex map[string]map[string][]string

func (l laterIndex) add(name, id, date string) {
	if l[name] == nil {
		l[name] = map[string][]string{}
	}
	l[name][id] = append(l[name][id], date)
}

// addKey は finding・観測の key (<kind>:<id>|<日>) を足す。利用者の形でない key は飛ばす。
func (l laterIndex) addKey(name, key string) {
	user, date, ok := cutLastSep(key, "|")
	if !ok || !validUserKey(user) {
		return
	}
	_, id, _ := strings.Cut(user, ":")
	l.add(name, id, date)
}

func (c SignupWAFRisk) loadLater(ctx context.Context, q store.Query, from, to string) (laterIndex, error) {
	out := laterIndex{}
	ms, err := q.Metrics(ctx, store.MetricFilter{Metric: cwlogs.MetricTrapIPIDs, From: from, To: to})
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		if _, id, ok := cutLastSep(m.Key, "|"); ok && id != "" {
			out.add("trap_hit", id, m.Date)
		}
	}
	for _, name := range []string{"user_inactive_access", "user_multi_source"} {
		fs, err := q.Findings(ctx, name, nil)
		if err != nil {
			return nil, err
		}
		for _, f := range fs {
			out.addKey(name, f.Key)
		}
	}
	return out, nil
}

// laterMarks は登録 s の後の動きの印 (登録の日から follow 日の間。名前の順)。
func laterMarks(later laterIndex, s signupSeenID, follow int) []string {
	_, id, _ := strings.Cut(s.id, ":")
	end := addDays(s.date, follow-1)
	var out []string
	for _, name := range signupWAFRiskLater {
		for _, d := range later[name][id] {
			if d >= s.date && d <= end {
				out = append(out, name)
				break
			}
		}
	}
	return out
}

// validUserKey は <kind>:<id> の形 (収集の形と同じ)。
func validUserKey(s string) bool {
	k, id, ok := strings.Cut(s, ":")
	return ok && k != "" && id != "" && !strings.ContainsAny(s, "|, \t\n")
}

func canonicalIP(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.String() == s
}

func cutLastSep(s, sep string) (before, after string, ok bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}
