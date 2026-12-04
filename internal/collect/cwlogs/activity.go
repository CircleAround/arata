package cwlogs

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// クエリ A (user_activity。ADR 0098 の 5 節)。有効でない利用者 (state) の要求 (2 節の印 S) と、signup の行 (3 節の sources) を、
// 時の単位で続きから読む。
//
//	A: <1 段目 (request_id のまとめ。signup の組も 1 段目で取る)> | filter not ispresent(by_id) | filter not ispresent(<signup の by>)
//	   | parse rl_user (state のある利用者の組) | parse rl_signup (作った種類と ID) | fields coalesce(...) | filter ispresent(...)
//	   | fields concat(method, " ", status) | parse (通った印)
//	   | stats count(*), count(通った 2xx), count(通った 3xx) by t, ip, 利用者と state, 作った種類と ID, 経路
//	   | sort 件数 desc | limit 10000
//
// 決定 (ADR 0098 の実装の 2 段目):
//   - A の列は、S と signup の行の数に要るものだけ (3 段目で R・N・D・X と user_last_seen の列を足す)。行は state の付いた要求と登録の要求だけで、
//     ふつうの利用者の要求は行にならない (3 段目で user_last_seen のために足すとき、軸を (時, 利用者) に変える)
//   - 軸は (1 分, 送り元, 利用者, state, 作った ID)。1 分は登録の滑る窓に要る。S の日の値は Go で (日, 利用者, state) に足し上げる
//   - 通った = 2xx、または GET・HEAD 以外の 3xx (ADR 0087 の 7 節の裏返し)。メソッドとステータスを 1 つの文字列にして 1 つの parse で決める。
//     ステータスの無い要求は通っていない側に数える (見落とす向き。数は requests_complete に出る)
//   - state の付いた要求も、作った ID も、ログ由来の値なので、key に置く前に Go の規則 (ValidUserKind・ValidUserID・ValidUserState) で確かめ直す
//   - 利用者ごとの日の値は states にある状態だけを残す (ignore_states と、どちらにも無い状態は状態ごとの数だけ)。
//     日ごとに、通った数・数の多い順に inactiveStoreTop まで (超えた数は inactive_dropped)
//   - 登録は (日, 作った種類と ID) で 1 回に数え (同じ ID の行が 2 つの要求に出ても 1 件)、最初の時刻と送り元を使う。by の付いた登録は数えない
const (
	// ActivityPartsQuery は A の名前 (部分の行のクエリの名前)。
	ActivityPartsQuery = "user_activity"
	// activityHits は A の件数の列。
	activityHits = "a_n"
	// inactiveStoreTop は日ごとに残す、states にある利用者の数。signupIDsTop は残した送り元ごとに残す、作った ID の数。
	inactiveStoreTop = 500
	signupIDsTop     = 20
)

// user_inactive_access の日の値 (From は http_user_activity)。
const (
	MetricInactiveRequests = "inactive_requests"       // key = <kind>:<id>|<state>。states にある状態の要求の数
	MetricInactivePassed   = "inactive_passed"         // key = <kind>:<id>|<state>。そのうち通った数
	MetricInactiveFirst    = "inactive_first"          // key = <kind>:<id>|<state>|<送り元>。その日の最初の要求の時刻 (UNIX 秒) と送り元
	MetricInactiveStates   = "inactive_state_requests" // key = state。state ごとの要求の数 (ignore_states と、どちらにも無い状態を含む)
	MetricInactiveDropped  = "inactive_dropped"        // key なし。inactiveStoreTop を超えて残さなかった利用者の数
	MetricActivityHours    = "activity_hours"          // key なし。その日のうち、A を読み終えた時の数 (0〜24)
)

// signup の行で数える形の日の値 (From は http_signup。窓の値は signup.go と同じ名前)。
const (
	MetricSignupWindowIDs = "signup_window_ids" // key = <送り元>|<kind>:<id>。残した送り元の、その日に作った ID と時刻 (UNIX 秒。最大 signupIDsTop)
	MetricSignupWindowVia = "signup_window_via" // key = <送り元>|<経路>。残した送り元の、その日の経路ごとの数 (経路が無ければ空)
)

// 通った印 (a_ok は 2xx、a_pr は GET・HEAD 以外の 3xx)。
const passedPattern = `^(?:(?:GET|HEAD) 3\d\d|\S+ (?<a_pr>3\d\d)|\S+ (?<a_ok>2\d\d))$` // #nosec G101 -- 名前に pass を含むだけの、ステータスの形を見る正規表現で、秘密の値ではない

// ActivityQuery は A。state も signup の行も読まない設定、送り元を取り出さない設定では誤り。
func ActivityQuery(p Profile) (MergedQuery, error) {
	r := p.req
	if r == nil || r.userPrelude == "" {
		return MergedQuery{}, errors.New("user_activity: the source does not read request.user_id")
	}
	state, signup := r.hasUserField("user_state"), len(r.signupFields) > 0
	if !state && !signup {
		return MergedQuery{}, errors.New("user_activity: the source reads neither user_state nor request.signup")
	}
	need := []string{"ip"}
	if state {
		need = append(need, "method", "status")
	}
	for _, f := range need {
		if !p.Has(f) {
			return MergedQuery{}, fmt.Errorf("user_activity: the source does not extract %s", f)
		}
	}
	signupBy := signup && containsStr(r.signupFields, "signup_by_id")
	var extra []string
	if signup {
		extra = append(extra, "latest("+rlValid+"signup) as "+rlPrefix+"signup")
		if signupBy {
			extra = append(extra, "latest("+rlValid+"signup_by) as "+rlPrefix+"signup_by")
		}
	}
	var b strings.Builder
	b.WriteString(p.head("1m", "t", "", nil, false, false, true, noPaths, extra...))
	if r.hasUserField("by_id") {
		b.WriteString("\n| filter not ispresent(by_id)")
	}
	if signupBy {
		b.WriteString("\n| filter not ispresent(" + rlPrefix + "signup_by)")
	}
	group := []string{"t", "ip"}
	var present []string
	if state {
		b.WriteString("\n| parse " + rlPrefix + "user /^(?<a_kind>" + userKindPattern + ") (?<a_id>" + userIDPattern + ") (?<a_state>" + userStateKeyPattern + ")$/")
		group, present = append(group, "a_kind", "a_id", "a_state"), append(present, "a_id")
	}
	if signup {
		b.WriteString("\n| parse " + rlPrefix + "signup /^(?<a_skind>" + userKindPattern + ") (?<a_sid>" + userIDPattern + ")$/")
		group, present = append(group, "a_skind", "a_sid"), append(present, "a_sid")
		if containsStr(r.signupFields, "signup_via") {
			group = append(group, "signup_via")
		}
	}
	if len(present) == 2 {
		b.WriteString("\n| fields coalesce(a_id, a_sid) as a_any\n| filter ispresent(a_any)")
	} else {
		b.WriteString("\n| filter ispresent(" + present[0] + ")")
	}
	aggs := []string{"count(*) as " + activityHits}
	if state {
		b.WriteString("\n| fields concat(method, \" \", status) as a_ms\n| parse a_ms /" + passedPattern + "/")
		aggs = append(aggs, "count(a_ok) as a_n_ok", "count(a_pr) as a_n_pr")
	}
	b.WriteString("\n| stats " + strings.Join(aggs, ", ") + " by " + strings.Join(group, ", "))
	b.WriteString("\n| sort " + activityHits + " desc\n| limit " + fmt.Sprint(MaxRows))
	return MergedQuery{Name: ActivityPartsQuery, Query: b.String(), Metrics: []string{MetricInactiveRequests, MetricSignupWindowMax}, Bin: p.binName("t")}, nil
}

// inactiveCovered はこのソースで、有効でない利用者の要求 (S) を数えるか。
func (c *Collector) inactiveCovered() bool {
	return c.prof.req != nil && c.prof.req.hasUserField("user_state") && c.checks.UserInactiveAccess.Covers(c.src.ID)
}

// signupLinesCovered はこのソースで、signup の行で登録を数えるか。
func (c *Collector) signupLinesCovered() bool {
	return c.prof.req != nil && len(c.prof.req.signupFields) > 0 && c.checks.SignupBurst.CountsLines(c.src.ID)
}

// activityKinds は A から出す種類のうち、この収集で選ばれたもの (collect・init は選ばないので流さない)。
func (c *Collector) activityKinds() (inactive, signup bool) {
	return c.selected[record.KindHTTPUserActivity] && c.inactiveCovered(), c.selected[record.KindHTTPSignup] && c.signupLinesCovered()
}

// activityCovered はこのソースで A を流す設定か (doctor・config check の構文と長さの検査、クエリの本数)。
func (c *Collector) activityCovered() bool { return c.inactiveCovered() || c.signupLinesCovered() }

func (c *Collector) activitySelected() bool {
	inactive, signup := c.activityKinds()
	return inactive || signup
}

// collectActivity は A の読んでいない時を 1 時間ずつ読んで部分の行に残し、読んだ日 (とその前の日) の日の値を作り直す。
func (c *Collector) collectActivity(ctx context.Context, w collect.Window, sink collect.RecordSink) error {
	c.activityTruncated = false
	if c.Parts == nil {
		return &collect.Error{Code: collect.CodeCollectFailed, Source: c.src.ID, Err: errors.New("user_activity: no store for the hourly parts")}
	}
	q, err := ActivityQuery(c.prof)
	if err != nil {
		return &collect.Error{Code: collect.CodeCollectFailed, Source: c.src.ID, Err: err}
	}
	first, to, err := c.readPartHours(ctx, w, q, &c.activityTruncated)
	if err != nil || first.IsZero() {
		return err
	}
	return c.emitActivity(ctx, DayStart(first).AddDate(0, 0, -1), to, sink)
}

// ActivityTruncated は直近の Collect で、A が行数の上限に当たった時があったか。
func (c *Collector) ActivityTruncated() bool { return c.activityTruncated }

// activityRow は A の結果の 1 行を読んだもの。
type activityRow struct {
	t         time.Time
	ip        netip.Addr
	user      string // <kind>:<id> (state が形に合ったときだけ)
	state     string
	signup    string // 作った <kind>:<id>
	via       string
	n, passed float64
}

// readActivityRow は A の結果の 1 行を読む。時刻・数の読めない行は ok = false。形に合わない値は空にする。
func readActivityRow(r map[string]string) (activityRow, bool) {
	t, ok := parseTime(r["t"])
	n := math.Min(math.Floor(num(r[activityHits])), maxRequestCount)
	if !ok || !(n >= 1) {
		return activityRow{}, false
	}
	out := activityRow{t: t.UTC().Truncate(time.Minute), n: n}
	if ip, err := netip.ParseAddr(strings.TrimSpace(r["ip"])); err == nil && ip.Zone() == "" {
		out.ip = ip.Unmap()
	}
	if k, id, s := r["a_kind"], r["a_id"], r["a_state"]; ValidUserKind(k) && ValidUserID(id) && ValidUserState(s) {
		out.user, out.state = k+":"+id, s
		p := math.Floor(num(r["a_n_ok"])) + math.Floor(num(r["a_n_pr"]))
		if p >= 1 {
			out.passed = math.Min(p, n)
		}
	}
	if k, id := r["a_skind"], r["a_sid"]; ValidUserKind(k) && ValidUserID(id) {
		out.signup = k + ":" + id
		if v := r["signup_via"]; validSignupVia(v) {
			out.via = v
		}
	}
	return out, true
}

// inactiveDay は 1 人の利用者・1 つの state の、ある日の値。
type inactiveDay struct {
	n, passed float64
	first     time.Time
	ip        string
}

// signupSeen は作った ID 1 つの、ある日の最初の登録。
type signupSeen struct {
	t   time.Time
	ip  netip.Addr
	via string
}

// emitActivity は [from, to) の A の部分の行から、部分の行のある日の値を作る。
func (c *Collector) emitActivity(ctx context.Context, from, to time.Time, sink collect.RecordSink) error {
	rows, _, err := c.Parts.Parts(ctx, c.src.ID, ActivityPartsQuery, from, to)
	if err != nil {
		return err
	}
	inactive, signup := c.activityKinds()
	users := map[string]map[string]*inactiveDay{} // 日 → <kind>:<id>|<state> → 値
	states := map[string]map[string]float64{}     // 日 → state → 数
	signups := map[string]map[string]signupSeen{} // 日 → 作った <kind>:<id> → 最初の登録
	for _, raw := range rows {
		r, ok := readActivityRow(raw)
		if !ok {
			continue
		}
		day := r.t.Format(record.DateLayout)
		if r.user != "" {
			if states[day] == nil {
				states[day], users[day] = map[string]float64{}, map[string]*inactiveDay{}
			}
			addFloatKey(states[day], r.state, r.n)
			k := r.user + "|" + r.state
			v := users[day][k]
			if v == nil {
				v = &inactiveDay{}
				users[day][k] = v
			}
			v.n, v.passed = math.Min(v.n+r.n, maxRequestCount), math.Min(v.passed+r.passed, maxRequestCount)
			if v.first.IsZero() || r.t.Before(v.first) || r.t.Equal(v.first) && ipString(r.ip) < v.ip {
				v.first, v.ip = r.t, ipString(r.ip)
			}
		}
		if r.signup != "" {
			if signups[day] == nil {
				signups[day] = map[string]signupSeen{}
			}
			if s, ok := signups[day][r.signup]; !ok || r.t.Before(s.t) {
				signups[day][r.signup] = signupSeen{t: r.t, ip: r.ip, via: r.via}
			}
		}
	}
	if inactive {
		if err := c.emitInactive(ctx, from, to, users, states, sink); err != nil {
			return err
		}
	}
	if !signup {
		return nil
	}
	// 登録は (1 分, 送り元, 1) の行にして、パスで数える形と同じ窓の数え方を使う
	var hits []map[string]string
	ids := map[string]map[string][]string{} // 日 → 送り元 → 作った ID
	for day, m := range signups {
		for id, s := range m {
			if !s.ip.IsValid() {
				continue
			}
			ip := s.ip.String()
			hits = append(hits, map[string]string{"t": s.t.Format("2006-01-02 15:04:05.000"), "ip": ip, signupHits: "1"})
			if ids[day] == nil {
				ids[day] = map[string][]string{}
			}
			ids[day][ip] = append(ids[day][ip], id)
		}
	}
	extra := func(day, ip string) []record.Metric {
		list := ids[day][ip]
		sort.Slice(list, func(i, j int) bool {
			a, b := signups[day][list[i]], signups[day][list[j]]
			if !a.t.Equal(b.t) {
				return a.t.Before(b.t)
			}
			return list[i] < list[j]
		})
		var out []record.Metric
		via := map[string]float64{}
		for i, id := range list {
			s := signups[day][id]
			via[s.via]++
			if i < signupIDsTop {
				out = append(out, record.Metric{Metric: MetricSignupWindowIDs, Key: ip + "|" + id, Value: float64(s.t.Unix())})
			}
		}
		for _, v := range sortedKeys(via) {
			out = append(out, record.Metric{Metric: MetricSignupWindowVia, Key: ip + "|" + v, Value: via[v]})
		}
		return out
	}
	return c.emitSignupDays(ctx, from, to, c.checks.SignupBurst.WindowDuration(), hits, ActivityPartsQuery, extra, sink)
}

// emitInactive は S の日の値を、部分の行のある日だけ出す。
func (c *Collector) emitInactive(ctx context.Context, from, to time.Time, users map[string]map[string]*inactiveDay, states map[string]map[string]float64, sink collect.RecordSink) error {
	emit := func(day, name, key string, v float64) error {
		return sink.Emit(ctx, record.Metric{Date: day, Source: c.src.ID, From: record.KindHTTPUserActivity, Metric: name, Key: key, Value: v})
	}
	cfg := c.checks.UserInactiveAccess
	for d := DayStart(from); d.Before(to); d = d.AddDate(0, 0, 1) {
		_, hours, err := c.Parts.Parts(ctx, c.src.ID, ActivityPartsQuery, d, d.AddDate(0, 0, 1))
		if err != nil {
			return err
		}
		if hours == 0 {
			continue // 読んでいない日は値を出さない (0 と取り違えない)
		}
		day := d.Format(record.DateLayout)
		if err := emit(day, MetricActivityHours, "", float64(hours)); err != nil {
			return err
		}
		for _, s := range sortedKeys(states[day]) {
			if err := emit(day, MetricInactiveStates, s, states[day][s]); err != nil {
				return err
			}
		}
		var keys []string
		for k := range users[day] {
			if _, st, _ := strings.Cut(k, "|"); cfg.StateClass(st) == config.StateWatched {
				keys = append(keys, k)
			}
		}
		sort.Slice(keys, func(i, j int) bool {
			a, b := users[day][keys[i]], users[day][keys[j]]
			if a.passed != b.passed {
				return a.passed > b.passed
			}
			if a.n != b.n {
				return a.n > b.n
			}
			return keys[i] < keys[j]
		})
		if len(keys) > inactiveStoreTop {
			if err := emit(day, MetricInactiveDropped, "", float64(len(keys)-inactiveStoreTop)); err != nil {
				return err
			}
			keys = keys[:inactiveStoreTop]
		}
		for _, k := range keys {
			v := users[day][k]
			for _, m := range []struct {
				name, key string
				v         float64
			}{{MetricInactiveRequests, k, v.n}, {MetricInactivePassed, k, v.passed}, {MetricInactiveFirst, k + "|" + v.ip, float64(v.first.Unix())}} {
				if err := emit(day, m.name, m.key, m.v); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// addFloatKey は key ごとの数に足す。key は maxUserKeys 個までで、超えた分は other にまとめる (ログ由来の値で key を増やさない)。
func addFloatKey(m map[string]float64, key string, v float64) {
	if _, ok := m[key]; !ok && len(m) >= maxUserKeys {
		key = otherKey
	}
	m[key] = math.Min(m[key]+v, maxRequestCount)
}

func ipString(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	return ip.String()
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
