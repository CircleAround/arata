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
	"github.com/CircleAround/arata/internal/hosting"
	"github.com/CircleAround/arata/internal/iporgs"
	"github.com/CircleAround/arata/internal/ipranges"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// LoginFollowup は、怪しいログインの後に重い操作が続いた事を知らせる (ADR 0163)。
//
// 決定:
//   - ログインの成功に付いた印 (強・中・弱) と、その後 follow_window の操作の組で重さを決める。印だけ・操作だけでは指摘にしない
//   - 時刻は秒。ログインの時 T は、その行の最初の要求の秒。操作の行は最初と最後の秒を持つので、窓 (行の最初と最後のログインのそれぞれから follow_window) に確かに入る数 (下限) と、
//     入りうる数 (上限) を出す。high は下限で決まる時だけ。上限でしか決まらない時は medium まで
//   - 時刻の窓だけで決め、どの回が読んだかに依らない (間隔を変えても、同じ時を 2 度読んでも、答えは同じ)。ログインは時刻の順に通す
//   - 「いつもの送り元」は表 user_sources (利用者 × 回線の会社 × 端末の形)。いつもの = first_seen が T − known_after 以前。
//     表を書くのは engine (EvaluateLearning が変わった行を返す)。チェックは読むだけ
//   - この検査が指摘にする組のログイン (下限で捨てる時・二重で出さない時も同じ) は、その会社の、まだいつものでない行を「止め」にする。
//     止めた行は、ログイン中の要求では育たない。外すのは、後の、指摘にならないログインだけ (攻撃者が居座って「いつもの」にならない)
//   - 表を変えるのは、そのログインの材料 (A は行の最後のログイン + follow_window まで、WAF は T ± join_window) を読み終えてから。判定と知らせは待たない
//   - 分からない事 (表の始まりから min_history_days の間、材料の無い印、読んでいない時・行の上限) は印にせず、data の unknown に書く
//   - login_waf_risk が、この回に、同じ Key で同じかそれより重い観測を出す時は出さない (同じ出来事を 2 件にしない)。表の更新はする
//   - allowlist の source_ips の送り元からのログインは指摘にしない (表は育てる)
type LoginFollowup struct {
	// ResetTwin は、この回のプロファイルで user_inactive_access が走る時の、その検査 (Registry.SetFollowupResetTwin)。再設定の指摘だけに使う (ADR 0172)。
	ResetTwin *UserInactiveAccess
	except    *exceptRun // 見張りの一覧の例外 (ApplyExceptions。ADR 0166)
	Config    config.LoginFollowup
	Risk      config.LoginWAFRisk
	WAF       config.SignupWAF
	// Orgs は会社と国の表 (Registry.SetOrgs)。nil なら new_source・foreign・new_device は分からない。
	Orgs           *iporgs.Table
	OrgsUnreadable bool
	Ranges         *ipranges.Table
	Hosting        *hosting.List
	// Twin は、この回のプロファイルで login_waf_risk が走る時の、その検査 (Registry.SetFollowupTwin)。nil なら二重を見ない。
	Twin *LoginWAFRisk
}

const loginFollowupName = "login_followup"

// 印の強さ。
var followupStrength = map[string]int{config.MarkForeign: 3, config.MarkNewSource: 2, config.MarkDormant: 2, config.MarkAfterFailures: 2,
	config.MarkLeaked: 2, config.MarkSharedLogin: 2, config.MarkNewDevice: 1, config.MarkHosting: 1, config.MarkProxyLabel: 1}

func (LoginFollowup) Name() string     { return loginFollowupName }
func (LoginFollowup) Cadence() Cadence { return Hourly }
func (LoginFollowup) Mode() Mode       { return ModeEvent }
func (c LoginFollowup) Needs() []record.Kind {
	if c.Config.NeedsWAF() {
		return []record.Kind{record.KindHTTPUserActivity, record.KindWAFSignup}
	}
	return []record.Kind{record.KindHTTPUserActivity}
}

// Disabled は、ソースが空なら理由を返す。
func (c LoginFollowup) Disabled() string {
	if !c.Config.Enabled() {
		return "checks." + loginFollowupName + ".sources is empty (see `arata help ai playbook " + loginFollowupName + "`)"
	}
	return ""
}

func (c LoginFollowup) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	obs, _, _, err := c.EvaluateLearning(ctx, q, w, al)
	return obs, err
}

func (c LoginFollowup) EvaluateWithNotes(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []string, error) {
	obs, notes, _, err := c.EvaluateLearning(ctx, q, w, al)
	return obs, notes, err
}

// UserIPNeeds は読む組 (ログインの成功と、その後の操作)。
func (c LoginFollowup) UserIPNeeds(w collect.Window) []UserIPNeed {
	dates := hourlyDates(w)
	if len(dates) == 0 {
		return nil
	}
	return []UserIPNeed{c.need(addDays(dates[0], -1), addDays(dates[len(dates)-1], 1))}
}

func (c LoginFollowup) need(first, last string) UserIPNeed {
	return UserIPNeed{From: record.KindHTTPUserActivity, Read: cwlogs.MetricFollowupHours, Covers: c.Config.Covers, First: first, Last: last,
		Effect: "ログインの成功と後の操作を読めず、指摘が出ない・軽いままのことがある"}
}

// followSpan は最初と最後の秒 (UNIX 秒)。
type followSpan struct{ from, to int64 }

type followLogin struct {
	followSpan
	user, ip, source, date string
	reset                  bool // 起点がパスワードの再設定 (ADR 0172)
}

type followOp struct {
	followSpan
	name string
	n    float64
}

type followData struct {
	logins  []followLogin
	byIP    map[string][]followLogin // ログインだけ
	resetIP map[string][]followLogin // 再設定だけ
	self    map[string][]followOp    // 利用者 → 再設定の要求そのものの分
	heavy   map[string][]followOp    // 利用者 →
	light   map[string][]followOp
	fails   map[string][]followOp
	prev    map[string]int64        // <利用者>|<日> → 前の活動か登録の日 (0 は記録なし、-1 は分からない)
	since   map[string][2]int64     // <ソース>|<日> → 活動の記録の始まりと、登録の日を残し始めた日 (無ければ 0)
	parts   map[string][]followSpan // ソース → 読んだ部品 [from, to)
	cut     map[string][]followSpan // ソース → 行の上限で切れた部品
	waf     []followSpan            // 読んだ WAF の部品
	wafCut  []followSpan
	posts   map[string][]*loginPost       // 送り元 → 印の付いたログインの POST
	proxied map[string][]int64            // <起点>|<送り元> → 踏み台の回線の印の付いた要求の分 (ADR 0177)
	proxy   []followSpan                  // 今の設定の印を読んだ WAF の部品
	proxyNo []followSpan                  // 上限を超えて残りを見ていない日
	devices map[string]map[int64][]string // 送り元 → 分 → 端末の形
	missing map[string]bool
	dropped map[string]bool
}

// covered は [from, to] の全部を、読んだ部品が覆うか。
func spanCovered(parts []followSpan, from, to int64) bool {
	at := from
	for _, p := range parts {
		if p.from > at {
			return false
		}
		if p.to > at {
			at = p.to
		}
		if at > to {
			return true
		}
	}
	return false
}

func spanOverlaps(parts []followSpan, from, to int64) bool {
	return slices.ContainsFunc(parts, func(p followSpan) bool { return p.from <= to && p.to > from })
}

// followTable は、メモリの上で進める「いつもの送り元」の表 (1 つのソース)。
type followTable struct {
	source  string
	rows    map[string]*store.UserSource // <利用者>|<会社>|<端末の形>
	since   int64
	evicted map[string]bool // 行の上限で古い行を消した利用者
	changed map[string]bool
}

func tableKey(user, org, device string) string { return user + "|" + org + "|" + device }

func (t *followTable) known(user, org, device string, at, after int64) bool {
	r := t.rows[tableKey(user, org, device)]
	return r != nil && r.FirstSeen > 0 && r.FirstSeen <= at-after
}

// devices は (利用者, 会社) の、端末の形の行があるか (止めていない行)。
func (t *followTable) hasDevices(user, org string) bool {
	prefix := tableKey(user, org, "")
	for k, r := range t.rows {
		if len(k) > len(prefix) && strings.HasPrefix(k, prefix) && r.FirstSeen > 0 {
			return true
		}
	}
	return false
}

func (t *followTable) put(r store.UserSource) {
	k := tableKey(r.User, r.Org, r.Device)
	if old := t.rows[k]; old != nil && *old == r {
		return
	}
	t.rows[k] = &r
	t.changed[k] = true
}

// hold は、指摘にしたログイン (時 at) の会社の、まだいつものでない行を止める。
func (t *followTable) hold(user, org string, at, after int64) {
	prefix, found := tableKey(user, org, ""), false
	for _, k := range sortedMapKeys(t.rows) {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		r := *t.rows[k]
		found = found || r.Device == ""
		if r.FirstSeen > 0 && r.FirstSeen <= at-after {
			continue
		}
		r.FirstSeen, r.CleanFrom, r.LastSeen = 0, store.UserSourceHeld, max(r.LastSeen, at)
		t.put(r)
	}
	if !found {
		t.put(store.UserSource{Source: t.source, User: user, Org: org, LastSeen: at, CleanFrom: store.UserSourceHeld})
	}
}

// learn は、指摘にならなかったログイン (時 at) で行を育てる。止めた行は、この時から数え直す。
func (t *followTable) learn(user, org, device string, at int64) {
	r := store.UserSource{Source: t.source, User: user, Org: org, Device: device}
	if old := t.rows[tableKey(user, org, device)]; old != nil {
		r = *old
	}
	switch {
	case r.CleanFrom == store.UserSourceHeld:
		r.CleanFrom, r.FirstSeen = at, at
	case at < r.CleanFrom:
		// 止めを外した時より前へは戻さない
	case r.FirstSeen == 0 || at < r.FirstSeen:
		r.FirstSeen = at
	}
	r.LastSeen = max(r.LastSeen, at)
	t.put(r)
}

// followJudged は 1 つのログインの判定。
type followJudged struct {
	l        followLogin
	marks    map[string]bool
	unknown  map[string]bool // 分からなかった印
	actions  map[string][2]float64
	sev      Severity
	stage    int
	org      string
	country  string
	unread   bool // 後の窓を読み終えていない
	cut      bool // 後の窓に、行の上限で切れた部品がある
	upper    bool // 上限でしか決まらなかった
	complete bool
	// unrecorded は、dormant を「前の活動の記録が無い」だけで付けた (登録の日を残し始めてから日が浅く、新しい人かもしれない)
	unrecorded bool
	// alone は、全部そろった印の組 (login_followup.alone の行)。undecided は、残りの印が分からないために決まらない組。操作との組の判定には使わない (ADR 0171)
	alone     []config.FollowupAlone
	undecided []string
	aside     map[string]bool // 再設定の起点に付いたが、数えない印 (data にだけ出す)
	mayStage  bool            // 分からない印が全部付いていれば、段 (stage) が付くか
	weakHeavy bool            // 弱い印だけが付いた再設定の後に、重い操作があった (知らせない組。件数だけを注記に出す。ADR 0177)
	acted     bool            // 後の窓に操作があった (重大度に届かない物も)
}

// followAlone は、ある利用者・ある日の、印だけの指摘 (ADR 0171)。
type followAlone struct {
	j      *followJudged // いちばん重い組に当たった、最初のログイン
	sev    Severity
	groups map[string]bool // その日に当たった組の全部
	logins int
}

// EvaluateLearning は判定と注記と、表の変わった行を返す (engine が、下限で観測を捨てる回でも書く)。
func (c LoginFollowup) EvaluateLearning(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []string, []store.UserSource, error) {
	dates, own := hourlyDates(w), ownDates(w)
	if len(dates) == 0 || c.Disabled() != "" {
		return nil, nil, nil, nil
	}
	first, last := dates[0], dates[len(dates)-1]
	d, notes, err := c.load(ctx, q, first, last, own)
	if err != nil {
		return nil, nil, nil, err
	}
	needOrgs := c.Config.Has(config.MarkForeign) || c.Config.Has(config.MarkNewSource) || c.Config.Has(config.MarkNewDevice)
	if c.Orgs == nil && needOrgs {
		notes = append(notes, loginFollowupName+": 会社と国の表 (ip_orgs) を読めず、new_source・foreign・new_device は分からない (印にしていない)")
	}
	users := map[string]map[string]bool{}
	for _, l := range d.logins {
		if users[l.source] == nil {
			users[l.source] = map[string]bool{}
		}
		users[l.source][l.user] = true
	}
	tables, err := loadFollowTables(ctx, q, users)
	if err != nil {
		return nil, nil, nil, err
	}
	if c.Config.Has(config.MarkNewSource) && c.Orgs != nil {
		// 表が若い間は、どの会社も初めてに見える。new_source を付けない事を、いつまでかと合わせて注記に出す
		history := int64(c.Config.MinHistoryDays) * 86400
		for _, src := range sortedMapKeys(tables) {
			switch t := tables[src]; {
			case t.since == 0:
				notes = append(notes, fmt.Sprintf("%s: %s のいつもの送り元の表は、まだ始まっていない。new_source は分からない (印にしていない)", loginFollowupName, src))
			case t.since+history > w.To.Unix():
				notes = append(notes, fmt.Sprintf("%s: %s のいつもの送り元の表は %s に始まった。%s まで new_source は分からない (印にしていない)", loginFollowupName, src,
					time.Unix(t.since, 0).UTC().Format(record.DateLayout), time.Unix(t.since+history, 0).UTC().Format(record.DateLayout)))
			}
		}
	}
	after := int64(c.Config.KnownAfterDuration() / time.Second)
	// 例外は、後の操作だけを除いて判定し直す。表は例外の無い判定で育てる (例外で消えたログインの送り元を「いつもの」と覚えると、取り消しても戻らない)
	seen := d
	if c.except != nil {
		x := *d
		x.heavy, x.light = c.exceptOps(d.heavy), c.exceptOps(d.light)
		seen = &x
	}
	best := map[string]*followJudged{}
	count := map[string]int{}
	late, weak := map[string]int{}, map[string]int{}
	var resets []*followJudged // 指摘になる再設定 (時刻の順)
	alone, undecided := map[string]*followAlone{}, map[string]int{}
	for _, l := range d.logins {
		if l.date < first || l.date > last {
			continue
		}
		t := tables[l.source]
		j := c.judge(l, d, t, al)
		allowed := al.SourceIPAllowed(l.ip)
		flagged := j.sev != "" && !allowed
		if !allowed {
			c.addAlone(alone, j)
			if own[l.date] {
				for _, g := range j.undecided {
					undecided[g]++
				}
			}
		}
		shown := j
		if seen != d {
			shown = c.judge(l, seen, t, al) // 表を変える前に、同じ印で判定する
		}
		if shown.weakHeavy && !allowed && own[l.date] {
			weak[l.source]++
		}
		if j.complete && j.org != "" {
			if flagged || len(j.alone) > 0 && !allowed {
				t.hold(l.user, j.org, l.from, after)
			} else if l.reset {
				// 止めた会社は、再設定では外さない (メールを乗っ取った人は、再設定を何度でもできる。外すのはログインだけ。ADR 0172)
				if r := t.rows[tableKey(l.user, j.org, "")]; r == nil || r.CleanFrom != store.UserSourceHeld {
					t.learn(l.user, j.org, "", l.from)
				}
			} else {
				t.learn(l.user, j.org, "", l.from)
				// 端末の形は、1 つに決まる時だけ覚える (同じ送り元の他人の端末を、この利用者の物にしない)
				if devs := c.devicesOf(l, d); len(devs) == 1 {
					t.learn(l.user, j.org, devs[0], l.from)
				}
			}
		}
		if !j.complete && l.date == first && !own[first] {
			late[l.source]++
		}
		if !flagged || shown.sev == "" {
			continue
		}
		if l.reset {
			resets = append(resets, shown)
			continue
		}
		key := l.user + "|" + l.date
		count[key]++
		if b := best[key]; b == nil || shown.sev.Rank() > b.sev.Rank() {
			best[key] = shown
		}
	}
	for _, src := range sortedMapKeys(late) {
		notes = append(notes, fmt.Sprintf("%s: %s の %s のログイン %d 件は、後の材料をまだ読み終えていない (いつもの送り元の表に入れていない。読み終えないまま日が変われば、入らない)", loginFollowupName, src, first, late[src]))
	}
	for _, src := range sortedMapKeys(weak) {
		notes = append(notes, fmt.Sprintf("%s: %s に、弱い印だけが付いた再設定の後に重い操作が続いた物が %d 件ある (弱い印だけの組は知らせない)", loginFollowupName, src, weak[src]))
	}
	for _, g := range sortedMapKeys(undecided) {
		notes = append(notes, fmt.Sprintf("%s: alone の %s は、残りの印が分からず決められないログインが %d 件ある (そろったとは読んでいない)", loginFollowupName, g, undecided[g]))
	}
	twin := map[string]Severity{}
	if c.Twin != nil && c.Twin.Disabled() == "" {
		other, _, err := c.Twin.EvaluateWithNotes(ctx, q, w, al)
		if err != nil {
			return nil, nil, nil, err
		}
		for _, o := range other {
			twin[o.Key] = o.Severity
		}
	}
	var obs []Observation
	for _, key := range sortedMapKeys(best) {
		j := best[key]
		if s, ok := twin[key]; ok && s.Rank() >= j.sev.Rank() {
			continue
		}
		obs = append(obs, c.observe(key, j, count[key]))
	}
	for _, key := range sortedMapKeys(alone) {
		a := alone[key]
		// 操作との組か login_waf_risk が、同じかそれより重い指摘を出す時は出さない (先に出ていた物は、開いたまま残る)
		if b := best[key]; b != nil && b.sev.Rank() >= a.sev.Rank() || twin[key].Rank() >= a.sev.Rank() {
			continue
		}
		obs = append(obs, c.observeAlone(key, a))
	}
	more, err := c.observeResets(ctx, q, w, al, resets, best)
	if err != nil {
		return nil, nil, nil, err
	}
	obs = append(obs, more...)
	var rows []store.UserSource
	for _, src := range sortedMapKeys(tables) {
		t := tables[src]
		for _, k := range sortedMapKeys(t.changed) {
			rows = append(rows, *t.rows[k])
		}
	}
	return obs, notes, rows, nil
}

// observeResets は、再設定の起点の指摘 (ADR 0172)。Key はログインの指摘と別 (<利用者>|<日>|reset)。
//
// 決定: 出さないのは、同じ 1 つの流れを別の指摘が同じかそれより重く知らせる時だけ:
//   - 再設定の後 follow_window の中のログインが、そのログインの日の指摘として出ている (best)。朝のログインの指摘が開いていても、夜の再設定は消さない。
//     夜のログインが朝の指摘に隠れて新しく知らされない時も、消さない
//   - この回に走る user_inactive_access が、同じ利用者・同じ日に出している
func (c LoginFollowup) observeResets(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List, resets []*followJudged, best map[string]*followJudged) ([]Observation, error) {
	window := int64(c.Config.FollowWindowDuration() / time.Second)
	logins := map[string][]*followJudged{}
	for _, key := range sortedMapKeys(best) {
		logins[best[key].l.user] = append(logins[best[key].l.user], best[key])
	}
	top, count := map[string]*followJudged{}, map[string]int{}
	for _, j := range resets {
		if slices.ContainsFunc(logins[j.l.user], func(b *followJudged) bool {
			return b.l.from >= j.l.from && b.l.from <= j.l.to+window && b.sev.Rank() >= j.sev.Rank()
		}) {
			continue
		}
		key := j.l.user + "|" + j.l.date
		count[key]++
		if b := top[key]; b == nil || j.sev.Rank() > b.sev.Rank() {
			top[key] = j
		}
	}
	if len(top) == 0 {
		return nil, nil
	}
	twin := map[string]Severity{}
	if c.ResetTwin != nil {
		other, err := c.ResetTwin.Evaluate(ctx, q, w, al)
		if err != nil {
			return nil, err
		}
		for _, o := range other {
			twin[o.Key] = o.Severity
		}
	}
	var out []Observation
	for _, key := range sortedMapKeys(top) {
		if twin[key].Rank() < top[key].sev.Rank() {
			out = append(out, c.observe(key+"|reset", top[key], count[key]))
		}
	}
	return out, nil
}

// withoutSelf は、操作 ops から、再設定の要求そのものの分 self を引く (再設定を、それ自身の後の操作に数えない)。
func withoutSelf(ops, self []followOp) []followOp {
	var out []followOp
	for _, o := range ops {
		for _, s := range self {
			if s.name == o.name && s.followSpan == o.followSpan {
				o.n -= s.n
			}
		}
		if o.n >= 1 {
			out = append(out, o)
		}
	}
	return out
}

// addAlone は、ログイン j に当たった印の組を、その利用者・その日の指摘にまとめる。
func (c LoginFollowup) addAlone(alone map[string]*followAlone, j *followJudged) {
	if len(j.alone) == 0 {
		return
	}
	key := j.l.user + "|" + j.l.date
	a := alone[key]
	if a == nil {
		a = &followAlone{groups: map[string]bool{}}
		alone[key] = a
	}
	a.logins++
	for _, g := range j.alone {
		a.groups[g.Name()] = true
		if s := Severity(g.Severity); s.Rank() > a.sev.Rank() {
			a.sev, a.j = s, j
		}
	}
}

// matchAlone は、印だけの組を当てる。failures はログインの前の失敗の数 (行ごとの min_failures に使う)。
func (c LoginFollowup) matchAlone(j *followJudged, failures float64) {
	for _, g := range c.Config.Alone {
		missing, unknown := 0, 0
		for _, m := range g.Marks {
			on := j.marks[m]
			if m == config.MarkAfterFailures && g.MinFailures > 0 {
				on = failures >= float64(g.MinFailures)
			}
			switch {
			case on:
			case j.unknown[m]:
				unknown++
			default:
				missing++
			}
		}
		switch {
		case missing > 0:
		case unknown == 0:
			j.alone = append(j.alone, g)
		case unknown < len(g.Marks):
			j.undecided = append(j.undecided, g.Name())
		}
	}
}

// exceptOps は、例外の操作を除いた物。
func (c LoginFollowup) exceptOps(ops map[string][]followOp) map[string][]followOp {
	out := map[string][]followOp{}
	for user, l := range ops {
		for _, o := range l {
			if !c.except.drop(user, c.except.name(o.name), o.from*1000, o.to*1000+999, o.n) {
				out[user] = append(out[user], o)
			}
		}
	}
	return out
}

// loadFollowTables は、ソースごとの利用者 users の「いつもの送り元」の表を読む。
func loadFollowTables(ctx context.Context, q store.Query, users map[string]map[string]bool) (map[string]*followTable, error) {
	tables := map[string]*followTable{}
	for _, src := range sortedMapKeys(users) {
		rows, since, err := q.UserSources(ctx, src, sortedKeys(users[src]))
		if err != nil {
			return nil, err
		}
		t := &followTable{source: src, rows: map[string]*store.UserSource{}, since: since, evicted: map[string]bool{}, changed: map[string]bool{}}
		for i := range rows {
			r := rows[i]
			if r.Org == store.UserSourceEvicted {
				t.evicted[r.User] = true
				continue
			}
			t.rows[tableKey(r.User, r.Org, r.Device)] = &r
		}
		tables[src] = t
	}
	return tables, nil
}

// devicesOf はログイン l の時に、同じ送り元から WAF が通したログインの POST の端末の形。
func (c LoginFollowup) devicesOf(l followLogin, d *followData) []string {
	if !c.Config.Device() {
		return nil
	}
	join := int64(c.Risk.JoinWindowDuration() / time.Second)
	seen := map[string]bool{}
	for minute, devs := range d.devices[l.ip] {
		if minute+59+join < l.from || minute-join > l.to {
			continue
		}
		for _, dev := range devs {
			seen[dev] = true
		}
	}
	return sortedKeys(seen)
}

// judge は 1 つのログインの印・操作・重大度を決める。表は読むだけ。
func (c LoginFollowup) judge(l followLogin, d *followData, t *followTable, al *allowlist.List) *followJudged {
	cfg := c.Config
	j := &followJudged{l: l, marks: map[string]bool{}, unknown: map[string]bool{}, aside: map[string]bool{}, actions: map[string][2]float64{}}
	at := l.from
	after := int64(cfg.KnownAfterDuration() / time.Second)
	window := int64(cfg.FollowWindowDuration() / time.Second)
	join := int64(c.Risk.JoinWindowDuration() / time.Second)
	set := func(mark string, on, known bool) {
		switch {
		case !cfg.Has(mark):
		// 決定 (ADR 0172): 再設定の起点では、忘れただけの本人に付く印を数えない (data にだけ出す)。漏れたパスワードと端末の形は、ログインの送信に付く材料なので見ない
		case l.reset && mark == config.MarkProxyLabel && len(cfg.ResetEntries) == 0: // 再設定の口を書かなければ見ない (ADR 0177)
		case l.reset && (mark == config.MarkLeaked || mark == config.MarkNewDevice):
		case l.reset && (mark == config.MarkDormant || mark == config.MarkAfterFailures):
			if on && known {
				j.aside[mark] = true
			}
		case !known:
			j.unknown[mark] = true
		case on:
			j.marks[mark] = true
		}
	}
	ip, _ := netip.ParseAddr(l.ip)
	asn, _, country := c.Orgs.LookupASN(ip)
	j.org, j.country = c.Orgs.SourceKey(ip), country
	orgKnown := j.org != "" && t.known(l.user, j.org, "", at, after)
	// 表が若い間と、行の上限で古い行を消した利用者の、表に無い会社は「初めて」と言えない
	old := t.since > 0 && at >= t.since+int64(cfg.MinHistoryDays)*86400
	history := j.org != "" && old && !(t.evicted[l.user] && t.rows[tableKey(l.user, j.org, "")] == nil)
	set(config.MarkNewSource, !orgKnown, orgKnown || history)
	// その利用者のいつもの送り元なら、国の外でも付けない (海外に住む利用者)
	set(config.MarkForeign, !orgKnown && !slices.Contains(cfg.Countries, country), c.Orgs != nil && country != "" && (orgKnown || j.org != ""))
	if cfg.Has(config.MarkNewDevice) && orgKnown {
		devs := c.devicesOf(l, d)
		wafRead := spanCovered(d.waf, at-join, l.to+join+59) && !spanOverlaps(d.wafCut, at-join, l.to+join+59)
		usual := slices.ContainsFunc(devs, func(dev string) bool { return t.known(l.user, j.org, dev, at, after) })
		// いつもの端末が 1 つでもあれば付けない。初めての端末と言うのは、端末の形が 1 つに決まる時だけ (同じ送り元・同じ分に 2 種類以上なら、誰の端末か分からない)。
		// 表が若い間と、端末の形を 1 つも覚えていない会社も「初めての端末」と言えない (new_device を後から書いた設定)
		set(config.MarkNewDevice, !usual, usual || old && len(devs) == 1 && wafRead && t.hasDevices(l.user, j.org))
	}
	if prev, ok := d.prev[l.user+"|"+l.date]; cfg.Has(config.MarkDormant) {
		// 決定 (ADR 0163 の決定の直し、#406): 記録の無い利用者は、記録の始まりから数える。いちばん長く来ていない人には記録が無いため。
		// 登録しただけの新しい人も記録が無いので、登録の行を読むソースだけ (始まりが 2 つとも在る時)。登録の日を残し始めてから dormant_days が過ぎるまでは見分けきれないので、そう出す
		long := func(from int64) bool { return (at-from)/86400 >= int64(cfg.DormantDays) }
		s := d.since[l.source+"|"+l.date]
		none := ok && prev == 0 && s[0] > 0 && s[1] > 0 && long(s[0])
		set(config.MarkDormant, none || long(prev), none || ok && prev > 0)
		j.unrecorded = none && !long(s[1]) && !l.reset
	}
	n := 0.0 // ログインの前の失敗の数
	if cfg.Has(config.MarkAfterFailures) {
		fw := int64(cfg.FailureWindowDuration() / time.Second)
		for _, f := range d.fails[l.user] {
			switch {
			case f.from < at-fw || f.from > at:
			case f.to <= at:
				n += f.n
			default:
				n++ // 行の幅がログインをまたぐ。最初の 1 回だけは確かに前
			}
		}
		set(config.MarkAfterFailures, n >= float64(cfg.MinFailures), true)
	}
	if cfg.Has(config.MarkLeaked) {
		on := false
		for _, p := range d.posts[l.ip] {
			m := p.minute.Unix()
			if m-join > l.to+59 || m+59+join < at {
				continue
			}
			on = on || len(p.labels) > 0
		}
		set(config.MarkLeaked, on, on || spanCovered(d.waf, at-join, l.to+join+59))
	}
	if cfg.Has(config.MarkProxyLabel) {
		// 結び方は leaked と同じ (同じ送り元の、join_window の中の要求)。起点の種類も合わせる
		origin := cwlogs.FollowupProxyLogin
		if l.reset {
			origin = cwlogs.FollowupProxyReset
		}
		on := slices.ContainsFunc(d.proxied[origin+"|"+l.ip], func(m int64) bool { return m-join <= l.to+59 && m+59+join >= at })
		lo, hi := at-join, l.to+join+59
		set(config.MarkProxyLabel, on, on || spanCovered(d.proxy, lo, hi) && !spanOverlaps(d.wafCut, lo, hi) && !spanOverlaps(d.proxyNo, lo, hi))
	}
	if cfg.Has(config.MarkSharedLogin) {
		_, shared := sharedSourceOn(al, l.ip, l.date)
		from := d.byIP[l.ip]
		if l.reset { // ログインの側の人数に、再設定の人は足さない (reset を書いても、ログインの側の答えを変えない)
			from = append(slices.Clone(from), d.resetIP[l.ip]...)
		}
		_, relay := c.Ranges.LookupRelayString(l.ip)
		set(config.MarkSharedLogin, !shared && !relay && sharedLogins(from, at) >= config.LoginFollowupSharedUsers, true)
	}
	if cfg.Has(config.MarkHosting) {
		_, cloud := c.Ranges.Lookup(ip)
		_, anon := c.Ranges.LookupAnonymous(ip)
		set(config.MarkHosting, cloud || anon || asn != 0 && c.Hosting.Has(asn), true)
	}
	heavyOps, lightOps := d.heavy[l.user], d.light[l.user]
	if l.reset {
		heavyOps, lightOps = withoutSelf(heavyOps, d.self[l.user]), withoutSelf(lightOps, d.self[l.user])
	} else {
		c.matchAlone(j, n)
	}
	// 操作: 窓に確かに入る数 (下限) と、入りうる数 (上限)。
	// 決定 (ADR 0163 の 3 節): ログインの行は (部品, 利用者, 送り元) でまとまり、最初と最後のログインの秒を持つ。どちらも確かに在ったログインなので、
	// 窓は [最初, 最初 + follow_window] と [最後, 最後 + follow_window] の 2 つ。どちらかに確かに入る操作を下限に数える。
	// 2 つの窓の間 (最初 + W, 最後) にだけ入る操作は、途中のログインの後かもしれないので上限だけ。上限の端は 最後 + W。ログインが 1 回の行は窓が 1 つ
	end := l.to + window
	inside := func(x int64) bool { return x >= at && x <= at+window || x >= l.to && x <= end }
	// whole は、幅 [from, to] の全部が窓の中か (2 つの窓の間をまたがない)
	whole := func(from, to int64) bool {
		return inside(from) && inside(to) && (at+window >= l.to || to <= at+window || from >= l.to)
	}
	tally := func(ops []followOp) map[string][2]float64 {
		out := map[string][2]float64{}
		for _, o := range ops {
			if o.to < at || o.from > end {
				continue
			}
			v := out[o.name]
			switch {
			case whole(o.from, o.to):
				v[0] += o.n
			case o.n == 1 && inside(o.from):
				v[0]++
			case o.n > 1:
				// 端の要求は、その秒に確かに在る。窓の中の端の数だけが確か
				if inside(o.from) {
					v[0]++
				}
				if inside(o.to) {
					v[0]++
				}
			}
			v[1] += o.n
			out[o.name] = v
		}
		return out
	}
	heavyMin, heavyMax, lightMin, lightMax := false, false, false, false
	for name, v := range tally(heavyOps) {
		j.actions[name] = v
		heavyMin, heavyMax = heavyMin || v[0] >= 1, true
	}
	unusual := j.marks[config.MarkNewSource] || j.marks[config.MarkForeign]
	byName := tally(lightOps)
	for _, o := range cfg.Light {
		v, ok := byName[o.Name]
		if !ok || v[1] < float64(o.MinCount) || o.SkipKnown && !unusual {
			continue
		}
		j.actions[o.Name] = v
		lightMin, lightMax = lightMin || v[0] >= float64(o.MinCount), true
	}
	j.stage = followStage(j.marks)
	j.mayStage = followStage(j.marks, j.unknown) > 0
	switch j.stage {
	case 1:
		j.sev, j.upper = followSeverity(heavyMin || lightMin, heavyMax || lightMax, High)
	case 2:
		if j.sev, j.upper = followSeverity(heavyMin, heavyMax, High); j.sev != High && lightMax {
			j.sev, j.upper = Medium, false
		}
	case 3:
		j.sev, _ = followSeverity(heavyMax, heavyMax, Medium)
	}
	j.acted = len(j.actions) > 0
	j.weakHeavy = l.reset && j.stage == 0 && len(j.marks) > 0 && heavyMin
	if j.sev == "" {
		j.actions = map[string][2]float64{}
	}
	parts := d.parts[l.source]
	j.unread = !spanCovered(parts, at, end) || d.missing[l.date]
	j.cut = spanOverlaps(d.cut[l.source], at, end)
	j.complete = !j.unread && (!cfg.NeedsWAF() || l.reset && !(cfg.Has(config.MarkProxyLabel) && len(cfg.ResetEntries) > 0) || spanCovered(d.waf, at-join, l.to+join+59))
	return j
}

// cutMarks は、signup_waf の行の上限で、足したログインの行が落ちた時に分からなくなる印。
func (c LoginFollowup) cutMarks() []string {
	var out []string
	for _, m := range []string{config.MarkNewDevice, config.MarkProxyLabel} {
		if c.Config.Has(m) {
			out = append(out, m)
		}
	}
	return out
}

// followSeverity は、下限で決まれば top、上限でしか決まらなければ medium (upper)。
func followSeverity(lower, upper bool, top Severity) (Severity, bool) {
	switch {
	case lower:
		return top, false
	case upper:
		return Medium, top != Medium
	}
	return "", false
}

// sharedLogins は、時 at を含む 10 分の窓のうち、ログインした利用者がいちばん多い窓の人数。
func sharedLogins(ls []followLogin, at int64) int {
	w := int64(config.LoginFollowupSharedWindow / time.Second)
	best := 0
	for _, a := range ls {
		if a.from > at || a.from < at-w {
			continue
		}
		users := map[string]bool{}
		for _, b := range ls {
			if b.from >= a.from && b.from <= a.from+w {
				users[b.user] = true
			}
		}
		best = max(best, len(users))
	}
	return best
}

// followStage は、印の付き方の段 (ADR 0163 の 1 節の表): 1 は強が 1 つか中が 2 つ以上、2 は中 1 つと弱、3 は中 1 つ。0 は、重い操作があっても知らせない。
func followStage(sets ...map[string]bool) int {
	strong, mid, weak := 0, 0, 0
	for _, marks := range sets {
		for m := range marks {
			switch followupStrength[m] {
			case 3:
				strong++
			case 2:
				mid++
			default:
				weak++
			}
		}
	}
	switch {
	case strong >= 1 || mid >= 2:
		return 1
	case mid == 1 && weak >= 1:
		return 2
	case mid == 1:
		return 3
	}
	return 0
}

// markNames は付いた印の名前 (LoginFollowupMarks の順)。
func (j *followJudged) markNames() []string {
	marks := []string{}
	for _, m := range config.LoginFollowupMarks {
		if j.marks[m] {
			marks = append(marks, m)
		}
	}
	return marks
}

// addLogin は、どちらの指摘にも出すログインの事を data に足し、続ける文を返す。
func (j *followJudged) addLogin(data map[string]any) string {
	if j.org != "" {
		data["source_org"] = j.org
	}
	if j.country != "" {
		data["country"] = j.country
	}
	summary := ""
	if j.unrecorded {
		data["dormant_unrecorded"] = true
		summary += "。dormant は、前の活動の記録が無いために付けた (登録しただけの新しい人かもしれない)"
	}
	unknown := map[string]any{}
	if len(j.unknown) > 0 {
		unknown["marks"] = sortedKeys(j.unknown)
		summary += "。分からなかった印: " + strings.Join(sortedKeys(j.unknown), ", ")
	}
	if j.unread {
		unknown["follow_unread"] = true
		summary += "。後の操作は、まだ全部を読んでいない"
	}
	if j.cut {
		unknown["truncated"] = true
		summary += "。行の上限で切れた時があり、操作が欠けうる"
	}
	if len(unknown) > 0 {
		data["unknown"] = unknown
	}
	return summary
}

// observeAlone は、操作が無くても知らせる印の組の指摘 (ADR 0171)。Key は操作との組とは別 (後で操作が始まれば、もう 1 件で知らせる)。
func (c LoginFollowup) observeAlone(key string, a *followAlone) Observation {
	j, groups := a.j, sortedKeys(a.groups)
	data := map[string]any{"user": j.l.user, "date": j.l.date, "ip": j.l.ip, "login_at": time.Unix(j.l.from, 0).UTC().Format(time.RFC3339),
		"marks": j.markNames(), "alone": groups, "actions_seen": j.acted, "logins": a.logins, "follow_window": c.Config.FollowWindow, "known_after": c.Config.KnownAfter}
	seen := "重い操作はまだ見えていない"
	if j.acted {
		seen = "後の操作もある (この指摘の重さには数えていない)"
	}
	summary := fmt.Sprintf("怪しいログイン: %s (%s から %s。そろった印の組: %s)。%s", j.l.user, j.l.ip, data["login_at"], strings.Join(groups, ", "), seen) + j.addLogin(data)
	return Observation{Check: loginFollowupName, Key: key + "|alone", Severity: a.sev, Summary: summary,
		Fingerprint: fingerprint(a.sev, nil, strings.Join(groups, ",")), Data: data}
}

func (c LoginFollowup) observe(key string, j *followJudged, logins int) Observation {
	marks, actions := j.markNames(), sortedMapKeys(j.actions)
	counts := map[string]any{}
	for name, v := range j.actions {
		counts[name] = map[string]any{"min": v[0], "max": v[1]}
	}
	data := map[string]any{"user": j.l.user, "date": j.l.date, "ip": j.l.ip, "login_at": time.Unix(j.l.from, 0).UTC().Format(time.RFC3339),
		"marks": marks, "actions": actions, "counts": counts, "stage": j.stage, "logins": logins,
		"follow_window": c.Config.FollowWindow, "known_after": c.Config.KnownAfter}
	what := "怪しいログイン"
	if j.l.reset {
		what = "怪しいパスワードの再設定"
		data["via"] = "reset"
		data["not_counted_marks"] = append([]string{}, sortedKeys(j.aside)...)
	}
	summary := fmt.Sprintf("%sの後の重い操作: %s (%s から %s。印: %s。操作: %s)", what, j.l.user, j.l.ip, data["login_at"], strings.Join(marks, ", "), strings.Join(actions, ", ")) + j.addLogin(data)
	if j.upper {
		unknown, _ := data["unknown"].(map[string]any)
		if unknown == nil {
			unknown = map[string]any{}
			data["unknown"] = unknown
		}
		unknown["order"] = true
		summary += "。操作がログインの後かを、行の幅からは決められない (軽く出している)"
	}
	return Observation{Check: loginFollowupName, Key: key, Severity: j.sev, Summary: summary,
		Fingerprint: fingerprint(j.sev, nil, strings.Join(marks, ","), strings.Join(actions, ",")), Data: data}
}

// keySecond は key の秒 (UNIX 秒) を読む。その日の中だけ。
func keySecond(s, date string) (int64, bool) {
	sec, err := strconv.ParseInt(s, 10, 64)
	return sec, err == nil && sec > 0 && strconv.FormatInt(sec, 10) == s && time.Unix(sec, 0).UTC().Format(record.DateLayout) == date
}

// followLoginOf は起点 (ログインか再設定) の値を読む。key = <kind>:<id>|<送り元>|<最初の秒>、値は最後の秒。
func followLoginOf(m record.Metric) (followLogin, bool) {
	ks := strings.Split(m.Key, "|")
	if len(ks) != 3 || !validUserKey(ks[0]) || !canonicalIP(ks[1]) || !(m.Value > 0) || m.Value > math.MaxInt32*4 {
		return followLogin{}, false
	}
	from, ok := keySecond(ks[2], m.Date)
	to := int64(m.Value)
	if !ok || to < from || time.Unix(to, 0).UTC().Format(record.DateLayout) != m.Date {
		return followLogin{}, false
	}
	return followLogin{followSpan{from, to}, ks[0], ks[1], m.Source, m.Date, false}, true
}

// followOpOf は key の末尾の <最初の秒>|<最後の秒> を読む。
func followOpOf(m record.Metric, name, from, to string) (followOp, bool) {
	f, ok := keySecond(from, m.Date)
	t, ok2 := keySecond(to, m.Date)
	return followOp{followSpan{f, t}, name, m.Value}, ok && ok2 && t >= f && countOK(m.Value)
}

// load は [first, last] のログインと、その前後の材料を読む。key と値はログ由来なので、形を確かめ直す (ADR 0041)。注記は own の日だけ。
func (c LoginFollowup) load(ctx context.Context, q store.Query, first, last string, own map[string]bool) (*followData, []string, error) {
	prev, next := addDays(first, -1), addDays(last, 1)
	d := &followData{byIP: map[string][]followLogin{}, resetIP: map[string][]followLogin{}, self: map[string][]followOp{}, heavy: map[string][]followOp{}, light: map[string][]followOp{}, fails: map[string][]followOp{},
		prev: map[string]int64{}, since: map[string][2]int64{}, parts: map[string][]followSpan{}, cut: map[string][]followSpan{}, posts: map[string][]*loginPost{},
		devices: map[string]map[int64][]string{}, missing: map[string]bool{}, dropped: map[string]bool{}, proxied: map[string][]int64{}}
	var notes []string
	note := func(text string) func(record.Metric) {
		return func(m record.Metric) {
			if own[m.Date] {
				notes = append(notes, fmt.Sprintf("%s: %s の %s は、%s", loginFollowupName, m.Source, m.Date, text))
			}
		}
	}
	part := func(m record.Metric) (followSpan, bool) {
		s, ok := keySecond(m.Key, m.Date)
		return followSpan{s, s + int64(m.Value)*60}, ok && m.Value >= 1 && m.Value <= 24*60
	}
	sinceOf := func(i int) func(record.Metric) {
		return func(m record.Metric) {
			if k := m.Source + "|" + m.Date; m.Key == "" && m.Value > 0 && m.Value <= math.MaxInt32*4 {
				s := d.since[k]
				s[i] = int64(m.Value)
				d.since[k] = s
			}
		}
	}
	act, waf := c.Config.Covers, c.WAF.Covers
	needWAF := c.Config.NeedsWAF() && c.Risk.Enabled()
	postAt := map[string]*loginPost{}
	light := c.Config.LightNames()
	cutNoted := map[string]bool{}
	type reader struct {
		name     string
		from, to string
		covers   func(string) bool
		add      func(record.Metric)
	}
	readers := []reader{
		{cwlogs.MetricFollowupLogins, prev, next, act, func(m record.Metric) {
			if l, ok := followLoginOf(m); ok {
				d.logins = append(d.logins, l)
				d.byIP[l.ip] = append(d.byIP[l.ip], l)
			}
		}},
		{cwlogs.MetricFollowupHeavy, first, next, act, func(m record.Metric) {
			ks := strings.Split(m.Key, "|")
			if len(ks) != 4 || !validUserKey(ks[0]) || !slices.Contains(c.Config.Heavy, ks[1]) {
				return
			}
			if o, ok := followOpOf(m, ks[1], ks[2], ks[3]); ok {
				d.heavy[ks[0]] = append(d.heavy[ks[0]], o)
			}
		}},
		{cwlogs.MetricFollowupLight, first, next, act, func(m record.Metric) {
			ks := strings.Split(m.Key, "|")
			if len(ks) != 4 || !validUserKey(ks[0]) || !slices.Contains(light, ks[1]) {
				return
			}
			if o, ok := followOpOf(m, ks[1], ks[2], ks[3]); ok {
				d.light[ks[0]] = append(d.light[ks[0]], o)
			}
		}},
		{cwlogs.MetricFollowupFails, prev, last, act, func(m record.Metric) {
			ks := strings.Split(m.Key, "|")
			if len(ks) != 3 || !validUserKey(ks[0]) {
				return
			}
			if o, ok := followOpOf(m, "", ks[1], ks[2]); ok {
				d.fails[ks[0]] = append(d.fails[ks[0]], o)
			}
		}},
		{cwlogs.MetricFollowupPrev, first, last, act, func(m record.Metric) {
			if validUserKey(m.Key) && m.Value >= -1 && m.Value <= math.MaxInt32*4 && m.Value == math.Trunc(m.Value) {
				d.prev[m.Key+"|"+m.Date] = int64(m.Value)
			}
		}},
		{cwlogs.MetricFollowupRecordSince, first, last, act, sinceOf(0)},
		{cwlogs.MetricFollowupSignupSince, first, last, act, sinceOf(1)},
		{cwlogs.MetricFollowupParts, first, next, act, func(m record.Metric) {
			if p, ok := part(m); ok {
				d.parts[m.Source] = append(d.parts[m.Source], p)
			}
		}},
		{cwlogs.MetricFollowupTruncated, first, next, act, func(m record.Metric) {
			if p, ok := part(record.Metric{Date: m.Date, Key: m.Key, Value: 1}); ok {
				d.cut[m.Source] = append(d.cut[m.Source], followSpan{p.from, p.from + 3600})
				if k := m.Source + "|" + m.Date; !cutNoted[k] {
					cutNoted[k] = true
					note("user_activity が行の上限に当たった時があり、ログインと後の操作が欠けうる")(m)
				}
			}
		}},
		{cwlogs.MetricFollowupLoginsDropped, first, last, act, func(m record.Metric) {
			d.dropped[m.Source+"|"+m.Date] = true
			note(fmt.Sprintf("ログインの成功が max_logins_per_day を超え、残りを見ていない (%g)", m.Value))(m)
		}},
	}
	if c.Config.Reset {
		readers = append(readers,
			reader{cwlogs.MetricFollowupResets, prev, next, act, func(m record.Metric) {
				if l, ok := followLoginOf(m); ok {
					l.reset = true
					d.logins = append(d.logins, l)
					d.resetIP[l.ip] = append(d.resetIP[l.ip], l)
				}
			}},
			reader{cwlogs.MetricFollowupResetSelf, first, next, act, func(m record.Metric) {
				if ks := strings.Split(m.Key, "|"); len(ks) == 4 && validUserKey(ks[0]) {
					if o, ok := followOpOf(m, ks[1], ks[2], ks[3]); ok {
						d.self[ks[0]] = append(d.self[ks[0]], o)
					}
				}
			}},
			reader{cwlogs.MetricFollowupResetsDropped, first, last, act, func(m record.Metric) {
				d.dropped[m.Source+"|"+m.Date] = true
				note(fmt.Sprintf("再設定の成功が max_logins_per_day を超え、残りを見ていない (%g)", m.Value))(m)
			}})
	}
	if needWAF {
		readers = append(readers,
			reader{cwlogs.MetricWAFFollowupParts, prev, next, waf, func(m record.Metric) {
				if p, ok := part(m); ok {
					d.waf = append(d.waf, p)
				}
			}},
			reader{cwlogs.MetricWAFFollowupCut, prev, next, waf, func(m record.Metric) {
				if p, ok := part(record.Metric{Date: m.Date, Key: m.Key, Value: 1}); ok {
					d.wafCut = append(d.wafCut, followSpan{p.from, p.from + 3600})
					if k := m.Source + "|" + m.Date; !cutNoted[k] && len(c.cutMarks()) > 0 {
						cutNoted[k] = true
						note("signup_waf が行の上限に当たった時があり、足したログインの行が欠けうる (" + strings.Join(c.cutMarks(), "・") + " は分からない)")(m)
					}
				}
			}})
	}
	if needWAF && c.Config.Has(config.MarkLeaked) {
		readers = append(readers,
			reader{cwlogs.MetricLoginWAFPosts, prev, next, waf, func(m record.Metric) {
				ip, minute, _ := strings.Cut(m.Key, "|")
				at, ok := keyMinute(minute, m.Date)
				if !ok || !canonicalIP(ip) || !countOK(m.Value) || postAt[m.Key] != nil {
					return
				}
				p := &loginPost{minute: at, n: m.Value, labels: map[string]bool{}}
				postAt[m.Key] = p
				d.posts[ip] = append(d.posts[ip], p)
			}},
			reader{cwlogs.MetricLoginWAFLabels, prev, next, waf, func(m record.Metric) {
				if key, label, ok := cutLastSep(m.Key, "|"); ok && postAt[key] != nil && slices.Contains(c.Risk.Labels, label) {
					postAt[key].labels[label] = true
				}
			}})
	}
	if needWAF && c.Config.Has(config.MarkNewDevice) {
		readers = append(readers,
			reader{cwlogs.MetricWAFFollowupJA4, prev, next, waf, func(m record.Metric) {
				ks := strings.Split(m.Key, "|")
				if len(ks) != 3 || !canonicalIP(ks[0]) || !store.ValidUserSource("user:0", "as0", ks[2]) || ks[2] == "" || !countOK(m.Value) {
					return
				}
				at, ok := keyMinute(ks[1], m.Date)
				if !ok {
					return
				}
				if d.devices[ks[0]] == nil {
					d.devices[ks[0]] = map[int64][]string{}
				}
				if !slices.Contains(d.devices[ks[0]][at.Unix()], ks[2]) {
					d.devices[ks[0]][at.Unix()] = append(d.devices[ks[0]][at.Unix()], ks[2])
				}
			}},
			reader{cwlogs.MetricWAFFollowupDropped, first, last, waf, note("ログインの端末の形が上限を超え、残りを見ていない")})
	}
	if needWAF && c.Config.Has(config.MarkProxyLabel) {
		readers = append(readers,
			reader{cwlogs.MetricWAFFollowupProxyRead, prev, next, waf, func(m record.Metric) {
				if p, ok := part(m); ok {
					d.proxy = append(d.proxy, p)
				}
			}},
			reader{cwlogs.MetricWAFFollowupProxyDropped, prev, next, waf, func(m record.Metric) {
				if day, err := time.Parse(record.DateLayout, m.Date); err == nil && m.Value >= 1 {
					d.proxyNo = append(d.proxyNo, followSpan{day.Unix(), day.Unix() + 86400})
					note("踏み台の回線の印の付いた要求が上限を超え、残りを見ていない")(m)
				}
			}},
			reader{cwlogs.MetricWAFFollowupProxy, prev, next, waf, func(m record.Metric) {
				ks := strings.Split(m.Key, "|")
				if len(ks) != 3 || !canonicalIP(ks[0]) || ks[2] != cwlogs.FollowupProxyLogin && ks[2] != cwlogs.FollowupProxyReset || !countOK(m.Value) {
					return
				}
				if at, ok := keyMinute(ks[1], m.Date); ok {
					k := ks[2] + "|" + ks[0]
					d.proxied[k] = append(d.proxied[k], at.Unix())
				}
			}})
	}
	for _, x := range readers {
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
	// 時刻の順に通す (同じ秒は、利用者と送り元の順。読んだ順に依らない)
	sort.Slice(d.logins, func(i, j int) bool {
		a, b := d.logins[i], d.logins[j]
		if a.from != b.from {
			return a.from < b.from
		}
		if a.user != b.user {
			return a.user < b.user
		}
		if a.ip != b.ip {
			return a.ip < b.ip
		}
		if a.reset != b.reset {
			return b.reset
		}
		return a.source < b.source
	})
	byFrom := func(s []followSpan) {
		sort.Slice(s, func(i, j int) bool { return s[i].from < s[j].from })
	}
	for _, s := range d.parts {
		byFrom(s)
	}
	byFrom(d.waf)
	byFrom(d.proxy)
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
