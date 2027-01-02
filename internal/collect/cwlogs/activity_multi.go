package cwlogs

import (
	"context"
	"math"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"time"

	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// user_multi_source (同じ利用者が 1 時間に多数の広い送り元から使われたこと。ADR 0099) の日の値。材料はクエリ A の (時, 送り元, 利用者) の行だけで、クエリを足さない。
//
// 決定 (ADR 0099 の実装):
//   - 窓は 60 分 (15 分の部品の時は 15 分の格子の上を滑る窓、1 時間の部品の時は正時の箱。emitMulti の決定と ADR 0101 の 2 節)。利用者ごと・窓ごとに、異なる IP・送り元 (IPv4 の /24・IPv6 の /48)・広い送り元 (IPv4 の /16・IPv6 の /32) を数える
//   - 数えるのは A の利用者の行 (state の付いた要求を含む。by の要求は A が外している)。拒まれた要求も送り元に数える (1 節)
//   - 日の値に残すのは、その日のどれかの時の広い送り元が MultiSourceStoreMin (3) 以上の利用者だけ。数の多い順に multiStoreTop まで (超えた数は multi_source_dropped)。
//     利用者ごとに、広い送り元の最も多い時の値を残す。比べる数は、チェックと同じ数え方で数え直した数 (MultiCounter。ADR 0104 の追記)。同じなら、まとめる前の数の多い時、早い時
//   - 隣の時と合わせた 2 時間の数 (wide_2h) も残す (正時をまたぐ割れを見る。判定には使わない。2 節)
//   - 印 (critical の材料。4 節): state (その日に state の付いた要求)、new_id (時の終わりから new_within の中の登録。読んだ行の中の signup の行だけ。印のうちこれだけが時に依るので、残す時でなく、
//     その日の当たる時のうち広い送り元の最も多い時の数と始まりを new_id_wide・new_id_hour に添える)、
//     R・N・D (user_inactive_access も同じソースを読むときだけ)、アカウントの変更 (after_reset に書いた email_change・password_change・link_change・account_update の通った要求の数。
//     N だけの critical を絞る材料。ADR 0099 の追記。その日の全部と、その日に入れる窓の中 (日をまたいだ後も)、critical_wide に届いた最初の窓の始まりから 24 時間の中。
//     広い送り元の届いた時の外・別の送り元でもよい)
//   - 決定 (new_id は signup の行だけ。#210 のレビュー、開発リードの判断): user_last_seen の記録が無いだけの id は new_id にしない。
//     記録は導入の日から始まるので、導入から dormant_days の間は久しぶりに戻った正規の利用者も記録が無い (0098 の D の「分からない」と同じ考え)。
//     signup の行を読まないソースでは new_id を使わず、読んだ日ごとに multi_source_no_signup を出す (チェックが coverage.notes に出す)
//   - 分布 (multi_source_dist) は、その日の (利用者, 時) の数の p50・p99・p999・最大と、その数以上の時がある利用者の数 (ge3〜ge8)。閾値を実データで決め直す材料 (8 節)
const (
	MetricMultiWide       = "multi_source_wide"        // key = <kind>:<id>。その日の 1 時間の広い送り元の数の最大
	MetricMultiDetail     = "multi_source_detail"      // key = <kind>:<id>|<名前>。hour (その時の頭の UNIX 秒)・ips・narrow (/24・/48)・wide_2h、new_id の印があれば new_id_wide・new_id_hour
	MetricMultiIPs        = "multi_source_ips"         // key = <kind>:<id>|<IP>。その時の送り元ごとの最初の要求の時刻 (UNIX 秒。最初の時刻の順に multiIPsTop まで)
	MetricMultiIPRequests = "multi_source_ip_requests" // 同じ key の要求の数
	MetricMultiIPPassed   = "multi_source_ip_passed"   // #nosec G101 -- 日の値の名前で、秘密の値ではない。同じ key の通った要求の数
	MetricMultiMarks      = "multi_source_marks"       // key = <kind>:<id>|<印>。state (要求の数)・new_id (登録の時刻)・R・N・D (1)・アカウントの変更の種類 (通った要求の数)
	MetricMultiStates     = "multi_source_states"      // key = <kind>:<id>|<state>。その日の state ごとの要求の数
	MetricMultiDist       = "multi_source_dist"        // key = <単位>|<統計>。単位は ip・p24・wide4・wide6・wide、統計は p50・p99・p999・max・ge3〜ge8
	MetricMultiDropped    = "multi_source_dropped"     // key なし。multiStoreTop を超えて残さなかった利用者の数
	MetricMultiNoSignup   = "multi_source_no_signup"   // key なし。値 1。signup の行を読まないソースの、読んだ日 (new_id を使わない)
)

const (
	multiStoreTop = 500
	// multiChangeSpan は、critical_wide に届いた窓の始まりから、アカウントの変更を重なりに数える長さ (ADR 0099 の追記 2026-12-23)
	multiChangeSpan = 24 * time.Hour
	multiIPsTop     = 20
	maxMultiIPs     = 256 // 利用者・時ごとに数える IP の数の上限 (ログ由来の値で増やさない)
	multiGEFrom     = 3
	multiGETo       = 8
)

// widePrefix は広い送り元 (IPv4 の /16・IPv6 の /32)。narrowPrefix は送り元 (IPv4 の /24・IPv6 の /48。principal_new_source と同じ)。
func widePrefix(a netip.Addr) netip.Prefix {
	if a.Is4() {
		p, _ := a.Prefix(16)
		return p
	}
	p, _ := a.Prefix(32)
	return p
}

func narrowPrefix(a netip.Addr) netip.Prefix {
	if a.Is4() {
		p, _ := a.Prefix(24)
		return p
	}
	p, _ := a.Prefix(48)
	return p
}

// multiCovered はこのソースで user_multi_source を数えるか (A の利用者の行は state を読む設定でだけある)。
func (c *Collector) multiCovered() bool {
	return c.prof.req != nil && c.prof.req.hasUserField("user_state") && c.checks.UserMultiSource.Covers(c.src.ID)
}

// activityMulti は、この収集で user_multi_source の日の値を出すか。
func (c *Collector) activityMulti() bool {
	return c.selected[record.KindHTTPUserActivity] && c.multiCovered()
}

type multiIP struct {
	first     time.Time
	n, passed float64
}

// multiInput は A の行を時と利用者で束ねたもの。
type multiInput struct {
	// slots は 15 分の箱の始まり → 利用者 → IP。行は最初の要求の分 (a_t) の箱に入る。1 時間の部品の行は時の中のどれかの箱に入るので、
	// 1 時間の部品の時は 4 つの箱をまとめて読む (hourIPs)
	slots  map[time.Time]map[string]map[netip.Addr]*multiIP
	states map[string]map[string]map[string]float64 // 日 → 利用者 → state → 要求の数
	// ipUsers は日 → IP → 通った要求をした利用者 (state・by の付いた要求と、登録・auth だけの行は数えない)。ip_user_days の材料 (ADR 0099 の 7 節)
	ipUsers map[string]map[netip.Addr]map[string]bool
	// changes は利用者 → 15 分の箱 → アカウントの変更の種類 → 通った要求の数 (ADR 0099 の追記)。利用者ごとの箱の数は読む日の長さで決まる
	changes map[string]map[time.Time]map[string]float64
}

func newMultiInput() *multiInput {
	return &multiInput{slots: map[time.Time]map[string]map[netip.Addr]*multiIP{}, states: map[string]map[string]map[string]float64{},
		ipUsers: map[string]map[netip.Addr]map[string]bool{}, changes: map[string]map[time.Time]map[string]float64{}}
}

// addChanges はアカウントの変更を数える。送り元の読めない行も数える (見落とさない向き)。
func (m *multiInput) addChanges(r activityRow) {
	if r.user == "" {
		return
	}
	for _, k := range config.AccountChangeKinds {
		v := r.after[k]
		if v <= 0 {
			continue
		}
		if m.changes[r.user] == nil {
			if len(m.changes) >= maxActivityUsers {
				return
			}
			m.changes[r.user] = map[time.Time]map[string]float64{}
		}
		h := r.t.Truncate(store.PartQuarter)
		if m.changes[r.user][h] == nil {
			m.changes[r.user][h] = map[string]float64{}
		}
		m.changes[r.user][h][k] = math.Min(m.changes[r.user][h][k]+v, maxRequestCount)
	}
}

// changesOn は利用者 user の、日 d とその日に入れる窓 wins の中、および critical_wide に届いた最初の窓の始まり crit から
// multiChangeSpan の中 (crit が零なら見ない) のアカウントの変更の数 (種類 → 数)。
//
// 決定 (ADR 0099 の追記 2026-12-23、24 時間の材料の作り方): 次の日の変更も、窓の日の値に足す。収集は毎回、前の日の値を作り直す
// (collectActivity の from) ので、次の日の run が前の日の値に次の日の変更を書き足せる。時刻は 15 分の箱で比べる。
// 次の日に multi の値の無い利用者 (1 つの送り元から変更だけ) も拾う。クエリも読む行も変えない
func (m *multiInput) changesOn(user string, d time.Time, wins []*multiWindow, crit time.Time) map[string]float64 {
	out := map[string]float64{}
	for h, kinds := range m.changes[user] {
		in := DayStart(h).Equal(d) || !crit.IsZero() && !h.Before(crit) && h.Before(crit.Add(multiChangeSpan))
		for _, w := range wins {
			in = in || slices.ContainsFunc(w.slots, h.Equal)
		}
		if !in {
			continue
		}
		for k, v := range kinds {
			out[k] = math.Min(out[k]+v, maxRequestCount)
		}
	}
	return out
}

func (m *multiInput) add(r activityRow) {
	m.addChanges(r)
	if r.user == "" || !r.ip.IsValid() {
		return
	}
	if r.seen && r.passed > 0 {
		day := r.t.Format(record.DateLayout)
		if m.ipUsers[day] == nil {
			m.ipUsers[day] = map[netip.Addr]map[string]bool{}
		}
		if m.ipUsers[day][r.ip] == nil {
			m.ipUsers[day][r.ip] = map[string]bool{}
		}
		m.ipUsers[day][r.ip][r.user] = true
	}
	h := r.t.Truncate(store.PartQuarter)
	if m.slots[h] == nil {
		m.slots[h] = map[string]map[netip.Addr]*multiIP{}
	}
	ips := m.slots[h][r.user]
	if ips == nil {
		if len(m.slots[h]) >= maxActivityUsers {
			return
		}
		ips = map[netip.Addr]*multiIP{}
		m.slots[h][r.user] = ips
	}
	v := ips[r.ip]
	if v == nil {
		if len(ips) >= maxMultiIPs {
			return
		}
		v = &multiIP{first: r.t}
		ips[r.ip] = v
	}
	if r.t.Before(v.first) {
		v.first = r.t
	}
	v.n, v.passed = math.Min(v.n+r.n, maxRequestCount), math.Min(v.passed+r.passed, maxRequestCount)
	if r.state != "" {
		day := r.t.Format(record.DateLayout)
		if m.states[day] == nil {
			m.states[day] = map[string]map[string]float64{}
		}
		if m.states[day][r.user] == nil {
			m.states[day][r.user] = map[string]float64{}
		}
		addFloatKey(m.states[day][r.user], r.state, r.n)
	}
}

// putIPUsers は日 d の IP ごとの利用者の数を ip_user_days に置き換える (ADR 0099 の 7 節。ストアがあるときだけ)。
// 持つのは IP と数だけ (利用者と IP の組は持たない)。
func (c *Collector) putIPUsers(ctx context.Context, d time.Time, ms *multiInput) error {
	if c.IPUsers == nil {
		return nil
	}
	day := d.Format(record.DateLayout)
	rows := make([]store.IPUserRow, 0, len(ms.ipUsers[day]))
	for ip, users := range ms.ipUsers[day] {
		rows = append(rows, store.IPUserRow{Date: day, Source: c.src.ID, IP: ip.String(), Users: len(users)})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].IP < rows[j].IP })
	keep := ""
	if c.IPUsersRetentionDays > 0 {
		keep = d.AddDate(0, 0, -c.IPUsersRetentionDays).Format(record.DateLayout)
	}
	return c.IPUsers.ReplaceIPUserDay(ctx, c.src.ID, day, rows, keep)
}

// multiCount は利用者 1 人・1 時間の数。
type multiCount struct {
	ips, narrow, wide4, wide6 int
	wide                      map[netip.Prefix]bool
}

func countMulti(ips map[netip.Addr]*multiIP) multiCount {
	out := multiCount{ips: len(ips), wide: map[netip.Prefix]bool{}}
	narrow := map[netip.Prefix]bool{}
	for a := range ips {
		narrow[narrowPrefix(a)] = true
		w := widePrefix(a)
		if !out.wide[w] {
			out.wide[w] = true
			if a.Is4() {
				out.wide4++
			} else {
				out.wide6++
			}
		}
	}
	out.narrow = len(narrow)
	return out
}

// multiWindow は数える 60 分の窓 (ADR 0101 の 2 節)。15 分の部品の時は始点が 0・15・30・45 分で、続く 4 つの箱 (1 時間の部品の時の箱は除く)。
// 1 時間の部品の時は正時に 1 つで、その時の 4 つの箱 (今までの 1 時間の箱と同じ)。
type multiWindow struct {
	start time.Time
	slots []time.Time
}

// multiGrid は読んだ部品の長さから作る窓の集まり。
type multiGrid struct {
	lens    map[time.Time]time.Duration // 時 → 部品の長さ (読んだ部品のある時だけ)
	windows map[time.Time]*multiWindow  // 始点 → 窓
	starts  []time.Time                 // 始点の順
	ms      *multiInput
	cache   map[multiKey]map[netip.Addr]*multiIP
}

type multiKey struct {
	start time.Time
	user  string
}

func newMultiGrid(spans []store.PartSpan, ms *multiInput) *multiGrid {
	g := &multiGrid{lens: map[time.Time]time.Duration{}, windows: map[time.Time]*multiWindow{}, ms: ms, cache: map[multiKey]map[netip.Addr]*multiIP{}}
	for _, sp := range spans {
		h := sp.Start.Truncate(time.Hour)
		if sp.Length == time.Hour || g.lens[h] == 0 {
			g.lens[h] = sp.Length
		}
	}
	for h, l := range g.lens {
		if l == time.Hour {
			g.add(&multiWindow{start: h, slots: []time.Time{h, h.Add(15 * time.Minute), h.Add(30 * time.Minute), h.Add(45 * time.Minute)}})
			continue
		}
		for q := h; q.Before(h.Add(time.Hour)); q = q.Add(store.PartQuarter) {
			w := &multiWindow{start: q}
			for s := q; s.Before(q.Add(time.Hour)); s = s.Add(store.PartQuarter) {
				if g.lens[s.Truncate(time.Hour)] != time.Hour {
					w.slots = append(w.slots, s)
				}
			}
			g.add(w)
		}
	}
	sort.Slice(g.starts, func(i, j int) bool { return g.starts[i].Before(g.starts[j]) })
	return g
}

func (g *multiGrid) add(w *multiWindow) {
	g.windows[w.start] = w
	g.starts = append(g.starts, w.start)
}

// prev は w の直前に切れ目なく続く窓 (無ければ nil)。
func (g *multiGrid) prev(w *multiWindow) *multiWindow {
	p := w.start.Add(-store.PartQuarter)
	if g.lens[p.Truncate(time.Hour)] == time.Hour {
		p = p.Truncate(time.Hour)
	}
	return g.windows[p]
}

// ips は窓 w の利用者 user の送り元 (箱の和。窓ごとに maxMultiIPs まで、最初の要求の早い順に残す)。
func (g *multiGrid) ips(w *multiWindow, user string) map[netip.Addr]*multiIP {
	k := multiKey{w.start, user}
	if v, ok := g.cache[k]; ok {
		return v
	}
	v := mergeMultiIPs(g.ms, w.slots, user)
	g.cache[k] = v
	return v
}

// mergeMultiIPs は箱 slots の利用者 user の送り元をまとめる (maxMultiIPs まで、最初の要求の早い順)。
func mergeMultiIPs(ms *multiInput, slots []time.Time, user string) map[netip.Addr]*multiIP {
	all := map[netip.Addr]*multiIP{}
	for _, s := range slots {
		for a, v := range ms.slots[s][user] {
			o := all[a]
			if o == nil {
				c := *v
				all[a] = &c
				continue
			}
			if v.first.Before(o.first) {
				o.first = v.first
			}
			o.n, o.passed = math.Min(o.n+v.n, maxRequestCount), math.Min(o.passed+v.passed, maxRequestCount)
		}
	}
	if len(all) <= maxMultiIPs {
		return all
	}
	list := make([]netip.Addr, 0, len(all))
	for a := range all {
		list = append(list, a)
	}
	sort.Slice(list, func(i, j int) bool {
		if !all[list[i]].first.Equal(all[list[j]].first) {
			return all[list[i]].first.Before(all[list[j]].first)
		}
		return list[i].Less(list[j])
	})
	out := make(map[netip.Addr]*multiIP, maxMultiIPs)
	for _, a := range list[:maxMultiIPs] {
		out[a] = all[a]
	}
	return out
}

// firstMultiIPs は日の値に残す IP (最初の要求の早い順に multiIPsTop まで)。
func firstMultiIPs(ips map[netip.Addr]*multiIP) []netip.Addr {
	list := make([]netip.Addr, 0, len(ips))
	for a := range ips {
		list = append(list, a)
	}
	sort.Slice(list, func(i, j int) bool {
		if !ips[list[i]].first.Equal(ips[list[j]].first) {
			return ips[list[i]].first.Before(ips[list[j]].first)
		}
		return list[i].Less(list[j])
	})
	if len(list) > multiIPsTop {
		list = list[:multiIPsTop]
	}
	return list
}

// users は窓 w に行のある利用者。
func (g *multiGrid) users(w *multiWindow) map[string]bool {
	out := map[string]bool{}
	for _, s := range w.slots {
		for u := range g.ms.slots[s] {
			out[u] = true
		}
	}
	return out
}

// hourIPs は時 h (正時) の利用者 user の送り元 (今までの 1 時間の箱。印の送り元の広い数に使う)。
func (m *multiInput) hourIPs(h time.Time, user string) map[netip.Addr]*multiIP {
	return mergeMultiIPs(m, []time.Time{h, h.Add(15 * time.Minute), h.Add(30 * time.Minute), h.Add(45 * time.Minute)}, user)
}

// owner は窓 w の利用者 user の値を入れる日 (ADR 0101 の 5 節・0103 の 5 節)。窓は始点の日に属する。ただし chainMin 以上の窓が
// 前の日から切れ目なく続いていれば、前の日 (1 日だけさかのぼる。1 日を超えて続く一続きは考えない)。
func (g *multiGrid) owner(w *multiWindow, user string, chainMin int) time.Time {
	d := DayStart(w.start)
	cur := w
	for {
		p := g.prev(cur)
		if p == nil || len(countMulti(g.ips(p, user)).wide) < chainMin {
			return d
		}
		if p.start.Before(d) {
			return d.AddDate(0, 0, -1)
		}
		cur = p
	}
}

// emitMulti は [from, to) の、部分の行のある日の user_multi_source の日の値を出す。
//
// 決定 (ADR 0101 の 2 節・5 節の実装):
//   - 窓は 15 分の格子の上の 60 分 (15 分の部品の時)、または正時の 1 時間 (1 時間の部品の時。今まで)。どちらの時かは部品の長さで決める (multiGrid)
//   - 窓の送り元の上限は窓ごとに maxMultiIPs (256)。箱ごとにも 256 まで読み、窓では最初の要求の早い順に 256 まで残す
//   - 窓は始点の日に属する。critical_wide (報告する最も低い数) 以上の窓が前の日から切れ目なく続く間は、前の日の値に入れる (次の日の値を作らない)
//   - 分布 (multi_source_dist) は始点の日の (利用者, 窓) の数。15 分の窓では 1 時間の箱より数が 4 倍になる
func (c *Collector) emitMulti(ctx context.Context, from, to time.Time, ms *multiInput, act map[string]*activityDay, in *signalInput, inactive bool,
	emit func(day, name, key string, v float64) error) error {
	newWithin := c.checks.UserMultiSource.NewWithinDuration()
	chainMin := min(c.checks.UserMultiSource.CriticalWide, c.checks.UserMultiSource.HighWide)
	chainMin = max(chainMin, config.MultiSourceStoreMin)
	lo := DayStart(from).Add(-time.Hour)
	spans, err := c.Parts.PartSpans(ctx, c.src.ID, ActivityPartsQuery, lo, DayStart(to).AddDate(0, 0, 1).Add(time.Hour))
	if err != nil {
		return err
	}
	spans = mergeWriteSpans(spans) // 口ごとに割れた行を足し戻す (ADR 0151)
	g := newMultiGrid(spans, ms)
	// 日ごとの、利用者の最も多い窓と分布
	units := []string{"ip", "p24", "wide4", "wide6", "wide"}
	values := map[time.Time]map[string][]int{}           // 始点の日 → 単位 → 数
	userMax := map[time.Time]map[string]map[string]int{} // 始点の日 → 単位 → 利用者 → 最大
	best := map[time.Time]map[string]MultiDay{}          // 入れる日 → 利用者 → 窓
	wins := map[time.Time]map[string][]*multiWindow{}    // 入れる日 → 利用者 → 残す数に届いた窓の全部 (ADR 0129 の 3 節)
	crit := map[time.Time]map[string]time.Time{}         // 入れる日 → 利用者 → critical_wide に届いた最初の窓の始まり (変更を 24 時間見る起点)
	for _, st := range g.starts {
		if st.Before(DayStart(from)) {
			continue
		}
		w := g.windows[st]
		sd := DayStart(st)
		for user := range g.users(w) {
			cnt := countMulti(g.ips(w, user))
			vals := map[string]int{"ip": cnt.ips, "p24": cnt.narrow, "wide4": cnt.wide4, "wide6": cnt.wide6, "wide": len(cnt.wide)}
			if values[sd] == nil {
				values[sd], userMax[sd] = map[string][]int{}, map[string]map[string]int{}
			}
			for _, u := range units {
				values[sd][u] = append(values[sd][u], vals[u])
				if userMax[sd][u] == nil {
					userMax[sd][u] = map[string]int{}
				}
				userMax[sd][u][user] = max(userMax[sd][u][user], vals[u])
			}
			n := len(cnt.wide)
			if n < config.MultiSourceStoreMin {
				continue
			}
			od := sd
			if n >= chainMin {
				od = g.owner(w, user, chainMin)
			}
			if best[od] == nil {
				best[od], wins[od] = map[string]MultiDay{}, map[string][]*multiWindow{}
			}
			wins[od][user] = append(wins[od][user], w)
			pick := MultiPick{Start: st, Wide: n}
			pick.N, _ = c.MultiCount.Count(firstMultiIPs(g.ips(w, user)), cnt.ips, n)
			if _, ok := crit[od][user]; !ok && pick.N >= c.checks.UserMultiSource.CriticalWide {
				if crit[od] == nil {
					crit[od] = map[string]time.Time{}
				}
				crit[od][user] = st
			}
			created, ok := in.created[user]
			best[od][user] = best[od][user].Add(pick, ok && MultiNewID(created, st, newWithin))
		}
	}
	writes, err := c.multiWriteParts(ctx, from, to, crit)
	if err != nil {
		return err
	}
	for d := DayStart(from); d.Before(to); d = d.AddDate(0, 0, 1) {
		_, hours, err := c.Parts.Parts(ctx, c.src.ID, ActivityPartsQuery, d, d.AddDate(0, 0, 1))
		if err != nil {
			return err
		}
		if hours == 0 {
			continue // 読んでいない日は値を出さない (0 と取り違えない)
		}
		day := d.Format(record.DateLayout)
		if err := c.putIPUsers(ctx, d, ms); err != nil {
			return err
		}
		if err := c.emitCollateralUsersRead(ctx, d, emit); err != nil {
			return err
		}
		if c.prof.req == nil || len(c.prof.req.signupFields) == 0 {
			if err := emit(day, MetricMultiNoSignup, "", 1); err != nil {
				return err
			}
		}
		if len(values[d]["wide"]) > 0 {
			for _, u := range units {
				v := append([]int(nil), values[d][u]...)
				sort.Ints(v)
				for _, p := range []struct {
					name string
					q    float64
				}{{"p50", 0.5}, {"p99", 0.99}, {"p999", 0.999}, {"max", 1}} {
					if err := emit(day, MetricMultiDist, u+"|"+p.name, float64(nearestRank(v, p.q))); err != nil {
						return err
					}
				}
				for k := multiGEFrom; k <= multiGETo; k++ {
					n := 0
					for _, m := range userMax[d][u] {
						if m >= k {
							n++
						}
					}
					if err := emit(day, MetricMultiDist, u+"|ge"+strconv.Itoa(k), float64(n)); err != nil {
						return err
					}
				}
			}
		}
		var users []string
		for user := range best[d] {
			users = append(users, user)
		}
		bd := best[d]
		sort.Slice(users, func(i, j int) bool {
			a, b := bd[users[i]].Best, bd[users[j]].Best
			if a.N != b.N {
				return a.N > b.N
			}
			if a.Wide != b.Wide {
				return a.Wide > b.Wide
			}
			return users[i] < users[j]
		})
		if len(users) > multiStoreTop {
			if err := emit(day, MetricMultiDropped, "", float64(len(users)-multiStoreTop)); err != nil {
				return err
			}
			users = users[:multiStoreTop]
		}
		if err := c.putMultiWindows(ctx, d, users, wins[d], g); err != nil {
			return err
		}
		for _, user := range users {
			if err := c.emitMultiUser(day, d, user, bd[user], wins[d][user], crit[d][user], g, ms, act[day], in, inactive, emit); err != nil {
				return err
			}
			if err := c.emitMultiWrites(d, user, crit[d][user], writes, emit); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *Collector) emitMultiUser(day string, d0 time.Time, user string, b MultiDay, wins []*multiWindow, crit time.Time, g *multiGrid, ms *multiInput, a *activityDay, in *signalInput, inactive bool,
	emit func(day, name, key string, v float64) error) error {
	ips := g.ips(g.windows[b.Best.Start], user)
	cnt := countMulti(ips)
	// wide_2h は窓の前の 1 時間と、後の 1 時間を合わせた 2 時間 (どちらも 8 つの箱。部品の長さを問わない)
	wide2h := len(cnt.wide)
	for _, lo := range []time.Time{b.Best.Start.Add(-time.Hour), b.Best.Start} {
		var slots []time.Time
		for s := lo; s.Before(lo.Add(2 * time.Hour)); s = s.Add(store.PartQuarter) {
			slots = append(slots, s)
		}
		wide2h = max(wide2h, len(countMulti(mergeMultiIPs(ms, slots, user)).wide))
	}
	hour := b.Best.Start
	for _, m := range []struct {
		name string
		key  string
		v    float64
	}{
		{MetricMultiWide, user, float64(b.Best.Wide)},
		{MetricMultiDetail, user + "|hour", float64(hour.Unix())},
		{MetricMultiDetail, user + "|ips", float64(cnt.ips)},
		{MetricMultiDetail, user + "|narrow", float64(cnt.narrow)},
		{MetricMultiDetail, user + "|wide_2h", float64(wide2h)},
	} {
		if err := emit(day, m.name, m.key, m.v); err != nil {
			return err
		}
	}
	for _, a := range firstMultiIPs(ips) {
		v, k := ips[a], user+"|"+a.String()
		for _, m := range []struct {
			name string
			v    float64
		}{{MetricMultiIPs, float64(v.first.Unix())}, {MetricMultiIPRequests, v.n}, {MetricMultiIPPassed, v.passed}} {
			if err := emit(day, m.name, k, m.v); err != nil {
				return err
			}
		}
	}
	// 印
	var stateN float64
	for _, s := range sortedKeys(ms.states[day][user]) {
		n := ms.states[day][user][s]
		stateN += n
		if err := emit(day, MetricMultiStates, user+"|"+s, n); err != nil {
			return err
		}
	}
	if stateN > 0 {
		if err := emit(day, MetricMultiMarks, user+"|state", stateN); err != nil {
			return err
		}
	}
	if b.NewID != nil {
		if err := emit(day, MetricMultiMarks, user+"|new_id", float64(in.created[user].Unix())); err != nil {
			return err
		}
		if err := emit(day, MetricMultiDetail, user+"|new_id_wide", float64(b.NewID.N)); err != nil {
			return err
		}
		if err := emit(day, MetricMultiDetail, user+"|new_id_hour", float64(b.NewID.Start.Unix())); err != nil {
			return err
		}
	}
	changes := ms.changesOn(user, d0, wins, crit)
	for _, k := range sortedKeys(changes) {
		if err := emit(day, MetricMultiMarks, user+"|"+k, changes[k]); err != nil {
			return err
		}
	}
	if inactive && a != nil {
		if prev, ok := a.users[user]; ok {
			if flags, _, _, ok := c.userSignals(user, prev, a.since, day, d0, in); ok {
				for _, f := range flags {
					if err := emit(day, MetricMultiMarks, user+"|"+f, 1); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

// nearestRank は昇順の v の q 分位 (最も近い順位。空なら 0)。
func nearestRank(v []int, q float64) int {
	if len(v) == 0 {
		return 0
	}
	i := int(math.Ceil(q*float64(len(v)))) - 1
	return v[min(max(i, 0), len(v)-1)]
}
