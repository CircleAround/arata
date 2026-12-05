package cwlogs

import (
	"context"
	"math"
	"net/netip"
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
//   - 窓は UTC の 1 時間の箱 (A の時の行そのもの)。利用者ごと・時ごとに、異なる IP・送り元 (IPv4 の /24・IPv6 の /48)・広い送り元 (IPv4 の /16・IPv6 の /32) を数える
//   - 数えるのは A の利用者の行 (state の付いた要求を含む。by の要求は A が外している)。拒まれた要求も送り元に数える (1 節)
//   - 日の値に残すのは、その日のどれかの時の広い送り元が MultiSourceStoreMin (3) 以上の利用者だけ。数の多い順に multiStoreTop まで (超えた数は multi_source_dropped)。
//     利用者ごとに、広い送り元の最も多い時 (同じ数なら早い時) の値を残す
//   - 隣の時と合わせた 2 時間の数 (wide_2h) も残す (正時をまたぐ割れを見る。判定には使わない。2 節)
//   - 印 (critical の材料。4 節): state (その日に state の付いた要求)、new_id (その時の終わりから new_within の中の登録。読んだ行の中の signup の行だけ)、
//     R・N・D (user_inactive_access も同じソースを読むときだけ)
//   - 決定 (new_id は signup の行だけ。#210 のレビュー、開発リードの判断): user_last_seen の記録が無いだけの id は new_id にしない。
//     記録は導入の日から始まるので、導入から dormant_days の間は久しぶりに戻った正規の利用者も記録が無い (0098 の D の「分からない」と同じ考え)。
//     signup の行を読まないソースでは new_id を使わず、読んだ日ごとに multi_source_no_signup を出す (チェックが coverage.notes に出す)
//   - 分布 (multi_source_dist) は、その日の (利用者, 時) の数の p50・p99・p999・最大と、その数以上の時がある利用者の数 (ge3〜ge8)。閾値を実データで決め直す材料 (8 節)
const (
	MetricMultiWide       = "multi_source_wide"        // key = <kind>:<id>。その日の 1 時間の広い送り元の数の最大
	MetricMultiDetail     = "multi_source_detail"      // key = <kind>:<id>|<名前>。hour (その時の頭の UNIX 秒)・ips・narrow (/24・/48)・wide_2h
	MetricMultiIPs        = "multi_source_ips"         // key = <kind>:<id>|<IP>。その時の送り元ごとの最初の要求の時刻 (UNIX 秒。最初の時刻の順に multiIPsTop まで)
	MetricMultiIPRequests = "multi_source_ip_requests" // 同じ key の要求の数
	MetricMultiIPPassed   = "multi_source_ip_passed"   // #nosec G101 -- 日の値の名前で、秘密の値ではない。同じ key の通った要求の数
	MetricMultiMarks      = "multi_source_marks"       // key = <kind>:<id>|<印>。state (要求の数)・new_id (登録の時刻)・R・N・D (1)
	MetricMultiStates     = "multi_source_states"      // key = <kind>:<id>|<state>。その日の state ごとの要求の数
	MetricMultiDist       = "multi_source_dist"        // key = <単位>|<統計>。単位は ip・p24・wide4・wide6・wide、統計は p50・p99・p999・max・ge3〜ge8
	MetricMultiDropped    = "multi_source_dropped"     // key なし。multiStoreTop を超えて残さなかった利用者の数
	MetricMultiNoSignup   = "multi_source_no_signup"   // key なし。値 1。signup の行を読まないソースの、読んだ日 (new_id を使わない)
)

const (
	multiStoreTop = 500
	multiIPsTop   = 20
	maxMultiIPs   = 256 // 利用者・時ごとに数える IP の数の上限 (ログ由来の値で増やさない)
	multiGEFrom   = 3
	multiGETo     = 8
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
	hours  map[time.Time]map[string]map[netip.Addr]*multiIP // 時 → 利用者 → IP
	states map[string]map[string]map[string]float64         // 日 → 利用者 → state → 要求の数
	// ipUsers は日 → IP → 通った要求をした利用者 (state・by の付いた要求と、登録・auth だけの行は数えない)。ip_user_days の材料 (ADR 0099 の 7 節)
	ipUsers map[string]map[netip.Addr]map[string]bool
}

func newMultiInput() *multiInput {
	return &multiInput{hours: map[time.Time]map[string]map[netip.Addr]*multiIP{}, states: map[string]map[string]map[string]float64{},
		ipUsers: map[string]map[netip.Addr]map[string]bool{}}
}

func (m *multiInput) add(r activityRow) {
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
	h := r.t.Truncate(time.Hour)
	if m.hours[h] == nil {
		m.hours[h] = map[string]map[netip.Addr]*multiIP{}
	}
	ips := m.hours[h][r.user]
	if ips == nil {
		if len(m.hours[h]) >= maxActivityUsers {
			return
		}
		ips = map[netip.Addr]*multiIP{}
		m.hours[h][r.user] = ips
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

// multiBest は利用者 1 人の、その日の広い送り元の最も多い時。
type multiBest struct {
	hour time.Time
	n    int
}

// emitMulti は [from, to) の、部分の行のある日の user_multi_source の日の値を出す。
func (c *Collector) emitMulti(ctx context.Context, from, to time.Time, ms *multiInput, act map[string]*activityDay, in *signalInput, inactive bool,
	emit func(day, name, key string, v float64) error) error {
	newWithin := c.checks.UserMultiSource.NewWithinDuration()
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
		if c.prof.req == nil || len(c.prof.req.signupFields) == 0 {
			if err := emit(day, MetricMultiNoSignup, "", 1); err != nil {
				return err
			}
		}
		// 分布と、利用者ごとの最も多い時
		units := []string{"ip", "p24", "wide4", "wide6", "wide"}
		values := map[string][]int{}
		userMax := map[string]map[string]int{} // 単位 → 利用者 → 最大
		best := map[string]multiBest{}
		for h := d; h.Before(d.AddDate(0, 0, 1)); h = h.Add(time.Hour) {
			for user, ips := range ms.hours[h] {
				cnt := countMulti(ips)
				vals := map[string]int{"ip": cnt.ips, "p24": cnt.narrow, "wide4": cnt.wide4, "wide6": cnt.wide6, "wide": len(cnt.wide)}
				for _, u := range units {
					values[u] = append(values[u], vals[u])
					if userMax[u] == nil {
						userMax[u] = map[string]int{}
					}
					userMax[u][user] = max(userMax[u][user], vals[u])
				}
				if b, ok := best[user]; !ok || len(cnt.wide) > b.n || len(cnt.wide) == b.n && h.Before(b.hour) {
					best[user] = multiBest{hour: h, n: len(cnt.wide)}
				}
			}
		}
		if len(values["wide"]) > 0 {
			for _, u := range units {
				v := append([]int(nil), values[u]...)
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
					for _, m := range userMax[u] {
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
		for user, b := range best {
			if b.n >= config.MultiSourceStoreMin {
				users = append(users, user)
			}
		}
		sort.Slice(users, func(i, j int) bool {
			if best[users[i]].n != best[users[j]].n {
				return best[users[i]].n > best[users[j]].n
			}
			return users[i] < users[j]
		})
		if len(users) > multiStoreTop {
			if err := emit(day, MetricMultiDropped, "", float64(len(users)-multiStoreTop)); err != nil {
				return err
			}
			users = users[:multiStoreTop]
		}
		for _, user := range users {
			if err := c.emitMultiUser(day, d, user, best[user], ms, act[day], in, inactive, newWithin, emit); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *Collector) emitMultiUser(day string, d0 time.Time, user string, b multiBest, ms *multiInput, a *activityDay, in *signalInput, inactive bool, newWithin time.Duration,
	emit func(day, name, key string, v float64) error) error {
	ips := ms.hours[b.hour][user]
	cnt := countMulti(ips)
	wide2h := len(cnt.wide)
	for _, nb := range []time.Time{b.hour.Add(-time.Hour), b.hour.Add(time.Hour)} {
		u := map[netip.Prefix]bool{}
		for p := range cnt.wide {
			u[p] = true
		}
		for p := range countMulti(ms.hours[nb][user]).wide {
			u[p] = true
		}
		wide2h = max(wide2h, len(u))
	}
	for _, m := range []struct {
		name string
		key  string
		v    float64
	}{
		{MetricMultiWide, user, float64(b.n)},
		{MetricMultiDetail, user + "|hour", float64(b.hour.Unix())},
		{MetricMultiDetail, user + "|ips", float64(cnt.ips)},
		{MetricMultiDetail, user + "|narrow", float64(cnt.narrow)},
		{MetricMultiDetail, user + "|wide_2h", float64(wide2h)},
	} {
		if err := emit(day, m.name, m.key, m.v); err != nil {
			return err
		}
	}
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
	for _, a := range list {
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
	end := b.hour.Add(time.Hour)
	if t, ok := in.created[user]; ok && t.Before(end) && !t.Before(end.Add(-newWithin)) {
		if err := emit(day, MetricMultiMarks, user+"|new_id", float64(t.Unix())); err != nil {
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
