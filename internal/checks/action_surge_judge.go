package checks

import (
	"maps"
	"sort"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// action_surge の、1 つの操作の 1 日 D の答えを決める手順 (ADR 0170 の 3 節)。
//
// 決定 (ADR 0170):
//   - 窓は (T-w, T]。T は要求の時刻だけで、回の時刻は使わない。D の答えは、surgeStart(D) (D の 4〜7 日前の頭) から D の終わりまでの要求だけで決まる (どの回が計算しても同じ)
//   - 続きは、確かな人数が線に届いた時に始まる。線は、窓に掛かる日の線の高いほう。その日の要求だけで数えた人数が、その日の線に届いた時も始まる。
//     始まった時の線を、その Key の日の間は動かさない
//   - 続きの間の次の日は、前の Key の日の終わりまでにこの続きで数えた人を除き、残りの人だけで同じ判定をする。届けば、その日の Key の 2 件目
//   - 続きが終わるのは、前の Key の日の要求が窓から全部出て、かつ人数が、続きの線と今の日の線の低いほうを下回った時。
//     早く終えると、窓に残った前の日の人や、線だけが下がった日の同じ人で、次の件が出る
//   - どの判断も、その時刻までの要求しか見ない。後の要求が増えても、前に出た Key は消えず変わらない
const surgeLook = config.ActionSurgeLookDays

// surgeStart は、日 d の判定が続きを数え始める日: 4 日ごとの区切りの、1 つ前の始まり (4〜7 日前)。
//
// 決定 (ADR 0170): 「いつも 7 日前から」にはしない。始まりが 1 日ずつずれると、2 日に 1 度届く続きの Key が、どの D にも当たらず、8 日目から出なくなる。
// 区切りの中の日は同じ始まりを使うので、続きの Key の並びが保たれる。
func surgeStart(d time.Time) time.Time {
	const block = (surgeLook + 1) / 2
	n := int(d.Unix() / 86400)
	return d.AddDate(0, 0, -n%block-block)
}

// surgeHit は、D の Key の中身。
type surgeHit struct {
	crossed      []int64         // 人数が線に届いた時刻 (早い順。同じ日に下回ってまた届いた分も足す)
	line         int             // 続きの線 (この人数で届く)
	began        string          // 続きの始まった日
	before       map[string]bool // 前の Key の日までに、この続きで数えた人 (人数から除いた)
	peak         int             // D の中の最大の人数 (前に数えた人を除く)
	peakAt       int64           // その窓の終わり
	possible     int             // その時の、在りうる人数
	users        []string        // その窓の人 (確かに在る最初の時刻の早い順)
	repeat       int             // そのうち、窓の始まりからその日の終わりまでに、確かに 2 回以上した人
	start        int64           // その窓の中の、確かな最初の時刻
	continuation bool            // 前の日からの続きの 2 件目か
}

// surgeCount は、窓の中の人数 (全員と、今の日の要求だけで数えた人)。
type surgeCount struct {
	total, today      map[string]int // 利用者 → 窓に掛かる幅の数
	people            int            // 全員
	fresh, freshToday int            // 除く人 (basis) に居ない人
}

func newSurgeCount() *surgeCount {
	return &surgeCount{total: map[string]int{}, today: map[string]int{}}
}

func (c *surgeCount) move(user string, d int, today, old bool) {
	step := func(m map[string]int) int {
		was := m[user] > 0
		if m[user] += d; m[user] <= 0 {
			delete(m, user)
		}
		switch now := m[user] > 0; {
		case now && !was:
			return 1
		case was && !now:
			return -1
		}
		return 0
	}
	n := step(c.total)
	c.people += n
	if !old {
		c.fresh += n
	}
	if today {
		if n := step(c.today); !old {
			c.freshToday += n
		}
	}
}

// rebase は、除く人 basis が変わった時に数え直す。
func (c *surgeCount) rebase(basis map[string]bool) {
	count := func(m map[string]int) (n int) {
		for u := range m {
			if !basis[u] {
				n++
			}
		}
		return n
	}
	c.fresh, c.freshToday = count(c.total), count(c.today)
}

// surgeEdge は、幅が窓に入る・出る時刻。
type surgeEdge struct {
	at, from int64
	user     string
	d        int
	sure     bool
}

// judgeSurge は、日 day の Key の中身 (無ければ nil) と、在りうる人数だけが線に届いたか (Key の無い日だけ)。line は日ごとの線。
func judgeSurge(cells []cwlogs.SurgeCell, window time.Duration, day string, line func(day string) int) (*surgeHit, bool) {
	d0, err := time.Parse(record.DateLayout, day)
	w := window.Milliseconds()
	if err != nil || w <= 0 {
		return nil, false
	}
	const dayMS = int64(24 * time.Hour / time.Millisecond)
	from, target := surgeStart(d0).UnixMilli(), d0.UnixMilli()
	to := target + dayMS
	var edges []surgeEdge
	put := func(user string, enter, leave, a int64, sure bool) {
		if a >= from && enter < to && enter < leave {
			edges = append(edges, surgeEdge{enter, a, user, 1, sure}, surgeEdge{leave, a, user, -1, sure})
		}
	}
	for _, c := range cells {
		for _, s := range c.Sure {
			put(c.User, s.To, s.From+w, s.From, true)
		}
		put(c.User, c.Possible.From, c.Possible.To+w, c.Possible.From, false)
	}
	if len(edges) == 0 {
		return nil, false
	}
	for d := from; d < to; d += dayMS {
		edges = append(edges, surgeEdge{at: d}) // 日の境 (d = 0 の空の出入り)
	}
	sort.Slice(edges, func(i, j int) bool { return edges[i].at < edges[j].at })

	lines := map[int64]int{}
	lineOf := func(d int64) int {
		if _, ok := lines[d]; !ok {
			lines[d] = line(time.UnixMilli(d).UTC().Format(record.DateLayout))
		}
		return lines[d]
	}
	sure, maybe := newSurgeCount(), newSurgeCount()
	var (
		basis   map[string]bool // 人数から除く人 (前の Key の日までに、この続きで数えた人)
		seen    map[string]bool // この続きで数えた人
		began   int64
		keyDay  = int64(-1) // 続きの、いちばん新しい Key の日 (-1 は続きの外)
		keyLine int
		cur     = from
		hit     *surgeHit
		unknown bool
	)
	// ended は、時刻 at の人数で続きが終わるか。
	ended := func(at int64) bool {
		return keyDay >= 0 && at >= keyDay+dayMS+w-1 && sure.people < min(keyLine, lineOf(cur))
	}
	finish := func() {
		keyDay, basis, seen = -1, nil, nil
		sure.rebase(nil)
		maybe.rebase(nil)
	}
	for i := 0; i < len(edges); {
		at := edges[i].at
		if at >= to {
			break
		}
		if ended(at - 1) { // 1 つ前の出入りの後、at の前に終わっていたか
			finish()
		}
		if d := at - (at-from)%dayMS; d != cur {
			if keyDay == cur { // Key の日が終わった。ここまでに数えた人を、次の日から除く
				basis = maps.Clone(seen)
			}
			cur = d
			sure.today, maybe.today = map[string]int{}, map[string]int{}
			sure.rebase(basis)
			maybe.rebase(basis)
		}
		wasFresh := sure.fresh
		var entered []string
		for ; i < len(edges) && edges[i].at == at; i++ {
			e := edges[i]
			if e.d == 0 {
				continue
			}
			c := maybe
			if e.sure {
				c = sure
				if e.d > 0 {
					entered = append(entered, e.user)
				}
			}
			c.move(e.user, e.d, e.from >= cur, basis[e.user])
		}
		if ended(at) {
			finish()
			wasFresh = sure.fresh
		}
		if keyDay >= 0 {
			for _, u := range entered {
				if sure.total[u] > 0 {
					seen[u] = true
				}
			}
		}
		// 窓に掛かる日のうち、前の Key の日より後の物
		need := lineOf(cur)
		for d := cur - dayMS; d >= from && d > keyDay && d+dayMS > at-w+1; d -= dayMS {
			need = max(need, lineOf(d))
		}
		if keyDay < cur {
			reached := 0
			switch {
			case sure.fresh >= need:
				reached = need
			case sure.freshToday >= lineOf(cur):
				reached = lineOf(cur)
			}
			if reached > 0 {
				second := keyDay >= 0
				if !second {
					began, seen = cur, map[string]bool{}
					for u := range sure.total {
						seen[u] = true
					}
				}
				keyDay, keyLine = cur, reached
				if cur == target {
					hit = &surgeHit{line: reached, began: time.UnixMilli(began).UTC().Format(record.DateLayout), before: maps.Clone(basis), continuation: second}
					wasFresh = 0
				}
			} else if cur == target && (maybe.fresh >= need || maybe.freshToday >= lineOf(cur)) {
				unknown = true
			}
		}
		if hit != nil {
			if sure.fresh >= keyLine && wasFresh < keyLine {
				hit.crossed = append(hit.crossed, at)
			}
			if sure.fresh > hit.peak {
				hit.peak, hit.peakAt = sure.fresh, at
			}
		}
	}
	if hit == nil {
		return nil, unknown
	}
	hit.fill(cells, w, from, to)
	return hit, false
}

// fill は、いちばん多い窓の人・くり返した人・在りうる人数を入れる。
func (h *surgeHit) fill(cells []cwlogs.SurgeCell, w, from, to int64) {
	lo, hi := max(h.peakAt-w+1, from), h.peakAt
	first, times, maybe := map[string]int64{}, map[string]float64{}, map[string]bool{}
	for _, c := range cells {
		if h.before[c.User] {
			continue
		}
		p := c.Possible
		if p.From >= from && p.From <= hi && p.To > hi-w {
			maybe[c.User] = true
		}
		n := 0.0
		for _, s := range c.Sure {
			if s.From < lo || s.To >= to {
				continue
			}
			n++
			if t, ok := first[c.User]; s.To <= hi && (!ok || s.To < t) {
				first[c.User] = s.To
			}
		}
		if len(c.Sure) == 2 && c.Sure[1].From <= c.Sure[0].To {
			n = min(n, 1) // 2 つの幅が重なれば、同じ 1 件かもしれない
		}
		if n > 0 && p.From >= lo && p.To < to {
			n = max(n, c.N)
		}
		times[c.User] += n
	}
	h.users = h.users[:0]
	for u := range first {
		h.users = append(h.users, u)
		if times[u] >= 2 {
			h.repeat++
		}
	}
	sort.Slice(h.users, func(i, j int) bool {
		a, b := h.users[i], h.users[j]
		return first[a] < first[b] || first[a] == first[b] && a < b
	})
	h.possible = max(len(maybe), h.peak)
	if len(h.users) > 0 {
		h.start = first[h.users[0]]
	}
}

// surgeBand は平常帯。
type surgeBand struct {
	days int     // 読んだ日数
	max  float64 // 線を超えた日を外した最大 (半分以上が超えた日なら全部の最大)
	over int     // 外した日数
}

// usable は、平常帯を使えるだけの日数を読んだか。
func (b surgeBand) usable(c config.ActionSurge) bool { return b.days >= c.MinBaselineDays }

// bandOf は、日 date の前の baseline_days の平常帯。peaks は読んだ日ごとの最大の人数 (読んだ日は 0 も持つ)。
//
// 決定 (ADR 0170): min_baseline_days に届くまでは平常帯を使わず、min_users だけで線を決める。
// 「半分以上の日が線を超えていれば新しいふだん」も、届いてから使う (始めの 1 日が多いだけで、それをふだんにしない)。
func bandOf(c config.ActionSurge, row config.ActionSurgeLine, peaks map[string]float64, date string) surgeBand {
	n := c.BaselineDays
	marks := map[string]bool{}
	at := func(d string) surgeBand {
		var b surgeBand
		all := 0.0
		for _, bd := range baseDates(d, n) {
			v, read := peaks[bd]
			if !read {
				continue
			}
			b.days++
			all = max(all, v)
			if marks[bd] {
				b.over++
			} else {
				b.max = max(b.max, v)
			}
		}
		if b.usable(c) && b.over*2 >= b.days {
			b.max = all
		}
		return b
	}
	for i := 2 * n; i >= 1; i-- {
		d := addDays(date, -i)
		if v, read := peaks[d]; read && v >= float64(surgeLine(c, row, at(d))) {
			marks[d] = true
		}
	}
	return at(date)
}

// surgeLine は、平常帯 b の日の線 (この人数で届く): min_users 以上で、平常帯の factor 倍より多い、最小の人数。
func surgeLine(c config.ActionSurge, row config.ActionSurgeLine, b surgeBand) int {
	if !b.usable(c) {
		return row.MinUsers
	}
	return max(row.MinUsers, int(min(row.Factor*b.max, 1e9))+1)
}
