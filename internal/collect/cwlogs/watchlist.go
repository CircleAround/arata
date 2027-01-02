package cwlogs

import (
	"context"
	"math"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
	"github.com/CircleAround/arata/internal/watchlist"
)

// 見張りの一覧 (watchlist。ADR 0166 の 3 節) の材料。クエリ A の部品の行 (もうストアにある物) から、対象の分だけを日の値にする。
//
// 決定:
//   - A の文・本数・読む範囲を変えない。対象の番号もクエリに書かない (A の並べ替えで先に残す印にもしない)。A を読む理由にもしない (activitySelected に足さない)
//   - 日の値は、読んだ部品から前の日の頭まで作り直す (emitActivity と同じ範囲)。後から足した行も、その範囲はログを読み直さずに作れる
//   - 行のどこまで作ったかを MetricWatchlistBuilt に残す。足したばかりの行の、それより前の日は「見えていない」と言える
//   - 通った要求だけを数える (2xx・3xx。断りの転送 rejected_paths は除く)
//   - 1 つの要求は 1 つの語だけに数える。any_of の順で最初に当たった語。write は、ほかの語に当たらなかった書き込みだけ
//   - どの値も利用者か送り元に結びつくので、期限のある表 (record.IsUserIPMetric) に置く。読んだ印も同じ表に置く (原本から作り直した時に、印だけが戻らない)
const (
	MetricWatchlistOp    = "watchlist_op"    // key = WatchOp.Key。通った要求の数
	MetricWatchlistLogin = "watchlist_login" // key = WatchLogin.Key。ログインの成功。値はその行の最後の秒 (UNIX 秒)
	MetricWatchlistBuilt = "watchlist_built" // key = 行の名札 (watchlist.Row.MaterialKey)。その日の、材料を作った部品の長さの和 (分)
	MetricWatchlistParts = "watchlist_parts" // key = <部品の始まりの UNIX 秒>。値は部品の長さ (分)
	MetricWatchlistGap   = "watchlist_gap"   // key = <部品の始まりの UNIX 秒>|<理由>。見えていない物のある部品。値は部品の長さ (分)

	// 見えていない理由。
	WatchGapTruncated   = "truncated"    // 行の上限で切れた
	WatchGapNoEndpoints = "no_endpoints" // 口を読む前の旧い部品
	WatchGapNoAnonymous = "no_anonymous" // 番号の無い書き込みを読む前の旧い部品

	// maxWatchOps は 1 回に残す (行, 主体, 操作, 時刻) の組の上限。超えた部品は「切れた」と読む。
	maxWatchOps = 50000
	watchNobody = "-" // 番号の無い要求・読めない送り元
)

// WatchPlan は、このソースで作る材料 (engine が、一覧と設定から渡す)。
type WatchPlan struct {
	Rows []watchlist.Row
	// Endpoints は口の列を、Anonymous は番号の無い書き込みを、このソースの A が読むか。
	Endpoints, Anonymous bool
	// Mark は語がログインの印か。
	Mark func(word string) bool
	// EndpointOf は、口 endpoint が当たる、words の最初の名前付きの口 (無ければ空)。
	EndpointOf func(words []string, endpoint string) string
}

// WatchOp は MetricWatchlistOp の key。時刻は UNIX 秒で、どちらも部品の中。
type WatchOp struct {
	Row, User, IP, Operation string
	First, Last              int64
}

// Key は日の値の key。
func (o WatchOp) Key() string {
	return strings.Join([]string{o.Row, o.User, o.IP, o.Operation, strconv.FormatInt(o.First, 10), strconv.FormatInt(o.Last, 10)}, "|")
}

// WatchLogin は MetricWatchlistLogin の key。
type WatchLogin struct {
	Row, User, IP string
	First         int64
}

// Key は日の値の key。
func (l WatchLogin) Key() string {
	return strings.Join([]string{l.Row, l.User, l.IP, strconv.FormatInt(l.First, 10)}, "|")
}

func watchSubject(user, ip string) bool {
	if user != watchNobody {
		k, id, ok := strings.Cut(user, ":")
		if !ok || !ValidUserKind(k) || !ValidUserID(id) {
			return false
		}
	}
	if ip == watchNobody {
		return true
	}
	a, err := netip.ParseAddr(ip)
	return err == nil && a.Zone() == "" && a.String() == ip
}

func watchSecond(s string) (int64, bool) {
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil && n > 0 && strconv.FormatInt(n, 10) == s
}

// ParseWatchOp は key を読む (ストアの値も、ログ由来の値として確かめ直す)。
func ParseWatchOp(key string) (WatchOp, bool) {
	ks := strings.Split(key, "|")
	if len(ks) != 6 || ks[0] == "" || ks[3] == "" || !watchSubject(ks[1], ks[2]) {
		return WatchOp{}, false
	}
	f, ok1 := watchSecond(ks[4])
	l, ok2 := watchSecond(ks[5])
	return WatchOp{ks[0], ks[1], ks[2], ks[3], f, l}, ok1 && ok2 && l >= f
}

// ParseWatchLogin は key を読む。
func ParseWatchLogin(key string) (WatchLogin, bool) {
	ks := strings.Split(key, "|")
	if len(ks) != 4 || ks[0] == "" || ks[1] == watchNobody || ks[2] == watchNobody || !watchSubject(ks[1], ks[2]) {
		return WatchLogin{}, false
	}
	f, ok := watchSecond(ks[3])
	return WatchLogin{ks[0], ks[1], ks[2], f}, ok
}

type watchGap struct {
	start  time.Time
	reason string
}

type watchOps struct {
	parts  map[time.Time]time.Duration
	gaps   map[watchGap]time.Duration
	ops    map[WatchOp]float64
	logins map[WatchLogin]int64 // → 最後の秒
}

// watchOne は、書いた語ごとの、通った要求の数。1 つの要求は 1 つの語だけに数える。
func (p *WatchPlan) watchOne(words []string, raw map[string]string, r activityRow) map[string]float64 {
	passed := directPassed(raw, r.n)
	ep := raw[activityWriteKey]
	if !ValidWriteEndpoint(ep) {
		ep = ""
	}
	// left はまだどの語にも数えていない書き込み。口の列の無い行では、書き込みの数の列から読む
	left := passed
	if ep == "" {
		left = math.Min(math.Max(0, math.Floor(num(raw[activityWrites]))), passed)
	}
	out := map[string]float64{}
	for _, w := range words {
		n := 0.0
		switch {
		case w == watchlist.OperationWrite || p.Mark(w):
			continue
		case containsStr(config.AfterResetKinds, w):
			// 書き込みでないメソッドの口も書けるので、残りの書き込みの数では抑えない
			if v := math.Floor(num(raw[AfterCol(w)])); v >= 1 {
				n = math.Min(v, passed)
			}
			if ep != "" {
				n = math.Min(n, left)
			}
		case ep != "" && p.EndpointOf != nil && p.EndpointOf([]string{w}, ep) == w:
			n = left
		}
		if n >= 1 {
			out[w] = n
			left = math.Max(0, left-n)
		}
	}
	if left >= 1 && containsStr(words, watchlist.OperationWrite) {
		out[watchlist.OperationWrite] = left
	}
	return out
}

// directPassed は行 raw の n 件のうち通った数。
func directPassed(raw map[string]string, n float64) float64 {
	return readDirectCounts(raw, n)[0]
}

// watchSeconds は行の最初と最後の秒。最後の時刻の列の無い、2 件以上の行の最後は、部品の終わりまで (どこかに在る)。
func watchSeconds(raw map[string]string, r activityRow, p store.PartSpan) (first, last int64) {
	first, last = rowSeconds(r)
	lo, hi := p.Start.Unix(), p.Start.Add(p.Length).Unix()-1
	if !r.timed && r.n > 1 {
		last = hi
	}
	first = max(lo, min(first, hi))
	return first, max(first, min(last, hi))
}

// readWatch は、始まりが [first, to) の部品 spans (番号の無い行を外す前) から、対象の行を読む。
func readWatch(plan *WatchPlan, first, to time.Time, spans []store.PartSpan) *watchOps {
	in := &watchOps{parts: map[time.Time]time.Duration{}, gaps: map[watchGap]time.Duration{}, ops: map[WatchOp]float64{}, logins: map[WatchLogin]int64{}}
	type target struct {
		row   watchlist.Row
		key   string
		marks bool
	}
	byUser, byIP := map[string][]target{}, map[netip.Addr][]target{}
	for _, r := range plan.Rows {
		t := target{row: r, key: r.MaterialKey()}
		for _, w := range r.Operations {
			t.marks = t.marks || plan.Mark(w)
		}
		if u := r.User(); u != "" {
			byUser[u] = append(byUser[u], t)
		} else if ip := r.IP(); ip.IsValid() {
			byIP[ip] = append(byIP[ip], t)
		}
	}
	for _, p := range spans {
		start := p.Start.UTC()
		if start.Before(first) || !start.Before(to) || p.Length <= 0 {
			continue
		}
		in.parts[start] = p.Length
		gap := func(reason string) { in.gaps[watchGap{start, reason}] = p.Length }
		stamped, anon := false, false
		for _, raw := range p.Rows {
			stamped, anon = stamped || raw[activityWriteRead] == "1", anon || raw[activityIPRead] == "1"
			if raw[activityTrunc] == "1" {
				gap(WatchGapTruncated)
			}
		}
		if plan.Endpoints && !stamped {
			gap(WatchGapNoEndpoints)
		}
		if plan.Anonymous && !anon {
			gap(WatchGapNoAnonymous)
		}
		day := DayStart(start)
		for _, raw := range p.Rows {
			r, ok := readActivityRow(raw)
			if !ok {
				continue
			}
			ip := watchNobody
			if r.ip.IsValid() {
				ip = r.ip.String()
			}
			f, l := watchSeconds(raw, r, p)
			add := func(t target, user string) {
				if !t.row.From.Before(day.AddDate(0, 0, 1)) || !t.row.Expires.After(day) {
					return // 期間に掛からない日の材料は作らない
				}
				for w, n := range plan.watchOne(t.row.Operations, raw, r) {
					k := WatchOp{t.key, user, ip, w, f, l}
					if _, ok := in.ops[k]; !ok && len(in.ops) >= maxWatchOps {
						gap(WatchGapTruncated)
						continue
					}
					in.ops[k] = math.Min(in.ops[k]+n, maxRequestCount)
				}
			}
			login := func(t target) {
				if !t.marks || !t.row.From.Before(day.AddDate(0, 0, 1)) || !t.row.Expires.After(day) {
					return
				}
				k := WatchLogin{t.key, r.auth, ip, f}
				if _, ok := in.logins[k]; !ok && len(in.logins) >= maxWatchOps {
					gap(WatchGapTruncated)
					return
				}
				in.logins[k] = max(in.logins[k], l)
			}
			user := r.user
			if user == "" {
				user = watchNobody
			}
			if r.user != "" {
				for _, t := range byUser[r.user] {
					add(t, user)
				}
			}
			authed := r.auth != "" && r.authVia != "reset" && r.ip.IsValid()
			if authed {
				for _, t := range byUser[r.auth] {
					login(t)
				}
			}
			if r.ip.IsValid() {
				for _, t := range byIP[r.ip] {
					// 番号の在るはずの行の番号が読めない時は、番号なしと取り違えない
					if r.user != "" || raw["user_id"] == "" && raw["a_id"] == "" {
						add(t, user)
					}
					if authed {
						login(t)
					}
				}
			}
		}
	}
	return in
}

// emitWatchlist は [from, to) の A の部品 spans (番号の無い行を外す前) から、見張りの一覧の日の値を出す。
func (c *Collector) emitWatchlist(ctx context.Context, from, to time.Time, spans []store.PartSpan, sink collect.RecordSink) error {
	if c.Watch == nil || len(c.Watch.Rows) == 0 {
		return nil
	}
	first := DayStart(from)
	in := readWatch(c.Watch, first, to, spans)
	type value struct {
		name, key string
		v         float64
	}
	days := map[string][]value{}
	minutes := map[time.Time]float64{}
	add := func(at time.Time, name, key string, v float64) {
		d := at.UTC().Format(record.DateLayout)
		days[d] = append(days[d], value{name, key, v})
	}
	sec := func(t time.Time) string { return strconv.FormatInt(t.Unix(), 10) }
	for at, l := range in.parts {
		minutes[DayStart(at)] += l.Minutes()
		add(at, MetricWatchlistParts, sec(at), l.Minutes())
	}
	for g, l := range in.gaps {
		add(g.start, MetricWatchlistGap, sec(g.start)+"|"+g.reason, l.Minutes())
	}
	for d, m := range minutes {
		for _, r := range c.Watch.Rows {
			if r.From.Before(d.AddDate(0, 0, 1)) && r.Expires.After(d) {
				add(d, MetricWatchlistBuilt, r.MaterialKey(), m)
			}
		}
	}
	for o, n := range in.ops {
		add(time.Unix(o.First, 0), MetricWatchlistOp, o.Key(), n)
	}
	for l, last := range in.logins {
		add(time.Unix(l.First, 0), MetricWatchlistLogin, l.Key(), float64(last))
	}
	for _, d := range sortedDays(days) {
		vs := days[d]
		sort.Slice(vs, func(i, j int) bool {
			if vs[i].name != vs[j].name {
				return vs[i].name < vs[j].name
			}
			return vs[i].key < vs[j].key
		})
		for _, v := range vs {
			if err := sink.Emit(ctx, record.Metric{Date: d, Source: c.src.ID, From: record.KindHTTPUserActivity, Metric: v.name, Key: v.key, Value: v.v}); err != nil {
				return err
			}
		}
	}
	return nil
}
