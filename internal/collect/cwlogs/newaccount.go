package cwlogs

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// new_account_activity (登録したての利用者の、早すぎる動き。ADR 0174) の日の値。材料はクエリ A の部品の行だけで、A の文・本数・読む範囲は変えない。
//
// 決定 (ADR 0174):
//   - 値は**登録の日**に置く。登録から within の中の操作は次の日にかかるので、読んだ日の前の日の値も作り直す (collectActivity の決まりのまま)。
//     作り直す範囲の後ろに手元の部品が在れば、within の分だけ先まで読む (過ぎた日を後で読み直した時に、数が減らない)
//   - 回数は、確かな数 (下限) と在りうる数 (上限)。残すのは、どちらかが min_count に届いた人だけ。ほかの人の操作は残さない
//   - 上限 (newAccountStoreTop) は、行の名前の間で等しく分ける。確かに届いた人を先に、届いた時刻の早い順に残す
const (
	// MetricNewAccountHit は key = <名前>|<線の要約>|<利用者>|<欄>。時刻は UNIX ミリ秒。欄は
	// from=<登録の送り元> (値は登録の時刻。送り元が読めなければ from=)・n (確かな数)・max (在りうる数)・reached (確かな数が線に届いた時刻。0 は届いていない)。
	// 線を下げる行 (cluster_min_count。ADR 0175) だけ、low (確かな数が下げた線に届いた時刻。0 は届いていない)・group (登録の集まりが成り立った時刻。0 は集まりでない)・
	// group_n (集まりの登録の人数) も出す。
	// 日の値は同じ key を上書きするだけで、消えない。後の部品で変わる値を key に入れると、古い値が残って 2 人に見える。
	MetricNewAccountHit = "new_account_hit"
	// MetricNewAccountRead は key = <部品の始まり>|<長さ>。口を読んだ部品の印。値は、行の上限で切れた部品が 1、ほかは 0。
	MetricNewAccountRead = "new_account_read"
	// MetricNewAccountCut は key = <名前>|<線の要約>|<届いた日>。確かに届いたのに、上限を超えて残さなかった数 (0 も出す)。届いた日が空の key は、確かには言えない人の分。
	MetricNewAccountCut = "new_account_cut"
	// MetricNewAccountRows は key = <名前>|<線の要約>。その日をこの線で数えた印で、値は確かに届いた人の数 (0 も出す)。
	MetricNewAccountRows = "new_account_rows"

	// newAccountStoreTop は、1 つのソースの 1 日 (登録の日) に残す数。
	newAccountStoreTop = 5000
)

// NewAccountHit は、登録したての 1 人の、1 つの操作。
type NewAccountHit struct {
	IP      string // 登録の送り元 (読めなければ空)
	Signup  int64  // UNIX ミリ秒
	Reached int64  // 確かな数が min_count に届いた時刻 (0 は届いていない)
	N, Max  float64
	// 登録の集まり (ADR 0175)。線を下げない行では、どれも 0。
	Low    int64 // 確かな数が下げた線 (cluster_min_count) に届いた時刻
	Group  int64 // 集まりが成り立った時刻 (本人の登録より前にはならない)
	GroupN int   // 集まりの窓の中で登録した異なる利用者の数 (本人を入れる)
}

// Effective は、下げた線も使う時に、線に届いた時刻 (0 は届いていない) と、下げた線のほうで届いたか。
// 下げた線では、集まりが成り立った時刻と、下げた線に届いた時刻の遅いほう。どちらもその時刻までの記録だけで決まるので、後の記録が増えても早くならない。
func (h NewAccountHit) Effective() (at int64, cluster bool) {
	if h.Low > 0 && h.Group > 0 {
		if at := max(h.Low, h.Group); h.Reached == 0 || at < h.Reached {
			return at, true
		}
	}
	return h.Reached, false
}

// NewAccountSource は、登録の集まりを見る単位 (IPv4 は 1 つの番地、IPv6 は /64)。
// IPv6 は 1 つの回線に /64 が丸ごと配られるのがふつうで、番地では、変えるだけで避けられる。
func NewAccountSource(ip string) (netip.Prefix, bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, false
	}
	a = a.Unmap()
	p, err := a.Prefix(min(a.BitLen(), 64))
	return p, err == nil
}

// NewAccountKey は、1 つの日の NewAccountHit を引く鍵。
type NewAccountKey struct{ Name, Sig, User string }

// newAccountFields は、h の MetricNewAccountHit の key と値。
func newAccountFields(k NewAccountKey, h NewAccountHit, cluster bool) map[string]float64 {
	at := strings.Join([]string{k.Name, k.Sig, k.User}, "|") + "|"
	out := map[string]float64{at + "from=" + h.IP: float64(h.Signup), at + "n": h.N, at + "max": h.Max, at + "reached": float64(h.Reached)}
	if cluster {
		out[at+"low"], out[at+"group"], out[at+"group_n"] = float64(h.Low), float64(h.Group), float64(h.GroupN)
	}
	return out
}

// NewAccountHits は、日 day の MetricNewAccountHit の値 (key → 値) を読む。形の違う物・欄のそろわない物・日の外の時刻は捨てる (ストアの値は信用しない)。
// 送り元が 2 つ在れば (もっと早い登録の行が遅れて届いた)、早いほうを使う。
func NewAccountHits(day time.Time, ms map[string]float64) map[NewAccountKey]NewAccountHit {
	type fields struct {
		hit               NewAccountHit
		from, n, max, end bool
	}
	lo, hi := DayStart(day).UnixMilli(), DayStart(day).AddDate(0, 0, 1).UnixMilli()
	got := map[NewAccountKey]*fields{}
	for key, v := range ms {
		f := strings.Split(key, "|")
		if len(f) != 4 || f[0] == "" || f[1] == "" || !(v >= 0) || v > 1e15 || v != math.Trunc(v) {
			continue
		}
		kind, id, cut := strings.Cut(f[2], ":")
		if !cut || !ValidUserKind(kind) || !ValidUserID(id) {
			continue
		}
		k := NewAccountKey{f[0], f[1], f[2]}
		x := got[k]
		if x == nil {
			x = &fields{}
			got[k] = x
		}
		switch ip, from := strings.CutPrefix(f[3], "from="); {
		case from:
			if a, err := netip.ParseAddr(ip); ip != "" && (err != nil || a.Zone() != "" || a.String() != ip) {
				continue
			}
			if at := int64(v); at >= lo && at < hi && (!x.from || at < x.hit.Signup || at == x.hit.Signup && ip < x.hit.IP) {
				x.from, x.hit.Signup, x.hit.IP = true, at, ip
			}
		case f[3] == "n":
			x.n, x.hit.N = true, v
		case f[3] == "max":
			x.max, x.hit.Max = true, v
		case f[3] == "reached":
			x.end, x.hit.Reached = true, int64(v)
		case f[3] == "low":
			x.hit.Low = int64(v)
		case f[3] == "group":
			x.hit.Group = int64(v)
		case f[3] == "group_n" && v <= maxRequestCount:
			x.hit.GroupN = int(v)
		}
	}
	out := map[NewAccountKey]NewAccountHit{}
	for k, x := range got {
		h := x.hit
		if !x.from || !x.n || !x.max || !x.end || h.N > maxRequestCount || h.Max < 1 || h.Max < h.N || h.Max > 2*maxRequestCount ||
			!inDay(h, h.Reached) || !inDay(h, h.Low) || !inDay(h, h.Group) || (h.Reached > 0 || h.Low > 0) && h.N < 1 || h.Group > 0 && h.GroupN < 2 {
			continue
		}
		out[k] = h
	}
	return out
}

// inDay は、時刻 at が登録から 24 時間 (within と集まりの窓の上限) の中か、無い (0) か。
func inDay(h NewAccountHit, at int64) bool {
	return at == 0 || at >= h.Signup && at < h.Signup+config.MaxNewAccountWithin.Milliseconds()
}

// activityNewAccount はこのソースの A の行から new_account_activity の日の値を作るか (登録の行と口の軸の両方があるソースだけ)。
func (c *Collector) activityNewAccount() bool {
	return c.selected[record.KindHTTPUserActivity] && c.checks.NewAccountActivity.Covers(c.src.ID) && c.writeCovered() && c.signupLinesCovered()
}

// newAccountSignup は、登録 1 つ。at は登録の時刻の在りうる幅 (ふつうはちょうどの時刻)。
type newAccountSignup struct {
	at SurgeSpan
	ip string
}

type newAccountDay struct{ user, day string }

// readSignups は、部品の行の登録を (利用者, 登録の日) ごとに、いちばん早い物だけ返す。
func readSignups(first, to time.Time, spans []store.PartSpan) map[newAccountDay]newAccountSignup {
	out := map[newAccountDay]newAccountSignup{}
	for _, p := range spans {
		if p.Start.Before(first) || !p.Start.Before(to) {
			continue
		}
		for _, raw := range p.Rows {
			a, ok := readActivityRow(raw)
			if !ok || a.signup == "" {
				continue
			}
			_, at, _ := surgeRow(map[string]string{"a_t": raw["a_t"]}, 1, 1, 0, p.Start, p.Length)
			s := newAccountSignup{at: at}
			if a.ip.IsValid() {
				s.ip = a.ip.String()
			}
			k := newAccountDay{a.signup, p.Start.UTC().Format(record.DateLayout)}
			if old, ok := out[k]; !ok || at.From < old.at.From || at.From == old.at.From && s.ip < old.ip {
				out[k] = s
			}
		}
	}
	return out
}

// newAccountGroup は、登録の集まり。at は成り立った時刻 (0 は集まりでない)、n は窓の中の人数。
type newAccountGroup struct {
	at int64
	n  int
}

// groupSignups は、長さ w (ミリ秒) の窓の中で、同じ送り元から need 人以上が登録した集まりを、登録ごとに返す (集まりでない登録は入れない)。
//
// 登録 x の集まりが成り立つ時刻は、x を含むどれかの窓 [始まり, 始まり+w) で、x を入れて need 人がそろった、いちばん早い時刻。
// x より前の w の間に need 人いれば x の時刻、いなければ後から来た need 人目の時刻になる。
func groupSignups(all map[newAccountDay]newAccountSignup, w int64, need int) map[newAccountDay]newAccountGroup {
	type signup struct {
		key newAccountDay
		at  int64
	}
	by := map[netip.Prefix][]signup{}
	for k, s := range all {
		// 時刻の読めない登録 (幅が部品の全体) は、窓に入ったと言い切れないので数えない
		if p, ok := NewAccountSource(s.ip); ok && s.at.To-s.at.From < 1000 {
			by[p] = append(by[p], signup{k, s.at.From})
		}
	}
	out := map[newAccountDay]newAccountGroup{}
	for _, l := range by {
		if len(l) < need {
			continue
		}
		sort.Slice(l, func(i, j int) bool {
			return l[i].at < l[j].at || l[i].at == l[j].at && l[i].key.user < l[j].key.user
		})
		// 窓の始まりごとに、need 人目の登録の時刻と、窓の中の人数 (同じ人が日を変えて 2 度登録しても 1 人)
		full, people := make([]int64, len(l)), make([]int, len(l))
		for i, end, in := 0, 0, map[string]int{}; i < len(l); i++ {
			for ; end < len(l) && l[end].at < l[i].at+w; end++ {
				in[l[end].key.user]++
			}
			people[i] = len(in)
			if len(in) >= need {
				seen := map[string]bool{}
				for j := i; len(seen) < need; j++ {
					seen[l[j].key.user], full[i] = true, l[j].at
				}
			}
			if in[l[i].key.user]--; in[l[i].key.user] == 0 {
				delete(in, l[i].key.user)
			}
		}
		start := 0
		for x := range l {
			for l[start].at <= l[x].at-w {
				start++
			}
			// 始まりが早い窓ほど、need 人目も早い。x を含む窓のうち、need 人のそろう最初の物で決まる
			for i := start; i <= x; i++ {
				if full[i] > 0 {
					out[l[x].key] = newAccountGroup{max(full[i], l[x].at), people[i]}
					break
				}
			}
		}
	}
	return out
}

// countNewAccount は、登録の幅 at から w (ミリ秒) の中の、通った要求の確かな数と在りうる数、確かな数が need に届いた時刻 (届かなければ 0)。
// 1 つの行からは、最初の要求の時刻に 1、最後の時刻に残りを数える (間の時刻は行に無い。早すぎる時刻は答えない)。
func countNewAccount(ops []writeAction, at SurgeSpan, w int64, need int) (n, most float64, reached int64) {
	type step struct {
		at int64
		n  float64
	}
	var steps []step
	in := func(s SurgeSpan) bool { return s.From >= at.To && s.To < at.From+w }
	out := func(s SurgeSpan) bool { return s.To < at.From || s.From >= at.To+w }
	for _, o := range ops {
		if out(o.possible) {
			continue
		}
		most += o.passed + o.unknown
		if in(o.possible) && len(o.sure) > 0 {
			steps = append(steps, step{o.sure[0].To, 1}, step{o.possible.To, o.passed - 1})
			continue
		}
		for _, s := range o.sure {
			if in(s) {
				steps = append(steps, step{s.To, 1})
			} else if out(s) {
				most--
			}
		}
	}
	sort.Slice(steps, func(i, j int) bool { return steps[i].at < steps[j].at })
	for _, s := range steps {
		if n += s.n; reached == 0 && n >= float64(need) {
			reached = s.at
		}
	}
	return min(n, maxRequestCount), min(most, 2*maxRequestCount), reached
}

// emitNewAccount は [from, to) の部品のある日に登録した人の、早すぎる動きの日の値を出す。raw は足し戻す前の行。
func (c *Collector) emitNewAccount(ctx context.Context, from, to time.Time, raw []store.PartSpan, sink collect.RecordSink) error {
	cfg := c.checks.NewAccountActivity
	first := DayStart(from)
	// 次の日の操作と、次の日に登録した仲間まで読む (ADR 0175)
	window := cfg.ClusterWindow()
	end := to.Add(max(cfg.MaxWithin(), window))
	ahead, err := c.Parts.PartSpans(ctx, c.src.ID, ActivityPartsQuery, to.UTC(), end.UTC())
	if err != nil {
		return err
	}
	signups := readSignups(first, to, raw)
	groups := map[newAccountDay]newAccountGroup{}
	if cfg.Clusters() {
		back := first.Add(-window).Truncate(time.Hour)
		before, err := c.Parts.PartSpans(ctx, c.src.ID, ActivityPartsQuery, back, first)
		if err != nil {
			return err
		}
		all := readSignups(back, first, before)
		for _, m := range []map[newAccountDay]newAccountSignup{signups, readSignups(to, end, ahead)} {
			for k, s := range m {
				if old, ok := all[k]; !ok || s.at.From < old.at.From {
					all[k] = s
				}
			}
		}
		groups = groupSignups(all, window.Milliseconds(), cfg.SignupCluster.MinSignups)
	}
	fresh := map[string]bool{}
	for k := range signups {
		fresh[k.user] = true
	}
	ops := map[surgeKey][]writeAction{}
	read := eachWriteAction(cfg.ActionOf, len(c.prof.req.rejected) > 0, first, end, append(raw[:len(raw):len(raw)], stripAnonSpans(ahead)...), func(a writeAction) {
		// 登録の要求そのものは、登録の後の操作ではない
		if fresh[a.user] && !a.signup {
			k := surgeKey{a.name, a.user}
			ops[k] = append(ops[k], a)
		}
	})
	emit := func(day, name, key string, v float64) error {
		return sink.Emit(ctx, record.Metric{Date: day, Source: c.src.ID, From: record.KindHTTPUserActivity, Metric: name, Key: key, Value: v})
	}
	days := map[string]bool{}
	for p, cut := range read {
		if !p.start.Before(to) {
			continue // 先まで読んだ部品の日の値は、その日の分を作る回が出す
		}
		day, mark := p.start.Format(record.DateLayout), 0.0
		if days[day] = true; cut {
			mark = 1
		}
		if err := emit(day, MetricNewAccountRead, p.key(), mark); err != nil {
			return err
		}
	}
	for _, line := range cfg.Rows {
		type hit struct {
			user string
			at   int64 // 線 (集まりの人は、下げた線も) に届いた時刻
			NewAccountHit
		}
		byDay := map[string][]hit{}
		for k, s := range signups {
			if !days[k.day] {
				continue
			}
			did, need := ops[surgeKey{line.Name, k.user}], line.MinCount
			n, most, reached := countNewAccount(did, s.at, line.Within.Milliseconds(), need)
			h := NewAccountHit{IP: s.ip, Signup: s.at.From, Reached: reached, N: n, Max: most}
			if g := groups[k]; line.ClusterMin > 0 && g.at > 0 {
				need = line.ClusterMin
				h.Group, h.GroupN = g.at, g.n
				_, _, h.Low = countNewAccount(did, s.at, line.Within.Milliseconds(), need)
			}
			if most >= float64(need) {
				at, _ := h.Effective()
				byDay[k.day] = append(byDay[k.day], hit{k.user, at, h})
			}
		}
		for day := range days {
			l, sure, cut := byDay[day], 0, map[string]int{"": 0, day: 0} // 0 も出す (前の回の値を残さない)
			sort.Slice(l, func(i, j int) bool {
				a, b := l[i], l[j]
				if (a.at > 0) != (b.at > 0) {
					return a.at > 0
				}
				return a.at < b.at || a.at == b.at && a.user < b.user
			})
			for i, h := range l {
				when := ""
				if h.at > 0 {
					sure++
					when = time.UnixMilli(h.at).UTC().Format(record.DateLayout)
				}
				if i >= newAccountStoreTop/len(cfg.Rows) {
					cut[when]++
					continue
				}
				for key, v := range newAccountFields(NewAccountKey{line.Name, line.Sig, h.user}, h.NewAccountHit, line.ClusterMin > 0) {
					if err := emit(day, MetricNewAccountHit, key, v); err != nil {
						return err
					}
				}
			}
			for when, n := range cut {
				if err := emit(day, MetricNewAccountCut, fmt.Sprintf("%s|%s|%s", line.Name, line.Sig, when), float64(n)); err != nil {
					return err
				}
			}
			if err := emit(day, MetricNewAccountRows, line.Name+"|"+line.Sig, float64(sure)); err != nil {
				return err
			}
		}
	}
	return nil
}
