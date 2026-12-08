package cwlogs

import (
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/ipranges"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/record"
)

// 印 R (再設定の後の利用)・N (認証の行なしの復帰)・D (休眠) と、その組 (ADR 0098 の 2 節)。X (怪しい送り元) はチェックの側で決める。
//
// 決定 (3 段目の後半):
//   - R・N・D は収集の側で A の部分の行から決める。X は、怪しい IP の一覧・クラウドの範囲・同じ日の signup_burst のように収集の後に変わる材料を使うので、
//     チェックの側で決める (一覧が入れ替わっても、日の値を作り直さずに済む)。そのため inactive_signals の key は R・N・D の組だけで、X の付いた組の数はチェックが coverage.notes に出す
//   - X の材料のうち「reset_window の中で 2 つ以上の id を再設定した送り元」だけは A の行にしか無いので、収集の側で inactive_reset_ips に出す
//   - 時刻は A の行の (時, 送り元, 利用者, …) ごとの最初と最後の要求の分 (a_t・a_t2) しか無い。R は「再設定の時刻以後に終わり、再設定 + reset_window 以前に始まった利用の行」があるとき。
//     行の中の要求がその間に無いこともあるが (最初が前で最後が後)、R だけでは報告しないので見落とさない向きに取る
//   - N は日の単位。その日の最初の利用の前に、user_last_seen の前の活動の日 ≦ その日 − 1 日 − return_gap で、最初の利用の前の reset_window に、その id の成功の auth の行が無いとき
//   - auth の相手 (auth_kind・auth_id) を読まない設定では A に auth の列が無く、R も N も決まらない (D だけ)
//   - 再設定の要求そのもの (via=reset の auth の行) と登録の要求は「利用」に数えない。by の付いた要求は A が外している
//   - 読んだ行の中で登録された ID (登録の日と次の日) は、記録が無くても D・N にしない (作ったばかりで「記録なし」になる)。
//     2 日より前に作られ、その後に初めて使われた ID は記録なしで D になりうる (読んだ行の外を追わない)

// signalSpan は A の行 1 つの (最初の分, 最後の分, 送り元)。
type signalSpan struct {
	from, to time.Time
	ip       netip.Addr
	writes   float64            // 通った書き込みの数 (利用の行だけ。ADR 0107)
	after    map[string]float64 // after_reset の種類 → 通った要求の数
}

// maxSignalSpans は利用者ごとに残す行の数 (A の行は時の順。同じ利用者の行が多くても、先の時を残す)。
const maxSignalSpans = 256

// signalInput は R・N の材料 (読んだ日の A の行から)。
type signalInput struct {
	uses    map[string][]signalSpan // 利用者 → actor の付いた要求の行 (再設定・登録の要求を除く)
	resets  map[string][]signalSpan // 利用者 → via=reset の成功の auth の行
	auths   map[string][]signalSpan // 利用者 → 成功の auth の行 (手段を問わない)
	created map[string]time.Time    // 作った ID → 最初の登録の分
	multi   *multiInput             // user_multi_source も同じソースを読むときの、時と利用者で束ねた送り元 (X の multi_source の材料。ADR 0099 の 6 節)
}

func newSignalInput() *signalInput {
	return &signalInput{uses: map[string][]signalSpan{}, resets: map[string][]signalSpan{}, auths: map[string][]signalSpan{}, created: map[string]time.Time{}}
}

func appendSpan(m map[string][]signalSpan, k string, s signalSpan) {
	if len(m[k]) < maxSignalSpans && (len(m[k]) > 0 || len(m) < maxActivityUsers) {
		m[k] = append(m[k], s)
	}
}

func (in *signalInput) addAuth(r activityRow) {
	if r.auth != "" {
		appendSpan(in.auths, r.auth, signalSpan{from: r.t, to: r.tLast, ip: r.ip})
	}
}

// addCreated は読む日より前の行の登録を、作った ID の最初の登録として覚える (user_multi_source の new_id。ADR 0099)。
func (in *signalInput) addCreated(r activityRow) {
	if r.signup == "" {
		return
	}
	if t, ok := in.created[r.signup]; (ok || len(in.created) < maxActivityUsers) && (!ok || r.t.Before(t)) {
		in.created[r.signup] = r.t
	}
}

func (in *signalInput) add(r activityRow) {
	in.addAuth(r)
	sp := signalSpan{from: r.t, to: r.tLast, ip: r.ip}
	if r.auth != "" && r.authVia == "reset" {
		appendSpan(in.resets, r.auth, sp)
	}
	if r.signup != "" {
		in.addCreated(r)
		return
	}
	if r.user != "" && r.authVia != "reset" {
		sp.writes, sp.after = r.writes, r.after
		appendSpan(in.uses, r.user, sp)
	}
}

// fresh は user がその日の終わり end より前の 2 日の中で作られたか (読んだ行の中の登録)。
func (in *signalInput) fresh(user string, end time.Time) bool {
	t, ok := in.created[user]
	return ok && t.Before(end) && !t.Before(end.AddDate(0, 0, -2))
}

// useAfter は user の、at 以後で end より前の最初の利用 (分と送り元)。
func (in *signalInput) useAfter(user string, at, end time.Time) (time.Time, netip.Addr, bool) {
	var best time.Time
	var ip netip.Addr
	for _, s := range in.uses[user] {
		if s.to.Before(at) || !s.from.Before(end) || !s.ip.IsValid() {
			continue
		}
		t := s.from
		if t.Before(at) {
			t = at
		}
		if best.IsZero() || t.Before(best) || t.Equal(best) && s.ip.Less(ip) {
			best, ip = t, s.ip
		}
	}
	return best, ip, !best.IsZero()
}

// afterReset は user の、再設定 (分 at) の後 w の中の書き込みの数と、入口の種類ごとの数 (ADR 0107 の 4 節)。
// 利用の行 (時, 送り元, 利用者) の最初と最後の分が [at, at + w] と重なれば、その行の数を全部足す (行の中の時刻は分からない。見落とさない向き)。
func (in *signalInput) afterReset(user string, at time.Time, w time.Duration) (float64, map[string]float64) {
	var writes float64
	kinds := map[string]float64{}
	for _, s := range in.uses[user] {
		if s.to.Before(at) || s.from.After(at.Add(w)) {
			continue
		}
		writes += s.writes
		for k, v := range s.after {
			kinds[k] += v
		}
	}
	return writes, kinds
}

// afterResetGroups は user の、再設定 (分 at) の後 w の中の、種類 kinds の通った要求の数を、送り元のまとまりごとに返す (種類 → まとまり → 数。ADR 0115)。
// 行の重ね方は afterReset と同じ (見落とさない向き)。まとまりの読めない送り元は数えない (チェックは種類の数との差を「材料が欠けた」として安全側に倒す)。
func (in *signalInput) afterResetGroups(user string, at time.Time, w time.Duration, kinds []string, group func(netip.Addr) string) map[string]map[string]float64 {
	out := map[string]map[string]float64{}
	for _, s := range in.uses[user] {
		if s.to.Before(at) || s.from.After(at.Add(w)) {
			continue
		}
		g := group(s.ip)
		if g == "" {
			continue
		}
		for _, k := range kinds {
			if v := s.after[k]; v > 0 {
				if out[k] == nil {
					out[k] = map[string]float64{}
				}
				out[k][g] += v
			}
		}
	}
	return out
}

// signalR は R (再設定の後 w の中の利用)。その日 [day, day+1) に利用の始まったもののうち、いちばん早い利用。
type signalR struct {
	reset, use signalSpan
	at         time.Time // 利用の分
}

func (in *signalInput) r(user string, day time.Time, w time.Duration) (signalR, bool) {
	var best signalR
	found := false
	end := day.AddDate(0, 0, 1)
	for _, e := range in.resets[user] {
		for _, s := range in.uses[user] {
			if s.to.Before(e.from) || s.from.After(e.from.Add(w)) {
				continue
			}
			at := s.from
			if at.Before(e.from) {
				at = e.from
			}
			if at.Before(day) || !at.Before(end) {
				continue
			}
			if !found || at.Before(best.at) || at.Equal(best.at) && e.from.Before(best.reset.from) {
				best, found = signalR{reset: e, use: s, at: at}, true
			}
		}
	}
	return best, found
}

// firstUse はその日の最初の利用の分と、そこから w の中に始まった利用の送り元 (時刻の順。maxSignalIPs まで)。
func (in *signalInput) firstUse(user string, day time.Time, w time.Duration) (time.Time, []signalSpan) {
	end := day.AddDate(0, 0, 1)
	var list []signalSpan
	for _, s := range in.uses[user] {
		if !s.from.Before(day) && s.from.Before(end) {
			list = append(list, s)
		}
	}
	if len(list) == 0 {
		return time.Time{}, nil
	}
	sort.Slice(list, func(i, j int) bool {
		if !list[i].from.Equal(list[j].from) {
			return list[i].from.Before(list[j].from)
		}
		return list[i].ip.Less(list[j].ip)
	})
	t0 := list[0].from
	var out []signalSpan
	seen := map[netip.Addr]bool{}
	for _, s := range list {
		if s.from.After(t0.Add(w)) || len(out) >= maxSignalIPs {
			break
		}
		if s.ip.IsValid() && !seen[s.ip] {
			seen[s.ip] = true
			out = append(out, s)
		}
	}
	return t0, out
}

// maxSignalIPs は候補ごと・役割ごとに残す送り元の数。
const maxSignalIPs = 5

// authNear は t0 の前の w の中 (t0 の分を含む) に、user の成功の auth の行があるか。
func (in *signalInput) authNear(user string, t0 time.Time, w time.Duration) bool {
	for _, a := range in.auths[user] {
		if !a.from.After(t0) && !a.to.Before(t0.Add(-w)) {
			return true
		}
	}
	return false
}

// resetIPs はその日に、w の中で 2 つ以上の id を再設定した送り元と、その最大の id の数。
func (in *signalInput) resetIPs(day time.Time, w time.Duration) map[string]float64 {
	type ev struct {
		t    time.Time
		user string
	}
	end := day.AddDate(0, 0, 1)
	by := map[netip.Addr][]ev{}
	for user, list := range in.resets {
		for _, s := range list {
			if s.ip.IsValid() && !s.from.Before(day) && s.from.Before(end) {
				by[s.ip] = append(by[s.ip], ev{s.from, user})
			}
		}
	}
	out := map[string]float64{}
	for ip, evs := range by {
		sort.Slice(evs, func(i, j int) bool { return evs[i].t.Before(evs[j].t) })
		best := 0
		for i := range evs {
			ids := map[string]bool{}
			for j := i; j < len(evs) && !evs[j].t.After(evs[i].t.Add(w)); j++ {
				ids[evs[j].user] = true
			}
			best = max(best, len(ids))
		}
		if best >= 2 {
			out[ip.String()] = float64(best)
		}
	}
	return out
}

// maxResetIPs は日ごとに残す、再設定の多い送り元の数。
const maxResetIPs = 100

// signalCand は X をチェックの側で決める候補 1 人。
type signalCand struct {
	flags       []string
	user, combo string
	at          time.Time
	ips         []signalIP
	prev        string // D のときの前の日 ("" は記録なし)
	d           bool
}

func (c signalCand) has(f string) bool {
	for _, x := range c.flags {
		if x == f {
			return true
		}
	}
	return false
}

type signalIP struct {
	role string // reset か use
	ip   netip.Addr
	at   time.Time
}

// userSignals は、その日にふつうの活動をした利用者 1 人の印 R・N・D を決める (ADR 0098 の 2 節)。
// ok = false は作ったばかりの ID (読んだ行の中の登録。D・N にしない)。known = false は D が分からない。
func (c *Collector) userSignals(user, prev, since, day string, d0 time.Time, in *signalInput) (flags []string, cand signalCand, known, ok bool) {
	if in.fresh(user, d0.AddDate(0, 0, 1)) {
		return nil, signalCand{}, true, false
	}
	cfg := c.checks.UserInactiveAccess
	w, gap := cfg.ResetWindowDuration(), cfg.ReturnGapDays()
	isD, known := dormant(day, prev, since, cfg.DormantDays)
	cand = signalCand{user: user, prev: prev, d: isD}
	r, isR := in.r(user, d0, w)
	if isR {
		flags = append(flags, "R")
		cand.at = r.reset.from
		cand.ips = append(cand.ips, signalIP{"reset", r.reset.ip, r.reset.from}, signalIP{"use", r.use.ip, r.at})
	}
	// auth の列の無い設定 (auth の相手を読まない) では、auth の成功が無いことを言えないので N にしない
	if g, gk := dormant(day, prev, since, gap); g && gk && gap > 0 && activityAuth(c.prof) {
		if t0, ips := in.firstUse(user, d0, w); !t0.IsZero() && !in.authNear(user, t0, w) {
			flags = append(flags, "N")
			if !isR {
				cand.at = t0
			}
			for _, s := range ips {
				cand.ips = append(cand.ips, signalIP{"use", s.ip, s.from})
			}
		}
	}
	if isD {
		flags = append(flags, "D")
	}
	cand.flags = flags
	return flags, cand, known, true
}

// emitSignals は印の組の数 (inactive_signals)、X を決める候補、再設定の多い送り元、D の分からない数、始まりの日、行の上限に当たった時の数を出す。
// 決定 (ADR 0098 の 2 節): どの組も収集の側では報告しない。報告する組 (R+D・R+X・N+D+X) はチェックが候補から決める。
func (c *Collector) emitSignals(day string, a *activityDay, in *signalInput, emit func(day, name, key string, v float64) error) error {
	if a == nil {
		return nil
	}
	if n := len(a.truncated); n > 0 {
		if err := emit(day, MetricActivityTruncated, "", float64(n)); err != nil {
			return err
		}
	}
	if t, err := time.Parse(record.DateLayout, a.since); err == nil {
		if err := emit(day, MetricLastSeenSince, "", float64(t.Unix())); err != nil {
			return err
		}
	}
	w := c.checks.UserInactiveAccess.ResetWindowDuration()
	d0, err := time.Parse(record.DateLayout, day)
	if err != nil {
		return nil
	}
	counts := map[string]float64{}
	var unknown float64
	var cands []signalCand
	for user, prev := range a.users {
		flags, cand, known, ok := c.userSignals(user, prev, a.since, day, d0, in)
		if !ok {
			continue
		}
		if !known {
			unknown++
		}
		if len(flags) == 0 {
			continue
		}
		isR, isN, isD := cand.has("R"), cand.has("N"), cand.d
		cand.combo = strings.Join(flags, "+")
		counts[cand.combo]++
		if isR || isN && isD {
			cands = append(cands, cand)
		}
	}
	for _, k := range sortedKeys(counts) {
		if err := emit(day, MetricInactiveSignals, k, counts[k]); err != nil {
			return err
		}
	}
	if unknown > 0 {
		if err := emit(day, MetricInactiveDormantUnknown, "", unknown); err != nil {
			return err
		}
	}
	sort.Slice(cands, func(i, j int) bool {
		if !cands[i].at.Equal(cands[j].at) {
			return cands[i].at.Before(cands[j].at)
		}
		return cands[i].user < cands[j].user
	})
	if len(cands) > inactiveStoreTop {
		if err := emit(day, MetricSignalDropped, "", float64(len(cands)-inactiveStoreTop)); err != nil {
			return err
		}
		cands = cands[:inactiveStoreTop]
	}
	after := c.checks.UserInactiveAccess.AfterReset
	for _, cd := range cands {
		if err := emit(day, MetricSignalUsers, cd.user+"|"+cd.combo, float64(cd.at.Unix())); err != nil {
			return err
		}
		// 再設定の後の書き込み (R のときだけ。after_reset を書いた種類と、書き込みの数。0 も出す。ADR 0107 の 4 節)
		if cd.has("R") && !after.IsZero() {
			writes, kinds := in.afterReset(cd.user, cd.at, w)
			c.countAfterReset(writes, kinds)
			if err := emit(day, MetricSignalAfter, cd.user+"|writes", writes); err != nil {
				return err
			}
			for _, k := range after.Kinds() {
				if err := emit(day, MetricSignalAfter, cd.user+"|"+k, kinds[k]); err != nil {
					return err
				}
			}
			// アカウントの変更の送り元のまとまり (ADR 0115。本人の形の再設定で、別のまとまりからの変更を強いまま残す材料)
			group := c.SourceGroup
			if group == nil {
				group = (*ipranges.Table)(nil).SourceGroup
			}
			gs := in.afterResetGroups(cd.user, cd.at, w, after.AccountChangeKinds(), group)
			for _, k := range sortedKeys(gs) {
				for _, g := range sortedKeys(gs[k]) {
					if err := emit(day, MetricSignalAfterGroup, cd.user+"|"+k+"|"+g, gs[k][g]); err != nil {
						return err
					}
				}
			}
		}
		seen := map[string]bool{}
		for _, s := range cd.ips {
			k := cd.user + "|" + s.role + "|" + ipString(s.ip)
			if !s.ip.IsValid() || seen[k] {
				continue
			}
			seen[k] = true
			if err := emit(day, MetricSignalIPs, k, float64(s.at.Unix())); err != nil {
				return err
			}
			if in.multi != nil {
				if n := len(countMulti(in.multi.hourIPs(s.at.Truncate(time.Hour), cd.user)).wide); n >= config.MultiSourceStoreMin {
					if err := emit(day, MetricSignalIPWide, k, float64(n)); err != nil {
						return err
					}
				}
			}
		}
		if cd.d {
			v := 0.0
			if t, err := time.Parse(record.DateLayout, cd.prev); err == nil {
				v = float64(t.Unix())
			}
			if err := emit(day, MetricSignalPrev, cd.user, v); err != nil {
				return err
			}
		}
	}
	ips := in.resetIPs(d0, w)
	keys := sortedKeys(ips)
	sort.SliceStable(keys, func(i, j int) bool { return ips[keys[i]] > ips[keys[j]] })
	if len(keys) > maxResetIPs {
		keys = keys[:maxResetIPs]
	}
	for _, k := range keys {
		if err := emit(day, MetricResetIPs, k, ips[k]); err != nil {
			return err
		}
	}
	return nil
}

// countAfterReset は再設定の後の書き込みの数を coverage (FormatStats.AfterReset) に足す (数だけ。利用者の ID は持たない)。
// 解釈率を測っていない run (c.stats が nil) では足さない (coverage の行そのものが無い)。
func (c *Collector) countAfterReset(writes float64, kinds map[string]float64) {
	if c.stats == nil {
		return
	}
	st := c.stats.AfterReset
	if st == nil {
		st = &collect.AfterResetStats{Kinds: map[string]int64{}}
		for _, k := range c.checks.UserInactiveAccess.AfterReset.Kinds() {
			st.Kinds[k] = 0
		}
		c.stats.AfterReset = st
	}
	st.Users++
	st.Writes += int64(writes)
	for k := range st.Kinds {
		st.Kinds[k] += int64(kinds[k])
	}
}
