package cwlogs

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/ja4"
)

// 止める案の IP を知るクエリ (ADR 0100 の 5 節)。client_mix は IP を返さないので、判定に届く束 (系統, JA4 の a 部と b 部) についてだけ、
// その組の件数の最も多い時の 1 時間を引き直し、IP ごとの件数の上位 20 を取る。
//
//	<wafHead> | filter action = "ALLOW" and ja4Fingerprint in ["<JA4>", …] [and <trusted_cidrs の外>]
//	| parse @message /…User-Agent…/ | parse ua /^(?<cm_<系統>>(?:<claim>))/ | filter ispresent(cm_<系統>)
//	[| parse @message /…labels…/ | parse @message /…terminatingRuleId…/ | filter not ispresent(x_waf_label) | filter not ispresent(x_waf_rule)]   (kind: browser で外す物があるとき)
//	| stats count(*) as n by ip | sort n desc | limit 20
//
// 決定 (ADR 0100 の 5 節の実装):
//   - 絞るのは JA4 と名乗りの組 (止める規則の案と同じ)。同じ JA4 の正直な道具 (系統を名乗らない) の IP を混ぜない
//   - 引くのは、1 日・1 ソースに max_ip_lookups 組まで。A (high) を先に、同じ印なら件数の多い時の多い組から。上限を超えた組は引かず、印 (client_ip_skipped) を残す
//   - 判定の下限 (min_count) と allowlist の client_fingerprints は収集の側でも見る (届かない組・外す JA4 には費用をかけない)。
//     min_count は全体の checks: の値で見る (overrides で上げたプロファイルの分も引くことがある)
//   - 結果は部分の行 (client_ip) に、引いた時に置く。次の run は引いた組を引き直さない (日の値は部分の行から作り直す)
//   - kind: browser の束は、client_mix と同じく exclude_waf_labels・exclude_waf_rules に当たる要求を除く (検証済みのボットの IP を止める案に入れない。ADR 0100 の追記)
//   - JA4 はストアの部分の行から読んだ値を、形 (ja4.Valid) を確かめ直してから文に入れる。IP は netip の正規の形だけを残す
const (
	ClientIPPartsQuery = "client_ip"

	MetricClientIP        = "client_ip"         // key = <系統>|<a 部と b 部>|<IP>。引いた時のその IP の件数 (上位 20)
	MetricClientIPHour    = "client_ip_hour"    // key = <系統>|<a 部と b 部>。引いた時 (UNIX 秒)
	MetricClientIPSkipped = "client_ip_skipped" // key は同じ。max_ip_lookups を超えて引かなかった組 (1)

	clientIPTop = 20
)

// ClientIPQuery は、系統 f を名乗り JA4 が fps のどれかの要求の、IP ごとの件数の上位 20。fps は形を確かめた値だけ (確かめていなければ誤り)。
func ClientIPQuery(p Profile, c config.Checks, f config.ClientFamily, fps []string) (string, error) {
	if len(fps) == 0 {
		return "", fmt.Errorf("client_ip: no JA4")
	}
	lits := make([]string, len(fps))
	for i, fp := range fps {
		if !ja4.Valid(fp) {
			return "", fmt.Errorf("client_ip: %q is not a JA4 fingerprint", fp)
		}
		lits[i] = stringLiteral(fp)
	}
	var b strings.Builder
	b.WriteString(wafHead(p))
	b.WriteString("\n| filter action = \"ALLOW\" and ja4Fingerprint in [" + strings.Join(lits, ", ") + "]")
	if t := trustedFilter(c.WAFReview.TrustedCIDRs); t != "" {
		b.WriteString(" and " + t)
	}
	fmt.Fprintf(&b, "\n| parse @message /\"name\":\"[Uu][Ss][Ee][Rr]-[Aa][Gg][Ee][Nn][Tt]\",\"value\":\"(?<ua>[^\"]{0,%d})/", clientUAMax)
	b.WriteString("\n" + clientParse("cm_"+f.Name, f.Claim, false))
	b.WriteString("\n| filter ispresent(cm_" + f.Name + ")")
	if f.Kind == config.FamilyBrowser {
		for _, x := range clientExcludeParses(c.ClientMismatch) {
			b.WriteString("\n" + x.parse)
		}
		for _, x := range clientExcludeParses(c.ClientMismatch) {
			b.WriteString("\n| filter not ispresent(" + x.field + ")")
		}
	}
	b.WriteString("\n| stats count(*) as n by ip\n| sort n desc\n| limit " + strconv.Itoa(clientIPTop))
	q := b.String()
	if len(q) > ListedQueryLen {
		return "", fmt.Errorf("client_ip: the query is %d characters (up to %d)", len(q), ListedQueryLen)
	}
	return q, nil
}

// readClientIPRow は IP を知るクエリの結果の 1 行を読む。IP は netip の正規の形 (IPv4 を写した IPv6 は IPv4、zone なし) だけ。
func readClientIPRow(r map[string]string) (netip.Addr, float64, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(r["ip"]))
	n := math.Min(math.Floor(num(r["n"])), maxRequestCount)
	if err != nil || a.Zone() != "" || !(n >= 1) {
		return netip.Addr{}, 0, false
	}
	return a.Unmap(), n, true
}

// clientCandidate は判定に届く組 (IP を引く候補)。
type clientCandidate struct {
	family config.ClientFamily
	id     string // JA4 の a 部と b 部
	fps    map[string]bool
	hours  map[time.Time]float64
}

func (g *clientCandidate) key() string { return g.family.Name + "|" + g.id }

func (g *clientCandidate) peak() (time.Time, float64) {
	var at time.Time
	best := -1.0
	for h, v := range g.hours {
		if v > best || v == best && h.Before(at) {
			at, best = h, v
		}
	}
	return at, best
}

// clientCandidates は日 d の部分の行 (client_mix) から、判定に届く組を、引く順 (A が先、件数の多い時の多い順) に返す。
func (c *Collector) clientCandidates(rows []map[string]string, d time.Time) []*clientCandidate {
	cm := c.checks.ClientMismatch
	groups := map[string]*clientCandidate{}
	at := d.Add(24*time.Hour - time.Second)
	for _, raw := range rows {
		r, ok := readClientRow(raw, cm.Families)
		if !ok || r.invalid || r.family == "" || r.excluded {
			continue
		}
		f, _ := cm.Family(r.family)
		if !clientMarked(f, r.ja4, r.shape) || c.ClientAllowed != nil && c.ClientAllowed(r.ja4, r.family, at) {
			continue
		}
		p, _ := ja4.Parse(r.ja4)
		id := p.AB // A も B も束 (ADR 0100 の追記)
		g := groups[r.family+"|"+id]
		if g == nil {
			g = &clientCandidate{family: f, id: id, fps: map[string]bool{}, hours: map[time.Time]float64{}}
			groups[r.family+"|"+id] = g
		}
		g.fps[r.ja4] = true
		g.hours[r.hour] += r.n
	}
	var out []*clientCandidate
	for _, k := range sortedKeys(groups) {
		if _, v := groups[k].peak(); v >= float64(cm.MinCount) {
			out = append(out, groups[k])
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		ai, aj := out[i].family.Kind == config.FamilyApp, out[j].family.Kind == config.FamilyApp
		if ai != aj {
			return ai
		}
		_, vi := out[i].peak()
		_, vj := out[j].peak()
		return vi > vj
	})
	return out
}

// lookupClientIPs は [from, to) の日ごとに、判定に届く組の IP を引き、部分の行 (client_ip) に置く。
func (c *Collector) lookupClientIPs(ctx context.Context, from, to time.Time) error {
	for d := DayStart(from); d.Before(to); d = d.AddDate(0, 0, 1) {
		next := d.AddDate(0, 0, 1)
		rows, hours, err := c.Parts.Parts(ctx, c.src.ID, ClientPartsQuery, d, next)
		if err != nil {
			return err
		}
		if hours == 0 {
			continue
		}
		done, err := c.clientIPParts(ctx, d, next)
		if err != nil {
			return err
		}
		used := 0
		for _, st := range done {
			if st.looked {
				used++
			}
		}
		for _, g := range c.clientCandidates(rows, d) {
			if st, ok := done[g.key()]; ok && (st.looked || used >= c.checks.ClientMismatch.MaxIPLookups) {
				continue // 引いた組と、印を残した組 (上限は日の中で増えない)
			}
			h, _ := g.peak()
			if used >= c.checks.ClientMismatch.MaxIPLookups {
				if err := c.appendClientIP(ctx, d, h, []map[string]string{{"t": h.Format(time.RFC3339), "grp": g.key(), "skip": "1"}}); err != nil {
					return err
				}
				continue
			}
			fps := sortedKeys(g.fps)
			q, err := ClientIPQuery(c.prof, c.checks, g.family, fps)
			if err != nil {
				return &collect.Error{Code: collect.CodeCollectFailed, Source: c.src.ID, Err: err}
			}
			res, err := c.query(ctx, MergedQuery{Name: "client_ip", Query: q}, h, c.queryEnd(h.Add(time.Hour)))
			if err != nil && !errors.Is(err, ErrOutOfRange) {
				return err
			}
			used++
			// 引いたことの印の行 (IP の無い行) を置く。結果が 0 行でも引き直さない
			add := []map[string]string{{"t": h.Format(time.RFC3339), "grp": g.key()}}
			for _, r := range res {
				if a, n, ok := readClientIPRow(r); ok {
					add = append(add, map[string]string{"t": h.Format(time.RFC3339), "grp": g.key(), "ip": a.String(), "n": strconv.FormatFloat(n, 'f', -1, 64)})
				}
			}
			if err := c.appendClientIP(ctx, d, h, add); err != nil {
				return err
			}
		}
	}
	return nil
}

// clientIPState は組の引いた状態。
type clientIPState struct {
	looked bool
	hour   time.Time
	ips    map[string]float64
}

// clientIPParts は [from, to) の部分の行 (client_ip) を組ごとに読む。
func (c *Collector) clientIPParts(ctx context.Context, from, to time.Time) (map[string]*clientIPState, error) {
	rows, _, err := c.Parts.Parts(ctx, c.src.ID, ClientIPPartsQuery, from, to)
	if err != nil {
		return nil, err
	}
	out := map[string]*clientIPState{}
	for _, r := range rows {
		k := r["grp"]
		fam, id, ok := strings.Cut(k, "|")
		if !ok || fam == "" || !validAB(id) {
			continue
		}
		t, ok := parseTime(r["t"])
		if !ok {
			continue
		}
		st := out[k]
		if st == nil {
			st = &clientIPState{ips: map[string]float64{}}
			out[k] = st
		}
		if r["skip"] == "1" {
			continue
		}
		st.looked, st.hour = true, t.UTC().Truncate(time.Hour)
		if r["ip"] != "" {
			if a, n, ok := readClientIPRow(r); ok {
				st.ips[a.String()] += n
			}
		}
	}
	return out, nil
}

// validAB は JA4 の a 部と b 部の形か。
func validAB(s string) bool { return ja4.Valid(s + "_000000000000") }

// appendClientIP は時 h の部分の行 (client_ip) に add を足す (同じ時に別の組の行があれば残す)。
func (c *Collector) appendClientIP(ctx context.Context, d, h time.Time, add []map[string]string) error {
	cur, _, err := c.Parts.Parts(ctx, c.src.ID, ClientIPPartsQuery, h, h.Add(time.Hour))
	if err != nil {
		return err
	}
	return c.Parts.PutParts(ctx, c.src.ID, ClientIPPartsQuery, h, append(cur, add...), c.partDays(d, h))
}

// emitClientIPs は日 d の部分の行 (client_ip) から日の値を出す。
func (c *Collector) emitClientIPs(ctx context.Context, d time.Time, emit func(name, key string, v float64) error) error {
	states, err := c.clientIPParts(ctx, d, d.AddDate(0, 0, 1))
	if err != nil {
		return err
	}
	for _, k := range sortedKeys(states) {
		st := states[k]
		if !st.looked {
			if err := emit(MetricClientIPSkipped, k, 1); err != nil {
				return err
			}
			continue
		}
		if err := emit(MetricClientIPHour, k, float64(st.hour.Unix())); err != nil {
			return err
		}
		for _, ip := range sortedKeys(st.ips) {
			if err := emit(MetricClientIP, k+"|"+ip, st.ips[ip]); err != nil {
				return err
			}
		}
	}
	return nil
}
