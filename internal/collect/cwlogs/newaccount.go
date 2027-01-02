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
}

// NewAccountKey は、1 つの日の NewAccountHit を引く鍵。
type NewAccountKey struct{ Name, Sig, User string }

// newAccountFields は、h の MetricNewAccountHit の key と値。
func newAccountFields(k NewAccountKey, h NewAccountHit) map[string]float64 {
	at := strings.Join([]string{k.Name, k.Sig, k.User}, "|") + "|"
	return map[string]float64{at + "from=" + h.IP: float64(h.Signup), at + "n": h.N, at + "max": h.Max, at + "reached": float64(h.Reached)}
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
		}
	}
	out := map[NewAccountKey]NewAccountHit{}
	for k, x := range got {
		h := x.hit
		if !x.from || !x.n || !x.max || !x.end || h.N > maxRequestCount || h.Max < 1 || h.Max < h.N || h.Max > 2*maxRequestCount ||
			h.Reached != 0 && (h.Reached < h.Signup || h.Reached >= h.Signup+config.MaxNewAccountWithin.Milliseconds() || h.N < 1) {
			continue
		}
		out[k] = h
	}
	return out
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
	end := to.Add(cfg.MaxWithin())
	ahead, err := c.Parts.PartSpans(ctx, c.src.ID, ActivityPartsQuery, to.UTC(), end.UTC())
	if err != nil {
		return err
	}
	signups := readSignups(first, to, raw)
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
			NewAccountHit
		}
		byDay := map[string][]hit{}
		for k, s := range signups {
			n, most, reached := countNewAccount(ops[surgeKey{line.Name, k.user}], s.at, line.Within.Milliseconds(), line.MinCount)
			if days[k.day] && most >= float64(line.MinCount) {
				byDay[k.day] = append(byDay[k.day], hit{k.user, NewAccountHit{IP: s.ip, Signup: s.at.From, Reached: reached, N: n, Max: most}})
			}
		}
		for day := range days {
			l, sure, cut := byDay[day], 0, map[string]int{"": 0, day: 0} // 0 も出す (前の回の値を残さない)
			sort.Slice(l, func(i, j int) bool {
				a, b := l[i], l[j]
				if (a.Reached > 0) != (b.Reached > 0) {
					return a.Reached > 0
				}
				return a.Reached < b.Reached || a.Reached == b.Reached && a.user < b.user
			})
			for i, h := range l {
				when := ""
				if h.Reached > 0 {
					sure++
					when = time.UnixMilli(h.Reached).UTC().Format(record.DateLayout)
				}
				if i >= newAccountStoreTop/len(cfg.Rows) {
					cut[when]++
					continue
				}
				for key, v := range newAccountFields(NewAccountKey{line.Name, line.Sig, h.user}, h.NewAccountHit) {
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
