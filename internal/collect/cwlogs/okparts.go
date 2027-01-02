package cwlogs

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// 部品ごとのログイン・登録の成功の数 (checks.login_signup_stop。ADR 0148 の段 1。値を残すだけで、判定はまだ無い)。
//
// 決定 (ADR 0148 の 1 節):
//   - 今ある部品の行 (クエリ A・B) から作る。クエリの文・本数・範囲は変えない
//   - 時刻は部品の始まりで決める (行の中の時刻では決めない)。部品の行は読んだ後に変わらないので、回す間隔を変えても同じ値になる
//   - 読み終えた部品には、全体の行 (手段 "*") を 0 でも必ず書く。行が無ければ「まだ読んでいない」。手段ごとの行は 1 以上のときだけ書く
//   - 数えるのは部品の中の異なり (ログインは利用者と送り元の組、登録は作った ID)。B のソースだけは成功の要求の数。同じ組でも部品が違えば別に数えるので、
//     15 分の部品の和は、1 時間の部品の値より多くなりうる
//   - 行の上限で、数える行そのものが落ちえた部品には、印の行 (手段 "!"、値 1) を足す。数は下限として残す
//   - 利用者の番号と送り元は key に残さない
//   - 読む側は ReadOKParts を使う (印の行を数に足さない)
const (
	MetricLoginOKPart  = "login_ok_part"  // key = <手段か * か - か !>|<部品の始まり HH:MM>|<部品の長さ (分) 60 か 15>。ログインに成功した異なる (利用者, 送り元) の組の数
	MetricSignupOKPart = "signup_ok_part" // key は同じ。作られた異なる ID の数 (クエリ B のソースは成功の要求の数で、手段ごとの行は無い)

	okAll   = "*" // 全体
	okNoVia = "-" // 手段の無い成功
	okCut   = "!" // 行の上限で切れた印
)

// okPartKey は手段 via の、部品 p の key。
func okPartKey(via string, p store.PartSpan) string {
	return fmt.Sprintf("%s|%s|%d", via, p.Start.UTC().Format("15:04"), int(p.Length/time.Minute))
}

// OKPart は、読み終えた部品 1 つの成功の数。
type OKPart struct {
	Start  time.Time
	Length time.Duration
	Total  float64            // 全体 (手段ごとの数の和とは限らない)
	Via    map[string]float64 // 手段ごと (1 以上のものだけ。手段の無い成功は "-")
	Cut    bool               // 行の上限で切れた (数は下限)
}

// ReadOKParts は、1 つのソースの日の値 (login_ok_part か signup_ok_part) から、読み終えた部品を始まりの順に返す。全体の行の無い部品は、読んでいないので返さない。
// 印の行は Cut にだけ入り、数には足さない。形の違う key は捨てる。
func ReadOKParts(ms []record.Metric) []OKPart {
	type id struct {
		start  time.Time
		length time.Duration
	}
	parts, read := map[id]*OKPart{}, map[id]bool{}
	for _, m := range ms {
		f := strings.Split(m.Key, "|")
		if len(f) != 3 {
			continue
		}
		at, err := time.Parse(record.DateLayout+" 15:04", m.Date+" "+f[1])
		length := map[string]time.Duration{"60": store.PartHour, "15": store.PartQuarter}[f[2]]
		if err != nil || length == 0 || !at.Truncate(length).Equal(at) {
			continue
		}
		k := id{at, length}
		p := parts[k]
		if p == nil {
			p = &OKPart{Start: at, Length: length, Via: map[string]float64{}}
			parts[k] = p
		}
		switch {
		case f[0] == okAll:
			p.Total, read[k] = m.Value, true
		case f[0] == okCut:
			p.Cut = true
		case f[0] == okNoVia || lowerWord(f[0], 32):
			p.Via[f[0]] = m.Value
		}
	}
	var out []OKPart
	for k, p := range parts {
		if read[k] {
			out = append(out, *p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Start.Equal(out[j].Start) {
			return out[i].Start.Before(out[j].Start)
		}
		return out[i].Length < out[j].Length
	})
	return out
}

// okSets は 1 つの部品の、手段ごとの異なりの集合。
type okSets map[string]map[string]bool

func (s okSets) add(via, item string) {
	if via == "" {
		via = okNoVia
	}
	for _, v := range []string{okAll, via} {
		if s[v] == nil {
			s[v] = map[string]bool{}
		}
		s[v][item] = true
	}
}

// put は部品 p の数を日の値 out に書く。手段はログ由来の名前なので、多い順に maxUserKeys 個までにし、残りは other にまとめる。
func (s okSets) put(out dayCounts, p store.PartSpan, cut bool) {
	day := p.Start.UTC().Format(record.DateLayout)
	out.add(day, okPartKey(okAll, p), float64(len(s[okAll])))
	var vias []string
	for v := range s {
		if v != okAll {
			vias = append(vias, v)
		}
	}
	sort.Slice(vias, func(i, j int) bool {
		if a, b := len(s[vias[i]]), len(s[vias[j]]); a != b {
			return a > b
		}
		return vias[i] < vias[j]
	})
	counts := map[string]map[string]bool{}
	for i, v := range vias {
		if i >= maxUserKeys {
			v = otherKey
		}
		if counts[v] == nil {
			counts[v] = map[string]bool{}
		}
		for item := range s[vias[i]] {
			counts[v][item] = true
		}
	}
	for v, items := range counts {
		out.add(day, okPartKey(v, p), float64(len(items)))
	}
	if cut {
		out.add(day, okPartKey(okCut, p), 1)
	}
}

// okActivity は A の部品から作る日の値。
type okActivity struct{ login, signup dayCounts }

// activityOKParts は A の部品ごとの、ログイン・登録の成功の数。再設定 (via=reset) は数えない (login_ids と同じ)。
// 代わりの操作 (by) はクエリが外している。送り元の読めない成功も数える。
func activityOKParts(spans []store.PartSpan) okActivity {
	out := okActivity{dayCounts{}, dayCounts{}}
	for _, p := range spans {
		logins, signups := okSets{}, okSets{}
		cut, plain := false, false
		for _, raw := range p.Rows {
			cut = cut || raw[activityTrunc] == "1"
			// A は印 (a_mark。ログインの成功・作った ID などの数) のある行を先に並べる。印の無い行が残っていれば、落ちたのは印の無い行だけ
			plain = plain || num(raw[activityHits]) >= 1 && !(num(raw["a_mark"]) >= 1)
			r, ok := readActivityRow(raw)
			if !ok {
				continue
			}
			if r.auth != "" && r.authVia != "reset" {
				ip := ipString(r.ip)
				if ip == "" {
					ip = "-"
				}
				logins.add(r.authVia, r.auth+"|"+ip)
			}
			if r.signup != "" {
				signups.add(r.via, r.signup)
			}
		}
		logins.put(out.login, p, cut && !plain)
		signups.put(out.signup, p, cut && !plain)
	}
	return out
}

// signupPathOKParts は B の部品ごとの、登録の成功の要求の数。
func signupPathOKParts(spans []store.PartSpan) dayCounts {
	out := dayCounts{}
	for _, p := range spans {
		n, cut, other := 0.0, len(p.Rows) >= MaxRows, false
		for _, r := range p.Rows {
			if isStampRow(r) {
				continue
			}
			cut = cut || r[deniedTrunc] == "1"
			if !isSignupRow(r) {
				other = true // 登録の行は先に並ぶ (BQuery)。束の拒否の行が残っていれば、登録の行は落ちていない
				continue
			}
			if _, _, v, ok := readSignupRow(r); ok {
				n = math.Min(n+v, maxRequestCount)
			}
		}
		day := p.Start.UTC().Format(record.DateLayout)
		out.add(day, okPartKey(okAll, p), n)
		if cut && !other {
			out.add(day, okPartKey(okCut, p), 1)
		}
	}
	return out
}

// loginOKCovered・signupOKCovered は、このソースの A の部品から、ログイン・登録の成功の数を残すか。signupPathOKCovered は B の部品から残すか。
func (c *Collector) loginOKCovered() bool {
	return c.checks.LoginSignupStop.CoversLogin(c.src.ID) && activityAuth(c.prof)
}

func (c *Collector) signupOKCovered() bool {
	return c.checks.LoginSignupStop.CoversSignup(c.src.ID) && !c.signupCovered() && c.prof.req != nil && len(c.prof.req.signupFields) > 0
}

func (c *Collector) signupPathOKCovered() bool {
	return c.checks.LoginSignupStop.CoversSignup(c.src.ID) && c.signupCovered()
}

// emitActivityOKParts は、[from, to) の A の部品から、書いたソースの分だけ日の値を出す。
func (c *Collector) emitActivityOKParts(ctx context.Context, from, to time.Time, sink collect.RecordSink) error {
	login, signup := c.loginOKCovered(), c.signupOKCovered()
	if !login && !signup {
		return nil
	}
	spans, err := c.Parts.PartSpans(ctx, c.src.ID, ActivityPartsQuery, DayStart(from), to.UTC())
	if err != nil {
		return err
	}
	v := activityOKParts(spans)
	if login {
		if err := c.emitOKParts(ctx, sink, record.KindHTTPUserActivity, MetricLoginOKPart, v.login); err != nil {
			return err
		}
	}
	if signup {
		return c.emitOKParts(ctx, sink, record.KindHTTPSignup, MetricSignupOKPart, v.signup)
	}
	return nil
}

// emitSignupPathOKParts は、[from, to) の B の部品から、登録の成功の数を出す。
func (c *Collector) emitSignupPathOKParts(ctx context.Context, from, to time.Time, sink collect.RecordSink) error {
	if !c.signupPathOKCovered() {
		return nil
	}
	spans, err := c.Parts.PartSpans(ctx, c.src.ID, SignupPartsQuery, DayStart(from), to.UTC())
	if err != nil {
		return err
	}
	return c.emitOKParts(ctx, sink, record.KindHTTPSignup, MetricSignupOKPart, signupPathOKParts(spans))
}

func (c *Collector) emitOKParts(ctx context.Context, sink collect.RecordSink, from record.Kind, name string, m dayCounts) error {
	for _, day := range sortedDays(m) {
		for _, k := range sortedNames(m[day]) {
			if err := sink.Emit(ctx, record.Metric{Date: day, Source: c.src.ID, From: from, Metric: name, Key: k, Value: m[day][k]}); err != nil {
				return err
			}
		}
	}
	return nil
}
