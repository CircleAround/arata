package checks

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/store"
)

// session の行で止めた送り元に、ログイン中の人がいたか (session.signed_in。ADR 0158)。
//
// 決定:
//   - 送り元を、いた (その日か前の lookback_days 日に、ログイン中の利用者の通った要求がある)・いない・分からないに分ける。
//     いないと言えるのは、前の日の全部の時と、その日の止めた時までを、全部のソースで切れずに読み終え、どの日にも利用者が 1 人はいるときだけ
//   - 時の数から、いない送り元の分だけを引く。引く元は時の数そのものなので、残さなかった送り元・値の無い送り元は、分からない側 (下げない側) に残る
//   - 引いても行の線を超えるなら重大度は行に書いたまま。超えなければ、absent: lower のときだけ 1 段下げる (既定の keep は数を添えるだけ)。
//     同じ日に線を超える時が 1 つでもあれば下げない
//   - 送り元の値は data にも報告の文にも出さない (件数だけ)

// collSigned は signed_in の材料。
type collSigned struct {
	sources []string
	back    int
	present map[string]map[string]bool       // 日 → ログイン中の人がいた送り元
	users   map[[2]string]bool               // (ソース, 日) → 利用者が 1 人でもいた
	read    map[collSlot]bool                // (ソース, 日, 時) → 切れずに読み終えた
	stopped map[string]map[string][2]float64 // <WAF のソース>|<行>|<日>|<時> → 送り元 → [止めた要求, 解けなかった組]
}

func (c WAFCollateral) loadSigned(ctx context.Context, q store.Query, from, to string) (*collSigned, error) {
	s := c.Config.Session.SignedIn
	if !c.Config.Session.Enabled() || !s.Enabled() {
		return nil, nil
	}
	out := &collSigned{sources: s.Sources, back: s.LookbackDays, present: map[string]map[string]bool{}, users: map[[2]string]bool{},
		read: map[collSlot]bool{}, stopped: map[string]map[string][2]float64{}}
	first := addDays(from, -s.LookbackDays)
	rows, err := q.IPUserDays(ctx, first, to)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		if !slices.Contains(s.Sources, r.Source) || r.Users < 1 {
			continue
		}
		if out.present[r.Date] == nil {
			out.present[r.Date] = map[string]bool{}
		}
		out.present[r.Date][r.IP] = true
		out.users[[2]string{r.Source, r.Date}] = true
	}
	ms, err := q.Metrics(ctx, store.MetricFilter{Metric: cwlogs.MetricWAFCollateralUsersRead, From: first, To: to, Sources: s.Sources})
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		if validHour(m.Key) && m.Value == 0 {
			out.read[collSlot{m.Source, m.Date, m.Key}] = true
		}
	}
	for i, metric := range []string{cwlogs.MetricWAFCollateralStoppedIP, cwlogs.MetricWAFCollateralUnsolvedIP} {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: metric, From: from, To: to, Sources: c.Sources})
		if err != nil {
			return nil, err
		}
		for _, m := range ms {
			p := strings.SplitN(m.Key, "|", 3)
			v, ok := collValue(m.Value)
			if len(p) != 3 || !validHour(p[1]) || !ok || v == 0 {
				continue
			}
			k := stoppedKey(m.Source, p[0], m.Date, p[1])
			if out.stopped[k] == nil {
				out.stopped[k] = map[string][2]float64{}
			}
			x := out.stopped[k][p[2]]
			x[i] = v
			out.stopped[k][p[2]] = x
		}
	}
	return out, nil
}

func stoppedKey(src, line, date, hour string) string {
	return src + "|" + line + "|" + date + "|" + hour
}

// complete は、日 d の時 h に止めた送り元を「いない」と言えるだけ、アプリのログを読み終えているか。
func (s *collSigned) complete(d, h string) bool {
	for _, src := range s.sources {
		for i := 0; i <= s.back; i++ {
			day := addDays(d, -i)
			if !s.users[[2]string{src, day}] {
				return false // 値の無い日と、利用者が 1 人もいない日 (アプリに誰も届いていない)
			}
			for _, hh := range hoursOfDay {
				if i == 0 && hh > h {
					break
				}
				if !s.read[collSlot{src, day, hh}] {
					return false
				}
			}
		}
	}
	return true
}

// seen は、日 d か前の back 日に、送り元 ip でログイン中の人がいたか。
// fresh は、その日だけにいた (前の日には、いたと分からない) か。弱い所 (初めての送り元の人が最初の要求で止まると、いなかったに見える) の大きさを見る材料。
func (s *collSigned) seen(d, ip string) (ok, fresh bool) {
	for i := s.back; i >= 0; i-- {
		if s.present[addDays(d, -i)][ip] {
			return true, i == 0
		}
	}
	return false, false
}

// apply は、行 line の日 d の時 h の数 b に、いた・いない・分からない送り元の数を足し、いない送り元を引いた数を返す。
func (s *collSigned) apply(in *collInput, waf []string, line, d, h string, b collHour) (out, rest collHour) {
	complete := s.complete(d, h)
	rest = b
	var in1, no, fresh float64
	for _, src := range waf {
		ready := in.ready(src, d, h)
		rows := s.stopped[stoppedKey(src, line, d, h)]
		var n [2]float64
		for _, v := range rows {
			n[0] += v[0]
			n[1] += v[1]
		}
		// 送り元ごとの和が時の数より多ければ、2 つの値が食い違っている (古い値など)。何も引かない
		fits := n[0] <= b.Blocked && (!ready || n[1] <= b.UnsolvedIPs)
		for ip, v := range rows {
			if !ready {
				v[1] = 0
			}
			if v[0]+v[1] == 0 {
				continue
			}
			ok, today := s.seen(d, ip)
			switch {
			case ok:
				in1++
				if today {
					fresh++
				}
			case complete && fits:
				no++
				rest.Count -= v[0] + v[1]
				rest.IPs--
			}
		}
	}
	b.SignedIn, b.NoUser = min(in1, b.IPs), min(no, b.IPs)
	b.SignedInToday = min(fresh, b.SignedIn)
	b.UnknownIPs = max(b.IPs-b.SignedIn-b.NoUser, 0)
	return b, rest
}

// lowered は 1 段下げた重大度 (session の行は medium か high)。
func lowered(sev string) string {
	if sev == "high" {
		return "medium"
	}
	return "low"
}

// signedText は報告の文に足す部分。over は鳴らした時。
// absent は鳴らした時が全部、いなかった送り元を除くと線を超えない時か。lower は設定で下げるか。
func signedText(over map[string]collHour, absent, lower bool) string {
	var in, no, unknown float64
	for _, b := range over {
		in, no, unknown = in+b.SignedIn, no+b.NoUser, unknown+b.UnknownIPs
	}
	s := fmt.Sprintf("。止めた送り元 (時ごとの計 %.0f) のうち、その日か前の日にログイン中の人がいたのは %.0f、いなかったのは %.0f", in+no+unknown, in, no)
	if unknown > 0 {
		s += fmt.Sprintf("、分からないのは %.0f", unknown)
	}
	switch {
	case absent && lower:
		s += "。いなかった送り元を除くと線を超えないので、重大度を 1 段下げた"
	case absent:
		s += "。いなかった送り元を除くと線を超えない (自動の読み取りを正しく止めた見込みがある)"
	}
	return s
}

// unreadNote は、アプリのログを読み終えていないので下げられなかった時の注記。
func unreadNote(name, d string, hours []string) string {
	return fmt.Sprintf("%s: session の行 %s の %s の時 %s は、signed_in のソースのログを止めた時まで読み終えていない (か、行の上限で切れた、利用者が 1 人もいない日がある) ので、ログイン中の人がいたかは分からない。いなかったとは数えていない",
		wafCollateralName, name, d, strings.Join(hours, "・"))
}
