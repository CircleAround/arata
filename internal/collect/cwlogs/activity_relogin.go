package cwlogs

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/store"
)

// ロック中に外部の ID の連携で入り直した後の、通った要求 (user_inactive_access.relogin。ADR 0123)。部品の行から Go で決める。
//
// 決定 (ADR 0123・0160):
//   - 判定は A の行の単位。行の中の、通った要求の最初の分 (a_tp。無ければ行の最初の分 a_t) が auth 以後、最後の分 (a_t2) が auth + window 以内のときだけ、行の通った数を数える。一部でも外れる行は数えない
//   - 同じソース・同じ利用者・完全に同じ IP の、relogin.via の成功の auth だけ。auth の行の時刻は、最初と最後の分だけを使う (どちらも実際の auth の分)
//   - after_reset.link_change を書いたら、要求の前の ReloginLinkLookback に、その利用者の連携の変更があれば数えない (送り元は問わない)
//   - 材料が欠けたら数えない (critical のまま): 時刻の読めない行。link_change を書いたときは、遡る範囲の読んでいない部品と行の上限に当たった部品、
//     今の入口で読んだ印 (activityLinkRead) の無い行のある部品 (書く前・入口を変える前に読んだ)、覚える数の上限を超えた利用者も
//   - 下げうる行のある利用者の auth と連携の変更だけを覚える。R・N・user_multi_source の材料 (signalInput・multiInput) には混ぜない (読む範囲を広げても、ほかの印を変えない)

// activityLinkRead は、A の部品の行に書き添える、読んだときの連携の変更の入口 (after_reset.link_change) の印 (linkReadMark。annotateActivity)。
// 決定 (2026-12-10): Insights は 0 件の count を "0" でなく列なしで返すので、列の有無では「書く前に読んだ部品」と「変更が 0 件」を見分けられない。
const activityLinkRead = "a_link_read"

// linkReadMark は入口の組の当たり方の短いハッシュ (行と methods の書いた順、1 行にまとめたかによらない。any_extension の有無で変わる。ADR 0124)。
func linkReadMark(eps []config.Endpoint) string {
	var l []string
	for _, e := range eps {
		l = append(l, e.MatchKeys()...)
	}
	sort.Strings(l)
	sum := sha256.Sum256([]byte(strings.Join(l, "\n")))
	return hex.EncodeToString(sum[:4])
}

// timeSpan は [from, to] の分。
type timeSpan struct{ from, to time.Time }

// loginAt は入り直しと認める auth の成功 1 つ。
type loginAt struct {
	t  time.Time
	ip netip.Addr
}

type reloginInput struct {
	cfg    config.Relogin
	window time.Duration
	link   bool                  // 連携の変更を見るか (after_reset.link_change を書いた)
	logins map[string][]loginAt  // 下げうる利用者 → auth の成功 (maxSignalSpans まで。落ちた分は下げない向き)
	links  map[string][]timeSpan // 利用者 → 連携の変更 (かもしれない) 行
	full   map[string]bool       // 連携の変更が maxSignalSpans を超えた利用者 (下げない)
	read   []timeSpan            // 読み切った部品の続き [from, to) (始まりの順)
}

// reloginLook は、読む日の頭の前に遡る長さ。
func reloginLook(cfg config.UserInactiveAccess) time.Duration {
	if !cfg.Relogin.Enabled() {
		return 0
	}
	if len(cfg.AfterReset.LinkChange) == 0 {
		return cfg.Relogin.WindowDuration()
	}
	return max(cfg.Relogin.WindowDuration(), config.ReloginLinkLookback)
}

// newReloginInput は部品 spans (始まりの順) から材料を集める。下げうるのは from 以後の行。links は連携の変更の入口 (空なら見ない)。
func newReloginInput(cfg config.Relogin, links []config.Endpoint, spans []store.PartSpan, from time.Time) *reloginInput {
	in := &reloginInput{cfg: cfg, window: cfg.WindowDuration(), link: len(links) > 0, logins: map[string][]loginAt{}, links: map[string][]timeSpan{}, full: map[string]bool{}}
	users, mark := map[string]bool{}, linkReadMark(links)
	for _, p := range spans {
		partial := false // 連携の変更が無いと言えない部品 (行の無い部品は言える)
		for _, raw := range p.Rows {
			partial = partial || raw[activityTrunc] == "1" || in.link && raw[activityLinkRead] != mark
			if !cfg.Covers(raw["user_state"]) {
				continue
			}
			if r, ok := readActivityRow(raw); ok && in.candidate(r) && !r.t.Before(from) && len(users) < maxActivityUsers {
				users[r.user] = true
			}
		}
		if partial {
			continue
		}
		end := p.Start.Add(p.Length)
		if n := len(in.read); n > 0 && in.read[n-1].to.Equal(p.Start) {
			in.read[n-1].to = end
		} else {
			in.read = append(in.read, timeSpan{p.Start, end})
		}
	}
	if len(users) == 0 {
		return in
	}
	for _, p := range spans {
		for _, raw := range p.Rows {
			if r, ok := readActivityRow(raw); ok {
				in.add(r, users)
			}
		}
	}
	return in
}

// candidate は行 r が、auth と連携の変更しだいで下げうる行か。
func (in *reloginInput) candidate(r activityRow) bool {
	return r.user != "" && in.cfg.Covers(r.state) && r.timed && r.ip.IsValid() && r.passed > r.exempt
}

func (in *reloginInput) add(r activityRow, users map[string]bool) {
	if users[r.auth] && in.cfg.AcceptsVia(r.authVia) && r.timed && r.ip.IsValid() {
		in.login(r.auth, loginAt{r.t, r.ip})
		if !r.tLast.Equal(r.t) {
			in.login(r.auth, loginAt{r.tLast, r.ip})
		}
	}
	if in.link && users[r.user] && !r.noLink {
		sp := timeSpan{r.t, r.tLast}
		if !r.timed {
			h := r.t.Truncate(time.Hour) // 時の中のどこかは分からない
			sp = timeSpan{h, h.Add(time.Hour)}
		}
		if len(in.links[r.user]) >= maxSignalSpans {
			in.full[r.user] = true
			return
		}
		in.links[r.user] = append(in.links[r.user], sp)
	}
}

func (in *reloginInput) login(user string, l loginAt) {
	if len(in.logins[user]) < maxSignalSpans {
		in.logins[user] = append(in.logins[user], l)
	}
}

// passed は行 r の、入り直しの後に通った要求の数 (除外の入口の分は先に引く。下げない行は 0)。
func (in *reloginInput) passed(r activityRow) float64 {
	if in == nil || !in.candidate(r) || !in.loggedIn(r) || in.link && in.linkChanged(r) {
		return 0
	}
	return r.passed - r.exempt
}

// loggedIn は、行 r の通った要求の全体 (最後は行の最後) が、同じ利用者・同じ IP の 1 つの auth の成功から window の中か。同じ分の中の前後は見分けない (時刻は分に丸めてある)。
func (in *reloginInput) loggedIn(r activityRow) bool {
	for _, l := range in.logins[r.user] {
		if l.ip == r.ip && !r.passedFrom.Before(l.t) && !r.tLast.After(l.t.Add(in.window)) {
			return true
		}
	}
	return false
}

// linkChanged は、行 r の要求 (拒まれた要求を含む) の前の ReloginLinkLookback に、その利用者の連携の変更があったか、無かったと言えないか。
func (in *reloginInput) linkChanged(r activityRow) bool {
	from := r.t.Add(-config.ReloginLinkLookback)
	if in.full[r.user] || !in.known(from, r.tLast) {
		return true
	}
	for _, l := range in.links[r.user] {
		if !l.from.After(r.tLast) && !l.to.Before(from) {
			return true
		}
	}
	return false
}

// known は [from, to] の部品を、行を落とさずに全部読んであるか。
func (in *reloginInput) known(from, to time.Time) bool {
	for _, s := range in.read {
		if !from.Before(s.from) && to.Before(s.to) {
			return true
		}
	}
	return false
}

// noLinkChange は、A の行 r に連携の変更の通った要求が無いか。0 件の列は無い。数でない値・負の値は、無いと言えない。
// 今の入口で読んだ行かは、部品の単位で見る (newReloginInput)。
func noLinkChange(r map[string]string) bool {
	s := r[AfterCol("link_change")]
	if s == "" {
		return true
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	return err == nil && v >= 0 && v < 1
}
