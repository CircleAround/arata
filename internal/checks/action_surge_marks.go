package checks

import (
	"context"
	"fmt"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// action_surge の指摘で数えた人を、操作の前の怪しいログインの有無で分ける (ADR 0173)。数えるだけで、重大度・Key・線・出直しの証拠は変えない。
//
// 決定 (ADR 0173):
//   - 印は login_followup の judge に決めさせる (見張りの一覧 watchlist と同じ使い方)。強さの表も、いつもの送り元の表の育て方も、別に持たない
//   - 数えられない設定では、0 ではなく理由 (marked_unknown) を出す。この回に login_followup が走るかは見ない (回によって数が変わらない)

// marked_unknown の語 (機械が読む。playbook に一覧)。
const (
	surgeMarksOff         = "login_followup_off"
	surgeMarksNotCovered  = "source_not_covered"
	surgeMarksNoUserTimes = "details_unknown"
)

// surgeMarks は、数えた人の分け方。4 つの数のうち strong は marked の内訳で、marked + unmarked + unknown は数えた人の数。
type surgeMarks struct {
	reason                            string // 数えられない理由 (marked_unknown の語)
	marked, strong, unmarked, unknown int
}

func (m surgeMarks) put(data map[string]any) {
	if m.reason != "" {
		data["marked_unknown"] = m.reason
		return
	}
	data["marked_users"], data["strongly_marked_users"], data["unmarked_users"], data["unknown_users"] = m.marked, m.strong, m.unmarked, m.unknown
}

// line は要約の文に足す分。数えられない設定では変えない。
func (m surgeMarks) line() string {
	switch {
	case m.reason != "":
		return ""
	case m.unknown > 0:
		return fmt.Sprintf("。うち、怪しいログインの印のある人 %d 人 (分からない人 %d 人)", m.marked, m.unknown)
	}
	return fmt.Sprintf("。うち、怪しいログインの印のある人 %d 人", m.marked)
}

// SetSurgeFollowup は action_surge に、人を分けるのに使う login_followup を渡す (ADR 0173)。ほかの Set* の後に呼ぶ (その時の値を写す)。
func (r *Registry) SetSurgeFollowup() {
	if c, ok := r.byName[actionSurgeName].(ActionSurge); ok {
		c.Followup, _ = r.byName[loginFollowupName].(LoginFollowup)
		r.byName[c.Name()] = c
	}
}

// marksOf は、指摘 h で数えた人を分ける。操作は、人数を数えた窓の中の、確かに在る物だけを見る。
func (c ActionSurge) marksOf(ctx context.Context, q store.Query, al *allowlist.List, src string, h *surgeHit, in *surgeData, k surgeKey, window time.Duration) (surgeMarks, error) {
	switch {
	case c.Followup.Disabled() != "":
		return surgeMarks{reason: surgeMarksOff}, nil
	case !c.Followup.Config.Covers(src):
		return surgeMarks{reason: surgeMarksNotCovered}, nil
	case len(h.crossed) == 0:
		return surgeMarks{reason: surgeMarksNoUserTimes}, nil
	}
	counted := map[string]bool{}
	for _, u := range h.users {
		counted[u] = true
	}
	lo, hi := h.peakAt-window.Milliseconds()+1, h.peakAt
	ops := map[string][]followSpan{}
	for _, cell := range in.cells[k] {
		for _, s := range cell.Sure {
			if counted[cell.User] && s.From >= lo && s.To <= hi {
				ops[cell.User] = append(ops[cell.User], followSpan{s.From / 1000, s.To / 1000})
			}
		}
	}
	after := int64(c.Followup.Config.FollowWindowDuration() / time.Second)
	day := func(sec int64) string { return time.Unix(sec, 0).UTC().Format(record.DateLayout) }
	d, _, err := c.Followup.load(ctx, q, day(lo/1000-after), day(hi/1000), nil)
	if err != nil {
		return surgeMarks{}, err
	}
	tables, err := loadFollowTables(ctx, q, map[string]map[string]bool{src: counted})
	if err != nil {
		return surgeMarks{}, err
	}
	best, maybe := map[string]int{}, map[string]bool{} // 人 → いちばん強い段・印が在るかもしれない
	for _, l := range d.logins {
		if l.source != src || !counted[l.user] || al.SourceIPAllowed(l.ip) {
			continue
		}
		sure, possible := false, false
		for _, o := range ops[l.user] {
			// login_followup と同じ: ログインの行は最初と最後の秒を持ち、どちらかの後の窓に確かに入れば「後の操作」
			sure = sure || o.from >= l.from && o.to <= l.from+after || o.from >= l.to && o.to <= l.to+after
			possible = possible || o.to >= l.from && o.from <= l.to+after
		}
		if !possible {
			continue
		}
		j := c.Followup.judge(l, d, tables[src], al)
		switch {
		case sure && j.stage > 0:
			if b := best[l.user]; b == 0 || j.stage < b {
				best[l.user] = j.stage
			}
		case j.stage > 0 || j.mayStage:
			maybe[l.user] = true
		}
	}
	var out surgeMarks
	for _, u := range h.users {
		switch {
		case best[u] > 0:
			out.marked++
			if best[u] == 1 {
				out.strong++
			}
		case maybe[u] || len(ops[u]) == 0 || !allRead(d, src, ops[u], after):
			out.unknown++
		default:
			out.unmarked++
		}
	}
	return out, nil
}

// allRead は、操作 ops の前の窓の、ログインを全部読んでいるか (読んでいなければ、ログインが無かったとは言えない)。
func allRead(d *followData, src string, ops []followSpan, after int64) bool {
	for _, o := range ops {
		from := o.from - after
		if !spanCovered(d.parts[src], from, o.to) || spanOverlaps(d.cut[src], from, o.to) {
			return false
		}
		for _, sec := range []int64{from, o.to} {
			if d.dropped[src+"|"+time.Unix(sec, 0).UTC().Format(record.DateLayout)] {
				return false
			}
		}
	}
	return true
}
