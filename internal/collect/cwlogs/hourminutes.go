package cwlogs

import (
	"time"

	"github.com/CircleAround/arata/internal/store"
)

// 時ごとの数を出すチェック (write_repeat・user_watch・signup_burst の方法の偏り、WAF の時の値のチェック) の、その時を何分読んだか (ADR 0187)。
//
// 決定 (ADR 0187):
//   - 15 分の部品で読んだ時だけ出す。読み終えた時も 60 を出す (出さないと、1 時間の部品と見分けられない)。1 時間の部品では 1 行も足さない
//   - 部品の数でなく分で持つ。部品の長さが変わっても、値の意味が変わらない
const (
	// MetricHourMinutes は key = <材料>|<時 00〜23>。その時のうち読んだ分 (15〜60)。
	MetricHourMinutes = "hour_minutes"

	MinutesWrite    = "write_repeat"    // 口を読んだ A の部品 (利用者の単位)
	MinutesWriteIP  = "write_repeat_ip" // 同じく、送り元の単位
	MinutesWatch    = "user_watch"      // A の部品
	MinutesWatchWAF = "user_watch_waf"  // signup_waf の部品
	MinutesSignup   = "signup_via"      // 登録の行を読んだ A の部品
	// 決定 (#384): WAF の 2 つは、まだ収集が出さない (チェックの側だけ先に読めるようにした)
	MinutesWAFLines  = "waf_lines"  // waf_lines の部品 (waf_rule_shift・waf_rule_expect・waf_label_spike・waf_collateral のラベル)
	MinutesWAFBlocks = "waf_blocks" // waf_blocks の部品 (waf_collateral の入口と session)
)

// hourMinutes は、時 → 15 分の部品で読んだ分。
type hourMinutes map[time.Time]float64

func (m hourMinutes) add(p store.PartSpan) {
	if p.Length < time.Hour {
		m[p.Start.UTC().Truncate(time.Hour)] += p.Length.Minutes()
	}
}

// emitDay は日 d の時の分を出す。
func (m hourMinutes) emitDay(d time.Time, material string, emit func(name, key string, v float64) error) error {
	for h := d; h.Before(d.AddDate(0, 0, 1)); h = h.Add(time.Hour) {
		if v := m[h]; v > 0 {
			if err := emit(MetricHourMinutes, material+"|"+h.Format("15"), v); err != nil {
				return err
			}
		}
	}
	return nil
}
