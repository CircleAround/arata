package checks

import (
	"context"
	"fmt"
	"reflect"
	"strings"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// 15 分の部品で読んだ、終わっていない時の数 (ADR 0187)。
//
// 決定 (ADR 0187):
//   - 60 分を読み終えていない時には、by_hour に partial と読んだ分 (minutes) を付け、見出しに「14 時は途中 (15 分ぶん)」と書く
//   - 前に知らせた数を書き換えるのは、前が partial で、今回が同じか長く読めた時だけ。読み終えた時の数は、ADR 0159 のとおり変えない
//   - 2 つ以上のソースを足すチェックは、最も読めていないソースで決める (片方をまだ読んでいなければ途中)
//   - 1 時間の部品では印が付かない (材料の行が無い)。見出しも data も変わらない

const fullHour = 60.0

// hourPart は by_hour の 1 つに埋め込む、途中の印。
type hourPart struct {
	Partial bool    `json:"partial,omitempty"`
	Minutes float64 `json:"minutes,omitempty"` // 読んだ分 (partial のときだけ。0 は、足すソースの 1 つをまだ読んでいない)
}

func (p hourPart) readPart() hourPart { return p }

// length は読んだ分 (終わっていれば 60)。
func (p hourPart) length() float64 {
	if p.Partial {
		return p.Minutes
	}
	return fullHour
}

func (p hourPart) valid() bool {
	if p.Partial {
		return p.Minutes >= 0 && p.Minutes < fullHour
	}
	return p.Minutes == 0
}

type partHour interface{ readPart() hourPart }

func partOf(minutes float64) hourPart {
	if minutes < fullHour {
		return hourPart{Partial: true, Minutes: minutes}
	}
	return hourPart{}
}

// shorter は p と q の、読めていない方。
func (p hourPart) shorter(q hourPart) hourPart {
	if q.length() < p.length() {
		return q
	}
	return p
}

// refreshHour は、前に知らせた時 old を今回の x にするか。old が途中で、x が同じか長く読めていて、中身が違うときだけ。
func refreshHour[T any](old, x T) (T, bool) {
	o, ok := any(old).(partHour)
	if !ok || !o.readPart().Partial || any(x).(partHour).readPart().length() < o.readPart().length() {
		return old, false
	}
	if k, ok := any(x).(interface{ keepFrom(T) T }); ok {
		x = k.keepFrom(old)
	}
	return x, !reflect.DeepEqual(old, x)
}

// partialText は見出しに足す文 (途中の時が無ければ空)。
func partialText[T partHour](by map[string]T) string {
	var out []string
	for _, h := range sortedHours(by) {
		p := by[h].readPart()
		switch {
		case !p.Partial:
		case p.Minutes > 0:
			out = append(out, fmt.Sprintf("%s 時は途中 (%.0f 分ぶん)", h, p.Minutes))
		default:
			out = append(out, h+" 時は途中")
		}
	}
	if len(out) == 0 {
		return ""
	}
	return "。" + strings.Join(out, "、")
}

// minutesRead は 15 分の部品で読んだ分: 日|時 → ソース → 分。
type minutesRead map[string]map[string]float64

// loadMinutes は材料 material の、from から to の日の分を読む。
func loadMinutes(ctx context.Context, q store.Query, material, from, to string) (minutesRead, error) {
	ms, err := q.Metrics(ctx, store.MetricFilter{Metric: cwlogs.MetricHourMinutes, From: from, To: to})
	if err != nil {
		return nil, err
	}
	out := minutesRead{}
	for _, m := range ms {
		out.add(m, material)
	}
	return out, nil
}

func (r minutesRead) add(m record.Metric, material string) {
	mat, hour, _ := strings.Cut(m.Key, "|")
	if mat != material || !validHour(hour) || !(m.Value > 0 && m.Value <= fullHour) {
		return
	}
	k := m.Date + "|" + hour
	if r[k] == nil {
		r[k] = map[string]float64{}
	}
	r[k][m.Source] = m.Value
}

// of は (日, 時) の途中の印。sources は足すソース、whole はソースがその時を 1 時間の部品で読み終えたか。
// 15 分の部品で読んだソースが 1 つも無い時は、途中にしない。
func (r minutesRead) of(date, hour string, sources map[string]bool, whole func(src string) bool) hourPart {
	got := r[date+"|"+hour]
	var out hourPart
	quarter := false // 足すソースの中に、15 分の部品で読んだものがあるか (ほかのソースの分には引かれない)
	for src := range sources {
		_, ok := got[src]
		quarter = quarter || ok
	}
	for src := range sources {
		v, ok := got[src]
		switch {
		case !quarter:
		case ok:
			out = out.shorter(partOf(v))
		case !whole(src):
			out = out.shorter(partOf(0))
		}
	}
	return out
}

// wafHours は、wafv2 のソースの、時の途中の印 (waf_rule_shift・waf_rule_expect・waf_label_spike・waf_collateral)。
type wafHours struct {
	minutes minutesRead
	whole   map[collSlot]bool // 1 時間の部品で読んだ時 (読み終えた印か、時の行がある)
}

// loadWAFHours は材料 material の、from から to の日の途中の印の材料を読む。15 分の部品が 1 つも無ければ、読むのは hour_minutes だけ。
func loadWAFHours(ctx context.Context, q store.Query, material, from, to string) (wafHours, error) {
	out := wafHours{whole: map[collSlot]bool{}}
	var err error
	if out.minutes, err = loadMinutes(ctx, q, material, from, to); err != nil || len(out.minutes) == 0 {
		return out, err
	}
	// 行数の上限で切れた時は waf_rule_hours_read が無いので、行でも見る
	marks := []string{cwlogs.MetricWAFRuleHoursRead, cwlogs.MetricWAFRuleHour}
	if material == cwlogs.MinutesWAFBlocks {
		marks = []string{cwlogs.MetricWAFCollateralHoursRead}
	}
	for _, name := range marks {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: name, From: from, To: to})
		if err != nil {
			return out, err
		}
		for _, m := range ms {
			if h := m.Key[strings.LastIndex(m.Key, "|")+1:]; validHour(h) {
				out.whole[collSlot{m.Source, m.Date, h}] = true
			}
		}
	}
	return out, nil
}

// of は (日, 時) の、足すソース sources の途中の印。
func (w wafHours) of(date, hour string, sources []string) hourPart {
	set := make(map[string]bool, len(sources))
	for _, s := range sources {
		set[s] = true
	}
	return w.minutes.of(date, hour, set, func(src string) bool { return w.whole[collSlot{src, date, hour}] })
}
