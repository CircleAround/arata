package cwlogs

import (
	"context"
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// long_activity (人には続けられない長さの連続した書き込み。ADR 0152) の日の値。材料はクエリ A の部品の行だけで、A の文もクエリの本数も変えない。
//
// 決定 (ADR 0152):
//   - 数えるのは、A が今も数えている通った書き込み (a_n_w。2xx と GET・HEAD 以外の 3xx の POST・PUT・PATCH・DELETE。rejected_paths に当たった 3xx は外す)。
//     断られた書き込み (4xx・5xx) と GET は数えない
//   - 同じ時・同じ利用者の行 (送り元などで割れる) は足してから、稼働した時の線 (active_writes) と比べる。線以上の時だけ残す
//   - 利用者の無い行 (IP だけの主体) は対象外。by の付いた要求 (代わりの操作) は A が外している。state の付いた利用者の要求は数える
//   - 除外した利用者 (exempt_users) は、期限の日まで日の値に入れない
//   - 日の値に IP を残さない (key は利用者と時だけ) ので、期限の無い metrics に置く (ADR 0131)
const (
	// MetricLongActivityHour は key = <kind>:<id>|<時 00〜23>。値は、その時の通った書き込みの数 (active_writes 以上の時だけ。日に longActivityHourTop まで)。
	MetricLongActivityHour = "long_activity_hour"
	// MetricLongActivityHoursRead は key = <時>。A の部品を読んだ時の印。値は、行の上限で切れた時が 1、ほかは 0。
	MetricLongActivityHoursRead = "long_activity_hours_read"
	// MetricLongActivityDropped は key = hour。上限を超えて残さなかった (利用者, 時) の数 (0 は出さない)。
	MetricLongActivityDropped = "long_activity_dropped"
	// MetricLongActivityTop は key = <kind>:<id>|<時>|<口>。稼働した時 (long_activity_hour を残した組) の、通った書き込みの多い口 (組ごとに longActivityTopEndpoints まで)。
	// 判定には使わない (finding に「何をしていたか」を添えるため)。口の列のある部品 (write_repeat も書いたソース) だけ。
	MetricLongActivityTop = "long_activity_top"

	LongActivityHourOf = "hour"

	// longActivityHourTop は、1 日に残す (利用者, 時) の組の上限 (書き込みの多い順)。
	longActivityHourTop = 5000

	// longActivityTopEndpoints は、稼働した時 1 つに残す口の数。finding は連続の全部の時を足して 3 つを出すので、それより多く残す。
	longActivityTopEndpoints = 5
)

// longCovered はこのソースの A の行から long_activity の日の値を作るか (config.Config.LongActivitySources と同じ条件)。
func (c *Collector) longCovered() bool {
	return c.checks.LongActivity.Covers(c.src.ID) && c.checks.UserWatchCountsWrites(c.src.ID) && c.checks.ActivitySource(c.src.ID) &&
		c.prof.req != nil && c.prof.req.hasUserField("user_state")
}

func (c *Collector) activityLong() bool {
	return c.selected[record.KindHTTPUserActivity] && c.longCovered()
}

type longSlot struct {
	hour time.Time
	user string
}

// emitLongActivity は [from, to) の A の部品 spans (口の軸を足し戻した後の行) から、読んだ時の印と、稼働した時の書き込みの数を出す。
// raw は足し戻す前の行で、口ごとの数だけに使う (数と判定は spans から。口の列の無い部品では口を出さないだけ)。
func (c *Collector) emitLongActivity(ctx context.Context, from, to time.Time, spans, raw []store.PartSpan, sink collect.RecordSink) error {
	cfg := c.checks.LongActivity
	first := DayStart(from)
	read := map[time.Time]bool{} // 読んだ時 → 切れたか
	writes := map[longSlot]float64{}
	for _, p := range spans {
		h := p.Start.UTC().Truncate(time.Hour)
		if h.Before(first) || !h.Before(to) {
			continue
		}
		cut := read[h]
		for _, raw := range p.Rows {
			cut = cut || raw[activityTrunc] == "1"
		}
		read[h] = cut
		for _, raw := range p.Rows {
			r, ok := readActivityRow(raw)
			if !ok || r.user == "" || !(r.writes >= 1) || !r.t.Truncate(time.Hour).Equal(h) || cfg.Exempt(r.user, h.Format(record.DateLayout)) {
				continue
			}
			k := longSlot{h, r.user}
			if _, seen := writes[k]; !seen && len(writes) >= maxActivityUsers {
				continue
			}
			writes[k] = math.Min(writes[k]+r.writes, maxRequestCount)
		}
	}
	ops := map[writeSlot]float64{}
	for _, p := range raw {
		h := p.Start.UTC().Truncate(time.Hour)
		if h.Before(first) || !h.Before(to) {
			continue
		}
		for _, row := range p.Rows {
			ep := row[activityWriteKey]
			if ep == "" || !ValidWriteEndpoint(ep) {
				continue
			}
			r, ok := readActivityRow(row)
			if !ok || r.user == "" || !(r.writes >= 1) || !r.t.Truncate(time.Hour).Equal(h) || writes[longSlot{h, r.user}] < float64(cfg.ActiveWrites) {
				continue // 稼働した時の口だけを持つ (除外した利用者は writes に無い)
			}
			addLongOp(ops, writeSlot{h, r.user, ep}, r.writes)
		}
	}
	return c.emitLongHours(ctx, sink, longUserNames, cfg.ActiveWrites, first, to, read, writes, ops)
}

// addLongOp は口ごとの書き込みの数を足す (組の数は maxActivityUsers まで)。
func addLongOp(ops map[writeSlot]float64, k writeSlot, n float64) {
	if _, seen := ops[k]; seen || len(ops) < maxActivityUsers {
		ops[k] = math.Min(ops[k]+n, maxRequestCount)
	}
}

// longNames は、1 つの単位 (利用者・送り元) の日の値の名前。
type longNames struct{ hour, read, dropped, top string }

var (
	longUserNames = longNames{MetricLongActivityHour, MetricLongActivityHoursRead, MetricLongActivityDropped, MetricLongActivityTop}
	longIPNames   = longNames{MetricLongActivityIPHour, MetricLongActivityIPHoursRead, MetricLongActivityIPDropped, MetricLongActivityIPTop}
)

// emitLongHours は、読んだ時 read と (単位の値, 時) の通った書き込みの数 writes から、[first, to) の日の値を names の名前で出す (activeWrites 以上の時だけ)。
// ops は口ごとの内訳。残した組の、多い口だけを添える。
func (c *Collector) emitLongHours(ctx context.Context, sink collect.RecordSink, names longNames, activeWrites int, first, to time.Time, read map[time.Time]bool, writes map[longSlot]float64, ops map[writeSlot]float64) error {
	byActive := map[longSlot][]writeSlot{}
	for k := range ops {
		s := longSlot{k.hour, k.user}
		byActive[s] = append(byActive[s], k)
	}
	for d := first; d.Before(to); d = d.AddDate(0, 0, 1) {
		day := d.Format(record.DateLayout)
		emit := func(name, key string, v float64) error {
			return sink.Emit(ctx, record.Metric{Date: day, Source: c.src.ID, From: record.KindHTTPUserActivity, Metric: name, Key: key, Value: v})
		}
		for h := d; h.Before(d.AddDate(0, 0, 1)); h = h.Add(time.Hour) {
			cut, ok := read[h]
			if !ok {
				continue
			}
			mark := 0.0
			if cut {
				mark = 1
			}
			if err := emit(names.read, fmt.Sprintf("%02d", h.Hour()), mark); err != nil {
				return err
			}
		}
		var active []longSlot
		for k, v := range writes {
			if DayStart(k.hour).Equal(d) && v >= float64(activeWrites) {
				active = append(active, k)
			}
		}
		// 書き込みの多い順 (同じなら時・利用者の順) に残す
		sort.Slice(active, func(i, j int) bool {
			a, b := active[i], active[j]
			if x, y := writes[a], writes[b]; x != y {
				return x > y
			}
			if !a.hour.Equal(b.hour) {
				return a.hour.Before(b.hour)
			}
			return a.user < b.user
		})
		if len(active) > longActivityHourTop {
			if err := emit(names.dropped, LongActivityHourOf, float64(len(active)-longActivityHourTop)); err != nil {
				return err
			}
			active = active[:longActivityHourTop]
		}
		for _, k := range active {
			if err := emit(names.hour, fmt.Sprintf("%s|%02d", k.user, k.hour.Hour()), writes[k]); err != nil {
				return err
			}
			top := byActive[k]
			sort.Slice(top, func(i, j int) bool {
				if x, y := ops[top[i]], ops[top[j]]; x != y {
					return x > y
				}
				return top[i].endpoint < top[j].endpoint
			})
			for _, o := range top[:min(len(top), longActivityTopEndpoints)] {
				if err := emit(names.top, fmt.Sprintf("%s|%02d|%s", k.user, k.hour.Hour(), o.endpoint), ops[o]); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
