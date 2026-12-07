package cwlogs

import (
	"context"
	"sort"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// SuspensionStore は凍結の状態の置き場所 (store.Store.ApplySuspensions。ADR 0106 の 2 節)。
type SuspensionStore interface {
	ApplySuspensions(ctx context.Context, source, date string, evs []store.SuspensionEvent, keepFrom time.Time) (int, error)
}

// applySuspensions は日 day の凍結の材料を表 suspension_open に当てる (ストアがあるときだけ)。保持の期間を過ぎて消した、
// 解除されていない凍結があれば、その数を日の値 suspension_open_dropped に残す (0 は書かない。同じ日の後の回が 0 で上書きしない)。
func (c *Collector) applySuspensions(ctx context.Context, day string, s *collect.SuspensionStats, sink collect.RecordSink) error {
	if c.Suspensions == nil {
		return nil
	}
	d, err := time.Parse(record.DateLayout, day)
	if err != nil {
		return nil
	}
	ids := make([]string, 0, len(s.Targets))
	for id := range s.Targets {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	evs := make([]store.SuspensionEvent, 0, len(ids))
	for _, id := range ids {
		tg := s.Targets[id]
		kind := tg.ByKind
		if kind == "" {
			kind = otherKey // release だけの日 (種類は表の既存の行のものを使う。開く行ではない)
		}
		evs = append(evs, store.SuspensionEvent{ID: id, ByKind: kind, LockFirst: tg.LockFirst, LockLast: tg.LockLast, ReleaseLast: tg.ReleaseLast})
	}
	var keep time.Time
	if c.SuspensionRetentionDays > 0 {
		keep = d.AddDate(0, 0, -c.SuspensionRetentionDays)
	}
	dropped, err := c.Suspensions.ApplySuspensions(ctx, c.src.ID, day, evs, keep)
	if err != nil || dropped <= 0 {
		return err
	}
	return sink.Emit(ctx, record.Metric{Date: day, Source: c.src.ID, From: record.KindHTTPUser, Metric: MetricSuspensionOpenDropped, Value: float64(dropped)})
}
