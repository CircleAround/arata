package engine

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/report"
	"github.com/CircleAround/arata/internal/store"
)

// lagNear は、遅れの最大が待つ時間 (ingest_delay) のこの割合以上なら注記を出す線 (ADR 0189)。
const lagNear = 0.5

// ingestLags は、窓 (再走査を含む) に重なる部品で数えた行の、届くまでの遅れ (日の値から。この run で読んだ分だけでなく、前の回に読んだ分も見る。ADR 0189)。
// ソースは設定の順、クエリは名前の順。
func (e *Engine) ingestLags(ctx context.Context, w collect.Window) ([]report.IngestLag, error) {
	from := w.Start().UTC()
	l, err := e.st.Metrics(ctx, store.MetricFilter{Metric: cwlogs.MetricIngestLagMax, From: from.Format(record.DateLayout), To: w.To.UTC().Format(record.DateLayout)})
	if err != nil {
		return nil, err
	}
	var out []report.IngestLag
	for _, src := range e.cfg.Sources {
		wait, byQuery := src.IngestDelay, map[string]*report.IngestLag{}
		for _, m := range l {
			p, ok := cwlogs.ParseIngestLag(m)
			if m.Source != src.ID || !ok || !p.Start.Before(w.To) || !p.Start.Add(p.Length).After(from) {
				continue
			}
			v := byQuery[p.Query]
			if v == nil {
				v = &report.IngestLag{Source: src.ID, Query: p.Query, WaitSeconds: wait.Seconds(), MaxSeconds: -1}
				byQuery[p.Query] = v
			}
			v.Parts++
			if p.Lag > wait {
				v.LateParts++
			}
			if at := ts(p.Start); p.Lag.Seconds() > v.MaxSeconds || p.Lag.Seconds() == v.MaxSeconds && at < v.MaxPart {
				v.MaxSeconds, v.MaxPart = p.Lag.Seconds(), at
			}
		}
		names := make([]string, 0, len(byQuery))
		for n := range byQuery {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			out = append(out, *byQuery[n])
		}
	}
	return out, nil
}

// lagNotes は、遅れが待つ時間に近づいた・超えたソースの注記 (人が読む文。ソースごとに、遅れの大きいクエリの 1 行)。
func lagNotes(l []report.IngestLag) []string {
	var out []string
	top := map[string]report.IngestLag{}
	var order []string
	for _, v := range l {
		t, ok := top[v.Source]
		if !ok {
			order = append(order, v.Source)
		}
		if !ok || v.MaxSeconds > t.MaxSeconds {
			top[v.Source] = v
		}
	}
	for _, id := range order {
		v := top[id]
		if v.MaxSeconds <= 0 || v.MaxSeconds < v.WaitSeconds*lagNear {
			continue
		}
		state := "に近い"
		if v.LateParts > 0 {
			state = fmt.Sprintf("を超えた (超えた部品は %d / %d)。数えていない行がありうる", v.LateParts, v.Parts)
		}
		out = append(out, fmt.Sprintf("%s は、ログの行が届くまでの遅れの最大が %s で、読むまでに待つ時間 (ingest_delay) の %s %s (クエリ %s、%s からの部品)。続くなら ingest_delay を延ばす",
			v.Source, lagText(v.MaxSeconds), lagText(v.WaitSeconds), state, v.Query, v.MaxPart))
	}
	return out
}

func lagText(seconds float64) string {
	return time.Duration(seconds * float64(time.Second)).Round(time.Second).String()
}
