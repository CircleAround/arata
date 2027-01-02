package cwlogs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// 終わっていない時を 15 分ずつ先に読む (parts: 15m の wafv2 のソース。ADR 0190)。
//
// 決定:
//   - 先に読むのは waf_lines と、waf_collateral に入口か session を書いたときの waf_blocks だけ。ほかのクエリは途中の数で知らせるチェックが無い
//   - 先に読んだ行は、別の名前 (<クエリ>_early) の 15 分の部品に置く。時が終わったら、足りない 15 分だけを読み、今までと同じ 1 時間の部品 1 つにまとめる。
//     日の値・解釈率・読み終えた印・ソースの位置は 1 時間の部品だけを見るので、何も変えない。前の版に戻しても、部品の長さがぶつからない
//   - 先に読んだ 15 分が 1 つも無い時 (追いつき・1 時間ごとの回) は、今までどおり 1 時間を 1 本で読む
//   - 先に読んだ行から出すのは時の値と、読んだ分 (hour_minutes) だけ。減りの材料になる読み終えた印は出さない
//   - クエリの文が変わったら (設定・版)、先に読んだ 15 分を使わずに読み直す (1 つの時に、列の違う行を混ぜない)
const (
	earlySuffix = "_early"
	earlyHash   = "_eh" // 先に読んだ部品の印の行: クエリの文の要約
	earlyCut    = "_ec" // 同じ行: 行数の上限に当たったまま使った長さ (秒)
	earlyMade   = "_em" // 1 時間の部品に書き添える行: 先に読んだ時か
)

// earlyValues は、途中の時に出してよい日の値 (時の値だけ)。
var earlyValues = []string{
	MetricWAFRuleHour, MetricWAFLabelHour, MetricWAFLabelActionHour, MetricWAFLabelRuleHour, MetricWAFExpectRuleHour, MetricWAFExpectPassHour,
	MetricWAFCollateralEndpoint, MetricWAFCollateralEndpointIPs, MetricWAFCollateralSession, MetricWAFCollateralSessionIPs,
	MetricWAFCollateralSessionExcluded, MetricWAFCollateralSessionExcludedIPs, MetricWAFCollateralSessionBlockIPs, MetricWAFCollateralStoppedIP,
}

// earlySink は earlyValues だけを通す。
type earlySink struct{ collect.RecordSink }

func (s earlySink) Emit(ctx context.Context, r record.Record) error {
	if m, ok := r.(record.Metric); !ok || !slices.Contains(earlyValues, m.Metric) {
		return nil
	}
	return s.RecordSink.Emit(ctx, r)
}

// earlyMaterial は、q を先に読むなら hour_minutes の材料の名前、読まないなら ""。
func (c *Collector) earlyMaterial(q MergedQuery) string {
	if c.prof.Yields != record.KindWAFAction || !c.src.CollectHourly() || c.src.PartLength() != store.PartQuarter {
		return ""
	}
	switch strings.TrimSuffix(q.Name, streamPartSuffix) {
	case wafLines:
		return MinutesWAFLines
	case wafBlocks:
		if w := c.checks.WAFCollateral; len(w.Endpoints) > 0 || w.Session.Enabled() {
			return MinutesWAFBlocks
		}
	}
	return ""
}

// EarlyQueries は、先に読むクエリの数 (doctor の費用の行)。
func (c *Collector) EarlyQueries() int {
	n := 0
	for _, q := range c.queries() {
		if c.earlyMaterial(q) != "" {
			n++
		}
	}
	return n
}

func queryHash(q string) string {
	h := sha256.Sum256([]byte(q))
	return hex.EncodeToString(h[:8])
}

// earlyRead は先に読んだ 15 分の部品。
type earlyRead struct {
	rows []map[string]string
	read int // まとめる前の行の数
	cut  time.Duration
}

// earlyParts は [h, to) の先に読んだ部品のうち、今の文で読んだもの。any は、この時を先に読んだことがあるか (使えない部品も数える)。
func (c *Collector) earlyParts(ctx context.Context, q MergedQuery, h, to time.Time) (got map[time.Time]earlyRead, any bool, err error) {
	spans, err := c.Parts.PartSpans(ctx, c.src.ID, q.Name+earlySuffix, h, to)
	if err != nil {
		return nil, false, err
	}
	got = map[time.Time]earlyRead{}
	for _, s := range spans {
		e, ok := earlyRead{}, false
		for _, r := range s.Rows {
			if r[earlyHash] == "" {
				e.rows = append(e.rows, r)
				continue
			}
			ok = r[earlyHash] == queryHash(q.Query)
			e.read = int(num(r[partRows]))
			e.cut = time.Duration(min(max(num(r[earlyCut]), 0), store.PartQuarter.Seconds())) * time.Second
		}
		if ok && s.Length == store.PartQuarter {
			got[s.Start.UTC()] = e
		}
	}
	return got, len(spans) > 0, nil
}

// readEarly は [h, to) の 15 分のうち、まだ読んでいない物を読んで残し、読んだ全部をまとめて返す。
func (c *Collector) readEarly(ctx context.Context, q MergedQuery, h, to time.Time, got map[time.Time]earlyRead) (out earlyRead, err error) {
	for p := h; p.Before(to); p = p.Add(store.PartQuarter) {
		e, ok := got[p]
		if !ok {
			if e, err = c.readQuarter(ctx, q, h, p); err != nil {
				return out, err
			}
			mark := map[string]string{earlyHash: queryHash(q.Query), partRows: strconv.Itoa(e.read), earlyCut: strconv.Itoa(int(e.cut / time.Second))}
			if err := c.Parts.PutPart(ctx, c.src.ID, q.Name+earlySuffix, p, store.PartQuarter, append(slices.Clone(e.rows), mark), c.keepDays(p)); err != nil {
				return out, err
			}
		}
		out.rows, out.read, out.cut = append(out.rows, e.rows...), out.read+e.read, out.cut+e.cut
	}
	return out, nil
}

// readQuarter は q を、時 h の中の 15 分 [p, p+15m) に流す。流した範囲の外の行は捨てる (ADR 0037)。
func (c *Collector) readQuarter(ctx context.Context, q MergedQuery, h, p time.Time) (e earlyRead, err error) {
	end := p.Add(store.PartQuarter)
	var rows []map[string]string
	if q.SubHour {
		prev, err := c.Parts.PartSpans(ctx, c.src.ID, q.Name, h.Add(-time.Hour), h)
		if err != nil {
			return e, err
		}
		// 引き直しの上限 (1 時間に subHourReread) は、4 つの 15 分で分け合う
		if rows, e.cut, err = c.querySpan(ctx, q, p, end, firstWidth(prev), subHourReread/4); err != nil {
			return e, err
		}
	} else {
		if rows, err = c.queryWindow(ctx, q, p, end); err != nil {
			return e, err
		}
		if c.accept(q, p, end, rows) {
			e.cut = store.PartQuarter
		}
		c.takeLag(q, p, store.PartQuarter, rows)
	}
	e.read = len(rows)
	for _, r := range rows {
		if t, ok := rowTime(r); ok && t.Truncate(time.Hour).Equal(h) {
			e.rows = append(e.rows, r)
		}
	}
	if q.SubHour {
		e.rows = c.compactHour(q.Name, e.rows)
	}
	return e, nil
}

// finishEarly は、終わった時 h を、先に読んだ 15 分の続きから読んで 1 時間の部品に残す。先に読んだ物が無ければ done = false (呼び出し側が 1 時間を読む)。
// extra は、その 1 時間の部品に書き添える行 (先に読んだことのある時の印)。
func (c *Collector) finishEarly(ctx context.Context, q MergedQuery, h time.Time) (out earlyRead, extra []map[string]string, done bool, err error) {
	if c.earlyMaterial(q) == "" {
		return out, nil, false, nil
	}
	end := h.Add(time.Hour)
	got, any, err := c.earlyParts(ctx, q, h, end)
	if err != nil {
		return out, nil, false, err
	}
	if any {
		extra = []map[string]string{{earlyMade: "1"}}
	}
	if len(got) == 0 {
		return out, extra, false, nil
	}
	out, err = c.readEarly(ctx, q, h, end, got)
	return out, extra, err == nil, err
}

// dropEarly は、1 時間の部品にまとめた 15 分の行を空にする (2 重に持たない。明示の読み直しで古い行を使わない)。
func (c *Collector) dropEarly(ctx context.Context, q MergedQuery, h time.Time) error {
	spans, err := c.Parts.PartSpans(ctx, c.src.ID, q.Name+earlySuffix, h, h.Add(time.Hour))
	if err != nil {
		return err
	}
	for _, s := range spans {
		if len(s.Rows) == 0 {
			continue
		}
		if err := c.Parts.PutPart(ctx, c.src.ID, q.Name+earlySuffix, s.Start, s.Length, nil, c.keepDays(s.Start)); err != nil {
			return err
		}
	}
	return nil
}

// emitEarlyDone は、先に読んだ時が終わった印 (60 分) を出す。1 時間の部品に残した印から作るので、途中で失敗した後の回でも出る。
func (c *Collector) emitEarlyDone(ctx context.Context, q MergedQuery, from, to time.Time, sink collect.RecordSink) error {
	material := c.earlyMaterial(q)
	if material == "" {
		return nil
	}
	spans, err := c.Parts.PartSpans(ctx, c.src.ID, q.Name, DayStart(from), to)
	if err != nil {
		return err
	}
	for _, s := range spans {
		if !slices.ContainsFunc(s.Rows, func(r map[string]string) bool { return r[earlyMade] != "" }) {
			continue
		}
		at := s.Start.UTC()
		if err := sink.Emit(ctx, c.metric(at.Format(record.DateLayout), MetricHourMinutes, material+"|"+at.Format("15"), time.Hour.Minutes())); err != nil {
			return err
		}
	}
	return nil
}

// collectEarly は、終わっていない時を 15 分ずつ先に読み、時の値と読んだ分を出す。形式の集計が通った後に呼ぶ。
func (c *Collector) collectEarly(ctx context.Context, w collect.Window, sink collect.RecordSink) error {
	qs := c.queries()
	if len(qs) < 2 || !c.hourly() || c.earlyMaterial(qs[0]) == "" || c.limited { // 追いつきの途中では、先の時を読まない
		return nil
	}
	to := minTime(w.To.UTC(), c.Now().UTC().Add(-c.src.IngestDelay)).Truncate(store.PartQuarter)
	h := to.Truncate(time.Hour)
	if !h.Before(to) {
		return nil
	}
	if _, reason := c.queryRange(ctx, h, to); reason != "" {
		return nil
	}
	// 過ぎた範囲を指定した収集 (collect --window など) で、読み終えた時を途中の数に戻さない
	if spans, err := c.Parts.PartSpans(ctx, c.src.ID, qs[0].Name, h, h.Add(time.Hour)); err != nil || len(spans) > 0 {
		return err
	}
	// coverage の形式の数は、終わった時だけで数える
	defer func(st *collect.FormatStats) { c.stats = st }(c.stats)
	c.stats = &collect.FormatStats{Source: c.src.ID}
	read := func(q MergedQuery) ([]map[string]string, error) {
		got, _, err := c.earlyParts(ctx, q, h, to)
		if err != nil {
			return nil, err
		}
		e, err := c.readEarly(ctx, q, h, to, got)
		return e.rows, err
	}
	minutes := func(q MergedQuery) error {
		return sink.Emit(ctx, c.metric(h.Format(record.DateLayout), MetricHourMinutes, c.earlyMaterial(q)+"|"+h.Format("15"), to.Sub(h).Minutes()))
	}
	rows, err := read(qs[0])
	if err != nil {
		return err
	}
	if c.prof.marked().streamAxis {
		rows, _ = splitStream(rows, c.prof.streamPrefix) // 外の行の知らせは、時が終わってから出す
	}
	if _, broken := c.brokenDay(linesByDay(rows)); broken {
		// 途中の行だけでは止めない。時が終わってから、その日の全部の行で判定する (ADR 0096)
		c.Logger.Info("match rate of the unfinished hour is below expected_match_rate; not using it", "source", c.src.ID, "from", h.Format(time.RFC3339), "to", to.Format(time.RFC3339))
		return nil
	}
	hours := earlySink{sink}
	if err := c.emitWAFRuleHours(ctx, qs[0].Name, rows, h, h, hours); err != nil {
		return err
	}
	if err := c.emitWAFLabels(ctx, rows, hours); err != nil {
		return err
	}
	stamped := rows
	if r := qs[0].stampRow(h, ""); r != nil {
		stamped = append(slices.Clone(rows), r)
	}
	if err := c.emitWAFExpectSpans(ctx, []store.PartSpan{{Start: h, Length: time.Hour, Rows: stamped}}, rows, hours); err != nil {
		return err
	}
	if err := minutes(qs[0]); err != nil {
		return err
	}
	if c.earlyMaterial(qs[1]) == "" {
		return nil
	}
	blocks, err := read(qs[1])
	if err != nil {
		return err
	}
	// CAPTCHA・Challenge は次の時を読み終えるまで数えないので、先には読まない
	if err := c.emitWAFCollateral(ctx, qs, blocks, nil, h, h, hours); err != nil {
		return err
	}
	return minutes(qs[1])
}
