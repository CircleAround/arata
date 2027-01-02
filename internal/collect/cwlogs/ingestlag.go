package cwlogs

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// ログの行が届くまでの遅れ (@ingestionTime − @timestamp) を、読んだ部品ごとに測る (ADR 0189)。
//
// 決定:
//   - 時の部品は、終わってから ingest_delay だけ待って 1 度だけ読む。その後に届いた行は数えない。待つ時間が足りているかを見るため、遅れの最大を 1 列だけ足す
//   - 足すのは、ソースの全体か、部品の長さ (parts) で読む要のクエリだけ (withIngestLag を呼ぶ所)。遅れはログの送り方で決まり、クエリごとには変わらない
//   - 本数も範囲も行の数も変えない。クエリの名前と印の定義 (Def) も変えないので、版を上げても、読み終えた部品は読み直さない
//   - 文の長さの上限を超えるなら足さない (測らないだけ。今まで動いていた設定を、測るために止めない)
//   - 列は部分の行に残さない (値を取り出して外す)。前の版が読んでも、行の形は今までと同じ
//   - 限界: 読んだ時にまだ届いていない行は、列にも出ない。見える遅れは「読んだ時刻 − 出来事の時刻」まで
const (
	// MetricIngestLagMax は key = <クエリの名前>|<部品の始まり HH:MM>|<部品の長さ (分)>。その部品で数えた行の、届くまでの遅れの最大 (秒)。
	MetricIngestLagMax = "ingest_lag_max"

	lagColumn = "lag_ms" // 結果の列 (ミリ秒)
	lagFirst  = "rl_lag" // request_lines の 1 段目の列
	lagExpr   = "max(@ingestionTime - @timestamp)"

	// maxIngestLag は遅れの上限。CloudWatch Logs は 14 日より古い出来事の行を受け付けない。
	maxIngestLag = 14 * 24 * time.Hour
)

// withIngestLag は q の集計に、遅れの最大の列を足す。足すと文の長さの上限を超えるとき・知らない形のときは、q のまま返す。
func withIngestLag(q MergedQuery) MergedQuery {
	lines := strings.Split(q.Query, "\n")
	var stats []int
	for i, l := range lines {
		if strings.HasPrefix(l, "| stats ") {
			stats = append(stats, i)
		}
	}
	add := func(i int, agg string) bool {
		at := strings.LastIndex(lines[i], " by ")
		if at < 0 {
			return false
		}
		lines[i] = lines[i][:at] + ", " + agg + lines[i][at:]
		return true
	}
	ok := false
	switch len(stats) {
	case 1:
		ok = add(stats[0], lagExpr+" as "+lagColumn)
	case 2: // request_lines: 行の時刻は 1 段目でしか使えないので、1 段目で取って 2 段目へ渡す
		ok = add(stats[0], lagExpr+" as "+lagFirst) && add(stats[1], "max("+lagFirst+") as "+lagColumn)
	}
	text := strings.Join(lines, "\n")
	if !ok || len(text) > ListedQueryLen {
		return q
	}
	q.Query = text
	return q
}

// parseLag は遅れの列の値 (ミリ秒) を読む。数でない値は読めない。負 (送る側の時計が進んでいる) は 0、上は maxIngestLag まで (Insights の結果は信用できない入力。ADR 0037)。
func parseLag(s string) (time.Duration, bool) {
	ms, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(ms) || math.IsInf(ms, 0) {
		return 0, false
	}
	return time.Duration(min(max(ms, 0), float64(maxIngestLag.Milliseconds()))) * time.Millisecond, true
}

// takeLag は、部品 [start, start + length) の行から遅れの列を外し、その最大を覚える (列の無い部品は覚えない)。
func (c *Collector) takeLag(q MergedQuery, start time.Time, length time.Duration, rows []map[string]string) {
	name, marked := strings.CutSuffix(q.Name, streamPartSuffix)
	counted := rows
	if marked {
		counted, _ = splitStream(rows, c.prof.streamPrefix) // stream_prefix の外の行は集計に入れないので、遅れにも入れない
	}
	var top time.Duration
	found := false
	for _, r := range counted {
		if d, ok := parseLag(r[lagColumn]); ok {
			top, found = max(top, d), true
		}
	}
	for _, r := range rows {
		delete(r, lagColumn)
	}
	if !found {
		return
	}
	at := start.UTC()
	c.lags = append(c.lags, record.Metric{Date: at.Format(record.DateLayout), Source: c.src.ID, From: c.lagKind(name), Metric: MetricIngestLagMax,
		Key: fmt.Sprintf("%s|%s|%d", name, at.Format("15:04"), int(length/time.Minute)), Value: top.Seconds()})
}

// lagKind は値の From。同じクエリの部品から作るほかの値と同じ種類にする (読んでいない種類を、読んだことにしない)。
func (c *Collector) lagKind(query string) record.Kind {
	switch query {
	case ActivityPartsQuery, WriteIPPartsQuery:
		return record.KindHTTPUserActivity
	case SignupPartsQuery:
		if c.signupSelected() {
			return record.KindHTTPSignup
		}
		return record.KindHTTPDenied
	}
	return c.prof.Yields
}

// emitLags は覚えた遅れを出す。収集が途中で失敗しても、読んだ部品の分は出す (読み終えた部品は読み直さないので、ここで出さないと残らない)。
func (c *Collector) emitLags(ctx context.Context, sink collect.RecordSink) error {
	for _, m := range c.lags {
		if err := sink.Emit(ctx, m); err != nil {
			return err
		}
	}
	c.lags = nil
	return nil
}

// IngestLagPart は MetricIngestLagMax の 1 つの値。
type IngestLagPart struct {
	Query  string
	Start  time.Time
	Length time.Duration
	Lag    time.Duration
}

// ParseIngestLag は日の値を読み直す。形の違う key・値は読めない。
func ParseIngestLag(m record.Metric) (IngestLagPart, bool) {
	f := strings.Split(m.Key, "|")
	if m.Metric != MetricIngestLagMax || len(f) != 3 || f[0] == "" {
		return IngestLagPart{}, false
	}
	start, err := time.Parse(record.DateLayout+" 15:04", m.Date+" "+f[1])
	if err != nil || start.Format("15:04") != f[1] || math.IsNaN(m.Value) || m.Value < 0 || m.Value > maxIngestLag.Seconds() {
		return IngestLagPart{}, false
	}
	p := IngestLagPart{Query: f[0], Start: start, Lag: time.Duration(m.Value * float64(time.Second))}
	switch f[2] {
	case "60":
		p.Length = time.Hour
	case "15":
		p.Length = store.PartQuarter
	}
	if p.Length == 0 || !start.Truncate(p.Length).Equal(start) {
		return IngestLagPart{}, false
	}
	return p, true
}
