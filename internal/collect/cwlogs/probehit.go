package cwlogs

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// 探索のパスに、アプリが成功の応答を返した数 (probe_paths.hits。ADR 0181)。
//
// 決定:
//   - 解釈率のクエリ (HTTPLinesQuery) は、もともと日 × ステータス × 探索のパスを全部のステータスで返す。その行を使うだけで、クエリの文も本数も読む量も変えない
//   - 鍵の頭に設定の定義 (ProbeHitDef) を付ける。設定を変えた日に、前の設定で数えた値を混ぜない
//   - 行数の上限で切れた日は、件数の少ない当たりが落ちているので、印を ProbeHitCut にする
//   - 当たったパスは接頭辞ごとに名前の順で MaxProbeHitPaths まで残す。1 日の中で当たりは増えるだけなので、後から入る物は必ず新しいパスになる
const (
	MetricProbeHitStatus = "probe_hit_status" // key = <定義>|<ステータス>|<接頭辞>。当たりの件数
	MetricProbeHitPath   = "probe_hit_path"   // key = <定義>|<パス>。当たったパスの件数 (接頭辞ごとに MaxProbeHitPaths まで)
	MetricProbeHitPaths  = "probe_hit_paths"  // key = <定義>|<接頭辞>。当たったパスの種類の数
	MetricProbeHitDenied = "probe_hit_denied" // key = <定義>|<接頭辞>。同じ接頭辞の探索 (probe_paths.statuses) の件数
	MetricProbeHitRead   = "probe_hit_read"   // key = <定義>。読んだ日の印 (ProbeHitWhole か ProbeHitCut)

	ProbeHitWhole = 1
	ProbeHitCut   = 2

	// MaxProbeHitPaths は接頭辞ごとに残す当たったパスの数。
	MaxProbeHitPaths = 20
)

// ProbeHitDef は当たりの数え方の定義の印。
func ProbeHitDef(pp config.ProbePaths) string {
	if pp.Hits == nil {
		return ""
	}
	sorted := func(l []string) string {
		l = append([]string(nil), l...)
		sort.Strings(l)
		return strings.Join(l, "\n")
	}
	return shortDef([]string{sorted(intsToStrings(pp.Hits.Statuses)), sorted(pp.HitPaths()), sorted(pp.ExcludePaths), sorted(intsToStrings(pp.Statuses))})
}

func (c *Collector) emitProbeHits(ctx context.Context, name string, rows []map[string]string, from, to time.Time, sink collect.RecordSink) error {
	pp := c.checks.ProbePaths
	def := ProbeHitDef(pp)
	if def == "" {
		return nil
	}
	cut, err := c.cutDaysOf(ctx, name, from, to)
	if err != nil {
		return err
	}
	status, denied, read := dayCounts{}, dayCounts{}, dayCounts{}
	paths := map[string]map[string]map[string]float64{} // 日 → 接頭辞 → パス
	for _, r := range rows {
		day, ok := parseDay(r["day"])
		if !ok {
			continue
		}
		if read[day] == nil {
			v := float64(ProbeHitWhole)
			if cut[day] {
				v = ProbeHitCut
			}
			read.add(day, def, v)
		}
		prefix, n := pp.HitPrefix(r["probe_path"]), c.rowCount(r)
		if r["probe_path"] == "" || prefix == "" || !(n > 0) {
			continue
		}
		st, err := strconv.Atoi(r["status"])
		switch {
		case err != nil:
		case statusIn(r["status"], pp.Hits.Statuses):
			status.add(day, def+"|"+strconv.Itoa(st)+"|"+prefix, n)
			if paths[day] == nil {
				paths[day] = map[string]map[string]float64{}
			}
			if paths[day][prefix] == nil {
				paths[day][prefix] = map[string]float64{}
			}
			paths[day][prefix][Mask(r["probe_path"])] += n
		case statusIn(r["status"], pp.Statuses):
			denied.add(day, def+"|"+prefix, n)
		}
	}
	kept, kinds := dayCounts{}, dayCounts{}
	for day, byPrefix := range paths {
		for prefix, m := range byPrefix {
			kinds.add(day, def+"|"+prefix, float64(len(m)))
			names := make([]string, 0, len(m))
			for p := range m {
				names = append(names, p)
			}
			sort.Strings(names)
			for _, p := range names[:min(len(names), MaxProbeHitPaths)] {
				kept.add(day, def+"|"+p, m[p])
			}
		}
	}
	return c.emitGapCounts(ctx, sink, record.KindHTTPAccess, gapCounts{MetricProbeHitStatus, status}, gapCounts{MetricProbeHitPath, kept},
		gapCounts{MetricProbeHitPaths, kinds}, gapCounts{MetricProbeHitDenied, denied}, gapCounts{MetricProbeHitRead, read})
}

// cutDaysOf は、クエリ name の結果が行数の上限で切れた日。
func (c *Collector) cutDaysOf(ctx context.Context, name string, from, to time.Time) (map[string]bool, error) {
	if !c.hourly() {
		return c.cutDays[name], nil
	}
	spans, err := c.Parts.PartSpans(ctx, c.src.ID, name, DayStart(from), to)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, s := range spans {
		if partTruncatedMinutes(s.Rows, s.Length) > 0 {
			out[s.Start.UTC().Format(record.DateLayout)] = true
		}
	}
	return out, nil
}

// markCut は、日の頭から読む読み方で、クエリ name の [from, to) が行数の上限で切れた事を覚える。
func (c *Collector) markCut(name string, from, to time.Time) {
	if c.cutDays == nil {
		c.cutDays = map[string]map[string]bool{}
	}
	if c.cutDays[name] == nil {
		c.cutDays[name] = map[string]bool{}
	}
	for d := DayStart(from); d.Before(to); d = d.AddDate(0, 0, 1) {
		c.cutDays[name][d.Format(record.DateLayout)] = true
	}
}
