package engine

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/ipranges"
	"github.com/CircleAround/arata/internal/report/schema"
)

// LoadIPRanges は設定の ip_ranges (ADR 0095) を読む。書いていなければ nil。読めない・形が違えばエラー (run・doctor・config check は止める)。
func LoadIPRanges(cfg *config.Config) (*ipranges.Table, error) {
	if cfg.IPRanges == "" {
		return nil, nil
	}
	f, err := os.Open(cfg.IPRanges)
	if err != nil {
		return nil, fmt.Errorf("ip_ranges: %w (make it with arata ipranges build, or remove ip_ranges from the config)", err)
	}
	defer f.Close()
	return ipranges.Parse(f)
}

// ipRangesSources は run の記録 (stats と report.json の coverage.ip_ranges) に出す一覧の版。一覧が無ければ nil。
func (e *Engine) ipRangesSources() []schema.IPRangesSource {
	return IPRangesSources(e.ranges)
}

// IPRangesSources は一覧の事業者ごとの元の版 (事業者の名前の順)。nil なら nil。
func IPRangesSources(t *ipranges.Table) []schema.IPRangesSource {
	if t == nil {
		return nil
	}
	out := []schema.IPRangesSource{}
	for _, s := range t.Sources() {
		out = append(out, schema.IPRangesSource{Provider: s.Provider, Version: s.Version, Date: s.Date, File: s.File, SHA256: s.SHA256})
	}
	return out
}

// IPRangesStaleDays は、一覧の中で一番古い版がこの日数より前なら doctor が warn にする日数 (ADR 0095 の 3 節。仮の値)。
const IPRangesStaleDays = 90

// IPRangesStale は、一覧の一番古い版が now の時点で IPRangesStaleDays 日より前なら、その事業者と日を返す。
func IPRangesStale(t *ipranges.Table, now time.Time) (ipranges.Source, bool) {
	s, at := t.Oldest()
	if at.IsZero() {
		return s, false
	}
	return s, now.Sub(at) > IPRangesStaleDays*24*time.Hour
}

// cloudOverlapText は範囲の重なりを人向けに短く書く (3 つまで)。
func cloudOverlapText(rs []ipranges.Range) string {
	parts := []string{}
	for i, r := range rs {
		if i == 3 {
			parts = append(parts, fmt.Sprintf("and %d more", len(rs)-3))
			break
		}
		label := r.Provider
		if r.Region != "" {
			label += " " + r.Region
		}
		parts = append(parts, label+" "+r.Prefix.String())
	}
	return strings.Join(parts, ", ")
}

// CloudOverlapText は cloudOverlapText の公開版 (config check が使う)。
func CloudOverlapText(rs []ipranges.Range) string { return cloudOverlapText(rs) }
