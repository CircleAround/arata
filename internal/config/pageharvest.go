package config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
)

// PageHarvest は page_harvest (1 つの送り元が、公開の画面を短い間に大量に読む動き。ADR 0183) の設定。
//
// 決定 (ADR 0183):
//   - 毎時のクエリは足さない。レートの度数の部品 (waf_ip_rate_hist) でふるい、線に届きうる 1 時間だけを WAF のログから引き直す。
//     度数の部品は collect: hourly の wafv2 のソースにだけあるので、ほかのソースを書いたら設定の誤りにする
//   - 値は仮の物でも既定にしない (ADR 0014)。sources を書いたら、線に関わる値は全部必須
type PageHarvest struct {
	Sources []string `yaml:"sources" unset:"見ない (チェックは skip)" desc:"見るソースの id。collect: hourly の wafv2 のソースだけ。空なら見ない。集計条件"`
	// Use は見る画面の口 (ADR 0153)。読み込みが Paths に開く。
	Use              []UseRow `yaml:"endpoints" unset:"誤り (sources を書いたら必須)" maxItems:"@MaxSimpleRows" desc:"見る画面の口 (endpoints: の名前。例 [public_pages])。WAF のログで見えるメソッドに GET がある口だけ。パスは大小文字を問わずに当て、通した (ALLOW) GET だけを数える。集計条件"`
	Window           string   `yaml:"window" unset:"誤り (sources を書いたら必須)" pattern:"@duration" desc:"要求を数える窓の長さ (5 分の倍数で 15m〜60m)。窓は 5 分ずつずらすので、時の境目をまたぐ動きも数える。集計条件"`
	MinCount         int      `yaml:"min_count" unset:"誤り (sources を書いたら必須)" minimum:"1" maximum:"@MaxHarvestCount" desc:"窓の中の要求がこの数以上で知らせる (平常の記録の無い送り元の線)。小さくすると、引き直す時間が増える。集計条件"`
	SharedMinCount   int      `yaml:"shared_min_count" unset:"min_count × factor" minimum:"0" maximum:"@MaxHarvestCount" desc:"allowlist の shared_sources (人の多い送信元) に使う min_count (min_count 以上)"`
	Factor           int      `yaml:"factor" unset:"誤り (sources を書いたら必須)" minimum:"1" maximum:"@MaxHarvestFactor" desc:"その送り元の、過去の日の窓の数の最大のこの倍以上で知らせる (min_count と大きい方が線)。集計条件"`
	BaselineDays     int      `yaml:"baseline_days" unset:"誤り (sources を書いたら必須)" minimum:"2" maximum:"@MaxHarvestBaselineDays" desc:"平常を見る過去の日数。全部の時を読めた日がこの半分に満たない間は low で知らせる"`
	ExcludeWAFLabels []string `yaml:"exclude_waf_labels" unset:"どのラベルも外さない" pattern:"@wafManagedLabelPattern" maxItems:"@MaxClientExcludes" desc:"外す要求に付くラベルの完全な名前 (awswaf: から。例 [\"awswaf:managed:aws:bot-control:bot:verified\"]。確かめ済みの検索エンジンなど)。外した数は報告に出す。集計条件"`
	MaxLookups       int      `yaml:"max_lookups" unset:"誤り (sources を書いたら必須)" minimum:"1" maximum:"24" desc:"1 日・1 ソースに引き直す時間の数の上限 (1 回に WAF のログ 1 時間分を読む)。時刻の順に引き、超えた時間の数は coverage.notes に出す。集計条件"`

	// Paths は読み込みが口から開いたパスの glob。
	Paths []string `yaml:"-"`
}

const (
	// MaxHarvestCount は min_count・shared_min_count の上限。
	MaxHarvestCount = 10000000
	// MaxHarvestFactor は factor の上限。
	MaxHarvestFactor = 100
	// MaxHarvestBaselineDays は baseline_days の上限。
	MaxHarvestBaselineDays = 35
	// HarvestBucket は窓をずらす刻み (ふるいの材料の waf_ip_rate_hist と同じ 5 分)。
	HarvestBucket = 5 * time.Minute
	// MinHarvestWindow・MaxHarvestWindow は window の幅。上限は、窓が 2 つの時間までにしかまたがらないようにする (ふるいの前提)。
	MinHarvestWindow = 15 * time.Minute
	MaxHarvestWindow = time.Hour
)

// Enabled は見るソースが書いてあるか。
func (p PageHarvest) Enabled() bool { return len(p.Sources) > 0 }

// Covers はソース id が sources にあるか。
func (p PageHarvest) Covers(id string) bool { return containsString(p.Sources, id) }

// Buckets は窓の中の 5 分の刻みの数 (検証済みの前提)。
func (p PageHarvest) Buckets() int {
	d, _ := ParseDuration(p.Window)
	return int(d / HarvestBucket)
}

// Floor は日の値に残す窓の数の下限。これより少ない送り元は、factor を掛けても min_count に届かないので、平常の材料にならない。
func (p PageHarvest) Floor() float64 {
	return math.Ceil(float64(p.MinCount) / float64(max(p.Factor, 1)))
}

// SharedLine は shared_sources の送り元に使う min_count。
func (p PageHarvest) SharedLine() float64 {
	if p.SharedMinCount > 0 {
		return float64(p.SharedMinCount)
	}
	return float64(p.MinCount) * float64(p.Factor)
}

// Sig は数え方 (窓・パス・外すラベル・除く送信元の範囲) の要約。変わったら、前の値を平常に使わない (別の物を数えた値なので)。
// min_count・factor・max_lookups は入れない: 線を直すたびに平常の貯め直しにしない。
func (p PageHarvest) Sig(trusted []string) string {
	sorted := func(l []string) string {
		l = slices.Clone(l)
		slices.Sort(l)
		return strings.Join(l, "\x01")
	}
	h := sha256.Sum256([]byte(strings.Join([]string{fmt.Sprint(p.Buckets()), sorted(p.Paths), sorted(p.ExcludeWAFLabels), sorted(trusted)}, "\x00")))
	return hex.EncodeToString(h[:4])
}

func (p PageHarvest) validate() error {
	if !p.Enabled() {
		if len(p.Use) > 0 || p.Window != "" || p.MinCount != 0 || p.SharedMinCount != 0 || p.Factor != 0 || p.BaselineDays != 0 || len(p.ExcludeWAFLabels) > 0 || p.MaxLookups != 0 {
			return fmt.Errorf("sources is required (nothing is counted without it)")
		}
		return nil
	}
	if len(p.Use) == 0 {
		return fmt.Errorf("endpoints is required (only the pages written there are counted)")
	}
	d, err := ParseDuration(p.Window)
	switch {
	case err != nil || d < MinHarvestWindow || d > MaxHarvestWindow || d%HarvestBucket != 0:
		return fmt.Errorf("window is required, between 15m and 60m in steps of 5m (got %q)", p.Window)
	case p.MinCount < 1 || p.MinCount > MaxHarvestCount:
		return fmt.Errorf("min_count is required (1 to %d; got %d)", MaxHarvestCount, p.MinCount)
	case p.SharedMinCount != 0 && (p.SharedMinCount < p.MinCount || p.SharedMinCount > MaxHarvestCount):
		return fmt.Errorf("shared_min_count must be min_count to %d (got %d, min_count is %d)", MaxHarvestCount, p.SharedMinCount, p.MinCount)
	case p.Factor < 1 || p.Factor > MaxHarvestFactor:
		return fmt.Errorf("factor is required (1 to %d; got %d)", MaxHarvestFactor, p.Factor)
	case p.BaselineDays < 2 || p.BaselineDays > MaxHarvestBaselineDays:
		return fmt.Errorf("baseline_days is required (2 to %d; got %d)", MaxHarvestBaselineDays, p.BaselineDays)
	case p.MaxLookups < 1 || p.MaxLookups > 24:
		return fmt.Errorf("max_lookups is required (1 to 24; got %d)", p.MaxLookups)
	case len(p.ExcludeWAFLabels) > MaxClientExcludes:
		return fmt.Errorf("exclude_waf_labels: up to %d (got %d)", MaxClientExcludes, len(p.ExcludeWAFLabels))
	}
	seen := map[string]bool{}
	for _, id := range p.Sources {
		if seen[id] {
			return fmt.Errorf("sources: %q is listed twice", id)
		}
		seen[id] = true
	}
	seen = map[string]bool{}
	for _, l := range p.ExcludeWAFLabels {
		if !ValidWAFManagedLabel(l) {
			return fmt.Errorf("exclude_waf_labels: %q must be a full label name matching awswaf:[A-Za-z0-9_:-]{1,200}", l)
		}
		if seen[l] {
			return fmt.Errorf("exclude_waf_labels: %q is listed twice", l)
		}
		seen[l] = true
	}
	return nil
}

// validatePageHarvest は、sources が度数の部品を残すソース (collect: hourly の wafv2) かを確かめる。
func (c *Config) validatePageHarvest() error {
	p := c.Checks.PageHarvest
	hourly := c.HourlyWAFSources()
	for _, id := range p.Sources {
		i := slices.IndexFunc(c.Sources, func(s Source) bool { return s.ID == id })
		if i < 0 {
			return fmt.Errorf("page_harvest: sources: source %q is not defined", id)
		}
		if !slices.Contains(hourly, id) {
			return fmt.Errorf("page_harvest: sources: source %q must be a cloudwatch-logs wafv2 source with collect: hourly (the hourly request-rate counts that pick the hours to read are written only for such sources)", id)
		}
	}
	return validateWAFPaths("page_harvest: endpoints", p.Paths)
}

func (c *Config) resolvePageHarvest() error {
	p := &c.Checks.PageHarvest
	p.Paths = nil
	if p.Use == nil {
		return nil
	}
	const where = "checks.page_harvest.endpoints"
	targets, err := c.resolveRows(where, useRows(p.Use))
	if err != nil {
		return err
	}
	p.Paths, err = frontPaths(where, targets, "GET")
	return err
}
