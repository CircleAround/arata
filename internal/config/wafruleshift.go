package config

import (
	"fmt"
	"regexp"
	"time"

	"github.com/CircleAround/arata/internal/record"
)

// WAFRuleShift は waf_rule_shift (WAF の終了ルールごとの時の数を、同じ時の平常と比べる。ADR 0141) の設定。
//
// 決定 (ADR 0141 の 1 節):
//   - 見るルールと、向き・重大度は 1 行ずつ書く。どれも暗黙の既定を持たない (ADR 0014)。rules が空なら判定しない
//   - 同じルールを、向きを変えて複数の行に書ける (減りは high、増えは medium)。向きが重なる書き方は誤り
//   - どの項目も判定にだけ使う (時の値 waf_rule_hour は、書いたルールに限らず全部の終了ルールを残す)。クエリは変わらない
type WAFRuleShift struct {
	Rules []WAFRuleShiftRule `yaml:"rules" unset:"判定しない" maxItems:"@MaxWAFRuleShiftRules" desc:"見る終了ルール (例 [{ rule: block-example, direction: drop, severity: high }])。direction は rise (増え)・drop (減り)・both、severity は medium・high (必ず書く)、since は任意の日付 (わざと変えたルールの平常を、その日から数え直す)。同じルールを、向きを変えて複数の行に書ける。collect: hourly の wafv2 のソースが要る。空なら判定しない"`
	// Baseline は時ごとの平常 (同じ UTC の時の、読み終えた日の中央値)。factor と min_count は増えの側だけに効く。
	Baseline Baseline `yaml:",inline" desc.baseline_days:"平常に使う過去の日数 (その時を読み終えた日だけを数える)" desc.factor:"増え: 時の数が、平常の中央値のこの倍 (下限 min_count) を超えたら報告" default.min_count:"20" desc.min_count:"増えのしきい値の下限 (時の数がこれ以下なら鳴らさない)" desc.min_baseline_days:"判定に要る、平常に数える過去の日数"`
	// DropRatio は減りの判定の割合 (中央値 × これ以下)。
	DropRatio float64 `yaml:"drop_ratio" default:"0.2" exclusiveMinimum:"0" exclusiveMaximum:"1" desc:"減り: 時の数が、平常の中央値のこの割合以下なら報告"`
	// DropMinMedian は減りを見る中央値の下限 (ふだんから少ないルールの 0 件を減りと見ない)。
	DropMinMedian float64 `yaml:"drop_min_median" default:"20" minimum:"1" desc:"減りを見る、平常の中央値の下限 (ふだんからこれより少ない時は、減りを判定しない)"`
}

// WAFRuleShiftRule は waf_rule_shift.rules の 1 行。
type WAFRuleShiftRule struct {
	Rule      string `yaml:"rule" jsonschema:"required" pattern:"@wafRuleShiftName" desc:"終了ルールの名前 (terminatingRuleId)。ルールグループで止めるなら、WebACL に置いたグループの名前。既定の action は Default_Action"`
	Direction string `yaml:"direction" jsonschema:"required" enum:"@WAFRuleShiftDirections" desc:"見る向き。rise (増え)・drop (減り)・both (両方)"`
	Severity  string `yaml:"severity" jsonschema:"required" enum:"@WAFRuleShiftSeverities" desc:"報告の重大度 (medium・high)。上げも下げもしない"`
	Since     string `yaml:"since,omitempty" unset:"記録のある日をすべて数える" pattern:"@wafRuleShiftDate" desc:"平常を数え直す始まりの日 (UTC。YYYY-MM-DD)。この日より前の日は平常に数えない。わざと変えたルールに書く"`
}

// waf_rule_shift の向き。
const (
	WAFRuleRise = "rise"
	WAFRuleDrop = "drop"
	WAFRuleBoth = "both"
)

var (
	WAFRuleShiftDirections = []string{WAFRuleRise, WAFRuleDrop, WAFRuleBoth}
	WAFRuleShiftSeverities = []string{"medium", "high"}
)

// MaxWAFRuleShiftRules は rules の行の数の上限 (1 行ずつ人が選ぶ一覧。多すぎる設定は書き間違いとみなす)。
const MaxWAFRuleShiftRules = 100

var (
	// wafRuleShiftName は WAF のルール名の形 (1〜128 文字の英数字・_・-)。時の値の key の区切り (|) を含まない。
	wafRuleShiftName = regexp.MustCompile(`^[0-9A-Za-z_-]{1,128}$`)
	wafRuleShiftDate = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
)

// Directions は、この行が見る向き (rise・drop)。
func (r WAFRuleShiftRule) Directions() []string {
	if r.Direction == WAFRuleBoth {
		return []string{WAFRuleRise, WAFRuleDrop}
	}
	return []string{r.Direction}
}

func (r WAFRuleShiftRule) validate() error {
	if !wafRuleShiftName.MatchString(r.Rule) {
		return fmt.Errorf("rule %q must be a terminating rule name (1-128 letters, digits, _ and -)", r.Rule)
	}
	if !contains(WAFRuleShiftDirections, r.Direction) {
		return fmt.Errorf("direction %q must be rise, drop or both (required)", r.Direction)
	}
	if !contains(WAFRuleShiftSeverities, r.Severity) {
		return fmt.Errorf("severity %q must be medium or high (required; there is no default)", r.Severity)
	}
	if r.Since != "" {
		if _, err := time.Parse(record.DateLayout, r.Since); err != nil || !wafRuleShiftDate.MatchString(r.Since) {
			return fmt.Errorf("since %q must be a date (YYYY-MM-DD)", r.Since)
		}
	}
	return nil
}

func (s *WAFRuleShift) applyDefaults() {
	s.Baseline.applyDefaults(20)
	setFloat(&s.DropRatio, 0.2)
	setFloat(&s.DropMinMedian, 20)
}

func (s WAFRuleShift) validate() error {
	if err := s.Baseline.validate(); err != nil {
		return err
	}
	if !(s.DropRatio > 0 && s.DropRatio < 1) {
		return fmt.Errorf("drop_ratio must be in (0, 1) (got %g)", s.DropRatio)
	}
	if !(s.DropMinMedian >= 1) {
		return fmt.Errorf("drop_min_median must be >= 1 (got %g)", s.DropMinMedian)
	}
	if len(s.Rules) > MaxWAFRuleShiftRules {
		return fmt.Errorf("rules: up to %d (got %d)", MaxWAFRuleShiftRules, len(s.Rules))
	}
	seen := map[[2]string]int{}
	for i, r := range s.Rules {
		if err := r.validate(); err != nil {
			return fmt.Errorf("rules[%d]: %w", i, err)
		}
		for _, d := range r.Directions() {
			k := [2]string{r.Rule, d}
			if j, ok := seen[k]; ok {
				return fmt.Errorf("rules[%d]: %s of rule %s is already watched by rules[%d]: write each direction once", i, d, r.Rule, j)
			}
			seen[k] = i
		}
	}
	return nil
}

// HourlyWAFSources は時の単位で読む (collect: hourly) wafv2 のソースの ID (設定順)。waf_rule_shift の材料 (waf_rule_hour) はこのソースだけにある。
func (c *Config) HourlyWAFSources() []string {
	var out []string
	for _, s := range c.Sources {
		if s.Kind == KindCloudWatchLogs && s.Format == FormatWAFv2 && s.CollectHourly() {
			out = append(out, s.ID)
		}
	}
	return out
}

// validateWAFRuleShift は、rules を書いたのに時の単位で読む wafv2 のソースが無い設定を誤りにする (s は checks: か、プロファイルで効く値)。
func (c *Config) validateWAFRuleShift(s WAFRuleShift) error {
	if len(s.Rules) == 0 || len(c.HourlyWAFSources()) > 0 {
		return nil
	}
	return fmt.Errorf("waf_rule_shift: rules needs a cloudwatch-logs wafv2 source with collect: hourly (hourly rule counts are written only for such sources)")
}
