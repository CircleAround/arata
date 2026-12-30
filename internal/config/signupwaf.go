package config

import (
	"fmt"
	"regexp"
	"time"
)

// SignupWAF は WAF のログとの突き合わせのクエリ signup_waf (ADR 0106 の 3 節の 3 段目・4 節) を流す条件。チェックではない (waf_managed_labels と同じ置き場所)。
// クエリは wafv2 のソースを時の単位で続きから読み、作成のパスの POST と罠の入口のパス (trap_hit.waf_paths) の要求を (1 分, 送り元, JA4) で数える。
// 読むのは signup_burst の JA4・signup_waf_risk・trap_hit の JA4。どれも既定は空で、書かなければ流さない (ADR 0014)。
type SignupWAF struct {
	// Sources はクエリを流す wafv2 のソースの id。
	Sources []string `yaml:"sources" unset:"クエリを流さない" desc:"WAF のログとの突き合わせのクエリ signup_waf を流す wafv2 のソースの id (1 日に WAF のログ 1 日分を多く読む。時の単位で続きから読む。ADR 0106)"`
	// CreationPaths は作成のパス (glob の全体一致・大小文字を問わない。ほかのクエリの paths と同じ書き方)。POST だけを数える。
	CreationPaths []string `yaml:"-" unset:"sources を書いたら誤り (必須)" pattern:"@wafPathPattern" maxItems:"@MaxWAFPaths" desc:"作成のパス (glob の全体一致・大小文字を問わない。* と ** と :id が使える。問い合わせは見ない)。POST だけを数える"`
	// Use は作成の口 (ADR 0153)。読み込みが CreationPaths に開く。
	Use []UseRow `yaml:"endpoints" unset:"sources を書いたら誤り (必須)" maxItems:"@MaxSimpleRows" desc:"作成の口 (endpoints: の名前。例 [signup])。WAF のログで見えるメソッド (methods と front_methods) に POST がある口だけ。パスは大小文字を問わずに当て、POST だけを数える"`
}

// SignupWAFRisk は signup_waf_risk (危険のラベルの付いた登録の要求と、登録の成功を結ぶ。ADR 0106 の 3 節の 3 段目) の設定。
type SignupWAFRisk struct {
	// Labels は危険のラベルの完全な名前 (awswaf: から)。signup_waf のクエリの列を決める (集計条件)。
	Labels []string `yaml:"labels" unset:"判定しない" pattern:"@wafManagedLabelPattern" maxItems:"@MaxSignupWAFRiskLabels" desc:"危険のラベルの完全な名前 (awswaf: から。signup_waf の列になる。例 ACFP の risk_score:high・signal:automated_browser)"`
	// JoinWindow は危険な作成の POST と登録の成功を結ぶ、時刻の差の上限 (分の単位で 1m〜10m)。
	JoinWindow string `yaml:"join_window" default:"2m" pattern:"@duration" desc:"危険な作成の要求と登録の成功を結ぶ、時刻の差の上限 (分の単位で 1m〜10m)"`
	// FollowDays は後の動き (trap_hit・user_multi_source・user_inactive_access) を見る、登録の日からの日数 (1〜14)。
	FollowDays int `yaml:"follow_days" default:"3" minimum:"1" maximum:"@maxSignupFollowDays" desc:"後の動き (trap_hit・user_multi_source・user_inactive_access) を見る、登録の日からの日数 (1〜14)"`
}

// Enabled は signup_waf_risk を判定するか (危険のラベルを書いたとき。登録の側は signup_ids を残す)。
func (s SignupWAFRisk) Enabled() bool { return len(s.Labels) > 0 }

// JoinWindowDuration は JoinWindow の期間 (検証済みの前提。解釈できなければ 0)。
func (s SignupWAFRisk) JoinWindowDuration() time.Duration {
	d, _ := ParseDuration(s.JoinWindow)
	return d
}

func (s *SignupWAFRisk) applyDefaults() {
	if s.JoinWindow == "" {
		s.JoinWindow = "2m"
	}
	if s.FollowDays == 0 {
		s.FollowDays = 3
	}
}

// MaxWAFPaths は作成のパス・罠の入口のパスの数の上限。MaxSignupWAFRiskLabels は危険のラベルの数の上限 (クエリの長さ)。
const (
	MaxWAFPaths            = 20
	MaxSignupWAFRiskLabels = 20
)

// wafPathPattern は作成のパス・罠の入口のパスの形。クエリの正規表現 (/…/) と文字列 ('…'・"…") から抜け出せない文字だけ
// (正規表現の特殊な文字のうち . と - は regexLiteral が逃がす)。
var wafPathPattern = regexp.MustCompile(`^/[A-Za-z0-9/_.~%:@*-]{0,200}$`)

// ValidWAFPath は作成のパス・罠の入口のパスの形か。
func ValidWAFPath(s string) bool { return wafPathPattern.MatchString(s) }

// Covers はソース id で signup_waf を流すと書いたか。
func (s SignupWAF) Covers(id string) bool { return containsString(s.Sources, id) }

// Enabled はソース id で signup_waf を流すか (sources に書き、作成のパスがある)。
func (s SignupWAF) Enabled(id string) bool { return len(s.CreationPaths) > 0 && s.Covers(id) }

func validateWAFPaths(name string, paths []string) error {
	if len(paths) > MaxWAFPaths {
		return fmt.Errorf("%s: up to %d (got %d)", name, MaxWAFPaths, len(paths))
	}
	seen := map[string]bool{}
	for _, p := range paths {
		if !ValidWAFPath(p) {
			return fmt.Errorf("%s: %q must start with / and use only letters, digits and /_.~%%:@- (up to 200)", name, p)
		}
		if seen[p] {
			return fmt.Errorf("%s: %q is listed twice", name, p)
		}
		seen[p] = true
	}
	return nil
}

// validateSignupWAF は signup_waf・signup_waf_risk.labels・trap_hit.waf_paths を確かめる。
func (c *Config) validateSignupWAF() error {
	s := c.Checks.SignupWAF
	seen := map[string]bool{}
	for _, id := range s.Sources {
		if seen[id] {
			return fmt.Errorf("signup_waf: sources: %q is listed twice", id)
		}
		seen[id] = true
		var src *Source
		for i := range c.Sources {
			if c.Sources[i].ID == id {
				src = &c.Sources[i]
			}
		}
		if src == nil {
			return fmt.Errorf("signup_waf: sources: source %q is not defined", id)
		}
		if src.Kind != KindCloudWatchLogs || src.Format != FormatWAFv2 {
			return fmt.Errorf("signup_waf: sources: source %q must be a cloudwatch-logs wafv2 source", id)
		}
	}
	if len(s.Sources) > 0 && len(s.CreationPaths) == 0 {
		return fmt.Errorf("signup_waf: creation_paths is empty (write the account creation paths, the same as the ACFP rule group's)")
	}
	if err := validateWAFPaths("signup_waf: creation_paths", s.CreationPaths); err != nil {
		return err
	}
	if err := validateWAFPaths("trap_hit: waf_paths", c.Checks.TrapHit.WAFPaths); err != nil {
		return err
	}
	r := c.Checks.SignupWAFRisk
	if w, err := ParseDuration(r.JoinWindow); err != nil || w < time.Minute || w > 10*time.Minute || w%time.Minute != 0 {
		return fmt.Errorf("signup_waf_risk: join_window %q must be whole minutes between 1m and 10m (e.g. 2m)", r.JoinWindow)
	}
	if r.FollowDays < 1 || r.FollowDays > maxSignupFollowDays {
		return fmt.Errorf("signup_waf_risk: follow_days must be between 1 and %d (got %d)", maxSignupFollowDays, r.FollowDays)
	}
	labels := r.Labels
	if len(labels) > MaxSignupWAFRiskLabels {
		return fmt.Errorf("signup_waf_risk: labels: up to %d (got %d)", MaxSignupWAFRiskLabels, len(labels))
	}
	seenL := map[string]bool{}
	for _, l := range labels {
		if !ValidWAFManagedLabel(l) {
			return fmt.Errorf("signup_waf_risk: labels: %q must be a full label name matching awswaf:[A-Za-z0-9_:-]{1,200}", l)
		}
		if seenL[l] {
			return fmt.Errorf("signup_waf_risk: labels: %q is listed twice", l)
		}
		seenL[l] = true
	}
	if len(s.Sources) == 0 {
		if len(c.Checks.TrapHit.WAFPaths) > 0 {
			return fmt.Errorf("trap_hit: waf_paths needs signup_waf.sources (the paths are read by the signup_waf query)")
		}
		if len(labels) > 0 {
			return fmt.Errorf("signup_waf_risk: labels needs signup_waf.sources (the labels are read by the signup_waf query)")
		}
	}
	return nil
}
