package config

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// WAFManagedLabels は、WAF のマネージドのルールグループ (ATP・ACFP など) のラベルの件数を日と時で記録する条件 (ADR 0106 の 3 節の 1 段目)。
// チェックではない (finding を出さない)。数は wafv2 の 1 本目のクエリ (waf_lines) の列で数え、日の値 waf_label・waf_label_hour・waf_label_ns と
// coverage の waf_labels に出す。守りの設定のずれ (missing_credential がほぼ全部) は doctor の warn と、waf_review の observation (label_config_drift)。
//
// 決定:
//   - 名前は完全な名前 (awswaf: から) を形で受ける (`awswaf:[A-Za-z0-9_:-]{1,200}`)。引用符・逆斜線・空白を入れないので、
//     クエリの文字列 ('"name":"<ラベル>"') から抜け出せない (FuzzWAFManagedLabel)
//   - 暗黙の既定を持たない (ADR 0014)。sources と labels は既定が空で、書かなければクエリは今の形のまま。雛形が ATP と ACFP の推奨を書き出す
//   - sources と labels は集計条件 (クエリの列と日の値の key を決める。overrides で変えられない)。割合の閾値は判定にだけ使う
type WAFManagedLabels struct {
	// Sources はラベルを数える wafv2 のソースの id。空なら数えない。
	Sources []string `yaml:"sources" unset:"数えない" desc:"マネージドのルールグループのラベルの件数を数える wafv2 のソースの id。空なら数えない (クエリは今の形のまま)。チェックではない (日の値 waf_label と coverage の waf_labels。ADR 0106)。集計条件"`
	// Labels は数えるラベルの完全な名前 (awswaf: から。MaxWAFManagedLabels 個まで)。空なら数えない。
	Labels []string `yaml:"labels" unset:"数えない" template:"@RecommendedWAFLabels" pattern:"@wafManagedLabelPattern" maxItems:"@MaxWAFManagedLabels" desc:"数えるラベルの完全な名前 (awswaf: から。60 個まで)。雛形は ATP と ACFP の推奨 (入れていないグループのラベルは 0 のまま)。CloudFront の WebACL なら応答の検査のラベル (…:failed_login_response:high など) も足せる。集計条件"`
	// MissingCredentialShare は守りの設定のずれ (signal:missing_credential の割合) を doctor の warn と observation にする下限。
	MissingCredentialShare float64 `yaml:"missing_credential_share" default:"0.95" exclusiveMinimum:"0" maximum:"1" desc:"守りの設定のずれ: 名前空間 (ATP・ACFP) の要求のうち missing_credential の付いた割合がこれ以上の日に、doctor の warn と waf_review の observation (label_config_drift)。割合は coverage に毎回出る"`
	// MissingCredentialMin は割合を見る分母 (その名前空間のどれかのラベルが付いた要求か、ACFP の作成のパスの印の要求) の下限。
	MissingCredentialMin float64 `yaml:"missing_credential_min" default:"20" minimum:"1" desc:"割合を見る分母 (ATP はどれかの ATP のラベルが付いた要求、ACFP は signal:creation_page の要求) の下限"`
}

// WAFLabelSpike は waf_label_spike (ラベルの時の数の急増。ADR 0106 の 3 節の 2 段目) の設定。
// ソースは waf_managed_labels.sources のうち collect: hourly のもの (時の値 waf_label_hour は時の単位で読むソースだけにある)。
type WAFLabelSpike struct {
	// Labels は急増を見るラベル (waf_managed_labels.labels の部分集合)。空なら判定しない。
	Labels []string `yaml:"labels" unset:"判定しない" pattern:"@wafManagedLabelPattern" maxItems:"@MaxWAFManagedLabels" desc:"急増を見るラベル (waf_managed_labels.labels の部分集合。例 ACFP の risk_score:high・signal:automated_browser、ATP の aggregate:volumetric:ip:high)。空なら判定しない"`
	// Baseline は時間帯ごとの平常帯 (同じ UTC の時の、収集した日の中央値 × factor。下限 min_count)。min_baseline_days に満たない間は判定しない。
	Baseline Baseline `yaml:",inline" desc.baseline_days:"平常帯に使う過去の日数 (ソースを読んだ日のうち、ラベルの名前空間が初めて付いた日以後だけ)" desc.factor:"平常帯の中央値に掛ける倍率" default.min_count:"20" desc.min_count:"平常帯の下限 (時の数がこれ以下なら鳴らさない)" desc.min_baseline_days:"急増の判定に要る、平常帯に数える過去の日数"`
}

// MaxWAFManagedLabels は数えるラベルの上限 (クエリの列の数と長さ)。
const MaxWAFManagedLabels = 60

// WAFManagedNamespaces は守りの設定のずれを見る名前空間 (ATP・ACFP)。
var WAFManagedNamespaces = []string{"atp", "acfp"}

// WAFManagedNamespacePrefix は名前空間 ns のラベルの前の部分。
func WAFManagedNamespacePrefix(ns string) string { return "awswaf:managed:aws:" + ns + ":" }

var wafManagedLabelPattern = regexp.MustCompile(`^awswaf:[A-Za-z0-9_:-]{1,200}$`)

// ValidWAFManagedLabel は数えるラベルの名前の形か。
func ValidWAFManagedLabel(s string) bool { return wafManagedLabelPattern.MatchString(s) }

// Covers はソース id のラベルを数えるか (sources に書いたか)。
func (w WAFManagedLabels) Covers(id string) bool { return containsString(w.Sources, id) }

// Enabled はソース id のラベルを数えるか (sources に書き、labels がある)。
func (w WAFManagedLabels) Enabled(id string) bool { return len(w.Labels) > 0 && w.Covers(id) }

// Namespaces は labels にラベルのある名前空間 (atp・acfp。名前順)。分母の列はこの名前空間だけ。
func (w WAFManagedLabels) Namespaces() []string {
	var out []string
	for _, ns := range WAFManagedNamespaces {
		for _, l := range w.Labels {
			if strings.HasPrefix(l, WAFManagedNamespacePrefix(ns)) {
				out = append(out, ns)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// MissingLabel は名前空間 ns の signal:missing_credential (labels に書いたときだけ。無ければ "")。
func (w WAFManagedLabels) MissingLabel(ns string) string {
	l := WAFManagedNamespacePrefix(ns) + "signal:missing_credential"
	if containsString(w.Labels, l) {
		return l
	}
	return ""
}

// Denominator は名前空間 ns の割合の分母に使うラベル。ACFP は作成のパスの印 (signal:creation_page) を書いていればそれ
// (登録のページの GET を混ぜない)。"" なら、その名前空間のどれかのラベルが付いた要求 (クエリの名前空間の列)。
func (w WAFManagedLabels) Denominator(ns string) string {
	if ns != "acfp" {
		return ""
	}
	if l := WAFManagedNamespacePrefix(ns) + "signal:creation_page"; containsString(w.Labels, l) {
		return l
	}
	return ""
}

func (w *WAFManagedLabels) applyDefaults() {
	if w.MissingCredentialShare == 0 {
		w.MissingCredentialShare = 0.95
	}
	if w.MissingCredentialMin == 0 {
		w.MissingCredentialMin = 20
	}
}

func (w WAFManagedLabels) validate() error {
	if len(w.Labels) > MaxWAFManagedLabels {
		return fmt.Errorf("labels: up to %d (got %d)", MaxWAFManagedLabels, len(w.Labels))
	}
	seen := map[string]bool{}
	for _, l := range w.Labels {
		if !ValidWAFManagedLabel(l) {
			return fmt.Errorf("labels: %q must be a full label name matching awswaf:[A-Za-z0-9_:-]{1,200}", l)
		}
		if seen[l] {
			return fmt.Errorf("labels: %q is listed twice", l)
		}
		seen[l] = true
	}
	if !(w.MissingCredentialShare > 0 && w.MissingCredentialShare <= 1) {
		return fmt.Errorf("missing_credential_share must be in (0, 1] (got %g)", w.MissingCredentialShare)
	}
	if w.MissingCredentialMin < 1 {
		return fmt.Errorf("missing_credential_min must be >= 1 (got %g)", w.MissingCredentialMin)
	}
	return nil
}

// validateWAFLabelSpike は waf_label_spike.labels が waf_managed_labels.labels の部分集合で、時の単位で読むソースがあるかを確かめる。
func (c *Config) validateWAFLabelSpike() error {
	s := c.Checks.WAFLabelSpike
	if len(s.Labels) == 0 {
		return nil
	}
	seen := map[string]bool{}
	for _, l := range s.Labels {
		if seen[l] {
			return fmt.Errorf("waf_label_spike: labels: %q is listed twice", l)
		}
		seen[l] = true
		if !containsString(c.Checks.WAFManagedLabels.Labels, l) {
			return fmt.Errorf("waf_label_spike: labels: %q is not in waf_managed_labels.labels (only counted labels can be judged)", l)
		}
	}
	for _, src := range c.Sources {
		if c.Checks.WAFManagedLabels.Covers(src.ID) && src.CollectHourly() {
			return nil
		}
	}
	return fmt.Errorf("waf_label_spike: needs a source in waf_managed_labels.sources with collect: hourly (hourly label counts are written only for such sources)")
}

// validateWAFLabelSources は waf_managed_labels.sources が wafv2 のソースかを確かめる。
func (c *Config) validateWAFLabelSources() error {
	seen := map[string]bool{}
	for _, id := range c.Checks.WAFManagedLabels.Sources {
		if seen[id] {
			return fmt.Errorf("waf_managed_labels: sources: %q is listed twice", id)
		}
		seen[id] = true
		var s *Source
		for i := range c.Sources {
			if c.Sources[i].ID == id {
				s = &c.Sources[i]
			}
		}
		if s == nil {
			return fmt.Errorf("waf_managed_labels: sources: source %q is not defined", id)
		}
		if s.Kind != KindCloudWatchLogs || s.Format != FormatWAFv2 {
			return fmt.Errorf("waf_managed_labels: sources: source %q must be a cloudwatch-logs wafv2 source", id)
		}
	}
	return nil
}

// RecommendedWAFLabels は雛形が書く、ATP と ACFP の推奨のラベル (ADR 0106 の 3 節)。応答の検査のラベルは CloudFront の WebACL だけで付くので書かない。
// 決定 (ADR 0106 の 3 節): 既定は空 (ADR 0014)。雛形にだけ書く (sources を書くまで数えない)。
var RecommendedWAFLabels = func() []string {
	var out []string
	for _, l := range []string{"signal:credential_compromised", "signal:missing_credential", "aggregate:volumetric:session:creation:low",
		"aggregate:attribute:compromised_credentials", "aggregate:attribute:username_traversal", "aggregate:attribute:password_traversal",
		"aggregate:volumetric:ip:high", "aggregate:volumetric:session", "aggregate:volumetric:session:token_reuse:ip"} {
		out = append(out, WAFManagedNamespacePrefix("atp")+l)
	}
	for _, l := range []string{"signal:registration_page", "signal:creation_page", "signal:missing_credential", "risk_score:high", "risk_score:medium",
		"signal:automated_browser", "signal:browser_inconsistency", "signal:credential_compromised", "aggregate:volumetric:ip:creation:high",
		"aggregate:volumetric:session:creation:high", "aggregate:volumetric:session:creation:token_reuse:ip", "aggregate:attribute:username_traversal:creation:high"} {
		out = append(out, WAFManagedNamespacePrefix("acfp")+l)
	}
	return out
}()
