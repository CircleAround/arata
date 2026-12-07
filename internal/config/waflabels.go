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
	Sources []string `yaml:"sources"`
	// Labels は数えるラベルの完全な名前 (awswaf: から。MaxWAFManagedLabels 個まで)。空なら数えない。
	Labels []string `yaml:"labels"`
	// MissingCredentialShare は守りの設定のずれ (signal:missing_credential の割合) を doctor の warn と observation にする下限。
	MissingCredentialShare float64 `yaml:"missing_credential_share"`
	// MissingCredentialMin は割合を見る分母 (その名前空間のどれかのラベルが付いた要求か、ACFP の作成のパスの印の要求) の下限。
	MissingCredentialMin float64 `yaml:"missing_credential_min"`
}

// WAFLabelSpike は waf_label_spike (ラベルの時の数の急増。ADR 0106 の 3 節の 2 段目) の設定。
// ソースは waf_managed_labels.sources のうち collect: hourly のもの (時の値 waf_label_hour は時の単位で読むソースだけにある)。
type WAFLabelSpike struct {
	// Labels は急増を見るラベル (waf_managed_labels.labels の部分集合)。空なら判定しない。
	Labels []string `yaml:"labels"`
	// Baseline は時間帯ごとの平常帯 (同じ UTC の時の、収集した日の中央値 × factor。下限 min_count)。min_baseline_days に満たない間は判定しない。
	Baseline Baseline `yaml:",inline"`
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
