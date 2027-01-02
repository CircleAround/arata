package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// ProbeHitSeverities は probe_paths.hits.severity に書ける重大度。
var ProbeHitSeverities = []string{"low", "medium", "high"}

// ProbeHits は probe_paths.hits (探索のパスに、アプリが成功の応答を返した事。ADR 0181)。
//
// 決定: 既定は無い。どの口にも 200 を返すアプリでは、ステータスだけでは当たりと言えないので、人がアプリを見て書く。
type ProbeHits struct {
	Statuses []int    `yaml:"statuses" json:"statuses" jsonschema:"required" desc:"当たりとみなすステータス (200〜299 と 304。例 [200, 206])"`
	Severity string   `yaml:"severity" json:"severity" jsonschema:"required,enum=@ProbeHitSeverities" desc:"当たりの重大度 (low・medium・high)"`
	Paths    []string `yaml:"paths,omitempty" json:"paths,omitempty" unset:"probe_paths.paths の全部" pattern:"^/" desc:"当たりを見るパスの接頭辞。probe_paths.paths のどれかで始まること。正規に 200 を返すパス (ログインの画面など) を外すために書く"`
}

func (h *ProbeHits) validate(probe []string) error {
	if h == nil {
		return nil
	}
	if len(h.Statuses) == 0 {
		return errors.New("hits: statuses is required (e.g. [200, 206])")
	}
	for i, s := range h.Statuses {
		if (s < 200 || s > 299) && s != 304 {
			return fmt.Errorf("hits: statuses: %d: want 200 to 299, or 304", s)
		}
		if slices.Contains(h.Statuses[:i], s) {
			return fmt.Errorf("hits: statuses: %d is listed twice", s)
		}
	}
	if !slices.Contains(ProbeHitSeverities, h.Severity) {
		return fmt.Errorf("hits: severity is required, one of %s (got %q)", strings.Join(ProbeHitSeverities, ", "), h.Severity)
	}
	for i, p := range h.Paths {
		if !slices.ContainsFunc(probe, func(x string) bool { return strings.HasPrefix(p, x) }) {
			return fmt.Errorf("hits: paths: %q is not under any of probe_paths.paths, so it is never counted", p)
		}
		if slices.Contains(h.Paths[:i], p) {
			return fmt.Errorf("hits: paths: %q is listed twice", p)
		}
	}
	return nil
}

// HitPaths は当たりを見る接頭辞 (Hits が無ければ空)。
func (p ProbePaths) HitPaths() []string {
	switch {
	case p.Hits == nil:
		return nil
	case len(p.Hits.Paths) > 0:
		return p.Hits.Paths
	}
	return p.Paths
}

// HitPrefix は path の当たる接頭辞のうち一番長い物。当たらないか、exclude_paths に入れば ""。
func (p ProbePaths) HitPrefix(path string) string {
	if slices.ContainsFunc(p.ExcludePaths, func(x string) bool { return strings.HasPrefix(path, x) }) {
		return ""
	}
	best := ""
	for _, x := range p.HitPaths() {
		if strings.HasPrefix(path, x) && len(x) > len(best) {
			best = x
		}
	}
	return best
}
