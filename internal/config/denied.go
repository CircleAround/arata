package config

import (
	"fmt"
	"regexp"
)

// EndpointDeniedSpike は endpoint_denied_spike (入口の束ごとの拒否の急増。ADR 0112) の設定。
// sources・statuses・groups は集計の条件 (クエリ B の形と日の値・時の値の key を決め、全プロファイルで共有する) なので、overrides では変えられない (CollectionParams)。
//
// 決定 (ADR 0112 の 2 節・7 節):
//   - sources・statuses・groups には既定を持たない (ADR 0014)。groups が空なら何もしない (B も足さない)
//   - statuses は 400〜499 だけ。404 (巡回・探りで日ごとに揺れる) と 429 (rate_limited_ip が受け持つ) は誤り
//   - 束は 8 つまで、束ごとのパスは 10 個まで (クエリの文の長さ 10,000 文字に収める)。パスは glob の全体一致 (endpoint_abuse・signup_burst と同じ書き方)
//   - パスが重なる束は、設定の順で最初の束に入れる (二重に数えない。収集の側で振り分ける)
type EndpointDeniedSpike struct {
	// Sources は束の拒否を数える cloudwatch-logs のソース (http_access を出し、送り元・パス・メソッド・ステータスを取り出すもの)。
	Sources []string `yaml:"sources"`
	// Statuses は数える拒否のステータス (400〜499。404 と 429 を除く)。alb_access のソースはターゲットのステータスで数える (ADR 0112 の 3 節)。
	Statuses []int `yaml:"statuses"`
	// Groups は入口の束。
	Groups []DeniedGroup `yaml:"groups"`
}

// DeniedGroup は入口の束 1 つ。
type DeniedGroup struct {
	// Name は束の名前 ([a-z0-9_]{1,32})。日の値・時の値の key になる。
	Name string `yaml:"name"`
	// Paths は束のパス (glob の全体一致)。
	Paths []string `yaml:"paths"`
	// Methods は束のメソッド。空ならメソッドを問わない。
	Methods []string `yaml:"methods"`
}

// 束の数と、束ごとのパスの数の上限 (クエリの文の長さ)。
const (
	MaxDeniedGroups     = 8
	MaxDeniedGroupPaths = 10
)

var deniedGroupName = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)

// Covers はソース id で束の拒否を数えるか (sources に書き、束とステータスがある)。
func (d EndpointDeniedSpike) Covers(id string) bool {
	return len(d.Groups) > 0 && len(d.Statuses) > 0 && containsString(d.Sources, id)
}

// UsesMethods はメソッドを書いた束があるか (クエリ B を method でも分ける)。
func (d EndpointDeniedSpike) UsesMethods() bool {
	for _, g := range d.Groups {
		if len(g.Methods) > 0 {
			return true
		}
	}
	return false
}

func (d EndpointDeniedSpike) validate() error {
	if len(d.Statuses) > 0 {
		for _, s := range d.Statuses {
			switch s {
			case 404:
				return fmt.Errorf("statuses: 404 is not allowed (it swings with crawlers and probes; see user_denied for apps that deny with 404)")
			case 429:
				return fmt.Errorf("statuses: 429 is not allowed (rate_limited_ip watches it)")
			}
		}
		if err := validateStatuses(d.Statuses, func(n int) bool { return n >= 400 && n <= 499 }); err != nil {
			return fmt.Errorf("statuses: %w (400-499)", err)
		}
	}
	if len(d.Groups) > MaxDeniedGroups {
		return fmt.Errorf("groups: up to %d (got %d)", MaxDeniedGroups, len(d.Groups))
	}
	seen := map[string]bool{}
	for _, g := range d.Groups {
		if !deniedGroupName.MatchString(g.Name) {
			return fmt.Errorf("groups: name %q must be 1-32 of a-z, 0-9 and _", g.Name)
		}
		if seen[g.Name] {
			return fmt.Errorf("groups: %q is listed twice", g.Name)
		}
		seen[g.Name] = true
		if len(g.Paths) == 0 {
			return fmt.Errorf("groups: %s: paths is required", g.Name)
		}
		if err := validateWAFPaths("groups: "+g.Name+": paths", g.Paths); err != nil {
			return err
		}
		if len(g.Paths) > MaxDeniedGroupPaths {
			return fmt.Errorf("groups: %s: paths: up to %d (got %d)", g.Name, MaxDeniedGroupPaths, len(g.Paths))
		}
		for _, m := range g.Methods {
			if !httpMethod.MatchString(m) {
				return fmt.Errorf("groups: %s: methods: %q must be an upper-case HTTP method", g.Name, m)
			}
		}
	}
	if len(d.Sources) > 0 && len(d.Groups) > 0 && len(d.Statuses) == 0 {
		return fmt.Errorf("statuses is required with sources and groups (e.g. [400, 401, 403, 422])")
	}
	return nil
}

var httpMethod = regexp.MustCompile(`^[A-Z]{1,16}$`)

// validateDeniedSources は sources が、http_access を出し、送り元・パス・メソッド・ステータスを取り出す cloudwatch-logs のソースかを確かめる。
// 同じソースで signup_burst をパスで数えるなら、登録の成功のステータスと拒否のステータスが重ならないこと (B の行をステータスで見分ける)。
func (c *Config) validateDeniedSources() error {
	d := c.Checks.EndpointDeniedSpike
	byID := map[string]Source{}
	for _, s := range c.Sources {
		byID[s.ID] = s
	}
	seen := map[string]bool{}
	for _, id := range d.Sources {
		if seen[id] {
			return fmt.Errorf("endpoint_denied_spike: sources: %q is listed twice", id)
		}
		seen[id] = true
		s, ok := byID[id]
		if !ok {
			return fmt.Errorf("endpoint_denied_spike: sources: source %q is not defined", id)
		}
		if s.Kind != KindCloudWatchLogs || s.Yields != YieldsHTTPAccess {
			return fmt.Errorf("endpoint_denied_spike: sources: source %q must be a cloudwatch-logs source that yields http_access", id)
		}
		for _, f := range signupFields {
			if !s.providesField(f) {
				return fmt.Errorf("endpoint_denied_spike: sources: source %q does not extract %s (endpoint_denied_spike counts denied requests by ip, path, method and status)", id, f)
			}
		}
		if c.Checks.SignupBurst.CountsPaths(id) {
			for _, st := range d.Statuses {
				for _, ok := range c.Checks.SignupBurst.SuccessStatuses {
					if st == ok {
						return fmt.Errorf("endpoint_denied_spike: statuses: %d is also a signup_burst success status of source %q (the sign-up query counts both; keep them apart)", st, id)
					}
				}
			}
		}
	}
	return nil
}
