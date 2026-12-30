package config

import (
	"fmt"
	"regexp"
	"time"
)

// EndpointDeniedSpike は endpoint_denied_spike (入口の束ごとの拒否の急増。ADR 0112) の設定。
// sources・statuses・groups は集計の条件 (クエリ B の形と日の値・時の値の key を決め、全プロファイルで共有する) なので、周期ごとには変えられない。
//
// 決定 (ADR 0112 の 2 節・7 節):
//   - sources・statuses・groups には既定を持たない (ADR 0014)。groups が空なら何もしない (B も足さない)
//   - statuses は 400〜499 だけ。404 (巡回・探りで日ごとに揺れる) と 429 (rate_limited_ip が受け持つ) は誤り
//   - 束は 8 つまで、束ごとのパスは 10 個まで (クエリの文の長さ 10,000 文字に収める)。パスは glob の全体一致 (endpoint_abuse・signup_burst と同じ書き方)
//   - パスが重なる束は、設定の順で最初の束に入れる (二重に数えない。収集の側で振り分ける)
type EndpointDeniedSpike struct {
	// Sources は束の拒否を数える cloudwatch-logs のソース (http_access を出し、送り元・パス・メソッド・ステータスを取り出すもの)。
	Sources []string `yaml:"sources" unset:"読まない" desc:"入口の束ごとの拒否を数えるソースの id (http_access で ip・path・method・status を取り出すもの。束ごとに 1 つのソースを勧める)。空なら読まない。集計条件"`
	// Statuses は数える拒否のステータス (400〜499。404 と 429 を除く)。alb_access のソースはターゲットのステータスで数える (ADR 0112 の 3 節)。
	Statuses []int `yaml:"statuses" unset:"sources と groups を書いたら誤り (必須)" template:"400|401|403|422" minimum:"400" maximum:"499" desc:"数える拒否のステータス (400〜499。404 と 429 は書けない。alb_access はターゲットのステータスで数える)。集計条件"`
	// Groups は入口の束。
	Groups []DeniedGroup `yaml:"-" unset:"読まない" maxItems:"@MaxDeniedGroups" desc:"入口の束 (name・paths (glob の全体一致)・methods)。8 つまで、パスは束ごとに 10 個まで。重なるパスは先に書いた束に入れる。空なら読まない。集計条件"`
	// Use は入口の束の行 (ADR 0153)。読み込みが Groups に開く。
	Use []UseRow `yaml:"endpoints" unset:"読まない" maxItems:"@MaxDeniedGroups" desc:"拒否を数える口の行 (口か束の名前。例 [login, password_reset])。名前ごとに数える。束は 1 つにまとめて数える。8 行まで、パスは行ごとに 10 個まで。パスが重なる行は、先に書いた行に入れる (広い口は下に書く)。1 行に、メソッドの違う口や any_extension の口も入れられる。endpoint_error_spike も同じ行で数える。行に出した名前の平常帯は 0 から貯まる。集計条件"`

	// 以下は判定の閾値 (既定は ADR 0112 の追記 1 節で実データから決めた値)。
	// BaselineDays は平常帯 (同じ UTC の時の最大) に使う過去の日数。MinBaselineDays は判定に要る、B を読んだ過去の日数。
	BaselineDays    int `yaml:"baseline_days" default:"14" minimum:"1" maximum:"@MaxDeniedBaselineDays" desc:"平常帯 (同じ UTC の時の最大) に使う過去の日数。超えた印を作り直すのに 2 倍の日を読む (retention.metrics は 2 × baseline_days + 2 日以上)"`
	MinBaselineDays int `yaml:"min_baseline_days" default:"7" minimum:"0" desc:"判定に要る、クエリ B を読んだ過去の日数"`
	// MinCount・BandFactor: 60 分の窓の件数が min_count 以上かつ平常帯の band_factor 倍以上で medium。
	MinCount   float64 `yaml:"min_count" default:"30" minimum:"1" desc:"60 分の窓の件数の下限 (これと平常帯の band_factor 倍の両方以上で medium)"`
	BandFactor float64 `yaml:"band_factor" default:"3" exclusiveMinimum:"0" desc:"平常帯の件数 (1 で下支え) に掛ける倍率"`
	// MinSources・SourcesFactor: medium に加え、窓の異なる送り元の数が min_sources 以上かつ平常帯の sources_factor 倍以上で high。
	MinSources    float64 `yaml:"min_sources" default:"20" minimum:"1" desc:"窓の異なる送り元の数の下限 (medium に加え、これと平常帯の sources_factor 倍の両方以上で high)"`
	SourcesFactor float64 `yaml:"sources_factor" default:"3" exclusiveMinimum:"0" desc:"平常帯の送り元の数 (1 で下支え) に掛ける倍率"`
	// MinDayCount・DayFactor: 日の件数が min_day_count 以上かつ、直近 baseline_days の日の件数の中央値の day_factor 倍を超えたら medium (daily の日の判定)。
	MinDayCount float64 `yaml:"min_day_count" default:"100" minimum:"1" desc:"日の件数の下限 (これ以上かつ平常の日の中央値の day_factor 倍を超えたら medium)"`
	DayFactor   float64 `yaml:"day_factor" default:"2" exclusiveMinimum:"0" desc:"平常の日の件数の中央値に掛ける倍率"`
}

// MaxDeniedBaselineDays は baseline_days の上限 (超えた印を作り直すのに、2 倍の日数の窓の値を読む)。
const MaxDeniedBaselineDays = 60

func (d *EndpointDeniedSpike) applyDefaults() {
	setInt(&d.BaselineDays, 14)
	setInt(&d.MinBaselineDays, 7)
	setFloat(&d.MinCount, 30)
	setFloat(&d.BandFactor, 3)
	setFloat(&d.MinSources, 20)
	setFloat(&d.SourcesFactor, 3)
	setFloat(&d.MinDayCount, 100)
	setFloat(&d.DayFactor, 2)
}

// RebuildDays は超えた印を作り直すのに読む過去の日数 (平常帯の 2 倍。ADR 0112 の追記 3 節)。
func (d EndpointDeniedSpike) RebuildDays() int { return 2 * d.BaselineDays }

// DeniedGroup は入口の束 1 つ。
type DeniedGroup struct {
	// Name は束の名前 ([a-z0-9_]{1,32})。日の値・時の値の key になる。
	Name string `yaml:"name" jsonschema:"required" pattern:"@deniedGroupName" desc:"束の名前 (小文字・数字・_ の 32 文字まで)"`
	// Paths は束のパス (glob の全体一致)。
	Paths []string `yaml:"paths" jsonschema:"required" pattern:"@wafPathPattern" maxItems:"@MaxDeniedGroupPaths" desc:"束のパスの glob (全体一致。* は 1 区間、** は 0 区間以上、:id は数字か UUID の区間)"`
	// Methods は束のメソッド。空ならメソッドを問わない。
	Methods []string `yaml:"methods" unset:"メソッドを問わない" pattern:"@httpMethod" desc:"束のメソッド (大文字。例 [POST])"`
	// Parts は、メソッドの組の違う口や any_extension の口を入れた行の、部分の並び (ADR 0153 の 5 節)。あるときは Paths・Methods を使わない。
	Parts []PathPart `yaml:"-"`
}

// PathParts は束の部分の並び (メソッドの組・拡張子の扱いごとのパスの一覧)。
func (g DeniedGroup) PathParts() []PathPart { return pathParts(g.Paths, g.Methods, g.Parts) }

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
		for _, p := range g.PathParts() {
			if len(p.Methods) > 0 {
				return true
			}
		}
	}
	return false
}

func (d EndpointDeniedSpike) validate() error {
	switch {
	case d.BaselineDays < 1 || d.BaselineDays > MaxDeniedBaselineDays:
		return fmt.Errorf("baseline_days must be between 1 and %d", MaxDeniedBaselineDays)
	case d.MinBaselineDays < 0 || d.MinBaselineDays > d.BaselineDays:
		return fmt.Errorf("0 <= min_baseline_days <= baseline_days")
	case d.MinCount < 1:
		return fmt.Errorf("min_count >= 1")
	case d.BandFactor <= 0:
		return fmt.Errorf("band_factor > 0")
	case d.MinSources < 1:
		return fmt.Errorf("min_sources >= 1")
	case d.SourcesFactor <= 0:
		return fmt.Errorf("sources_factor > 0")
	case d.MinDayCount < 1:
		return fmt.Errorf("min_day_count >= 1")
	case d.DayFactor <= 0:
		return fmt.Errorf("day_factor > 0")
	}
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
		n := 0
		for _, p := range g.PathParts() {
			if len(p.Paths) == 0 {
				return fmt.Errorf("groups: %s: paths is required", g.Name)
			}
			if err := validateWAFPaths("groups: "+g.Name+": paths", p.Paths); err != nil {
				return err
			}
			n += len(p.Paths)
			for _, m := range p.Methods {
				if !httpMethod.MatchString(m) {
					return fmt.Errorf("groups: %s: methods: %q must be an upper-case HTTP method", g.Name, m)
				}
			}
		}
		if n > MaxDeniedGroupPaths {
			return fmt.Errorf("groups: %s: paths: up to %d (got %d)", g.Name, MaxDeniedGroupPaths, n)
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
	// 超えた印を作り直す日数の窓の値が、日の値の保持の中に残ること (ADR 0112 の追記 3 節)
	if len(d.Sources) > 0 && len(d.Groups) > 0 && len(d.Statuses) > 0 {
		need := time.Duration(d.RebuildDays()+2) * 24 * time.Hour
		if c.Retention.Metrics > 0 && c.Retention.Metrics < need {
			return fmt.Errorf("endpoint_denied_spike: retention.metrics must be at least %dd (2 x baseline_days + 2) to rebuild the over-band marks (got %s)", d.RebuildDays()+2, c.Retention.MetricsRaw)
		}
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
