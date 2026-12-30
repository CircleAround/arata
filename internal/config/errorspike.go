package config

import (
	"fmt"
	"time"
)

// EndpointErrorSpike は endpoint_error_spike (入口の束ごとの 5xx の急増。ADR 0145) の設定。
// ソースと束は endpoint_denied_spike の sources・groups を使う (同じ入口を 2 か所に書かない)。
// error_statuses・alb_own_errors は集計の条件 (クエリ B の形と日の値を決める) なので、overrides では変えられない。
type EndpointErrorSpike struct {
	// ErrorStatuses は数える 5xx。既定を持たない (ADR 0014)。
	ErrorStatuses []int `yaml:"error_statuses" unset:"読まない・判定しない" minimum:"500" maximum:"599" desc:"数える失敗のステータス (500〜599。例 [500, 502, 503, 504])。ソースと束は endpoint_denied_spike の sources・groups を使う (無ければ誤り)。空なら読まない。集計条件"`
	// ALBOwnErrors は、alb_access のソースで ALB 自身の応答も数えるか。
	ALBOwnErrors bool `yaml:"alb_own_errors" unset:"数えない" desc:"alb_access のソースで、ターゲットに届いていない 502・503・504 (ALB 自身の応答) も数えるか。ほかの形式では何も変わらない。集計条件"`

	BaselineDays    int     `yaml:"baseline_days" default:"14" minimum:"1" maximum:"@MaxDeniedBaselineDays" desc:"平常帯 (同じ UTC の時の最大) に使う過去の日数。超えた印を作り直すのに 2 倍の日を読む (retention.metrics は 2 × baseline_days + 2 日以上)"`
	MinBaselineDays int     `yaml:"min_baseline_days" default:"7" minimum:"0" desc:"判定に要る、5xx を数えてクエリ B を読んだ過去の日数 (新しい種類の判定にも要る)"`
	MinCount        float64 `yaml:"min_count" default:"30" minimum:"1" desc:"60 分の窓の件数の下限 (これと平常帯の band_factor 倍の両方以上で medium)"`
	BandFactor      float64 `yaml:"band_factor" default:"3" exclusiveMinimum:"0" desc:"平常帯の件数 (1 で下支え) に掛ける倍率"`
	MinSources      float64 `yaml:"min_sources" default:"20" minimum:"1" desc:"窓の異なる送り元の数の下限 (medium に加え、これと平常帯の sources_factor 倍の両方以上で high。多くの利用者に及ぶ失敗)"`
	SourcesFactor   float64 `yaml:"sources_factor" default:"3" exclusiveMinimum:"0" desc:"平常帯の送り元の数 (1 で下支え) に掛ける倍率"`
	MinDayCount     float64 `yaml:"min_day_count" default:"100" minimum:"1" desc:"日の件数の下限 (これ以上かつ平常の日の中央値の day_factor 倍を超えたら medium)"`
	DayFactor       float64 `yaml:"day_factor" default:"2" exclusiveMinimum:"0" desc:"平常の日の件数の中央値に掛ける倍率"`
	// NewStatusMinCount は新しい種類 (平常帯の日に 1 度も出ていないステータス) の件数の下限 (ADR 0145 の 3 節)。
	NewStatusMinCount float64 `yaml:"new_status_min_count" default:"5" minimum:"1" desc:"新しい種類 (平常帯の日に 1 度も出ていない 5xx のステータス) の、60 分の窓の件数の下限 (medium)"`
	// GroupOverrides は束ごとの上書き。雛形にも既定にも書かない。
	GroupOverrides []ErrorGroupOverride `yaml:"-" unset:"上書きしない" maxItems:"@MaxDeniedGroups" desc:"束ごとの上書き (例 [{ group: signup, min_count: 1, severity: high }])。group は endpoint_denied_spike.groups の名前。min_count と severity の少なくとも 1 つ。普段の件数を数えて決める"`
	// Use は口ごとの上書きの行 (ADR 0153)。読み込みが GroupOverrides に開く。
	Use []ErrorRow `yaml:"endpoints" unset:"上書きしない" maxItems:"@MaxDeniedGroups" desc:"口ごとの上書き (例 [{ use: signup, min_count: 1, severity: high }])。use は endpoint_denied_spike.endpoints の行に書いた名前。min_count と severity の少なくとも 1 つ。普段の件数を数えてから書く"`
	// MergeMinGroups 以上の束が同じ窓で超えたら 1 つにまとめる (ADR 0145 の 4 節)。
	MergeMinGroups int `yaml:"merge_min_groups" default:"3" minimum:"2" desc:"同じソースの同じ 60 分の窓で、これ以上の束が超えたら 1 つの finding にまとめる"`
}

// ErrorGroupOverride は束 1 つの上書き。
type ErrorGroupOverride struct {
	Group    string  `yaml:"group" jsonschema:"required" pattern:"@deniedGroupName" desc:"束の名前 (endpoint_denied_spike.groups の name)"`
	MinCount float64 `yaml:"min_count,omitempty" unset:"全体の min_count" minimum:"1" desc:"この束の 60 分の窓の件数の下限。書いた束では平常帯の 1 の下支えを外す (平常帯が 0 なら、この件数だけで鳴る)"`
	Severity string  `yaml:"severity,omitempty" jsonschema:"enum=@ErrorSpikeSeverities" unset:"件数だけなら medium、送り元の数も超えれば high" desc:"この束の窓の件数が条件を満たしたときの重大度 (medium・high)。送り元の数を問わない"`
}

// ErrorSpikeSeverities は group_overrides の severity に書ける値。
var ErrorSpikeSeverities = []string{"medium", "high"}

// ALBOwnErrorStatuses は alb_own_errors で数える、ALB 自身の応答のステータス。
var ALBOwnErrorStatuses = []int{502, 503, 504}

func (d *EndpointErrorSpike) applyDefaults() {
	setInt(&d.BaselineDays, 14)
	setInt(&d.MinBaselineDays, 7)
	setFloat(&d.MinCount, 30)
	setFloat(&d.BandFactor, 3)
	setFloat(&d.MinSources, 20)
	setFloat(&d.SourcesFactor, 3)
	setFloat(&d.MinDayCount, 100)
	setFloat(&d.DayFactor, 2)
	setFloat(&d.NewStatusMinCount, 5)
	setInt(&d.MergeMinGroups, 3)
}

// RebuildDays は超えた印を作り直すのに読む過去の日数 (endpoint_denied_spike と同じ)。
func (d EndpointErrorSpike) RebuildDays() int { return 2 * d.BaselineDays }

// Override は束の上書き。
func (d EndpointErrorSpike) Override(group string) (ErrorGroupOverride, bool) {
	for _, o := range d.GroupOverrides {
		if o.Group == group {
			return o, true
		}
	}
	return ErrorGroupOverride{}, false
}

// CountsErrors はソース id で束の 5xx を数えるか (ソースと束は endpoint_denied_spike のもの)。
func (c Checks) CountsErrors(id string) bool {
	return len(c.EndpointErrorSpike.ErrorStatuses) > 0 && c.EndpointDeniedSpike.Covers(id)
}

func (d EndpointErrorSpike) validate(denied EndpointDeniedSpike) error {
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
	case d.NewStatusMinCount < 1:
		return fmt.Errorf("new_status_min_count >= 1")
	case d.MergeMinGroups < 2:
		return fmt.Errorf("merge_min_groups >= 2")
	}
	if len(d.ErrorStatuses) > 0 {
		if err := validateStatuses(d.ErrorStatuses, func(n int) bool { return n >= 500 && n <= 599 }); err != nil {
			return fmt.Errorf("error_statuses: %w (500-599)", err)
		}
		if len(denied.Sources) == 0 || len(denied.Groups) == 0 || len(denied.Statuses) == 0 {
			return fmt.Errorf("error_statuses needs endpoint_denied_spike.sources, statuses and groups (the entry groups are shared)")
		}
	} else if d.ALBOwnErrors {
		return fmt.Errorf("alb_own_errors needs error_statuses (nothing is counted without it)")
	}
	names := map[string]bool{}
	for _, g := range denied.Groups {
		names[g.Name] = true
	}
	seen := map[string]bool{}
	for _, o := range d.GroupOverrides {
		switch {
		case !names[o.Group]:
			return fmt.Errorf("group_overrides: %q is not in endpoint_denied_spike.groups", o.Group)
		case seen[o.Group]:
			return fmt.Errorf("group_overrides: %q is listed twice", o.Group)
		case o.MinCount == 0 && o.Severity == "":
			return fmt.Errorf("group_overrides: %s: write min_count or severity", o.Group)
		case o.MinCount != 0 && o.MinCount < 1:
			return fmt.Errorf("group_overrides: %s: min_count >= 1", o.Group)
		case o.Severity != "" && !contains(ErrorSpikeSeverities, o.Severity):
			return fmt.Errorf("group_overrides: %s: severity %q must be medium or high", o.Group, o.Severity)
		}
		seen[o.Group] = true
	}
	return nil
}

// validateErrorSources は保持の長さと、同じソースの登録の成功のステータスとの重なりを確かめる
// (ソースの形は validateDeniedSources が確かめる)。
func (c *Config) validateErrorSources() error {
	d := c.Checks.EndpointErrorSpike
	if len(d.ErrorStatuses) == 0 {
		return nil
	}
	need := time.Duration(d.RebuildDays()+2) * 24 * time.Hour
	if c.Retention.Metrics > 0 && c.Retention.Metrics < need {
		return fmt.Errorf("endpoint_error_spike: retention.metrics must be at least %dd (2 x baseline_days + 2) to rebuild the over-band marks (got %s)", d.RebuildDays()+2, c.Retention.MetricsRaw)
	}
	for _, id := range c.Checks.EndpointDeniedSpike.Sources {
		if !c.Checks.SignupBurst.CountsPaths(id) {
			continue
		}
		for _, st := range c.Checks.SignupBurst.SuccessStatuses {
			for _, e := range d.ErrorStatuses {
				if st == e {
					return fmt.Errorf("endpoint_error_spike: error_statuses: %d is also a signup_burst success status of source %q (the sign-up query counts both; keep them apart)", st, id)
				}
			}
		}
	}
	return nil
}
