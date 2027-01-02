package config

import (
	"fmt"
	"math"
	"time"
)

// 登録の全体の急な増え (signup_burst.total_surge。ADR 0176) の、設定にしない値。
const (
	// SignupSurgeBaselineDays は平常に使う、同じ時刻の過去の日数。SignupSurgeMinDays は判定に要る日数。
	SignupSurgeBaselineDays = 14
	SignupSurgeMinDays      = 7
	// SignupSurgeWeeks は平常に使う、同じ曜日・同じ時刻の過去の週の数。SignupSurgeMinWeeks に満たなければ使わない。
	SignupSurgeWeeks    = 4
	SignupSurgeMinWeeks = 2

	MaxSignupSurgeWindow = 24 * time.Hour
	MaxSignupSurgeCount  = 1_000_000
	MaxSignupSurgeFactor = 1000
)

// SignupSurge は signup_burst.total_surge。どれも必須で、既定は持たない (ADR 0014)。
type SignupSurge struct {
	Window   string  `yaml:"window" json:"window" jsonschema:"required" pattern:"@duration" desc:"登録の全体の数を足す窓 (1 時間の単位で 1h〜24h)。読む単位 (1 時間か 15 分) ずつずらして数える"`
	Factor   float64 `yaml:"factor" json:"factor" jsonschema:"required" exclusiveMinimum:"1" maximum:"@MaxSignupSurgeFactor" desc:"平常に掛ける倍率。窓の数がこれを超え、min_count 以上なら知らせる"`
	MinCount float64 `yaml:"min_count" json:"min_count" jsonschema:"required" minimum:"2" maximum:"@MaxSignupSurgeCount" desc:"窓の数の下限。平常が 0 に近いソースでは、この数だけで決まる"`
	// Countries はふだんの国 (ADR 0179)。判定には使わない。
	Countries []string `yaml:"countries,omitempty" json:"countries,omitempty" unset:"国外の割合を出さない" pattern:"@userWatchCountry" maxItems:"@MaxUserWatchCountries" desc:"ふだんの国 (2 文字の大文字。例 [JP])。書けば、増えた窓の登録のうち、これ以外の国からの数と割合を指摘に添える (知らせるかどうかは変わらない。ip_orgs が要る。ADR 0179)。作った ID と送り元を残すソース (sources に書き、signup_waf_risk.labels か user_id_enumeration.hourly.new_user_min_distinct も書いたもの) だけで、ほかは「分からない」と出す"`
}

// WindowDuration は Window の期間 (検証済みの前提)。
func (s SignupSurge) WindowDuration() time.Duration {
	d, _ := ParseDuration(s.Window)
	return d
}

func (s SignupSurge) validate() error {
	d, err := ParseDuration(s.Window)
	switch {
	case err != nil || d < time.Hour || d > MaxSignupSurgeWindow || d%time.Hour != 0:
		return fmt.Errorf("total_surge: window is required, in whole hours between 1h and 24h (got %q)", s.Window)
	case !(s.Factor > 1 && s.Factor <= MaxSignupSurgeFactor):
		return fmt.Errorf("total_surge: factor is required (more than 1, up to %d; got %v)", MaxSignupSurgeFactor, s.Factor)
	case !(s.MinCount >= 2 && s.MinCount <= MaxSignupSurgeCount) || s.MinCount != math.Trunc(s.MinCount):
		return fmt.Errorf("total_surge: min_count is required (a whole number, 2 to %d; got %v)", MaxSignupSurgeCount, s.MinCount)
	}
	if s.Countries != nil && len(s.Countries) == 0 {
		return fmt.Errorf("total_surge: countries: write at least one country (or remove it)")
	}
	if err := validateCountries(s.Countries); err != nil {
		return fmt.Errorf("total_surge: %w", err)
	}
	return nil
}

// resolveSignupSurge は、全体の増えを見るソース (signup_burst で数え、部品ごとの成功の数も残すソース) を決める。1 つも無ければ誤り。
// 平常の 4 週を読めない保持期間も誤りにする (足りないまま、短い平常で黙って比べない)。
func (c *Config) resolveSignupSurge() error {
	s := &c.Checks.SignupBurst
	s.TotalSources, s.TotalOriginSources = nil, nil
	if s.TotalSurge == nil {
		return nil
	}
	for _, id := range append(append([]string(nil), s.Sources...), s.PathSources...) {
		if c.Checks.LoginSignupStop.CoversSignup(id) {
			s.TotalSources = append(s.TotalSources, id)
			if containsString(s.Sources, id) && c.Checks.CountsSignupIDs(id) {
				s.TotalOriginSources = append(s.TotalOriginSources, id)
			}
		}
	}
	if len(s.TotalSources) == 0 {
		return fmt.Errorf("signup_burst: total_surge: no source to watch: write the sources of signup_burst in login_signup_stop.signup_sources too (the counts per part are kept there; no query is added)")
	}
	if len(s.TotalSurge.Countries) > 0 && c.IPOrgs == "" {
		return fmt.Errorf("signup_burst: total_surge: countries needs ip_orgs (the table of organizations and countries; see `arata help ai ip_orgs`)")
	}
	// 評価する日は前の日から。その 4 週前まで読む
	const days = SignupSurgeWeeks*7 + 2
	if need := days * 24 * time.Hour; c.Retention.Metrics > 0 && c.Retention.Metrics < need {
		return fmt.Errorf("signup_burst: total_surge: retention.metrics must be at least %dd (the same weekday of the last %d weeks; got %s)", days, SignupSurgeWeeks, c.Retention.MetricsRaw)
	}
	return nil
}
