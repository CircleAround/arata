package config

import (
	"fmt"
	"regexp"
	"time"
)

// SignupBurst は signup_burst (同じ送り元からの短い時間の登録の集中。ADR 0098 の 3 節) の設定。
// path_sources・paths・methods・success_statuses・window は集計の条件 (時の部品と日の値の形を決め、全プロファイルで共有する) なので、
// overrides では変えられない (CollectionParams)。min_count・shared_min_count は判定の閾値 (仮の値。実データで見直す) で、overrides で変えられる。
//
// 決定 (ADR 0098 の実装の 1 段目):
//   - 数えるのはパスとステータスで数える形 (path_sources) だけ。signup の行で数える形 (sources) は 2 段目で足す
//   - パス・メソッド・成功のステータスには既定を持たない (成功のステータスはアプリによって 201・302・200 と違う。ADR 0014)。
//     path_sources を書いたら 3 つとも必須にする
//   - 窓は滑る窓。クエリは (1 分, 送り元) の件数を返し、Go で連続する window の和の最大を取る (固定の枠は境目で集中を割る)。
//     window は分の単位で 1m〜1h (1 日を割り切る必要は無い)
//   - 2 段目で signup の行で数える形 (sources。クエリ A。ADR 0098 の 3 節) を足した。同じソースを両方に書くのは誤り (同じ登録を 2 度数える)
type SignupBurst struct {
	// Sources は signup の行で登録の成功を数える request_lines のソース (request.signup を書いたもの。A を時の単位で続きから読む)。空なら数えない。
	Sources []string `yaml:"sources"`
	// PathSources はパスとステータスで登録の成功を数える cloudwatch-logs のソース (http_access を出し、送り元・パス・メソッド・ステータスを取り出すもの)。空なら数えない。
	PathSources []string `yaml:"path_sources"`
	// Paths は登録のパス (glob。endpoint_abuse の paths と同じ書き方)。
	Paths []string `yaml:"paths"`
	// Methods は登録のメソッド。
	Methods []string `yaml:"methods"`
	// SuccessStatuses は登録の成功のステータス。
	SuccessStatuses []int `yaml:"success_statuses"`
	// Window は集中を数える時間幅 (分の単位で 1m〜1h)。
	Window string `yaml:"window"`
	// MinCount は window の中の登録の成功の数の下限 (high)。
	MinCount float64 `yaml:"min_count"`
	// SharedMinCount は allowlist の shared_sources (人の多い送信元) の下限 (min_count の代わり)。
	SharedMinCount float64 `yaml:"shared_min_count"`
	// PrefixMinCount は送り元の束 (IPv4 の /24・IPv6 の /48) の、window の中の登録の成功の数の下限 (medium。ADR 0106 の 4 節)。
	// 束が shared_sources に覆われる日は shared_min_count (大きい方)。
	PrefixMinCount float64 `yaml:"prefix_min_count"`
	// ViaBaselineDays・ViaMinBaselineDays・ViaFactor・ViaMinCount は登録の方法の偏り (ADR 0106 の 4 節): 方法ごとの時の数を、
	// 直近 via_baseline_days 日のうち登録を読んだ日の同じ時の中央値 × via_factor (下限 via_min_count) と比べる。
	// 読んだ日が via_min_baseline_days に満たない間は判定しない。signup の行で数えるソース (sources) だけ。
	ViaBaselineDays    int     `yaml:"via_baseline_days"`
	ViaMinBaselineDays int     `yaml:"via_min_baseline_days"`
	ViaFactor          float64 `yaml:"via_factor"`
	ViaMinCount        float64 `yaml:"via_min_count"`
	// JA4MinCount・JA4MinIPs・JA4CommonShare・JA4BaselineDays・JA4MinBaselineDays は同じ JA4 の作成の POST の束ね (ADR 0106 の 4 節):
	// signup_waf の作成の POST を JA4 ごとに window で数え、最大が ja4_min_count 以上、その窓の異なる送り元が ja4_min_ips 以上で、
	// その JA4 が直近 ja4_baseline_days のうち読んだ日の作成の POST に占める割合が ja4_common_share 未満なら medium。
	// 読んだ日が ja4_min_baseline_days に満たない間は判定しない。signup_waf.sources のソースだけ。
	JA4MinCount        float64 `yaml:"ja4_min_count"`
	JA4MinIPs          float64 `yaml:"ja4_min_ips"`
	JA4CommonShare     float64 `yaml:"ja4_common_share"`
	JA4BaselineDays    int     `yaml:"ja4_baseline_days"`
	JA4MinBaselineDays int     `yaml:"ja4_min_baseline_days"`
}

// CountsPaths はソース id で、パスとステータスで登録の成功を数えるか。
func (s SignupBurst) CountsPaths(id string) bool { return containsString(s.PathSources, id) }

// CountsLines はソース id で、signup の行で登録の成功を数えるか。
func (s SignupBurst) CountsLines(id string) bool { return containsString(s.Sources, id) }

// Counts はソース id の登録の成功を、どちらかの形で数えるか。
func (s SignupBurst) Counts(id string) bool { return s.CountsPaths(id) || s.CountsLines(id) }

// WindowDuration は Window の期間 (検証済みの前提。解釈できなければ 0)。
func (s SignupBurst) WindowDuration() time.Duration {
	d, _ := ParseDuration(s.Window)
	return d
}

func (s *SignupBurst) applyDefaults() {
	if s.Window == "" {
		s.Window = "10m"
	}
	setFloat(&s.MinCount, 3)
	setFloat(&s.SharedMinCount, 15)
	setFloat(&s.PrefixMinCount, 6)
	if s.ViaBaselineDays == 0 {
		s.ViaBaselineDays = 14
	}
	if s.ViaMinBaselineDays == 0 {
		s.ViaMinBaselineDays = 7
	}
	setFloat(&s.ViaFactor, 3)
	setFloat(&s.ViaMinCount, 10)
	setFloat(&s.JA4MinCount, 5)
	setFloat(&s.JA4MinIPs, 3)
	setFloat(&s.JA4CommonShare, 0.05)
	if s.JA4BaselineDays == 0 {
		s.JA4BaselineDays = 14
	}
	if s.JA4MinBaselineDays == 0 {
		s.JA4MinBaselineDays = 7
	}
}

func (s SignupBurst) validate() error {
	w, err := ParseDuration(s.Window)
	if err != nil || w < time.Minute || w > time.Hour || w%time.Minute != 0 {
		return fmt.Errorf("window %q must be whole minutes between 1m and 1h (e.g. 10m)", s.Window)
	}
	if s.MinCount < 2 {
		return fmt.Errorf("min_count >= 2")
	}
	if s.SharedMinCount < s.MinCount {
		return fmt.Errorf("shared_min_count >= min_count")
	}
	if s.PrefixMinCount < 2 {
		return fmt.Errorf("prefix_min_count >= 2")
	}
	if s.ViaBaselineDays < 1 || s.ViaMinBaselineDays < 0 || s.ViaMinBaselineDays > s.ViaBaselineDays {
		return fmt.Errorf("via_baseline_days >= 1, 0 <= via_min_baseline_days <= via_baseline_days")
	}
	if s.ViaFactor <= 0 {
		return fmt.Errorf("via_factor > 0")
	}
	if s.ViaMinCount < 0 {
		return fmt.Errorf("via_min_count >= 0")
	}
	if s.JA4MinCount < 2 {
		return fmt.Errorf("ja4_min_count >= 2")
	}
	if s.JA4MinIPs < 2 {
		return fmt.Errorf("ja4_min_ips >= 2")
	}
	if !(s.JA4CommonShare > 0 && s.JA4CommonShare <= 1) {
		return fmt.Errorf("ja4_common_share must be in (0, 1]")
	}
	if s.JA4BaselineDays < 1 || s.JA4MinBaselineDays < 0 || s.JA4MinBaselineDays > s.JA4BaselineDays {
		return fmt.Errorf("ja4_baseline_days >= 1, 0 <= ja4_min_baseline_days <= ja4_baseline_days")
	}
	for _, p := range s.Paths {
		if len(p) == 0 || p[0] != '/' {
			return fmt.Errorf("paths: %q must start with /", p)
		}
	}
	for _, m := range s.Methods {
		if m == "" {
			return fmt.Errorf("methods must not contain an empty string")
		}
	}
	if len(s.SuccessStatuses) > 0 {
		if err := validateStatuses(s.SuccessStatuses, func(n int) bool { return n >= 100 && n <= 599 }); err != nil {
			return fmt.Errorf("success_statuses: %w (100-599)", err)
		}
	}
	if len(s.PathSources) == 0 {
		return nil
	}
	switch {
	case len(s.Paths) == 0:
		return fmt.Errorf("paths is required with path_sources (e.g. [/users])")
	case len(s.Methods) == 0:
		return fmt.Errorf("methods is required with path_sources (e.g. [POST])")
	case len(s.SuccessStatuses) == 0:
		return fmt.Errorf("success_statuses is required with path_sources: the status the app returns for a successful sign-up (e.g. [201] or [302])")
	}
	return nil
}

// signupFields は path_sources のソースが取り出す必要のある項目。
var signupFields = []string{"ip", "path", "method", "status"}

// validateSignupSources は path_sources が、http_access を出し、送り元・パス・メソッド・ステータスを取り出す cloudwatch-logs のソースかを確かめる。
func (c *Config) validateSignupSources() error {
	byID := map[string]Source{}
	for _, s := range c.Sources {
		byID[s.ID] = s
	}
	seen := map[string]bool{}
	for _, id := range c.Checks.SignupBurst.PathSources {
		if seen[id] {
			return fmt.Errorf("signup_burst: path_sources: %q is listed twice", id)
		}
		seen[id] = true
		s, ok := byID[id]
		if !ok {
			return fmt.Errorf("signup_burst: path_sources: source %q is not defined", id)
		}
		if s.Kind != KindCloudWatchLogs || s.Yields != YieldsHTTPAccess {
			return fmt.Errorf("signup_burst: path_sources: source %q must be a cloudwatch-logs source that yields http_access", id)
		}
		for _, f := range signupFields {
			if !s.providesField(f) {
				return fmt.Errorf("signup_burst: path_sources: source %q does not extract %s (signup_burst counts sign-ups by ip, path, method and status)", id, f)
			}
		}
	}
	return nil
}

// providesField は http_access のソースが項目 name を取り出すか (nginx_access・alb_access は ip・path・method・status を必ず取り出す)。
func (s Source) providesField(name string) bool {
	switch s.Format {
	case FormatNginxAccess, FormatALBAccess:
		return true
	case FormatJSON:
		return s.Fields[name] != ""
	case FormatRegex:
		re, err := regexp.Compile(s.Regex)
		return err == nil && containsString(re.SubexpNames(), name)
	case FormatRequestLines:
		// set で補うステータス (404 など) だけでは、登録の成功のステータスが取れない。行から取り出すことを求める
		return s.extractsField(name)
	}
	return false
}
