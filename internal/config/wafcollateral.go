package config

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// WAFCollateral は waf_collateral (WAF が止めた・CAPTCHA や Challenge を出した要求のうち、止めてはいけないと分かっている物を数える。ADR 0142) の設定。
//
// 決定 (ADR 0142 の 1 節):
//   - 種類は 3 つ (止めてはいけない入口 endpoints、止めてはいけない要求に付くラベル labels、ログイン中らしい要求 session)。どれも暗黙の既定を持たない (ADR 0014)。
//     重大度は行ごとに medium・high を必ず書き、上げも下げもしない
//   - endpoints と session は収集の条件 (時の値の key に名前が入り、session はクエリ waf_blocks・waf_challenges に印の列を 1 つ足す)。周期ごとには変えられない。
//     labels と min_count は判定だけ (時の値 waf_label_action_hour は waf_managed_labels.labels の全部を残す)
//   - 材料は collect: hourly の wafv2 のソースの部品の行だけにある。書いたのにそのソースが無い設定は誤り
type WAFCollateral struct {
	Endpoints []WAFCollateralEndpoint `yaml:"-" unset:"入口を見ない" maxItems:"@MaxWAFCollateralEndpoints" desc:"止めてはいけない入口 (例 [{ name: payment-notify, method: POST, path: /webhooks/payment, severity: high }])。method か methods (同じパスへの別のメソッドは数えない)、path は glob の全体一致 (* は 1 区間、** は 0 区間以上、:id は数字か UUID の区間)、severity は medium・high (必ず書く)。集計条件"`
	// Use は止めてはいけない口の行 (ADR 0153)。読み込みが Endpoints に開く。
	Use    []CollateralRow      `yaml:"endpoints" unset:"入口を見ない" maxItems:"@MaxWAFCollateralEndpoints" desc:"止めてはいけない口の行 (例 [{ use: payment_notify, severity: high }])。severity (medium・high) は必須で、上げも下げもしない。名前が報告の Key と時の値の key に出る。WAF のログで見えるメソッドで当てる"`
	Labels []WAFCollateralLabel `yaml:"labels" unset:"ラベルを見ない" maxItems:"@MaxWAFManagedLabels" desc:"止めてはいけない要求に付くラベル (例 [{ label: awswaf:managed:aws:bot-control:bot:verified, severity: medium }])。waf_managed_labels.labels にあるものだけ。CAPTCHA・Challenge は出した数で数える (解いたかを結べない)"`
	// MinCount は endpoints と labels の、時の数の下限 (BLOCK は要求の数、CAPTCHA・Challenge は入口では解けなかった送り元の数、ラベルでは出した数)。
	MinCount int                  `yaml:"min_count" default:"1" minimum:"1" desc:"endpoints と labels の時の数 (BLOCK は止めた要求の数、CAPTCHA・Challenge は入口では解けなかった送り元の数、ラベルでは出した数) がこれ以上で報告"`
	Session  WAFCollateralSession `yaml:"session" unset:"ログイン中らしい要求を見ない" desc:"ログイン中らしい要求 (セッションの Cookie を持つ要求) が止まった・解けなかったのを数える (推定。例 { match: cookie_name, cookie: _example_session, countries: [JP], lines: [{ name: rate, rules: [rate-example], min_ips: 3, severity: medium }] })。match と lines を書く。クエリ waf_blocks・waf_challenges に印の列を 1 つ足す (Cookie の値は結果に出さない)。集計条件"`
}

// WAFCollateralEndpoint は endpoints の 1 行。
type WAFCollateralEndpoint struct {
	Name     string   `yaml:"name" jsonschema:"required" pattern:"@wafCollateralName" desc:"入口の名前 (報告の Key と時の値の key に出る。1〜64 文字の英数字・_・-)"`
	Method   string   `yaml:"method,omitempty" unset:"methods に書く (どちらかが必須)" pattern:"@httpMethod" desc:"HTTP メソッド 1 つ (大文字。例 POST)"`
	Methods  []string `yaml:"methods,omitempty" unset:"method に書く (どちらかが必須)" pattern:"@httpMethod" maxItems:"@MaxEndpointMethods" desc:"複数の HTTP メソッド (例 [GET, HEAD])。method と一緒には書けない"`
	Path     string   `yaml:"path" jsonschema:"required" pattern:"@exemptPath" desc:"入口のパスの glob (全体一致。* は 1 区間、** は 0 区間以上、:id は数字か UUID の区間)。問い合わせ (? から後ろ) は見ない"`
	Severity string   `yaml:"severity" jsonschema:"required" enum:"@WAFCollateralSeverities" desc:"報告の重大度 (medium・high)。上げも下げもしない"`
}

// WAFCollateralLabel は labels の 1 行。
type WAFCollateralLabel struct {
	Label    string `yaml:"label" jsonschema:"required" pattern:"@wafManagedLabelPattern" desc:"ラベルの完全な名前 (awswaf: から)。waf_managed_labels.labels にあるもの"`
	Severity string `yaml:"severity" jsonschema:"required" enum:"@WAFCollateralSeverities" desc:"報告の重大度 (medium・high)。上げも下げもしない"`
	// ExcludeRules は、このラベルの数に入れない終了ルール (ADR 0142 の追記)。判定だけ (時の値 waf_label_rule_hour は終了ルールを軸に持つ)。
	ExcludeRules []string `yaml:"exclude_rules,omitempty" pattern:"@wafRuleShiftName" maxItems:"@MaxWAFCollateralExcludeRules" unset:"どの終了ルールの行も数える" desc:"このラベルの数に入れない終了ルール (terminatingRuleId の完全一致。ルールグループなら WebACL に置いたグループの名前。例 [crawler-limit-example])。わざと制限をかけている確かめ済みのクローラーなどを巻き添えに数えない。WebACL をまたいで名前だけで当てる。除いた数は data の excluded に出し、除かなければ鳴っていた時と、評価した範囲のログに 1 度も出ていない名前は coverage の注記に出す"`
}

// Excludes は、終了ルール rule の行をこのラベルの数に入れないか (exclude_rules の完全一致。グループの中のルールの形 "<グループ>/<中>" は当てない)。
func (l WAFCollateralLabel) Excludes(rule string) bool { return slices.Contains(l.ExcludeRules, rule) }

// WAFCollateralSession は session (ADR 0142 の 4 節)。
type WAFCollateralSession struct {
	Match     string   `yaml:"match,omitempty" enum:"@WAFCollateralMatches" unset:"見ない (session のほかの項目を書いたら誤り)" desc:"見方。cookie_name (Cookie のヘッダーに cookie の名前があるか。ログイン中らしい要求の推定) か cookie_header (Cookie のヘッダーがあるかだけ。WAF のログで Cookie の値を伏せているとき。前に来たことのあるブラウザーらしいという弱い推定)"`
	Cookie    string   `yaml:"cookie,omitempty" pattern:"@wafCollateralCookie" unset:"match: cookie_name なら誤り (必須)" desc:"セッションの Cookie の名前 (match: cookie_name のとき。英数字・_・.・- の 1〜64 文字)。値は結果に出さない"`
	Countries []string `yaml:"countries,omitempty" pattern:"@wafCollateralCountry" maxItems:"@MaxWAFCollateralCountries" unset:"国で絞らない" desc:"WAF のログの国 (httpRequest.country。2 文字の大文字。例 [JP]) がこのどれかの要求だけを数える。海外からの収集の要求を混ぜない"`
	// ExcludePaths は nil なら既定 (DefaultCollateralExcludePaths)、[] なら何も除かない。
	ExcludePaths []string            `yaml:"exclude_paths" default:"@DefaultCollateralExcludePaths" pattern:"@exemptPath" maxItems:"@MaxWAFCollateralExcludePaths" desc:"session の行で数えないパスの glob (全体一致。* は 1 区間か区間の中の続き、** は 0 区間以上)。画面ではなく、ブラウザーや端末が自動で取りに行く要求 (止まっても人は困らず、解く画面も出ない)。除いた数は報告に残る。endpoints と labels の行、ほかの検査には効かない。[] なら何も除かない"`
	Lines        []WAFCollateralLine `yaml:"lines,omitempty" maxItems:"@MaxWAFCollateralLines" unset:"match を書いたら誤り (必須)" desc:"数える行 (例 [{ name: rate, rules: [rate-example], min_ips: 3, severity: medium }])。rules (終了ルール。空ならどのルールでも)、min_count (要求の数。CAPTCHA・Challenge は解けなかった送り元の数) か min_ips (送り元の数) の少なくとも 1 つ、severity (medium・high) を書く"`
	// SignedIn は、止めた送り元にログイン中の人がいたかを見る (ADR 0158)。書かなければ、重大度は行に書いたまま。
	SignedIn WAFCollateralSignedIn `yaml:"signed_in,omitempty" unset:"見ない (重大度は行に書いたまま)" desc:"止めた送り元から、その日か前の日に、ログイン中の利用者がアプリを使っていたかを見て、数を知らせに添える (例 { sources: [app], absent: lower })。absent: lower なら、使っていなかったと分かった送り元を除くと行の線を超えない時に、重大度を 1 段下げる。クエリは増えない"`
}

// WAFCollateralSignedIn は session.signed_in (ADR 0158)。
type WAFCollateralSignedIn struct {
	Sources      []string `yaml:"sources,omitempty" maxItems:"@MaxWAFCollateralSignedInSources" unset:"signed_in のほかの項目を書いたら誤り (必須)" desc:"ログイン中の利用者を読むソースの ID。user_multi_source.sources にあるもの (送り元ごとの利用者の数 ip_user_days を使う)"`
	LookbackDays int      `yaml:"lookback_days,omitempty" default:"1" minimum:"1" maximum:"@MaxWAFCollateralLookbackDays" desc:"その日に加えて、前の何日を見るか (UTC の日。sources を書いたとき)。長くすると、いなかったと言いにくくなる"`
	Absent       string   `yaml:"absent,omitempty" default:"keep" enum:"@WAFCollateralAbsents" desc:"いなかった送り元を除くと行の線を超えない時の重大度 (sources を書いたとき)。keep (変えない。数を添えるだけ) か lower (1 段下げる。high → medium、medium → low)。アプリのログを読み終えていない時は、lower でも下げない"`
}

// Enabled は signed_in を書いたか。
func (s WAFCollateralSignedIn) Enabled() bool { return len(s.Sources) > 0 }

// Lowers は、いなかったときに重大度を下げるか。
func (s WAFCollateralSignedIn) Lowers() bool { return s.Absent == WAFCollateralAbsentLower }

// Covers は source の利用者を見るか。
func (s WAFCollateralSignedIn) Covers(source string) bool { return slices.Contains(s.Sources, source) }

// WAFCollateralLine は session.lines の 1 行。
type WAFCollateralLine struct {
	Name     string   `yaml:"name" jsonschema:"required" pattern:"@wafCollateralName" desc:"行の名前 (報告の Key と時の値の key に出る。1〜64 文字の英数字・_・-)"`
	Rules    []string `yaml:"rules,omitempty" pattern:"@wafRuleShiftName" maxItems:"@MaxWAFCollateralRules" unset:"どの終了ルールでも数える" desc:"この終了ルール (terminatingRuleId。ルールグループなら WebACL に置いたグループの名前) で止まった・出されたときだけ数える"`
	MinCount int      `yaml:"min_count,omitempty" minimum:"1" unset:"要求の数では鳴らさない (min_ips を書く)" desc:"時の要求の数 (CAPTCHA・Challenge は解けなかった送り元の数) がこれ以上で報告"`
	MinIPs   int      `yaml:"min_ips,omitempty" minimum:"1" unset:"送り元の数では鳴らさない (min_count を書く)" desc:"時の送り元の数 (止めた送り元と、解けなかった送り元を合わせた異なりの数) がこれ以上で報告。1 人が短い時間に多く開くと正しく止まる量のルール用"`
	Severity string   `yaml:"severity" jsonschema:"required" enum:"@WAFCollateralSeverities" desc:"報告の重大度 (medium・high)。下げるのは signed_in の absent: lower だけ"`
}

// session の見方。
const (
	WAFCollateralCookieName   = "cookie_name"
	WAFCollateralCookieHeader = "cookie_header"
	// session.signed_in.absent の値
	WAFCollateralAbsentKeep  = "keep"
	WAFCollateralAbsentLower = "lower"
)

var (
	WAFCollateralSeverities = []string{"medium", "high"}
	WAFCollateralAbsents    = []string{WAFCollateralAbsentKeep, WAFCollateralAbsentLower}
	WAFCollateralMatches    = []string{WAFCollateralCookieName, WAFCollateralCookieHeader}
)

// 行の数の上限 (1 行ずつ人が選ぶ一覧。多すぎる設定は書き間違いとみなす。session はクエリの長さも決める)。
const (
	MaxWAFCollateralEndpoints = 30
	MaxWAFCollateralLines     = 20
	MaxWAFCollateralRules     = 20
	MaxWAFCollateralCountries = 30
	// MaxWAFCollateralExcludeRules は labels の 1 行の exclude_rules の上限 (ADR 0142 の追記)。
	MaxWAFCollateralExcludeRules = 10
	// MaxWAFCollateralExcludePaths は session.exclude_paths の上限 (ADR 0157)。
	MaxWAFCollateralExcludePaths = 20
	// MaxWAFCollateralSignedInSources・MaxWAFCollateralLookbackDays は session.signed_in の上限 (ADR 0158)。前の日数は retention.ip_user_days の下限 (15d) に収まる長さ。
	MaxWAFCollateralSignedInSources = 10
	MaxWAFCollateralLookbackDays    = 14
)

// DefaultCollateralExcludePaths は session.exclude_paths の既定 (ADR 0157)。どのサイトでも、画面ではなくブラウザーや端末が自動で取りに行くパスだけ。
var DefaultCollateralExcludePaths = []string{"/favicon.ico", "/apple-touch-icon*", "/.well-known/*"}

var (
	// wafCollateralName は入口と行の名前の形。時の値の key の区切り (|) を含まない。
	wafCollateralName = regexp.MustCompile(`^[0-9A-Za-z_-]{1,64}$`)
	// wafCollateralCookie は Cookie の名前の形 (ADR 0142 の 4 節)。クエリの正規表現にそのまま入るので、正規表現の特別な文字は . だけ (呼ぶ側で \. にする)。
	wafCollateralCookie = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	// wafCollateralCountry は国の形 (ISO 3166-1 alpha-2 の 2 文字の大文字)。
	wafCollateralCountry = regexp.MustCompile(`^[A-Z]{2}$`)
)

// ValidWAFCollateralCookie は Cookie の名前が、クエリに入れてよい形か (cwlogs のファズが使う)。
func ValidWAFCollateralCookie(s string) bool { return wafCollateralCookie.MatchString(s) }

// ValidWAFCollateralCountry は国が、クエリに入れてよい形か (cwlogs のファズが使う)。
func ValidWAFCollateralCountry(s string) bool { return wafCollateralCountry.MatchString(s) }

// Enabled は判定する物が 1 つでもあるか。
func (w WAFCollateral) Enabled() bool {
	return len(w.Endpoints) > 0 || len(w.Labels) > 0 || w.Session.Enabled()
}

// Enabled は session を書いたか (match があるか)。
func (s WAFCollateralSession) Enabled() bool { return s.Match != "" }

// Endpoint は入口の照合の形 (config.Endpoint。methods の並びは MethodList が名前順にする)。
func (e WAFCollateralEndpoint) Endpoint() Endpoint {
	return Endpoint{Method: e.Method, Methods: e.Methods, Path: e.Path}
}

// Watches は、終了ルール rule (グループの中のルール inner は "<グループ>/<中>") を、この行が数えるか。rules が空ならどのルールも数える。
func (l WAFCollateralLine) Watches(rule string) bool {
	if len(l.Rules) == 0 {
		return true
	}
	for _, r := range l.Rules {
		if rule == r || len(rule) > len(r) && rule[:len(r)] == r && rule[len(r)] == '/' {
			return true
		}
	}
	return false
}

func (w *WAFCollateral) applyDefaults() {
	setInt(&w.MinCount, 1)
	if w.Session.ExcludePaths == nil {
		w.Session.ExcludePaths = slices.Clone(DefaultCollateralExcludePaths)
	}
	if w.Session.SignedIn.Enabled() {
		setInt(&w.Session.SignedIn.LookbackDays, 1)
		if w.Session.SignedIn.Absent == "" {
			w.Session.SignedIn.Absent = WAFCollateralAbsentKeep
		}
	}
}

func (w WAFCollateral) validate(managed []string) error {
	if w.MinCount < 1 {
		return fmt.Errorf("min_count must be 1 or more (got %d)", w.MinCount)
	}
	if len(w.Endpoints) > MaxWAFCollateralEndpoints {
		return fmt.Errorf("endpoints: up to %d (got %d)", MaxWAFCollateralEndpoints, len(w.Endpoints))
	}
	var seen []endpointIn
	names := map[string]int{}
	for i, e := range w.Endpoints {
		if !wafCollateralName.MatchString(e.Name) {
			return fmt.Errorf("endpoints[%d]: name %q must be 1-64 letters, digits, _ and -", i, e.Name)
		}
		if j, ok := names[e.Name]; ok {
			return fmt.Errorf("endpoints[%d]: name %s is already used by endpoints[%d]", i, e.Name, j)
		}
		names[e.Name] = i
		if !slices.Contains(WAFCollateralSeverities, e.Severity) {
			return fmt.Errorf("endpoints[%d]: severity %q must be medium or high (required; there is no default)", i, e.Severity)
		}
		ep := e.Endpoint()
		if err := ep.ValidateWatched(); err != nil {
			return fmt.Errorf("endpoints[%d]: %w", i, err)
		}
		in := endpointIn{ep, "endpoints"}
		for _, p := range seen {
			if err := p.conflict(in); err != nil {
				return fmt.Errorf("endpoints[%d]: %w", i, err)
			}
		}
		seen = append(seen, in)
	}
	if len(w.Labels) > MaxWAFManagedLabels {
		return fmt.Errorf("labels: up to %d (got %d)", MaxWAFManagedLabels, len(w.Labels))
	}
	labels := map[string]int{}
	for i, l := range w.Labels {
		if !ValidWAFManagedLabel(l.Label) {
			return fmt.Errorf("labels[%d]: %q must be a full label name matching awswaf:[A-Za-z0-9_:-]{1,200}", i, l.Label)
		}
		if j, ok := labels[l.Label]; ok {
			return fmt.Errorf("labels[%d]: %s is already listed in labels[%d]", i, l.Label, j)
		}
		labels[l.Label] = i
		if !slices.Contains(managed, l.Label) {
			return fmt.Errorf("labels[%d]: %s is not in waf_managed_labels.labels (only those labels are counted in the hourly lines)", i, l.Label)
		}
		if !slices.Contains(WAFCollateralSeverities, l.Severity) {
			return fmt.Errorf("labels[%d]: severity %q must be medium or high (required; there is no default)", i, l.Severity)
		}
		if len(l.ExcludeRules) > MaxWAFCollateralExcludeRules {
			return fmt.Errorf("labels[%d]: exclude_rules: up to %d (got %d)", i, MaxWAFCollateralExcludeRules, len(l.ExcludeRules))
		}
		for j, r := range l.ExcludeRules {
			if !wafRuleShiftName.MatchString(r) {
				return fmt.Errorf("labels[%d]: exclude_rules[%d] %q must be a terminating rule name as written in the WebACL (1-128 letters, digits, _ and -)", i, j, r)
			}
			if slices.Contains(l.ExcludeRules[:j], r) {
				return fmt.Errorf("labels[%d]: exclude_rules: %q is listed twice", i, r)
			}
		}
	}
	if err := w.Session.validate(); err != nil {
		return fmt.Errorf("session: %w", err)
	}
	return nil
}

func (s WAFCollateralSession) validate() error {
	if len(s.ExcludePaths) > MaxWAFCollateralExcludePaths {
		return fmt.Errorf("exclude_paths: up to %d (got %d)", MaxWAFCollateralExcludePaths, len(s.ExcludePaths))
	}
	for i, p := range s.ExcludePaths {
		if err := validateGlobPath(p); err != nil {
			return fmt.Errorf("exclude_paths[%d]: %w", i, err)
		}
		// 決定 (ADR 0157): 頭の区間がワイルドカードか変数だけの glob は、画面まで広く除くので書かせない
		if first, _, _ := strings.Cut(p[1:], "/"); strings.Trim(first, "*") == "" || first == ":id" {
			return fmt.Errorf("exclude_paths[%d]: %q must name its first segment (it would exclude ordinary pages)", i, p)
		}
		if slices.Contains(s.ExcludePaths[:i], p) {
			return fmt.Errorf("exclude_paths: %q is listed twice", p)
		}
	}
	if err := s.SignedIn.validate(); err != nil {
		return fmt.Errorf("signed_in: %w", err)
	}
	if !s.Enabled() {
		if s.Cookie != "" || len(s.Countries) > 0 || len(s.Lines) > 0 || s.SignedIn.Enabled() {
			return fmt.Errorf("match is required (cookie_name or cookie_header)")
		}
		return nil
	}
	switch s.Match {
	case WAFCollateralCookieName:
		if !wafCollateralCookie.MatchString(s.Cookie) {
			return fmt.Errorf("cookie %q must be the session cookie's name (1-64 letters, digits, _, . and -; required with match: cookie_name)", s.Cookie)
		}
	case WAFCollateralCookieHeader:
		if s.Cookie != "" {
			return fmt.Errorf("cookie must not be written with match: cookie_header (only whether a Cookie header is present is seen)")
		}
	default:
		return fmt.Errorf("match %q must be cookie_name or cookie_header", s.Match)
	}
	if len(s.Countries) > MaxWAFCollateralCountries {
		return fmt.Errorf("countries: up to %d (got %d)", MaxWAFCollateralCountries, len(s.Countries))
	}
	for i, c := range s.Countries {
		if !wafCollateralCountry.MatchString(c) {
			return fmt.Errorf("countries[%d]: %q must be a two-letter upper-case country code (e.g. JP)", i, c)
		}
		if slices.Contains(s.Countries[:i], c) {
			return fmt.Errorf("countries: %q is listed twice", c)
		}
	}
	if len(s.Lines) == 0 {
		return fmt.Errorf("lines is required (e.g. [{ name: rate, rules: [rate-example], min_ips: 3, severity: medium }])")
	}
	if len(s.Lines) > MaxWAFCollateralLines {
		return fmt.Errorf("lines: up to %d (got %d)", MaxWAFCollateralLines, len(s.Lines))
	}
	names := map[string]int{}
	for i, l := range s.Lines {
		if !wafCollateralName.MatchString(l.Name) {
			return fmt.Errorf("lines[%d]: name %q must be 1-64 letters, digits, _ and -", i, l.Name)
		}
		if j, ok := names[l.Name]; ok {
			return fmt.Errorf("lines[%d]: name %s is already used by lines[%d]", i, l.Name, j)
		}
		names[l.Name] = i
		if len(l.Rules) > MaxWAFCollateralRules {
			return fmt.Errorf("lines[%d]: rules: up to %d (got %d)", i, MaxWAFCollateralRules, len(l.Rules))
		}
		for j, r := range l.Rules {
			if !wafRuleShiftName.MatchString(r) {
				return fmt.Errorf("lines[%d]: rules[%d] %q must be a terminating rule name (1-128 letters, digits, _ and -)", i, j, r)
			}
			if slices.Contains(l.Rules[:j], r) {
				return fmt.Errorf("lines[%d]: rules: %q is listed twice", i, r)
			}
		}
		if l.MinCount < 0 || l.MinIPs < 0 {
			return fmt.Errorf("lines[%d]: min_count and min_ips must be 1 or more", i)
		}
		if l.MinCount == 0 && l.MinIPs == 0 {
			return fmt.Errorf("lines[%d]: write min_count (requests) or min_ips (sources), or both", i)
		}
		if !slices.Contains(WAFCollateralSeverities, l.Severity) {
			return fmt.Errorf("lines[%d]: severity %q must be medium or high (required; there is no default)", i, l.Severity)
		}
	}
	return nil
}

func (s WAFCollateralSignedIn) validate() error {
	if !s.Enabled() {
		if s.LookbackDays != 0 || s.Absent != "" {
			return fmt.Errorf("sources is required (a source listed in user_multi_source.sources)")
		}
		return nil
	}
	if len(s.Sources) > MaxWAFCollateralSignedInSources {
		return fmt.Errorf("sources: up to %d (got %d)", MaxWAFCollateralSignedInSources, len(s.Sources))
	}
	for i, id := range s.Sources {
		if slices.Contains(s.Sources[:i], id) {
			return fmt.Errorf("sources: %q is listed twice", id)
		}
	}
	if s.LookbackDays < 1 || s.LookbackDays > MaxWAFCollateralLookbackDays {
		return fmt.Errorf("lookback_days must be 1 to %d (got %d)", MaxWAFCollateralLookbackDays, s.LookbackDays)
	}
	if !slices.Contains(WAFCollateralAbsents, s.Absent) {
		return fmt.Errorf("absent %q must be keep or lower", s.Absent)
	}
	return nil
}

// validateWAFCollateral は、判定する物を書いたのに材料のソースが無い設定を誤りにする (w は checks: か、プロファイルで効く値)。
//
// 決定: 材料はどれも collect: hourly の wafv2 のソースの部品の行にある。labels はさらに、そのソースが waf_managed_labels.sources に入っていること
// (ラベルの列はそのソースの waf_lines にだけある)。
func (c *Config) validateWAFCollateral(w WAFCollateral) error {
	if err := w.validate(c.Checks.WAFManagedLabels.Labels); err != nil {
		return fmt.Errorf("waf_collateral: %w", err)
	}
	if !w.Enabled() {
		return nil
	}
	hourly := c.HourlyWAFSources()
	if len(hourly) == 0 {
		return fmt.Errorf("waf_collateral: needs a cloudwatch-logs wafv2 source with collect: hourly (the hourly counts are written only for such sources)")
	}
	if len(w.Labels) > 0 && !slices.ContainsFunc(hourly, c.Checks.WAFManagedLabels.Covers) {
		return fmt.Errorf("waf_collateral: labels needs one of the hourly wafv2 sources [%s] in waf_managed_labels.sources (the label columns are read only there)", strings.Join(hourly, ", "))
	}
	for _, id := range w.Session.SignedIn.Sources {
		if !c.Checks.UserMultiSource.Covers(id) {
			return fmt.Errorf("waf_collateral: session: signed_in: source %q must be in user_multi_source.sources (the per-source user counts are written only there)", id)
		}
	}
	return nil
}
