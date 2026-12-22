package config

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/CircleAround/arata/internal/ja4"
)

// ClientMismatch は client_mismatch (TLS の指紋 (JA4) と User-Agent の名乗りの食い違い。ADR 0100) の設定。
//
// 決定 (ADR 0100 の 2 節):
//   - sources と families は既定で空 (クエリを流さない。ADR 0014)。雛形は families: [] を書き出し、playbook に本物のアプリの JA4 を選ぶ手順を書く
//   - families の正規表現は Insights の文に入れる。RE2 で読めること・`"` を含まないこと・256 文字までを確かめる。
//     `/` は書ける (UA の名乗りに `/` が入るため。ADR 0100 の例も `ExampleApp/...`)。クエリに入れるときに `\/` に直す (collect/cwlogs の client.go)。
//     そのため `\/` は書けない (直すと `\\/` になる)。名前付きの捕捉も書けない (クエリの項目になり、系統の印と重なる)
//   - kind: app は claim・shape・ja4 が必須。kind: browser は claim だけ (ブラウザの UA の形と JA4 は版・OS で広い)
//   - sources と families は収集の条件 (クエリの形を決める。CollectionParams)。min_count は判定だけで、overrides で変えられる
type ClientMismatch struct {
	// Sources はクエリ client_mix を流す wafv2 のソース。空なら流さない。
	Sources []string `yaml:"sources" unset:"読まない" desc:"JA4 と UA の名乗りを数える wafv2 のソースの id。空なら読まない。集計条件"`
	// Families は名乗りの系統 (8 つまで。先に書いたものから当てる)。
	Families []ClientFamily `yaml:"families" unset:"何もしない" maxItems:"@MaxClientFamilies" desc:"名乗りの系統 (8 つまで。例 [{ name: app_ios, kind: app, claim: 'ExampleApp/[^ ]* \\([^)]*ios', shape: '<UA の全体の正規表現>', ja4: [<本物のアプリの JA4>] }, { name: browser, kind: browser, claim: 'Mozilla/5\\.0 ' }])。空なら何もしない。選び方は playbook。集計条件"`
	// MinCount は 1 時間の (系統, JA4) の件数の下限。これより少ない組は判定しない (数は日の値に残る)。
	MinCount int `yaml:"min_count" default:"20" minimum:"1" desc:"1 時間の束 (系統, JA4 の a 部と b 部) の件数の下限。これより少ない束は判定しない (仮の値。日の値 client_mix_hour で見直す)"`
	// MaxIPLookups は、1 日・1 ソースに、止める案の IP を知るために WAF のログを 1 時間分引き直す回数の上限 (ADR 0100 の 5 節。費用の上限)。
	MaxIPLookups int `yaml:"max_ip_lookups" default:"6" minimum:"1" maximum:"@MaxClientIPLookups" desc:"止める案の IP を知るために WAF のログを 1 時間分引き直す、1 日・1 ソースの回数の上限 (1〜24。high を先に。仮の値)。集計条件"`
	// BaselineDays は、B の束が常連か (前の日に min_count 以上の時があったか) を見る日数 (ADR 0100 の追記)。
	BaselineDays int `yaml:"baseline_days" default:"14" minimum:"1" maximum:"@maxClientBaselineDays" desc:"ブラウザの束が常連か (前の日に 1 時間 min_count 以上の時があったか) を見る日数。常連は low、新顔は medium"`
	// MinBaselineDays は、常連かを決めるのに要る、記録のある前の日の数。足りない間の B は low (新顔か分からない)。
	MinBaselineDays int `yaml:"min_baseline_days" default:"7" minimum:"1" maximum:"@maxClientBaselineDays" desc:"常連かを決めるのに要る、記録のある前の日の数。足りない間のブラウザの束は low"`
	// ExcludeWAFLabels は、B (ブラウザの名乗り) から外す要求の WAF のラベル (完全な名前。例 awswaf:managed:aws:bot-control:bot:verified)。
	// WAF のログの labels[].name のどれかが一致した要求は、B の数に入れず、client_mix_excluded に数える (ADR 0100 の追記)。
	ExcludeWAFLabels []string `yaml:"exclude_waf_labels" unset:"ラベルでは外さない" pattern:"@wafLabelName" maxItems:"@MaxClientExcludes" desc:"ブラウザの束 (B) から外す要求の WAF のラベル (完全な名前。例 [awswaf:managed:aws:bot-control:bot:verified]。Bot Control の検証済みのボット)。外した数は client_mix_excluded に残る。空なら外さない。集計条件"`
	// ExcludeWAFRules は、B から外す要求を終わらせた WAF の規則の名前 (WAF のログの terminatingRuleId)。
	ExcludeWAFRules []string `yaml:"exclude_waf_rules" unset:"規則では外さない" pattern:"@wafRuleName" maxItems:"@MaxClientExcludes" desc:"ブラウザの束 (B) から外す要求を終わらせた WAF の規則の名前 (terminatingRuleId。例 [allow-good-bots])。空なら外さない。集計条件"`
}

// MaxClientIPLookups は max_ip_lookups の上限 (1 日の時の数)。
const MaxClientIPLookups = 24

// exclude_waf_labels・exclude_waf_rules の上限 (ADR 0100 の追記)。形は AWS WAF の API の Label.Name・Rule.Name のとおり
// (ラベルは英数字・_・-・: の 1〜1024 文字、規則は英数字・_・- の 1〜128 文字)。クエリの /.../ に入れるので、/・"・\ を含まないことも見ている。
// 数と長さの和は、クエリの文を 10,000 文字に収めるため。
const (
	MaxClientExcludes     = 20
	maxClientExcludeChars = 1000
	maxWAFLabelLen        = 1024
	maxWAFRuleLen         = 128
)

var (
	wafLabelName = regexp.MustCompile(`^[0-9A-Za-z_:-]+$`)
	wafRuleName  = regexp.MustCompile(`^[0-9A-Za-z_-]+$`)
)

// ExcludesWAF は、WAF のラベルか規則で B から外す要求があるか (クエリに印の列を足すか)。
func (c ClientMismatch) ExcludesWAF() bool {
	return len(c.ExcludeWAFLabels) > 0 || len(c.ExcludeWAFRules) > 0
}

// ClientFamily は名乗りの系統 1 つ。
type ClientFamily struct {
	// Name は系統の名前 (日の値の key に入る)。
	Name string `yaml:"name" jsonschema:"required" pattern:"@familyName" desc:"系統の名前 (小文字で始まる小文字・数字・_ の 32 文字まで)"`
	// Kind は app (本物のアプリ。形と JA4 を決めて持つ) か browser。
	Kind string `yaml:"kind" jsonschema:"required,enum=@familyKinds" desc:"app は本物のアプリ (shape と ja4 も必須)、browser はブラウザ (claim だけ)"`
	// Claim はこの系統を名乗っている (UA の頭からの正規表現)。
	Claim string `yaml:"claim" jsonschema:"required" desc:"この系統を名乗る User-Agent の、頭からの正規表現 (RE2。/ はそのまま書く。\" と名前付きキャプチャは書けない)"`
	// Shape は本物の形 (UA の全体の正規表現。kind: app だけ)。
	Shape string `yaml:"shape" unset:"kind: app では誤り (必須)" desc:"本物のアプリの User-Agent の全体の正規表現 (RE2)。kind: app だけ"`
	// JA4 は本物のアプリの JA4 (kind: app だけ)。全体 (完全一致)、a 部と b 部 (`<a>_<b>`)、b 部だけ (`*_<b>`) で書ける (ADR 0100 の追記)。
	JA4 []string `yaml:"ja4" unset:"kind: app では誤り (必須)" desc:"本物のアプリの JA4。全体、a 部と b 部 (<a>_<b>)、b 部だけ ('*_<b>') のどれかで書く。kind: app だけ"`
}

// 系統の種類。
const (
	FamilyApp     = "app"
	FamilyBrowser = "browser"
)

// 設定の上限 (ADR 0100 の 2 節)。クエリの文を 10,000 文字に収める。
const (
	MaxClientFamilies = 8
	maxClientRegexLen = 256
)

var familyName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// Covers はソース id でクエリ client_mix を流すか。
func (c ClientMismatch) Covers(id string) bool { return containsString(c.Sources, id) }

// Family は名前の系統。
func (c ClientMismatch) Family(name string) (ClientFamily, bool) {
	for _, f := range c.Families {
		if f.Name == name {
			return f, true
		}
	}
	return ClientFamily{}, false
}

// HasJA4 は s が本物のアプリの JA4 の一覧にあるか。
func (f ClientFamily) HasJA4(s string) bool {
	for _, p := range f.JA4 {
		if ja4.MatchPattern(p, s) {
			return true
		}
	}
	return false
}

func (c *ClientMismatch) applyDefaults() {
	setInt(&c.MinCount, 20)
	setInt(&c.MaxIPLookups, 6)
	setInt(&c.BaselineDays, 14)
	setInt(&c.MinBaselineDays, 7)
}

func (c ClientMismatch) validate() error {
	if c.MinCount < 1 {
		return fmt.Errorf("min_count must be 1 or more (got %d)", c.MinCount)
	}
	if c.MaxIPLookups < 1 || c.MaxIPLookups > MaxClientIPLookups {
		return fmt.Errorf("max_ip_lookups must be 1 to %d (got %d)", MaxClientIPLookups, c.MaxIPLookups)
	}
	if c.BaselineDays < 1 || c.BaselineDays > maxClientBaselineDays {
		return fmt.Errorf("baseline_days must be 1 to %d (got %d)", maxClientBaselineDays, c.BaselineDays)
	}
	if c.MinBaselineDays < 1 || c.MinBaselineDays > c.BaselineDays {
		return fmt.Errorf("min_baseline_days must be 1 to baseline_days (%d) (got %d)", c.BaselineDays, c.MinBaselineDays)
	}
	if err := ValidateClientExcludes(c); err != nil {
		return err
	}
	if len(c.Families) > MaxClientFamilies {
		return fmt.Errorf("families: up to %d (got %d; the query text must stay within the Logs Insights limit)", MaxClientFamilies, len(c.Families))
	}
	seen := map[string]bool{}
	for i, f := range c.Families {
		if !familyName.MatchString(f.Name) {
			return fmt.Errorf("families[%d]: name %q must match %s", i, f.Name, familyName)
		}
		if seen[f.Name] {
			return fmt.Errorf("families[%d]: name %q is listed twice", i, f.Name)
		}
		seen[f.Name] = true
		if err := ValidateClientRegex("claim", f.Claim); err != nil {
			return fmt.Errorf("families[%d] (%s): %w", i, f.Name, err)
		}
		switch f.Kind {
		case FamilyApp:
			if f.Shape == "" || len(f.JA4) == 0 {
				return fmt.Errorf("families[%d] (%s): kind app needs claim, shape and ja4 (the genuine app's User-Agent shape and JA4)", i, f.Name)
			}
			if err := ValidateClientRegex("shape", f.Shape); err != nil {
				return fmt.Errorf("families[%d] (%s): %w", i, f.Name, err)
			}
			for _, s := range f.JA4 {
				if !ja4.ValidPattern(s) {
					return fmt.Errorf("families[%d] (%s): ja4 %q is not a JA4 fingerprint, its a and b parts, or its b part (e.g. t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb, t13d1516h2_aaaaaaaaaaaa, '*_aaaaaaaaaaaa')", i, f.Name, s)
				}
			}
		case FamilyBrowser:
			if f.Shape != "" || len(f.JA4) > 0 {
				return fmt.Errorf("families[%d] (%s): kind browser takes claim only (shape and ja4 are for kind app)", i, f.Name)
			}
		default:
			return fmt.Errorf("families[%d] (%s): kind %q must be app or browser", i, f.Name, f.Kind)
		}
	}
	return nil
}

// ValidateClientExcludes は exclude_waf_labels・exclude_waf_rules を確かめる (クエリ client_mix の /.../ に入れられるか)。
func ValidateClientExcludes(c ClientMismatch) error {
	if err := validateWAFNames("exclude_waf_labels", c.ExcludeWAFLabels, wafLabelName, maxWAFLabelLen); err != nil {
		return err
	}
	if err := validateWAFNames("exclude_waf_rules", c.ExcludeWAFRules, wafRuleName, maxWAFRuleLen); err != nil {
		return err
	}
	if n := len(strings.Join(c.ExcludeWAFLabels, "")) + len(strings.Join(c.ExcludeWAFRules, "")); n > maxClientExcludeChars {
		return fmt.Errorf("exclude_waf_labels and exclude_waf_rules: up to %d characters in all (got %d; the query text must stay within the Logs Insights limit)", maxClientExcludeChars, n)
	}
	return nil
}

// validateWAFNames は exclude_waf_labels・exclude_waf_rules の値を確かめる。
func validateWAFNames(field string, names []string, form *regexp.Regexp, maxLen int) error {
	if len(names) > MaxClientExcludes {
		return fmt.Errorf("%s: up to %d (got %d)", field, MaxClientExcludes, len(names))
	}
	seen := map[string]bool{}
	for i, s := range names {
		switch {
		case len(s) > maxLen:
			return fmt.Errorf("%s[%d]: longer than %d characters", field, i, maxLen)
		case !form.MatchString(s):
			return fmt.Errorf("%s[%d]: %q must match %s (the AWS WAF name; write the full name)", field, i, s, form)
		case seen[s]:
			return fmt.Errorf("%s: %q is listed twice", field, s)
		}
		seen[s] = true
	}
	return nil
}

// ValidateClientRegex は系統の正規表現 (claim・shape) が Insights の文に入れられるかを確かめる (ADR 0100 の 2 節)。
// クエリはこれを `(?:<re>)` で包み、`/` を `\/` に直して /.../ に入れる (collect/cwlogs の client.go)。包んだ形で RE2 に読めることを見るので、
// 包みを壊す値 (`\Q` で後ろを文字にする、閉じていない括弧) も拒む。
func ValidateClientRegex(field, re string) error {
	switch {
	case re == "":
		return fmt.Errorf("%s is required", field)
	case len(re) > maxClientRegexLen:
		return fmt.Errorf("%s is longer than %d characters", field, maxClientRegexLen)
	case strings.ContainsFunc(re, func(r rune) bool { return r < 0x20 || r == 0x7f }):
		return fmt.Errorf("%s must not contain control characters (use \\n or \\t in the regex)", field)
	case strings.Contains(re, `"`):
		return fmt.Errorf("%s must not contain \" (it goes into the Logs Insights query text)", field)
	case strings.Contains(re, `\/`):
		return fmt.Errorf("%s must not contain \\/ (write / as is; it is escaped when the query is built)", field)
	case strings.Contains(re, "(?<") || strings.Contains(re, "(?P<"):
		return fmt.Errorf("%s must not have named groups (they would become fields of the query; use (?:...))", field)
	}
	if strings.Contains(re, `\Q`) {
		return fmt.Errorf("%s must not contain \\Q (it would quote the rest of the query's regex)", field)
	}
	if _, err := regexp.Compile(re); err != nil {
		return fmt.Errorf("%s: %w", field, err)
	}
	if _, err := regexp.Compile("^(?:" + re + ")$"); err != nil {
		return fmt.Errorf("%s: %w", field, err)
	}
	return nil
}

// validateClientSources は client_mismatch.sources が wafv2 のソースかを確かめる。
func (c *Config) validateClientSources() error {
	seen := map[string]bool{}
	for _, id := range c.Checks.ClientMismatch.Sources {
		if seen[id] {
			return fmt.Errorf("client_mismatch: sources: %q is listed twice", id)
		}
		seen[id] = true
		var s Source
		ok := false
		for _, x := range c.Sources {
			if x.ID == id {
				s, ok = x, true
			}
		}
		if !ok {
			return fmt.Errorf("client_mismatch: sources: source %q is not defined", id)
		}
		if s.Kind != KindCloudWatchLogs || s.Format != FormatWAFv2 {
			return fmt.Errorf("client_mismatch: sources: source %q must be a cloudwatch-logs wafv2 source", id)
		}
	}
	return nil
}
