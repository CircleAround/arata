package config

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/CircleAround/arata/internal/ja4"
	"github.com/CircleAround/arata/internal/record"
)

// WAFRuleExpect は waf_rule_expect (WAF のルールが、想定と違う物を止めた・止めるはずの物を通した。ADR 0178) の設定。
//
// 決定 (ADR 0178):
//   - 想定は人が書く。rules は「このルールが止めてよい形」、must_stop は「通ってはいけない形」。どちらにも、線と重大度の既定は無い (ADR 0014)
//   - 条件は、項目の中は「どれか」、項目どうしは「全部」。may_stop の全部に当たった要求だけを想定の内とする
//   - 数えるのは collect: hourly の wafv2 のソースの全部。今も全行を読むクエリに印の列を足すだけで、本数と読む量は増えない
type WAFRuleExpect struct {
	Window   string                 `yaml:"window,omitempty" pattern:"@duration" unset:"誤り (rules か must_stop を書いたら必須)" desc:"数を足す窓の長さ (1h〜24h。1 時間の単位)。1 時間ごとに、その時で終わる窓の数を線と比べる"`
	Rules    []WAFRuleExpectRule    `yaml:"rules,omitempty" maxItems:"@MaxWAFRuleExpectRules" unset:"巻き添えを見ない" desc:"ルールが止めてよい形 (例 [{ rule: block-tool-example, may_stop: { methods: [GET, HEAD], countries_not: [JP] }, min_count: 5, severity: high }])。このルールが止めた・CAPTCHA や Challenge を出した要求のうち、may_stop に当たらない物が min_count 以上なら知らせる"`
	MustStop []WAFRuleExpectMustRow `yaml:"must_stop,omitempty" maxItems:"@MaxWAFRuleExpectMustStop" unset:"すり抜けを見ない" desc:"通ってはいけない形 (例 [{ name: tool-a, match: { methods: [POST], labels: ['awswaf:managed:aws:bot-control:signal:automated_browser'] }, min_count: 3, severity: high }])。match に当たる要求が min_count 以上 ALLOW で通ったら知らせる (どのルールが通したかは問わない)"`
}

// WAFRuleExpectRule は waf_rule_expect.rules の 1 行。
type WAFRuleExpectRule struct {
	Rule     string      `yaml:"rule" jsonschema:"required" pattern:"@wafRuleShiftName" desc:"終了ルールの名前 (terminatingRuleId)。ルールグループなら、WebACL に置いたグループの名前。1 つのルールに 1 行"`
	MayStop  WAFExpectIf `yaml:"may_stop" jsonschema:"required" desc:"止めてよい形。書いた項目の全部に当たった要求だけを想定の内とする"`
	MinCount int         `yaml:"min_count" jsonschema:"required" minimum:"1" desc:"窓の中の、想定の外の要求がこの数以上なら知らせる"`
	Severity string      `yaml:"severity" jsonschema:"required" enum:"@WAFRuleShiftSeverities" desc:"報告の重大度 (medium・high)。上げも下げもしない"`
	Expires  string      `yaml:"expires,omitempty" pattern:"@wafRuleShiftDate" unset:"いつまでも見る" desc:"この行を見る最後の日 (UTC。YYYY-MM-DD)。過ぎた行は判定せず、coverage の注記に出す"`
}

// WAFRuleExpectMustRow は waf_rule_expect.must_stop の 1 行。
type WAFRuleExpectMustRow struct {
	Name     string      `yaml:"name" jsonschema:"required" pattern:"@wafCollateralName" desc:"形の名前 (報告の Key に出る。1〜64 文字の英数字・_・-)"`
	Match    WAFExpectIf `yaml:"match" jsonschema:"required" desc:"通ってはいけない形。書いた項目の全部に当たった要求だけを数える"`
	MinCount int         `yaml:"min_count" jsonschema:"required" minimum:"1" desc:"窓の中で、この数以上が ALLOW で通ったら知らせる"`
	Severity string      `yaml:"severity" jsonschema:"required" enum:"@WAFRuleShiftSeverities" desc:"報告の重大度 (medium・high)。上げも下げもしない"`
	Expires  string      `yaml:"expires,omitempty" pattern:"@wafRuleShiftDate" unset:"いつまでも見る" desc:"この行を見る最後の日 (UTC。YYYY-MM-DD)。過ぎた行は判定せず、coverage の注記に出す"`
}

// WAFExpectIf は要求の形の条件 (項目の中は「どれか」、項目どうしは「全部」)。JSON の形は、報告の data にそのまま出る。
type WAFExpectIf struct {
	Methods      []string `yaml:"methods,omitempty" json:"methods,omitempty" pattern:"@httpMethod" maxItems:"@MaxWAFExpectItems" unset:"メソッドを問わない" desc:"HTTP メソッド (大文字。例 [GET, HEAD])"`
	Countries    []string `yaml:"countries,omitempty" json:"countries,omitempty" pattern:"@wafCollateralCountry" maxItems:"@MaxWAFExpectItems" unset:"国を問わない" desc:"WAF のログの国 (httpRequest.country。2 文字の大文字) がこのどれか"`
	CountriesNot []string `yaml:"countries_not,omitempty" json:"countries_not,omitempty" pattern:"@wafCollateralCountry" maxItems:"@MaxWAFExpectItems" unset:"国を問わない" desc:"国がこのどれでもない (例 [JP] で国外)。国の分からない要求は当たらない。countries と一緒には書けない"`
	Endpoints    Names    `yaml:"endpoints,omitempty" json:"endpoints,omitempty" unset:"口を問わない" desc:"口 (endpoints:) か束 (endpoint_groups:) の名前のどれか。WAF のログのメソッド (methods と front_methods) とパスで当てる"`
	JA4          []string `yaml:"ja4,omitempty" json:"ja4,omitempty" maxItems:"@MaxWAFExpectItems" unset:"JA4 を問わない" desc:"JA4 のどれか。全体、a 部と b 部 (<a>_<b>)、b 部だけ ('*_<b>') のどれかで書く"`
	Clients      []string `yaml:"clients,omitempty" json:"clients,omitempty" pattern:"@familyName" maxItems:"@MaxWAFExpectItems" unset:"User-Agent を問わない" desc:"User-Agent の名乗りのどれか (client_mismatch.families の名前。claim で当てる。本物かは見ない)"`
	Labels       []string `yaml:"labels,omitempty" json:"labels,omitempty" pattern:"@wafManagedLabelPattern" maxItems:"@MaxWAFExpectItems" unset:"ラベルを問わない" desc:"WAF のラベルの完全な名前 (awswaf: から) のどれかが付いている"`

	// Entries は endpoints を開いた口 (読み込みが作る)。
	Entries []Endpoint `yaml:"-" json:"-"`
}

// UnmarshalYAML は条件を読む。値の無い項目 (空・null) は誤りにする: 条件が 1 つ消えると、黙って広い形に当たる。
// 独自の読み方をすると、読み込み全体の「知らない鍵は誤り」が効かなくなるので、ここで確かめる (unmarshalRow と同じ)。
func (m *WAFExpectIf) UnmarshalYAML(v *yaml.Node) error {
	if v.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: must be a mapping of conditions (e.g. { methods: [GET], countries_not: [JP] })", v.Line)
	}
	out := WAFExpectIf{}
	names := (*[]string)(&out.Endpoints)
	lists := map[string]*[]string{"methods": &out.Methods, "countries": &out.Countries, "countries_not": &out.CountriesNot, "endpoints": names,
		"ja4": &out.JA4, "clients": &out.Clients, "labels": &out.Labels}
	for i := 0; i+1 < len(v.Content); i += 2 {
		k, val := v.Content[i], v.Content[i+1]
		dst, ok := lists[k.Value]
		if !ok {
			return fmt.Errorf("line %d: unknown condition %q (one of %s)", k.Line, k.Value, strings.Join(sortedKeys(lists), ", "))
		}
		if *dst != nil {
			return fmt.Errorf("line %d: %q is written twice", k.Line, k.Value)
		}
		var err error
		if dst == names {
			err = val.Decode(&out.Endpoints)
		} else {
			err = val.Decode(dst)
		}
		if err != nil {
			return fmt.Errorf("line %d: %s: %w", k.Line, k.Value, err)
		}
		if len(*dst) == 0 {
			return fmt.Errorf("line %d: %s: write at least one value (or remove the condition)", k.Line, k.Value)
		}
	}
	*m = out
	return nil
}

const (
	// MaxWAFRuleExpectRules・MaxWAFRuleExpectMustStop は行の数の上限、MaxWAFExpectItems は条件の 1 項目に並べる数の上限 (クエリの文の長さを決める)。
	MaxWAFRuleExpectRules    = 20
	MaxWAFRuleExpectMustStop = 20
	MaxWAFExpectItems        = 20
	// MaxWAFRuleExpectWindow は window の上限 (前の日の時の値までで足せる長さ)。
	MaxWAFRuleExpectWindow = 24 * time.Hour
)

// Enabled は見る行が 1 つでもあるか。
func (w WAFRuleExpect) Enabled() bool { return len(w.Rules) > 0 || len(w.MustStop) > 0 }

// WindowHours は窓の長さ (時の数。1〜24)。
func (w WAFRuleExpect) WindowHours() int {
	d, _ := ParseDuration(w.Window)
	return min(max(int(d/time.Hour), 1), int(MaxWAFRuleExpectWindow/time.Hour))
}

// empty は条件が 1 つも無いか。
func (m WAFExpectIf) empty() bool {
	return len(m.Methods)+len(m.Countries)+len(m.CountriesNot)+len(m.Endpoints)+len(m.JA4)+len(m.Clients)+len(m.Labels) == 0
}

func (m WAFExpectIf) validate(families []ClientFamily) error {
	if m.empty() {
		return fmt.Errorf("at least one condition is required (methods, countries, countries_not, endpoints, ja4, clients or labels)")
	}
	if len(m.Countries) > 0 && len(m.CountriesNot) > 0 {
		return fmt.Errorf("countries and countries_not cannot be used together")
	}
	for _, x := range []struct {
		name  string
		items []string
		ok    func(string) bool
		form  string
	}{
		{"methods", m.Methods, httpMethod.MatchString, "an upper-case HTTP method"},
		{"countries", m.Countries, ValidWAFCollateralCountry, "two upper-case letters"},
		{"countries_not", m.CountriesNot, ValidWAFCollateralCountry, "two upper-case letters"},
		{"endpoints", m.Endpoints, func(s string) bool { return s != "" }, "a name under endpoints or endpoint_groups"},
		{"ja4", m.JA4, ja4.ValidPattern, "a JA4 fingerprint, its a and b parts, or its b part (e.g. t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb, t13d1516h2_aaaaaaaaaaaa, '*_aaaaaaaaaaaa')"},
		{"clients", m.Clients, func(s string) bool {
			return slices.ContainsFunc(families, func(f ClientFamily) bool { return f.Name == s })
		}, "a name in client_mismatch.families"},
		{"labels", m.Labels, ValidWAFManagedLabel, "a full label name matching awswaf:[A-Za-z0-9_:-]{1,200}"},
	} {
		if len(x.items) > MaxWAFExpectItems {
			return fmt.Errorf("%s: up to %d (got %d)", x.name, MaxWAFExpectItems, len(x.items))
		}
		for i, s := range x.items {
			if !x.ok(s) {
				return fmt.Errorf("%s: %q must be %s", x.name, s, x.form)
			}
			if slices.Contains(x.items[:i], s) {
				return fmt.Errorf("%s: %q is listed twice", x.name, s)
			}
		}
	}
	return nil
}

func validateExpectLine(minCount int, severity, expires string) error {
	if minCount < 1 {
		return fmt.Errorf("min_count >= 1 is required (there is no default)")
	}
	if !contains(WAFRuleShiftSeverities, severity) {
		return fmt.Errorf("severity %q must be medium or high (required; there is no default)", severity)
	}
	if expires != "" {
		if _, err := time.Parse(record.DateLayout, expires); err != nil || !wafRuleShiftDate.MatchString(expires) {
			return fmt.Errorf("expires %q must be a date (YYYY-MM-DD)", expires)
		}
	}
	return nil
}

func (w WAFRuleExpect) validate(families []ClientFamily) error {
	if w.Window != "" || w.Enabled() {
		if d, err := ParseDuration(w.Window); err != nil || d < time.Hour || d > MaxWAFRuleExpectWindow || d%time.Hour != 0 {
			return fmt.Errorf("window is required, between 1h and 24h in whole hours (got %q)", w.Window)
		}
	}
	if len(w.Rules) > MaxWAFRuleExpectRules {
		return fmt.Errorf("rules: up to %d (got %d)", MaxWAFRuleExpectRules, len(w.Rules))
	}
	if len(w.MustStop) > MaxWAFRuleExpectMustStop {
		return fmt.Errorf("must_stop: up to %d (got %d)", MaxWAFRuleExpectMustStop, len(w.MustStop))
	}
	seen := map[string]int{}
	for i, r := range w.Rules {
		if !wafRuleShiftName.MatchString(r.Rule) {
			return fmt.Errorf("rules[%d]: rule %q must be a terminating rule name (1-128 letters, digits, _ and -)", i, r.Rule)
		}
		if j, ok := seen[r.Rule]; ok {
			return fmt.Errorf("rules[%d]: rule %s is already in rules[%d]: write one row per rule", i, r.Rule, j)
		}
		seen[r.Rule] = i
		if err := r.MayStop.validate(families); err != nil {
			return fmt.Errorf("rules[%d] (%s): may_stop: %w", i, r.Rule, err)
		}
		if err := validateExpectLine(r.MinCount, r.Severity, r.Expires); err != nil {
			return fmt.Errorf("rules[%d] (%s): %w", i, r.Rule, err)
		}
	}
	seen = map[string]int{}
	for i, r := range w.MustStop {
		if !wafCollateralName.MatchString(r.Name) {
			return fmt.Errorf("must_stop[%d]: name %q must be 1-64 letters, digits, _ and -", i, r.Name)
		}
		if j, ok := seen[r.Name]; ok {
			return fmt.Errorf("must_stop[%d]: name %s is already used by must_stop[%d]", i, r.Name, j)
		}
		seen[r.Name] = i
		if err := r.Match.validate(families); err != nil {
			return fmt.Errorf("must_stop[%d] (%s): match: %w", i, r.Name, err)
		}
		if err := validateExpectLine(r.MinCount, r.Severity, r.Expires); err != nil {
			return fmt.Errorf("must_stop[%d] (%s): %w", i, r.Name, err)
		}
	}
	return nil
}

// validateWAFRuleExpect は、行を書いたのに時の単位で読む wafv2 のソースが無い設定を誤りにする。
func (c *Config) validateWAFRuleExpect(w WAFRuleExpect) error {
	if !w.Enabled() || len(c.HourlyWAFSources()) > 0 {
		return nil
	}
	return fmt.Errorf("waf_rule_expect: needs a cloudwatch-logs wafv2 source with collect: hourly (requests are counted per hour only for such sources)")
}

// resolveWAFRuleExpect は、条件の endpoints の名前を、WAF のログに当てる口に開く。
func (c *Config) resolveWAFRuleExpect() error {
	w := &c.Checks.WAFRuleExpect
	resolve := func(where string, n int, at func(int) *WAFExpectIf) error {
		set := endpointRowSet{where: where}
		for i := 0; i < n; i++ {
			m := at(i)
			if m.Endpoints == nil {
				continue
			}
			// 同じ口を 2 つ以上の行の条件に書ける。上から最初の 1 行に数える決まりを当てないよう、行ごとに開いて 1 つの組にまとめる
			ts, err := c.resolveRows(where, []Names{m.Endpoints})
			if err != nil {
				return err
			}
			c.endpointRows = c.endpointRows[:len(c.endpointRows)-1]
			m.Entries = nil
			for _, t := range ts {
				eps, err := t.entries(true, false)
				if err != nil {
					return fmt.Errorf("%s: %w", where, err)
				}
				// methods と両方書けば、両方に当たる要求だけ (1 つの「<メソッド> <パス>」の照合にまとめる)
				for _, e := range eps {
					if len(m.Methods) > 0 {
						both := slices.DeleteFunc(e.MethodList(), func(s string) bool { return !slices.Contains(m.Methods, s) })
						if len(both) == 0 {
							continue
						}
						e.Method, e.Methods = "", both
					}
					m.Entries = append(m.Entries, e)
				}
				if !slices.ContainsFunc(set.targets, func(x RowTarget) bool { return x.Name == t.Name }) {
					t.Row = i
					set.targets = append(set.targets, t)
				}
			}
			if len(m.Entries) == 0 {
				return fmt.Errorf("%s: methods %v and endpoints %v never match together (the WAF log shows methods and front_methods of an endpoint)", where, m.Methods, m.Endpoints)
			}
		}
		if len(set.targets) > 0 {
			c.endpointRows = append(c.endpointRows, set)
		}
		return nil
	}
	if err := resolve("checks.waf_rule_expect.rules.may_stop.endpoints", len(w.Rules), func(i int) *WAFExpectIf { return &w.Rules[i].MayStop }); err != nil {
		return err
	}
	return resolve("checks.waf_rule_expect.must_stop.match.endpoints", len(w.MustStop), func(i int) *WAFExpectIf { return &w.MustStop[i].Match })
}
