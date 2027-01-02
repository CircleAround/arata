package config

import (
	"fmt"
	"regexp"
	"slices"

	"gopkg.in/yaml.v3"
)

// query の番号 (user_id_enumeration.query_ids。ADR 0169)。
//
// 決定: 読むのは、ここに書いた口の、書いた名前の値だけ。値は異なりを数えるためにメモリーの中でだけ使い、ストアにも報告にも書かない。
// 暗黙の既定を持たない (param と min_distinct は必須。ADR 0014)。

// MaxQueryIDs は query_ids の口の数の上限 (口ごとに signup_waf の parse が 2 つ、列が 2 つ増える)。
const MaxQueryIDs = 5

// queryParamName は query の名前の形 (signup_waf の正規表現にそのまま入る。特殊な文字を含まない)。
var queryParamName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// QueryIDRow は user_id_enumeration.query_ids の行。
type QueryIDRow struct {
	Use         Names   `yaml:"use" json:"use" jsonschema:"required" desc:"口 (endpoints:) か束 (endpoint_groups:) の名前。signup_waf の列の名前と指摘の Key になる (小文字・数字・_ の 1〜32 字)。WAF のログで見えるメソッドで当てる"`
	Param       string  `yaml:"param" json:"param,omitempty" jsonschema:"required" pattern:"@queryParamName" desc:"番号の入る query の名前 (1 つ。大文字と小文字を区別する。例 recipient_id)。トークンやパスワードの入る名前は書かない (値が Logs Insights の結果に出て、AWS の側に残る)"`
	MinDistinct float64 `yaml:"min_distinct" json:"min_distinct,omitempty" jsonschema:"required" minimum:"2" desc:"60 分の窓の、(送り元, 口) の異なる値の数の線。窓に掛かる部品の最大 (下限) か和 (上限) がこれ以上なら報告する"`
}

// UnmarshalYAML は行を読む。
func (r *QueryIDRow) UnmarshalYAML(v *yaml.Node) error { return unmarshalRow(v, r) }

// MarshalYAML は行を書き出す。
func (r QueryIDRow) MarshalYAML() (any, error) { return marshalRow(r) }

// QueryIDEndpoint は query_ids の行を開いたもの。
type QueryIDEndpoint struct {
	Name        string     `yaml:"name" jsonschema:"required" pattern:"@deniedGroupName" desc:"口の名前"`
	Entries     []Endpoint `yaml:"entries" jsonschema:"required" desc:"WAF のログで見える入口"`
	Param       string     `yaml:"param" jsonschema:"required" pattern:"@queryParamName" desc:"query の名前"`
	MinDistinct float64    `yaml:"min_distinct" jsonschema:"required" minimum:"2" desc:"60 分の窓の異なる値の数の線"`
}

// CountsQueryIDs は query の番号を数えるか。
func (u UserIDEnumeration) CountsQueryIDs() bool { return len(u.QueryEndpoints) > 0 }

func (c *Config) resolveQueryIDs() error {
	u := &c.Checks.UserIDEnumeration
	const where = "checks.user_id_enumeration.query_ids"
	if u.QueryIDs == nil {
		return nil
	}
	if len(u.QueryIDs) > MaxQueryIDs {
		return fmt.Errorf("%s: up to %d (got %d)", where, MaxQueryIDs, len(u.QueryIDs))
	}
	uses := make([]Names, len(u.QueryIDs))
	for i, r := range u.QueryIDs {
		uses[i] = r.Use
	}
	targets, err := c.resolveRows(where, uses)
	if err != nil {
		return err
	}
	u.QueryEndpoints = nil
	for _, t := range targets {
		eps, err := t.entries(true, false)
		if err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		row := u.QueryIDs[t.Row]
		u.QueryEndpoints = append(u.QueryEndpoints, QueryIDEndpoint{Name: t.Name, Entries: eps, Param: row.Param, MinDistinct: row.MinDistinct})
	}
	return nil
}

// validateQueryIDs は query_ids の行と、読むクエリ (signup_waf) があるかを確かめる。
func (c *Config) validateQueryIDs() error {
	u := c.Checks.UserIDEnumeration
	if !u.CountsQueryIDs() {
		return nil
	}
	const where = "user_id_enumeration: query_ids"
	if len(c.Checks.SignupWAF.Sources) == 0 {
		return fmt.Errorf("%s needs signup_waf.sources (the values are read by the signup_waf query of the WAF log; no query is added)", where)
	}
	if len(u.QueryEndpoints) > MaxQueryIDs {
		return fmt.Errorf("%s: up to %d (got %d; a list or a group counts one per name)", where, MaxQueryIDs, len(u.QueryEndpoints))
	}
	var seen []endpointIn
	// ログインの POST は、印のラベルの付いた分だけを残す行がある。同じ要求を query の番号でも残すと、その数が変わる
	if c.Checks.LoginWAFRisk.Enabled() {
		for _, p := range c.Checks.LoginWAFRisk.LoginPaths {
			seen = append(seen, endpointIn{Endpoint{Method: "POST", Path: p}, "login_waf_risk.endpoints"})
		}
	}
	for i, e := range u.QueryEndpoints {
		at := fmt.Sprintf("%s: %s", where, e.Name)
		if !deniedGroupName.MatchString(e.Name) {
			return fmt.Errorf("%s: name %q must be 1-32 of a-z, 0-9 and _ here (it becomes a column of the query)", where, e.Name)
		}
		if slices.ContainsFunc(u.QueryEndpoints[:i], func(x QueryIDEndpoint) bool { return x.Name == e.Name }) {
			return fmt.Errorf("%s: listed twice", at)
		}
		if !queryParamName.MatchString(e.Param) {
			return fmt.Errorf("%s: param %q must be one query parameter name (1-64 of A-Z, a-z, 0-9, _ and -)", at, e.Param)
		}
		if !(e.MinDistinct >= 2) {
			return fmt.Errorf("%s: min_distinct is required (>= 2)", at)
		}
		var err error
		if seen, err = validateEndpoints(at, e.Entries, seen, e.Name, true); err != nil {
			return err
		}
	}
	return nil
}
