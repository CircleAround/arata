package config

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
)

// WAFChangeSeverities は defense_evasion.waf の項目に書ける重大度。
var WAFChangeSeverities = []string{"low", "medium", "high"}

// DefenseEvasionWAF は defense_evasion.waf (WAF の中身の変更。ADR 0180)。
//
// 決定: どの項目にも既定は無い。書かない監査は、判定も保存も変わらない (日に何度も直す所で、版を上げただけで high が増えないように)。
type DefenseEvasionWAF struct {
	Detached string `yaml:"detached,omitempty" unset:"見ない" template:"high" jsonschema:"enum=@WAFChangeSeverities" desc:"外す・消す操作 (DisassociateWebACL・DeleteWebACL・DeleteRuleGroup と、CloudFront の配信から外す変更) の重大度 (low・medium・high)"`
	Weakened string `yaml:"weakened,omitempty" unset:"見ない (changed を書いていれば、そちらに入る)" template:"high" jsonschema:"enum=@WAFChangeSeverities" desc:"前の変更と比べて、弱めたと言える変更 (止めるルールが消えた、止める → 数える・通す など) の重大度 (low・medium・high)。比べられない変更は changed に入るので、changed も書く"`
	Changed  string `yaml:"changed,omitempty" unset:"見ない (比べられなかった変更の数を注記に出す)" template:"low" jsonschema:"enum=@WAFChangeSeverities" desc:"弱めたと言えない・分からない変更 (正規表現の一覧を変えた UpdateRegexPatternSet も) と、WebACL を付けた・CloudFront の配信で付け替えた操作の重大度 (low・medium・high)。日に何度も直す所では low にするか、書かない"`
	IPSets   string `yaml:"ip_sets,omitempty" unset:"見ない" template:"low" jsonschema:"enum=@WAFChangeSeverities" desc:"IP の一覧を変えた操作 (UpdateIPSet) の重大度 (low・medium・high)。止める一覧か通す一覧かは分からない。自動で直す仕組みがある所では書かない"`
}

// TemplateDefenseEvasionWAF は雛形に書く値 (型のタグの template)。
func TemplateDefenseEvasionWAF() DefenseEvasionWAF {
	var w DefenseEvasionWAF
	v := reflect.ValueOf(&w).Elem()
	for i := range v.NumField() {
		v.Field(i).SetString(v.Type().Field(i).Tag.Get("template"))
	}
	return w
}

// Enabled は WAF の変更を 1 つでも見るか。
func (w DefenseEvasionWAF) Enabled() bool { return w != DefenseEvasionWAF{} }

// EventNames は、判定に要る WAF の操作の名前。作る操作は、次の変更と比べる元として残す (知らせない)。
func (w DefenseEvasionWAF) EventNames() []string {
	var out []string
	if w.Detached != "" {
		out = append(out, "DisassociateWebACL", "DeleteWebACL", "DeleteRuleGroup")
	}
	if w.Weakened != "" || w.Changed != "" {
		out = append(out, "CreateWebACL", "UpdateWebACL", "CreateRuleGroup", "UpdateRuleGroup", "UpdateRegexPatternSet")
	}
	if w.Changed != "" {
		out = append(out, "AssociateWebACL")
	}
	if w.IPSets != "" {
		out = append(out, "UpdateIPSet")
	}
	return append(out, w.CloudFrontNames()...)
}

// CloudFrontNames は、配信の WebACL の付け外しの判定に要る CloudFront の操作の名前 (ADR 0184)。作る操作・付ける操作は、次の変更と比べる元としても残す。
func (w DefenseEvasionWAF) CloudFrontNames() []string {
	if w.Detached == "" && w.Changed == "" {
		return nil
	}
	out := []string{"CreateDistribution", "CreateDistributionWithTags", "CopyDistribution", "UpdateDistribution", "UpdateDistributionWithStagingConfig",
		"AssociateDistributionWebACL", "DisassociateDistributionWebACL"}
	if w.Detached != "" {
		out = append(out, "DisassociateDistributionTenantWebACL")
	}
	if w.Changed != "" {
		out = append(out, "AssociateDistributionTenantWebACL")
	}
	return out
}

func (w DefenseEvasionWAF) validate() error {
	for _, x := range []struct{ name, v string }{{"detached", w.Detached}, {"weakened", w.Weakened}, {"changed", w.Changed}, {"ip_sets", w.IPSets}} {
		if x.v != "" && !slices.Contains(WAFChangeSeverities, x.v) {
			return fmt.Errorf("%s: want one of %s (got %q)", x.name, strings.Join(WAFChangeSeverities, ", "), x.v)
		}
	}
	return nil
}

// WAFGlobalUnread は、WAF の変更を見る設定なのに、CloudFront 用の変更が残る us-east-1 を CloudTrail のどのソースも読まないか。
func (c *Config) WAFGlobalUnread() bool {
	if !c.Checks.DefenseEvasion.WAF.Enabled() {
		return false
	}
	for _, s := range c.Sources {
		if (s.Kind == KindCloudTrailLookup || s.Kind == KindCloudTrailS3) && slices.Contains(s.Regions, GlobalRegion) {
			return false
		}
	}
	return true
}
