package record

import "encoding/json"

// WAFChangeKey は TrailEvent.Data の、WAF の変更の要約 (WAFChange) の名前 (ADR 0180)。
const WAFChangeKey = "waf_change"

// WAF の変更の対象の種類。
const (
	WAFKindWebACL    = "web_acl"
	WAFKindRuleGroup = "rule_group"
	WAFKindIPSet     = "ip_set"
	WAFKindRegexSet  = "regex_pattern_set"
	// CloudFront の配信と配信テナント (ADR 0184)。Name は配信の ID、WebACL は変更の後に付いている物、Lock は ifMatch、Next は eTag。
	WAFKindDistribution = "distribution"
	WAFKindTenant       = "distribution_tenant"
)

// WAFChange は、WAF の変更の記録 1 件の要約 (ADR 0180)。
//
// 決定: 条件の中身 (IP・パス・国など) は残さず、同じかどうかだけが分かるハッシュにする。lockToken もハッシュにする。
type WAFChange struct {
	Kind  string `json:"kind"`
	Scope string `json:"scope,omitempty"`
	Name  string `json:"name,omitempty"`
	// Resource は WebACL を付けた・外した資源の ARN、WebACL は付けた WebACL の ARN。
	Resource string `json:"resource,omitempty"`
	WebACL   string `json:"web_acl,omitempty"`
	// ACLRead は、変更の後の WebACL を読めたか (CloudFront だけ)。true で WebACL が空なら、付いていない。
	ACLRead bool `json:"acl_read,omitempty"`
	// Omitted は、要求の内容が記録に無い (CloudTrail は 100 KB を超える内容を丸ごと落とす)。
	Omitted bool `json:"omitted,omitempty"`
	// RulesRead は、ルールの全部を読めたか。false なら Rules は空で、比べない。
	RulesRead bool            `json:"rules_read,omitempty"`
	Default   string          `json:"default,omitempty"` // 既定の動作 (BLOCK・ALLOW)。WebACL だけ
	Rules     []WAFChangeRule `json:"rules,omitempty"`
	Rest      string          `json:"rest,omitempty"` // ルールと既定の動作のほかの設定のハッシュ
	// Lock は要求の lockToken、Next は返事の次の lockToken のハッシュ。次の変更の Lock が、前の変更の Next に等しい。
	Lock string `json:"lock,omitempty"`
	Next string `json:"next,omitempty"`
}

// WAFChangeRule はルール 1 つの要約。
type WAFChangeRule struct {
	Name     string `json:"n"`
	Priority int    `json:"p"`
	// Action は BLOCK・ALLOW・COUNT・CAPTCHA・CHALLENGE、ルールグループは NONE (中のルールのまま)・COUNT。
	Action string `json:"a"`
	// Group はルールグループの名前 (マネージドは <提供元>/<名前>)。
	Group string `json:"g,omitempty"`
	// Loosened は、グループの中で COUNT か ALLOW に上書きした・外したルールの名前 (名前の順)。
	Loosened []string `json:"c,omitempty"`
	// Limit は回数の上限 (回数で止めるルールだけ)。
	Limit int64 `json:"l,omitempty"`
	// Statement は条件 (Loosened と Limit を除く)、Other はほかの項目のハッシュ。
	Statement string `json:"h"`
	Other     string `json:"o"`
}

// WAFChangeOf は e の WAF の変更の要約。無いか、形が違えば false。
func WAFChangeOf(e TrailEvent) (WAFChange, bool) {
	switch v := e.Data[WAFChangeKey].(type) {
	case WAFChange:
		return v, v.Kind != ""
	case map[string]any: // ストアから読み戻した形
		b, err := json.Marshal(v)
		if err != nil {
			return WAFChange{}, false
		}
		var c WAFChange
		if json.Unmarshal(b, &c) != nil {
			return WAFChange{}, false
		}
		return c, c.Kind != ""
	}
	return WAFChange{}, false
}
