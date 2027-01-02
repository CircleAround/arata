package cloudtrail

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"regexp"
	"slices"
	"strings"

	"github.com/CircleAround/arata/internal/record"
)

const wafSource = "wafv2.amazonaws.com"

// maxWAFChangeRules は要約に残すルールの数の上限。超えたら、比べられない (RulesRead = false) とする。
const maxWAFChangeRules = 500

var (
	wafEntityName = regexp.MustCompile(`^[\w-]{1,128}$`)
	wafVendorName = regexp.MustCompile(`^[\w .-]{1,128}$`)
	// wafARN は ARN の形。Key の区切りの | と空白・制御文字は通さない。
	wafARN = regexp.MustCompile(`^arn:aws[a-z-]*:[\x21-\x7b\x7d\x7e]{1,1000}$`)
)

// wafChangeKinds は要約を残す操作と、その対象の種類 (ADR 0180)。
var wafChangeKinds = map[string]string{
	"CreateWebACL": record.WAFKindWebACL, "UpdateWebACL": record.WAFKindWebACL, "DeleteWebACL": record.WAFKindWebACL,
	"AssociateWebACL": record.WAFKindWebACL, "DisassociateWebACL": record.WAFKindWebACL,
	"CreateRuleGroup": record.WAFKindRuleGroup, "UpdateRuleGroup": record.WAFKindRuleGroup, "DeleteRuleGroup": record.WAFKindRuleGroup,
	"UpdateIPSet": record.WAFKindIPSet, "UpdateRegexPatternSet": record.WAFKindRegexSet,
}

// wafChangeDetail は、成功した WAF の変更の要約を data に足す (ADR 0180)。events に残すのは、設定に書いた監査だけ (trailAgg.add が落とす)。
func wafChangeDetail(r rawEvent, d map[string]any) {
	kind, ok := wafChangeKinds[r.EventName]
	if r.EventSource != wafSource || !ok || r.ErrorCode != "" {
		return
	}
	rp := r.RequestParameters
	c := record.WAFChange{Kind: kind, Omitted: len(rp) == 0}
	c.Name = matched(wafEntityName, eitherCase(rp, "name"))
	if s, _ := eitherCase(rp, "scope").(string); s == "REGIONAL" || s == "CLOUDFRONT" {
		c.Scope = s
	}
	c.Resource = matched(wafARN, eitherCase(rp, "resourceArn"))
	c.WebACL = matched(wafARN, eitherCase(rp, "webACLArn"))
	c.Lock = tokenHash(eitherCase(rp, "lockToken"))
	c.Next = tokenHash(eitherCase(r.ResponseElements, "nextLockToken"))
	if strings.HasPrefix(r.EventName, "Create") {
		c.Next = tokenHash(eitherCase(objectOf(eitherCase(r.ResponseElements, "summary")), "lockToken"))
	}
	if (kind == record.WAFKindWebACL || kind == record.WAFKindRuleGroup) && (strings.HasPrefix(r.EventName, "Create") || strings.HasPrefix(r.EventName, "Update")) && !c.Omitted {
		wafRules(rp, &c)
	}
	d[record.WAFChangeKey] = c
}

// wafRules は既定の動作とルールの要約を c に入れる。1 つでも読めない形があれば、全部を「読めない」にする (一部だけで比べて「減った」と言わない)。
func wafRules(rp map[string]any, c *record.WAFChange) {
	if c.Kind == record.WAFKindWebACL {
		c.Default = actionName(eitherCase(rp, "defaultAction"))
		if c.Default != "BLOCK" && c.Default != "ALLOW" {
			c.Default = ""
			return
		}
	}
	raw := eitherCase(rp, "rules")
	list, ok := raw.([]any)
	if raw != nil && !ok || len(list) > maxWAFChangeRules { // ルールが無ければ鍵ごと無い
		return
	}
	var out []record.WAFChangeRule
	for _, v := range list {
		r, ok := wafRule(objectOf(v))
		if !ok {
			return
		}
		out = append(out, r)
	}
	c.Rules, c.RulesRead = out, true
	c.Rest = valueHash(without(rp, "name", "id", "scope", "lockToken", "rules", "defaultAction"))
}

func wafRule(m map[string]any) (record.WAFChangeRule, bool) {
	r := record.WAFChangeRule{Name: matched(wafEntityName, eitherCase(m, "name"))}
	p, ok := num(eitherCase(m, "priority"))
	st := objectOf(eitherCase(m, "statement"))
	if r.Name == "" || !ok || len(st) == 0 {
		return r, false
	}
	r.Priority = p
	action, override := eitherCase(m, "action"), eitherCase(m, "overrideAction")
	switch {
	case action != nil && override == nil:
		r.Action = actionName(action)
	case action == nil && override != nil:
		if r.Action = actionName(override); r.Action != "NONE" && r.Action != "COUNT" {
			return r, false
		}
	}
	if r.Action == "" {
		return r, false
	}
	rest := st
	if g := objectOf(eitherCase(st, "managedRuleGroupStatement")); g != nil {
		v, n := matched(wafVendorName, eitherCase(g, "vendorName")), matched(wafVendorName, eitherCase(g, "name"))
		if v == "" || n == "" {
			return r, false
		}
		r.Group = v + "/" + n
		rest = without(g, "excludedRules", "ruleActionOverrides")
		r.Loosened, rest["overrides"], ok = loosened(g)
	} else if g := objectOf(eitherCase(st, "ruleGroupReferenceStatement")); g != nil {
		arn := matched(wafARN, eitherCase(g, "aRN"))
		if arn == "" {
			arn = matched(wafARN, g["arn"])
		}
		if parts := strings.Split(arn, "/"); len(parts) >= 3 { // …:<scope>/rulegroup/<名前>/<ID>
			r.Group = parts[len(parts)-2]
		}
		rest = without(g, "excludedRules", "ruleActionOverrides")
		r.Loosened, rest["overrides"], ok = loosened(g)
	} else if g := objectOf(eitherCase(st, "rateBasedStatement")); g != nil {
		n, isNum := num(eitherCase(g, "limit"))
		r.Limit, ok = int64(n), isNum && n > 0 && n < math.MaxInt32
		rest = without(g, "limit")
	}
	if !ok {
		return r, false
	}
	r.Statement = valueHash(rest)
	r.Other = valueHash(without(m, "name", "priority", "statement", "action", "overrideAction"))
	return r, true
}

// loosened は、グループの中で COUNT か ALLOW にした・外したルールの名前と、ほかの上書き (止め方を変えた物) を返す。
func loosened(g map[string]any) (names []string, others []string, ok bool) {
	for _, x := range objects(eitherCase(g, "excludedRules")) {
		n := matched(wafEntityName, eitherCase(x, "name"))
		if n == "" {
			return nil, nil, false
		}
		names = append(names, n)
	}
	for _, x := range objects(eitherCase(g, "ruleActionOverrides")) {
		n, a := matched(wafEntityName, eitherCase(x, "name")), actionName(eitherCase(x, "actionToUse"))
		switch {
		case n == "" || a == "":
			return nil, nil, false
		case a == "COUNT" || a == "ALLOW":
			names = append(names, n)
		default:
			others = append(others, n+"="+a)
		}
	}
	slices.Sort(names)
	slices.Sort(others)
	return slices.Compact(names), slices.Compact(others), true
}

// actionName は {block: {…}} の形の動作の名前 (大文字)。鍵がちょうど 1 つの、知っている動作だけ。
func actionName(v any) string {
	m := objectOf(v)
	if len(m) != 1 {
		return ""
	}
	for k := range m {
		switch n := strings.ToUpper(k); n {
		case "BLOCK", "ALLOW", "COUNT", "CAPTCHA", "CHALLENGE", "NONE":
			return n
		}
	}
	return ""
}

func matched(re *regexp.Regexp, v any) string {
	if s, ok := v.(string); ok && re.MatchString(s) {
		return s
	}
	return ""
}

// without は m から鍵 (小文字始まり・大文字始まりのどちらも) を除いた写し。
func without(m map[string]any, keys ...string) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if !slices.ContainsFunc(keys, func(x string) bool { return k == x || k == strings.ToUpper(x[:1])+x[1:] }) {
			out[k] = v
		}
	}
	return out
}

func tokenHash(v any) string {
	if s, _ := v.(string); s != "" {
		return valueHash(s)
	}
	return ""
}

// valueHash は値の JSON (鍵は名前の順) のハッシュの頭の 16 文字。同じかどうかを比べるためだけに使う。
func valueHash(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])[:16]
}
