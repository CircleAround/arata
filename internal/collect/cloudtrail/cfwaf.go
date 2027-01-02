package cloudtrail

import (
	"regexp"
	"strings"

	"github.com/CircleAround/arata/internal/record"
)

const cloudFrontSource = "cloudfront.amazonaws.com"

// cfACLID は配信に付く WebACL の値の形 (WAFv2 の ARN か、古い WAF の ID)。
var cfACLID = regexp.MustCompile(`^(arn:aws[a-z-]*:[\x21-\x7b\x7d\x7e]{1,1000}|[\w-]{1,128})$`)

// cfWAFKinds は、配信に付く WebACL を残す CloudFront の操作と、その対象の種類 (ADR 0184)。
var cfWAFKinds = map[string]string{
	"CreateDistribution": record.WAFKindDistribution, "CreateDistributionWithTags": record.WAFKindDistribution, "CopyDistribution": record.WAFKindDistribution,
	"UpdateDistribution": record.WAFKindDistribution, "UpdateDistributionWithStagingConfig": record.WAFKindDistribution,
	"AssociateDistributionWebACL": record.WAFKindDistribution, "DisassociateDistributionWebACL": record.WAFKindDistribution,
	"AssociateDistributionTenantWebACL": record.WAFKindTenant, "DisassociateDistributionTenantWebACL": record.WAFKindTenant,
}

// cfWAFDetail は、成功した CloudFront の変更の、配信の ID と変更の後の WebACL を data に足す (ADR 0184)。
//
// 決定: 「付いていない」と言うのは、配信の設定を読めた時だけ。設定ごと無い・形が違う時は ACLRead = false (分からない)。
// 要求も返事も配信の全部の設定を持つので、返事 (変更の結果) を先に、無ければ要求を読む (100 KB を超えた側は丸ごと落ちる)。
func cfWAFDetail(r rawEvent, d map[string]any) {
	kind, ok := cfWAFKinds[r.EventName]
	if r.EventSource != cloudFrontSource || !ok || r.ErrorCode != "" {
		return
	}
	rp, resp := r.RequestParameters, r.ResponseElements
	dist := objectOf(foldKey(resp, "distribution"))
	c := record.WAFChange{Kind: kind, Scope: "CLOUDFRONT", Omitted: len(rp) == 0 && len(resp) == 0}
	for _, v := range []any{foldKey(dist, "id"), foldKey(resp, "id"), foldKey(rp, "id")} {
		if c.Name = matched(wafEntityName, v); c.Name != "" {
			break
		}
	}
	if r.EventName == "CopyDistribution" && len(dist) == 0 {
		c.Name = "" // 要求の ID は写す元の配信
	}
	c.Lock, c.Next = etagHash(foldKey(rp, "ifMatch")), etagHash(foldKey(resp, "eTag"))
	switch {
	case strings.HasPrefix(r.EventName, "Disassociate"):
		c.ACLRead = true
	case strings.HasPrefix(r.EventName, "Associate"):
		for _, v := range []any{foldKey(resp, "webACLArn"), foldKey(rp, "webACLArn")} {
			if c.WebACL = matched(cfACLID, v); c.WebACL != "" {
				c.ACLRead = true
				break
			}
		}
	default:
		c.WebACL, c.ACLRead = cfConfigACL(objectOf(foldKey(dist, "distributionConfig")))
		if !c.ACLRead {
			cfg := objectOf(foldKey(rp, "distributionConfig"))
			if cfg == nil {
				cfg = objectOf(foldKey(objectOf(foldKey(rp, "distributionConfigWithTags")), "distributionConfig"))
			}
			c.WebACL, c.ACLRead = cfConfigACL(cfg)
		}
	}
	d[record.WAFChangeKey] = c
}

// cfConfigACL は配信の設定の WebACL。鍵が無いのと空の文字は、どちらも付いていない。設定が無い・知らない形なら false。
func cfConfigACL(cfg map[string]any) (string, bool) {
	if len(cfg) == 0 {
		return "", false
	}
	v := foldKey(cfg, "webACLId")
	if v == nil || v == "" {
		return "", true
	}
	id := matched(cfACLID, v)
	return id, id != ""
}

// foldKey は大文字・小文字を問わずに鍵を引く。実物の記録で綴りを確かめていないので、綴りの違いを「付いていない」と読まないようにする。
func foldKey(m map[string]any, k string) any {
	if v, ok := m[k]; ok {
		return v
	}
	var out any
	found := ""
	for name, v := range m {
		if strings.EqualFold(name, k) && (found == "" || name < found) { // 2 つあっても、いつも同じ物を選ぶ
			out, found = v, name
		}
	}
	return out
}

// etagHash は版の印のハッシュ。引用符と W/ の有無はそろえる。
// UpdateDistributionWithStagingConfig の ifMatch は「本番の版, ステージングの版」なので、前の方だけを使う。
func etagHash(v any) string {
	s, _ := v.(string)
	s, _, _ = strings.Cut(s, ",")
	return tokenHash(strings.Trim(strings.TrimPrefix(strings.TrimSpace(s), "W/"), `"`))
}
