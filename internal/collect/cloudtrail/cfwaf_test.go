package cloudtrail

import (
	"encoding/json"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/record"
)

// CloudFront の配信の WebACL の付け外し (ADR 0184)。鍵の形は AWS の文書の記録例のとおり (実物では未確認)。値は架空。

const cfACL = "arn:aws:wafv2:us-east-1:123456789012:global/webacl/app/a1"

func cfOf(name, rp, resp string) (record.WAFChange, bool) {
	r := rawEvent{EventSource: cloudFrontSource, EventName: name}
	_ = json.Unmarshal([]byte(rp), &r.RequestParameters)
	_ = json.Unmarshal([]byte(resp), &r.ResponseElements)
	d := map[string]any{}
	cfWAFDetail(r, d)
	c, ok := d[record.WAFChangeKey].(record.WAFChange)
	return c, ok
}

func TestCloudFrontWAFSummary(t *testing.T) {
	conf := func(acl string) string {
		return `{"comment":"secret-comment","enabled":true` + acl + `}`
	}
	set, none := `,"webACLId":"`+cfACL+`"`, `,"webACLId":""`
	dist := func(acl string) string {
		return `{"distribution":{"id":"E1","distributionConfig":` + conf(acl) + `},"eTag":"V2"}`
	}
	for _, tt := range []struct {
		name, op, rp, resp string
		id, acl            string
		read               bool
	}{
		{"付いている", "UpdateDistribution", `{"id":"E1","ifMatch":"V1","distributionConfig":` + conf(set) + `}`, dist(set), "E1", cfACL, true},
		{"空の文字", "UpdateDistribution", `{"id":"E1","distributionConfig":` + conf(none) + `}`, dist(none), "E1", "", true},
		{"鍵が無い", "UpdateDistribution", `{"id":"E1","distributionConfig":` + conf("") + `}`, dist(""), "E1", "", true},
		{"返事が落ちた", "UpdateDistribution", `{"id":"E1","distributionConfig":` + conf(set) + `}`, `null`, "E1", cfACL, true},
		{"要求が落ちた", "UpdateDistribution", `null`, dist(set), "E1", cfACL, true},
		{"両方落ちた", "UpdateDistribution", `null`, `null`, "", "", false},
		{"設定だけが無い", "UpdateDistribution", `{"id":"E1","ifMatch":"V1"}`, `{"eTag":"V2"}`, "E1", "", false},
		{"設定が空", "UpdateDistribution", `{"id":"E1","distributionConfig":{}}`, `null`, "E1", "", false},
		{"設定が別の型", "UpdateDistribution", `{"id":"E1","distributionConfig":"x"}`, `null`, "E1", "", false},
		{"WebACL が別の型", "UpdateDistribution", `{"id":"E1","distributionConfig":` + conf(`,"webACLId":7`) + `}`, `null`, "E1", "", false},
		{"WebACL が知らない形", "UpdateDistribution", `{"id":"E1","distributionConfig":` + conf(`,"webACLId":"a|b"`) + `}`, `null`, "E1", "", false},
		{"綴りの大文字・小文字が違う", "UpdateDistribution", `{"Id":"E1","DistributionConfig":` + conf(`,"webAclId":"`+cfACL+`"`) + `}`, `null`, "E1", cfACL, true},
		{"古い WAF の ID", "UpdateDistribution", `{"id":"E1","distributionConfig":` + conf(`,"webACLId":"473e64fd-f30b"`) + `}`, `null`, "E1", "473e64fd-f30b", true},
		{"作る", "CreateDistribution", `{"distributionConfig":` + conf(set) + `}`, dist(set), "E1", cfACL, true},
		{"タグつきで作る", "CreateDistributionWithTags", `{"distributionConfigWithTags":{"distributionConfig":` + conf(set) + `}}`, `null`, "", cfACL, true},
		{"写す", "CopyDistribution", `{"primaryDistributionId":"E0"}`, dist(set), "E1", cfACL, true},
		{"写した返事が落ちたら、写す元の ID を使わない", "CopyDistribution", `{"id":"E0"}`, `null`, "", "", false},
		{"ステージングの反映", "UpdateDistributionWithStagingConfig", `{"id":"E1","stagingDistributionId":"E2","ifMatch":"V1, S1"}`, dist(none), "E1", "", true},
		{"付ける", "AssociateDistributionWebACL", `{"id":"E1","webACLArn":"` + cfACL + `"}`, `null`, "E1", cfACL, true},
		{"付けた物が読めない", "AssociateDistributionWebACL", `{"id":"E1"}`, `null`, "E1", "", false},
		{"外す", "DisassociateDistributionWebACL", `{"id":"E1","ifMatch":"V1"}`, `{"id":"E1","eTag":"V2"}`, "E1", "", true},
		{"テナントから外す", "DisassociateDistributionTenantWebACL", `{"id":"dt_1"}`, `null`, "dt_1", "", true},
	} {
		c, ok := cfOf(tt.op, tt.rp, tt.resp)
		if !ok || c.Name != tt.id || c.WebACL != tt.acl || c.ACLRead != tt.read {
			t.Errorf("%s: %+v", tt.name, c)
		}
		if b, _ := json.Marshal(c); strings.Contains(string(b), "secret-comment") || strings.Contains(string(b), `"V1`) || strings.Contains(string(b), `"V2"`) {
			t.Errorf("%s: 要らない値が残る: %s", tt.name, b)
		}
	}
	for _, name := range []string{"UpdateDistributionTenant", "DeleteDistribution", "GetDistribution"} {
		if _, ok := cfOf(name, `{"id":"E1"}`, `null`); ok {
			t.Errorf("%s: 要約を残した", name)
		}
	}
	d := map[string]any{}
	cfWAFDetail(rawEvent{EventSource: cloudFrontSource, EventName: "UpdateDistribution", ErrorCode: "AccessDenied"}, d)
	cfWAFDetail(rawEvent{EventSource: wafSource, EventName: "UpdateDistribution"}, d)
	if len(d) != 0 {
		t.Fatalf("失敗した操作・別のサービス: %v", d)
	}
}

// 引用符・W/ の有無が違っても、返事の版と次の要求の版がつながる。違う版はつながらない。
func TestCloudFrontETag(t *testing.T) {
	first, _ := cfOf("UpdateDistribution", `null`, `{"eTag":"V2"}`)
	for _, m := range []string{`V2`, `\"V2\"`, `W/\"V2\"`, ` V2 `, `V2, S9`, `\"V2\", \"S9\"`} {
		if c, _ := cfOf("UpdateDistribution", `{"ifMatch":"`+m+`"}`, `null`); c.Lock == "" || c.Lock != first.Next {
			t.Errorf("%s: %q と %q", m, c.Lock, first.Next)
		}
	}
	for _, m := range []string{`V1`, ``, `\"\"`, `v2`} {
		if c, _ := cfOf("UpdateDistribution", `{"ifMatch":"`+m+`"}`, `null`); c.Lock == first.Next || m != "V1" && m != "v2" && c.Lock != "" {
			t.Errorf("%s: %q", m, c.Lock)
		}
	}
}

// FuzzCloudFrontWAF の性質: パニックしない。ID と WebACL は決まった形だけで、Key の区切りを含まない。
// 更新の操作で「付いていない」と言うのは、要求か返事に、中身のある配信の設定がある時だけ。同じ入力からは同じ要約になる。
func FuzzCloudFrontWAF(f *testing.F) {
	f.Add("UpdateDistribution", `{"id":"E1","ifMatch":"V1","distributionConfig":{"webACLId":""}}`, `{"distribution":{"distributionConfig":{"a":1}},"eTag":"V2"}`)
	f.Add("UpdateDistribution", `{"id":"E|1","distributionConfig":{"webACLId":[1],"WEBACLID":"x"}}`, `null`)
	f.Add("CreateDistributionWithTags", `{"distributionConfigWithTags":{"distributionConfig":{"x":0}}}`, `{"id":7}`)
	hash := regexp.MustCompile(`^([0-9a-f]{16})?$`)
	f.Fuzz(func(t *testing.T, op, rp, resp string) {
		c, ok := cfOf(op, rp, resp)
		if ok != (cfWAFKinds[op] != "") {
			t.Fatalf("%s: %v", op, ok)
		}
		if !ok {
			return
		}
		if strings.ContainsAny(c.Name+c.WebACL, "| \n") || !hash.MatchString(c.Lock) || !hash.MatchString(c.Next) || c.WebACL != "" && !c.ACLRead {
			t.Fatalf("%+v", c)
		}
		if strings.HasPrefix(op, "Update") && c.ACLRead && !strings.Contains(strings.ToLower(rp+resp), "distributionconfig") && !strings.Contains(rp+resp, `\u`) && isASCII(rp+resp) {
			t.Fatalf("設定が無いのに読めたと言う: %+v", c)
		}
		if again, _ := cfOf(op, rp, resp); !reflect.DeepEqual(again, c) {
			t.Fatalf("%+v %+v", c, again)
		}
	})
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}
