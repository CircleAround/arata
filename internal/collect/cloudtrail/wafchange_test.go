package cloudtrail

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"

	"github.com/CircleAround/arata/internal/record"
)

// wafRaw は WAF の変更の記録 1 件 (鍵の形は AWS の文書の記録例のとおり。値は架空)。
func wafRaw(id, name, rp, resp, errorCode, user string) types.Event {
	at := time.Date(2026, 10, 21, 1, 0, 0, 0, time.UTC)
	return ev(id, at, fmt.Sprintf(`{"userIdentity":{"type":%q,"arn":"arn:aws:iam::123456789012:user/alice","accountId":"123456789012"},
	  "eventTime":"2026-10-21T01:00:00Z","eventSource":"wafv2.amazonaws.com","eventName":%q,"awsRegion":"ap-northeast-1","sourceIPAddress":"203.0.113.1","errorCode":%q,
	  "requestParameters":%s,"responseElements":%s,"readOnly":false,"eventID":%q}`, user, name, errorCode, rp, resp, id))
}

func wafChangeOf(t *testing.T, name, rp, resp string) record.WAFChange {
	t.Helper()
	e, ok := New("trail").normalize(wafRaw("w", name, rp, resp, "", "IAMUser"))
	if !ok {
		t.Fatal("normalize")
	}
	c, ok := record.WAFChangeOf(e)
	if !ok {
		t.Fatalf("no summary: %s", jsonOf(e.Data))
	}
	return c
}

const wafUpdateBody = `{"name":"app","scope":"REGIONAL","id":"00000000-0000-0000-0000-000000000001","defaultAction":{"allow":{}},"lockToken":"lock-1","visibilityConfig":{"metricName":"app"},"rules":[
  {"name":"block-path","priority":1,"action":{"block":{}},"statement":{"byteMatchStatement":{"searchString":"/secret-path"}},"visibilityConfig":{"metricName":"a"}},
  {"name":"rate","priority":2,"action":{"captcha":{}},"statement":{"rateBasedStatement":{"limit":300,"aggregateKeyType":"IP"}}},
  {"name":"common","priority":3,"overrideAction":{"none":{}},"statement":{"managedRuleGroupStatement":{"vendorName":"AWS","name":"AWSManagedRulesCommonRuleSet",
    "excludedRules":[{"name":"OLD_RULE"}],"ruleActionOverrides":[{"name":"SizeRestrictions_BODY","actionToUse":{"count":{}}},{"name":"NoUserAgent_HEADER","actionToUse":{"challenge":{}}}]}}},
  {"name":"own","priority":4,"overrideAction":{"count":{}},"statement":{"ruleGroupReferenceStatement":{"aRN":"arn:aws:wafv2:ap-northeast-1:123456789012:regional/rulegroup/own-group/1"}}}]}`

// 要約に残すのは名前・動作・上限と、条件のハッシュだけ。条件の中身と lockToken の値は残さない。
func TestWAFChangeSummary(t *testing.T) {
	c := wafChangeOf(t, "UpdateWebACL", wafUpdateBody, `{"nextLockToken":"lock-2"}`)
	if c.Kind != "web_acl" || c.Scope != "REGIONAL" || c.Name != "app" || c.Default != "ALLOW" || !c.RulesRead || c.Omitted || len(c.Rules) != 4 {
		t.Fatalf("%+v", c)
	}
	got := ""
	for _, r := range c.Rules {
		got += fmt.Sprintf("%s %d %s %s %v %d;", r.Name, r.Priority, r.Action, r.Group, r.Loosened, r.Limit)
	}
	want := "block-path 1 BLOCK  [] 0;rate 2 CAPTCHA  [] 300;common 3 NONE AWS/AWSManagedRulesCommonRuleSet [OLD_RULE SizeRestrictions_BODY] 0;own 4 COUNT own-group [] 0;"
	if got != want {
		t.Fatalf("rules:\n%s\nwant\n%s", got, want)
	}
	if c.Lock == "" || c.Next == "" || c.Lock == c.Next {
		t.Fatalf("lock: %+v", c)
	}
	if s := jsonOf(c); strings.Contains(s, "secret-path") || strings.Contains(s, "lock-1") || strings.Contains(s, "lock-2") {
		t.Fatalf("raw values are kept: %s", s)
	}
	// 作った時の返事の lockToken が、次の変更の lockToken とつながる (文書の記録例の形)
	create := wafChangeOf(t, "CreateWebACL", `{"name":"app","scope":"REGIONAL","defaultAction":{"allow":{}}}`, `{"summary":{"name":"app","lockToken":"lock-1"}}`)
	if create.Next != c.Lock || !create.RulesRead || len(create.Rules) != 0 {
		t.Fatalf("create: %+v", create)
	}
	if g := wafChangeOf(t, "UpdateRuleGroup", `{"name":"g","scope":"REGIONAL","rules":[]}`, `null`); g.Kind != "rule_group" || !g.RulesRead {
		t.Fatalf("rule group: %+v", g)
	}
	if s := wafChangeOf(t, "UpdateRegexPatternSet", `{"name":"bad-paths","scope":"REGIONAL","regularExpressionList":[{"regexString":"secret-pattern"}],"lockToken":"x"}`, `null`); s.Kind != "regex_pattern_set" || s.Name != "bad-paths" || s.RulesRead || strings.Contains(jsonOf(s), "secret-pattern") {
		t.Fatalf("regex set: %+v", s)
	}
	if d := wafChangeOf(t, "DisassociateWebACL", `{"resourceArn":"arn:aws:elasticloadbalancing:ap-northeast-1:123456789012:loadbalancer/app/web/1"}`, `null`); !strings.HasSuffix(d.Resource, "/web/1") {
		t.Fatalf("disassociate: %+v", d)
	}
	if a := wafChangeOf(t, "AssociateWebACL", `{"webACLArn":"arn:aws:wafv2:ap-northeast-1:123456789012:regional/webacl/app/1","resourceArn":"arn:aws:x:::y|z"}`, `null`); a.WebACL == "" || a.Resource != "" {
		t.Fatalf("associate: %+v", a)
	}
}

// 1 つの項目だけを変えると、対応する要約だけが変わる (差の判定の元)。
func TestWAFChangeHashes(t *testing.T) {
	base := wafChangeOf(t, "UpdateWebACL", wafUpdateBody, `null`)
	for _, tt := range []struct{ name, from, to, want string }{
		{"条件", "/secret-path", "/other-path", "0h"},
		{"ルールのほかの設定", `"metricName":"a"`, `"metricName":"b"`, "0o"},
		{"動作", `"action":{"block":{}}`, `"action":{"count":{}}`, "0a"},
		{"回数の上限", `"limit":300`, `"limit":900`, "1l"},
		{"数え方", `"aggregateKeyType":"IP"`, `"aggregateKeyType":"CONSTANT"`, "1h"},
		{"グループの上書きを足す", `"excludedRules":[{"name":"OLD_RULE"}]`, `"excludedRules":[{"name":"OLD_RULE"},{"name":"NEW"}]`, "2c"},
		{"グループの止め方の上書き", `{"challenge":{}}`, `{"block":{}}`, "2h"},
		{"全体の設定", `"visibilityConfig":{"metricName":"app"}`, `"visibilityConfig":{"metricName":"zzz"}`, "rest"},
		{"説明を足す", `"name":"app",`, `"name":"app","description":"x",`, "rest"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if !strings.Contains(wafUpdateBody, tt.from) {
				t.Fatal("case does not apply")
			}
			c := wafChangeOf(t, "UpdateWebACL", strings.Replace(wafUpdateBody, tt.from, tt.to, 1), `null`)
			var got []string
			if c.Rest != base.Rest {
				got = append(got, "rest")
			}
			for i, r := range c.Rules {
				var x, y map[string]any
				_ = json.Unmarshal([]byte(jsonOf(r)), &x)
				_ = json.Unmarshal([]byte(jsonOf(base.Rules[i])), &y)
				for _, k := range []string{"n", "p", "a", "g", "c", "l", "h", "o"} {
					if !reflect.DeepEqual(x[k], y[k]) {
						got = append(got, fmt.Sprint(i)+k)
					}
				}
			}
			if strings.Join(got, ",") != tt.want {
				t.Fatalf("changed %v, want %s", got, tt.want)
			}
		})
	}
}

// 鍵が大文字始まりでも、lockToken やルールを「ほかの設定」のハッシュに混ぜない (混ざると、毎回「ほかの設定を変えた」になる)。
func TestWAFChangeUpperKeys(t *testing.T) {
	body := func(lock string) string {
		return `{"Name":"app","Scope":"REGIONAL","Id":"1","LockToken":"` + lock + `","DefaultAction":{"Block":{}},"Rules":[{"Name":"a","Priority":1,"Action":{"Block":{}},"Statement":{"x":{}}}]}`
	}
	a, b := wafChangeOf(t, "UpdateWebACL", body("l1"), `null`), wafChangeOf(t, "UpdateWebACL", body("l2"), `null`)
	if !a.RulesRead || a.Default != "BLOCK" || a.Lock == b.Lock || a.Rest != b.Rest || !reflect.DeepEqual(a.Rules, b.Rules) {
		t.Fatalf("%+v\n%+v", a, b)
	}
}

// 読めない形が 1 つでもあれば、ルールの全部を「読めない」にする。内容の落ちた記録は omitted。失敗した操作は要約を付けない。
func TestWAFChangeUnreadable(t *testing.T) {
	for name, rules := range map[string]string{
		"知らない動作":    `[{"name":"a","priority":1,"action":{"tarpit":{}},"statement":{"x":{}}}]`,
		"動作が 2 つ":   `[{"name":"a","priority":1,"action":{"block":{},"count":{}},"statement":{"x":{}}}]`,
		"動作が無い":     `[{"name":"a","priority":1,"statement":{"x":{}}}]`,
		"両方の動作":     `[{"name":"a","priority":1,"action":{"block":{}},"overrideAction":{"none":{}},"statement":{"x":{}}}]`,
		"名前が無い":     `[{"priority":1,"action":{"block":{}},"statement":{"x":{}}}]`,
		"順番が無い":     `[{"name":"a","action":{"block":{}},"statement":{"x":{}}}]`,
		"条件が無い":     `[{"name":"a","priority":1,"action":{"block":{}}}]`,
		"上限が無い":     `[{"name":"a","priority":1,"action":{"block":{}},"statement":{"rateBasedStatement":{}}}]`,
		"配列でない":     `{"name":"a"}`,
		"上書きの名前が無い": `[{"name":"a","priority":1,"overrideAction":{"none":{}},"statement":{"managedRuleGroupStatement":{"vendorName":"AWS","name":"g","ruleActionOverrides":[{"actionToUse":{"count":{}}}]}}}]`,
		"多すぎる":      "[" + strings.TrimSuffix(strings.Repeat(`{"name":"a","priority":1,"action":{"block":{}},"statement":{"x":{}}},`, maxWAFChangeRules+1), ",") + "]",
	} {
		if c := wafChangeOf(t, "UpdateWebACL", `{"name":"app","defaultAction":{"allow":{}},"rules":`+rules+`}`, `null`); c.RulesRead || c.Rules != nil || c.Omitted {
			t.Errorf("%s: %+v", name, c)
		}
	}
	if c := wafChangeOf(t, "UpdateWebACL", `null`, `null`); !c.Omitted || c.RulesRead {
		t.Errorf("omitted: %+v", c)
	}
	if c := wafChangeOf(t, "UpdateWebACL", `{"name":"app","rules":[]}`, `null`); c.RulesRead {
		t.Errorf("default action is missing: %+v", c)
	}
	e, _ := New("trail").normalize(wafRaw("w", "UpdateWebACL", wafUpdateBody, `null`, "WAFOptimisticLockException", "IAMUser"))
	if e.Data[record.WAFChangeKey] != nil {
		t.Errorf("failed call has a summary")
	}
}

// events に残すのは、設定に書いた操作だけ。root の記録は今までどおり残るが、書いていなければ要約を付けない。
func TestWAFChangeKept(t *testing.T) {
	run := func(names []string) map[string]bool {
		c, _, _ := testCollector("trail", RegionClient{Region: "ap-northeast-1", API: &Fake{Pages: [][]types.Event{{
			wafRaw("update", "UpdateWebACL", wafUpdateBody, `null`, "", "IAMUser"),
			wafRaw("ipset", "UpdateIPSet", `{"name":"x"}`, `null`, "", "IAMUser"),
			wafRaw("failed", "UpdateWebACL", wafUpdateBody, `null`, "WAFOptimisticLockException", "IAMUser"),
			wafRaw("root", "UpdateWebACL", wafUpdateBody, `null`, "", "Root"),
		}}}})
		c.WAFChanges = names
		sink := &captured{}
		if err := c.Collect(t.Context(), collectWindow(time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC)), sink); err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, e := range sink.events {
			out[e.EventID] = e.Data[record.WAFChangeKey] != nil
		}
		return out
	}
	if got := run(nil); !reflect.DeepEqual(got, map[string]bool{"root": false}) {
		t.Errorf("unset: %v", got)
	}
	if got := run([]string{"UpdateWebACL"}); !reflect.DeepEqual(got, map[string]bool{"root": true, "update": true}) {
		t.Errorf("set: %v", got)
	}
}

// FuzzWAFChange の性質: 名前・ARN は決まった形だけ。ルールは全部読めたか、1 つも無いか。ハッシュは 16 桁。鍵の頭の大文字・小文字で結果が変わらない (最上位)。
func FuzzWAFChange(f *testing.F) {
	for _, s := range []string{wafUpdateBody, `null`, `{}`, `{"rules":[{}]}`, `{"Name":"a","Rules":[],"DefaultAction":{"Block":{}}}`, `{"name":"a|b","resourceArn":"arn:aws:x:|","lockToken":1}`} {
		f.Add("UpdateWebACL", s)
		f.Add("UpdateRuleGroup", s)
	}
	hash := regexp.MustCompile(`^[0-9a-f]{16}$`)
	f.Fuzz(func(t *testing.T, name, body string) {
		var rp map[string]any
		if json.Unmarshal([]byte(body), &rp) != nil {
			return
		}
		r := rawEvent{EventSource: wafSource, EventName: name, RequestParameters: rp}
		d := map[string]any{}
		wafChangeDetail(r, d)
		c, ok := d[record.WAFChangeKey].(record.WAFChange)
		if ok != (wafChangeKinds[name] != "") {
			t.Fatalf("%s: summary %v", name, ok)
		}
		if !ok {
			return
		}
		if c.Name != "" && !wafEntityName.MatchString(c.Name) || strings.ContainsAny(c.Resource+c.WebACL, "| \n") || len(c.Rules) > maxWAFChangeRules || !c.RulesRead && c.Rules != nil {
			t.Fatalf("%+v", c)
		}
		for _, x := range c.Rules {
			if !wafEntityName.MatchString(x.Name) || x.Action == "" || !hash.MatchString(x.Statement) || !hash.MatchString(x.Other) || x.Limit < 0 {
				t.Fatalf("rule %+v", x)
			}
		}
		upper := map[string]any{}
		for k, v := range rp {
			if k == "" || k[0] < 'a' || k[0] > 'z' {
				return
			}
			upper[strings.ToUpper(k[:1])+k[1:]] = v
		}
		r.RequestParameters = upper
		u := map[string]any{}
		wafChangeDetail(r, u)
		uc := u[record.WAFChangeKey].(record.WAFChange)
		uc.Rest = c.Rest // ほかの設定のハッシュは、鍵の綴りも含む
		if !reflect.DeepEqual(uc, c) {
			t.Fatalf("case of keys changes the result:\n%+v\n%+v", c, uc)
		}
	})
}
