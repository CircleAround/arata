package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	waftypes "github.com/aws/aws-sdk-go-v2/service/wafv2/types"

	"github.com/CircleAround/arata/internal/collect/account/accounttest"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
)

// doctor の WAF のラベル (waf_managed_labels。ADR 0106 の 3 節): 名前を WebACL のマネージドのグループの付けうるラベルと突き合わせ、
// 直近 24h の数 (費用の実測と同じ 1 本) で、全部 0 と守りの設定のずれ (missing_credential がほぼ全部) を warn にする。値はすべて架空。
func TestDoctorWAFLabels(t *testing.T) {
	const (
		atpMiss   = "awswaf:managed:aws:atp:signal:missing_credential"
		atpTypo   = "awswaf:managed:aws:atp:signal:missing_credentail"
		atpResp   = "awswaf:managed:aws:atp:aggregate:volumetric:ip:failed_login_response:high"
		acfpPage  = "awswaf:managed:aws:acfp:signal:creation_page"
		botLabel  = "awswaf:managed:aws:bot-control:bot:verified"
		labelsAll = "[" + atpMiss + ", " + atpTypo + ", " + atpResp + ", " + acfpPage + ", " + botLabel + "]"
	)
	setup := func(t *testing.T, labels string, rows []map[string]string) *cli {
		c := newCLI(t)
		c.appConfig(`  - id: waf
    kind: cloudwatch-logs
    log_group: aws-waf-logs-prod
    format: wafv2
    max_scan_gb: 200
`)
		b, _ := os.ReadFile(c.cfg)
		c.writeConfig(string(b) + "checks:\n  waf_managed_labels:\n    sources: [waf]\n    labels: " + labels + "\n")
		c.logs.LogGroups = []string{"/app/nginx", "/app/rails", "aws-waf-logs-prod"}
		c.logs.On("sort @timestamp desc", doctorRows(100, 0))
		c.logs.On("as lines_total", cwlogstest.Response{BytesScanned: 4e9})
		c.logs.On("strcontains(@message", cwlogstest.Response{BytesScanned: 4e9, Rows: rows})
		atp := waftypes.Rule{Name: aws.String("atp"), Priority: 1, OverrideAction: &waftypes.OverrideAction{None: &waftypes.NoneAction{}},
			Statement: &waftypes.Statement{ManagedRuleGroupStatement: &waftypes.ManagedRuleGroupStatement{VendorName: aws.String("AWS"), Name: aws.String("AWSManagedRulesATPRuleSet")}}}
		acl := accounttest.WebACL(waftypes.ScopeRegional, "ap-northeast-1", "prod-waf", atp)
		c.acct.WAF = &accounttest.WAF{
			WebACLs:         map[string][]waftypes.WebACL{"REGIONAL|ap-northeast-1": {acl}},
			Logging:         map[string][]string{*acl.ARN: {"arn:aws:logs:ap-northeast-1:123456789012:log-group:aws-waf-logs-prod"}},
			LabelNamespaces: map[string]string{"AWS/AWSManagedRulesATPRuleSet": "awswaf:managed:aws:atp:"},
			AvailableLabels: map[string][]string{"AWS/AWSManagedRulesATPRuleSet": {atpMiss, atpResp, "awswaf:managed:aws:atp:signal:credential_compromised"}},
		}
		return c
	}
	row := func(args ...string) []map[string]string {
		var kv []string
		for i := 0; i+1 < len(args); i += 2 {
			k := args[i]
			if strings.HasPrefix(k, "awswaf:") {
				k = cwlogs.WAFLabelColumn(k)
			}
			kv = append(kv, k, args[i+1])
		}
		return []map[string]string{cwlogstest.Rows(append([]string{"acl", "prod-waf", "lines_total", "1000"}, kv...)...)}
	}
	get := func(t *testing.T, c *cli, args ...string) [2]string {
		t.Helper()
		if code := c.run(append([]string{"doctor", "--config", c.cfg, "--format", "json"}, args...)...); code != 0 {
			t.Fatalf("exit %d\n%s%s", code, c.stdout, c.stderr)
		}
		var res struct {
			Rows []struct{ Source, Item, Status, Detail string }
		}
		if err := json.Unmarshal(c.stdout.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		for _, r := range res.Rows {
			if r.Source == "waf" && r.Item == "waf_labels" {
				return [2]string{r.Status, r.Detail}
			}
		}
		t.Fatalf("no waf_labels row: %s", c.stdout)
		return [2]string{}
	}

	// 名前の誤り・グループの無い名前空間・CloudFront でない WebACL の応答の検査のラベル・ほぼ全部の missing_credential
	c := setup(t, labelsAll, row(atpMiss, "99", "wn_atp", "100", atpResp, "0"))
	got := get(t, c)
	for _, want := range []string{
		"付けうるラベル (AvailableLabels) に無い: " + atpTypo,
		"名前空間のマネージドのグループが無い: " + acfpPage + ", " + botLabel,
		"CloudFront でない WebACL には付かない応答の検査のラベル: " + atpResp,
		"prod-waf の ATP: 直近 24h の要求の 99% (99/100) に missing_credential",
	} {
		if got[0] != "warn" || !strings.Contains(got[1], want) {
			t.Fatalf("lacks %q: %v", want, got)
		}
	}
	// 直近 24h にどのラベルも付いていない
	c = setup(t, "["+atpMiss+"]", row(atpMiss, "0", "wn_atp", "0"))
	if got := get(t, c); got[0] != "warn" || !strings.Contains(got[1], "直近 24h にどのラベルも付いていない") {
		t.Fatalf("zero: %v", got)
	}
	// 半分ほどの missing_credential は鳴らさない (合った設定でもパスワードの無い正規の送信に付く)。名前も合えば ok
	c = setup(t, "["+atpMiss+"]", row(atpMiss, "50", "wn_atp", "100"))
	if got := get(t, c); got[0] != "ok" || !strings.Contains(got[1], "prod-waf の atp 0.50 (50/100)") {
		t.Fatalf("ok: %v", got)
	}
	// --no-measure-scan は 24h の数を数えない (追加の読み取りをしない)
	c = setup(t, "["+atpMiss+"]", row(atpMiss, "0", "wn_atp", "0"))
	if got := get(t, c, "--no-measure-scan"); got[0] != "ok" || !strings.Contains(got[1], "--no-measure-scan") {
		t.Fatalf("no measure: %v", got)
	}
}
