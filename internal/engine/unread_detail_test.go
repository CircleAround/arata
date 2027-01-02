package engine

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cloudtrail/cloudtrailtest"
)

// requiredOnly は、操作ごとの、API が必ず送らせる値だけの要求 (docs/cloudtrail-event-names.md の鍵)。
var requiredOnly = []struct {
	source, name string
	rp           map[string]any
}{
	{"cloudtrail", "StopLogging", map[string]any{"name": "main"}},
	{"cloudtrail", "DeleteTrail", map[string]any{"name": "main"}},
	{"cloudtrail", "UpdateTrail", map[string]any{"name": "main"}},
	{"cloudtrail", "PutEventSelectors", map[string]any{"trailName": "main"}},
	{"guardduty", "DeleteDetector", map[string]any{"detectorId": "d1"}},
	{"guardduty", "UpdateDetector", map[string]any{"detectorId": "d1"}},
	{"guardduty", "DisassociateFromMasterAccount", map[string]any{"detectorId": "d1"}},
	{"guardduty", "DisassociateFromAdministratorAccount", map[string]any{"detectorId": "d1"}},
	{"guardduty", "CreateFilter", map[string]any{"detectorId": "d1", "name": "f"}},
	{"guardduty", "UpdateFilter", map[string]any{"detectorId": "d1", "filterName": "f"}},
	{"guardduty", "DeletePublishingDestination", map[string]any{"detectorId": "d1", "destinationId": "x"}},
	{"access-analyzer", "DeleteAnalyzer", map[string]any{"analyzerName": "a"}},
	{"access-analyzer", "CreateArchiveRule", map[string]any{"analyzerName": "a", "ruleName": "r"}},
	{"logs", "DeleteLogGroup", map[string]any{"logGroupName": "g"}},
	{"logs", "DeleteLogStream", map[string]any{"logGroupName": "g", "logStreamName": "s"}},
	{"logs", "PutRetentionPolicy", map[string]any{"logGroupName": "g", "retentionInDays": 400}},
	{"logs", "DeleteSubscriptionFilter", map[string]any{"logGroupName": "g", "filterName": "f"}},
	{"config", "StopConfigurationRecorder", map[string]any{"configurationRecorderName": "default"}},
	{"config", "DeleteConfigurationRecorder", map[string]any{"configurationRecorderName": "default"}},
	{"config", "DeleteDeliveryChannel", map[string]any{"deliveryChannelName": "default"}},
	{"securityhub", "BatchDisableStandards", map[string]any{"StandardsSubscriptionArns": []any{"s"}}},
	{"wafv2", "DeleteLoggingConfiguration", map[string]any{"resourceArn": "r"}},
	{"wafv2", "PutLoggingConfiguration", map[string]any{"loggingConfiguration": map[string]any{"resourceArn": "r", "logDestinationConfigs": []any{"d"}}}},
	{"ec2", "DeleteFlowLogs", map[string]any{"DeleteFlowLogsRequest": map[string]any{"FlowLogId": map[string]any{"tag": 1, "content": "fl-1"}}}},
	{"ec2", "AuthorizeSecurityGroupIngress", map[string]any{"groupId": "sg-1"}},
	{"ec2", "AuthorizeSecurityGroupIngress", map[string]any{"groupName": "web"}},
	{"ec2", "ModifySecurityGroupRules", map[string]any{"ModifySecurityGroupRulesRequest": map[string]any{"GroupId": "sg-1"}}},
	{"ec2", "ModifySnapshotAttribute", map[string]any{"snapshotId": "snap-1"}},
	{"ec2", "ModifyImageAttribute", map[string]any{"imageId": "ami-1"}},
	{"s3", "DeleteBucketPolicy", map[string]any{"bucketName": "b"}},
	{"s3", "PutBucketLifecycle", map[string]any{"bucketName": "b"}},
	{"s3", "PutBucketPolicy", map[string]any{"bucketName": "b"}},
	{"s3", "PutBucketAcl", map[string]any{"bucketName": "b"}},
	{"s3", "PutBucketPublicAccessBlock", map[string]any{"bucketName": "b"}},
	{"s3", "DeleteBucketPublicAccessBlock", map[string]any{"bucketName": "b"}},
	{"rds", "ModifyDBInstance", map[string]any{"dBInstanceIdentifier": "db"}},
	{"rds", "CreateDBInstance", map[string]any{"dBInstanceIdentifier": "db"}},
	{"rds", "ModifyDBCluster", map[string]any{"dBClusterIdentifier": "db"}},
	{"rds", "ModifyDBSnapshotAttribute", map[string]any{"dBSnapshotIdentifier": "s"}},
	{"rds", "ModifyDBClusterSnapshotAttribute", map[string]any{"dBClusterSnapshotIdentifier": "s"}},
	{"lambda", "AddPermission20150331v2", map[string]any{"functionName": "f"}},
}

// 必ず送られる値を読めなかった記録 (ADR 0182): 収集の取り出しから報告の注記まで。必須の値だけの記録では 1 件も出ず、鍵の綴りが違えば全部の操作で出る。
func TestRunUnreadDetail(t *testing.T) {
	run := func(mut func(map[string]any) map[string]any, code string) []string {
		h := newHarnessWith(t, "", "  security:\n    window: 24h\n    checks: [defense_evasion, public_exposure]\n")
		for i, x := range requiredOnly {
			e := cloudtrailtest.Event(fmt.Sprintf("u%d", i), h.now.Add(-5*time.Hour), cloudtrailtest.User(acct, "alice"), x.source+".amazonaws.com", x.name, "ap-northeast-1", "198.51.100.1", false, mut(x.rp))
			if code != "" {
				s := strings.Replace(*e.CloudTrailEvent, `"eventName"`, `"errorCode":"`+code+`","eventName"`, 1)
				e.CloudTrailEvent = &s
			}
			h.fake.Add(e)
		}
		r, err := h.open(t).Run(context.Background(), "security")
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, n := range r.Report.Coverage.Notes {
			if strings.Contains(n, "必ず送られる値") || strings.Contains(n, "要求の内容が空") {
				out = append(out, n)
			}
		}
		return out
	}
	if got := run(func(m map[string]any) map[string]any { return m }, ""); len(got) != 0 {
		t.Errorf("正常な記録: %v", got)
	}
	ops := map[string]bool{}
	for _, x := range requiredOnly {
		ops[x.source+":"+strings.TrimSuffix(x.name, "20150331v2")] = true
	}
	renamed := func(m map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range m {
			out["other_"+k] = v
		}
		return out
	}
	gone := func(map[string]any) map[string]any { return nil }
	for name, tt := range map[string]struct {
		mut  func(map[string]any) map[string]any
		text string
	}{"綴りが違う": {renamed, "必ず送られる値"}, "内容が無い": {gone, "要求の内容が空"}} {
		got := run(tt.mut, "")
		for op := range ops {
			n := 0
			for _, l := range got {
				if strings.Contains(l, ": "+op+" の記録") && strings.Contains(l, tt.text) {
					n++
				}
			}
			if n != 1 {
				t.Errorf("%s: %s の注記が %d 行", name, op, n)
			}
		}
		if len(got) != len(ops) {
			t.Errorf("%s: %d 行、操作は %d", name, len(got), len(ops))
		}
	}
	// 失敗した操作は要求の内容が残らないことがあるので数えない
	if got := run(gone, "AccessDenied"); len(got) != 0 {
		t.Errorf("失敗した操作: %v", got)
	}
}
