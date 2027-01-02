package checks

import (
	"fmt"
	"sort"
	"strings"

	"github.com/CircleAround/arata/internal/record"
)

// requiredDetail は、操作ごとに、API が必ず送らせる値 (collector が取り出した後の名前。どれか 1 つ読めていればよい)。
//
// 決定 (ADR 0182): 成功した記録でこれが読めなければ、記録の鍵の形が想定と違う。判定は黙って「変更なし」に倒れるので、注記に出す。
// 任意の値 (フィルタの有無・共有先など) は見ない。送らないのが正常で、正常な記録で鳴る。
// 表に無い操作は requiredDetailExempt に理由を書く (どちらにも無ければテストが落ちる)。
var requiredDetail = map[string][]string{
	"cloudtrail:StopLogging":       {"name"},
	"cloudtrail:DeleteTrail":       {"name"},
	"cloudtrail:UpdateTrail":       {"name"},
	"cloudtrail:PutEventSelectors": {"trail"},

	"guardduty:DeleteDetector":                       {"detector_id"},
	"guardduty:UpdateDetector":                       {"detector_id"},
	"guardduty:DisassociateFromMasterAccount":        {"detector_id"},
	"guardduty:DisassociateFromAdministratorAccount": {"detector_id"},
	"guardduty:CreateFilter":                         {"detector_id"},
	"guardduty:UpdateFilter":                         {"detector_id"},
	"guardduty:DeletePublishingDestination":          {"detector_id"},

	"access-analyzer:DeleteAnalyzer":    {"analyzer"},
	"access-analyzer:CreateArchiveRule": {"analyzer"},

	"logs:DeleteLogGroup":           {"log_group"},
	"logs:DeleteLogStream":          {"log_group"},
	"logs:PutRetentionPolicy":       {"log_group"},
	"logs:DeleteSubscriptionFilter": {"log_group"},

	"config:StopConfigurationRecorder":   {"recorder"},
	"config:DeleteConfigurationRecorder": {"recorder"},
	"config:DeleteDeliveryChannel":       {"delivery_channel"},

	"securityhub:BatchDisableStandards": {"standards"},

	"wafv2:DeleteLoggingConfiguration": {"resource_arn"},
	"wafv2:PutLoggingConfiguration":    {"resource_arn"},

	"ec2:DeleteFlowLogs":                {"flow_log_ids"},
	"ec2:AuthorizeSecurityGroupIngress": {"group_id", "group_name"}, // 既定の VPC では名前でも指定できる
	"ec2:ModifySecurityGroupRules":      {"group_id"},
	"ec2:ModifySnapshotAttribute":       {"snapshot_id"},
	"ec2:ModifyImageAttribute":          {"image_id"},

	"s3:DeleteBucketPolicy":            {"bucket"},
	"s3:PutBucketLifecycle":            {"bucket"},
	"s3:PutBucketPolicy":               {"bucket"},
	"s3:PutBucketAcl":                  {"bucket"},
	"s3:PutBucketPublicAccessBlock":    {"bucket"},
	"s3:DeleteBucketPublicAccessBlock": {"bucket"},

	"rds:ModifyDBInstance":                 {"db_instance"},
	"rds:CreateDBInstance":                 {"db_instance"},
	"rds:ModifyDBCluster":                  {"db_cluster"},
	"rds:ModifyDBSnapshotAttribute":        {"db_snapshot"},
	"rds:ModifyDBClusterSnapshotAttribute": {"db_cluster_snapshot"},

	"lambda:AddPermission": {"function"},
}

// requiredDetailExempt は、読めたかを見ない操作と、その理由。
var requiredDetailExempt = map[string]string{
	"cloudtrail:PutInsightSelectors":                  "証跡とイベントデータストアのどちらにも使え、trailName は任意",
	"config:DeleteServiceLinkedConfigurationRecorder": "対象を取り出していない (サービスの名前で指定する)",
	"securityhub:DisableSecurityHub":                  "送る値が無い",
	"securityhub:DisableSecurityHubV2":                "送る値が無い",
	"s3:PutPublicAccessBlock":                         "アカウント単位の操作にも使われる名前で、バケットがあるとは限らない",
	"s3:DeletePublicAccessBlock":                      "アカウント単位の操作にも使われる名前で、バケットがあるとは限らない",
	"s3:PutAccountPublicAccessBlock":                  "アカウント単位で、バケットが無い",
	"s3:DeleteAccountPublicAccessBlock":               "アカウント単位で、バケットが無い",
}

// unreadDetail は、必ず送られる値を読めなかった記録を、操作ごとに数える。
type unreadDetail struct {
	unread, empty map[string]int
}

func (u *unreadDetail) add(api API, e record.TrailEvent) {
	label := apiLabel(api)
	want := requiredDetail[label]
	if len(want) == 0 {
		return
	}
	for _, k := range want {
		if dataStr(e.Data, k) != "" || len(dataStrings(e.Data, k)) > 0 {
			return
		}
	}
	if u.unread == nil {
		u.unread, u.empty = map[string]int{}, map[string]int{}
	}
	if v, _ := dataBool(e.Data, record.RequestEmptyKey); v {
		u.empty[label]++
		return
	}
	u.unread[label]++
}

// notes は操作の名前の順の注記。記録の中の値 (主体・対象) は書かない。
func (u *unreadDetail) notes(check string) []string {
	var out []string
	for label, n := range u.unread {
		out = append(out, fmt.Sprintf("%s: %s の記録 %d 件で、必ず送られる値 (%s) を読めませんでした。記録の鍵の形が想定と違うおそれがあります。この操作は見落としているかもしれません", check, label, n, strings.Join(requiredDetail[label], " か ")))
	}
	for label, n := range u.empty {
		out = append(out, fmt.Sprintf("%s: %s の記録 %d 件は、要求の内容が空でした (CloudTrail は 100 KB を超えると落とします)。何を変えたかは分かりません", check, label, n))
	}
	sort.Strings(out)
	return out
}
