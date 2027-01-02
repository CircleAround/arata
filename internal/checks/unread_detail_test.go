package checks

import (
	"reflect"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/record"
)

// 見る操作は全部、必ず送られる値の表か、見ない理由のどちらか 1 つに入る。操作を足した時に決め忘れない。表に余りも無い。
func TestRequiredDetailCoversAPIs(t *testing.T) {
	seen := map[string]bool{}
	for _, a := range concatAPIs(defenseEvasionAPIs, publicExposureAPIs) {
		l := apiLabel(a)
		seen[l] = true
		if (len(requiredDetail[l]) > 0) == (requiredDetailExempt[l] != "") {
			t.Errorf("%s: requiredDetail と requiredDetailExempt のどちらか 1 つに書く", l)
		}
	}
	for l := range requiredDetail {
		if !seen[l] {
			t.Errorf("%s は見ていない操作", l)
		}
	}
	for l := range requiredDetailExempt {
		if !seen[l] {
			t.Errorf("%s は見ていない操作", l)
		}
	}
}

func TestUnreadDetailNotes(t *testing.T) {
	u := &unreadDetail{}
	add := func(source, name string, d map[string]any) {
		u.add(API{Source: source, Name: name}, record.TrailEvent{EventSource: source, Name: name, PrincipalARN: "arn:aws:iam::123456789012:user/alice", Data: d})
	}
	// 読めている記録と、見ない操作では出ない (一覧の値・どちらか 1 つの値・ストアから読んだ形も)
	add(srcGuardDuty, "UpdateDetector", map[string]any{"detector_id": "d1"})
	add(srcEC2, "DeleteFlowLogs", map[string]any{"flow_log_ids": []any{"fl-1"}})
	add(srcEC2, "AuthorizeSecurityGroupIngress", map[string]any{"group_name": "web"})
	add(srcWAFv2, "PutLoggingConfiguration", map[string]any{"resource_arn": "r"}) // フィルタは任意
	add(srcSecurityHub, "DisableSecurityHub", map[string]any{record.RequestEmptyKey: true})
	if n := u.notes("defense_evasion"); len(n) != 0 {
		t.Fatalf("%v", n)
	}
	add(srcGuardDuty, "UpdateDetector", map[string]any{"enable": false, "name": "secret-name"})
	add(srcGuardDuty, "UpdateDetector", nil)
	add(srcLogs, "DeleteLogGroup", map[string]any{"log_group": ""})
	add(srcS3, "PutBucketPolicy", map[string]any{record.RequestEmptyKey: true})
	want := []string{
		"defense_evasion: guardduty:UpdateDetector の記録 2 件で、必ず送られる値 (detector_id) を読めませんでした。記録の鍵の形が想定と違うおそれがあります。この操作は見落としているかもしれません",
		"defense_evasion: logs:DeleteLogGroup の記録 1 件で、必ず送られる値 (log_group) を読めませんでした。記録の鍵の形が想定と違うおそれがあります。この操作は見落としているかもしれません",
		"defense_evasion: s3:PutBucketPolicy の記録 1 件は、要求の内容が空でした (CloudTrail は 100 KB を超えると落とします)。何を変えたかは分かりません",
	}
	got := u.notes("defense_evasion")
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got\n%s", strings.Join(got, "\n"))
	}
	for _, n := range got {
		if strings.Contains(n, "alice") || strings.Contains(n, "secret-name") {
			t.Fatalf("記録の中の値を書かない: %s", n)
		}
	}
}
