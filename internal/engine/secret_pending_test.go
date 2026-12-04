package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"

	"github.com/CircleAround/arata/internal/collect/cloudtrail/cloudtrailtest"
)

// withResponse は ev の CloudTrailEvent に responseElements を足したものを返す。
func withResponse(t *testing.T, ev types.Event, resp map[string]any) types.Event {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal([]byte(*ev.CloudTrailEvent), &body); err != nil {
		t.Fatal(err)
	}
	body["responseElements"] = resp
	b, _ := json.Marshal(body)
	s := string(b)
	ev.CloudTrailEvent = &s
	return ev
}

// 毎時の run で、窓の終わりの 100 秒前に起動した ECS のタスクが bulk: exempt の組を読む。読み取りの記録は run に間に合い、
// ECS の発行 (AssumeRole) の記録は遅れて次の run の再走査で届く (ADR 0076 の追記)。
// 発行が届けば、どちらの run も何も報告しない (以前は 1 回目の run が high を出していた)。届かなければ 2 回目の run で high。
func TestRunSecretAccessBulkExemptPendingIssuance(t *testing.T) {
	for _, arrives := range []bool{true, false} {
		t.Run(fmt.Sprintf("arrives=%v", arrives), func(t *testing.T) {
			h := newHarnessWith(t, "", "  hourly:\n    window: 1h\n    checks: [secret_access]\n")
			const role = "example-app-task-execution"
			roleARN := "arn:aws:iam::" + acct + ":role/" + role
			if err := os.WriteFile(h.cfg.Allowlist, []byte("secrets_access:\n  - principal: "+roleARN+
				"\n    secrets: [\"/example-app/prod/*\"]\n    bulk: exempt\n    note: 起動時に ECS が読む\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			issue := func(id string, at time.Time, key string) types.Event {
				return withResponse(t, cloudtrailtest.Event(id, at, cloudtrailtest.Service("ecs-tasks.amazonaws.com"), "sts.amazonaws.com", "AssumeRole", "ap-northeast-1", "ecs-tasks.amazonaws.com", false,
					map[string]any{"roleArn": roleARN, "roleSessionName": "task"}), map[string]any{"credentials": map[string]any{"accessKeyId": key}})
			}
			read := func(id string, at time.Time, key string) types.Event {
				who := cloudtrailtest.AssumedRole(acct, role, "task")
				who["accessKeyId"] = key
				names := []any{}
				for i := 0; i < 13; i++ {
					names = append(names, fmt.Sprintf("/example-app/prod/S%02d", i))
				}
				return cloudtrailtest.Event(id, at, who, "ssm.amazonaws.com", "GetParameters", "ap-northeast-1", "203.0.113.2", true, map[string]any{"names": names, "withDecryption": true})
			}
			end1 := h.now
			// 窓の始めの起動: 発行も読み取りも run に間に合う
			h.fake.Add(issue("i1", end1.Add(-50*time.Minute-time.Second), "ASIAEXAMPLE000000001"), read("r1", end1.Add(-50*time.Minute), "ASIAEXAMPLE000000001"))
			// 窓の終わりの 100 秒前の起動: 読み取りだけが間に合う
			h.fake.Add(read("r2", end1.Add(-100*time.Second), "ASIAEXAMPLE000000002"))
			e := h.open(t)
			r1, err := e.Run(ctx, "hourly")
			if err != nil {
				t.Fatal(err)
			}
			e.Close()
			if len(r1.Report.Findings.New) != 0 {
				t.Fatalf("1 回目の run: 発行待ちの読み取りで報告した: %+v", r1.Report.Findings.New)
			}
			if arrives {
				h.fake.Add(issue("i2", end1.Add(-100*time.Second), "ASIAEXAMPLE000000002"))
			}
			h.now = h.now.Add(time.Hour)
			e = h.open(t)
			defer e.Close()
			r2, err := e.Run(ctx, "hourly")
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, f := range r2.Report.Findings.New {
				got = append(got, fmt.Sprintf("%s %s %s %v", f.Check, f.Key, f.Severity, f.Data["bulk_exempt_unmatched"]))
			}
			want := ""
			if !arrives {
				want = "secret_access " + roleARN + " high map[no_issuance:1]"
			}
			if strings.Join(got, ";") != want {
				t.Fatalf("2 回目の run:\n%s\nwant\n%s", strings.Join(got, ";"), want)
			}
		})
	}
}
