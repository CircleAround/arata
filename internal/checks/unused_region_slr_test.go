package checks

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// サービスリンクロールの読み取り (ADR 0149)。

const slrArn = "arn:aws:iam::123456789012:role/aws-service-role/sagemaker.amazonaws.com/AWSServiceRoleForExample"

var slrPrefixes = []string{"List", "Describe", "Get"}

func slrCheck(prefixes []string) UnusedRegionActivity {
	c := unusedRegionCheck()
	c.Config.ServiceLinkedReadPrefixes = prefixes
	return c
}

// slrEv はイベント 1 件 (指定しない項目は、サービスリンクロールの sagemaker の成功)。
type slrEv struct {
	name, evSource, principal, code string
	at                              time.Time
}

func slrObs(t *testing.T, c UnusedRegionActivity, al *allowlist.List, evs ...slrEv) map[string]Observation {
	t.Helper()
	st := newStore(t)
	for i, e := range evs {
		if e.evSource == "" {
			e.evSource = "sagemaker.amazonaws.com"
		}
		if e.principal == "" {
			e.principal = slrArn
		}
		if e.at.IsZero() {
			e.at = now.Add(-time.Duration(i+1) * time.Minute)
		}
		te := record.TrailEvent{EventID: fmt.Sprint("e", i), Time: e.at, Source: "unused", Name: e.name, EventSource: e.evSource, Region: "eu-west-1",
			PrincipalARN: e.principal, PrincipalKind: record.PrincipalAssumedRole, ErrorCode: e.code, Data: map[string]any{}}
		if err := st.InsertEvent(context.Background(), te); err != nil {
			t.Fatal(err)
		}
	}
	obs, err := c.Evaluate(context.Background(), st, collect.Window{From: now.Add(-24 * time.Hour), To: now}, al)
	if err != nil {
		t.Fatal(err)
	}
	return byKeyObs(obs)
}

// low になるのは、主体・API の名前・成功の 3 つがそろったイベントだけ。1 つでも欠ければ、また、ほかの印が重なれば、今までの重大度のまま。
func TestUnusedRegionServiceLinkedRead(t *testing.T) {
	const role = "arn:aws:iam::123456789012:role/example-app"
	computeRead := slrCheck(slrPrefixes)
	computeRead.Config.ComputeAPIs = []string{"sagemaker:GetExample"}
	for _, tc := range []struct {
		name string
		c    UnusedRegionActivity
		evs  []slrEv
		who  string
		want Severity // 空なら報告しない
		read bool     // data の service_linked_read
	}{
		{"List は low", slrCheck(slrPrefixes), []slrEv{{name: "ListMlflowApps"}}, slrArn, Low, true},
		{"Describe と Get だけでも low", slrCheck(slrPrefixes), []slrEv{{name: "DescribeApp"}, {name: "GetApp"}}, slrArn, Low, true},
		{"人の List は high", slrCheck(slrPrefixes), []slrEv{{name: "ListMlflowApps", principal: secUser}}, secUser, High, false},
		{"普通のロールの Get は high", slrCheck(slrPrefixes), []slrEv{{name: "GetApp", principal: role}}, role, High, false},
		{"名前に aws-service-role を含むだけのロールは high", slrCheck(slrPrefixes), []slrEv{{name: "ListMlflowApps", principal: "arn:aws:iam::123456789012:role/x/aws-service-role/sagemaker.amazonaws.com/a"}},
			"arn:aws:iam::123456789012:role/x/aws-service-role/sagemaker.amazonaws.com/a", High, false},
		{"Create は high", slrCheck(slrPrefixes), []slrEv{{name: "CreateApp"}}, slrArn, High, false},
		{"BatchGet・Search・Lookup は一覧に無いので high", slrCheck(slrPrefixes), []slrEv{{name: "BatchGetApps"}, {name: "SearchApps"}, {name: "LookupApps"}}, slrArn, High, false},
		{"語の途中では当たらない (Getaway・Listen)", slrCheck(slrPrefixes), []slrEv{{name: "ListenApps"}}, slrArn, High, false},
		{"大文字と小文字を分ける", slrCheck(slrPrefixes), []slrEv{{name: "listApps"}}, slrArn, High, false},
		{"計算資源の作成は critical", slrCheck(slrPrefixes), []slrEv{{name: "RunInstances", evSource: "ec2.amazonaws.com"}}, slrArn, Critical, false},
		{"compute_apis に書いた操作は、読み取りの名前でも critical", computeRead, []slrEv{{name: "GetExample"}}, slrArn, Critical, false},
		{"失敗した計算資源の作成は medium", slrCheck(slrPrefixes), []slrEv{{name: "RunInstances", evSource: "ec2.amazonaws.com", code: "AccessDenied"}}, slrArn, Medium, false},
		{"失敗した読み取りは今までどおり報告しない", slrCheck(slrPrefixes), []slrEv{{name: "ListMlflowApps", code: "AccessDenied"}}, slrArn, "", false},
		{"読み取りに書き込みが 1 件重なれば high", slrCheck(slrPrefixes), []slrEv{{name: "ListMlflowApps"}, {name: "CreateApp"}, {name: "GetApp"}}, slrArn, High, false},
		{"読み取りに計算資源の作成が重なれば critical", slrCheck(slrPrefixes), []slrEv{{name: "RunInstances", evSource: "ec2.amazonaws.com"}, {name: "ListMlflowApps"}}, slrArn, Critical, false},
		{"読み取りに計算資源の作成の失敗が重なれば medium", slrCheck(slrPrefixes), []slrEv{{name: "ListMlflowApps"}, {name: "RunInstances", evSource: "ec2.amazonaws.com", code: "AccessDenied"}}, slrArn, Medium, false},
		{"設定に書かなければ high", slrCheck(nil), []slrEv{{name: "ListMlflowApps"}}, slrArn, High, false},
		{"空の一覧でも high", slrCheck([]string{}), []slrEv{{name: "ListMlflowApps"}}, slrArn, High, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := slrObs(t, tc.c, &allowlist.List{}, tc.evs...)
			o, ok := got["eu-west-1|"+tc.who]
			if tc.want == "" {
				if ok {
					t.Fatalf("報告しないはず: %+v", o)
				}
				return
			}
			if o.Severity != tc.want {
				t.Fatalf("%s (want %s): %+v", o.Severity, tc.want, o)
			}
			if _, has := o.Data["service_linked_read"]; has != tc.read || tc.read && o.Data["service_linked_read"] != true {
				t.Fatalf("service_linked_read: %+v", o.Data)
			}
			if strings.Contains(o.Summary, "読み取り") != tc.read {
				t.Fatalf("summary: %s", o.Summary)
			}
		})
	}
}

// deploy の承認済みの主体で重なっても、info にはしない。
func TestUnusedRegionServiceLinkedReadDeploy(t *testing.T) {
	al, err := allowlist.Parse([]byte("principals:\n  - arn: " + slrArn + "\n    tags: [deploy]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if o := slrObs(t, slrCheck(slrPrefixes), al, slrEv{name: "ListMlflowApps"})["eu-west-1|"+slrArn]; o.Severity != Low {
		t.Fatalf("%+v", o)
	}
}

// low で一度出た (開いたまま・ack・snooze・resolve) 同じ Key に、本当の書き込みが来たら、必ず high で知らせる (ADR 0149 の 6 節)。
func TestUnusedRegionServiceLinkedReadThenWrite(t *testing.T) {
	key := "eu-west-1|" + slrArn
	c := slrCheck(slrPrefixes)
	read := slrEv{name: "ListMlflowApps", at: now.Add(-2 * time.Hour)}
	write := slrEv{name: "CreateApp", at: now.Add(-time.Hour)}
	low := slrObs(t, c, &allowlist.List{}, read)[key]
	high := slrObs(t, c, &allowlist.List{}, read, write)[key]
	onlyWrite := slrObs(t, c, &allowlist.List{}, write)[key] // 毎時の短い窓は、書き込みだけを見る
	for _, tc := range []struct {
		status string
		want   Class
	}{
		{store.FindingOpen, ClassChanged},
		{store.FindingAcked, ClassChanged},
		{store.FindingSnoozed, ClassChanged},
		{store.FindingResolved, ClassNew},
	} {
		for name, o := range map[string]Observation{"読み取りと書き込み": high, "書き込みだけ": onlyWrite} {
			t.Run(tc.status+"/"+name, func(t *testing.T) {
				r := newDiffRun(t, ModeEvent)
				cl, res := r.run(now, low)
				if cl != ClassNew || res.Finding.Severity != string(Low) {
					t.Fatalf("low: %s %+v", cl, res.Finding)
				}
				if tc.status != store.FindingOpen {
					r.set(res.Finding.ID, tc.status, now.Add(time.Minute))
				}
				cl, res = r.run(now.Add(time.Hour), o)
				if cl != tc.want || res.Finding.Severity != string(High) || res.Finding.Status != store.FindingOpen {
					t.Fatalf("書き込みの後: %s (want %s) %+v", cl, tc.want, res.Finding)
				}
			})
		}
	}
}

// 書き込みを片付けた後、読み取りの low も片付けた Key に、同じ API の書き込みが読み取りより前の時刻で遅れて届く。
// 最後の記録の時刻 (through) は読み取りが進めているので、それだけでは「片付け済み」に埋もれる。書き込みの時刻 (write_through) で見分ける。
func TestUnusedRegionLateWriteAfterResolvedRead(t *testing.T) {
	key := "eu-west-1|" + slrArn
	c := slrCheck(slrPrefixes)
	al := &allowlist.List{}
	write1 := slrEv{name: "CreateApp", at: now.Add(-20 * time.Hour)}
	read1 := slrEv{name: "ListMlflowApps", at: now.Add(-20*time.Hour + time.Minute)}
	read2 := slrEv{name: "ListMlflowApps", at: now.Add(-time.Hour)}
	late := slrEv{name: "CreateApp", at: now.Add(-70 * time.Minute)} // read2 の前の時刻

	for name, o := range map[string]Observation{
		"読み取りと同じ窓": slrObs(t, c, al, read2, late)[key],
		"書き込みだけの窓": slrObs(t, c, al, late)[key],
	} {
		t.Run(name, func(t *testing.T) {
			r := newDiffRun(t, ModeEvent)
			_, res := r.run(now.Add(-19*time.Hour), slrObs(t, c, al, write1, read1)[key])
			r.set(res.Finding.ID, store.FindingResolved, now.Add(-18*time.Hour))
			cl, res := r.run(now.Add(-30*time.Minute), slrObs(t, c, al, read2)[key])
			if cl != ClassNew || res.Finding.Severity != string(Low) {
				t.Fatalf("読み取り: %s %+v", cl, res.Finding)
			}
			r.set(res.Finding.ID, store.FindingResolved, now.Add(-20*time.Minute))
			// 片付けた読み取りの見直しだけでは出直さない
			if cl, _ := r.run(now.Add(-10*time.Minute), slrObs(t, c, al, read2)[key]); cl != ClassSettled {
				t.Fatalf("見直し: %s", cl)
			}
			cl, res = r.run(now, o)
			if cl != ClassNew || res.Finding.Severity != string(High) {
				t.Fatalf("遅れて届いた書き込み: %s %+v", cl, res.Finding)
			}
		})
	}
}

// 設定に書かなければ、証拠も data も今までと同じ (版を上げただけで、片付け済みの指摘が出直さない)。
func TestUnusedRegionEvidenceUnchangedWithoutPrefixes(t *testing.T) {
	o := slrObs(t, slrCheck(nil), &allowlist.List{}, slrEv{name: "CreateApp"})["eu-west-1|"+slrArn]
	if _, ok := EvidenceOf(o).Levels["write_through"]; ok || o.Data["last_write_time"] != nil {
		t.Fatalf("%+v", o.Data)
	}
	// 人の主体にも付けない
	o = slrObs(t, slrCheck(slrPrefixes), &allowlist.List{}, slrEv{name: "CreateApp", principal: secUser})["eu-west-1|"+secUser]
	if _, ok := EvidenceOf(o).Levels["write_through"]; ok || o.Data["last_write_time"] != nil {
		t.Fatalf("%+v", o.Data)
	}
}

// ログ由来の値 (主体の ARN・API の名前・エラー) がどんな値でも、読み取りとみなすのは 3 つの条件がそろったときだけ。
func FuzzServiceLinkedRead(f *testing.F) {
	f.Add(slrArn, "ListMlflowApps", "", "List")
	f.Add(slrArn, "Listen", "", "List")
	f.Add(slrArn, "List", "", "List")
	f.Add(slrArn, "GetApp", "AccessDenied", "Get")
	f.Add(secUser, "ListMlflowApps", "", "List")
	f.Add(slrArn+"\n", "ListApps", "", "List")
	f.Add(slrArn, "CreateApp", "", "")
	f.Add(slrArn, "List\xff", "", "List")
	f.Fuzz(func(t *testing.T, arn, name, code, prefix string) {
		e := record.TrailEvent{PrincipalARN: arn, Name: name, ErrorCode: code}
		if serviceLinkedRead(e, nil) {
			t.Fatal("一覧が無ければ、読み取りとみなさない")
		}
		if !serviceLinkedRead(e, []string{prefix}) {
			return
		}
		if prefix == "" || code != "" || !strings.HasPrefix(name, prefix) {
			t.Fatalf("条件がそろわない: name=%q code=%q prefix=%q", name, code, prefix)
		}
		if !strings.HasPrefix(arn, "arn:aws") || !strings.Contains(arn, ":role/aws-service-role/") || strings.ContainsAny(arn, "\n ") {
			t.Fatalf("サービスリンクロールでない主体: %q", arn)
		}
		if rest := name[len(prefix):]; rest != "" && rest[0] >= 'a' && rest[0] <= 'z' {
			t.Fatalf("語の途中で当たった: %q %q", name, prefix)
		}
	})
}
