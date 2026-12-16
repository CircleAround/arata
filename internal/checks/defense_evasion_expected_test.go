package checks

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

const (
	expDeploy  = "arn:aws:iam::123456789012:role/example-deploy"
	expOther   = "arn:aws:iam::123456789012:role/example-app"
	expStaging = "/example-app/staging/web"
	expProd    = "/example-app/prod/web"
)

func expectedItems() []config.ExpectedLogRetention {
	return []config.ExpectedLogRetention{{LogGroup: "/example-app/staging/*", Principal: expDeploy, MinDays: 30}}
}

// retEv は PutRetentionPolicy の 1 件 (secFixture は並びの前の物ほど新しい時刻にする)。
func retEv(id, principal, group string, days int) secEv {
	return secEv{id: id, source: srcLogs, name: "PutRetentionPolicy", principal: principal, data: map[string]any{"log_group": group, "retention_days": days}}
}

func retKey(principal, group string) string {
	return "logs:PutRetentionPolicy|" + principal + "|" + group
}

func evalDefense(t *testing.T, c DefenseEvasion, al *allowlist.List, evs ...secEv) map[string]Observation {
	t.Helper()
	st, def, w := secFixture(t, evs)
	if al == nil {
		al = def
	}
	obs, err := c.Evaluate(context.Background(), st, w, al)
	if err != nil {
		t.Fatal(err)
	}
	return obsByKey(obs)
}

// expected_log_retention (ADR 0026 の追記): ロググループ・主体・日数の下限が全部合う PutRetentionPolicy だけを low にする。
func TestDefenseEvasionExpectedLogRetention(t *testing.T) {
	c := defenseConfig()
	c.Config.ExpectedLogRetention = expectedItems()
	for _, tt := range []struct {
		name string
		ev   secEv
		want Severity
	}{
		{"全部合う", retEv("1", expDeploy, expStaging, 30), Low},
		{"下限より長い", retEv("1", expDeploy, expStaging, 60), Low},
		{"glob に合わない群", retEv("1", expDeploy, expProd, 30), High},
		{"glob の途中からは合わない", retEv("1", expDeploy, "/x"+expStaging, 30), High},
		{"別の主体", retEv("1", expOther, expStaging, 30), High},
		{"主体の名前の続き", retEv("1", expDeploy+"-2", expStaging, 30), High},
		{"書いた下限より短い", retEv("1", expDeploy, expStaging, 29), High},
	} {
		t.Run(tt.name, func(t *testing.T) {
			group := tt.ev.data["log_group"].(string)
			o, ok := evalDefense(t, c, nil, tt.ev)[retKey(tt.ev.principal, group)]
			if !ok || o.Severity != tt.want {
				t.Fatalf("got %+v, want %s (消さない)", o, tt.want)
			}
			_, marked := o.Data["expected_retention"]
			_, item := o.Data["expected_log_retention"]
			if marked != (tt.want == Low) || item != (tt.want == Low) {
				t.Fatalf("印: %+v", o.Data)
			}
			if tt.want == Low {
				want := map[string]any{"log_group": "/example-app/staging/*", "principal": expDeploy, "min_days": 30}
				if o.Data["expected_retention"] != true || !reflect.DeepEqual(o.Data["expected_log_retention"], want) || !strings.Contains(o.Summary, "想定済み") {
					t.Fatalf("当たった項目: %+v", o)
				}
			}
		})
	}
	// 主体は arn_pattern と同じ glob でも書ける
	c.Config.ExpectedLogRetention[0].Principal = "arn:aws:iam::123456789012:role/example-dep*"
	if o := evalDefense(t, c, nil, retEv("1", expDeploy, expStaging, 30))[retKey(expDeploy, expStaging)]; o.Severity != Low {
		t.Fatalf("pattern: %+v", o)
	}
}

// 同じ群・同じ主体でも、PutRetentionPolicy のほかの操作は下げない。
func TestDefenseEvasionExpectedOtherOperations(t *testing.T) {
	evs := []secEv{
		{id: "1", source: srcLogs, name: "DeleteLogGroup", principal: expDeploy, data: map[string]any{"log_group": expStaging, "retention_days": 30}},
		{id: "2", source: srcLogs, name: "DeleteSubscriptionFilter", principal: expDeploy, data: map[string]any{"log_group": expStaging}},
		{id: "3", source: srcCloudTrail, name: "StopLogging", principal: expDeploy, data: map[string]any{"name": "main"}},
		{id: "4", source: srcGuardDuty, name: "DeleteDetector", principal: expDeploy, data: map[string]any{"detector_id": "d1"}},
	}
	base := defenseConfig()
	with := base
	with.Config.ExpectedLogRetention = expectedItems()
	want, got := evalDefense(t, base, nil, evs...), evalDefense(t, with, nil, evs...)
	if len(got) != len(evs) || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	if o := got["logs:DeleteLogGroup|"+expDeploy+"|"+expStaging]; o.Severity != High {
		t.Fatalf("DeleteLogGroup: %+v", o)
	}
}

// arata の監査対象のロググループは、一覧に当たっても critical のまま。
func TestDefenseEvasionExpectedAuditLogGroup(t *testing.T) {
	c := defenseConfig()
	c.AuditLogGroups = []string{expStaging}
	c.Config.ExpectedLogRetention = expectedItems()
	o := evalDefense(t, c, nil, retEv("1", expDeploy, expStaging, 30))[retKey(expDeploy, expStaging)]
	if _, ok := o.Data["expected_retention"]; ok || o.Severity != Critical || o.Data["audit_log_group"] != true {
		t.Fatalf("got %+v", o)
	}
}

// deploy タグの 1 段下げと重なっても low のまま (info にしない)。当たらない物は今までどおり 1 段だけ下がる。
func TestDefenseEvasionExpectedWithDeployTag(t *testing.T) {
	al, err := allowlist.Parse([]byte("principals:\n  - arn: " + expDeploy + "\n    tags: [deploy]\n"))
	if err != nil {
		t.Fatal(err)
	}
	c := defenseConfig()
	c.Config.ExpectedLogRetention = expectedItems()
	got := evalDefense(t, c, al, retEv("1", expDeploy, expStaging, 30), retEv("2", expDeploy, expProd, 30))
	if o := got[retKey(expDeploy, expStaging)]; o.Severity != Low || o.Data["known_deploy_principal"] != true {
		t.Fatalf("got %+v", o)
	}
	if o := got[retKey(expDeploy, expProd)]; o.Severity != Medium {
		t.Fatalf("got %+v", o)
	}
	// 重い 1 件に置き換わっても、主体の印は残る
	o := evalDefense(t, c, al, retEv("1", expDeploy, expStaging, 1), retEv("2", expDeploy, expStaging, 30))[retKey(expDeploy, expStaging)]
	if o.Severity != Medium || o.Data["known_deploy_principal"] != true || o.Data["retention_days"] != 1 {
		t.Fatalf("got %+v", o)
	}
}

// 同じ key に想定済みの 30 日と想定外の 1 日があれば、順番によらず、最も重い 1 件の重大度・理由・data にする。
func TestDefenseEvasionWorstInKey(t *testing.T) {
	c := defenseConfig()
	c.Config.ExpectedLogRetention = expectedItems()
	key := retKey(expDeploy, expStaging)
	alone := evalDefense(t, c, nil, retEv("1", expDeploy, expStaging, 1))[key]
	for name, evs := range map[string][]secEv{
		"30 日の後で 1 日": {retEv("1", expDeploy, expStaging, 1), retEv("2", expDeploy, expStaging, 30)},
		"1 日の後で 30 日": {retEv("1", expDeploy, expStaging, 30), retEv("2", expDeploy, expStaging, 1)},
		"30 日の間に 1 日": {retEv("1", expDeploy, expStaging, 30), retEv("2", expDeploy, expStaging, 1), retEv("3", expDeploy, expStaging, 60)},
	} {
		t.Run(name, func(t *testing.T) {
			o := evalDefense(t, c, nil, evs...)[key]
			_, marked := o.Data["expected_retention"]
			_, item := o.Data["expected_log_retention"]
			if o.Severity != High || o.Data["retention_days"] != 1 || o.Data["reason"] != alone.Data["reason"] || marked || item {
				t.Fatalf("got %+v", o)
			}
			if o.Fingerprint != alone.Fingerprint || strings.Contains(o.Summary, "想定済み") || o.Data["count"] != len(evs) {
				t.Fatalf("got %+v", o)
			}
		})
	}
}

// 前に low で出た finding が後で high になったら、変化 (changed) として出る。ack した後でも出る。
func TestDefenseEvasionExpectedThenHeavier(t *testing.T) {
	c := defenseConfig()
	c.Config.ExpectedLogRetention = expectedItems()
	key := retKey(expDeploy, expStaging)
	light := evalDefense(t, c, nil, retEv("2", expDeploy, expStaging, 30))[key]
	heavy := evalDefense(t, c, nil, retEv("1", expDeploy, expStaging, 1), retEv("2", expDeploy, expStaging, 30))[key]
	if light.Severity != Low || heavy.Severity != High || light.Fingerprint == heavy.Fingerprint {
		t.Fatalf("light %+v\nheavy %+v", light, heavy)
	}
	for _, acked := range []bool{false, true} {
		st := newStore(t)
		ctx := context.Background()
		n := 0
		p := DiffParams{Check: "defense_evasion", Mode: ModeEvent, Now: now, NewID: func() string { n++; return fmt.Sprintf("f%d", n) }}
		p.Window.From, p.Window.To = now.Add(-24*time.Hour), now
		rs, err := Diff(ctx, st, p, []Observation{light})
		if err != nil || len(rs) != 1 || rs[0].Class != ClassNew {
			t.Fatalf("%+v %v", rs, err)
		}
		f := rs[0].Finding
		f.ReportedAt = now
		if acked {
			f.Status, f.SuppressedSeverity = "acked", f.Severity
		}
		if err := st.UpsertFinding(ctx, f); err != nil {
			t.Fatal(err)
		}
		p.Now = now.Add(time.Hour)
		rs, err = Diff(ctx, st, p, []Observation{heavy})
		if err != nil || len(rs) != 1 || rs[0].Class != ClassChanged || rs[0].Finding.Severity != string(High) || rs[0].Finding.Data["retention_days"] != 1 {
			t.Fatalf("acked=%v: %+v %v", acked, rs, err)
		}
	}
}

// 設定の一覧とログ由来の値 (群・主体・日数) の照合の規則 (ファズ):
//   - 一覧が空なら、決まった規則 (下限より短ければ high、監査対象なら critical) のまま。印も付かない
//   - 監査対象の群は必ず critical
//   - low になるのは、群・主体・日数が全部合うときだけ。ほかの操作は一覧で変わらない
//   - key の重大度は中の最も重い物で、順番によらない。日数はその重大度の 1 件の物
func FuzzExpectedLogRetention(f *testing.F) {
	f.Add("/example-app/staging/*", expDeploy, 30, expStaging, expDeploy, 30, 1, false)
	f.Add("/example-app/staging/*", expDeploy, 30, expProd, expDeploy, 30, 60, false)
	f.Add("/example-app/staging/*", "arn:aws:iam::123456789012:role/example-*", 7, expStaging, expOther, 7, 6, true)
	f.Add("*", "*", 0, "", "", -1, 0, false)
	f.Add("\xff*", "a?", 1, "\xff", "ab", 89, 90, true)
	f.Fuzz(func(t *testing.T, glob, pattern string, minDays int, group, principal string, d1, d2 int, isAudit bool) {
		base := defenseConfig()
		with := base
		with.Config.ExpectedLogRetention = []config.ExpectedLogRetention{{LogGroup: glob, Principal: pattern, MinDays: minDays}}
		empty := base
		empty.Config.ExpectedLogRetention = []config.ExpectedLogRetention{}
		audit := map[string]bool{group: isAudit}
		ev := func(days int) record.TrailEvent {
			return record.TrailEvent{EventSource: srcLogs, Name: "PutRetentionPolicy", PrincipalARN: principal, Data: map[string]any{"log_group": group, "retention_days": days}}
		}
		judge := func(c DefenseEvasion, name string, days int) judgement {
			e := ev(days)
			e.Name = name
			return c.judge(API{Source: srcLogs, Name: name}, e, audit, nil)
		}
		groupOK, gerr := allowlist.MatchPattern(glob, group)
		principalOK, perr := allowlist.MatchPattern(pattern, principal)
		for _, days := range []int{d1, d2} {
			plain := judge(base, "PutRetentionPolicy", days)
			want := High
			if isAudit {
				want = Critical
			}
			if days >= base.Config.MinLogRetentionDays {
				want = ""
			}
			if _, ok := plain.data["expected_retention"]; ok || plain.sev != want || !reflect.DeepEqual(plain, judge(empty, "PutRetentionPolicy", days)) {
				t.Fatalf("一覧が空: %+v, want %q", plain, want)
			}
			got := judge(with, "PutRetentionPolicy", days)
			hit := want == High && gerr == nil && perr == nil && groupOK && principalOK && days >= minDays
			if hit != (got.sev == Low) || !hit && !reflect.DeepEqual(got, plain) {
				t.Fatalf("hit=%v: %+v (一覧なし %+v)", hit, got, plain)
			}
			for _, name := range []string{"DeleteLogGroup", "DeleteSubscriptionFilter", "DeleteLogStream"} {
				if !reflect.DeepEqual(judge(with, name, days), judge(base, name, days)) {
					t.Fatalf("%s が一覧で変わった", name)
				}
			}
		}
		j1, j2 := judge(with, "PutRetentionPolicy", d1), judge(with, "PutRetentionPolicy", d2)
		if j1.sev == "" || j2.sev == "" {
			return
		}
		for _, l := range [][]judgement{{j1, j2}, {j2, j1}, {j1, j2, j1}} {
			var k worstJudgement
			for _, j := range l {
				k.add(j)
			}
			if k.sev != MaxSeverity([]Severity{j1.sev, j2.sev}) {
				t.Fatalf("最も重い物でない: %q (%q, %q)", k.sev, j1.sev, j2.sev)
			}
			last := l[0]
			for _, j := range l {
				if j.sev == k.sev {
					last = j
				}
			}
			_, marked := k.data["expected_retention"]
			if k.data["retention_days"] != last.data["retention_days"] || k.reason != last.reason || marked != (k.sev == Low) {
				t.Fatalf("data がその 1 件の物でない: %+v, want %+v", k, last)
			}
		}
	})
}
