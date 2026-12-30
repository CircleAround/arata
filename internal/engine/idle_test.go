package engine

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/checks"
)

// 設定の段で分かる idle (ADR 0118): 設定が空 (endpoint_abuse の endpoints) と、要る記録を出すソースが無い (http_access) を、
// プロファイルごとにまとめて名前の順に返す。動くチェック (CloudTrail だけで動くもの) は入れない。
func TestIdleChecks(t *testing.T) {
	h := newHarnessWith(t, "", loginEndpoint) // sign-in の口は書く (書かなければ、理由は口が無いことになる。ADR 0153)
	got := map[string]IdleCheck{}
	for _, ic := range IdleChecks(h.cfg, checks.NewRegistry()) {
		got[ic.Check] = ic
	}
	if ic := got["endpoint_abuse"]; !strings.Contains(ic.Reason, "checks.endpoint_abuse.endpoints is empty") || strings.Join(ic.Profiles, ",") != "daily" {
		t.Fatalf("endpoint_abuse: %+v", ic)
	}
	if ic := got["login_bruteforce"]; ic.Reason != "no http_access source" || strings.Join(ic.Profiles, ",") != "daily" {
		t.Fatalf("login_bruteforce: %+v", ic)
	}
	// waf_review は weekly で、保存済みの wafv2 の集計 (StoredNeeds) も要る
	if ic := got["waf_review"]; !strings.HasPrefix(ic.Reason, "no ") || strings.Join(ic.Profiles, ",") != "weekly" {
		t.Fatalf("waf_review: %+v", ic)
	}
	for _, n := range []string{"root_usage", "new_principal", "iam_changes"} {
		if _, ok := got[n]; ok {
			t.Fatalf("%s runs on CloudTrail and must not be idle", n)
		}
	}
	// 要る記録を出すソースを足せば idle でなくなる
	h2 := newHarnessWith(t, "  - id: app\n    kind: cloudwatch-logs\n    log_group: prod-nginx-access\n    format: nginx_access\n", loginEndpoint)
	for _, ic := range IdleChecks(h2.cfg, checks.NewRegistry()) {
		if ic.Check == "login_bruteforce" {
			t.Fatalf("login_bruteforce has a source: %+v", ic)
		}
	}
}

// run は idle のチェックを skip し、checks_skipped に cause: idle で出し、WARN を 1 行 (CHECK_IDLE、profile、checks) 出す (ADR 0118)。
func TestRunWarnsIdleChecks(t *testing.T) {
	h := newHarness(t)
	e := h.open(t)
	r, err := e.Run(context.Background(), "daily")
	if err != nil {
		t.Fatal(err)
	}
	causes := map[string]string{}
	for _, s := range r.Report.Coverage.ChecksSkipped {
		causes[s.Check] = s.Cause
	}
	if causes["endpoint_abuse"] != CauseIdle || causes["login_bruteforce"] != CauseIdle {
		t.Fatalf("checks_skipped: %+v", r.Report.Coverage.ChecksSkipped)
	}
	for _, n := range r.Report.Coverage.ChecksRun {
		if n == "endpoint_abuse" {
			t.Fatal("endpoint_abuse without endpoints must not run")
		}
	}
	var warns []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(h.stderr.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("stderr is not JSON lines: %q", line)
		}
		if m["code"] == CodeCheckIdle {
			warns = append(warns, m)
		}
	}
	if len(warns) != 1 || warns[0]["level"] != "WARN" || warns[0]["profile"] != "daily" {
		t.Fatalf("CHECK_IDLE: %v", warns)
	}
	names, _ := warns[0]["checks"].([]any)
	var ss []string
	for _, n := range names {
		ss = append(ss, n.(string))
	}
	if !strings.Contains(strings.Join(ss, ","), "endpoint_abuse") || !strings.Contains(strings.Join(ss, ","), "login_bruteforce") {
		t.Fatalf("checks: %v", ss)
	}
	for i := 1; i < len(ss); i++ {
		if ss[i-1] > ss[i] {
			t.Fatalf("checks must be sorted: %v", ss)
		}
	}
}
