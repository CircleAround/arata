package engine

import (
	"strings"
	"testing"

	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/report"
)

// 凍結の行の coverage (ADR 0106 の 2 節)。値はすべて架空。
func TestSuspensionCoverage(t *testing.T) {
	two := int64(2)
	rs := &collect.RequestStats{Suspensions: &collect.SuspensionStats{Total: 4, Events: map[string]int64{"lock|admin": 3, "release|admin": 1}, Unknown: 1, Invalid: 2, LockWithoutSuspension: &two}}
	rc := requestCoverage(rs)
	sp := rc.Suspensions
	if sp == nil || sp.Events != 4 || sp.ByAction["lock|admin"] != 3 || sp.Unknown != 1 || sp.Invalid != 2 || sp.LockWithoutSuspension == nil || *sp.LockWithoutSuspension != 2 {
		t.Fatalf("%+v", sp)
	}
	if got := sp.Summary(); !strings.Contains(got, "凍結 (suspension): 4") || !strings.Contains(got, "lock|admin=3") || !strings.Contains(got, "罠の lock に凍結の行が無い 2") {
		t.Fatalf("summary: %s", got)
	}
	// 日ごとの結果を合わせる (init)
	sum := addRequestCoverage(rc, requestCoverage(rs))
	if s := sum.Suspensions; s.Events != 8 || s.ByAction["lock|admin"] != 6 || s.Invalid != 4 || *s.LockWithoutSuspension != 4 || *rc.Suspensions.LockWithoutSuspension != 2 {
		t.Fatalf("合わせた %+v (元 %+v)", s, rc.Suspensions)
	}
	// 罠の行を読まないソースは lock_without_suspension を持たない (分からないものを 0 件にしない)
	rs.Suspensions.LockWithoutSuspension = nil
	if s := requestCoverage(rs).Suspensions; s.LockWithoutSuspension != nil || strings.Contains(s.Summary(), "罠の lock") {
		t.Fatalf("%+v", s)
	}
	var _ *report.SuspensionCoverage = sp
}

func suspensionSource() string {
	return requestUserSource("app_line") + `      trap:
        regex: ' -- : \[[A-Za-z0-9_@-]{1,255}\] trap result=(?P<trap_result>[a-z_]{1,32}) name=(?P<trap_name>[a-z0-9_-]{1,64}) kind=(?P<trap_kind>[a-z_]{1,32}) id=(?P<trap_id>[A-Za-z0-9_-]{1,64})(?: reason=(?P<trap_reason>[a-z_]{1,64}))?$'
      suspension:
        regex: ' -- : \[[A-Za-z0-9_@-]{1,255}\] suspension action=(?P<susp_action>[a-z_]{1,32}) id=(?P<susp_id>[A-Za-z0-9_-]{1,64}) by=(?P<susp_by_kind>[a-z_]{1,32}):(?P<susp_by_id>[A-Za-z0-9_-]{1,64})$'
`
}

func suspensionDoctorRow(t *testing.T, rows ...map[string]string) DoctorRow {
	t.Helper()
	h := newHarnessWith(t, suspensionSource(), "")
	h.logs.LogGroups = []string{"prod-app"}
	h.logs.On("sort @timestamp desc", doctorSample(95, 5))
	h.logs.On("as lines_total", userRows(rows...))
	for _, r := range Doctor(t.Context(), h.cfg, h.deps, 24*time.Hour).Rows {
		if r.Source == "web" && r.Item == "requests" {
			return r
		}
	}
	t.Fatal("requests の行が無い")
	return DoctorRow{}
}

// doctor は凍結の行の数を出し、罠の lock に凍結の行が無い要求と、知らない値を warn にする (ADR 0106 の 2 節)。
func TestDoctorSuspension(t *testing.T) {
	base := []map[string]string{
		userRow("400", "user_kind", "user", "rl_users", "1", "rl_user_lines", "1", "rl_kind_user", "400", "rl_kind_user_loose", "400", "rl_kind_2", "1"),
		userRow("9", "auth_result", "success", "auth_via", "password", "rl_auth_lines", "1", "rl_kind_auth", "9", "rl_kind_auth_loose", "9"),
		// 罠の lock と、同じ要求の system の lock
		userRow("2", "trap_result", "lock", "trap_name", "fake_admin", "trap_kind", "path", "trap_reason", "-", "rl_traps", "1", "rl_trap_lines", "1", "rl_kind_trap", "2", "rl_kind_trap_loose", "2",
			"susp_action", "lock", "susp_by_kind", "system", "rl_susps", "1", "rl_susp_lines", "1", "rl_kind_susp", "2", "rl_kind_susp_loose", "2"),
		// 担当の凍結
		userRow("3", "susp_action", "lock", "susp_by_kind", "admin", "rl_susps", "1", "rl_susp_lines", "1", "rl_kind_susp", "3", "rl_kind_susp_loose", "3"),
	}
	row := suspensionDoctorRow(t, base...)
	if row.Status != DoctorOK || !strings.Contains(row.Detail, "suspension=5") ||
		!strings.Contains(row.Detail, "凍結 (suspension): 5 (lock|admin=3 lock|system=2)、知らない値 0、形に合わず捨てた 0、罠の lock に凍結の行が無い 0") {
		t.Fatalf("当たっている: %+v", row)
	}
	// 罠の lock に凍結の行が無い: アプリの凍結の失敗か、行の出し忘れ
	rows := append(append([]map[string]string{}, base...),
		userRow("4", "trap_result", "lock", "trap_name", "fake_admin", "trap_kind", "path", "trap_reason", "-", "rl_traps", "1", "rl_trap_lines", "1", "rl_kind_trap", "4", "rl_kind_trap_loose", "4"))
	row = suspensionDoctorRow(t, rows...)
	if row.Status != DoctorWarn || !strings.Contains(row.Detail, "罠の lock なのに、同じ要求に凍結の行 (suspension action=lock by=system:…) が無い要求が 4 件") {
		t.Fatalf("lock without suspension: %+v", row)
	}
	// 知らない action
	rows = append(append([]map[string]string{}, base...),
		userRow("1", "susp_action", "freeze", "susp_by_kind", "admin", "rl_susps", "1", "rl_susp_lines", "1", "rl_kind_susp", "1", "rl_kind_susp_loose", "1"))
	row = suspensionDoctorRow(t, rows...)
	if row.Status != DoctorWarn || !strings.Contains(row.Detail, "凍結の行の知らない action・操作者の種類 (other に寄せた) が 1 件") {
		t.Fatalf("知らない値: %+v", row)
	}
	// 形に合わない値
	rows = append(append([]map[string]string{}, base...), userRow("1", "rl_susp_lines", "1", "rl_kind_susp", "1", "rl_kind_susp_loose", "1"))
	row = suspensionDoctorRow(t, rows...)
	if row.Status != DoctorWarn || !strings.Contains(row.Detail, "suspension の行の、形に合わない値を捨てた") {
		t.Fatalf("形に合わない: %+v", row)
	}
}
