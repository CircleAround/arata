package engine

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
)

// user_watch (ADR 0144): クエリ A の部品の行から時の値を作り、国外と量で知らせる (収集 → 時の値 → 判定)。
// クエリの本数は、このチェックを書かないときと同じ。値はすべて架空。実 AWS には接続しない。

const watchChecks = `  user_watch:
    users:
      - { user: "admin:1001", max_requests: 100 }
      - { user: "admin:1002", max_requests: 100 }
    severity: medium
    countries: [JP]
    foreign_severity: high
`

func watchHarness(t *testing.T, checks string) *harness {
	t.Helper()
	h := newHarnessWith(t, activitySource, strings.ReplaceAll(activityProfiles, "user_inactive_access]", "user_inactive_access, user_watch]")+checks)
	h.logs.On("as lines_total", userRows(userRow("1000", "rl_kind_2", "1", "user_kind", "admin", "rl_users", "2", "rl_user_lines", "1", "rl_kind_user", "1000")))
	row := func(at, ip, id, n string) map[string]string {
		return cwlogstest.Rows("t", at, "ip", ip, "a_n", n, "a_n_ok", n, "user_kind", "admin", "user_id", id)
	}
	h.logs.On("as a_n,", cwlogstest.Response{Rows: []map[string]string{
		row("2026-10-21 02:00:00.000", "10.0.0.7", "1001", "3"),
		row("2026-10-21 02:00:00.000", "10.5.0.7", "1001", "1"),    // US
		row("2026-10-21 03:00:00.000", "10.1.0.7", "1002", "101"),  // JP
		row("2026-10-21 03:00:00.000", "192.0.2.10", "1002", "1"),  // 表に無い
		row("2026-10-21 04:00:00.000", "10.5.0.9", "2001", "9000"), // 見張っていない
	}})
	return h
}

func watchFindings(r *RunResult) map[string]string {
	got := map[string]string{}
	for _, f := range r.Report.Findings.New {
		if f.Check == "user_watch" {
			got[f.Key] = f.Severity
		}
	}
	return got
}

func TestUserWatchEndToEnd(t *testing.T) {
	run := func(checks string, orgs bool) (map[string]string, int, *RunResult) {
		h := watchHarness(t, checks)
		if orgs {
			writeOrgs(t, h, "2026-10")
		}
		r, err := h.open(t).Run(context.Background(), "sdaily")
		if err != nil {
			t.Fatal(err)
		}
		return watchFindings(r), len(h.logs.Queries()), r
	}
	without, before, _ := run("", true)
	if len(without) != 0 {
		t.Fatalf("設定に無いのに出た: %v", without)
	}
	got, after, r := run(watchChecks, true)
	if fmt.Sprint(got) != "map[admin:1001|2026-10-21|foreign:high admin:1002|2026-10-21|requests:medium]" {
		t.Fatalf("%v\n%+v", got, r.Report.Coverage)
	}
	if after != before {
		t.Fatalf("クエリの本数が変わった: %d → %d", before, after)
	}
	notes := strings.Join(r.Report.Coverage.Notes, "\n")
	if !strings.Contains(notes, "user_watch: 国を引けない送り元 ") || strings.Contains(notes, "国外を判定できない") || len(r.Report.Coverage.IPOrgs) != 2 {
		t.Fatalf("%s\n%+v", notes, r.Report.Coverage.IPOrgs)
	}
	// 送り元の値を、finding にも注記にも出さない
	for _, f := range r.Report.Findings.New {
		if s := fmt.Sprint(f.Summary, f.Data); f.Check == "user_watch" && (strings.Contains(s, "10.5.0") || strings.Contains(s, "10.0.0")) {
			t.Fatalf("送り元が出た: %s", s)
		}
	}

	// 表が無ければ、国外は鳴らさず、判定できないことを注記する
	got, _, r = run(watchChecks, false)
	if fmt.Sprint(got) != "map[admin:1002|2026-10-21|requests:medium]" || !strings.Contains(strings.Join(r.Report.Coverage.Notes, "\n"), "ip_orgs) が無いので、国外を判定できない") {
		t.Fatalf("%v\n%+v", got, r.Report.Coverage.Notes)
	}
}

// doctor と config check: user_watch を書いたのに国の表が無ければ warn。表だけを使うときは、期限でなく古さを知らせる。
func TestDoctorUserWatchOrgs(t *testing.T) {
	rows := func(h *harness) (out []string) {
		for _, r := range Doctor(context.Background(), h.cfg, h.deps, time.Hour).Rows {
			if r.Item == "ip_orgs" {
				out = append(out, r.Status+" "+r.Detail)
			}
		}
		return out
	}
	h := watchHarness(t, watchChecks)
	if s := UserWatchNoOrgs(h.cfg); !strings.Contains(s, "ip_orgs") {
		t.Fatalf("%q", s)
	}
	if got := rows(h); len(got) != 1 || !strings.HasPrefix(got[0], DoctorWarn+" user_watch") {
		t.Fatalf("%v", got)
	}
	for month, want := range map[string]string{"2026-10": DoctorOK + " DB-IP Lite 2026-10", "2026-08": DoctorWarn + " DB-IP Lite 2026-08 は 81 日", "2026-11": DoctorNG} {
		writeOrgs(t, h, month)
		if got := rows(h); len(got) != 1 || !strings.HasPrefix(got[0], want) || strings.Contains(got[0], "user_multi_source") {
			t.Errorf("%s: %v", month, got)
		}
	}
	if UserWatchNoOrgs(h.cfg) != "" || UserWatchNoOrgs(watchHarness(t, "").cfg) != "" {
		t.Fatal("要らない知らせ")
	}
	if !slices.Equal(h.cfg.UserWatchSources(), []string{"web"}) {
		t.Fatal(h.cfg.UserWatchSources())
	}
}
