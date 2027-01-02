package engine

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/report"
)

// 正規の一括の作業の critical を high に下げる判定 (benign_writes。ADR 0186) の、収集 → 判定 → レポートの通し。値はすべて架空。実 AWS には接続しない。

func benignHarness(t *testing.T, rows []map[string]string) (*Engine, *harness) {
	t.Helper()
	src := strings.Replace(activitySource, "      signup:\n", `      auth:
        regex: ' -- : \[[A-Za-z0-9_@-]{1,255}\] auth result=(?P<auth_result>success|failure) kind=(?P<auth_kind>[a-z_]{1,32}) id=(?P<auth_id>[A-Za-z0-9_-]{1,64})(?: via=(?P<auth_via>[a-z_]{1,32}))?$'
      signup:
`, 1)
	profiles := strings.Replace(originProfiles, "high_orgs: 8", "high_orgs: 4\n    high_hosting: true\n    benign_writes: [schedule_create]", 1)
	h := newHarnessWith(t, src, withEndpoints(profiles, "  email_change: [{ methods: [PATCH], paths: [/account/email] }]\n  schedule_create: [{ methods: [POST], paths: [/schedules] }]\n")+`  write_repeat:
    sources: [web]
  user_inactive_access:
    sources: [web]
    states: [withdrawn]
    after_reset:
      email_change: [email_change]
`)
	h.logs.On("as lines_total", userRows(userRow("1000", "rl_kind_2", "1", "user_kind", "user", "rl_users", "1", "rl_user_lines", "1", "rl_kind_user", "1000")))
	h.logs.On("as a_n,", cwlogstest.Response{Rows: rows})
	writeRanges(t, h, originRangesBody())
	writeOrgs(t, h, "2026-10")
	e := h.open(t)
	// 20 日前に活動した利用者 (間が空いた。休眠 D ではない)
	if _, _, err := e.st.TouchUsers(t.Context(), "web", "2026-10-01", []string{"user:90"}, ""); err != nil {
		t.Fatal(err)
	}
	return e, h
}

// benignWrite は利用者 90 の、通った書き込みの行。
func benignWrite(at time.Time, ip, endpoint string) map[string]string {
	ms := fmt.Sprint(at.UnixMilli())
	kv := []string{"t", at.Truncate(time.Hour).Format("2006-01-02 15:04:05.000"), "a_t", ms, "a_t2", ms, "ip", ip, "a_n", "1", "a_n_pr", "1", "a_n_w", "1", "user_kind", "user", "user_id", "90"}
	if endpoint != "" {
		kv = append(kv, "a_wk", endpoint, "a_nd", "1")
	}
	return cwlogstest.Rows(kv...)
}

func TestRunMultiSourceBenignWrites(t *testing.T) {
	at := func(day, hh, mm int) time.Time { return time.Date(2026, 10, day, hh, mm, 0, 0, time.UTC) }
	const key = "user:90|2026-10-21"
	type step struct {
		now     time.Time
		profile string
		want    string
	}
	first := []step{{at(21, 4, 0), "hourly", "new high"}}
	for _, c := range []struct {
		name  string
		extra []map[string]string
		steps []step
	}{
		{"書いた口だけ", []map[string]string{benignWrite(at(21, 5, 10), "10.1.0.1", "POST /schedules")},
			append(first, step{at(21, 8, 0), "hourly", ""}, step{at(22, 1, 0), "sdaily", ""})},
		{"後からほかの口 (別の送り元)", []map[string]string{benignWrite(at(21, 6, 10), "10.7.0.9", "POST /messages")},
			append(first, step{at(21, 8, 0), "hourly", "changed critical"}, step{at(21, 9, 0), "hourly", ""}, step{at(22, 1, 0), "sdaily", ""})},
		{"後から口の読めない書き込み", []map[string]string{benignWrite(at(21, 6, 10), "10.1.0.1", "")},
			append(first, step{at(21, 8, 0), "hourly", "changed critical"}, step{at(21, 9, 0), "hourly", ""})},
		{"次の日の 24 時間の中", []map[string]string{benignWrite(at(22, 1, 10), "10.7.0.9", "POST /messages")},
			append(first, step{at(22, 1, 0), "sdaily", ""}, step{at(22, 3, 0), "hourly", "changed critical"}, step{at(22, 4, 0), "hourly", ""})},
		{"次の日の 24 時間の後", []map[string]string{benignWrite(at(22, 2, 10), "10.7.0.9", "POST /messages")},
			append(first, step{at(22, 1, 0), "sdaily", ""}, step{at(22, 4, 0), "hourly", ""}, step{at(22, 5, 0), "hourly", ""})},
		{"戻った時から届くまでの間", []map[string]string{benignWrite(at(21, 0, 30), "10.1.0.1", "POST /messages")},
			[]step{{at(21, 4, 0), "hourly", "new critical"}, {at(21, 5, 0), "hourly", ""}}},
	} {
		rows := append(originHits("90", 2, 0, 1, 2, 3), benignWrite(at(21, 2, 20), "10.0.0.1", "POST /schedules"))
		e, h := benignHarness(t, append(rows, c.extra...))
		for _, s := range c.steps {
			h.now = s.now
			r, err := e.Run(context.Background(), s.profile)
			if err != nil {
				t.Fatal(err)
			}
			got := ""
			for class, l := range map[string][]report.Finding{"new": r.Report.Findings.New, "changed": r.Report.Findings.Changed, "recurred": r.Report.Findings.Recurred} {
				for _, f := range l {
					if f.Check == "user_multi_source" {
						got += class + " " + string(f.Severity)
						if f.Key != key {
							t.Errorf("%s: 別の Key %s", c.name, f.Key)
						}
					}
				}
			}
			if got != s.want {
				t.Errorf("%s: %s %s: %q, want %q", c.name, s.now.Format("02 15:04"), s.profile, got, s.want)
			}
		}
	}
}

// 1 時間ごとに回しても、日次で 1 度だけ回しても、残る指摘の重大度・見出し・data が同じ。
func TestRunMultiSourceBenignInterval(t *testing.T) {
	at := func(hh, mm int) time.Time { return time.Date(2026, 10, 21, hh, mm, 0, 0, time.UTC) }
	for name, extra := range map[string][]map[string]string{
		"high":     {benignWrite(at(5, 10), "10.1.0.1", "POST /schedules")},
		"critical": {benignWrite(at(6, 10), "10.7.0.9", "POST /messages")},
	} {
		run := func(hourly bool) string {
			rows := append(originHits("90", 2, 0, 1, 2, 3), benignWrite(at(2, 20), "10.0.0.1", "POST /schedules"))
			e, h := benignHarness(t, append(rows, extra...))
			for hh := 3; hourly && hh <= 9; hh++ {
				h.now = at(hh, 0)
				if _, err := e.Run(context.Background(), "hourly"); err != nil {
					t.Fatal(err)
				}
			}
			h.now = at(9, 0)
			if _, err := e.Run(context.Background(), "sdaily"); err != nil {
				t.Fatal(err)
			}
			fs, err := e.st.Findings(t.Context(), "user_multi_source", nil)
			if err != nil || len(fs) != 1 {
				t.Fatal(fs, err)
			}
			return fmt.Sprint(fs[0].Severity, fs[0].Summary, fs[0].Data)
		}
		if a, b := run(true), run(false); a != b || !strings.HasPrefix(a, name) {
			t.Errorf("%s:\n%s\n%s", name, a, b)
		}
	}
}
