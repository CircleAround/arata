package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/report"
)

// user_multi_source の、収集 → 判定 → レポートの通し (ADR 0099・0104)。値はすべて架空。実 AWS には接続しない。

const multiProfiles = `  hourly:
    window: 1h
    min_severity: high
    checks: [root_usage, user_multi_source]
  sdaily:
    window: 24h
    checks: [default-daily, user_multi_source]
checks:
  user_multi_source:
    sources: [web]
    relay_ranges: true
`

// multiHits は利用者 user が hour 時に ips から 1 回ずつ使った行。
func multiHits(user string, hour int, state string, ips ...string) []map[string]string {
	var out []map[string]string
	for i, ip := range ips {
		kv := []string{"t", fmt.Sprintf("2026-10-21 %02d:00:00.000", hour), "a_t", ms(hour, 5+i), "a_t2", ms(hour, 5+i),
			"ip", ip, "a_n", "2", "a_n_ok", "2", "user_kind", "user", "user_id", user}
		if state != "" {
			kv = append(kv, "user_state", state)
		}
		out = append(out, cwlogstest.Rows(kv...))
	}
	return out
}

func multiSeverity(rep *report.Report, key string) string {
	for _, l := range [][]report.Finding{rep.Findings.New, rep.Findings.Changed} {
		for _, f := range l {
			if f.Key == key {
				return string(f.Severity)
			}
		}
	}
	return ""
}

// 収集が日の値に残す窓は、チェックと同じ数え方 (source_ips を除き、中継の出口をまとめる) で選ぶ。
func TestRunMultiSourceCountsTheSameWay(t *testing.T) {
	sha := strings.Repeat("a", 64)
	ranges := "# arata ip_ranges 1\n" +
		"#source\taws\tsyncToken=1\t2026-10-01\tip-ranges.json\t" + sha + "\n" +
		"#source\ticloud_relay\tfetched=2026-10-01\t2026-10-01\tegress-ip-ranges.csv\t" + sha + "\n" +
		"aws\t\t198.51.100.0/24\nicloud_relay\tUS\t172.16.0.0/12\n"
	plain := []string{"10.1.0.1", "10.2.0.1", "10.3.0.1", "10.4.0.1", "10.5.0.1"}
	for _, c := range []struct {
		name, state, want string
		first, second     []string
	}{
		{"relay/critical", "withdrawn", "critical", []string{"10.1.0.1", "10.2.0.1", "172.16.0.1", "172.17.0.1"}, plain[:4]},
		{"relay/high", "", "high", []string{"10.1.0.1", "172.16.0.1", "172.17.0.1", "172.18.0.1", "172.19.0.1", "172.20.0.1"}, plain},
		{"source_ips/critical", "withdrawn", "critical", []string{"10.1.0.1", "10.2.0.1", "203.0.113.1", "203.0.113.2", "192.168.0.1"}, plain[:4]},
		{"source_ips/high", "", "high", []string{"10.1.0.1", "10.2.0.1", "10.3.0.1", "192.168.0.1", "203.0.113.1"}, plain},
	} {
		h := newHarnessWith(t, activitySource, multiProfiles)
		writeRanges(t, h, ranges)
		if err := os.WriteFile(h.cfg.Allowlist, []byte("source_ips:\n  - cidr: 203.0.113.0/24\n    note: VPN\n  - cidr: 192.168.0.0/16\n    note: office\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		h.logs.On("as lines_total", userRows(userRow("1000", "rl_kind_2", "1", "user_kind", "user", "rl_users", "1", "rl_user_lines", "1", "rl_kind_user", "1000")))
		h.logs.On("as a_n,", cwlogstest.Response{Rows: append(multiHits("90", 2, c.state, c.first...), multiHits("90", 5, c.state, c.second...)...)})
		r, err := h.open(t).Run(context.Background(), "sdaily")
		if err != nil {
			t.Fatal(err)
		}
		if got := multiSeverity(r.Report, "user:90|2026-10-21"); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// 作ったばかりの id (new_id) は、その日のどの窓で当たっても critical。
func TestRunMultiSourceNewIDInAnyWindow(t *testing.T) {
	h := newHarnessWith(t, activitySource, multiProfiles)
	h.logs.On("as lines_total", userRows(userRow("1000", "rl_kind_2", "1", "user_kind", "user", "rl_users", "1", "rl_user_lines", "1", "rl_kind_user", "1000")))
	signup := time.Date(2026, 10, 20, 4, 30, 0, 0, time.UTC)
	rows := []map[string]string{cwlogstest.Rows("t", "2026-10-20 04:00:00.000", "a_t", fmt.Sprint(signup.UnixMilli()), "ip", "10.1.0.1", "a_n", "1", "a_skind", "user", "a_sid", "90", "signup_via", "form")}
	rows = append(rows, multiHits("90", 2, "", "10.1.0.1", "10.2.0.1", "10.3.0.1", "10.4.0.1")...)
	rows = append(rows, multiHits("90", 6, "", "10.1.0.1", "10.2.0.1", "10.3.0.1", "10.4.0.1", "10.5.0.1", "10.6.0.1")...)
	h.logs.On("as a_n,", cwlogstest.Response{Rows: rows})
	r, err := h.open(t).Run(context.Background(), "sdaily")
	if err != nil {
		t.Fatal(err)
	}
	if got := multiSeverity(r.Report, "user:90|2026-10-21"); got != "critical" {
		t.Fatalf("%q", got)
	}
}

// 印が N だけの利用者 (ADR 0099 の追記 2026-12-23): 届いた時は high。同じ日の後の run でメールの変更が見えたら、
// 同じ Key のまま critical に上がり、変化 (changed) としてもう一度知らせる。3 回目の run では知らせない。
func TestRunMultiSourceNLaterChange(t *testing.T) {
	src := strings.Replace(activitySource, "      signup:\n", `      auth:
        regex: ' -- : \[[A-Za-z0-9_@-]{1,255}\] auth result=(?P<auth_result>success|failure) kind=(?P<auth_kind>[a-z_]{1,32}) id=(?P<auth_id>[A-Za-z0-9_-]{1,64})(?: via=(?P<auth_via>[a-z_]{1,32}))?$'
      signup:
`, 1)
	h := newHarnessWith(t, src, withEndpoints(multiProfiles, "  email_change: [{ methods: [PATCH], paths: [/account/email] }]\n")+`  user_inactive_access:
    sources: [web]
    states: [withdrawn]
    after_reset:
      email_change: [email_change]
`)
	h.logs.On("as lines_total", userRows(userRow("1000", "rl_kind_2", "1", "user_kind", "user", "rl_users", "1", "rl_user_lines", "1", "rl_kind_user", "1000")))
	rows := multiHits("90", 2, "", "10.1.0.1", "10.2.0.1", "10.3.0.1", "10.4.0.1", "10.5.0.1")
	rows = append(rows, cwlogstest.Rows("t", "2026-10-21 06:00:00.000", "a_t", ms(6, 10), "a_t2", ms(6, 10), "ip", "10.5.0.1", "a_n", "1", "a_n_pr", "1", "a_n_w", "1", "a_n_email_change", "1",
		"user_kind", "user", "user_id", "90"))
	h.logs.On("as a_n,", cwlogstest.Response{Rows: rows})
	e := h.open(t)
	// 20 日前に活動した利用者 (間が空いた。休眠 D ではない)
	if _, _, err := e.st.TouchUsers(t.Context(), "web", "2026-10-01", []string{"user:90"}, ""); err != nil {
		t.Fatal(err)
	}
	const key = "user:90|2026-10-21"
	for _, step := range []struct {
		hour                 int
		class, severity, cor string
	}{{4, "new", "high", "[]"}, {8, "changed", "critical", "[email_change]"}, {9, "", "", ""}} {
		h.now = time.Date(2026, 10, 21, step.hour, 0, 0, 0, time.UTC)
		r, err := e.Run(context.Background(), "hourly")
		if err != nil {
			t.Fatal(err)
		}
		class, f := "", report.Finding{}
		for c, l := range map[string][]report.Finding{"new": r.Report.Findings.New, "changed": r.Report.Findings.Changed, "recurred": r.Report.Findings.Recurred} {
			for _, x := range l {
				if x.Key == key {
					class, f = c, x
				}
			}
		}
		if class != step.class || string(f.Severity) != step.severity || step.class != "" && fmt.Sprint(f.Data["corroboration"]) != step.cor {
			t.Fatalf("%d 時: %q %+v, want %+v", step.hour, class, f, step)
		}
	}
}

// 印が N だけの利用者の、次の日の変更 (ADR 0099 の追記 2026-12-23、重なりを見る範囲): 窓の始まりから 24 時間の中の変更なら、
// 前の日の Key のまま critical に上がり、もう一度知らせる。次の日の Key は作らない。次の日に広い送り元の無い利用者 (1 つの IP から変更だけ) でも上がる。
// 24 時間を過ぎた変更では上がらない。
func TestRunMultiSourceNNextDayChange(t *testing.T) {
	src := strings.Replace(activitySource, "      signup:\n", `      auth:
        regex: ' -- : \[[A-Za-z0-9_@-]{1,255}\] auth result=(?P<auth_result>success|failure) kind=(?P<auth_kind>[a-z_]{1,32}) id=(?P<auth_id>[A-Za-z0-9_-]{1,64})(?: via=(?P<auth_via>[a-z_]{1,32}))?$'
      signup:
`, 1)
	h := newHarnessWith(t, src, withEndpoints(multiProfiles, "  email_change: [{ methods: [PATCH], paths: [/account/email] }]\n")+`  user_inactive_access:
    sources: [web]
    states: [withdrawn]
    after_reset:
      email_change: [email_change]
`)
	h.logs.On("as lines_total", userRows(userRow("1000", "rl_kind_2", "1", "user_kind", "user", "rl_users", "1", "rl_user_lines", "1", "rl_kind_user", "1000")))
	at := func(day, hh, mm int) time.Time { return time.Date(2026, 10, day, hh, mm, 0, 0, time.UTC) }
	change := func(user string, t time.Time) map[string]string {
		ms := fmt.Sprint(t.UnixMilli())
		return cwlogstest.Rows("t", t.Truncate(time.Hour).Format("2006-01-02 15:04:05.000"), "a_t", ms, "a_t2", ms, "ip", "10.9.0.1", "a_n", "1", "a_n_pr", "1", "a_n_w", "1",
			"a_n_email_change", "1", "user_kind", "user", "user_id", user)
	}
	var rows []map[string]string
	for _, u := range []string{"90", "91"} {
		rows = append(rows, multiHits(u, 23, "", "10.1.0.1", "10.2.0.1", "10.3.0.1", "10.4.0.1", "10.5.0.1")...)
	}
	rows = append(rows, change("90", at(22, 5, 0)), change("91", at(22, 23, 30))) // 90 は 24 時間の中、91 は外
	h.logs.On("as a_n,", cwlogstest.Response{Rows: rows})
	e := h.open(t)
	// 20 日前に活動した利用者 (間が空いた。休眠 D ではない)
	if _, _, err := e.st.TouchUsers(t.Context(), "web", "2026-10-01", []string{"user:90", "user:91"}, ""); err != nil {
		t.Fatal(err)
	}
	type got struct{ class, severity, cor string }
	// 23 時の窓は次の日の run が読むので、最初は日次で知らせる。その後は hourly
	for _, step := range []struct {
		now     time.Time
		profile string
		want    map[string]got
	}{
		{at(22, 1, 0), "sdaily", map[string]got{"user:90": {"new", "high", "[]"}, "user:91": {"new", "high", "[]"}}},
		{at(22, 2, 0), "hourly", map[string]got{}},
		{at(22, 7, 0), "hourly", map[string]got{"user:90": {"changed", "critical", "[email_change]"}}},
		{at(22, 8, 0), "hourly", map[string]got{}},
		{at(23, 0, 0), "hourly", map[string]got{}},
		{at(23, 1, 0), "sdaily", map[string]got{}},
	} {
		h.now = step.now
		r, err := e.Run(context.Background(), step.profile)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]got{}
		for c, l := range map[string][]report.Finding{"new": r.Report.Findings.New, "changed": r.Report.Findings.Changed, "recurred": r.Report.Findings.Recurred} {
			for _, f := range l {
				if f.Check != "user_multi_source" {
					continue
				}
				user, date, _ := strings.Cut(f.Key, "|")
				if date != "2026-10-21" {
					t.Fatalf("%s: 次の日の Key を作らない: %s", step.now, f.Key)
				}
				seen[user] = got{c, string(f.Severity), fmt.Sprint(f.Data["corroboration"])}
			}
		}
		if fmt.Sprint(seen) != fmt.Sprint(step.want) {
			t.Fatalf("%s: %v, want %v", step.now, seen, step.want)
		}
	}
}

// hourly はいつも前の日も評価する (ADR 0147)。前の日の 23 時台の窓は次の日の run が収集するが、
// どの順で run が来ても前の日の指摘は 1 回だけ知らせ、後の run (hourly・日次) では still_open になる。
func TestRunMultiSourcePrevDayLastHour(t *testing.T) {
	at := func(day, hh, mm int) time.Time { return time.Date(2026, 10, day, hh, mm, 0, 0, time.UTC) }
	type step struct {
		now     time.Time
		profile string
		fail    bool   // A を読むクエリが失敗する (ソースだけ失敗)
		want    string // 前の日の指摘の分類 (new・still_open。空は出ない)
	}
	const key = "user:90|2026-10-21"
	for _, c := range []struct {
		name  string
		steps []step
	}{
		{"0 時台の run が無く、次が 02 時台", []step{
			{at(21, 23, 0), "hourly", false, ""},
			{at(22, 2, 0), "hourly", false, "new"},
			{at(22, 3, 0), "hourly", false, "still_open"},
			{at(22, 4, 0), "sdaily", false, "still_open"},
		}},
		{"ソースだけ失敗した後の run", []step{
			{at(21, 23, 0), "hourly", false, ""},
			{at(22, 0, 0), "hourly", false, ""},
			{at(22, 1, 0), "hourly", true, ""},
			{at(22, 2, 0), "hourly", false, "new"}, // 窓 [01:00, 02:00) で 23 時台を読む
			{at(22, 3, 0), "hourly", false, "still_open"},
			{at(22, 4, 0), "sdaily", false, "still_open"},
		}},
		{"日次が先に 23 時台を読んだ後の hourly", []step{
			{at(21, 23, 0), "hourly", false, ""},
			{at(22, 0, 0), "hourly", false, ""},
			{at(22, 1, 0), "hourly", true, ""},
			{at(22, 1, 30), "sdaily", false, "new"},
			{at(22, 2, 0), "hourly", false, "still_open"},
			{at(22, 3, 0), "hourly", false, "still_open"},
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarnessWith(t, activitySource, multiProfiles+`  user_inactive_access:
    sources: [web]
    states: [withdrawn]
`)
			h.logs.On("as lines_total", userRows(userRow("1000", "rl_kind_2", "1", "user_kind", "user", "rl_users", "1", "rl_user_lines", "1", "rl_kind_user", "1000")))
			h.logs.On("as a_n,", cwlogstest.Response{Rows: multiHits("90", 23, "", "10.1.0.1", "10.2.0.1", "10.3.0.1", "10.4.0.1", "10.5.0.1")})
			e := h.open(t)
			if _, _, err := e.st.TouchUsers(t.Context(), "web", "2026-10-01", []string{"user:90"}, ""); err != nil {
				t.Fatal(err)
			}
			for _, s := range c.steps {
				h.now = s.now
				h.logs.StartErr = nil
				if s.fail {
					h.logs.StartErr = errors.New("simulated failure")
				}
				r, err := e.Run(context.Background(), s.profile)
				if err != nil {
					t.Fatal(err)
				}
				got := ""
				// 開いたままの指摘は still_open (窓の前に知らせたもの) か already_reported (同じ窓の中で先に知らせたもの) に入る。どちらも知らせない
				for class, l := range map[string][]report.Finding{"new": r.Report.Findings.New, "changed": r.Report.Findings.Changed, "recurred": r.Report.Findings.Recurred,
					"still_open": append(r.Report.Findings.StillOpen, r.Report.AlreadyReported...)} {
					for _, f := range l {
						if f.Key == key {
							got = class
						}
					}
				}
				if got != s.want {
					t.Fatalf("%s %s: %q, want %q", s.now.Format("15:04"), s.profile, got, s.want)
				}
			}
		})
	}
}
