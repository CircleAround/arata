package engine

import (
	"context"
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
