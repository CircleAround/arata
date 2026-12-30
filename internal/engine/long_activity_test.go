package engine

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
)

// long_activity (ADR 0152): クエリ A が今も数えている通った書き込みから時の値を作り、休みなく続く書き込みを知らせる (収集 → 時の値 → 判定)。
// クエリの本数も A の文も、このチェックを書かないときと同じ。値はすべて架空。実 AWS には接続しない。

const longActivityChecks = `  long_activity:
    sources: [web]
`

func longActivityHarness(t *testing.T, checks string) *harness {
	t.Helper()
	profiles := strings.ReplaceAll(activityProfiles, "user_inactive_access]", "user_inactive_access, long_activity]")
	profiles = strings.Replace(profiles, "    ignore_states: [unconfirmed]\n", "    ignore_states: [unconfirmed]\n    after_reset: { outbound: [messages] }\n", 1)
	profiles = withEndpoints(profiles, "  messages: [{ methods: [POST], paths: [/messages] }]\n")
	h := newHarnessWith(t, activitySource, profiles+checks)
	h.logs.On("as lines_total", userRows(userRow("1000", "rl_kind_2", "1", "user_kind", "user", "rl_users", "2", "rl_user_lines", "1", "rl_kind_user", "1000")))
	var rows []map[string]string
	row := func(hour int, ip, id, n, writes string) {
		rows = append(rows, cwlogstest.Rows("t", fmt.Sprintf("2026-10-21 %02d:00:00.000", hour), "ip", ip, "a_n", n, "a_n_ok", n, "a_n_w", writes, "user_kind", "user", "user_id", id))
	}
	for h := 0; h < 6; h++ {
		row(h, "10.0.0.7", "2001", "30", "12") // 2001: 2 つの送り元を足して 24 回が 6 時間
		row(h, "10.0.0.8", "2001", "30", "12")
		row(h, "10.0.0.9", "2002", "500", "19") // 2002: 要求は多いが、通った書き込みは線に届かない
		if h < 5 {
			row(h, "10.0.0.9", "2003", "90", "90") // 2003: 5 時間で止まる
		}
	}
	h.logs.On("as a_n,", cwlogstest.Response{Rows: rows})
	return h
}

func TestLongActivityEndToEnd(t *testing.T) {
	run := func(checks string) (map[string]string, []string, *RunResult) {
		h := longActivityHarness(t, checks)
		r, err := h.open(t).Run(context.Background(), "sdaily")
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, f := range r.Report.Findings.New {
			if f.Check == "long_activity" {
				got[f.Key] = f.Severity
				if s := fmt.Sprint(f.Summary, f.Data); strings.Contains(s, "10.0.0.") {
					t.Fatalf("送り元が出た: %s", s)
				}
			}
		}
		return got, h.logs.Queries(), r
	}
	without, before, r := run("")
	skipped := false
	for _, s := range r.Report.Coverage.ChecksSkipped {
		skipped = skipped || s.Check == "long_activity" && strings.Contains(s.Reason, "sources is empty")
	}
	if len(without) != 0 || !skipped {
		t.Fatalf("設定に無いのに出た・skip の理由が無い: %v %+v", without, r.Report.Coverage.ChecksSkipped)
	}
	got, after, r := run(longActivityChecks)
	if fmt.Sprint(got) != "map[web|user:2001|2026-10-21T00:high]" {
		t.Fatalf("%v\n%+v", got, r.Report.Coverage)
	}
	// クエリの本数も文も、書かないときと同じ
	if strings.Join(after, "\n---\n") != strings.Join(before, "\n---\n") {
		t.Fatalf("クエリが変わった: %d → %d", len(before), len(after))
	}
}
