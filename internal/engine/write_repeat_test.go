package engine

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
)

// write_repeat (ADR 0151): クエリ A の行に足した口の軸と列から時の値を作り、口のくり返しを知らせる (収集 → 時の値 → 判定)。
// クエリの本数は、このチェックを書かないときと同じ。書かなければ A の文も変わらない。値はすべて架空。実 AWS には接続しない。

const writeRepeatChecks = `  write_repeat:
    sources: [web]
    endpoints:
      - { use: sync, exclude: true }
`

// writeRepeatEndpoints は、writeRepeatChecks が引く口の定義。
const writeRepeatEndpoints = `  sync: [{ paths: ["/api/v1/sync/**"] }]
`

func writeRepeatHarness(t *testing.T, checks string) *harness {
	t.Helper()
	profiles := strings.ReplaceAll(activityProfiles, "user_inactive_access]", "user_inactive_access, write_repeat]")
	if strings.Contains(checks, "use: sync") {
		profiles = withEndpoints(profiles, writeRepeatEndpoints) // 使われない口は誤りなので、引く設定のときだけ定義する
	}
	h := newHarnessWith(t, activitySource, profiles+checks)
	h.logs.On("as lines_total", userRows(userRow("1000", "rl_kind_2", "1", "user_kind", "user", "rl_users", "2", "rl_user_lines", "1", "rl_kind_user", "1000")))
	row := func(ip, id, n, key, paths, s4 string) map[string]string {
		r := cwlogstest.Rows("t", "2026-10-21 02:00:00.000", "ip", ip, "a_n", n, "a_n_ok", n, "user_kind", "user", "user_id", id)
		if key != "" {
			r["a_wk"], r["a_nd"], r["a_n4"] = key, paths, s4
		}
		return r
	}
	h.logs.On("as a_n,", cwlogstest.Response{Rows: []map[string]string{
		row("10.0.0.7", "2001", "200", "POST /orders//pay", "1", "190"),       // 1 つの対象に 200 回
		row("10.0.0.8", "2001", "150", "POST /orders//pay", "1", "150"),       // 別の送り元から同じ口に 150 回 (合わせて 350)
		row("10.0.0.7", "2001", "40", "", "", ""),                             // 口の無い行 (GET など)
		row("10.0.0.9", "2002", "320", "DELETE /lessons//seats/", "310", "0"), // 別々の対象に 1 回ずつ (一括の取り消しの形)
		row("10.0.0.9", "2003", "900", "POST /api/v/sync/items", "1", "0"),    // 除外した口
		row("10.0.0.9", "2004", "99", "POST /orders//pay", "1", "0"),          // 線に届かない
		row("10.0.0.9", "2005", "500", "GET /orders//pay", "1", "0"),          // 書き込みでないメソッドの口は読まない
	}})
	return h
}

func TestWriteRepeatEndToEnd(t *testing.T) {
	run := func(checks string) (map[string]string, []string, *RunResult) {
		h := writeRepeatHarness(t, checks)
		r, err := h.open(t).Run(context.Background(), "sdaily")
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, f := range r.Report.Findings.New {
			if f.Check == "write_repeat" {
				got[f.Key] = f.Severity
				if s := fmt.Sprint(f.Summary, f.Data); strings.Contains(s, "10.0.0.") {
					t.Fatalf("送り元が出た: %s", s)
				}
			}
		}
		return got, h.logs.Queries(), r
	}
	without, before, r := run("")
	if len(without) != 0 || strings.Contains(strings.Join(before, "\n"), "a_wk") {
		t.Fatalf("設定に無いのに出た・A の文が変わった: %v", without)
	}
	skipped := false
	for _, s := range r.Report.Coverage.ChecksSkipped {
		skipped = skipped || s.Check == "write_repeat" && strings.Contains(s.Reason, "sources is empty")
	}
	if !skipped {
		t.Fatalf("sources が空なのに skip の理由が出ていない: %+v", r.Report.Coverage.ChecksSkipped)
	}
	got, after, r := run(writeRepeatChecks)
	// 平常帯はまだ無い (初日): one_subject は件数の線だけで判定する。散った形は low
	want := "map[one_subject|web|user:2001|2026-10-21|POST /orders/:id/pay:high one_subject|web|user:2002|2026-10-21|DELETE /lessons/:id/seats/:id:low]"
	if fmt.Sprint(got) != want {
		t.Fatalf("%v\n%+v", got, r.Report.Coverage)
	}
	if len(after) != len(before) {
		t.Fatalf("クエリの本数が変わった: %d → %d", len(before), len(after))
	}
	n := 0
	for _, q := range after {
		if strings.Contains(q, "a_wk") {
			n++
		}
	}
	if n == 0 {
		t.Fatal("A の文に口の軸が無い")
	}
	if notes := strings.Join(r.Report.Coverage.Notes, "\n"); !strings.Contains(notes, "write_repeat: 2026-10-21 の web は平常帯の蓄積待ち") {
		t.Fatalf("蓄積待ちの注記が無い: %s", notes)
	}
}
