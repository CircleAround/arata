package notify

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/report/schema"
)

func idleReport(from, to string) *schema.Report {
	return &schema.Report{Profile: "weekly", Name: "acme", Window: schema.Window{From: from, To: to}, Coverage: schema.Coverage{ChecksSkipped: []schema.SkippedCheck{
		{Check: "endpoint_abuse", Reason: "checks.endpoint_abuse.endpoints is empty", Cause: "idle"},
		{Check: "login_bruteforce", Reason: "no http_access source", Cause: "idle"},
		{Check: "guardduty_findings", Reason: "source gd failed", Cause: "failed"},
		{Check: "posture", Reason: "no posture_item source"}, // 古い版の報告 (cause が無い)
	}}}
}

// 決定 (ADR 0118 の 3 節): idle (設定のせいで何も見ない) は「スキップしたチェック」に出さない。窓が 6 日以上の報告 (weekly) にだけ、名前を 1 行で出す。
// failed・unavailable・not_collected と、cause の無い古い報告は今までどおり「スキップしたチェック」に出す。
func TestCoverageLinesIdle(t *testing.T) {
	daily := strings.Join(runCoverageLines(idleReport("2026-12-08T00:00:00Z", "2026-12-09T00:00:00Z"), Zone{}), "\n")
	if !strings.Contains(daily, "*スキップしたチェック*: guardduty_findings (source gd failed), posture (no posture_item source)") ||
		strings.Contains(daily, "endpoint_abuse") || strings.Contains(daily, "設定上動いていない") {
		t.Fatalf("daily:\n%s", daily)
	}
	weekly := strings.Join(runCoverageLines(idleReport("2026-12-02T00:00:00Z", "2026-12-09T00:00:00Z"), Zone{}), "\n")
	if !strings.Contains(weekly, "*設定上動いていないチェック* 2 個 (0 件は平常ではなく、何も見ていない。理由は `arata doctor`): endpoint_abuse, login_bruteforce") ||
		strings.Count(weekly, "endpoint_abuse") != 1 {
		t.Fatalf("weekly:\n%s", weekly)
	}
	// idle だけなら、daily には何も出さない
	r := idleReport("2026-12-08T00:00:00Z", "2026-12-09T00:00:00Z")
	r.Coverage.ChecksSkipped = r.Coverage.ChecksSkipped[:2]
	if got := runCoverageLines(r, Zone{}); len(got) != 0 {
		t.Fatalf("idle only (daily): %q", got)
	}
	// 窓が読めない報告は weekly とみなさない (規則で止める)
	r.Window = schema.Window{From: "bad", To: "2026-12-09T00:00:00Z"}
	if got := runCoverageLines(r, Zone{}); len(got) != 0 {
		t.Fatalf("bad window: %q", got)
	}
}

// 静かな weekly の通知 (on_quiet: short) にも、idle の 1 行を添える (静かな週ほど「見ていない」に気づきにくい)。静かの判定は変えない。
func TestQuietIdleLine(t *testing.T) {
	in := &Input{Kind: KindRun, Run: idleReport("2026-12-02T00:00:00Z", "2026-12-09T00:00:00Z")}
	in.Run.Coverage.ChecksSkipped = in.Run.Coverage.ChecksSkipped[:2]
	want := "*設定上動いていないチェック* 2 個"
	if got := QuietText(in, Decision{Route: RouteNormal, Quiet: true}, Rules{}, nil); !strings.Contains(got, want) {
		t.Fatalf("quiet text:\n%s", got)
	}
	m := QuietBlocks(in, Decision{Route: RouteNormal, Quiet: true}, Rules{}, nil)
	all, err := json.Marshal(m.Blocks)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(all), want) {
		t.Fatalf("quiet blocks: %+v", m.Blocks)
	}
	in.Run.Window = schema.Window{From: "2026-12-08T00:00:00Z", To: "2026-12-09T00:00:00Z"}
	if got := QuietText(in, Decision{Route: RouteNormal, Quiet: true}, Rules{}, nil); strings.Contains(got, want) {
		t.Fatalf("daily quiet text:\n%s", got)
	}
}

// idle の行は report.json の値 (窓・チェックの名前) から規則で作る。窓が 6 日以上と読めたときだけ出し、名前は Escape して 1 行に収める
// (名前に <!channel> や改行があっても、メンションや偽の行にしない)。
func FuzzIdleLine(f *testing.F) {
	f.Add("2026-12-02T00:00:00Z", "2026-12-09T00:00:00Z", "endpoint_abuse", "idle")
	f.Add("2026-12-08T00:00:00Z", "2026-12-09T00:00:00Z", "login_bruteforce", "idle")
	f.Add("2026-12-09T00:00:00Z", "2026-12-02T00:00:00Z", "x", "idle")
	f.Add("bad", "", "<!channel>\n*偽の行*", "idle")
	f.Add("2026-12-02T00:00:00+09:00", "2026-12-09T00:00:00Z", "a&b", "failed")
	f.Fuzz(func(t *testing.T, from, to, check, cause string) {
		r := &schema.Report{Window: schema.Window{From: from, To: to}, Coverage: schema.Coverage{ChecksSkipped: []schema.SkippedCheck{{Check: check, Cause: cause}}}}
		got := idleLine(r)
		if got == "" {
			return
		}
		fr, err1 := time.Parse(time.RFC3339, from)
		tt, err2 := time.Parse(time.RFC3339, to)
		if err1 != nil || err2 != nil || tt.Sub(fr) < idleWeeklyWindow || cause != "idle" {
			t.Fatalf("line for window %q..%q cause %q: %q", from, to, cause, got)
		}
		if strings.ContainsAny(got, "<>") {
			t.Fatalf("unescaped: %q", got)
		}
		if strings.ContainsAny(got, "\n\r") {
			t.Fatalf("multi-line: %q", got)
		}
	})
}
