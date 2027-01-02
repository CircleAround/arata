package engine

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/checks"
)

// 試しの検査 (profiles.<名前>.trial。ADR 0168)。判定はするが、記録も報告もせず、報告の deferred_items に数えるだけ。
const hourlyTrial = `  hourly:
    window: 1h
    checks: [root_usage, ecs_exec]
    trial: [ecs_exec]
`

func TestTrialCheckIsCountedNotRecorded(t *testing.T) {
	ctx := context.Background()
	h := newHarnessWith(t, "", hourlyTrial)
	e := h.open(t)
	h.fake.Add(
		execEvent("known", h.now.Add(-30*time.Minute), execKnown, "app"),
		execEvent("unknown", h.now.Add(-20*time.Minute), execUnknown, "app"),
	)
	res, err := e.Run(ctx, "hourly")
	if err != nil {
		t.Fatal(err)
	}
	rep := res.Report
	if got := severities(rep.Findings.New); got != "" {
		t.Fatalf("試しの検査が指摘を出した: %s", got)
	}
	if fs := findingsOf(t, e, "ecs_exec"); len(fs) != 0 {
		t.Fatalf("試しの検査がストアに書いた: %+v", fs)
	}
	// 下限より下ではないので、次の run で出る数 (deferred) には入れない
	if rep.Summary.Trial != 2 || rep.Summary.Deferred != 0 || rep.Summary.MaxSeverity != "" {
		t.Fatalf("summary: trial %d, deferred %d, max %q", rep.Summary.Trial, rep.Summary.Deferred, rep.Summary.MaxSeverity)
	}
	if got := strings.Join(rep.TrialChecks, ","); got != "ecs_exec" {
		t.Fatalf("trial_checks: %q", got)
	}
	if d := rep.DeferredItems; len(d) != 2 || !d[0].Trial || d[0].Severity != "high" || !d[1].Trial || d[1].Severity != "medium" {
		t.Fatalf("deferred_items: %+v", d)
	}
	if b, err := json.Marshal(rep.DeferredItems[0]); err != nil || strings.Contains(string(b), "marks") || strings.Contains(string(b), "alone") || strings.Contains(string(b), "values") {
		t.Fatalf("印を持たない検査の行に項目が増えた: %s (%v)", b, err)
	}
	if md := rep.Markdown(); !strings.Contains(md, "試しの検査") || !strings.Contains(md, "`ecs_exec`") || strings.Contains(md, rep.DeferredItems[0].Key) {
		t.Fatalf("report.md に、試しの検査の名前と数だけを出す:\n%s", md)
	}
	// 走った検査としては数える (見ていないのではない)
	if !strings.Contains(strings.Join(rep.Coverage.ChecksRun, ","), "ecs_exec") {
		t.Fatalf("checks_run: %v", rep.Coverage.ChecksRun)
	}

	// 一覧から外せば、次の run から指摘になる (同じ窓の観測が残っていれば、それも出る)
	p := h.cfg.Profiles["hourly"]
	p.Trial = nil
	h.cfg.Profiles["hourly"] = p // engine も同じ設定を見ている
	h.now = h.now.Add(10 * time.Minute)
	h.fake.Add(execEvent("later", h.now.Add(-time.Minute), execUnknown, "web"))
	if res, err = e.Run(ctx, "hourly"); err != nil {
		t.Fatal(err)
	}
	if got := severities(res.Report.Findings.New); !strings.Contains(got, "ecs_exec:high") {
		t.Fatalf("外した後も指摘が出ない: %q", got)
	}
}

// 下限より下の観測も、試しの検査なら「試し」に数える (次の run で出ないので)。書かない報告には項目が無い。
func TestTrialWithMinSeverity(t *testing.T) {
	h := newHarnessWith(t, "", strings.Replace(hourlyTrial, "    checks:", "    min_severity: high\n    checks:", 1))
	e := h.open(t)
	h.fake.Add(execEvent("known", h.now.Add(-30*time.Minute), execKnown, "app"))
	res, err := e.Run(context.Background(), "hourly")
	if err != nil {
		t.Fatal(err)
	}
	if s := res.Report.Summary; s.Trial != 1 || s.Deferred != 0 {
		t.Fatalf("trial %d, deferred %d", s.Trial, s.Deferred)
	}

	h = newHarnessWith(t, "", hourlyMinHigh)
	if res, err = h.open(t).Run(context.Background(), "hourly"); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(res.Report)
	if err != nil || strings.Contains(string(b), `"trial`) {
		t.Fatalf("書いていない設定の報告に試しの項目がある (%v): %s", err, b)
	}
}

// 指摘があった間に試しにしても、前からの指摘は消えない (解消にしない)。
func TestTrialKeepsExistingFindings(t *testing.T) {
	h := newHarnessWith(t, "", strings.Replace(hourlyTrial, "    trial: [ecs_exec]\n", "", 1))
	e := h.open(t)
	h.fake.Add(execEvent("unknown", h.now.Add(-20*time.Minute), execUnknown, "app"))
	if _, err := e.Run(context.Background(), "hourly"); err != nil {
		t.Fatal(err)
	}
	before := findingsOf(t, e, "ecs_exec")
	p := h.cfg.Profiles["hourly"]
	p.Trial = []string{"ecs_exec"}
	h.cfg.Profiles["hourly"] = p // engine も同じ設定を見ている
	h.now = h.now.Add(10 * time.Minute)
	if _, err := e.Run(context.Background(), "hourly"); err != nil {
		t.Fatal(err)
	}
	after := findingsOf(t, e, "ecs_exec")
	if len(before) != 1 || len(after) != 1 || after[0].Status != before[0].Status || after[0].Severity != before[0].Severity {
		t.Fatalf("前からの指摘が変わった:\n%+v\n%+v", before, after)
	}
}

// 表を育てる検査 (login_followup) は、試しの間も表を進める。
func TestTrialStillLearns(t *testing.T) {
	h := followupHarness(t, followupChecks, "")
	p := h.cfg.Profiles["hourly"]
	p.Trial = []string{"login_followup"}
	h.cfg.Profiles["hourly"] = p
	h.now = time.Date(2026, 10, 21, 4, 30, 0, 0, time.UTC)
	r, err := h.open(t).Run(context.Background(), "hourly")
	if err != nil {
		t.Fatal(err)
	}
	if got := followupFindings(r); len(got) != 0 {
		t.Fatalf("試しなのに出た: %v", got)
	}
	if rows := strings.Join(userSourceRows(t, h), " "); r.Report.Summary.Trial == 0 || !strings.Contains(rows, "user:70|as64505|0|true") {
		t.Fatalf("trial %d\n表: %s", r.Report.Summary.Trial, rows)
	}
}

// 試しに書けるのは、そのプロファイルで走る event 型のチェックだけ。run・config check・doctor が同じ規則で止める。
func TestTrialConfigProblems(t *testing.T) {
	for name, tc := range map[string]struct{ trial, want string }{
		"プロファイルに無い": {"probe_paths", "is not in checks"},
		"名前の誤り":     {"no_such_check", "is not in checks"},
		"state 型":   {"posture", "state check"},
		"提案を出すチェック": {"waf_review", "state check"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarnessWith(t, "", "  hourly:\n    window: 1h\n    checks: [root_usage, posture, waf_review]\n    trial: ["+tc.trial+"]\n")
			got := strings.Join(TrialProblems(h.cfg, checks.NewRegistryFor(h.cfg.Checks)), "\n")
			if !strings.Contains(got, tc.trial) || !strings.Contains(got, tc.want) {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			if _, err := h.open(t).Run(context.Background(), "hourly"); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("run は止まる: %v", err)
			}
		})
	}
	h := newHarnessWith(t, "", hourlyTrial)
	if got := TrialProblems(h.cfg, checks.NewRegistryFor(h.cfg.Checks)); len(got) != 0 {
		t.Fatalf("正しい設定で誤りが出た: %v", got)
	}
}

// `arata profiles` でも、どの検査が試しかが見える (外し忘れに気づけるように)。
func TestProfilesShowTrial(t *testing.T) {
	h := newHarnessWith(t, "", hourlyTrial)
	v := Profiles(h.cfg, checks.NewRegistryFor(h.cfg.Checks))
	var b strings.Builder
	if err := v.WriteTable(&b); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(b.String(), "(trial)"); n != 1 || !strings.Contains(b.String(), "explicit (trial)") {
		t.Fatalf("(trial) が %d 個:\n%s", n, b.String())
	}
}
