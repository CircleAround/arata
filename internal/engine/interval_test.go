package engine

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"

	"github.com/CircleAround/arata/internal/checks"
	"github.com/CircleAround/arata/internal/collect/cloudtrail/cloudtrailtest"
	"github.com/CircleAround/arata/internal/report"
	"github.com/CircleAround/arata/internal/store"
)

// 実行の間隔によらない finding の一生 (ADR 0103 の 6 節・7 節)。同じ記録を daily (1 回)・hourly (24 回)・15 分 (96 回)・5 分 (288 回) で流し、
// finding の数・最後の重大度・最後の証拠が同じで、通知の対象 (new / changed / recurred) の数の差が「途中で上がった重さの段の数」に収まることを固定する。
const intervalProfiles = `  every1h:
    window: 1h
    checks: [root_usage, ecs_exec]
  every15m:
    window: 15m
    checks: [root_usage, ecs_exec]
  every5m:
    window: 5m
    checks: [root_usage, ecs_exec]
  rootexec:
    window: 24h
    checks: [root_usage, ecs_exec]
`

var intervalDay = time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC)

// intervalEvents は 1 日の記録 (値は架空)。
//   - 形 5: ルートの利用が同じ日に 2 回 (同じ送信元) → daily は 1 回、細かい間隔は 1 回 + evidence_grown
//   - 形 3 と 4 節の ecs_exec の線: 知らない主体の ECS Exec が、失敗だけ (medium) → 成功が加わる (high に上がる) → 同じ日の次のセッション (通知しない)
func intervalEvents() []types.Event {
	at := func(h, m int) time.Time {
		return intervalDay.Add(time.Duration(h)*time.Hour + time.Duration(m)*time.Minute)
	}
	root := func(id string, t time.Time) types.Event {
		return cloudtrailtest.Event(id, t, cloudtrailtest.Root(acct), "signin.amazonaws.com", "ConsoleLogin", "us-east-1", "203.0.113.9", false, nil)
	}
	return []types.Event{
		root("root-1", at(1, 10)),
		root("root-2", at(6, 40)),
		cloudtrailtest.WithError(execEvent("exec-1", at(2, 10), execUnknown, "app"), "AccessDeniedException"),
		execEvent("exec-2", at(3, 20), execUnknown, "app"),
		execEvent("exec-3", at(9, 0), execUnknown, "app"),
	}
}

type intervalResult struct {
	notified int      // new + changed + recurred の数 (info を除く)
	steps    int      // changed のうち重大度が上がったもの
	findings []string // check|key|severity|evidence (並べたもの)
	grown    int
}

// runIntervals は profile を step ごとに、1 日と翌日の取り込みの遅れの分まで回す。
func runIntervals(t *testing.T, profile string, step time.Duration) (*harness, *Engine, intervalResult) {
	t.Helper()
	ctx := context.Background()
	h := newHarnessWith(t, "", intervalProfiles)
	h.fake.Add(intervalEvents()...)
	e := h.open(t)
	var r intervalResult
	end := intervalDay.Add(24*time.Hour + time.Hour)
	for h.now = intervalDay.Add(step); !h.now.After(end); h.now = h.now.Add(step) {
		res, err := e.Run(ctx, profile)
		if err != nil {
			var xe *ExitError
			if !asExit(err, &xe) || xe.Exit != ExitPartial {
				t.Fatalf("%s at %s: %v", profile, h.now, err)
			}
		}
		count(&r, res.Report)
	}
	r.findings = snapshot(t, e)
	return h, e, r
}

func count(r *intervalResult, rep *report.Report) {
	r.notified += len(rep.Findings.New) + len(rep.Findings.Changed) + len(rep.Findings.Recurred)
	// event 型の changed は重大度の上昇だけ (ADR 0103 の 4 節。同じ重大度の証拠の増加は still_open)
	r.steps += len(rep.Findings.Changed)
	for _, f := range rep.Findings.StillOpen {
		if f.EvidenceGrown {
			r.grown++
		}
	}
	for _, f := range rep.AlreadyReported {
		if f.EvidenceGrown {
			r.grown++
		}
	}
}

func snapshot(t *testing.T, e *Engine) []string {
	t.Helper()
	var out []string
	for _, c := range []string{"root_usage", "ecs_exec"} {
		for _, f := range findingsOf(t, e, c) {
			ev, _ := checks.ParseEvidence(f.Evidence)
			delete(ev.Sets, "fp1") // 送信元の集合は同じ。窓の dates は日の単位なので同じ
			out = append(out, fmt.Sprintf("%s|%s|%s|%s", f.Check, f.Key, f.Severity, ev.String()))
		}
	}
	sort.Strings(out)
	return out
}

func TestIntervalIndependentLifecycle(t *testing.T) {
	_, _, daily := runIntervals(t, "rootexec", 24*time.Hour)
	if daily.notified != 2 || daily.steps != 0 || len(daily.findings) != 2 {
		t.Fatalf("daily: %+v", daily)
	}
	for _, tc := range []struct {
		profile string
		step    time.Duration
	}{{"every1h", time.Hour}, {"every15m", 15 * time.Minute}, {"every5m", 5 * time.Minute}} {
		t.Run(tc.profile, func(t *testing.T) {
			_, _, got := runIntervals(t, tc.profile, tc.step)
			if strings.Join(got.findings, "\n") != strings.Join(daily.findings, "\n") {
				t.Fatalf("finding と最後の重大度・証拠が daily と違う:\n got %v\nwant %v", got.findings, daily.findings)
			}
			// 決めた差: 細かい間隔では、途中で上がった重さの段の数 (ecs_exec の medium → high の 1 段) だけ多い
			if got.notified != daily.notified+got.steps || got.steps != 1 {
				t.Fatalf("通知の数: %d (daily %d、段 %d)", got.notified, daily.notified, got.steps)
			}
			if got.grown == 0 {
				t.Fatal("同じ日の 2 回目のルートの利用・次のセッションは evidence_grown")
			}
		})
	}
}

// 実例の形 (ADR 0103 の背景): hourly で知らせて人が resolve した後、daily が同じ日を評価し直しても、同じ証拠なら新規に戻さない。
func TestDailyAfterHourlyResolveStaysSettled(t *testing.T) {
	ctx := context.Background()
	h, e, _ := runIntervals(t, "every1h", time.Hour)
	var ids []string
	for _, c := range []string{"root_usage", "ecs_exec"} {
		for _, f := range findingsOf(t, e, c) {
			ids = append(ids, f.ID)
		}
	}
	if _, err := e.ChangeStatuses(ctx, ids, store.FindingResolved, time.Time{}, StatusOptions{Reason: "checked", By: "alice"}); err != nil {
		t.Fatal(err)
	}
	h.now = intervalDay.Add(24*time.Hour + 2*time.Hour)
	res, err := e.Run(ctx, "rootexec")
	if err != nil {
		var xe *ExitError
		if !asExit(err, &xe) || xe.Exit != ExitPartial {
			t.Fatal(err)
		}
	}
	rep := res.Report
	if n := len(rep.Findings.New) + len(rep.Findings.Changed) + len(rep.Findings.Recurred); n != 0 || rep.Summary.SettledSeen != 2 {
		t.Fatalf("daily の評価し直しで通知した: new %d changed %d recurred %d settled_seen %d", len(rep.Findings.New), len(rep.Findings.Changed), len(rep.Findings.Recurred), rep.Summary.SettledSeen)
	}
	// 片付けの後の新しい記録 (翌日のルートの利用) は、新規として開き直す
	h.fake.Add(cloudtrailtest.Event("root-3", intervalDay.Add(24*time.Hour+2*time.Hour+30*time.Minute), cloudtrailtest.Root(acct), "signin.amazonaws.com", "ConsoleLogin", "us-east-1", "203.0.113.9", false, nil))
	h.now = intervalDay.Add(24*time.Hour + 4*time.Hour)
	res, _ = e.Run(ctx, "every1h")
	if len(res.Report.Findings.New) != 1 || res.Report.Findings.New[0].Check != "root_usage" || res.Report.Findings.New[0].Data["reopened"] != true {
		t.Fatalf("片付けの後の新しい記録: %+v", res.Report.Findings)
	}
}

// 日の分からない観測 (principal_new_source。data に日も記録の時刻も無い): hourly で知らせて resolve した後、
// 2 日にかかる daily の窓で評価し直しても、同じ観測なら開き直さない (窓の日を証拠に入れない。ADR 0103 の追記)。
func TestDailyAfterHourlyResolveNoDateCheck(t *testing.T) {
	ctx := context.Background()
	h := newHarnessWith(t, "", "  newsrc1h:\n    window: 1h\n    checks: [principal_new_source]\n  newsrc24h:\n    window: 24h\n    checks: [principal_new_source]\n")
	alice := cloudtrailtest.User(acct, "alice")
	for d := 2; d <= 31; d++ {
		at := h.now.Add(-time.Duration(d) * 24 * time.Hour)
		h.fake.Add(
			cloudtrailtest.Event(fmt.Sprintf("h-r%d", d), at, alice, "ec2.amazonaws.com", "DescribeInstances", "ap-northeast-1", "203.0.113.1", true, nil),
			cloudtrailtest.Event(fmt.Sprintf("h-w%d", d), at, alice, "ec2.amazonaws.com", "CreateTags", "ap-northeast-1", "203.0.113.1", false, nil),
		)
	}
	e := h.open(t)
	if _, err := e.Init(ctx, InitOptions{Window: 32 * 24 * time.Hour}); err != nil {
		t.Fatal(err)
	}
	e.Close()
	// 10/21 09:30 に、初めての送信元から書き込む
	at := h.now.Add(30 * time.Minute)
	for i := 0; i < 6; i++ {
		h.fake.Add(cloudtrailtest.Event(fmt.Sprintf("n-w%d", i), at, alice, "ec2.amazonaws.com", "CreateTags", "ap-northeast-1", "198.51.100.7", false, nil))
	}
	h.now = h.now.Add(time.Hour)
	e = h.open(t)
	r, err := e.Run(ctx, "newsrc1h")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Report.Findings.New) != 1 || r.Report.Findings.New[0].Check != "principal_new_source" {
		t.Fatalf("hourly: %+v", r.Report.Findings)
	}
	if _, err := e.ChangeStatuses(ctx, []string{r.Report.Findings.New[0].ID}, store.FindingResolved, time.Time{}, StatusOptions{Reason: "checked", By: "alice"}); err != nil {
		t.Fatal(err)
	}
	// 翌日 02:00 の daily: 窓 (10/21 02:00〜10/22 02:00) は 2 日にかかるが、同じ書き込みなので片付け済みのまま
	h.now = time.Date(2026, 10, 22, 2, 0, 0, 0, time.UTC)
	r, err = e.Run(ctx, "newsrc24h")
	if err != nil {
		t.Fatal(err)
	}
	if n := len(r.Report.Findings.New) + len(r.Report.Findings.Changed) + len(r.Report.Findings.Recurred); n != 0 || r.Report.Summary.SettledSeen != 1 {
		t.Fatalf("daily の評価し直しで開き直した: %+v settled_seen %d", r.Report.Findings, r.Report.Summary.SettledSeen)
	}
}
