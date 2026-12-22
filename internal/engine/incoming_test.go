package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	cw "github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"
	"github.com/aws/smithy-go"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/collect/cwmetrics"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/store"
)

// fakeCW は GetMetricData の偽物。ロググループ → 日 (YYYY-MM-DD) → 値。err があれば返す。
type fakeCW struct {
	points map[string]map[string]float64
	err    error
	calls  int
}

func (f *fakeCW) GetMetricData(_ context.Context, in *cw.GetMetricDataInput, _ ...func(*cw.Options)) (*cw.GetMetricDataOutput, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	out := &cw.GetMetricDataOutput{}
	for _, q := range in.MetricDataQueries {
		g := aws.ToString(q.MetricStat.Metric.Dimensions[0].Value)
		r := types.MetricDataResult{Id: q.Id}
		for d, v := range f.points[g] {
			ts, _ := time.Parse("2006-01-02", d)
			if !ts.Before(*in.StartTime) && ts.Before(*in.EndTime) {
				r.Timestamps, r.Values = append(r.Timestamps, ts), append(r.Values, v)
			}
		}
		out.MetricDataResults = append(out.MetricDataResults, r)
	}
	return out, nil
}

func incomingHarness(t *testing.T, f *fakeCW) *harness {
	h := newHarnessWith(t, unjudgedSources, "checks:\n  log_hygiene:\n    sources: [app]\n    kinds: [secret_aws_access_key]\n  source_volume_drop:\n    sources: all\n")
	h.deps.CloudWatch = func(context.Context, *config.Config, config.Source, string) (cwmetrics.API, error) { return f, nil }
	// prod-app は前からある。prod-spare は 10-19 の昼に作った (その日より前は 0 と読まない)
	h.logs.Groups = map[string]cwlogstest.Group{
		"prod-app":   {Created: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)},
		"prod-spare": {Created: time.Date(2026, 10, 19, 12, 0, 0, 0, time.UTC)},
	}
	return h
}

func incomingValues(t *testing.T, e *Engine, src string) map[string]float64 {
	t.Helper()
	ms, err := e.st.Metrics(context.Background(), store.MetricFilter{Metric: cwmetrics.MetricIncomingEvents, Sources: []string{src}})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for _, m := range ms {
		out[m.Date] = m.Value
	}
	return out
}

// daily の run は、日の行の数が残らないソース (app・spare) の IncomingLogEvents を、読み終えた日 (今の 3 時間前の日の頭まで) だけ日の値に書く (ADR 0136)。
// 点の無い日は、ロググループがその日の頭より前からある日だけ 0。日の行の数が残るソース (web) は読まない。
func TestRunCollectsIncoming(t *testing.T) {
	f := &fakeCW{points: map[string]map[string]float64{"prod-app": {"2026-10-20": 5000, "2026-10-18": 4000}}}
	h := incomingHarness(t, f)
	e := h.open(t)
	r, err := e.Run(context.Background(), "daily")
	if err != nil {
		t.Fatal(err)
	}
	app := incomingValues(t, e, "app")
	// now は 10-21 09:00。読み終えた日は 10-20 まで。平常帯の 28 日と評価する日で 29 日 (09-22〜10-20)
	if app["2026-10-20"] != 5000 || app["2026-10-18"] != 4000 || app["2026-10-19"] != 0 || len(app) != 29 {
		t.Fatalf("app: %d days %v", len(app), app)
	}
	if _, ok := app["2026-10-21"]; ok {
		t.Fatal("今日は読み終えていない")
	}
	spare := incomingValues(t, e, "spare")
	if len(spare) != 1 || spare["2026-10-20"] != 0 {
		t.Fatalf("spare (10-19 の昼に作った): %v", spare)
	}
	if web := incomingValues(t, e, "web"); len(web) != 0 {
		t.Fatalf("web: %v", web)
	}
	if len(r.Report.Coverage.SourcesUnjudged) != 0 || strings.Contains(h.stderr.String(), CodeVolumeUnjudged) {
		t.Fatalf("読めたソースは判定できない扱いにしない: %+v", r.Report.Coverage.SourcesUnjudged)
	}
	// weekly の run (source_volume_drop が無い) では読まない
	calls := f.calls
	if _, err := e.Run(context.Background(), "weekly"); err != nil || f.calls != calls {
		t.Fatalf("weekly: %v %d", err, f.calls)
	}
}

// 権限が無い (cloudwatch:GetMetricData) ロールでも run は止まらない。そのソースは判定できないとし、足りない権限を理由と WARN に出す。
// 日の値は書かない (読めなかったことを「止まった」と誤らない)。
func TestRunIncomingDenied(t *testing.T) {
	f := &fakeCW{err: fmt.Errorf("operation error CloudWatch: GetMetricData: %w", &smithy.GenericAPIError{Code: "AccessDenied", Message: "not authorized"})}
	h := incomingHarness(t, f)
	e := h.open(t)
	r, err := e.Run(context.Background(), "daily")
	if err != nil {
		t.Fatal(err)
	}
	var srcs []string
	for _, u := range r.Report.Coverage.SourcesUnjudged {
		if !strings.Contains(u.Reason, cwmetrics.ActionGetMetricData) {
			t.Fatalf("reason: %+v", u)
		}
		srcs = append(srcs, u.Source)
	}
	if strings.Join(srcs, ",") != "app,spare" || len(incomingValues(t, e, "app")) != 0 {
		t.Fatalf("sources_unjudged: %+v", r.Report.Coverage.SourcesUnjudged)
	}
	var warns int
	for _, line := range strings.Split(strings.TrimSpace(h.stderr.String()), "\n") {
		var m map[string]any
		_ = json.Unmarshal([]byte(line), &m)
		if m["code"] == CodeVolumeUnjudged {
			warns++
			if m["action"] != cwmetrics.ActionGetMetricData {
				t.Fatalf("action: %v", m)
			}
		}
	}
	if warns != 1 {
		t.Fatalf("VOLUME_UNJUDGED: %d\n%s", warns, h.stderr)
	}
}

// doctor は、日の行の数が残らないソースがあれば cloudwatch:GetMetricData を要る権限に入れ、読めるかを確かめる (ADR 0136)。
// 権限が無ければ warn (監査は止まらないので ng にしない) で、足す権限を書く。
func TestDoctorIncoming(t *testing.T) {
	f := &fakeCW{points: map[string]map[string]float64{"prod-app": {"2026-10-20": 5000}}}
	h := incomingHarness(t, f)
	res := Doctor(context.Background(), h.cfg, h.deps, time.Hour)
	if !strings.Contains(strings.Join(res.RequiredActions, ","), cwmetrics.ActionGetMetricData) {
		t.Fatalf("required: %v", res.RequiredActions)
	}
	rows := map[string]DoctorRow{}
	for _, r := range res.Rows {
		if r.Item == "volume_metrics" {
			rows[r.Source] = r
		}
	}
	if rows["app"].Status != DoctorOK || rows["spare"].Status != DoctorOK || len(rows) != 2 {
		t.Fatalf("rows: %+v", rows)
	}
	f.err = fmt.Errorf("op: %w", &smithy.GenericAPIError{Code: "AccessDenied"})
	res = Doctor(context.Background(), h.cfg, h.deps, time.Hour)
	for _, r := range res.Rows {
		if r.Item == "volume_metrics" && (r.Status != DoctorWarn || r.Code != CodeVolumeUnjudged || !strings.Contains(r.Detail, cwmetrics.ActionGetMetricData)) {
			t.Fatalf("denied: %+v", r)
		}
	}
}

// 引っ越しの見込み (ADR 0138): 止まった (high) ソースの finding に、名前が似ていて平常帯の始まりより後に作られたロググループを添える。
// 似ている = 最後の区間 (/ - _ . で区切る) を除いた名前で始まり、残りが 1 つの区間か、元の最後の区間で始まる。その日に届いた行の数も添える。
func TestRunSuccessorCandidates(t *testing.T) {
	app := map[string]float64{}
	for d := time.Date(2026, 9, 22, 0, 0, 0, 0, time.UTC); d.Before(time.Date(2026, 10, 20, 0, 0, 0, 0, time.UTC)); d = d.AddDate(0, 0, 1) {
		app[d.Format("2006-01-02")] = 5000
	}
	f := &fakeCW{points: map[string]map[string]float64{"prod-app": app, "prod-app-v2": {"2026-10-20": 4800}}}
	h := incomingHarness(t, f)
	h.logs.Groups["prod-app-v2"] = cwlogstest.Group{Created: time.Date(2026, 10, 15, 0, 0, 0, 0, time.UTC)}
	h.logs.Groups["prod-app-archive"] = cwlogstest.Group{Created: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)} // 前からある
	h.logs.Groups["prod-web-x"] = cwlogstest.Group{Created: time.Date(2026, 10, 15, 0, 0, 0, 0, time.UTC)}     // 残りが 2 区間で、app で始まらない
	e := h.open(t)
	r, err := e.Run(context.Background(), "daily")
	if err != nil {
		t.Fatal(err)
	}
	var stop map[string]any
	var summary string
	for _, f := range r.Report.Findings.New {
		if f.Check == "source_volume_drop" && f.Key == "app" {
			stop, summary = f.Data, f.Summary
		}
	}
	if stop == nil {
		t.Fatalf("app の止まった finding が無い: %+v", r.Report.Findings)
	}
	got, _ := json.Marshal(stop["successor_candidates"])
	want := `[{"created":"2026-10-15","incoming_events":4800,"log_group":"prod-app-v2"},{"created":"2026-10-19","incoming_events":0,"log_group":"prod-spare"}]`
	if string(got) != want {
		t.Fatalf("successor_candidates:\n got %s\nwant %s", got, want)
	}
	if !strings.Contains(summary, "引っ越しの見込み") || !strings.Contains(summary, "prod-app-v2") {
		t.Fatalf("summary: %s", summary)
	}
}

// 候補を引けない (DescribeLogGroups の失敗) ときも run は止まらず、finding は候補なしで出る。
func TestRunSuccessorCandidatesFail(t *testing.T) {
	app := map[string]float64{}
	for d := time.Date(2026, 9, 22, 0, 0, 0, 0, time.UTC); d.Before(time.Date(2026, 10, 20, 0, 0, 0, 0, time.UTC)); d = d.AddDate(0, 0, 1) {
		app[d.Format("2006-01-02")] = 5000
	}
	h := incomingHarness(t, &fakeCW{points: map[string]map[string]float64{"prod-app": app}})
	e := h.open(t)
	// 日の値は書けた後で、候補を引くときだけ失敗させる
	e.successorHook = func() { h.logs.DescribeErr = fmt.Errorf("throttled") }
	r, err := e.Run(context.Background(), "daily")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range r.Report.Findings.New {
		if f.Check == "source_volume_drop" && f.Key == "app" {
			if _, ok := f.Data["successor_candidates"]; ok || f.Severity != "high" {
				t.Fatalf("候補なしの high: %+v", f)
			}
			return
		}
	}
	t.Fatalf("app の finding が無い: %+v", r.Report.Findings)
}
