package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"

	"github.com/CircleAround/arata/internal/checks"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/report"
)

// source_hour_gap (ADR 0162): 読んだ部品ごとの数を平常と比べ、欠けた時を指摘と coverage.hours_suspect に出す (収集 → 時の値 → 判定)。
// 値はすべて架空。実 AWS には接続しない。

const hourGapSources = `  - { id: waf, kind: cloudwatch-logs, log_group: aws-waf-logs-prod, format: wafv2, collect: hourly }
  - { id: api, kind: cloudwatch-logs, log_group: aws-waf-logs-api, format: wafv2, collect: hourly }
`

// 位置から続きを読むのは、プロファイルのチェックが読むソースだけ (ADR 0064)。source_hour_gap は収集させないので、同じプロファイルに
// 2 つのソースを時の単位で読むチェック (waf_label_spike) を置く (実際の hourly のプロファイルと同じ形)。
const hourGapProfiles = `  ghourly: { window: 1h, min_severity: high, checks: [waf_label_spike, source_hour_gap] }
  gdaily: { window: 24h, checks: [waf_label_spike, source_hour_gap] }
checks:
  waf_managed_labels: { sources: [waf, api], labels: ["awswaf:managed:aws:acfp:risk_score:high"] }
  waf_label_spike: { labels: ["awswaf:managed:aws:acfp:risk_score:high"] }
`

const hourGapOn = "  source_hour_gap:\n    sources: all\n"

// hourGapEngine は、10-06〜10-20 の毎時 (waf 5000 行、api 3000 行) を日の値に入れ、10-21 の行は偽のログから読ませる。
// lines[<ソース>][<時>] に書いた時だけ、その数になる (0 は行が無い)。
func hourGapEngine(t *testing.T, params string, lines map[string]map[int]int) (*harness, *Engine) {
	t.Helper()
	h := newHarnessWith(t, hourGapSources, hourGapProfiles+params)
	h.logs.On("as lines_total", cwlogstest.Response{RowsFor: func(in *cwl.StartQueryInput) []map[string]string {
		at := time.Unix(aws.ToInt64(in.StartTime), 0).UTC()
		src, n := "waf", 5000
		if strings.Contains(aws.ToString(in.LogGroupName)+strings.Join(in.LogGroupIdentifiers, ",")+strings.Join(in.LogGroupNames, ","), "aws-waf-logs-api") {
			src, n = "api", 3000
		}
		if v, ok := lines[src][at.Hour()]; ok && at.Day() == 21 {
			n = v
		}
		if n == 0 {
			return nil
		}
		return []map[string]string{cwlogstest.Rows("day", at.Format("2006-01-02 15:00:00.000"), "acl", "prod-"+src, "rule", "allow-example", "action", "ALLOW",
			"lines_total", fmt.Sprint(n), "lines_matched", fmt.Sprint(n))}
	}})
	e := h.open(t)
	for d := 6; d <= 20; d++ {
		for hr := 0; hr < 24; hr++ {
			for _, m := range []record.Metric{
				{Source: "waf", From: record.KindWAFAction, Metric: cwlogs.MetricWAFRuleHoursRead, Value: 5000},
				{Source: "api", From: record.KindWAFAction, Metric: cwlogs.MetricWAFRuleHoursRead, Value: 3000},
			} {
				m.Date, m.Key = fmt.Sprintf("2026-10-%02d", d), fmt.Sprintf("%02d", hr)
				if err := e.Store().UpsertMetric(context.Background(), m); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	return h, e
}

func gapFindings(fs []report.Finding) string {
	var out []string
	for _, f := range fs {
		if f.Check == "source_hour_gap" {
			out = append(out, f.Key+":"+f.Severity)
		}
	}
	return strings.Join(out, ",")
}

// 下限のあるプロファイル (hourly) でも、欠けた部品は coverage.hours_suspect に出る。指摘 (medium) は下限なしの run が新規として出し、
// 二度は知らせない。欠けが続いて high に上がれば、同じ Key のまま changed で出直す。
func TestSourceHourGapEndToEnd(t *testing.T) {
	// 09:00 の回は 00〜07 時を読む。api は 05 時に行が無い (止まった)。waf は 07 時から平常の 2 割
	lines := map[string]map[int]int{"api": {5: 0}, "waf": {7: 1000, 8: 1000, 9: 1000}}
	h, e := hourGapEngine(t, hourGapOn, lines)
	ctx := context.Background()
	run := func(profile string) *RunResult {
		t.Helper()
		r, err := e.Run(ctx, profile)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	quiet := func(r *RunResult) {
		t.Helper()
		if n := len(r.Report.Findings.New) + len(r.Report.Findings.Changed) + len(r.Report.Findings.Recurred); n != 0 {
			t.Fatalf("知らせ直した: %+v", r.Report.Findings)
		}
	}
	r := run("ghourly")
	cov := r.Report.Coverage
	if got := gapFindings(r.Report.Findings.New); got != "api|2026-10-21T05:00Z:high" || r.Report.Summary.Deferred != 1 {
		t.Fatalf("hourly: %q deferred %d", got, r.Report.Summary.Deferred)
	}
	if len(cov.HoursSuspect) != 2 || cov.HoursSuspect[1].Source != "waf" || cov.HoursSuspect[1].Hour != "2026-10-21T07:00:00Z" || cov.HoursSuspect[1].Ratio != 0.2 ||
		cov.HoursSuspect[0].Source != "api" || cov.HoursSuspect[0].Hour != "2026-10-21T05:00:00Z" || len(cov.HoursUnjudged) != 0 {
		t.Fatalf("下限のあるプロファイルの hours_suspect: %+v", cov.HoursSuspect)
	}
	md := r.Report.Markdown()
	for _, want := range []string{"ログが欠けた可能性のある時間", "  - waf: 2026-10-21T07:00:00Z から 60 分 (平常の 20%。lines)", "  - api: 2026-10-21T05:00:00Z から 60 分 (平常の 0%。lines)"} {
		if !strings.Contains(md, want) {
			t.Fatalf("report.md に %q が無い:\n%s", want, md)
		}
	}

	r = run("gdaily")
	if got := gapFindings(r.Report.Findings.New); got != "waf|2026-10-21T07:00Z:medium" || len(r.Report.Coverage.HoursSuspect) != 2 {
		t.Fatalf("daily: %q %+v", got, r.Report.Coverage.HoursSuspect)
	}
	// 同じ材料でもう一度回しても、知らせ直さない
	quiet(run("ghourly"))
	quiet(run("gdaily"))
	// 1 時間後: 欠けが続く (api は平常)。合わせて 2 時間で high に上がり、hourly の回が同じ Key の changed として出す
	h.now = h.now.Add(time.Hour)
	r = run("ghourly")
	if got := gapFindings(r.Report.Findings.Changed); got != "waf|2026-10-21T07:00Z:high" || len(r.Report.Findings.New) != 0 {
		t.Fatalf("続く欠け: changed %q new %+v", got, r.Report.Findings.New)
	}
	// さらに 1 時間後: 重大度は同じなので知らせ直さず、data だけが伸びる
	h.now = h.now.Add(time.Hour)
	quiet(run("ghourly"))
	found := false
	for _, f := range findingsOf(t, e, "source_hour_gap") {
		if f.Key == "waf|2026-10-21T07:00Z" {
			found = true
			if fmt.Sprint(f.Data["minutes"]) != "180" || fmt.Sprint(f.Data["contrast_minutes"]) != "180" {
				t.Fatalf("data が伸びていない: %v", f.Data)
			}
		}
	}
	if !found {
		t.Fatal("finding が無い")
	}
}

// 同じログなら、毎時に回しても、数時間まとめて回しても、残る指摘 (Key・重大度・data) は同じ。
func TestSourceHourGapSameAcrossRunIntervals(t *testing.T) {
	lines := map[string]map[int]int{"api": {5: 0}, "waf": {7: 1000, 8: 1000, 9: 1000}}
	final := func(hourly bool) string {
		h, e := hourGapEngine(t, hourGapOn, lines)
		end := h.now.Add(3 * time.Hour) // 12:00
		if !hourly {
			h.now = end
		}
		for {
			if _, err := e.Run(context.Background(), "gdaily"); err != nil {
				t.Fatal(err)
			}
			if !h.now.Before(end) {
				break
			}
			h.now = h.now.Add(time.Hour)
		}
		var out []string
		for _, f := range findingsOf(t, e, "source_hour_gap") {
			d, err := json.Marshal(f.Data)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, fmt.Sprintf("%s %s %s", f.Key, f.Severity, d))
		}
		sort.Strings(out)
		return strings.Join(out, "\n")
	}
	each, once := final(true), final(false)
	if each != once || !strings.Contains(once, "waf|2026-10-21T07:00Z high") || !strings.Contains(once, "api|2026-10-21T05:00Z high") || strings.Count(once, "\n") != 1 {
		t.Fatalf("毎時:\n%s\nまとめて:\n%s", each, once)
	}
}

// 設定に書かない時 (sources が空) は、ログが欠けていても skip で、報告に項目を足さない。書いた時も、流すクエリは 1 本も増えず、文も同じ。
func TestSourceHourGapOff(t *testing.T) {
	lines := map[string]map[int]int{"api": {5: 0}, "waf": {3: 0}}
	h, e := hourGapEngine(t, "", lines)
	r, err := e.Run(context.Background(), "gdaily")
	if err != nil {
		t.Fatal(err)
	}
	hOn, eOn := hourGapEngine(t, hourGapOn, lines)
	if rOn, err := eOn.Run(context.Background(), "gdaily"); err != nil || len(rOn.Report.Coverage.HoursSuspect) != 2 {
		t.Fatalf("%v %+v", err, rOn)
	}
	if off, on := h.logs.Queries(), hOn.logs.Queries(); strings.Join(off, "\n---\n") != strings.Join(on, "\n---\n") {
		t.Fatalf("クエリが変わった: %d → %d", len(off), len(on))
	}
	skipped := false
	for _, s := range r.Report.Coverage.ChecksSkipped {
		skipped = skipped || s.Check == "source_hour_gap" && strings.Contains(s.Reason, "sources is empty")
	}
	if !skipped || len(r.Report.Findings.New) != 0 {
		t.Fatalf("skip の理由が無い・指摘が出た: %+v", r.Report.Coverage.ChecksSkipped)
	}
	b, err := json.Marshal(r.Report)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("hours_suspect")) || bytes.Contains(b, []byte("hours_unjudged")) || bytes.Contains(b, []byte("source_hour_gap:")) {
		t.Fatalf("書かない時の報告に項目が出た: %s", b)
	}
}

// config check の注記 (ADR 0162): sources: all が外したソースと、比べるソースが無い設定を知らせる。動かない設定では何も返さない。
func TestHourGapNotes(t *testing.T) {
	notes := func(sources, params string) string {
		h := newHarnessWith(t, sources, hourGapProfiles+params)
		var out []string
		for _, n := range HourGapNotes(h.cfg, checks.NewRegistryFor(h.cfg.Checks)) {
			out = append(out, n.Source+": "+n.Message)
		}
		return strings.Join(out, "\n")
	}
	daily := "  - { id: web, kind: cloudwatch-logs, log_group: prod-nginx-access, format: nginx_access }\n"
	if got := notes(hourGapSources+daily, hourGapOn); strings.Count(got, "\n") != 0 || !strings.HasPrefix(got, "web: source_hour_gap does not judge web") {
		t.Fatalf("外したソース: %q", got)
	}
	if got := notes(hourGapSources, "  source_hour_gap:\n    sources: [waf]\n"); !strings.HasPrefix(got, "waf: source_hour_gap watches one source") {
		t.Fatalf("比べるソースが無い: %q", got)
	}
	if got := notes(hourGapSources, hourGapOn); got != "" {
		t.Fatalf("知らせる事が無い設定: %q", got)
	}
	if got := notes(hourGapSources+daily, ""); got != "" {
		t.Fatalf("動かない設定: %q", got)
	}
}
