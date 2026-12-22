package engine

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/checks"
)

// 量を判定できないソース (ADR 0135 の 2 節)。source_volume_drop の見るソースのうち、窓が 24h 以下のどのプロファイルも形式を読まないもの
// (週次の log_hygiene だけが読むソース) を返す。日次で形式を読むソースは返さない。値はすべて架空。
const unjudgedSources = `  - id: web
    kind: cloudwatch-logs
    log_group: prod-nginx-access
    format: nginx_access
  - id: app
    kind: cloudwatch-logs
    log_group: prod-app
    format: text
  - id: spare
    kind: cloudwatch-logs
    log_group: prod-spare
    format: text
`

func TestVolumeUnjudgedSources(t *testing.T) {
	h := newHarnessWith(t, unjudgedSources, "checks:\n  log_hygiene:\n    sources: [app]\n    kinds: [secret_aws_access_key]\n  source_volume_drop:\n    sources: all\n")
	got := VolumeUnjudgedSources(h.cfg, checks.NewRegistry())
	if len(got) != 2 || got[0].Source != "app" || got[1].Source != "spare" {
		t.Fatalf("unjudged: %+v", got)
	}
	if !strings.Contains(got[0].Reason, "log_hygiene") || strings.Contains(got[1].Reason, "log_hygiene") {
		t.Fatalf("reasons: %+v", got)
	}
	// 書いたソースだけを見る (spare は見ない)
	h2 := newHarnessWith(t, unjudgedSources, "checks:\n  log_hygiene:\n    sources: [app]\n    kinds: [secret_aws_access_key]\n  source_volume_drop:\n    sources: [web, app]\n")
	if got := VolumeUnjudgedSources(h2.cfg, checks.NewRegistry()); len(got) != 1 || got[0].Source != "app" {
		t.Fatalf("listed sources only: %+v", got)
	}
	// source_volume_drop が動かない (sources が空) なら、何も返さない
	h3 := newHarnessWith(t, unjudgedSources, "")
	if got := VolumeUnjudgedSources(h3.cfg, checks.NewRegistry()); len(got) != 0 {
		t.Fatalf("disabled: %+v", got)
	}
}

// どのプロファイルのどのチェックも読まないソース (ADR 0135 の 2 節の b)。log_hygiene が週次で読むソースは読まれている。
func TestUnreadSources(t *testing.T) {
	h := newHarnessWith(t, unjudgedSources, "checks:\n  log_hygiene:\n    sources: [app]\n    kinds: [secret_aws_access_key]\n")
	if got := UnreadSources(h.cfg, checks.NewRegistry()); strings.Join(got, ",") != "spare" {
		t.Fatalf("unread: %v", got)
	}
}

// run は、判定できないソースを coverage.sources_unjudged に出し、WARN を 1 行 (VOLUME_UNJUDGED) 出す。終了コードは変えない。
func TestRunWarnsVolumeUnjudged(t *testing.T) {
	h := newHarnessWith(t, unjudgedSources, "checks:\n  log_hygiene:\n    sources: [app]\n    kinds: [secret_aws_access_key]\n  source_volume_drop:\n    sources: all\n")
	e := h.open(t)
	r, err := e.Run(context.Background(), "daily")
	if err != nil {
		t.Fatal(err)
	}
	var srcs []string
	for _, u := range r.Report.Coverage.SourcesUnjudged {
		if u.Check != "source_volume_drop" || u.Reason == "" {
			t.Fatalf("row: %+v", u)
		}
		srcs = append(srcs, u.Source)
	}
	if strings.Join(srcs, ",") != "app,spare" {
		t.Fatalf("sources_unjudged: %+v", r.Report.Coverage.SourcesUnjudged)
	}
	var warns []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(h.stderr.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("stderr is not JSON lines: %q", line)
		}
		if m["code"] == CodeVolumeUnjudged {
			warns = append(warns, m)
		}
	}
	if len(warns) != 1 || warns[0]["level"] != "WARN" || warns[0]["profile"] != "daily" {
		t.Fatalf("VOLUME_UNJUDGED: %v", warns)
	}
	// weekly の run (source_volume_drop が無い) では出さない
	h.stderr.Reset()
	r, err = e.Run(context.Background(), "weekly")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Report.Coverage.SourcesUnjudged) != 0 || strings.Contains(h.stderr.String(), CodeVolumeUnjudged) {
		t.Fatalf("weekly: %+v", r.Report.Coverage.SourcesUnjudged)
	}
}
