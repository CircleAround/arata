package engine

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/report"
)

// 探索のパスへの成功の応答 (ADR 0181): 収集から報告まで。hourly のプロファイルに書いても、読む本数は増えず、同じ日の当たりを重ねて知らせない。
func TestRunProbeHits(t *testing.T) {
	hits := "    hits: { statuses: [200, 206], severity: high, paths: [/.env] }\n"
	starts := map[string]int{}
	for name, hitsCfg := range map[string]string{"off": "", "on": hits} {
		h := newHarnessWith(t, nginxSource+"    collect: hourly\n", "  flash:\n    window: 1h\n    min_severity: high\n    checks: [probe_paths]\n  nofloor:\n    window: 1h\n    checks: [probe_paths]\nchecks:\n  probe_paths:\n    paths: [/.env, /.git/]\n"+hitsCfg)
		hitAt := day0.Add(-9 * time.Hour).Add(23 * time.Hour) // その日の最後の 1 時間
		h.logs.On("as lines_total", cwlogstest.Response{RowsFor: func(in *cwl.StartQueryInput) []map[string]string {
			from := time.Unix(aws.ToInt64(in.StartTime), 0).UTC()
			bin := from.Format("2006-01-02 15:00:00.000")
			rows := []map[string]string{cwlogstest.Rows("day", bin, "status", "200", "lines_total", "10", "lines_matched", "10"),
				cwlogstest.Rows("day", bin, "status", "404", "probe_path", "/.env", "lines_total", "3", "lines_matched", "3")}
			if from.Equal(hitAt) {
				rows = append(rows, cwlogstest.Rows("day", bin, "status", "200", "probe_path", "/.env", "lines_total", "1", "lines_matched", "1"))
			}
			return rows
		}})
		// 断った探索は、日の数が線を大きく超えている (low)。hourly の min_severity: high では知らせない
		h.logs.On("as http_hits", cwlogstest.Response{RowsFor: func(in *cwl.StartQueryInput) []map[string]string {
			from := time.Unix(aws.ToInt64(in.StartTime), 0).UTC()
			if !from.After(hitAt) { // 前の日には無い (平常帯は 0)
				return nil
			}
			return []map[string]string{cwlogstest.Rows("day", from.Format("2006-01-02 15:00:00.000"), "ip", "203.0.113.9", "method", "GET", "status", "404", "probe", "/.env", "http_hits", "50")}
		}})
		e := h.open(t)
		var found []string
		for at := hitAt.Add(-2*time.Hour + 10*time.Minute); at.Before(hitAt.Add(5 * time.Hour)); at = at.Add(time.Hour) {
			h.now = at
			r, err := e.Run(context.Background(), "flash")
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range r.Report.Findings.New {
				found = append(found, f.Key+" "+f.Severity+" "+at.Sub(hitAt).String())
			}
		}
		// 当たりの 1 時間が終わった後の最初の回で知らせる (日はまたいでいる)。その後は重ねない
		want := ""
		if hitsCfg != "" {
			want = "hit|web|/.env|" + hitAt.Format("2006-01-02") + " high 1h10m0s"
		}
		if got := strings.Join(found, ";"); got != want {
			t.Fatalf("%s: got %q, want %q", name, got, want)
		}
		starts[name] = len(linesStarts(h))
		// 下限の無いプロファイルでは、断った探索の low も出る
		if r, err := e.Run(context.Background(), "nofloor"); err != nil || !strings.Contains(keysOf(r.Report.Findings.New), "203.0.113.9 low") {
			t.Fatalf("%s: without a floor: %v %+v", name, err, r.Report.Findings)
		}
	}
	if starts["on"] != starts["off"] {
		t.Fatalf("queries: %v", starts)
	}
}

func keysOf(l []report.Finding) string {
	var out []string
	for _, f := range l {
		out = append(out, f.Key+" "+f.Severity)
	}
	return strings.Join(out, ";")
}
