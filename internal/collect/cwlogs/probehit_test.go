package cwlogs

import (
	"context"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// 探索のパスへの成功の応答 (probe_paths.hits。ADR 0181) のテスト。値はすべて架空。

type probeLine struct {
	hour   int // 2026-10-21 の時
	status string
	path   string
	n      int
}

var probeDay = time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC)

// probeRows は解釈率のクエリの結果の偽物 (範囲の中の行を、クエリの軸の日か時で返す)。cutHour の時 (負なら無し) を含む範囲は、行数の上限まで埋める。
func probeRows(lines []probeLine, cutHour int) cwlogstest.Response {
	return cwlogstest.Response{RowsFor: func(in *cwl.StartQueryInput) []map[string]string {
		from, to := time.Unix(aws.ToInt64(in.StartTime), 0).UTC(), time.Unix(aws.ToInt64(in.EndTime), 0).UTC()
		var rows []map[string]string
		for _, l := range lines {
			at := probeDay.Add(time.Duration(l.hour) * time.Hour)
			if at.Before(from) || at.After(to) {
				continue
			}
			bin := probeDay
			if strings.Contains(aws.ToString(in.QueryString), "bin(1h)") {
				bin = at
			}
			rows = append(rows, cwlogstest.Rows("day", bin.Format("2006-01-02 15:04:05.000"), "status", l.status, "probe_path", l.path, "lines_total", strconv.Itoa(l.n), "lines_matched", strconv.Itoa(l.n)))
		}
		if cut := probeDay.Add(time.Duration(cutHour) * time.Hour); cutHour >= 0 && !cut.Before(from) && !cut.After(to) {
			for i := len(rows); i < MaxRows; i++ {
				rows = append(rows, cwlogstest.Rows("day", cut.Format("2006-01-02 15:00:00.000"), "status", "404", "probe_path", "/.git/"+strconv.Itoa(i), "lines_total", "1", "lines_matched", "1"))
			}
		}
		return rows
	}}
}

func probeHitChecks(h *config.ProbeHits) config.Checks {
	c := config.DefaultChecks()
	c.ProbePaths.Paths, c.ProbePaths.ExcludePaths, c.ProbePaths.Hits = []string{"/.env", "/.git/", "/backup"}, []string{"/.env.example"}, h
	return c
}

func runProbe(t *testing.T, ch config.Checks, resp cwlogstest.Response, hourly bool, ends ...time.Duration) (map[string]float64, *cwlogstest.Fake) {
	t.Helper()
	f := &cwlogstest.Fake{}
	f.On("as lines_total", resp)
	f.On("as http_hits", cwlogstest.Response{})
	src := nginxSource()
	if hourly {
		src.Collect = config.CollectHourlyMode
	}
	src.IngestDelay = 0
	c, err := New(src, ch, f)
	if err != nil {
		t.Fatal(err)
	}
	c.Sleep = func(context.Context, time.Duration) error { return nil }
	c.Now = func() time.Time { return probeDay.Add(24 * time.Hour) }
	c.Parts = &memParts{}
	sink := &sinkRecorder{}
	from := probeDay
	for _, e := range ends {
		if err := c.Collect(context.Background(), collect.Window{From: from, To: probeDay.Add(e)}, sink); err != nil {
			t.Fatal(err)
		}
		if hourly {
			from = c.CoveredTo()
		}
	}
	out := map[string]float64{}
	for _, r := range sink.recs {
		if m := r.(record.Metric); strings.HasPrefix(m.Metric, "probe_hit_") {
			out[m.Metric+"|"+m.Key] = m.Value
		}
	}
	return out, f
}

func TestProbeHitMetrics(t *testing.T) {
	lines := []probeLine{
		{1, "200", "", 500}, // 探索でない行
		{1, "200", "/.env", 2},
		{5, "206", "/.env", 1},
		{5, "200", "/.env.local", 1},
		{5, "200", "/.env.example", 9}, // 外したパス
		{6, "404", "/.env", 30},
		{6, "403", "/.git/config", 4},
		{7, "301", "/.git/config", 3}, // 当たりでも断りでもない
		{8, "200", "/backup", 5},      // 当たりを見ないパス
	}
	ch := probeHitChecks(&config.ProbeHits{Statuses: []int{200, 206}, Severity: "high", Paths: []string{"/.env", "/.git/"}})
	def := ProbeHitDef(ch.ProbePaths)
	want := map[string]float64{
		"probe_hit_read|" + def:                  1,
		"probe_hit_status|" + def + "|200|/.env": 3,
		"probe_hit_status|" + def + "|206|/.env": 1,
		"probe_hit_path|" + def + "|/.env":       3,
		"probe_hit_path|" + def + "|/.env.local": 1,
		"probe_hit_paths|" + def + "|/.env":      2,
		"probe_hit_denied|" + def + "|/.env":     30,
		"probe_hit_denied|" + def + "|/.git/":    4,
	}
	daily, f := runProbe(t, ch, probeRows(lines, -1), false, 24*time.Hour)
	if !reflect.DeepEqual(daily, want) {
		t.Fatalf("got  %v\nwant %v", daily, want)
	}
	// 時の単位で何回かに分けて読んでも同じ
	hourly, hf := runProbe(t, ch, probeRows(lines, -1), true, 3*time.Hour, 6*time.Hour, 24*time.Hour)
	if !reflect.DeepEqual(hourly, want) {
		t.Fatalf("hourly %v\nwant %v", hourly, want)
	}
	// 書かない監査は値を残さず、クエリの文も本数も同じ
	for h, with := range map[bool]*cwlogstest.Fake{false: f, true: hf} {
		ends := []time.Duration{24 * time.Hour}
		if h {
			ends = []time.Duration{3 * time.Hour, 6 * time.Hour, 24 * time.Hour}
		}
		got, off := runProbe(t, probeHitChecks(nil), probeRows(lines, -1), h, ends...)
		if len(got) != 0 || !reflect.DeepEqual(off.Queries(), with.Queries()) {
			t.Fatalf("hourly=%v: %v\n%v\n%v", h, got, off.Queries(), with.Queries())
		}
	}
}

// 行数の上限で切れた日は印が変わる。日の頭から読む読み方では、1 時間まで分けても当たった時だけ。
func TestProbeHitCut(t *testing.T) {
	ch := probeHitChecks(&config.ProbeHits{Statuses: []int{200}, Severity: "high"})
	def := ProbeHitDef(ch.ProbePaths)
	for _, hourly := range []bool{false, true} {
		got, _ := runProbe(t, ch, probeRows([]probeLine{{1, "200", "/.env", 2}}, 5), hourly, 24*time.Hour)
		if got["probe_hit_read|"+def] != ProbeHitCut || got["probe_hit_status|"+def+"|200|/.env"] != 2 {
			t.Errorf("hourly=%v: read %v, hits %v", hourly, got["probe_hit_read|"+def], got["probe_hit_status|"+def+"|200|/.env"])
		}
	}
}

// 残すパスは接頭辞ごとに名前の順で決まった数まで。種類の数は全部。
func TestProbeHitPathsKept(t *testing.T) {
	var lines []probeLine
	for i := range MaxProbeHitPaths + 7 {
		lines = append(lines, probeLine{2, "200", fmt.Sprintf("/.git/%03d", 100-i), 1})
	}
	ch := probeHitChecks(&config.ProbeHits{Statuses: []int{200}, Severity: "high"})
	def := ProbeHitDef(ch.ProbePaths)
	got, _ := runProbe(t, ch, probeRows(lines, -1), false, 24*time.Hour)
	kept := 0
	for k := range got {
		if strings.HasPrefix(k, "probe_hit_path|") {
			kept++
		}
	}
	if kept != MaxProbeHitPaths || got["probe_hit_paths|"+def+"|/.git/"] != MaxProbeHitPaths+7 || got["probe_hit_path|"+def+"|/.git/074"] != 1 || got["probe_hit_path|"+def+"|/.git/100"] != 0 {
		t.Fatalf("kept %d: %v", kept, got)
	}
}

// 定義の印は、並びでは変わらず、数え方が変われば変わる。重大度では変わらない。
func TestProbeHitDef(t *testing.T) {
	def := func(st []int, sev string, paths ...string) string {
		return ProbeHitDef(probeHitChecks(&config.ProbeHits{Statuses: st, Severity: sev, Paths: paths}).ProbePaths)
	}
	base := def([]int{200, 206}, "high", "/.env", "/.git/")
	if base == "" || base != def([]int{206, 200}, "low", "/.git/", "/.env") || base == def([]int{200}, "high", "/.env", "/.git/") || base == def([]int{200, 206}, "high", "/.env") {
		t.Fatal("definition")
	}
	if ProbeHitDef(probeHitChecks(nil).ProbePaths) != "" {
		t.Fatal("unset")
	}
}
