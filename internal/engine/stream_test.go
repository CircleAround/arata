package engine

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/codes"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/report"
)

// 決定 (ADR 0097): 同じロググループ (同じリージョン) を読むほかの cloudwatch-logs のソースの stream_prefix を、外に数えない接頭辞として渡す。
func TestStreamSiblings(t *testing.T) {
	src := func(id, group, region, prefix string) config.Source {
		return config.Source{ID: id, Kind: config.KindCloudWatchLogs, LogGroup: group, Regions: []string{region}, StreamPrefix: prefix}
	}
	srcs := []config.Source{
		src("web", "prod-app", "ap-northeast-1", "web/"),
		src("proxy", "prod-app", "ap-northeast-1", "proxy/"),
		src("all", "prod-app", "ap-northeast-1", ""),
		src("other-group", "prod-nginx-access", "ap-northeast-1", "x/"),
		src("other-region", "prod-app", "us-east-1", "y/"),
		{ID: "trail", Kind: config.KindCloudTrailLookup, LogGroup: "prod-app", Regions: []string{"ap-northeast-1"}},
	}
	if got, want := streamSiblings(srcs, srcs[0]), []string{"proxy/", ""}; !reflect.DeepEqual(got, want) {
		t.Fatalf("siblings %q, want %q", got, want)
	}
	if got := streamSiblings(srcs, srcs[3]); len(got) != 0 {
		t.Fatalf("no siblings: %q", got)
	}
}

// 外の行の数と、下限を超えた日があれば code を report に移す。窓に中の行が無くても (外に全部移った) 出す。
// init は日ごとの数を足し、code は残す (解釈率の code は計算し直すが、外の code は消さない)。
func TestFormatCoverageStreamOutside(t *testing.T) {
	e := &Engine{}
	fc := e.formatCoverage(context.Background(), collect.FormatStats{Source: "web", OutsideMatched: 300, OutsideDays: []string{"2026-10-21"}}, nil, "")
	if fc.OutsideMatched != 300 || fc.OutsideCode != codes.StreamPrefixOutside || fc.MatchRate != nil {
		t.Fatalf("coverage: %+v", fc)
	}
	fc = e.formatCoverage(context.Background(), collect.FormatStats{Source: "web", OutsideMatched: 5}, nil, "")
	if fc.OutsideMatched != 5 || fc.OutsideCode != "" {
		t.Fatalf("below the floor: %+v", fc)
	}
	got := formatTotals(map[string]*report.FormatCoverage{"web": {Source: "web", Total: 10, Matched: 10, OutsideMatched: 300, OutsideCode: codes.StreamPrefixOutside, Code: "FORMAT_DRIFT"}})
	if len(got) != 1 || got[0].OutsideCode != codes.StreamPrefixOutside || got[0].OutsideMatched != 300 || got[0].Code != "" {
		t.Fatalf("totals: %+v", got)
	}
}

const streamSources = `  - { id: web, kind: cloudwatch-logs, log_group: prod-nginx-access, format: nginx_access, stream_prefix: web/ }
  - { id: proxy, kind: cloudwatch-logs, log_group: prod-nginx-access, format: nginx_access, stream_prefix: proxy/ }
`

func streamDoctor(t *testing.T, rows []map[string]string) *DoctorRow {
	t.Helper()
	h := newHarnessWith(t, streamSources, "")
	h.logs.LogGroups = []string{"prod-nginx-access"}
	h.logs.On("sort @timestamp desc", doctorSample(95, 5))
	h.logs.On("by arata_stream_head", cwlogstest.Response{Rows: rows})
	res := Doctor(t.Context(), h.cfg, h.deps, 24*time.Hour)
	for i, r := range res.Rows {
		if r.Source == "web" && r.Item == "stream_prefix" {
			return &res.Rows[i]
		}
	}
	t.Fatalf("stream_prefix の行が無い: %+v", res.Rows)
	return nil
}

// 決定 (ADR 0097): doctor は stream_prefix のあるソースで、接頭辞 (最初の `/` まで) ごとに形式に合う行を数え、外の接頭辞を名前で示す。
// 同じロググループのほかのソースの接頭辞 (proxy/) は外に数えない。
func TestDoctorStreamPrefix(t *testing.T) {
	row := streamDoctor(t, []map[string]string{
		{"arata_stream_head": "web/", "lines_total": "1000", "lines_matched": "990"},
		{"arata_stream_head": "web-arm64/", "lines_total": "1500", "lines_matched": "1490"},
		{"arata_stream_head": "proxy/", "lines_total": "50", "lines_matched": "50"},
	})
	if row.Status != DoctorWarn || row.Code != codes.StreamPrefixOutside || !strings.Contains(row.Detail, "web-arm64/ 1490 行") || strings.Contains(row.Detail, "proxy/ ") {
		t.Fatalf("row: %+v", row)
	}
	row = streamDoctor(t, []map[string]string{{"arata_stream_head": "web/", "lines_total": "1000", "lines_matched": "990"}})
	if row.Status != DoctorOK {
		t.Fatalf("row: %+v", row)
	}
}

// stream_prefix が `/` を含むときも、外を見落とさない (接頭辞を取る深さを合わせる)。判別できない接頭辞だけが残るときは ok にしない。
func TestDoctorStreamPrefixDeep(t *testing.T) {
	row := streamDoctor(t, []map[string]string{
		{"arata_stream_head": "web/", "lines_total": "10", "lines_matched": "10"},
		{"arata_stream_head": "we", "lines_total": "4", "lines_matched": "4"},
	})
	if row.Status != DoctorWarn || row.Code != "" || !strings.Contains(row.Detail, "判別できない") || !strings.Contains(row.Detail, "we 4 行") {
		t.Fatalf("unknown only: %+v", row)
	}
	h := newHarnessWith(t, `  - { id: web, kind: cloudwatch-logs, log_group: prod-nginx-access, format: nginx_access, stream_prefix: app/web/ }
`, "")
	h.logs.LogGroups = []string{"prod-nginx-access"}
	h.logs.On("sort @timestamp desc", doctorSample(95, 5))
	h.logs.On("by arata_stream_head", cwlogstest.Response{Rows: []map[string]string{
		{"arata_stream_head": "app/web/", "lines_total": "0", "lines_matched": "0"},
		{"arata_stream_head": "app/web-x/", "lines_total": "6350", "lines_matched": "6350"},
	}})
	res := Doctor(t.Context(), h.cfg, h.deps, 24*time.Hour)
	for _, r := range res.Rows {
		if r.Source == "web" && r.Item == "stream_prefix" {
			if r.Status != DoctorWarn || r.Code != codes.StreamPrefixOutside || !strings.Contains(r.Detail, "app/web-x/ 6350 行") {
				t.Fatalf("deep prefix: %+v", r)
			}
			return
		}
	}
	t.Fatalf("stream_prefix の行が無い: %+v", res.Rows)
}
