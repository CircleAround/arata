package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
)

const earlyProfiles = `  hourly:
    window: 1h
    min_severity: high
    checks: [root_usage, waf_collateral]
endpoints:
  payment-notify: [{ methods: [POST], paths: [/webhooks/payment] }]
checks:
  waf_collateral: { endpoints: [{ use: payment-notify, severity: high }] }
`

func earlySources(parts string) string {
	return strings.Replace(wafSources, "    format: wafv2\n", "    format: wafv2\n    collect: hourly\n"+parts, 1)
}

// 収集から判定まで (ADR 0190): parts: 15m なら、終わっていない時の巻き添えを途中の印を付けて知らせ、読み終えたら、1 時間の部品で読んだ時と同じ内容になる。
// 値はすべて架空。実 AWS には接続しない。
func TestWAFEarlyEndToEnd(t *testing.T) {
	type bucket struct {
		Count   float64 `json:"count"`
		Partial bool    `json:"partial"`
		Minutes float64 `json:"minutes"`
	}
	// run は ends の順に毎時の run を流し、最後の回の、09 時の内訳・見出し・data を返す。
	run := func(parts string, ends ...string) (bucket, string, string) {
		h := newHarnessWith(t, earlySources(parts), earlyProfiles)
		// 15 分ごとに、通知の入口への POST を 2 件止める。09 時だけ
		rows := func(col string, more ...string) cwlogstest.Response {
			return cwlogstest.Response{RowsFor: func(in *cwl.StartQueryInput) []map[string]string {
				from, to := time.Unix(aws.ToInt64(in.StartTime), 0).UTC(), time.Unix(aws.ToInt64(in.EndTime)+1, 0).UTC()
				n := fmt.Sprint(int(to.Sub(from)/(15*time.Minute)) * 2)
				if from.Hour() != 9 && col == "waf_actions" {
					return nil
				}
				return []map[string]string{cwlogstest.Rows(append([]string{"day", from.Truncate(time.Hour).Format("2006-01-02 15:04:05.000"), "acl", "prod-waf",
					"rule", "block-example", "action", "BLOCK", col, n, "lines_matched", n}, more...)...)}
			}}
		}
		h.logs.On("as lines_total", rows("lines_total"))
		h.logs.On(`filter action = "BLOCK" or`, rows("waf_actions", "method", "POST", "path", "/webhooks/payment", "ip", "192.0.2.10"))
		e := h.open(t)
		var title, data string
		var out bucket
		for _, end := range ends {
			at, err := time.Parse("15:04", end)
			if err != nil {
				t.Fatal(err)
			}
			h.now = time.Date(2026, 10, 21, at.Hour(), at.Minute(), 0, 0, time.UTC)
			if _, err := e.Run(context.Background(), "hourly"); err != nil {
				t.Fatal(err)
			}
			fs, err := e.Store().Findings(context.Background(), "waf_collateral", nil)
			if err != nil || len(fs) > 1 {
				t.Fatal(err, fs)
			}
			for _, f := range fs {
				b, err := json.Marshal(f.Data)
				if err != nil {
					t.Fatal(err)
				}
				var d struct {
					ByHour map[string]bucket `json:"by_hour"`
				}
				if err := json.Unmarshal(b, &d); err != nil || len(d.ByHour) != 1 {
					t.Fatalf("%v %s", err, b)
				}
				title, data, out = f.Summary, string(b), d.ByHour["09"]
			}
		}
		return out, title, data
	}
	half, title, _ := run("    parts: 15m\n", "09:05", "09:35")
	if half != (bucket{4, true, 30}) || !strings.Contains(title, "途中") {
		t.Errorf("途中の時: %+v %s", half, title)
	}
	none, _, data := run("", "09:05", "09:35")
	if data != "" {
		t.Errorf("1 時間の部品では、時が終わるまで知らせない: %+v", none)
	}
	_, wantTitle, want := run("", "09:05", "10:05")
	done, title, data := run("    parts: 15m\n", "09:05", "09:35", "09:50", "10:05")
	if done != (bucket{8, false, 0}) || title != wantTitle || data != want {
		t.Errorf("読み終えた時:\n got %s %s\nwant %s %s", title, data, wantTitle, want)
	}
}

// doctor の費用の行に、増える本数を出す。parts を書かなければ何も出さない。
func TestDoctorWAFEarlyCost(t *testing.T) {
	for parts, want := range map[string]bool{"": false, "    parts: 15m\n": true} {
		h := newHarnessWith(t, earlySources(parts), earlyProfiles)
		h.logs.LogGroups = []string{"aws-waf-logs-prod"}
		h.logs.On("ispresent", cwlogstest.Response{Rows: []map[string]string{cwlogstest.Rows("@message", "x", "arata_matched", "1")}})
		found := false
		for _, r := range Doctor(context.Background(), h.cfg, h.deps, time.Hour).Rows {
			if r.Source == "waf" && r.Item == "cost" {
				found = true
				if got := strings.Contains(r.Detail, "クエリが 1 日に最大 144 本増える"); got != want || strings.Contains(r.Detail, "ADR 0190") != want {
					t.Errorf("%q: %s", parts, r.Detail)
				}
			}
		}
		if !found {
			t.Errorf("%q: cost の行が無い", parts)
		}
	}
}
