package engine

import (
	"context"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
)

// page_harvest (ADR 0183): 毎時のクエリは足さず、度数の部品で怪しい時間だけを引き直して知らせる (収集 → 日の値 → 判定)。
// 値はすべて架空。実 AWS には接続しない。

const harvestOn = `  page_harvest: { sources: [waf], endpoints: [public_pages], window: 60m, min_count: 600, factor: 5, baseline_days: 2, max_lookups: 3 }
`

func harvestLine(at time.Time, ip, action string, n int) cwlogstest.Event {
	return cwlogstest.Event{Time: at, N: n, Fields: map[string]string{"action": action, "terminatingRuleId": "Default_Action", "httpRequest.clientIp": ip, "httpRequest.uri": "/items/3",
		"httpRequest.httpMethod": "GET", "webaclId": "arn:aws:wafv2:ap-northeast-1:ffffffffffff:regional/webacl/prod/x", "@message": `{"labels":[]}`}}
}

func harvestLog() []cwlogstest.Event {
	var ev []cwlogstest.Event
	steady := func(at time.Time, ip string, n, count int) {
		for i := range count {
			ev = append(ev, harvestLine(at.Add(time.Duration(5*i+1)*time.Minute), ip, "ALLOW", n))
		}
	}
	for h := 0; h < 60; h++ { // ふつうの人
		ev = append(ev, harvestLine(surgeTime(20, h, 7), "198.51.100.1", "ALLOW", 3))
	}
	steady(surgeTime(21, 1, 30), "198.51.100.9", 60, 12)   // 時をまたぐ
	steady(surgeTime(21, 23, 30), "198.51.100.10", 60, 12) // 日をまたぐ
	return append(ev, harvestLine(surgeTime(21, 5, 1), "198.51.100.66", "BLOCK", 9000))
}

func harvestHarness(t *testing.T, profile, checks string) *harness {
	t.Helper()
	src := strings.Replace(wafSources, "    format: wafv2\n", "    format: wafv2\n    collect: hourly\n", 1)
	p := "  s1h: { window: 1h, checks: [" + profile + "] }\n  s24h: { window: 24h, checks: [" + profile + "] }\nchecks:\n"
	if checks != "" {
		p = withEndpoints(p, "  public_pages: [{ methods: [GET], paths: [/items, '/items/:id'] }]\n")
	}
	p += "" + checks
	h := newHarnessWith(t, src, p)
	h.logs.On("stats", (&cwlogstest.Sim{Events: harvestLog()}).Response(func(map[string]string) bool { return true }))
	h.logs.On("as c10", (&cwlogstest.Sim{Events: harvestLog()}).Response(func(r map[string]string) bool { return r["action"] == "ALLOW" && r["method"] == "GET" }))
	return h
}

func harvestRun(t *testing.T, h *harness, profile string, from, to time.Time, step time.Duration) ([]string, []string, int) {
	t.Helper()
	h.now = from
	e := h.open(t)
	var told, notes []string
	for at := from; !at.After(to); at = at.Add(step) {
		h.now = at
		r, err := e.Run(context.Background(), profile)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range r.Report.Findings.New {
			if f.Check == "page_harvest" {
				told = append(told, fmt.Sprintf("%s %s", f.Key, f.Severity))
			}
		}
		for _, f := range r.Report.Findings.Recurred {
			if f.Check == "page_harvest" {
				told = append(told, "2 度目: "+f.Key)
			}
		}
		for _, n := range r.Report.Coverage.Notes {
			if strings.HasPrefix(n, "page_harvest") {
				notes = append(notes, n)
			}
		}
	}
	n := 0
	for _, q := range h.logs.Queries() {
		if strings.Contains(q, "as c10") {
			n++
		}
	}
	sort.Strings(told)
	return told, notes, n
}

// 回し方を変えても、同じ送り元を 1 度ずつ知らせ、引き直した時間の数も同じ。
func TestPageHarvestSameForAnySchedule(t *testing.T) {
	want := []string{"waf|198.51.100.10|2026-10-21 medium", "waf|198.51.100.9|2026-10-21 medium"}
	for _, x := range []struct {
		name, profile string
		from, to      time.Time
		step          time.Duration
	}{
		{"1 時間ごと", "s1h", surgeTime(20, 22, 30), surgeTime(22, 3, 30), time.Hour},
		{"6 時間ごと", "s1h", surgeTime(20, 22, 30), surgeTime(22, 4, 30), 6 * time.Hour},
		{"日次", "s24h", surgeTime(20, 22, 30), surgeTime(22, 22, 30), 24 * time.Hour},
	} {
		t.Run(x.name, func(t *testing.T) {
			told, notes, n := harvestRun(t, harvestHarness(t, "page_harvest", harvestOn), x.profile, x.from, x.to, x.step)
			// 21 日は 01・02・05 時 (05 時は止めた要求だけ) で上限の 3 回。23 時は引けない
			if n != 4 || !strings.Contains(strings.Join(notes, "\n"), "ほかに 1 つある") {
				t.Fatalf("引き直し %d 回\n%s", n, strings.Join(notes, "\n"))
			}
			if !reflect.DeepEqual(told, want[1:]) {
				t.Errorf("got %q", told)
			}
			// 上限に余裕があれば、日をまたぐ動きも始まった日の 1 件になる
			told, _, n = harvestRun(t, harvestHarness(t, "page_harvest", strings.Replace(harvestOn, "max_lookups: 3", "max_lookups: 6", 1)), x.profile, x.from, x.to, x.step)
			if n != 5 || !reflect.DeepEqual(told, want) {
				t.Errorf("引き直し %d 回, got %q", n, told)
			}
		})
	}
}

// 書かなければ、流す文は 1 つも変わらない。静かな日は、書いても変わらない。
func TestPageHarvestAddsNoHourlyQuery(t *testing.T) {
	run := func(profile, checks string, to time.Time) []string {
		h := harvestHarness(t, profile, checks)
		harvestRun(t, h, "s1h", surgeTime(20, 22, 30), to, time.Hour)
		return h.logs.Queries()
	}
	if off, on := run("waf_block_trend", "", surgeTime(21, 1, 30)), run("waf_block_trend, page_harvest", harvestOn, surgeTime(21, 1, 30)); !reflect.DeepEqual(off, on) {
		t.Fatalf("静かな間の文が変わった: %d 本 → %d 本", len(off), len(on))
	}
}

// doctor: 引き直しの文を queries の行で確かめ、いちばん多い日の費用を cost の行に出す。
func TestDoctorPageHarvest(t *testing.T) {
	h := harvestHarness(t, "page_harvest", harvestOn)
	h.logs.LogGroups = []string{"aws-waf-logs-prod"}
	h.logs.On("ispresent", cwlogstest.Response{Rows: []map[string]string{cwlogstest.Rows("@message", "x", "arata_matched", "1")}})
	seen := 0
	for _, r := range Doctor(context.Background(), h.cfg, h.deps, time.Hour).Rows {
		switch r.Source + "/" + r.Item {
		case "waf/queries":
			seen++
			if r.Status != DoctorOK || !strings.Contains(r.Detail, "page_harvest") {
				t.Errorf("%+v", r)
			}
		case "waf/cost":
			seen++
			if !strings.Contains(r.Detail, "page_harvest の引き直し: 1 日に最大 3 回 × 1 時間") {
				t.Errorf("%+v", r)
			}
		}
	}
	if seen != 2 {
		t.Fatalf("行が無い: %d", seen)
	}
}
