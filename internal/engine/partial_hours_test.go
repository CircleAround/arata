package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/store"
)

// 途中の時の数 (ADR 0187) の、収集 → 判定 → レポートの通し。値はすべて架空。実 AWS には接続しない。

// partialRun は、14 時と 23 時に利用者 1001 が同じ口へ 1 分に 4 回書き込む 1 日を、間隔 step で 14:30 から次の日の 02:30 まで回し、
// 知らせた物 (時刻・Key の頭・重大度・見出しに途中とあるか) と、残った finding を返す。
func partialRun(t *testing.T, parts string, step time.Duration, resolve bool) (told []string, left map[string]string) {
	t.Helper()
	src := activitySource
	if parts != "" {
		src = strings.Replace(src, "    kind: cloudwatch-logs\n", "    kind: cloudwatch-logs\n    parts: "+parts+"\n", 1)
	}
	profiles := "  fast: { window: 1h, checks: [write_repeat, user_watch] }\nchecks:\n  user_inactive_access: { sources: [web], states: [withdrawn] }\n" +
		"  write_repeat: { sources: [web], min_count: 50, high_count: 200 }\n  user_watch: { users: [{ user: 'user:1001', max_requests: 50 }], severity: medium, countries: [JP], foreign_severity: high }\n"
	h := newHarnessWith(t, src, profiles)
	var ev []cwlogstest.Event
	for _, hh := range []int{14, 23} {
		for i := 0; i < 240; i++ {
			at := time.Date(2026, 10, 21, hh, 0, 5, 0, time.UTC).Add(time.Duration(i) * 15 * time.Second)
			for j, body := range []string{`Started POST "/orders/7/pay" for 10.0.0.9 at x`, "actor kind=user id=1001", "Completed 200 OK"} {
				ev = append(ev, cwlogstest.Event{Time: at.Add(time.Duration(j) * time.Millisecond), Fields: map[string]string{"@message": fmt.Sprintf("I, [x] INFO -- : [q%02d%04d] %s", hh, i, body)}})
			}
		}
	}
	h.logs.On("stats", (&cwlogstest.Sim{Events: ev}).Response(nil))
	from, to := time.Date(2026, 10, 21, 14, 30, 0, 0, time.UTC), time.Date(2026, 10, 22, 2, 30, 0, 0, time.UTC)
	h.now = from
	e := h.open(t)
	for at := from; !at.After(to); at = at.Add(step) {
		h.now = at
		r, err := e.Run(context.Background(), "fast")
		if err != nil {
			t.Fatal(err)
		}
		for i, c := range []string{"new", "changed", "recurred"} {
			list := r.Report.Findings.New
			if i == 1 {
				list = r.Report.Findings.Changed
			} else if i == 2 {
				list = r.Report.Findings.Recurred
			}
			for _, f := range list {
				told = append(told, fmt.Sprintf("%s %s %s %s 途中=%v", at.Format("15:04"), c, f.Check, f.Severity, strings.Contains(f.Summary, "途中")))
				if resolve {
					if _, err := e.SetStatus(context.Background(), f.ID, store.FindingResolved, time.Time{}, StatusOptions{}); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
	}
	left = map[string]string{}
	for _, check := range []string{"write_repeat", "user_watch"} {
		fs, err := e.st.Findings(t.Context(), check, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range fs {
			for _, k := range []string{"reopened", "new_evidence", "evidence_grown"} {
				delete(f.Data, k)
			}
			b, err := json.Marshal(f.Data)
			if err != nil {
				t.Fatal(err)
			}
			left[f.Key] = f.Severity + " " + f.Summary + " " + string(b)
		}
	}
	return told, left
}

// 15 分ごとに回しても、1 時間ごとに 1 時間の部品で回しても、残る見出し・data・重大度が同じ。途中の数が残らない。23 時台は次の日の run で終わる。
func TestPartialHoursInterval(t *testing.T) {
	wantTold, want := partialRun(t, "", time.Hour, false)
	if len(want) != 2 || strings.Contains(fmt.Sprint(want), "partial") || strings.Contains(fmt.Sprint(want, wantTold), "途中=true") || !strings.Contains(fmt.Sprint(want), "時 14・23。最も多い時 240 件") {
		t.Fatalf("%v\n%v", wantTold, want)
	}
	for _, step := range []time.Duration{15 * time.Minute, 30 * time.Minute, time.Hour} {
		told, got := partialRun(t, "15m", step, false)
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s:\n%v\nwant\n%v", step, got, want)
		}
		// 知らせは、初めての new と、重大度の上がった changed だけ
		n := map[string]int{}
		for _, s := range told {
			p := strings.Fields(s)
			n[p[1]+" "+p[2]]++
		}
		if n["new write_repeat"] != 1 || n["new user_watch"] != 1 || n["changed write_repeat"] > 1 || n["changed user_watch"] != 0 || len(n) > 3 {
			t.Errorf("%s: %v", step, told)
		}
		if step == 15*time.Minute && !strings.Contains(strings.Join(told, "\n"), "途中=true") {
			t.Errorf("途中と書いていない: %v", told)
		}
	}
	// 途中で片付けても、同じ時の続きでは知らせず (重大度が上がった時だけ)、数は終わった時の数になる
	told, got := partialRun(t, "15m", 15*time.Minute, true)
	if s := fmt.Sprint(got); strings.Contains(s, "partial") || !strings.Contains(s, `"14":{"count":240`) {
		t.Errorf("%v\n%v", told, got)
	}
}
