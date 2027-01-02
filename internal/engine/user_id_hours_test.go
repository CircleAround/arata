package engine

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/checks"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/report"
)

// user_id_enumeration.hourly (ADR 0164): 時の部品の U2 を読み、60 分の窓で知らせる (収集 → 日の値 → 判定)。値はすべて架空。実 AWS には接続しない。

const userIDHourProfiles = `  uhourly: { window: 1h, min_severity: high, checks: [user_id_enumeration] }
  udaily: { window: 24h, checks: [user_id_enumeration, user_denied] }
`

const userIDHourChecks = userProbeChecks + "    hourly: { min_distinct: 40 }\n"

func TestUserIDHourPartKinds(t *testing.T) {
	h := newHarnessWith(t, userProbeSource(t, false), userProbeChecks)
	web := h.cfg.Sources[1]
	if has(partKindsOf(h.cfg, web), record.KindHTTPUserIDs) {
		t.Fatal("hourly を書かないソースは http_user_ids を出さない")
	}
	h = newHarnessWith(t, userProbeSource(t, false), userIDHourChecks)
	if !has(partKindsOf(h.cfg, h.cfg.Sources[1]), record.KindHTTPUserIDs) || !has(kindsOf(h.cfg, h.cfg.Sources[1]), record.KindHTTPUserIDs) {
		t.Fatal("hourly を書いたソースは http_user_ids を時の部品で出す")
	}
}

// userIDHourLog は user:42 が 05 時に 60 の異なる ID を開いた (3 つだけ成功) ログ。ほかに user:43 のふつうの閲覧。
func userIDHourLog() []cwlogstest.Event {
	var ev []cwlogstest.Event
	n := 0
	add := func(at time.Time, user string, id, status int) {
		n++
		for i, body := range []string{fmt.Sprintf(`Started GET "/orders/%d" for 10.0.0.7 at x`, id), "actor kind=user id=" + user, fmt.Sprintf("Completed %d OK", status)} {
			ev = append(ev, cwlogstest.Event{Time: at.Add(time.Duration(i) * time.Millisecond), Fields: map[string]string{"@message": fmt.Sprintf("I, [x] INFO -- : [r%06d] %s", n, body)}})
		}
	}
	for hr := 0; hr < 10; hr++ {
		add(time.Date(2026, 10, 21, hr, 5, 0, 0, time.UTC), "43", 1, 200)
	}
	for i := 0; i < 60; i++ {
		status := 403
		if i%20 == 9 {
			status = 200
		}
		add(time.Date(2026, 10, 21, 5, 0, i*40, 0, time.UTC), "42", 5001+i, status)
	}
	return ev
}

func TestUserIDHourEndToEnd(t *testing.T) {
	const key = "hourly|web|user:42|2026-10-21|/orders/:id"
	h := newHarnessWith(t, userProbeSource(t, false), userIDHourProfiles+userIDHourChecks)
	h.logs.On("stats", (&cwlogstest.Sim{Events: userIDHourLog()}).Response(nil))
	e := h.open(t)
	run := func(profile string) *RunResult {
		t.Helper()
		r, err := e.Run(context.Background(), profile)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	keys := func(fs []report.Finding) string {
		var out []string
		for _, f := range fs {
			if f.Check == "user_id_enumeration" {
				out = append(out, f.Key+":"+f.Severity)
			}
		}
		return strings.Join(out, ",")
	}
	h.now = time.Date(2026, 10, 21, 5, 30, 0, 0, time.UTC)
	if r := run("uhourly"); keys(r.Report.Findings.New) != "" {
		t.Fatalf("05 時を読む前に知らせた: %+v", r.Report.Findings.New)
	}
	h.now = time.Date(2026, 10, 21, 6, 30, 0, 0, time.UTC)
	r := run("uhourly")
	if got := keys(r.Report.Findings.New); got != key+":high" {
		t.Fatalf("起きた次の毎時の回: %q\n%+v", got, r.Report.Coverage)
	}
	if md := r.Report.Markdown(); strings.Contains(md, "5001") || !strings.Contains(md, "60 の異なる ID") {
		t.Fatalf("report.md:\n%s", md)
	}
	// 後の毎時と、日次の回でも、知らせ直さない
	h.now = h.now.Add(time.Hour)
	for _, p := range []string{"uhourly", "udaily"} {
		r = run(p)
		if got := keys(r.Report.Findings.New) + keys(r.Report.Findings.Changed) + keys(r.Report.Findings.Recurred); got != "" {
			t.Fatalf("%s: 知らせ直した %q", p, got)
		}
	}
	if !strings.Contains(strings.Join(r.Report.Coverage.Notes, "\n"), "あと 7 日") {
		t.Fatalf("日の判定の蓄積待ちの注記が無い: %v", r.Report.Coverage.Notes)
	}
	// 日次の U2 は流れない。部品の U2 は、読んだ時を読み直さない
	hours := map[string]int{}
	for _, in := range h.logs.Started {
		q := *in.QueryString
		if strings.Contains(q, "by day, user_kind, user_id, tpl, tid") {
			t.Fatal("日次の U2 が流れた")
		}
		if strings.Contains(q, "by t, user_kind, user_id, tpl, tid") {
			hours[time.Unix(*in.StartTime, 0).UTC().Format("02T15")]++
		}
	}
	for hr := 0; hr < 7; hr++ {
		if k := fmt.Sprintf("21T%02d", hr); hours[k] != 1 {
			t.Fatalf("%s 時の部品を %d 回読んだ: %v", k, hours[k], hours)
		}
	}
	for k, n := range hours {
		if n != 1 {
			t.Fatalf("%s 時の部品を %d 回読んだ: %v", k, n, hours)
		}
	}
}

// hourly を書いても、毎時のプロファイルに入っていなければ翌朝まで鳴らない。config check が知らせる。
func TestUserIDHourNotice(t *testing.T) {
	notice := func(profiles, params string) string {
		h := newHarnessWith(t, userProbeSource(t, false), profiles+params)
		return UserIDHourNotice(h.cfg, checks.NewRegistryFor(h.cfg.Checks))
	}
	if got := notice("", userProbeChecks); got != "" {
		t.Fatalf("hourly を書いていない: %q", got)
	}
	if got := notice("", userIDHourChecks); !strings.Contains(got, "24 時間より短い") {
		t.Fatalf("日次だけ: %q", got)
	}
	if got := notice(userIDHourProfiles, userIDHourChecks); got != "" {
		t.Fatalf("毎時にもある: %q", got)
	}
	if got := notice("  uhourly: { window: 1h, checks: [user_id_enumeration] }\n", userIDHourChecks); got != "" {
		t.Fatalf("%q", got)
	}
}

func TestDoctorUserIDHourCost(t *testing.T) {
	h := newHarnessWith(t, userProbeSource(t, false), userIDHourProfiles+userIDHourChecks)
	h.logs.LogGroups = []string{"prod-app"}
	h.logs.On("ispresent", cwlogstest.Response{Rows: []map[string]string{cwlogstest.Rows("@message", "x", "arata_matched", "1")}})
	for _, r := range Doctor(context.Background(), h.cfg, h.deps, time.Hour).Rows {
		if r.Source == "web" && r.Item == "user_ids_cost" {
			for _, want := range []string{"user_id_hours", "1 日分", "uhourly"} {
				if !strings.Contains(r.Detail, want) {
					t.Errorf("user_ids_cost に %q が無い: %s", want, r.Detail)
				}
			}
			return
		}
	}
	t.Fatal("user_ids_cost の行が無い")
}
