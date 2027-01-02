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
	"github.com/CircleAround/arata/internal/store"
)

// action_surge (ADR 0170): クエリ A の口の軸の部品の行だけで、同じ操作をした利用者の数の急増を知らせる (収集 → 日の値 → 判定)。
// クエリの本数も文も、このチェックを書かないときと同じ。値はすべて架空。実 AWS には接続しない。

const actionSurgeOn = `  action_surge:
    sources: [web]
    baseline_days: 14
    min_baseline_days: 7
    actions: [{ use: account_close, window: 60m, min_users: 5, factor: 3, severity: high }, { use: order_cancel, window: 24h, min_users: 5, factor: 3, severity: medium }]
    exempt_users: [{ user: 'user:99', reason: 'monthly batch', expires: '2026-12-31' }]
`

// surgeLog は 2 日ぶんの架空のログ。1 つの要求の行の順は、要求ごとに入れ替わる (actor が Started より先の行もある)。
func surgeLog() []cwlogstest.Event {
	var ev []cwlogstest.Event
	n := 0
	add := func(at time.Time, method, path string, user, status int) {
		n++
		lines := []string{fmt.Sprintf(`Started %s "%s" for 10.0.0.%d at x`, method, path, 1+n%3), fmt.Sprintf("actor kind=user id=%d", user), fmt.Sprintf("Completed %d OK", status)}
		if n%2 == 0 {
			lines[0], lines[1] = lines[1], lines[0]
		}
		for i, body := range lines {
			ev = append(ev, cwlogstest.Event{Time: at.Add(time.Duration(i) * time.Millisecond), Fields: map[string]string{"@message": fmt.Sprintf("I, [x] INFO -- : [r%06d] %s", n, body)}})
		}
	}
	at := func(day, hh, mm int) time.Time { return time.Date(2026, 10, day, hh, mm, 0, 0, time.UTC) }
	for u := 1; u <= 6; u++ {
		add(at(21, 5, 50+3*u), "DELETE", "/account", u, 200)      // 05:53〜06:08 に 6 人 (部品をまたぐ)
		add(at(21, 9, 10*(u%2)+u), "DELETE", "/account", 40, 200) // 1 人が何度も
		add(at(21, 11, u), "DELETE", "/account", 50+u, 422)       // 全部断られた
		add(at(21, 13, u), "GET", "/account", 60+u, 200)          // 見ただけ
		add(at(20, 21, 9*u-5), "POST", fmt.Sprintf("/orders/%d/cancel", u), 10+u, 200)
		add(at(21, 1, 9*u-5), "POST", fmt.Sprintf("/orders/%d/cancel", u), 10+u, 200) // 前の日と同じ人だけ
	}
	add(at(21, 6, 9), "DELETE", "/account", 99, 200) // 除いた利用者
	for u := 1; u <= 5; u++ {
		add(at(21, 15, 9*u), "POST", fmt.Sprintf("/orders/%d/cancel", u), 30+u, 302) // 続きの間に、新しい 5 人
	}
	return ev
}

func surgeHarness(t *testing.T, parts, checks string) *harness {
	t.Helper()
	src := strings.Replace(activitySource, "      signup:\n", followupAuth, 1)
	if parts != "" {
		src = strings.Replace(src, "    kind: cloudwatch-logs\n", "    kind: cloudwatch-logs\n    parts: "+parts+"\n", 1)
	}
	profiles := "  s1h: { window: 1h, checks: [action_surge, write_repeat] }\n  s24h: { window: 24h, checks: [action_surge, write_repeat] }\n" +
		"checks:\n  user_inactive_access: { sources: [web], states: [withdrawn] }\n  write_repeat:\n    sources: [web]\n"
	if checks != "" {
		profiles = withEndpoints(profiles, "  account_close: [{ methods: [DELETE], paths: [/account] }]\n  order_cancel: [{ methods: [POST], paths: ['/orders/:id/cancel'] }]\n")
	}
	h := newHarnessWith(t, src, profiles+checks)
	h.logs.On("stats", (&cwlogstest.Sim{Events: surgeLog()}).Response(nil))
	return h
}

// surgeRun は、profile を from から to まで step ごとに回し、「知らせた」を Key ごとに、最後の data の人数と時刻を添えて並べる。
func surgeRun(t *testing.T, h *harness, profile string, from, to time.Time, step time.Duration) (string, *RunResult) {
	t.Helper()
	h.now = from
	e := h.open(t)
	told, last := map[string]string{}, map[string]string{}
	var r *RunResult
	for at := from; !at.After(to); at = at.Add(step) {
		h.now = at
		var err error
		if r, err = e.Run(context.Background(), profile); err != nil {
			t.Fatal(err)
		}
		fs := r.Report.Findings
		for i, l := range [][]string{{"new"}, {"changed"}, {"recurred"}, {""}} {
			list := fs.New
			switch i {
			case 1:
				list = fs.Changed
			case 2:
				list = fs.Recurred
			case 3:
				list = fs.StillOpen
			}
			for _, f := range list {
				if f.Check != "action_surge" {
					continue
				}
				if s := fmt.Sprint(f.Summary, f.Data); strings.Contains(s, "10.0.0.") || strings.Contains(s, "user:99") {
					t.Fatalf("送り元か、除いた利用者が出た: %s", s)
				}
				if l[0] != "" {
					told[f.Key] += " " + l[0] + ":" + f.Severity
				}
				last[f.Key] = fmt.Sprintf(" %v人 くり返し%v %v", f.Data["users_min"], f.Data["repeat_users"], f.Data["crossed_at"])
			}
		}
	}
	var out []string
	for k, v := range told {
		out = append(out, k+v+last[k])
	}
	sort.Strings(out)
	return strings.Join(out, "\n"), r
}

func surgeTime(day, hh, mm int) time.Time { return time.Date(2026, 10, day, hh, mm, 0, 0, time.UTC) }

// 回し方 (1 時間ごと・6 時間ごと・15 分の部品を 15 分ごと・日次・遅れて 1 度) を変えても、同じ指摘が 1 度ずつ、同じ人数と時刻で出る。
func TestActionSurgeSameForAnySchedule(t *testing.T) {
	want := strings.Join([]string{
		"web|account_close|2026-10-21 new:high 6人 くり返し0 [2026-10-21T06:05:00Z]",
		"web|order_cancel|2026-10-20 new:medium 6人 くり返し0 [2026-10-20T21:40:00Z]",
		"web|order_cancel|2026-10-21 new:medium 5人 くり返し0 [2026-10-21T15:45:00Z]",
	}, "\n")
	for _, x := range []struct {
		name, parts, profile string
		from, to             time.Time
		step                 time.Duration
	}{
		{"1 時間ごと", "", "s1h", surgeTime(20, 20, 30), surgeTime(21, 17, 30), time.Hour},
		{"6 時間ごと", "", "s1h", surgeTime(20, 20, 30), surgeTime(21, 20, 30), 6 * time.Hour},
		{"日次", "", "s24h", surgeTime(20, 20, 30), surgeTime(22, 20, 30), 24 * time.Hour},
		{"遅れて 1 度", "", "s24h", surgeTime(20, 20, 30), surgeTime(21, 18, 30), 22 * time.Hour},
		{"15 分の部品を 15 分ごと", "15m", "s1h", surgeTime(20, 21, 0), surgeTime(21, 16, 15), 15 * time.Minute},
	} {
		t.Run(x.name, func(t *testing.T) {
			got, last := surgeRun(t, surgeHarness(t, x.parts, actionSurgeOn), x.profile, x.from, x.to, x.step)
			if got != want {
				t.Errorf("got\n%s\nwant\n%s\n注記 %v", got, want, last.Report.Coverage.Notes)
			}
		})
	}
}

// 書かなければ skip し、書いてもクエリの本数と文は変わらない。除いた人数は注記に出る。試しの検査として始められる。
func TestActionSurgeKeepsQueriesAndTrial(t *testing.T) {
	at := surgeTime(21, 7, 30)
	off, on := surgeHarness(t, "", ""), surgeHarness(t, "", actionSurgeOn)
	told, r := surgeRun(t, off, "s1h", at, at, time.Hour)
	skipped := false
	for _, s := range r.Report.Coverage.ChecksSkipped {
		skipped = skipped || s.Check == "action_surge" && strings.Contains(s.Reason, "sources is empty")
	}
	if told != "" || !skipped {
		t.Errorf("設定に無いのに出た・skip の理由が無い: %v %+v", told, r.Report.Coverage.ChecksSkipped)
	}
	if told, r = surgeRun(t, on, "s1h", at, at, time.Hour); told == "" || !strings.Contains(strings.Join(r.Report.Coverage.Notes, "\n"), "exempt_users の 1 人") {
		t.Errorf("書いたのに出ない・除いた数が無い: %q %v", told, r.Report.Coverage.Notes)
	}
	if !reflect.DeepEqual(off.logs.Queries(), on.logs.Queries()) {
		t.Error("クエリが変わった")
	}
	h := surgeHarness(t, "", actionSurgeOn)
	p := h.cfg.Profiles["s1h"]
	p.Trial = []string{"action_surge"}
	h.cfg.Profiles["s1h"] = p
	told, r = surgeRun(t, h, "s1h", at, at, time.Hour)
	n := 0
	for _, d := range r.Report.DeferredItems {
		if d.Check == "action_surge" && d.Trial {
			n++
			if v := d.Values; v["users_min"] < v["line"] || v["line"] < 1 || v["users_max"] < v["users_min"] {
				t.Errorf("線を決めるための数: %+v", d)
			}
			if _, ok := d.Values["baseline_days"]; !ok {
				t.Errorf("平常帯の日数が無い: %+v", d)
			}
		}
	}
	if told != "" || n != 2 { // 前の日の部品を読んでいないので、order_cancel は 2 日目の 01 時の 6 人で始まる
		t.Errorf("知らせた %v、試しの観測 %d: %+v", told, n, r.Report.DeferredItems)
	}
}

// 片付けた後: 人が増えただけでは出直さない。同じ日に下回って、また線に届いたら出直す。
func TestActionSurgeAfterResolve(t *testing.T) {
	h := surgeHarness(t, "", actionSurgeOn)
	ev := surgeLog()
	more := func(user, hh, mm int) {
		for i, body := range []string{`Started DELETE "/account" for 10.0.0.9 at x`, fmt.Sprintf("actor kind=user id=%d", user), "Completed 200 OK"} {
			ev = append(ev, cwlogstest.Event{Time: surgeTime(21, hh, mm).Add(time.Duration(i) * time.Millisecond), Fields: map[string]string{"@message": fmt.Sprintf("I, [x] INFO -- : [m%02d%02d%02d] %s", user, hh, mm, body)}})
		}
	}
	for u := 70; u < 75; u++ {
		more(u+10, 6, u-40) // 06:30〜06:34 の 5 人
		more(u, 7, u-69)    // その 5 人が窓に残っている間に増える (線は下回らない)
		more(u, 10, u-69)   // 下回った後に、また届く
	}
	h.logs.On("stats", (&cwlogstest.Sim{Events: ev}).Response(nil))
	h.now = surgeTime(21, 7, 30)
	e := h.open(t)
	classes := ""
	for hh := 7; hh <= 12; hh++ {
		h.now = surgeTime(21, hh, 30)
		r, err := e.Run(context.Background(), "s1h")
		if err != nil {
			t.Fatal(err)
		}
		c := "-"
		for _, f := range r.Report.Findings.New {
			if f.Check == "action_surge" && strings.Contains(f.Key, "account_close") {
				c = "new"
				if _, err := e.SetStatus(context.Background(), f.ID, store.FindingResolved, time.Time{}, StatusOptions{}); err != nil {
					t.Fatal(err)
				}
			}
		}
		for _, f := range r.Report.Findings.Recurred {
			if f.Check == "action_surge" && strings.Contains(f.Key, "account_close") {
				c = fmt.Sprintf("recurred%v", f.Data["crossed_at"])
			}
		}
		classes += fmt.Sprintf("%d:%s ", hh, c)
	}
	if want := "7:new 8:- 9:- 10:- 11:new 12:- "; classes != want {
		t.Errorf("%s, want %s", classes, want)
	}
}

// 攻める側の形: 3 人が 1 日中くり返して、人ごとの時刻の上限 (20 行なら 1 行 250 組) を使い切った後に、線以上の人が 1 回ずつする。黙らず、high で 1 度だけ知らせる。
func TestActionSurgeCannotBeSilenced(t *testing.T) {
	defs, rows := "  account_close: [{ methods: [DELETE], paths: [/account] }]\n", "{ use: account_close, window: 60m, min_users: 5, factor: 3, severity: high }"
	for i := 0; i < 19; i++ {
		name := "act_" + string(rune('a'+i))
		defs += fmt.Sprintf("  %s: [{ methods: [POST], paths: [/%s] }]\n", name, name)
		rows += fmt.Sprintf(", { use: %s, window: 60m, min_users: 5, factor: 3, severity: medium }", name)
	}
	src := strings.Replace(activitySource, "      signup:\n", followupAuth, 1)
	src = strings.Replace(src, "    kind: cloudwatch-logs\n", "    kind: cloudwatch-logs\n    parts: 15m\n", 1)
	profiles := "  s1h: { window: 1h, checks: [action_surge, write_repeat] }\nchecks:\n  user_inactive_access: { sources: [web], states: [withdrawn] }\n  write_repeat:\n    sources: [web]\n" +
		"  action_surge: { sources: [web], baseline_days: 14, min_baseline_days: 7, actions: [" + rows + "] }\n"
	h := newHarnessWith(t, src, withEndpoints(profiles, defs))
	var ev []cwlogstest.Event
	add := func(user int, at time.Time) {
		for i, body := range []string{`Started DELETE "/account" for 10.0.0.9 at x`, fmt.Sprintf("actor kind=user id=%d", user), "Completed 200 OK"} {
			ev = append(ev, cwlogstest.Event{Time: at.Add(time.Duration(i) * time.Millisecond), Fields: map[string]string{"@message": fmt.Sprintf("I, [x] INFO -- : [q%02d%s] %s", user, at.Format("0215"+"04"), body)}})
		}
	}
	for at := surgeTime(21, 0, 5); at.Before(surgeTime(21, 23, 0)); at = at.Add(15 * time.Minute) {
		for u := 1; u <= 3; u++ {
			add(u, at)
		}
	}
	for u := 11; u <= 16; u++ {
		add(u, surgeTime(21, 21, u))
	}
	h.logs.On("stats", (&cwlogstest.Sim{Events: ev}).Response(nil))
	told, r := surgeRun(t, h, "s1h", surgeTime(21, 17, 30), surgeTime(21, 23, 30), 6*time.Hour)
	if want := "web|account_close|2026-10-21 new:high 9人 くり返し<nil> []"; told != want {
		t.Errorf("got %q, want %q\n注記 %v", told, want, r.Report.Coverage.Notes)
	}
	if notes := strings.Join(r.Report.Coverage.Notes, "\n"); !strings.Contains(notes, "組を残していない") {
		t.Errorf("落とした数の注記が無い: %s", notes)
	}
}
