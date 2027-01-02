package engine

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
)

// action_surge で数えた人を、怪しいログインの有無で分ける (ADR 0173。収集 → 日の値 → 判定)。回し方を変えても同じ数で、クエリは増えない。値はすべて架空。

const surgeMarked = actionSurgeOn + `  login_followup:
    sources: [web]
    marks: [foreign, new_source]
    countries: [JP]
    heavy: [email_change]
ip_orgs: ip-orgs.tsv
`

// markedLog は、6 人が 05:53〜06:08 に退会するログ。1・2 は国の外から、4・6 は国内の初めての会社から先にログインし、3 はログインが無く、5 は退会の後に国の外からログインした。
// 1 つの要求の行の順は、要求ごとに入れ替わる。
func markedLog() []cwlogstest.Event {
	var ev []cwlogstest.Event
	n := 0
	add := func(at time.Time, method, path, ip, who string, status int) {
		n++
		lines := []string{fmt.Sprintf(`Started %s "%s" for %s at x`, method, path, ip), who, fmt.Sprintf("Completed %d OK", status)}
		if n%2 == 0 {
			lines[0], lines[1] = lines[1], lines[0]
		}
		for i, body := range lines {
			ev = append(ev, cwlogstest.Event{Time: at.Add(time.Duration(i) * time.Millisecond), Fields: map[string]string{"@message": fmt.Sprintf("I, [x] INFO -- : [r%06d] %s", n, body)}})
		}
	}
	login := func(mm, user int, ip string) {
		add(surgeTime(21, 5, mm), "POST", "/login", ip, fmt.Sprintf("auth result=success kind=user id=%d via=password", user), 302)
	}
	login(40, 1, "10.5.1.9")
	login(50, 2, "10.5.2.9")
	login(41, 4, "10.1.4.9")
	login(52, 6, "10.1.6.9")
	for u := 1; u <= 6; u++ {
		add(surgeTime(21, 5, 50+3*u), "DELETE", "/account", fmt.Sprintf("10.1.%d.9", u), fmt.Sprintf("actor kind=user id=%d", u), 200)
	}
	add(surgeTime(21, 6, 30), "POST", "/login", "10.5.5.9", "auth result=success kind=user id=5 via=password", 302)
	return ev
}

func markedHarness(t *testing.T, parts, checks string) *harness {
	t.Helper()
	src := strings.Replace(activitySource, "      signup:\n", followupAuth, 1)
	if parts != "" {
		src = strings.Replace(src, "    kind: cloudwatch-logs\n", "    kind: cloudwatch-logs\n    parts: "+parts+"\n", 1)
	}
	profiles := withEndpoints("  s1h: { window: 1h, checks: [action_surge, write_repeat, login_followup] }\n  s24h: { window: 24h, checks: [action_surge, write_repeat, login_followup] }\n"+
		"checks:\n  user_inactive_access: { sources: [web], states: [withdrawn], after_reset: { email_change: [email] } }\n  write_repeat:\n    sources: [web]\n",
		"  account_close: [{ methods: [DELETE], paths: [/account] }]\n  order_cancel: [{ methods: [POST], paths: ['/orders/:id/cancel'] }]\n  email: [{ methods: [PATCH], paths: [/account/email] }]\n")
	h := newHarnessWith(t, src, profiles+checks)
	if strings.Contains(checks, "ip_orgs") {
		writeOrgs(t, h, "2026-10")
	}
	h.logs.On("stats", (&cwlogstest.Sim{Events: markedLog()}).Response(nil))
	return h
}

func TestActionSurgeMarksAnySchedule(t *testing.T) {
	counts := func(r *RunResult) string {
		for _, f := range append(append(r.Report.Findings.New, r.Report.Findings.Changed...), r.Report.Findings.StillOpen...) {
			if f.Check == "action_surge" {
				return fmt.Sprint(f.Key, f.Data["users_min"], f.Data["marked_users"], f.Data["strongly_marked_users"], f.Data["unmarked_users"], f.Data["unknown_users"], f.Data["marked_unknown"])
			}
		}
		return ""
	}
	// 1・2 は印がある。4・6 は、いつもの送り元の表が若く、初めての会社かが分からない。3 と 5 は、操作の前に怪しいログインが無い
	want := fmt.Sprint("web|account_close|2026-10-21", 6, 2, 2, 2, 2, nil)
	for _, x := range []struct {
		name, parts, profile string
		from, to             time.Time
		step                 time.Duration
	}{
		{"1 時間ごと", "", "s1h", surgeTime(21, 3, 30), surgeTime(21, 10, 30), time.Hour},
		{"日次", "", "s24h", surgeTime(20, 20, 30), surgeTime(21, 20, 30), 24 * time.Hour},
		{"15 分の部品を 15 分ごと", "15m", "s1h", surgeTime(21, 4, 0), surgeTime(21, 7, 45), 15 * time.Minute},
	} {
		told, r := surgeRun(t, markedHarness(t, x.parts, surgeMarked), x.profile, x.from, x.to, x.step)
		if got := counts(r); got != want || strings.Count(told, "new:") != 1 || strings.Contains(told, "changed") {
			t.Errorf("%s: %s, want %s\n%s", x.name, got, want, told)
		}
	}
	// login_followup を書かない監査: 0 ではなく理由。クエリは同じ
	at := surgeTime(21, 7, 30)
	on, off := markedHarness(t, "", surgeMarked), markedHarness(t, "", actionSurgeOn)
	surgeRun(t, on, "s24h", at, at, time.Hour)
	_, r := surgeRun(t, off, "s24h", at, at, time.Hour)
	if got := counts(r); got != fmt.Sprint("web|account_close|2026-10-21", 6, nil, nil, nil, nil, "login_followup_off") {
		t.Errorf("書かない監査: %s", got)
	}
	if !reflect.DeepEqual(on.logs.Queries(), off.logs.Queries()) {
		t.Error("クエリが変わった")
	}
}
