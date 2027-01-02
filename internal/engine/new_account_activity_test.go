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

// new_account_activity (ADR 0174): クエリ A の部品の行 (登録の行と口の軸) だけで、登録したての利用者の早すぎる操作を知らせる (収集 → 日の値 → 判定)。
// クエリの本数も文も、このチェックを書かないときと同じ。値はすべて架空。実 AWS には接続しない。

const newAccountOn = `  new_account_activity:
    sources: [web]
    max_findings_per_day: 2
    actions:
      - { use: payout_request, within: 24h, min_count: 1, severity: high }
      - { use: message_send, within: 60m, min_count: 5, severity: high }
      - { use: card_register, within: 24h, min_count: 1, severity: medium }
`

// newAccountLog は架空のログを貯める。1 つの要求の行の順は、要求ごとに入れ替わる。
type newAccountLog struct {
	ev []cwlogstest.Event
	n  int
	ip string // 空なら、要求ごとに変わる
}

func (l *newAccountLog) add(at time.Time, path, line string, status int) {
	l.n++
	ip := l.ip
	if ip == "" {
		ip = fmt.Sprintf("10.0.0.%d", 1+l.n%3)
	}
	lines := []string{fmt.Sprintf(`Started POST "%s" for %s at x`, path, ip), line, fmt.Sprintf("Completed %d OK", status)}
	if l.n%2 == 0 {
		lines[0], lines[1] = lines[1], lines[0]
	}
	for i, body := range lines {
		l.ev = append(l.ev, cwlogstest.Event{Time: at.Add(time.Duration(i) * time.Millisecond), Fields: map[string]string{"@message": fmt.Sprintf("I, [x] INFO -- : [n%06d] %s", l.n, body)}})
	}
}

func (l *newAccountLog) signup(at time.Time, user int) {
	l.add(at, "/users", fmt.Sprintf("signup result=success kind=user id=%d via=form", user), 302)
}

func (l *newAccountLog) act(at time.Time, path string, user, status int) {
	l.add(at, path, fmt.Sprintf("actor kind=user id=%d", user), status)
}

func newAccountEvents() *newAccountLog {
	l := &newAccountLog{}
	l.signup(surgeTime(20, 22, 0), 42)
	l.signup(surgeTime(20, 23, 30), 43)
	for i := 1; i <= 5; i++ {
		l.act(surgeTime(20, 22, 10*i), fmt.Sprintf("/rooms/%d/messages", i), 42, 200)
		l.act(surgeTime(20, 23, 32).Add(time.Duration(i)*8*time.Minute), "/rooms/9/messages", 43, 302) // 日と部品をまたぐ (5 回目は 00:12)
	}
	for u := 60; u <= 63; u++ { // medium の 4 人 (枠は 2)
		l.signup(surgeTime(21, 3, u-50), u)
		l.act(surgeTime(21, 3, u-30), "/cards", u, 200)
	}
	l.signup(surgeTime(21, 5, 50), 41)
	l.act(surgeTime(21, 6, 10), "/payouts", 41, 200)
	l.act(surgeTime(21, 7, 10), "/payouts", 41, 200) // 2 回目では知らせ直さない
	l.signup(surgeTime(21, 8, 0), 44)
	for i := 1; i <= 4; i++ {
		l.act(surgeTime(21, 8, 5*i), "/rooms/3/messages", 44, 200) // 4 回だけ
	}
	l.act(surgeTime(21, 8, 30), "/rooms/3/messages", 44, 422) // 断られた
	l.act(surgeTime(21, 9, 1), "/rooms/3/messages", 44, 200)  // within の外
	l.act(surgeTime(21, 9, 30), "/payouts", 50, 200)          // 前からいる人
	for u := 45; u <= 47; u++ {                               // high の枠 (2) を超える 3 人
		l.signup(surgeTime(21, u-36, 0), u)
		l.act(surgeTime(21, u-36, 5), "/payouts", u, 200)
	}
	return l
}

func newAccountHarness(t *testing.T, parts, checks string, l *newAccountLog) *harness {
	t.Helper()
	src := strings.Replace(activitySource, "      signup:\n", followupAuth, 1)
	if parts != "" {
		src = strings.Replace(src, "    kind: cloudwatch-logs\n", "    kind: cloudwatch-logs\n    parts: "+parts+"\n", 1)
	}
	profiles := "  s1h: { window: 1h, checks: [new_account_activity, write_repeat, signup_burst] }\n  s24h: { window: 24h, checks: [new_account_activity, write_repeat, signup_burst] }\n" +
		"checks:\n  signup_burst: { sources: [web] }\n  user_inactive_access: { sources: [web], states: [withdrawn] }\n  write_repeat:\n    sources: [web]\n"
	if checks != "" {
		profiles = withEndpoints(profiles, "  payout_request: [{ methods: [POST], paths: [/payouts] }]\n  message_send: [{ methods: [POST], paths: ['/rooms/:id/messages'] }]\n  card_register: [{ methods: [POST], paths: [/cards] }]\n")
	}
	h := newHarnessWith(t, src, profiles+checks)
	h.logs.On("stats", (&cwlogstest.Sim{Events: l.ev}).Response(nil))
	return h
}

// newAccountRun は、profile を from から to まで step ごとに回し、「知らせた」を Key ごとに、最後の data を添えて並べる。
func newAccountRun(t *testing.T, h *harness, profile string, from, to time.Time, step time.Duration) (string, *RunResult) {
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
		for _, c := range []struct {
			class string
			list  any
		}{{"new", fs.New}, {"changed", fs.Changed}, {"recurred", fs.Recurred}, {"", fs.StillOpen}} {
			list := reflect.ValueOf(c.list)
			for i := 0; i < list.Len(); i++ {
				f := list.Index(i)
				if f.FieldByName("Check").String() != "new_account_activity" {
					continue
				}
				key, data := f.FieldByName("Key").String(), f.FieldByName("Data").Interface().(map[string]any)
				if c.class != "" {
					told[key] += " " + c.class + ":" + f.FieldByName("Severity").String()
				}
				if last[key] = fmt.Sprintf(" %v回 %v", data["count_min"], data["reached_at"]); data["more_findings"] != nil {
					last[key] = fmt.Sprintf(" ほかに%v件", data["more_findings"])
				}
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

// 回し方 (1 時間ごと・6 時間ごと・15 分の部品を 15 分ごと・日次・遅れて 1 度) を変えても、上限を超えた日も、同じ人が 1 度ずつ出る。
func TestNewAccountSameForAnySchedule(t *testing.T) {
	want := strings.Join([]string{
		"user:41|2026-10-21|payout_request new:high 2回 2026-10-21T06:10:00.000Z",
		"user:42|2026-10-20|message_send new:high 5回 2026-10-20T22:50:00.000Z",
		"user:43|2026-10-20|message_send new:high 5回 2026-10-21T00:12:00.000Z",
		"user:60|2026-10-21|card_register new:medium 1回 2026-10-21T03:30:00.000Z",
		"user:61|2026-10-21|card_register new:medium 1回 2026-10-21T03:31:00.000Z",
		"web|2026-10-21|more new:high ほかに3件",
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
			got, last := newAccountRun(t, newAccountHarness(t, x.parts, newAccountOn, newAccountEvents()), x.profile, x.from, x.to, x.step)
			if got != want {
				t.Errorf("got\n%s\nwant\n%s\n注記 %v", got, want, last.Report.Coverage.Notes)
			}
		})
	}
}

// 書かなければ skip し、書いてもクエリの本数と文は変わらない。超えた数は注記に出る。試しの検査として始められる。
func TestNewAccountKeepsQueriesAndTrial(t *testing.T) {
	from, to := surgeTime(21, 0, 30), surgeTime(21, 13, 30)
	off, on := newAccountHarness(t, "", "", newAccountEvents()), newAccountHarness(t, "", newAccountOn, newAccountEvents())
	told, r := newAccountRun(t, off, "s1h", from, to, time.Hour)
	skipped := false
	for _, s := range r.Report.Coverage.ChecksSkipped {
		skipped = skipped || s.Check == "new_account_activity" && strings.Contains(s.Reason, "sources is empty")
	}
	if told != "" || !skipped {
		t.Errorf("設定に無いのに出た・skip の理由が無い: %v %+v", told, r.Report.Coverage.ChecksSkipped)
	}
	told, r = newAccountRun(t, on, "s1h", from, to, time.Hour)
	notes := strings.Join(r.Report.Coverage.Notes, "\n")
	if told == "" || !strings.Contains(notes, "medium で届いた件は 1 日の上限 (2 件) を超えた。ほかに 2 件 (2 人)") || !strings.Contains(notes, "signup_by_id") {
		t.Errorf("書いたのに出ない・注記が無い: %q\n%s", told, notes)
	}
	if !reflect.DeepEqual(off.logs.Queries(), on.logs.Queries()) {
		t.Error("クエリが変わった")
	}
	h := newAccountHarness(t, "", newAccountOn, newAccountEvents())
	p := h.cfg.Profiles["s1h"]
	p.Trial = []string{"new_account_activity"}
	h.cfg.Profiles["s1h"] = p
	told, r = newAccountRun(t, h, "s1h", surgeTime(21, 5, 30), surgeTime(21, 7, 30), time.Hour)
	n := 0
	for _, d := range r.Report.DeferredItems {
		if d.Check == "new_account_activity" && d.Trial {
			n++
		}
	}
	if told != "" || n != 3 { // 05:50 に登録した 1 人と、03 時の medium の 2 人 (枠の分)
		t.Errorf("知らせた %v、試しの観測 %d", told, n)
	}
}

// 片付けた後: 1 人ずつの指摘は、同じ人が続けても出直さない。まとめ (more) は、未対応の間も片付けた後も少し増えただけでは出ず、
// 片付けた後に枠 1 つ分 (2 件) 増えたら、新しい指摘として出直す。
func TestNewAccountAfterResolve(t *testing.T) {
	l := &newAccountLog{}
	join := func(hh, user int) {
		l.signup(surgeTime(21, hh, 10+user%10), user)
		l.act(surgeTime(21, hh, 30+user%10), "/payouts", user, 200)
	}
	join(1, 41)
	join(1, 42)
	join(2, 43) // 枠を超えた 1 人目 → more
	join(3, 44) // 2 件目 (段が上がるが、未対応なので知らせ直さない)
	join(5, 45) // 04 時に片付けた後の 3 件目 (段は同じ)
	join(6, 46) // 4 件目 (段が上がる)
	l.act(surgeTime(21, 5, 50), "/payouts", 41, 200)
	h := newAccountHarness(t, "", newAccountOn, l)
	h.now = surgeTime(21, 1, 30)
	e := h.open(t)
	got := ""
	for hh := 1; hh <= 8; hh++ {
		h.now = surgeTime(21, hh, 30)
		r, err := e.Run(context.Background(), "s1h")
		if err != nil {
			t.Fatal(err)
		}
		var said []string
		for _, f := range r.Report.Findings.New {
			if f.Check == "new_account_activity" {
				who := strings.SplitN(f.Key, "|", 2)[0]
				if n := f.Data["more_findings"]; n != nil {
					who += fmt.Sprintf(" ほかに%v件", n)
				}
				said = append(said, "new "+who)
			}
		}
		for _, f := range append(r.Report.Findings.Changed, r.Report.Findings.Recurred...) {
			if f.Check == "new_account_activity" {
				said = append(said, "changed "+f.Key)
			}
		}
		if hh == 5 {
			fs, err := e.Store().Findings(context.Background(), "new_account_activity", nil)
			if err != nil || len(fs) != 3 {
				t.Fatalf("%v %v", fs, err)
			}
			for _, f := range fs {
				if _, err := e.SetStatus(context.Background(), f.ID, store.FindingResolved, time.Time{}, StatusOptions{}); err != nil {
					t.Fatal(err)
				}
			}
		}
		got += fmt.Sprintf("%d:%s ", hh, strings.Join(said, ","))
	}
	if want := "1: 2:new user:41,new user:42 3:new web ほかに1件 4: 5: 6: 7:new web ほかに4件 8: "; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

const newAccountClusterOn = `  new_account_activity:
    sources: [web]
    max_findings_per_day: 3
    signup_cluster: { window: 60m, min_signups: 3 }
    actions:
      - { use: message_send, within: 60m, min_count: 5, cluster_min_count: 2, severity: high }
      - { use: card_register, within: 15m, min_count: 3, cluster_min_count: 1, severity: medium }
      - { use: payout_request, within: 24h, min_count: 2, severity: high }
`

// 登録の集まり (ADR 0175)。同じ送り元から 3 人目が来た時に、先に操作した人もさかのぼって出る。
func newAccountClusterEvents() *newAccountLog {
	l := &newAccountLog{}
	send := func(user int, at ...time.Time) {
		for _, x := range at {
			l.act(x, "/rooms/3/messages", user, 200)
		}
	}
	l.ip = "203.0.113.1" // 日をまたぐ集まり。43 は 1 回だけ
	l.signup(surgeTime(20, 23, 50), 42)
	l.signup(surgeTime(20, 23, 52), 43)
	send(42, surgeTime(20, 23, 54), surgeTime(20, 23, 56))
	send(43, surgeTime(20, 23, 55))
	l.signup(surgeTime(21, 0, 10), 44)
	send(44, surgeTime(21, 0, 20), surgeTime(21, 0, 25))
	l.act(surgeTime(21, 0, 30), "/payouts", 44, 200) // 線を下げない操作は 1 回では出ない
	l.ip = "203.0.113.2"                             // 3 人目は 40 分後 (登録から within の 15 分を過ぎている)
	l.signup(surgeTime(21, 3, 0), 50)
	l.signup(surgeTime(21, 3, 2), 51)
	l.act(surgeTime(21, 3, 5), "/cards", 50, 200)
	l.signup(surgeTime(21, 3, 40), 52)
	l.ip = "203.0.113.3" // 2 人だけ
	l.signup(surgeTime(21, 4, 0), 60)
	l.signup(surgeTime(21, 4, 1), 61)
	send(60, surgeTime(21, 4, 5), surgeTime(21, 4, 6))
	l.ip = "203.0.113.4" // 操作は 80 より早いが、集まりになるのは 80 が届いた後
	l.signup(surgeTime(21, 5, 0), 70)
	l.signup(surgeTime(21, 5, 1), 71)
	send(70, surgeTime(21, 5, 5), surgeTime(21, 5, 6))
	l.signup(surgeTime(21, 5, 50), 72)
	l.ip = "203.0.113.5" // 1 人で、ふだんの線に届く
	l.signup(surgeTime(21, 5, 2), 80)
	send(80, surgeTime(21, 5, 10), surgeTime(21, 5, 15), surgeTime(21, 5, 20), surgeTime(21, 5, 25), surgeTime(21, 5, 30))
	return l
}

func TestNewAccountClusterSameForAnySchedule(t *testing.T) {
	want := strings.Join([]string{
		"user:42|2026-10-20|message_send new:high 2回 2026-10-21T00:10:00.000Z",
		"user:44|2026-10-21|message_send new:high 2回 2026-10-21T00:25:00.000Z",
		"user:50|2026-10-21|card_register new:medium 1回 2026-10-21T03:40:00.000Z",
		"user:80|2026-10-21|message_send new:high 5回 2026-10-21T05:30:00.000Z",
		"web|2026-10-21|more new:high ほかに1件",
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
			got, last := newAccountRun(t, newAccountHarness(t, x.parts, newAccountClusterOn, newAccountClusterEvents()), x.profile, x.from, x.to, x.step)
			if got != want {
				t.Errorf("got\n%s\nwant\n%s\n注記 %v", got, want, last.Report.Coverage.Notes)
			}
		})
	}
}
