package engine

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/report"
	"github.com/CircleAround/arata/internal/store/storetest"
	"github.com/CircleAround/arata/internal/watchlist"
)

// 見張りの一覧の例外 (except。ADR 0166 の 4 節) を、収集 → 日の値 → 判定 → 報告で確かめる。値はすべて架空。実 AWS には接続しない。

var exceptTargets = []string{"user:42", "user:45", "user:46", "user:47", "ip:203.0.113.7"}

// exceptFile は、exceptLog の指摘を全部外す例外。
const exceptFile = `version: 1
except:
  - { id: ex-repeat, target: "user:42", check: write_repeat, use: bulk_cancel, from: 2026-10-20T00:00:00Z, expires: 2026-10-23T00:00:00Z, ref: "case-7741" }
  - { id: ex-long, target: "user:45", check: long_activity, use: notes, from: 2026-10-20T00:00:00Z, expires: 2026-10-23T00:00:00Z, ref: "case-7742" }
  - { id: ex-login, target: "user:46", check: login_followup, use: email_change, from: 2026-10-20T00:00:00Z, expires: 2026-10-23T00:00:00Z }
  - { id: ex-card, target: "user:47", check: payment_probe, use: card_register, from: 2026-10-20T00:00:00Z, expires: 2026-10-23T00:00:00Z }
  - { id: ex-direct, target: "ip:203.0.113.7", check: payment_probe, use: payment_charge, from: 2026-10-20T00:00:00Z, expires: 2026-10-23T00:00:00Z }
`

const exceptAll = `login_followup user:46|2026-10-21
long_activity web|user:45|2026-10-21T01
payment_probe direct|web|ip:203.0.113.7|2026-10-21|payment_charge
payment_probe flows|web|user:47|2026-10-21|card_register
write_repeat one_subject|web|user:42|2026-10-21|POST /orders/:id/cancel`

// exceptLog は 10-21 の架空のログ。1 つの要求の行の順は、要求ごとに入れ替わる。
func exceptLog() []cwlogstest.Event {
	var ev []cwlogstest.Event
	n := 0
	add := func(hh, mm, ss int, ip, line, method, path string) {
		n++
		lines := []string{fmt.Sprintf(`Started %s "%s" for %s at x`, method, path, ip), line, "Completed 200 OK"}
		if line == "" {
			lines = []string{lines[0], lines[2]}
		} else if n%2 == 0 {
			lines[0], lines[1] = lines[1], lines[0]
		}
		for i, body := range lines {
			at := time.Date(2026, 10, 21, hh, mm, ss, i*int(time.Millisecond), time.UTC)
			ev = append(ev, cwlogstest.Event{Time: at, Fields: map[string]string{"@message": fmt.Sprintf("I, [x] INFO -- : [r%06d] %s", n, body)}})
		}
	}
	for i := 0; i < 30; i++ {
		add(4, i, 0, "10.1.0.1", "actor kind=user id=42", "POST", fmt.Sprintf("/orders/%d/cancel", i))
		add(1+i/6, 2+9*(i%6), 0, "10.1.0.2", "actor kind=user id=45", "POST", "/notes")
	}
	add(3, 10, 0, "10.5.0.9", "auth result=success kind=user id=46 via=password", "POST", "/login")
	add(3, 20, 0, "10.5.0.9", "actor kind=user id=46", "PATCH", "/account/email")
	for i := 0; i < 6; i++ {
		add(4, 10+i, 30, "10.1.0.3", "actor kind=user id=47", "POST", "/cards")
	}
	add(3, 25, 0, "203.0.113.7", "", "POST", "/orders/9/pay")
	return ev
}

func exceptHarness(t *testing.T, parts, file string) *harness {
	t.Helper()
	src := strings.Replace(activitySource, "      signup:\n", followupAuth, 1)
	if parts != "" {
		src = strings.Replace(src, "    kind: cloudwatch-logs\n", "    kind: cloudwatch-logs\n    parts: "+parts+"\n", 1)
	}
	const four = "write_repeat, long_activity, login_followup, payment_probe]"
	h := newHarnessWith(t, src, "  e1h: { window: 1h, checks: [watchlist, watchlist_unreadable, "+four+" }\n  e24h: { window: 24h, checks: [watchlist, watchlist_unreadable, "+four+" }\n  plain: { window: 24h, checks: ["+four+" }\n"+
		"watchlist: { path: watchlist.yaml }\nendpoints:\n  email: [{ methods: [PATCH], paths: [/account/email] }]\n  bulk_cancel: [{ methods: [POST], paths: ['/orders/:id/cancel'] }]\n"+
		"  notes: [{ methods: [POST], paths: [/notes] }]\n  card_register: [{ methods: [POST], paths: [/cards] }]\n  payment_charge: [{ methods: [POST], paths: ['/orders/:id/pay'] }]\n"+
		"checks:\n  user_inactive_access: { sources: [web], states: [withdrawn], after_reset: { email_change: [email] } }\n"+
		"  write_repeat: { sources: [web], subjects: [user, ip], min_count: 20, high_count: 25 }\n  long_activity: { sources: [web], active_writes: 5, min_hours: 4 }\n"+
		"  payment_probe: { sources: [web], flows: [{ register: card_register, complete: payment_charge, max_without_complete: 4 }], direct: [{ use: payment_charge, severity: high }] }\n"+
		followupChecks)
	writeOrgs(t, h, "2026-10")
	h.logs.On("stats", (&cwlogstest.Sim{Events: exceptLog()}).Response(nil))
	if file != "" {
		putWatch(t, h, file)
	}
	return h
}

// exceptRuns は回して、4 つの検査が知らせた (new・changed・recurred) 指摘を並べる。2 度知らせたら失敗。
func exceptRuns(t *testing.T, h *harness, profile string, from, to time.Time, step time.Duration) (string, *RunResult) {
	t.Helper()
	var out []string
	var last *RunResult
	h.now = from
	e := h.open(t)
	defer e.Close()
	for at := from; !at.After(to); at = at.Add(step) {
		h.now = at
		r, err := e.Run(t.Context(), profile)
		if err != nil {
			t.Fatal(err)
		}
		last = r
		for _, fs := range [][]report.Finding{r.Report.Findings.New, r.Report.Findings.Changed, r.Report.Findings.Recurred} {
			for _, f := range fs {
				if slices.Contains(watchlist.ExceptChecks, f.Check) {
					out = append(out, f.Check+" "+f.Key)
				}
			}
		}
	}
	sort.Strings(out)
	if len(slices.Compact(slices.Clone(out))) != len(out) {
		t.Fatalf("2 度知らせた:\n%s", strings.Join(out, "\n"))
	}
	return strings.Join(out, "\n"), last
}

func exceptedText(r *RunResult) string {
	var out []string
	if r.Report.Watchlist != nil {
		for _, x := range r.Report.Watchlist.Excepted {
			out = append(out, strings.TrimSpace(fmt.Sprintf("%s %v/%d/%d %s", x.ID, x.Operations, x.Findings, x.UnknownHours, x.Overridden)))
		}
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}

const exceptedAll = `ex-card 6/1/0
ex-direct 1/1/0
ex-login 1/1/0
ex-long 30/1/0
ex-repeat 30/1/0`

// 回し方 (1 時間ごと・15 分ごと・日次、遅れて 1 度) を変えても、例外で消える指摘・残る指摘・外した数が同じ。見張りの検査の無いプロファイルでも効き、報告に出る。
func TestExceptSameForAnySchedule(t *testing.T) {
	none := "version: 1\nexcept: []\n"
	// 04 時の初めに切れる例外: 04 時の操作 (ex-repeat・ex-card) は残る
	until := strings.ReplaceAll(exceptFile, "expires: 2026-10-23T00:00:00Z", "expires: 2026-10-21T04:00:00Z")
	const untilKeys = "login_followup user:46|2026-10-21"
	for _, x := range []struct {
		name, parts, profile string
		from, to             time.Time
		step                 time.Duration
	}{
		{"1 時間ごと", "", "e1h", day(21, 1, 30), day(21, 7, 30), time.Hour},
		{"15 分ごと", "15m", "e1h", day(21, 1, 30), day(21, 6, 30), 15 * time.Minute},
		{"日次", "", "e24h", day(22, 1, 30), day(22, 1, 30), time.Hour},
		{"見張りの検査の無い日次", "", "plain", day(22, 1, 30), day(22, 1, 30), time.Hour},
	} {
		t.Run(x.name, func(t *testing.T) {
			t.Parallel()
			if got, _ := exceptRuns(t, exceptHarness(t, x.parts, none), x.profile, x.from, x.to, x.step); got != exceptAll {
				t.Errorf("例外なし:\n%s", got)
			}
			got, r := exceptRuns(t, exceptHarness(t, x.parts, exceptFile), x.profile, x.from, x.to, x.step)
			if got != "" || exceptedText(r) != exceptedAll {
				t.Errorf("例外あり:\n%s\n外した数:\n%s", got, exceptedText(r))
			}
			got, r = exceptRuns(t, exceptHarness(t, x.parts, until), x.profile, x.from, x.to, x.step)
			if strings.Contains(got, untilKeys) || !strings.Contains(got, "user:42") || !strings.Contains(got, "user:47") || strings.Contains(got, "203.0.113.7") {
				t.Errorf("途中で切れる例外:\n%s\n%s", got, exceptedText(r))
			}
		})
	}
}

// クエリは、例外を書いても 1 本も変わらない。
func TestExceptKeepsQueries(t *testing.T) {
	a, b := exceptHarness(t, "", exceptFile), exceptHarness(t, "", "version: 1\nwatch: []\n")
	exceptRuns(t, a, "e1h", day(21, 3, 30), day(21, 5, 30), time.Hour)
	exceptRuns(t, b, "e1h", day(21, 3, 30), day(21, 5, 30), time.Hour)
	x, y := a.logs.Queries(), b.logs.Queries()
	sort.Strings(x)
	sort.Strings(y)
	if len(x) == 0 || !slices.Equal(x, y) {
		t.Errorf("クエリが変わった: %d 本と %d 本", len(x), len(y))
	}
}

// ファイルを読めない回は、前に読めていても例外を効かせない (見張りは前の内容で続く)。直した後は、新しい指摘は出ない。例外はストアに残らない。
func TestExceptNotUsedWhenUnreadable(t *testing.T) {
	watch := "watch:\n  - { id: w-1, target: \"user:99\", type: w, from: 2026-10-20T00:00:00Z, expires: 2026-10-23T00:00:00Z }\n"
	good := strings.Replace(exceptFile, "except:\n", "types: { w: { any_of: [write], severity: high } }\n"+watch+"except:\n", 1)
	for name, body := range map[string]string{
		"壊れた":   strings.Replace(good, "except:\n", "except: [\n", 1),
		"消えた":   "",
		"大きすぎる": good + "# " + strings.Repeat("x", watchlist.MaxBytes) + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := exceptHarness(t, "", good)
			if got, r := exceptRuns(t, h, "e1h", day(21, 1, 30), day(21, 6, 30), time.Hour); got != "" || exceptedText(r) != exceptedAll {
				t.Fatalf("効いていない:\n%s\n%s", got, exceptedText(r))
			}
			d, err := storetest.Dump(h.cfg.Store.Dir)
			if err != nil {
				t.Fatal(err)
			}
			for table, rows := range d {
				s := strings.Join(rows, "\n")
				if strings.Contains(s, "ex-repeat") || strings.Contains(s, "ex-long") || strings.Contains(s, "case-774") {
					t.Errorf("表 %s に例外が残った", table)
				}
			}
			if s := strings.Join(d["watchlist_rows"], "\n"); len(d["watchlist_rows"]) != 1 || slices.ContainsFunc(exceptTargets, func(x string) bool { return strings.Contains(s, x) }) {
				t.Errorf("前の内容の表: %s", s)
			}
			if body == "" {
				removeWatch(t, h)
			} else {
				putWatch(t, h, body)
			}
			got, r := exceptRuns(t, h, "e1h", day(21, 7, 30), day(21, 7, 30), time.Hour)
			if got != exceptAll || exceptedText(r) != "" || fmt.Sprint(unreadable(r)) != "[new]" || r.Report.Watchlist.State != "previous" || r.Report.Watchlist.Rows != 1 {
				t.Errorf("読めない回:\n%s\n%+v %v", got, r.Report.Watchlist, unreadable(r))
			}
			if s := h.stderr.String(); strings.Contains(s, "case-774") || slices.ContainsFunc(exceptTargets, func(x string) bool { return strings.Contains(s, x) }) {
				t.Errorf("ログに中身が出た: %s", s)
			}
			putWatch(t, h, good)
			got, r = exceptRuns(t, h, "e1h", day(21, 8, 30), day(21, 8, 30), time.Hour)
			if got != "" || exceptedText(r) != exceptedAll || fmt.Sprint(unreadable(r)) != "[resolved]" {
				t.Errorf("直した後:\n%s\n%s", got, exceptedText(r))
			}
		})
	}
	// 1 度も読めていない
	h := exceptHarness(t, "", strings.Replace(good, "version: 1", "version: 9", 1))
	if got, r := exceptRuns(t, h, "e24h", day(22, 1, 30), day(22, 1, 30), time.Hour); got != exceptAll || r.Report.Watchlist.State != "none" {
		t.Errorf("1 度も読めていない:\n%s", got)
	}
}

// 見張りと同じ操作なら見張りが勝ち、誤りの見張りの行と同じ対象の例外だけが止まる。ほかの例外は効き続ける。
func TestExceptYieldsToWatch(t *testing.T) {
	file := strings.Replace(exceptFile, "except:\n", `types:
  w: { any_of: [write], severity: high }
  other: { any_of: [notes], severity: high }
  broken: { any_of: [nothing], severity: high }
watch:
  - { id: w-1, target: "user:42", type: w, from: 2026-10-20T00:00:00Z, expires: 2026-10-23T00:00:00Z }
  - { id: w-2, target: "user:47", type: other, from: 2026-10-20T00:00:00Z, expires: 2026-10-23T00:00:00Z }
  - { id: w-3, target: "user:45", type: w, from: 2026-10-23T00:00:00Z, expires: 2026-10-20T00:00:00Z }
  - { id: w-4, target: "user:46", type: broken, from: 2026-10-20T00:00:00Z, expires: 2026-10-23T00:00:00Z }
  - { id: w-5, target: "user:*", type: w, from: 2026-10-20T00:00:00Z, expires: 2026-10-23T00:00:00Z }
except:
`, 1)
	got, r := exceptRuns(t, exceptHarness(t, "", file), "e24h", day(22, 1, 30), day(22, 1, 30), time.Hour)
	var want []string
	for _, l := range strings.Split(exceptAll, "\n") {
		if strings.Contains(l, "user:42") || strings.Contains(l, "user:45") || strings.Contains(l, "user:46") {
			want = append(want, l)
		}
	}
	if got != strings.Join(want, "\n") {
		t.Errorf("got\n%s", got)
	}
	if x := exceptedText(r); x != "ex-card 6/1/0\nex-direct 1/1/0\nex-login 0/0/0 bad_watch_row\nex-long 0/0/0 bad_watch_row\nex-repeat 0/0/0 watch" {
		t.Errorf("%s", x)
	}
}

// どのプロファイルにも無い検査の例外は、行の誤り。試し (trial) に書いた検査は在るとみなす。
func TestExceptCheckNotRun(t *testing.T) {
	h := exceptHarness(t, "", exceptFile)
	for name, p := range h.cfg.Profiles {
		p.Checks = slices.DeleteFunc(slices.Clone(p.Checks), func(c string) bool { return c == "long_activity" })
		h.cfg.Profiles[name] = p
	}
	_, r := exceptRuns(t, h, "e24h", day(22, 1, 30), day(22, 1, 30), time.Hour)
	if s := exceptedText(r); strings.Contains(s, "ex-long") || !strings.Contains(s, "ex-repeat 30/1/0") {
		t.Errorf("%s", s)
	}
	i := slices.IndexFunc(r.Report.Findings.New, func(f report.Finding) bool { return f.Check == "watchlist_unreadable" })
	if i < 0 || !strings.Contains(fmt.Sprint(r.Report.Findings.New[i].Data), watchlist.ReasonCheckNotRun) {
		t.Errorf("%+v", r.Report.Findings.New)
	}
}
