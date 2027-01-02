package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/report"
	"github.com/CircleAround/arata/internal/store/storetest"
)

// 見張りの一覧 (ADR 0166) を、収集 → 日の値 → 判定 → 報告で確かめる。クエリの本数も文も、書かないときと同じ。値はすべて架空。実 AWS には接続しない。

const watchFile = `version: 1
types:
  any_write: { any_of: [write, email_change, bulk_cancel], severity: high }
watch:
  - { id: w-1, target: "user:42", type: any_write, from: 2026-10-20T00:00:00Z, expires: 2026-10-21T05:30:00Z, ref: "case-7731" }
  - { id: w-2, target: "ip:10.0.0.9", type: any_write, from: 2026-10-20T23:58:00Z, expires: 2026-10-23T00:00:00Z, ref: "case-7732" }
`

// watchLog は架空のログ。1 つの要求の行の順は、要求ごとに入れ替わる。
func watchLog() []cwlogstest.Event {
	var ev []cwlogstest.Event
	n := 0
	add := func(day, hh, mm, ss int, user, ip, method, path string, status int) {
		n++
		lines := []string{fmt.Sprintf(`Started %s "%s" for %s at x`, method, path, ip), "actor kind=user id=" + user, fmt.Sprintf("Completed %d OK", status)}
		if user == "" {
			lines = []string{lines[0], lines[2]}
		} else if n%2 == 0 {
			lines[0], lines[1] = lines[1], lines[0]
		}
		for i, body := range lines {
			at := time.Date(2026, 10, day, hh, mm, ss, i*int(time.Millisecond), time.UTC)
			ev = append(ev, cwlogstest.Event{Time: at, Fields: map[string]string{"@message": fmt.Sprintf("I, [x] INFO -- : [r%06d] %s", n, body)}})
		}
	}
	add(21, 3, 10, 0, "42", "10.0.0.1", "POST", "/notes", 201)
	add(21, 3, 20, 0, "42", "10.0.0.2", "POST", "/notes", 422) // 断られた
	add(21, 3, 25, 0, "42", "10.0.0.1", "GET", "/notes", 200)
	add(21, 4, 10, 0, "42", "10.0.0.1", "POST", "/notes", 302)
	add(21, 4, 12, 0, "42", "10.0.0.1", "PATCH", "/account/email", 200) // 別の語
	add(21, 5, 20, 0, "42", "10.0.0.1", "POST", "/orders/7/cancel", 200)
	add(21, 5, 30, 0, "42", "10.0.0.1", "PATCH", "/account/email", 200) // 期限ちょうど (見ない)
	add(21, 5, 40, 0, "43", "10.0.0.1", "POST", "/notes", 200)          // 見張っていない人
	add(20, 23, 57, 0, "44", "10.0.0.9", "POST", "/notes", 200)         // 始まりの前
	add(20, 23, 59, 0, "44", "10.0.0.9", "POST", "/notes", 200)
	add(21, 0, 1, 0, "", "10.0.0.9", "POST", "/notes", 200) // 番号なし
	return ev
}

func listHarness(t *testing.T, parts, file string) *harness {
	t.Helper()
	return listHarnessWith(t, parts, file, "watchlist: { path: watchlist.yaml }\n", "watchlist, watchlist_unreadable, ")
}

func listHarnessWith(t *testing.T, parts, file, top, names string) *harness {
	t.Helper()
	src := activitySource
	if parts != "" {
		src = strings.Replace(src, "    kind: cloudwatch-logs\n", "    kind: cloudwatch-logs\n    parts: "+parts+"\n", 1)
	}
	profiles := "  w1h: { window: 1h, min_severity: high, checks: [" + names + "write_repeat] }\n  w24h: { window: 24h, checks: [" + names + "write_repeat] }\n" + top +
		"endpoints:\n  email: [{ methods: [PATCH], paths: [/account/email] }]\n  bulk_cancel: [{ methods: [POST], paths: ['/orders/:id/cancel'] }]\n" +
		"checks:\n  user_inactive_access: { sources: [web], states: [withdrawn], after_reset: { email_change: [email] } }\n" +
		"  write_repeat: { sources: [web], subjects: [user, ip]" + map[bool]string{true: "", false: ", endpoints: [{ use: bulk_cancel, min_count: 500, high_count: 900 }]"}[top != ""] + " }\n"
	h := newHarnessWith(t, src, profiles)
	h.logs.On("stats", (&cwlogstest.Sim{Events: watchLog()}).Response(nil))
	if file != "" {
		putWatch(t, h, file)
	}
	return h
}

func watchPath(h *harness) string { return filepath.Join(h.cfg.Store.Dir, "watchlist.yaml") }

func putWatch(t *testing.T, h *harness, body string) {
	t.Helper()
	if err := os.MkdirAll(h.cfg.Store.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(watchPath(h), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func removeWatch(t *testing.T, h *harness) {
	t.Helper()
	if err := os.Remove(watchPath(h)); err != nil {
		t.Fatal(err)
	}
}

// watchRun は回して、知らせた (new・changed・recurred) 指摘を Key ごとに並べる。
func listRun(t *testing.T, h *harness, profile string, from, to time.Time, step time.Duration) (string, *RunResult) {
	t.Helper()
	told := map[string][]string{}
	var last *RunResult
	h.now = from
	e := h.open(t)
	defer e.Close()
	for at := from; !at.After(to); at = at.Add(step) {
		h.now = at
		r, err := e.Run(context.Background(), profile)
		if err != nil {
			t.Fatal(err)
		}
		last = r
		for class, fs := range map[string][]report.Finding{"new": r.Report.Findings.New, "changed": r.Report.Findings.Changed, "recurred": r.Report.Findings.Recurred} {
			for _, f := range fs {
				if strings.HasPrefix(f.Check, "watchlist") {
					told[f.Key] = append(told[f.Key], class+":"+f.Severity)
				}
			}
		}
	}
	var out []string
	for k, v := range told {
		sort.Strings(v)
		out = append(out, k+" "+strings.Join(v, ","))
	}
	sort.Strings(out)
	return strings.Join(out, "\n"), last
}

func day(d, hh, mm int) time.Time { return time.Date(2026, 10, d, hh, mm, 0, 0, time.UTC) }

const watchWant = `w-1|2026-10-21|bulk_cancel new:high
w-1|2026-10-21|email_change new:high
w-1|2026-10-21|write new:high
w-2|2026-10-20|write new:high
w-2|2026-10-21|write new:high`

// 回し方 (1 時間ごと・15 分ごと・6 時間ごと・日次) を変えても、同じ指摘が 1 度ずつ出る。1 つの要求は 1 つの語だけに出る。
func TestWatchlistSameForAnySchedule(t *testing.T) {
	for _, x := range []struct {
		name, parts, profile string
		from, to             time.Time
		step                 time.Duration
	}{
		{"1 時間ごと", "", "w1h", day(20, 22, 30), day(21, 12, 30), time.Hour},
		{"6 時間ごと", "", "w1h", day(20, 20, 30), day(21, 20, 30), 6 * time.Hour},
		{"日次", "", "w24h", day(20, 20, 30), day(22, 20, 30), 24 * time.Hour},
		{"15 分の部品を 15 分ごと", "15m", "w1h", day(20, 22, 0), day(21, 8, 0), 15 * time.Minute},
	} {
		t.Run(x.name, func(t *testing.T) {
			h := listHarness(t, x.parts, watchFile)
			got, last := listRun(t, h, x.profile, x.from, x.to, x.step)
			if got != watchWant {
				t.Errorf("got\n%s\nwant\n%s", got, watchWant)
			}
			w := last.Report.Watchlist
			if w == nil || w.State != "ok" || w.Rows != 2 || len(w.Version) != 12 {
				t.Errorf("%+v", w)
			}
			for _, u := range w.Unseen {
				if u.Reason != "not_read" || u.To > "2026-10-20T20:00:00Z" && x.profile == "w1h" {
					t.Errorf("読んだのに見えていない: %+v", u)
				}
			}
			n := 0.0
			e := h.open(t)
			defer e.Close()
			fs, err := e.st.Findings(context.Background(), "watchlist", []string{"open"})
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range fs {
				n += f.Data["count"].(float64)
				if _, b := f.Data["boundary"]; b != (f.Key == "w-2|2026-10-20|write") {
					t.Errorf("%s: 境の印 %v", f.Key, b)
				}
			}
			if n != 7 { // w-1 は 2 + 1 + 1、w-2 は 2 (始まりをまたぐ行。1 件は始まりの前) + 1
				t.Errorf("件数の和 %v", n)
			}
		})
	}
}

// 読む量は増えない: クエリの本数も文も、一覧を書かないときと同じ。
func TestWatchlistKeepsQueries(t *testing.T) {
	on, off := listHarness(t, "", watchFile), listHarnessWith(t, "", "", "", "")
	listRun(t, on, "w1h", day(21, 6, 30), day(21, 8, 30), time.Hour)
	listRun(t, off, "w1h", day(21, 6, 30), day(21, 8, 30), time.Hour)
	a, b := on.logs.Queries(), off.logs.Queries()
	sort.Strings(a)
	sort.Strings(b)
	if len(a) == 0 || strings.Join(a, "\n") != strings.Join(b, "\n") {
		t.Errorf("クエリが変わった: %d 本と %d 本", len(a), len(b))
	}
}

// 後から足した行は、前の日の頭からの分が初めの回に出る。from より前は出ず、見えていない所とも食い違わない。
func TestWatchlistAddedLater(t *testing.T) {
	h := listHarness(t, "", "version: 1\nwatch: []\n")
	if got, last := listRun(t, h, "w1h", day(20, 22, 30), day(21, 6, 30), time.Hour); got != "" || last.Report.Watchlist.State != "ok" || len(last.Report.Watchlist.Unseen) != 0 {
		t.Fatalf("空の一覧: %q %+v", got, last.Report.Watchlist)
	}
	putWatch(t, h, strings.Replace(watchFile, "from: 2026-10-20T00:00:00Z, expires: 2026-10-21T05:30:00Z", "from: 2026-10-21T04:00:00Z, expires: 2026-10-22T05:30:00Z", 1))
	got, last := listRun(t, h, "w1h", day(21, 7, 30), day(21, 7, 30), time.Hour)
	if got != watchWant {
		t.Errorf("got\n%s\nwant\n%s", got, watchWant)
	}
	for _, f := range last.Report.Findings.New {
		if f.Key == "w-1|2026-10-21|write" && (fmt.Sprint(f.Data["count"]) != "1" || f.Data["first_time"] != "2026-10-21T04:10:00Z") {
			t.Errorf("始まりより前が出た: %v", f.Data)
		}
	}
	if u := last.Report.Watchlist.Unseen; len(u) != 0 {
		t.Errorf("読んだ所が見えていないに出た: %+v", u)
	}
	// 新しい部品を読まない回に足した行は、作っていない所を「見えていない」と出す
	putWatch(t, h, strings.Replace(watchFile, "id: w-1", "id: w-9", 1))
	if _, last = listRun(t, h, "w1h", day(21, 7, 40), day(21, 7, 40), time.Hour); len(last.Report.Watchlist.Unseen) == 0 || last.Report.Watchlist.Unseen[0].Reason != "not_built" {
		t.Errorf("%+v", last.Report.Watchlist)
	}
}

func unreadable(r *RunResult) (out []string) {
	for class, fs := range map[string][]report.Finding{"new": r.Report.Findings.New, "changed": r.Report.Findings.Changed, "resolved": r.Report.Findings.Resolved, "open": r.Report.Findings.StillOpen} {
		for _, f := range fs {
			if f.Check == "watchlist_unreadable" {
				out = append(out, class)
			}
		}
	}
	return out
}

// 壊れた・消えたファイル: 前に読めた内容で期限まで見続け、high を 1 つだけ出す。次の回に読めたら閉じる。中身はどこにも出ない。
func TestWatchlistBrokenThenFixed(t *testing.T) {
	h := listHarness(t, "", watchFile)
	listRun(t, h, "w1h", day(21, 2, 30), day(21, 2, 30), time.Hour)
	broken := strings.Replace(watchFile, "watch:\n", "watch: [\n", 1)
	putWatch(t, h, broken)
	got, r := listRun(t, h, "w1h", day(21, 3, 30), day(21, 3, 30), time.Hour)
	if fmt.Sprint(unreadable(r)) != "[new]" || r.Report.Watchlist.State != "previous" || r.Report.Watchlist.Rows != 2 || !strings.Contains(got, "watchlist new:high") {
		t.Fatalf("壊れた: %v %+v", unreadable(r), r.Report.Watchlist)
	}
	if l := h.logLine(t, "WATCHLIST_UNREADABLE"); l["level"] != "WARN" || l["reason"] != "invalid_yaml" {
		t.Fatalf("log = %v", l)
	}
	// 前の内容で見続ける。2 度目は知らせない
	got, r = listRun(t, h, "w1h", day(21, 4, 30), day(21, 4, 30), time.Hour)
	if got != "w-1|2026-10-21|write new:high" || fmt.Sprint(unreadable(r)) != "[open]" {
		t.Fatalf("見続ける: %q %v", got, unreadable(r))
	}
	if b, _ := json.Marshal(r.Report.Findings.StillOpen); strings.Contains(string(b), "user:42") || strings.Contains(string(b), "case-77") {
		t.Errorf("中身が出た: %s", b)
	}
	removeWatch(t, h)
	if _, r = listRun(t, h, "w1h", day(21, 5, 30), day(21, 5, 30), time.Hour); fmt.Sprint(unreadable(r)) != "[changed]" {
		t.Fatalf("別の誤り: %v", unreadable(r))
	}
	// 次の回に読めたら閉じる
	putWatch(t, h, watchFile)
	if _, r = listRun(t, h, "w1h", day(21, 6, 30), day(21, 6, 30), time.Hour); fmt.Sprint(unreadable(r)) != "[resolved]" || r.Report.Watchlist.State != "ok" {
		t.Fatalf("読めた: %v %+v", unreadable(r), r.Report.Watchlist)
	}
	if s := h.stderr.String(); strings.Contains(s, "user:42") || strings.Contains(s, "10.0.0.9") || strings.Contains(s, "case-77") {
		t.Errorf("ログに中身が出た: %s", s)
	}
	// 前の内容の行は、期限を過ぎて判定しなくなれば、ストアから消える
	putWatch(t, h, broken)
	listRun(t, h, "w1h", day(22, 6, 30), day(22, 6, 30), time.Hour)
	listRun(t, h, "w1h", day(23, 6, 30), day(23, 6, 30), time.Hour)
	d, err := storetest.Dump(h.cfg.Store.Dir)
	if err != nil || len(d["watchlist_rows"]) != 1 || strings.Contains(strings.Join(d["watchlist_rows"], ""), "user:42") {
		t.Errorf("期限を過ぎた行: %v %v", d["watchlist_rows"], err)
	}
}

// 一部の行だけの誤り: 正しい行は使う。例外 (except) の知らない名前も、材料を出すソースの無い行も誤り。前の内容も無ければ「見ていない」。
func TestWatchlistPartlyWrong(t *testing.T) {
	bad := watchFile + `  - { id: w-3, target: "user:*", type: any_write, from: 2026-10-20T00:00:00Z, expires: 2026-10-23T00:00:00Z }
  - { id: w-4, target: "user:45", type: marks, from: 2026-10-20T00:00:00Z, expires: 2026-10-23T00:00:00Z }
except:
  - { id: e-1, target: "user:46", check: write_repeat, use: nothing, from: 2026-10-20T00:00:00Z, expires: 2026-10-23T00:00:00Z }
`
	bad = strings.Replace(bad, "watch:\n", "  marks: { any_of: [foreign], severity: high }\nwatch:\n", 1)
	h := listHarness(t, "", bad)
	got, r := listRun(t, h, "w1h", day(21, 3, 30), day(21, 4, 30), time.Hour)
	if !strings.Contains(got, "w-1|2026-10-21|write new:high") || !strings.Contains(got, "watchlist new:high") || r.Report.Watchlist.Rows != 2 || r.Report.Watchlist.State != "ok" {
		t.Fatalf("%s\n%+v", got, r.Report.Watchlist)
	}
	for _, f := range r.Report.Findings.StillOpen {
		if f.Check != "watchlist_unreadable" {
			continue
		}
		b, _ := json.Marshal(f)
		for _, want := range []string{"invalid_target", "unknown_use", "no_material", `"line":8`} {
			if !strings.Contains(string(b), want) {
				t.Errorf("%s が無い: %s", want, b)
			}
		}
		for _, no := range []string{"user:45", "user:46", "user:*", "case-77"} {
			if strings.Contains(string(b), no) {
				t.Errorf("中身 %s が出た: %s", no, b)
			}
		}
	}
	h = listHarness(t, "", "")
	_, r = listRun(t, h, "w1h", day(21, 6, 30), day(21, 6, 30), time.Hour)
	if r.Report.Watchlist.State != "none" || !strings.Contains(strings.Join(r.Report.Coverage.Notes, "\n"), "何も見ていない") || fmt.Sprint(unreadable(r)) != "[new]" {
		t.Errorf("前の内容も無い: %+v %v", r.Report.Watchlist, r.Report.Coverage.Notes)
	}
}

// 200 件の対象でも、クエリは増えず、全部の行を見る。
func TestWatchlistManyRows(t *testing.T) {
	var b strings.Builder
	b.WriteString("version: 1\ntypes: { w: { any_of: [write], severity: medium } }\nwatch:\n")
	for i := range 200 {
		fmt.Fprintf(&b, "  - { id: w-%d, target: \"user:%d\", type: w, from: 2026-10-20T00:00:00Z, expires: 2026-10-23T00:00:00Z }\n", i, i)
	}
	h := listHarness(t, "", b.String())
	got, r := listRun(t, h, "w24h", day(21, 6, 30), day(21, 6, 30), time.Hour)
	if got != "w-42|2026-10-21|write new:medium\nw-43|2026-10-21|write new:medium\nw-44|2026-10-20|write new:medium" || r.Report.Watchlist.Rows != 200 {
		t.Errorf("%s\n%d", got, r.Report.Watchlist.Rows)
	}
	for _, u := range r.Report.Watchlist.Unseen {
		if len(u.IDs) != 200 {
			t.Errorf("同じ所がまとまっていない: %d", len(u.IDs))
		}
	}
}

// 試しの実行は、元のストアの一覧を読み、何も書かない。
func TestWatchlistDryRun(t *testing.T) {
	h := listHarness(t, "", watchFile)
	listRun(t, h, "w1h", day(21, 2, 30), day(21, 2, 30), time.Hour)
	before := storetest.TreeState(t, h.cfg.Store.Dir)
	h.now = day(21, 6, 30)
	e, err := OpenDryRun(context.Background(), h.cfg, h.deps)
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.RunWithOptions(context.Background(), "w1h", RunOptions{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	e.Close()
	if r.Report.Watchlist.State != "ok" || len(r.Report.Findings.New) == 0 {
		t.Errorf("%+v", r.Report.Watchlist)
	}
	if after := storetest.TreeState(t, h.cfg.Store.Dir); fmt.Sprint(before) != fmt.Sprint(after) {
		t.Error("元のストアが変わった")
	}
}

// プロファイルの書き方の誤り: 読めないことを知らせる検査が無い形と、watchlist のためだけにログを読む形。
func TestWatchlistProblems(t *testing.T) {
	h := listHarness(t, "", watchFile)
	set := func(names ...string) []string {
		p := h.cfg.Profiles["w1h"]
		p.Checks = names
		h.cfg.Profiles = map[string]config.Profile{"w1h": p}
		return WatchlistProblems(h.cfg, h.deps.Registry)
	}
	e := h.open(t) // Registry を組ませる
	e.Close()
	if h.deps.Registry == nil {
		h.deps.Registry = e.deps.Registry
	}
	for _, x := range []struct {
		names []string
		want  string
	}{
		{[]string{"watchlist", "watchlist_unreadable", "write_repeat"}, ""},
		{[]string{"watchlist", "write_repeat"}, "needs watchlist_unreadable"},
		{[]string{"watchlist", "watchlist_unreadable"}, "reads nothing by itself"},
		{[]string{"root_usage"}, ""},
	} {
		got := strings.Join(set(x.names...), "\n")
		if (got == "") != (x.want == "") || !strings.Contains(got, x.want) {
			t.Errorf("%v: %q", x.names, got)
		}
	}
	set("watchlist", "write_repeat")
	e = h.open(t)
	defer e.Close()
	if _, err := e.Run(context.Background(), "w1h"); err == nil || !strings.Contains(err.Error(), "watchlist_unreadable") {
		t.Errorf("run が止まらない: %v", err)
	}
	if got := MinSeverityStateChecks(h.cfg, h.deps.Registry); len(got) != 0 {
		t.Errorf("%v", got)
	}
}
