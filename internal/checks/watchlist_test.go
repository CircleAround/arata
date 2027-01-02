package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/report/schema"
	"github.com/CircleAround/arata/internal/watchlist"
)

// 見張りの一覧 (ADR 0166)。値はすべて架空。

func wlAt(d, h, m, s int) time.Time { return time.Date(2026, 10, d, h, m, s, 0, time.UTC) }

func wlRow(id, target string, from, to time.Time, ops ...string) watchlist.Row {
	return watchlist.Row{ID: id, Target: target, Type: "t", Operations: ops, Severity: "high", From: from, Expires: to, Ref: "case-12"}
}

type wlSeed struct {
	metricSeed
	rows []watchlist.Row
}

// read は [from, to) を 1 時間ずつ読んで、全部の行の材料を作ったことにする。
func (s wlSeed) read(from, to time.Time) {
	for h := from; h.Before(to); h = h.Add(time.Hour) {
		s.put(h.Format(record.DateLayout), "app", cwlogs.MetricWatchlistParts, fmt.Sprint(h.Unix()), 60)
	}
	for d := dayOf(from); d.Before(to); d = d.AddDate(0, 0, 1) {
		a, b := d, d.AddDate(0, 0, 1)
		if a.Before(from) {
			a = from
		}
		if b.After(to) {
			b = to
		}
		for _, r := range s.rows {
			s.put(d.Format(record.DateLayout), "app", cwlogs.MetricWatchlistBuilt, r.MaterialKey(), b.Sub(a).Minutes())
		}
	}
}

func (s wlSeed) op(r watchlist.Row, user, ip, word string, from, to time.Time, n float64) {
	s.put(from.Format(record.DateLayout), "app", cwlogs.MetricWatchlistOp, cwlogs.WatchOp{Row: r.MaterialKey(), User: user, IP: ip, Operation: word, First: from.Unix(), Last: to.Unix()}.Key(), n)
}

func (s wlSeed) login(r watchlist.Row, user, ip string, at time.Time) {
	s.put(at.Format(record.DateLayout), "app", cwlogs.MetricWatchlistLogin, cwlogs.WatchLogin{Row: r.MaterialKey(), User: user, IP: ip, First: at.Unix()}.Key(), float64(at.Unix()))
}

func (s wlSeed) input(until time.Time) *WatchInput {
	return &WatchInput{State: schema.WatchlistOK, Version: "v1", Rows: s.rows, Sources: []WatchSource{{"app", until}},
		Material: func(_, w string) bool { return w != "payout_change" }, Anonymous: func(string) bool { return true }}
}

func wlSeedOf(t *testing.T, rows ...watchlist.Row) wlSeed {
	return wlSeed{metricSeed{newStore(t), t}, rows}
}

func (s wlSeed) run(in *WatchInput, c LoginFollowup, to time.Time) (map[string]Observation, string) {
	s.t.Helper()
	obs, _, rep, err := Watchlist{On: true, Input: in, Followup: c}.EvaluateWatch(context.Background(), s.st, collect.Window{From: to.Add(-time.Hour), To: to}, &allowlist.List{})
	if err != nil {
		s.t.Fatal(err)
	}
	out := map[string]Observation{}
	for _, o := range obs {
		out[o.Key] = o
		if strings.Contains(fmt.Sprint(o.Summary, o.Data), "case-12") {
			s.t.Errorf("ref が出た: %+v", o)
		}
	}
	return out, unseenText(rep)
}

func unseenText(rep *schema.Watchlist) string {
	if rep == nil {
		return "nil"
	}
	var l []string
	for _, u := range rep.Unseen {
		x := strings.Join(u.IDs, ",") + " " + u.Source + " " + u.Reason
		if u.From != "" {
			x += " " + u.From[8:16] + "-" + u.To[8:16]
		}
		if len(u.Operations) > 0 {
			x += " " + strings.Join(u.Operations, ",")
		}
		l = append(l, x)
	}
	return strings.Join(l, "; ")
}

func wlText(obs map[string]Observation) string {
	var l []string
	for _, k := range sortedMapKeys(obs) {
		o := obs[k]
		x := fmt.Sprintf("%s=%v %s", k, o.Data["count"], o.Severity)
		if o.Data["boundary"] == true {
			x += " boundary"
		}
		l = append(l, x)
	}
	return strings.Join(l, "; ")
}

// 期限の前・ちょうど・後。始まりの前は出さず、境をまたぐ行は見逃さずに印を付ける。
func TestWatchlistPeriod(t *testing.T) {
	r := wlRow("w-1", "user:42", wlAt(21, 3, 0, 0), wlAt(21, 6, 0, 0), "write", "email_change")
	for _, x := range []struct {
		name     string
		from, to time.Time
		n        float64
		want     string
	}{
		{"始まりの 1 秒前", wlAt(21, 2, 59, 59), wlAt(21, 2, 59, 59), 1, ""},
		{"始まりちょうど", wlAt(21, 3, 0, 0), wlAt(21, 3, 0, 0), 1, "w-1|2026-10-21|write=1 high"},
		{"期限の 1 秒前", wlAt(21, 5, 59, 59), wlAt(21, 5, 59, 59), 1, "w-1|2026-10-21|write=1 high"},
		{"期限ちょうど", wlAt(21, 6, 0, 0), wlAt(21, 6, 0, 0), 1, ""},
		{"期限の後", wlAt(21, 6, 0, 1), wlAt(21, 6, 30, 0), 3, ""},
		{"始まりをまたぐ", wlAt(21, 2, 59, 0), wlAt(21, 3, 1, 0), 2, "w-1|2026-10-21|write=2 high boundary"},
		{"期限をまたぐ", wlAt(21, 5, 59, 0), wlAt(21, 6, 0, 0), 2, "w-1|2026-10-21|write=2 high boundary"},
	} {
		s := wlSeedOf(t, r)
		s.read(wlAt(20, 0, 0, 0), wlAt(21, 8, 0, 0))
		s.op(r, "user:42", "203.0.113.1", "write", x.from, x.to, x.n)
		obs, unseen := s.run(s.input(wlAt(21, 8, 0, 0)), LoginFollowup{}, wlAt(21, 8, 30, 0))
		if got := wlText(obs); got != x.want || unseen != "" {
			t.Errorf("%s: %q (見えていない %q), want %q", x.name, got, unseen, x.want)
		}
	}
}

// 語ごとに 1 件・日ごとに 1 件。行が違えば別。書いていない語・知らない行の材料は読まない。
func TestWatchlistKeys(t *testing.T) {
	a := wlRow("w-1", "user:42", wlAt(20, 0, 0, 0), wlAt(23, 0, 0, 0), "write", "email_change")
	b := wlRow("w-2", "ip:203.0.113.1", wlAt(20, 0, 0, 0), wlAt(23, 0, 0, 0), "write")
	gone := wlRow("w-3", "user:42", wlAt(20, 0, 0, 0), wlAt(23, 0, 0, 0), "write")
	s := wlSeedOf(t, a, b)
	s.read(wlAt(20, 0, 0, 0), wlAt(21, 8, 0, 0))
	s.op(a, "user:42", "203.0.113.1", "write", wlAt(20, 5, 0, 0), wlAt(20, 5, 0, 0), 1)
	s.op(a, "user:42", "203.0.113.1", "write", wlAt(21, 5, 0, 0), wlAt(21, 5, 9, 0), 2)
	s.op(a, "user:42", "203.0.113.2", "write", wlAt(21, 6, 0, 0), wlAt(21, 6, 0, 0), 1)
	s.op(a, "user:42", "203.0.113.2", "email_change", wlAt(21, 6, 1, 0), wlAt(21, 6, 1, 0), 1)
	s.op(a, "user:42", "203.0.113.2", "link_change", wlAt(21, 6, 1, 0), wlAt(21, 6, 1, 0), 1)
	s.op(b, "-", "203.0.113.1", "write", wlAt(21, 5, 0, 0), wlAt(21, 5, 0, 0), 4)
	s.op(gone, "user:42", "203.0.113.1", "write", wlAt(21, 5, 0, 0), wlAt(21, 5, 0, 0), 1)
	obs, unseen := s.run(s.input(wlAt(21, 8, 0, 0)), LoginFollowup{}, wlAt(21, 8, 30, 0))
	if got, want := wlText(obs), "w-1|2026-10-20|write=1 high; w-1|2026-10-21|email_change=1 high; w-1|2026-10-21|write=3 high; w-2|2026-10-21|write=4 high"; got != want || unseen != "" {
		t.Errorf("got  %s\nwant %s\n見えていない %s", got, want, unseen)
	}
	if o := obs["w-1|2026-10-21|write"]; fmt.Sprint(o.Data["ips"]) != "[203.0.113.1 203.0.113.2]" || o.Data["first_time"] != "2026-10-21T05:00:00Z" || o.Data["last_time"] != "2026-10-21T06:00:00Z" {
		t.Errorf("%+v", o.Data)
	}
}

// 見えていない所: 読んでいない時・行を足す前の日・切れた部品・番号の無い書き込み・材料の無い語。
func TestWatchlistUnseen(t *testing.T) {
	r := wlRow("w-1", "user:42", wlAt(21, 2, 30, 0), wlAt(21, 6, 0, 0), "write", "bulk")
	s := wlSeedOf(t, r)
	s.read(wlAt(21, 3, 0, 0), wlAt(21, 5, 0, 0))
	in := s.input(wlAt(21, 8, 0, 0))
	if _, got := s.run(in, LoginFollowup{}, wlAt(21, 8, 30, 0)); got != "w-1 app not_read 21T02:30-21T03:00; w-1 app not_read 21T05:00-21T06:00" {
		t.Errorf("読んでいない: %s", got)
	}
	// まだ読み終えていないはずの時は、見えていないに数えない
	if _, got := s.run(s.input(wlAt(21, 5, 0, 0)), LoginFollowup{}, wlAt(21, 5, 30, 0)); got != "w-1 app not_read 21T02:30-21T03:00" {
		t.Errorf("まだ来ない時: %s", got)
	}
	gap := func(h int, reason string) {
		s.put("2026-10-21", "app", cwlogs.MetricWatchlistGap, fmt.Sprintf("%d|%s", wlAt(21, h, 0, 0).Unix(), reason), 60)
	}
	s.read(wlAt(21, 2, 0, 0), wlAt(21, 6, 0, 0))
	gap(3, cwlogs.WatchGapTruncated)
	gap(4, cwlogs.WatchGapTruncated)
	gap(4, cwlogs.WatchGapNoEndpoints)
	gap(5, cwlogs.WatchGapNoAnonymous) // 対象が利用者なら関係ない
	if _, got := s.run(s.input(wlAt(21, 6, 0, 0)), LoginFollowup{}, wlAt(21, 8, 30, 0)); got != "w-1 app truncated 21T03:00-21T05:00; w-1 app no_endpoints 21T04:00-21T05:00 write,bulk" {
		t.Errorf("切れた部品: %s", got)
	}
	// 材料の名札が違う行 (足したばかり・操作を変えた) は、作った印が無い
	n := wlRow("w-9", "user:42", wlAt(21, 2, 0, 0), wlAt(21, 3, 0, 0), "write")
	s.rows = []watchlist.Row{n}
	if _, got := s.run(s.input(wlAt(21, 6, 0, 0)), LoginFollowup{}, wlAt(21, 8, 30, 0)); got != "w-9 app not_built 21T02:00-21T03:00" {
		t.Errorf("作る前: %s", got)
	}
	// 一度も集めていない回 (入れた直後) は、見えていないだけ
	e := wlSeedOf(t, wlRow("w-1", "ip:203.0.113.1", wlAt(21, 2, 0, 0), wlAt(21, 6, 0, 0), "write", "payout_change"))
	in = e.input(wlAt(21, 8, 0, 0))
	in.Anonymous = func(string) bool { return false }
	obs, got := e.run(in, LoginFollowup{}, wlAt(21, 8, 30, 0))
	if len(obs) != 0 || got != "w-1 app no_anonymous write; w-1  no_material payout_change; w-1 app not_read 21T02:00-21T06:00" {
		t.Errorf("集める前: %v %s", obs, got)
	}
}

// ログインの印は login_followup と同じ規則で決まり、1 つのログインは 1 つの語だけに出る。分からない印は「見えていない」。表は育てない。
func TestWatchlistLoginMarks(t *testing.T) {
	c := followCheck(t)
	at := time.Unix(sec(0), 0).UTC()
	r := wlRow("w-1", followUser, wlAt(20, 0, 0, 0), wlAt(23, 0, 0, 0), "new_source", "foreign", "write")
	for _, x := range []struct {
		name, ip, want, unseen string
	}{
		{"国の外 (new_source も付く)", foreignIP, "w-1|2026-10-21|foreign=1 high", ""},
		{"初めての会社", newIP, "w-1|2026-10-21|new_source=1 high", ""},
		{"いつもの会社", homeIP, "", ""},
	} {
		st := followStore(t, flogin(followUser, x.ip, 0))
		s := wlSeed{metricSeed{st, t}, []watchlist.Row{r}}
		s.read(wlAt(20, 0, 0, 0), wlAt(21, 12, 0, 0))
		s.login(r, followUser, x.ip, at)
		before, _, _ := st.UserSources(context.Background(), "app", []string{followUser})
		obs, unseen := s.run(s.input(wlAt(21, 12, 0, 0)), c, wlAt(21, 12, 30, 0))
		if got := wlText(obs); got != x.want || unseen != x.unseen {
			t.Errorf("%s: %q (見えていない %q), want %q", x.name, got, unseen, x.want)
		}
		if after, _, _ := st.UserSources(context.Background(), "app", []string{followUser}); fmt.Sprint(after) != fmt.Sprint(before) {
			t.Errorf("%s: 表が変わった", x.name)
		}
	}
	// 会社の表が無い: 印は分からない
	c.Orgs = nil
	s := wlSeed{metricSeed{followStore(t, flogin(followUser, foreignIP, 0)), t}, []watchlist.Row{r}}
	s.read(wlAt(20, 0, 0, 0), wlAt(21, 12, 0, 0))
	s.login(r, followUser, foreignIP, at)
	if obs, unseen := s.run(s.input(wlAt(21, 12, 0, 0)), c, wlAt(21, 12, 30, 0)); len(obs) != 0 || !strings.Contains(unseen, "mark_unknown") || !strings.Contains(unseen, "foreign,new_source") {
		t.Errorf("分からない印: %v %q", obs, unseen)
	}
}

// 期限の 24 時間前から expiring に出す。期限を過ぎた物・まだ先の物は出さない。
func TestWatchlistExpiring(t *testing.T) {
	now := wlAt(21, 8, 0, 0)
	from := wlAt(18, 0, 0, 0)
	s := wlSeedOf(t, wlRow("past", "user:1", from, now, "write"), wlRow("edge", "user:1", from, now.Add(24*time.Hour), "write"),
		wlRow("soon", "user:1", from, now.Add(time.Second), "write"), wlRow("later", "user:1", from, now.Add(24*time.Hour+time.Second), "write"))
	_, _, rep, err := Watchlist{On: true, Input: s.input(now)}.EvaluateWatch(context.Background(), s.st, collect.Window{From: now.Add(-time.Hour), To: now}, &allowlist.List{})
	if err != nil || len(rep.Expiring) != 2 || rep.Expiring[0].ID != "soon" || rep.Expiring[1].ID != "edge" || rep.Rows != 4 {
		t.Fatalf("%+v %v", rep, err)
	}
}

// 読めない・壊れている・行の誤りは、1 つの high。行の番号が動いても・数が増えても同じ指摘のままで、種類が変わった時だけ変わる。
func TestWatchlistUnreadable(t *testing.T) {
	run := func(in *WatchInput) []Observation {
		obs, err := WatchlistUnreadable{On: true, Input: in}.Evaluate(context.Background(), nil, collect.Window{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return obs
	}
	if got := run(&WatchInput{State: schema.WatchlistOK}); len(got) != 0 {
		t.Fatalf("正しい一覧: %+v", got)
	}
	p := func(line int, reason string) watchlist.Problem { return watchlist.Problem{Line: line, Reason: reason} }
	a := run(&WatchInput{State: schema.WatchlistOK, Problems: []watchlist.Problem{p(3, watchlist.ReasonInvalidTarget)}})
	b := run(&WatchInput{State: schema.WatchlistOK, Problems: []watchlist.Problem{p(5, watchlist.ReasonInvalidTarget), p(9, watchlist.ReasonInvalidTarget)}})
	c := run(&WatchInput{State: schema.WatchlistNone, Reason: watchlist.ReasonInvalidYAML})
	if len(a) != 1 || len(b) != 1 || len(c) != 1 || a[0].Severity != High || a[0].Key != b[0].Key || b[0].Key != c[0].Key || a[0].Fingerprint != b[0].Fingerprint || a[0].Fingerprint == c[0].Fingerprint {
		t.Fatalf("%+v\n%+v\n%+v", a, b, c)
	}
	if !strings.Contains(c[0].Summary, "何も見ていない") {
		t.Error(c[0].Summary)
	}
	var many []watchlist.Problem
	for i := range 200 {
		many = append(many, p(i+1, watchlist.ReasonInvalidID))
	}
	if d := run(&WatchInput{State: schema.WatchlistOK, Problems: many})[0].Data; len(d["lines"].([]map[string]any)) != maxWatchProblems || d["bad_rows"] != 200 {
		t.Errorf("%v", d)
	}
}

// 重大度の下限のあるプロファイルに入れてよい state 型は、いつも同じ重大度で、下限以上の物だけ。
func TestFloorAllows(t *testing.T) {
	for _, x := range []struct {
		c     Check
		floor string
		want  bool
	}{{WatchlistUnreadable{}, "high", true}, {WatchlistUnreadable{}, "critical", false}, {WatchlistUnreadable{}, "", true}, {Posture{}, "low", false}, {Watchlist{}, "critical", true}} {
		if got := FloorAllows(x.c, x.floor); got != x.want {
			t.Errorf("%s %q: %v", x.c.Name(), x.floor, got)
		}
	}
}

// 見張りの材料の key はログ由来 (ADR 0041)。守る規則: パニックしない・出る指摘は一覧の行の id・語・日だけ・期間の外だけの物は出ない・見えていない所は期間の中。
func FuzzWatchlistMetrics(f *testing.F) {
	r := wlRow("w-1", "user:42", wlAt(21, 3, 0, 0), wlAt(21, 6, 0, 0), "write", "email_change")
	f.Add(cwlogs.WatchOp{Row: r.MaterialKey(), User: "user:42", IP: "203.0.113.1", Operation: "write", First: wlAt(21, 5, 0, 0).Unix(), Last: wlAt(21, 5, 1, 0).Unix()}.Key(), 2.0, fmt.Sprint(wlAt(21, 5, 0, 0).Unix()), 60.0)
	f.Add(r.MaterialKey()+"|user:42|-|write|1|2", -1.0, "x|truncated", 1e300)
	f.Add("||||", 0.0, "", 0.0)
	f.Fuzz(func(t *testing.T, key string, v float64, part string, minutes float64) {
		ms := []record.Metric{{Date: "2026-10-21", Source: "app", Metric: cwlogs.MetricWatchlistOp, Key: key, Value: v}, {Date: "2026-10-21", Source: "app", Metric: cwlogs.MetricWatchlistLogin, Key: key, Value: v},
			{Date: "2026-10-21", Source: "app", Metric: cwlogs.MetricWatchlistParts, Key: part, Value: minutes}, {Date: "2026-10-21", Source: "app", Metric: cwlogs.MetricWatchlistGap, Key: part + "|truncated", Value: minutes}}
		s := wlSeed{rows: []watchlist.Row{r}}
		to := wlAt(21, 8, 0, 0)
		obs, _, rep, err := Watchlist{On: true, Input: s.input(to)}.EvaluateWatch(context.Background(), onlyMetrics{ms: ms}, collect.Window{From: to.Add(-time.Hour), To: to}, &allowlist.List{})
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range obs {
			if o.Key != "w-1|2026-10-21|write" && o.Key != "w-1|2026-10-21|email_change" {
				t.Fatalf("%q", o.Key)
			}
			if o.Data["last_time"].(string) < "2026-10-21T03" || o.Data["first_time"].(string) >= "2026-10-21T06" {
				t.Fatalf("期間の外: %v", o.Data)
			}
			if _, err := json.Marshal(o.Data); err != nil {
				t.Fatal(err)
			}
		}
		for _, u := range rep.Unseen {
			if u.From < "2026-10-21T03:00:00Z" || u.To > "2026-10-21T06:00:00Z" || u.From >= u.To {
				t.Fatalf("%+v", u)
			}
		}
	})
}
