package checks

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/store"
)

// action_surge で数えた人を、怪しいログインの有無で分ける (ADR 0173)。値はすべて架空。送り元と時刻は login_followup のテストと同じ (0 秒 = 10:00:00)。

// closes は、利用者 user の、s 秒ちょうどの退会 1 件 (部品は 1 時間)。
func closes(user string, s int) seed { return closesIn(user, s, s) }

// closesIn は、from 秒から to 秒の間のどこかに 1 件だけ確かに在る退会。
func closesIn(user string, from, to int) seed {
	return func(m metricSeed) {
		at := time.Unix(sec(from), 0).UTC().Truncate(time.Hour)
		base := at.Unix()
		a, b := (sec(from)-base)*1000, (sec(to)-base)*1000
		fput(m, sec(from), "app", cwlogs.MetricActionSurgeOp, fmt.Sprintf("close|ab12|%s|%s|60|%d-%d||%d-%d", user, at.Format("15:04"), a, b, a, b), 1)
	}
}

func surgeRead(hours ...int) seed {
	return func(m metricSeed) {
		for _, h := range hours {
			fput(m, time.Date(2026, 10, 21, h, 0, 0, 0, time.UTC).Unix(), "app", cwlogs.MetricActionSurgeRead, fmt.Sprintf("%02d:00|60", h), 0)
		}
	}
}

func prevOf(user string, v float64) seed {
	return func(m metricSeed) { fput(m, sec(0), "app", cwlogs.MetricFollowupPrev, user, v) }
}

func markedCheck(t testing.TB, marks ...string) ActionSurge {
	c := ActionSurge{Config: surgeConfig(time.Hour), Followup: followCheck(t, marks...)}
	c.Config.Sources, c.Config.Rows[0].MinUsers = []string{"app"}, 2
	return c
}

func surgeOne(t *testing.T, c ActionSurge, st *store.Dir, al *allowlist.List) Observation {
	t.Helper()
	obs, notes, err := c.EvaluateWithNotes(context.Background(), st, surgeWindow(21, 13), al)
	if err != nil || len(obs) != 1 {
		t.Fatalf("%v %+v %v", err, obs, notes)
	}
	return obs[0]
}

// split は 印のある人・うち強い人・無い人・分からない人。
func split(o Observation) string {
	return fmt.Sprint(o.Data["marked_users"], o.Data["strongly_marked_users"], o.Data["unmarked_users"], o.Data["unknown_users"])
}

// homeUsers は、いつもの会社を 30 日前から使う人。
func homeUsers(t *testing.T, st *store.Dir, users ...string) {
	t.Helper()
	var rows []store.UserSource
	for _, u := range users {
		rows = append(rows, usRow(u, homeOrg, "", sec(0)-30*86400, sec(0)-86400))
	}
	if err := st.PutUserSources(context.Background(), rows, store.UserSourceOptions{}); err != nil {
		t.Fatal(err)
	}
}

func TestActionSurgeMarks(t *testing.T) {
	marks := []string{config.MarkForeign, config.MarkNewSource, config.MarkDormant, config.MarkHosting}
	recent := float64(followT0.AddDate(0, 0, -1).Truncate(24 * time.Hour).Unix())
	const u, v = "user:61", "user:62" // v はログインの無い人 (線は 2 人)
	for _, x := range []struct {
		name  string
		want  string
		prev  float64
		seeds []seed
	}{
		{"国の外 (強)", "1 1 1 0", recent, []seed{flogin(u, foreignIP, 0), closes(u, 300)}},
		{"初めての会社だけ (中 1 つ)", "1 0 1 0", recent, []seed{flogin(u, newIP, 0), closes(u, 300)}},
		{"弱い印だけ", "0 0 2 0", recent, []seed{flogin(u, homeHostingIP, 0), closes(u, 300)}},
		{"弱い印と、分からない中の印", "0 0 1 1", -1, []seed{flogin(u, homeHostingIP, 0), closes(u, 300)}},
		{"中の印と、分からない印", "1 0 1 0", -1, []seed{flogin(u, newIP, 0), closes(u, 300)}},
		{"いつもの会社", "0 0 2 0", recent, []seed{flogin(u, homeIP, 0), closes(u, 300)}},
		{"何度入っても 1 人。いちばん強い段", "1 1 1 0", recent, []seed{flogin(u, newIP, 0), flogin(u, foreignIP, 60), flogin(u, homeIP, 90), closes(u, 300), closes(u, 400)}},
		{"操作より後のログイン", "0 0 2 0", recent, []seed{flogin(u, foreignIP, 400), closes(u, 300)}},
		{"follow_window より前のログイン", "0 0 2 0", recent, []seed{flogin(u, foreignIP, -3400), closes(u, 300)}},
		{"ログインの前後が決められない", "0 0 1 1", recent, []seed{flogin(u, foreignIP, 300), closesIn(u, 200, 400)}},
		{"再設定 (reset を書かない)", "0 0 2 0", recent, []seed{freset(u, foreignIP, 0), closes(u, 300)}},
	} {
		st := followStore(t, append([]seed{surgeRead(8, 9, 10, 11, 12), prevOf(u, x.prev), closes(v, 360)}, x.seeds...)...)
		homeUsers(t, st, u)
		c := markedCheck(t, marks...)
		o := surgeOne(t, c, st, noAllowlist(t))
		if split(o) != x.want || o.Data["marked_unknown"] != nil {
			t.Errorf("%s: %s %v, want %s", x.name, split(o), o.Data["marked_unknown"], x.want)
		}
		// 数えるだけ: 足した 4 つの数と要約の終わりのほかは、login_followup を書かない設定と同じ
		c.Followup = LoginFollowup{}
		off := surgeOne(t, c, st, noAllowlist(t))
		if off.Data["marked_unknown"] != surgeMarksOff || split(off) != "<nil> <nil> <nil> <nil>" {
			t.Errorf("%s: 書かない設定: %v", x.name, off.Data)
		}
		if !strings.HasPrefix(o.Summary, off.Summary+"。うち、怪しいログインの印のある人 ") {
			t.Errorf("要約: %s\n%s", o.Summary, off.Summary)
		}
		for _, k := range []string{"marked_users", "strongly_marked_users", "unmarked_users", "unknown_users", "marked_unknown"} {
			delete(o.Data, k)
			delete(off.Data, k)
		}
		if !reflect.DeepEqual(o.Data, off.Data) || o.Key != off.Key || o.Severity != off.Severity || o.Fingerprint != off.Fingerprint {
			t.Errorf("%s: 数のほかが変わった\n%+v\n%+v", x.name, o, off)
		}
	}
}

func TestActionSurgeMarksReset(t *testing.T) {
	c := markedCheck(t, config.MarkForeign)
	c.Followup.Config.Reset = true
	st := followStore(t, surgeRead(8, 9, 10, 11, 12), freset("user:61", foreignIP, 0), closes("user:61", 300), closes("user:62", 300))
	if got := split(surgeOne(t, c, st, noAllowlist(t))); got != "1 1 1 0" {
		t.Errorf("reset を書いた監査: %s", got)
	}
	// 再設定が上限で落ちた日は、ログインの無い人も「分からない」
	metricSeed{st, t}.put(surgeDate(21), "app", cwlogs.MetricFollowupResetsDropped, "", 3)
	if got := split(surgeOne(t, c, st, noAllowlist(t))); got != "1 1 0 1" {
		t.Errorf("再設定が上限で落ちた日: %s", got)
	}
}

// 材料が足りない時は、0 とも「無い人」とも言わない。allowlist の送り元からのログインは印に数えない。
func TestActionSurgeMarksUnknown(t *testing.T) {
	login := flogin("user:61", foreignIP, 0)
	ops := func(s int) []seed {
		return []seed{surgeRead(8, 9, 10, 11, 12), closes("user:61", s), closes("user:62", s)}
	}
	al, err := allowlist.Parse([]byte("source_ips:\n  - cidr: 192.0.2.0/24\n    note: 試験の拠点\n"))
	if err != nil {
		t.Fatal(err)
	}
	dropped := func(metric string) seed { return func(m metricSeed) { fput(m, sec(0), "app", metric, "", 3) } }
	cut := func(m metricSeed) {
		fput(m, sec(0), "app", cwlogs.MetricFollowupTruncated, fmt.Sprint(sec(0)), 1)
	}
	for _, x := range []struct {
		name string
		st   *store.Dir
		al   *allowlist.List
		want string
	}{
		{"全部読んだ", followStore(t, append(ops(300), login)...), noAllowlist(t), "1 1 1 0"},
		{"操作の前を読んでいない", followStore(t, append(ops(-7000), flogin("user:61", foreignIP, -7100))...), noAllowlist(t), "1 1 0 1"},
		{"ログインが上限で落ちた日", followStore(t, append(ops(300), login, dropped(cwlogs.MetricFollowupLoginsDropped))...), noAllowlist(t), "1 1 0 1"},
		{"行の上限で切れた時", followStore(t, append(ops(300), login, cut)...), noAllowlist(t), "1 1 0 1"},
		{"allowlist の送り元", followStore(t, append(ops(300), login)...), al, "0 0 2 0"},
	} {
		if got := split(surgeOne(t, markedCheck(t, config.MarkForeign), x.st, x.al)); got != x.want {
			t.Errorf("%s: %s, want %s", x.name, got, x.want)
		}
	}
	// ソースが login_followup.sources に無い
	c := markedCheck(t, config.MarkForeign)
	c.Followup.Config.Sources = []string{"other"}
	if o := surgeOne(t, c, followStore(t, append(ops(300), login)...), noAllowlist(t)); o.Data["marked_unknown"] != surgeMarksNotCovered || o.Data["marked_users"] != nil || strings.Contains(o.Summary, "怪しいログイン") {
		t.Errorf("%v %s", o.Data, o.Summary)
	}
	// 人ごとの時刻が上限で切れ、利用者が分からない
	st := followStore(t, surgeRead(8, 9, 10, 11, 12), func(m metricSeed) {
		fput(m, sec(0), "app", cwlogs.MetricActionSurgePeak, "close|60m|ab12", 9)
		fput(m, sec(0), "app", cwlogs.MetricActionSurgeCut, "close|ab12", 7)
	})
	if o := surgeOne(t, markedCheck(t, config.MarkForeign), st, noAllowlist(t)); o.Data["details_unknown"] != true || o.Data["marked_unknown"] != surgeMarksNoUserTimes {
		t.Errorf("%v", o.Data)
	}
}

// Registry は、ほかの Set* の後の login_followup を渡す。
func TestSetSurgeFollowup(t *testing.T) {
	cfg := config.DefaultChecks()
	cfg.LoginFollowup = followCheck(t).Config
	r := NewRegistryFor(cfg)
	r.SetOrgs(followOrgs(t), false)
	r.SetSurgeFollowup()
	c, _ := r.Get(actionSurgeName)
	if f := c.(ActionSurge).Followup; f.Disabled() != "" || f.Orgs == nil {
		t.Errorf("%+v", f.Config)
	}
}
