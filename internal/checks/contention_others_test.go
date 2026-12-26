package checks

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// 取り合いの見方 (contention。ADR 0150) は、user_inactive_access のほかのチェックを変えない。値はすべて架空。

// contentionPair は、contention の有無だけが違う 2 つの設定。
func contentionPair() (on, off config.Checks) {
	c := config.DefaultChecks()
	c.SignupBurst.Sources = []string{"app"}
	u := inactiveConfig("app")
	u.DormantDays, u.ResetWindow, u.ReturnGap = 90, "1h", "24h"
	u.SuspectIPReasons, u.StrongIPReasons = []string{"waf_block", "sign_in_failure"}, []string{"waf_block"}
	u.CloudRanges, u.RelayRanges, u.Anonymous = true, true, true
	u.Flow, u.AfterReset = flowConfig(), afterConfig()
	u.AfterReset.PayoutChange = []config.Endpoint{{Method: "PUT", Path: "/account/payout"}}
	u.AfterReset.AccountClose = []config.Endpoint{{Method: "POST", Path: "/account/close"}}
	c.UserInactiveAccess = u
	c.UserMultiSource = multiConfig("app")
	c.TrapHit = config.TrapHit{Sources: []string{"app"}}
	c.SignupWAF, c.SignupWAFRisk = wafRisk().WAF, wafRisk().Config
	c.LoginWAFRisk = loginCheck().Config
	c.UserWatch = watchCheck().Config
	c.ClientMismatch = clientConfig()
	c.DestFanout.Sources = []string{"app"}
	on, off = c, c
	on.UserInactiveAccess.Contention = contentionSettings()
	return on, off
}

// runAll は、登録したチェックを順に評価し、1 つごとに差分判定まで通す (後のチェックは前のチェックの finding を読む)。返すのはチェック → 観測の JSON (key の順)。
func runAll(t *testing.T, st *store.Dir, c config.Checks) map[string][]string {
	t.Helper()
	r := NewRegistryFor(c)
	r.SetCloudRanges(strengthTable(t))
	r.SetIPList(&config.IPList{Active: 7 * 24 * time.Hour})
	al, n, out := strengthAllowlist(t), 0, map[string][]string{}
	for _, name := range r.Names() {
		ch, _ := r.Get(name)
		if d, ok := ch.(Disabler); ok && d.Disabled() != "" {
			continue
		}
		var obs []Observation
		var err error
		if p, ok := ch.(Proposer); ok {
			_, obs, err = p.Propose(t.Context(), st, appWindow)
		} else {
			obs, err = ch.Evaluate(t.Context(), st, appWindow, al)
		}
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := Diff(t.Context(), st, DiffParams{Check: name, Mode: ch.Mode(), Window: appWindow, Now: now, NewID: func() string { n++; return name + strings.Repeat("x", n) }}, obs); err != nil {
			t.Fatal(err)
		}
		out[name] = []string{}
		for _, o := range obs {
			b, err := json.Marshal(o)
			if err != nil {
				t.Fatal(err)
			}
			out[name] = append(out[name], string(b))
		}
		slices.Sort(out[name])
	}
	return out
}

// seedWeakReset は、弱い印 1 つの再設定 (今までの見方で medium。印は再設定の送り元がクラウド) と、取り合いの見方で読む出来事 (再設定だけ) を置く。
func seedWeakReset(m metricSeed, user string) {
	putCand(m, contDay, user, "R", contAt(3, 0), "", "reset", "192.0.2.10", "use", "192.0.2.10")
	putEvents(m, contDay, user, rev{"reset", contAt(3, 0), "192.0.0.0/16"})
}

// putRecorded は、送り元の組を記録した印 (ADR 0131) を置く。
func putRecorded(m metricSeed) {
	m.t.Helper()
	if err := m.st.UpsertMetric(m.t.Context(), record.Metric{Date: contDay, Source: "app", From: record.KindHTTPUserActivity, Metric: record.MetricUserIPRecorded, Value: 1}); err != nil {
		m.t.Fatal(err)
	}
}

func seedAll(t *testing.T, st *store.Dir) {
	m := metricSeed{st, t}
	if err := st.ReplaceIPListDay(t.Context(), "app", contDay, []store.IPListRow{{Date: contDay, Source: "app", Reason: "waf_block", IP: "192.0.2.150", Count: 3}}, ""); err != nil {
		t.Fatal(err)
	}
	putRead(m, contDay, 24, 24)
	putRecorded(m)
	m.put(contDay, "app", cwlogs.MetricResetFlowHours, "", 24)
	// 再設定: 今までの見方で medium・high、取り合いで high、どちらでもない
	seedWeakReset(m, "user:1")
	putCand(m, contDay, "user:2", "R", contAt(4, 0), "", "reset", "192.0.2.150", "use", "192.0.2.150") // 強い印 (waf_block)
	putEvents(m, contDay, "user:2", rev{"reset", contAt(4, 0), "192.0.0.0/16"})
	putCand(m, contDay, "user:3", "R+D", contAt(5, 0), "2026-05-01", "reset", "192.0.2.220", "use", "192.0.2.221")
	putEvents(m, contDay, "user:3", rev{"reset", contAt(5, 0), home}, rev{"fail", contAt(6, 0), away}, rev{"email_change", contAt(6, 5), home})
	putAfter(m, contDay, "user:3", map[string]float64{"email_change": 1})
	putInactive(m, contDay, "app", "user:4", "withdrawn", "198.51.100.9", 5, 3, contAt(7, 0))
	// signup_burst: 作られた ID が R を持つ (related)
	putSignup(m, contDay, "app", "192.0.2.207", 5, 5, contAt(1, 0))
	m.put(contDay, "app", cwlogs.MetricSignupWindowIDs, "192.0.2.207|user:1", float64(contAt(1, 0).Unix()))
	// signup_waf_risk: 危ない登録の後に、弱い印の再設定 (user:1)・印の無い登録 (user:8)
	putRisk(m, "waf", "198.51.100.7", contAt(1, 0), 1, 1, "")
	putSignupID(m, "user:1", "198.51.100.7", contAt(1, 0).Add(30*time.Second))
	putRisk(m, "waf", "198.51.100.8", contAt(1, 10), 1, 1, "")
	putSignupID(m, "user:8", "198.51.100.8", contAt(1, 10).Add(30*time.Second))
	// login_waf_risk: ログインの後の送信と変更
	for _, s := range []seed{login("user:1", "198.51.100.20", 0, 0), post("198.51.100.20", 0, 1), write("198.51.100.20", "outbound", 5, 5, 2), write("198.51.100.20", "email_change", 6, 6, 1)} {
		s(m)
	}
	four := []string{"192.0.2.10", "198.51.100.2", "192.168.0.4", "10.1.0.5"}
	putMulti(m, contDay, "app", "user:80", multiSeed{wide: 6, hour: contAt(2, 0), ips: append(slices.Clone(four), "172.16.0.6", "2001:db8::1")})
	putMulti(m, contDay, "app", "user:83", multiSeed{wide: 4, hour: contAt(5, 0), ips: four, marks: map[string]float64{"D": 1, "R": 1}})
	putTrap(m, contDay, "app", "198.51.100.77", map[string]float64{"lock|fake_admin|path": 2}, map[string]time.Time{"42": contAt(1, 0)}, contAt(1, 0), contAt(2, 0))
	m.put(contDay, "app", cwlogs.MetricUserWatchHour, watchAdmin+"|03|requests", 500)
	m.put(contDay, "app", cwlogs.MetricUserWatchHoursRead, "03", 0)
	putClientDays(m, "2026-10-01", 21)
	putClient(m, contDay, "app_ios|"+cmApp+"|ok", 5000, 800, nil)
	putClient(m, contDay, "app_ios|"+cmTool+"|ok", 300, 40, map[string]float64{"02": 200, "05": 100})
	putDest(m, contDay, "app", "192.0.2.30", 500, contAt(2, 0), 600, nil)
}

func TestContentionKeepsOtherChecks(t *testing.T) {
	on, off := contentionPair()
	run := func(c config.Checks) map[string][]string {
		st := newStore(t)
		seedAll(t, st)
		return runAll(t, st, c)
	}
	a, b := run(on), run(off)
	if !slices.Equal(slices.Sorted(maps.Keys(a)), slices.Sorted(maps.Keys(b))) {
		t.Fatal("動くチェックが違う")
	}
	// 空どうしを比べて通さない: 日の値か finding を通して関わりうるチェックは、どれも観測を持つ
	for _, name := range []string{"user_inactive_access", "signup_burst", "signup_waf_risk", "login_waf_risk", "user_multi_source", "trap_hit", "user_watch", "client_mismatch"} {
		if len(b[name]) == 0 {
			t.Errorf("%s の観測が無い (比べになっていない)", name)
		}
	}
	for name := range b {
		// 違ってよいのは user_inactive_access だけ (見方そのものを変える)
		if same := slices.Equal(a[name], b[name]); same == (name == userInactiveAccessName) {
			t.Errorf("%s: 同じ = %v\ncontention あり %s\ncontention なし %s", name, same, strings.Join(a[name], "\n"), strings.Join(b[name], "\n"))
		}
	}
}

// 危ない登録の後の再設定を、contention の有無で比べる。違ってよいのは取り合いの形だけ (contention の指摘が増え、それも後の動きに数える)。
func TestSignupWAFRiskWithContention(t *testing.T) {
	for _, c := range []struct {
		name    string
		seed    func(m metricSeed)
		on, off Severity
	}{
		{"弱い印 1 つの再設定", func(m metricSeed) { seedWeakReset(m, "user:1") }, High, High},
		{"怪しい IP の一覧の強い印", func(m metricSeed) { // 一覧も今までの見方の評価に渡っている
			if err := m.st.ReplaceIPListDay(m.t.Context(), "app", contDay, []store.IPListRow{{Date: contDay, Source: "app", Reason: "waf_block", IP: "192.168.5.5", Count: 3}}, ""); err != nil {
				m.t.Fatal(err)
			}
			putCand(m, contDay, "user:1", "R", contAt(3, 0), "", "reset", "192.168.5.5", "use", "192.168.5.5")
			putEvents(m, contDay, "user:1", rev{"reset", contAt(3, 0), away})
		}, High, High},
		{"印の無い再設定", func(m metricSeed) {
			putCand(m, contDay, "user:1", "R", contAt(3, 0), "", "reset", "192.0.2.220", "use", "192.0.2.220")
			putEvents(m, contDay, "user:1", rev{"reset", contAt(3, 0), home})
		}, Medium, Medium},
		{"印の無い再設定と取り合い", func(m metricSeed) {
			putCand(m, contDay, "user:1", "R", contAt(3, 0), "", "reset", "192.0.2.220", "use", "192.0.2.220")
			putEvents(m, contDay, "user:1", rev{"reset", contAt(3, 0), home}, rev{"fail", contAt(4, 0), away}, rev{"email_change", contAt(4, 5), home})
		}, High, Medium},
		{"ほかの利用者の弱い印", func(m metricSeed) { seedWeakReset(m, "user:2") }, Medium, Medium},
	} {
		t.Run(c.name, func(t *testing.T) {
			on, off := contentionPair()
			for i, want := range []Severity{c.on, c.off} {
				st := newStore(t)
				m := metricSeed{st, t}
				putRead(m, contDay, 24, 24)
				putRecorded(m)
				putRisk(m, "waf", "198.51.100.7", contAt(1, 0), 1, 1, "")
				putSignupID(m, "user:1", "198.51.100.7", contAt(1, 0).Add(30*time.Second))
				c.seed(m)
				got := runAll(t, st, []config.Checks{on, off}[i])["signup_waf_risk"]
				var o Observation
				if len(got) != 1 || json.Unmarshal([]byte(got[0]), &o) != nil || o.Severity != want {
					t.Errorf("contention %v: %v, want %s", i == 0, got, want)
				}
			}
		})
	}
}

// 登録の日から follow_days の間の後の日の再設定も読む (窓より前の登録)。follow_days を過ぎたものは読まない。
func TestSignupWAFRiskContentionLookback(t *testing.T) {
	on, _ := contentionPair()
	for signup, want := range map[int]bool{19: true, 18: false} { // follow_days 3: 10-19 の登録は 10-21 まで、10-18 の登録は 10-20 まで
		st := newStore(t)
		m := metricSeed{st, t}
		putRead(m, contDay, 24, 24)
		putRecorded(m)
		at := time.Date(2026, 10, signup, 8, 0, 0, 0, time.UTC)
		putRisk(m, "waf", "198.51.100.7", at, 1, 1, "")
		putSignupID(m, "user:1", "198.51.100.7", at.Add(20*time.Second))
		seedWeakReset(m, "user:1")
		got := runAll(t, st, on)["signup_waf_risk"]
		if len(got) != 1 || strings.Contains(got[0], `"later":["user_inactive_access"]`) != want || strings.Contains(got[0], `"high"`) != want {
			t.Errorf("登録 10-%d: %v", signup, got)
		}
	}
}

// 送り元の組の記録が無い日は、今までの見方の印を読み切れない。重大度は変えず、分からないと書く。
func TestSignupWAFRiskContentionUnknown(t *testing.T) {
	on, off := contentionPair()
	st := newStore(t)
	m := metricSeed{st, t}
	putRisk(m, "waf", "198.51.100.7", contAt(1, 0), 1, 1, "")
	putSignupID(m, "user:1", "198.51.100.7", contAt(1, 0).Add(30*time.Second))
	if err := st.UpsertMetric(t.Context(), record.Metric{Date: contDay, Source: "app", From: record.KindHTTPUserActivity, Metric: cwlogs.MetricActivityHours, Value: 24}); err != nil {
		t.Fatal(err)
	}
	for i, c := range []config.Checks{on, off} {
		got := runAll(t, st, c)["signup_waf_risk"]
		if len(got) != 1 || strings.Contains(got[0], `"later_unknown_inactive":["2026-10-21"]`) != (i == 0) || !strings.Contains(got[0], `"medium"`) {
			t.Errorf("contention %v: %v", i == 0, got)
		}
	}
	for _, c := range []config.Checks{on, off} {
		ch, _ := NewRegistryFor(c).Get("signup_waf_risk")
		n := len(ch.(UserIPReader).UserIPNeeds(collect.Window{From: now.Add(-24 * time.Hour), To: now}))
		if want := map[bool]int{true: 4, false: 2}[c.UserInactiveAccess.Contention.Enabled()]; n != want {
			t.Errorf("読む組 %d, want %d", n, want)
		}
	}
}
