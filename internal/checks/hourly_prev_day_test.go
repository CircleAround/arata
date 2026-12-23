package checks

import (
	"context"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/store"
)

// 材料を置きやすいチェック (乗っ取りの印・ログイン・登録・見張り・罠・宛先) で確かめる。ほかは TestHourlyChecksUseHourlyDates が日の決め方を止める。
// hourly のチェックは、次の日の run (窓が次の日の中) でも前の日の値を評価する (ADR 0147)。値はすべて架空。
// 0 時台の run (再走査が前の日の 23 時から) と、02 時台の run (窓も再走査も次の日の中) の両方で、前の日 (10-21) の観測を返す。
func TestHourlyChecksEvaluatePrevDay(t *testing.T) {
	at := func(day, h int) time.Time { return time.Date(2026, 10, day, h, 0, 0, 0, time.UTC) }
	windows := map[string]collect.Window{
		"0 時台":  {From: at(22, 0), To: at(22, 1), ScanFrom: at(21, 23)},
		"02 時台": {From: at(22, 1), To: at(22, 2), ScanFrom: at(22, 0)},
	}
	for _, c := range []struct {
		name string
		key  string
		eval func(t *testing.T, w collect.Window) []Observation
	}{
		{"user_multi_source", "user:1|2026-10-21", func(t *testing.T, w collect.Window) []Observation {
			st := newStore(t)
			putOrigin(t, st, originDay, "app", "user:1", false, originWin{originAt(23), orgIPs(0, 1, 2, 3, 4)})
			metricSeed{st, t}.put(originDay, "app", cwlogs.MetricMultiMarks, "user:1|N", 1)
			obs, err := originCheck(t).Evaluate(t.Context(), st, w, nil)
			must(t, err)
			return obs
		}},
		{"user_inactive_access", "user:50|2026-10-21", func(t *testing.T, w collect.Window) []Observation {
			st := newStore(t)
			putInactive(metricSeed{st, t}, "2026-10-21", "app", "user:50", "withdrawn", "198.51.100.7", 3, 2, at(21, 23))
			obs, err := UserInactiveAccess{Config: inactiveConfig("app")}.Evaluate(t.Context(), st, w, appAllowlist(t))
			must(t, err)
			return obs
		}},
		{"signup_burst", "198.51.100.7|2026-10-21", func(t *testing.T, w collect.Window) []Observation {
			st := newStore(t)
			putSignup(metricSeed{st, t}, "2026-10-21", "nginx", "198.51.100.7", 4, 5, at(21, 23))
			obs, err := SignupBurst{Config: signupConfig("nginx")}.Evaluate(t.Context(), st, w, appAllowlist(t))
			must(t, err)
			return obs
		}},
		{"signup_waf_risk", "user:1|2026-10-21", func(t *testing.T, w collect.Window) []Observation {
			st := newStore(t)
			m := metricSeed{st, t}
			putRisk(m, "waf", "198.51.100.7", riskAt(23, 0, 0), 1, 1, ja4Rare)
			putSignupID(m, "user:1", "198.51.100.7", riskAt(23, 0, 30))
			obs, err := wafRisk().Evaluate(context.Background(), riskQuery{Dir: st, findings: map[string][]store.Finding{}}, w, prefixAllowlist(t))
			must(t, err)
			return obs
		}},
		{"login_waf_risk", loginKey, func(t *testing.T, w collect.Window) []Observation {
			st := newStore(t)
			for _, s := range []seed{post(loginIP, 0, 1), login("user:1", loginIP, 0, 0)} {
				s(metricSeed{st, t})
			}
			obs, _, err := loginCheck().EvaluateWithNotes(context.Background(), st, w, prefixAllowlist(t))
			must(t, err)
			return obs
		}},
		{"user_watch", watchAdmin + "|" + watchDay + "|foreign", func(t *testing.T, w collect.Window) []Observation {
			m := metricSeed{newStore(t), t}
			m.watch("web", watchAdmin+"|23|requests", 1)
			m.watch("web", watchAdmin+"|23|US", 1)
			obs, _, err := watchCheck().EvaluateWithNotes(context.Background(), m.st, w, appAllowlist(t))
			must(t, err)
			return obs
		}},
		{"trap_hit", "ip|198.51.100.7|2026-10-21", func(t *testing.T, w collect.Window) []Observation {
			st := newStore(t)
			putTrap(metricSeed{st, t}, "2026-10-21", "web", "198.51.100.7", map[string]float64{"lock|fake_admin|path": 1}, nil, at(21, 23), at(21, 23))
			obs, err := TrapHit{Config: config.TrapHit{Sources: []string{"web"}}}.Evaluate(t.Context(), st, w, appAllowlist(t))
			must(t, err)
			return obs
		}},
		{"dest_fanout", "192.0.2.201|2026-10-21", func(t *testing.T, w collect.Window) []Observation {
			st := newStore(t)
			putDest(metricSeed{st, t}, "2026-10-21", "app", "192.0.2.201", 7, at(21, 23), 9, nil)
			obs, _, err := DestFanout{Config: destConfig("app")}.EvaluateWithNotes(t.Context(), st, w, strengthAllowlist(t))
			must(t, err)
			return obs
		}},
	} {
		for wname, w := range windows {
			found := false
			for _, o := range c.eval(t, w) {
				found = found || o.Key == c.key
			}
			if !found {
				t.Errorf("%s (%s の run): 前の日の観測 %s が無い", c.name, wname, c.key)
			}
		}
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
