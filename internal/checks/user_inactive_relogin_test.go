package checks

import (
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
)

// ロック中に外部の ID の連携で入り直した後の要求 (relogin。ADR 0123)。値はすべて架空。

func reloginConfig(sources ...string) config.UserInactiveAccess {
	c := inactiveConfig(sources...)
	c.Relogin = config.Relogin{States: []string{"locked"}, Via: []string{"oauth"}, Window: "1h"}
	c.AfterReset.LinkChange = []config.Endpoint{{Method: "POST", Path: "/account/links"}}
	return c
}

func TestUserInactiveAccessRelogin(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d, at := "2026-10-21", time.Date(2026, 10, 21, 2, 0, 0, 0, time.UTC)
	put := func(source, user, state string, n, passed, exempt, relogin float64) {
		putInactive(m, d, source, user, state, "198.51.100.7", n, passed, at)
		if exempt > 0 {
			m.put(d, source, cwlogs.MetricInactivePassedExempt, user+"|"+state, exempt)
		}
		if relogin > 0 {
			m.put(d, source, cwlogs.MetricInactivePassedRelogin, user+"|"+state, relogin)
		}
	}
	put("app", "user:70", "locked", 5, 3, 0, 3) // 入り直しの後だけが通った: medium
	put("app", "user:71", "locked", 6, 4, 1, 3) // 除外と入り直しの後だけ: medium
	put("app", "user:72", "locked", 6, 4, 1, 2) // 1 件残る: critical
	put("app", "user:73", "locked", 3, 3, 2, 9) // 壊れた値は、除外を引いた残りで止める
	put("app", "user:74", "locked", 2, 2, 0, 2) // 別のソースで 1 件残る: critical
	put("app2", "user:74", "locked", 1, 1, 0, 0)
	put("app", "user:75", "locked", 2, 2, 0, 2) // 別の状態で 1 件残る: critical
	put("app", "user:75", "withdrawn", 1, 1, 0, 0)
	put("app", "user:76", "withdrawn", 1, 1, 0, 1) // relogin に書いていない状態の値は読まない

	obs := evaluate(t, UserInactiveAccess{Config: reloginConfig("app", "app2")}, st, appAllowlist(t))
	for _, c := range []struct {
		user                       string
		sev                        Severity
		passed, exempt, relogin, n float64
	}{
		{"user:70", Medium, 0, 0, 3, 5}, {"user:71", Medium, 0, 1, 3, 6}, {"user:72", Critical, 1, 1, 2, 6}, {"user:73", Medium, 0, 2, 1, 3},
		{"user:74", Critical, 1, 0, 2, 3}, {"user:75", Critical, 1, 0, 2, 3}, {"user:76", Critical, 1, 0, 0, 1},
	} {
		o := obs[c.user+"|"+d]
		num := func(k string) float64 { v, _ := o.Data[k].(float64); return v }
		if o.Severity != c.sev || num("passed") != c.passed || num("passed_exempt") != c.exempt || num("passed_relogin") != c.relogin || num("requests") != c.n {
			t.Errorf("%s: %+v", c.user, o)
		}
		if strings.Contains(o.Summary, "入り直した後") != (c.relogin > 0) || strings.Contains(o.Summary, "除外の入口") != (c.exempt > 0) {
			t.Errorf("%s: summary %q", c.user, o.Summary)
		}
		if _, ok := o.Data["passed_relogin"]; ok != (c.relogin > 0) {
			t.Errorf("%s: passed_relogin は 1 以上のときだけ", c.user)
		}
	}
	// 設定を消せば、前に貯めた値があっても下げない
	for k, o := range evaluate(t, UserInactiveAccess{Config: inactiveConfig("app", "app2")}, st, appAllowlist(t)) {
		if !strings.HasPrefix(k, "user:") || o.Severity != Critical || o.Data["passed_relogin"] != nil {
			t.Errorf("relogin なし: %s %+v", k, o)
		}
	}
}

// 下げた medium を片付けた後に、下げられない通った要求が来たら critical で出直す。下げられる要求が増えただけなら出直さない。
func TestUserInactiveAccessReloginEvidence(t *testing.T) {
	observe := func(passed, relogin float64) Observation {
		st := newStore(t)
		m := metricSeed{st, t}
		putInactive(m, "2026-10-21", "app", "user:70", "locked", "198.51.100.7", 9, passed, time.Date(2026, 10, 21, 2, 0, 0, 0, time.UTC))
		m.put("2026-10-21", "app", cwlogs.MetricInactivePassedRelogin, "user:70|locked", relogin)
		return evaluate(t, UserInactiveAccess{Config: reloginConfig("app")}, st, appAllowlist(t))["user:70|2026-10-21"]
	}
	settled, more, worse := observe(3, 3), observe(5, 5), observe(4, 3)
	p := EvidenceOf(settled)
	if settled.Severity != Medium || !TriageAllows(settled.Check, settled.Key, settled.Severity, "ack") {
		t.Fatalf("下げた medium は ack できる: %+v", settled)
	}
	if !EvidenceOf(more).CoveredBy(&p) {
		t.Error("下げられる要求が増えただけで出直した")
	}
	if worse.Severity != Critical || EvidenceOf(worse).CoveredBy(&p) {
		t.Errorf("下げられない通った要求で出直さない: %+v", worse)
	}
}

// ほかの印の重さは変えない: 同じ日の再設定 (R) は、S が medium に下がっても inactive_state を強い印として high のまま。
func TestUserInactiveAccessReloginKeepsMarks(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d, at := "2026-10-21", time.Date(2026, 10, 21, 3, 0, 0, 0, time.UTC)
	putInactive(m, d, "app", "user:70", "locked", "203.0.113.5", 2, 2, at)
	m.put(d, "app", cwlogs.MetricInactivePassedRelogin, "user:70|locked", 2)
	putCand(m, d, "user:70", "R", at, "", "reset", "203.0.113.5", "use", "203.0.113.5")
	cfg := reloginConfig("app")
	cfg.DormantDays, cfg.ResetWindow, cfg.ReturnGap = 90, "1h", "24h"
	o := evaluate(t, UserInactiveAccess{Config: cfg}, st, strengthAllowlist(t))["user:70|"+d]
	if o.Severity != High || !strings.Contains(marksOf(o), "inactive_state=strong") || o.Data["passed_relogin"] != 2.0 {
		t.Fatalf("%+v", o)
	}
}

// link_change を書かなければ、直前に連携が変わった利用者を見分けられないことを coverage.notes に出す。
func TestUserInactiveAccessReloginNote(t *testing.T) {
	blind := reloginConfig("app")
	blind.AfterReset = config.AfterReset{}
	for name, c := range map[string]struct {
		cfg  config.UserInactiveAccess
		want bool
	}{"link_change なし": {blind, true}, "link_change あり": {reloginConfig("app"), false}, "relogin なし": {inactiveConfig("app"), false}} {
		_, notes, err := UserInactiveAccess{Config: c.cfg}.EvaluateWithNotes(t.Context(), newStore(t), appWindow, appAllowlist(t))
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(strings.Join(notes, "\n"), "after_reset.link_change が無い"); got != c.want {
			t.Errorf("%s: %v", name, notes)
		}
	}
}
