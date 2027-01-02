package checks

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/store"
)

// session.signed_in (ADR 0158)。値はすべて架空。

func signedCheck(absent string) WAFCollateral {
	c := collCheck()
	c.Config.Session.SignedIn = config.WAFCollateralSignedIn{Sources: []string{"app"}, LookbackDays: 1, Absent: absent}
	return c
}

// usersOn は日 d の、ログイン中の人がいた送り元 (ip_user_days) を置く。
func (m metricSeed) usersOn(d string, ips ...string) {
	m.t.Helper()
	var rows []store.IPUserRow
	for _, ip := range ips {
		rows = append(rows, store.IPUserRow{IP: ip, Users: 1})
	}
	if err := m.st.ReplaceIPUserDay(m.t.Context(), "app", d, rows, ""); err != nil {
		m.t.Fatal(err)
	}
}

func (m metricSeed) usersRead(d string, from, to int) {
	for h := from; h <= to; h++ {
		m.put(d, "app", cwlogs.MetricWAFCollateralUsersRead, fmt.Sprintf("%02d", h), 0)
	}
}

// blocked は行 line の時 h に、送り元ごとに n 件ずつ BLOCK で止めたことにする。
func (m metricSeed) blocked(line, rule, h string, n float64, ips ...string) {
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSession, line+"|BLOCK|"+rule+"|"+h, n*float64(len(ips)))
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionIPs, line+"|BLOCK|"+rule+"|"+h, float64(len(ips)))
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionBlockIPs, line+"|"+h, float64(len(ips)))
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionHourIPs, line+"|"+h, float64(len(ips)))
	for _, ip := range ips {
		m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralStoppedIP, line+"|"+h+"|"+ip, n)
	}
}

// signedSeed は、前の日と当日の 08 時まで両方のログを読み終え、別の送り元 (192.0.2.200) の人が毎日使っているストア。
func signedSeed(t *testing.T) metricSeed {
	m := metricSeed{newStore(t), t}
	m.hoursRead("waf", shiftDay, 0, 8)
	prev := addDays(shiftDay, -1)
	m.usersRead(prev, 0, 23)
	m.usersRead(shiftDay, 0, 8)
	m.usersOn(prev, "192.0.2.200")
	m.usersOn(shiftDay, "192.0.2.200")
	return m
}

func runSigned(t *testing.T, m metricSeed, c WAFCollateral) (map[string]Observation, string) {
	t.Helper()
	obs, notes, err := c.EvaluateWithNotes(context.Background(), m.st, appWindow, appAllowlist(t))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Observation{}
	for _, o := range obs {
		got[o.Key] = o
	}
	return got, strings.Join(notes, "\n")
}

const otherKey, rateKey = "session|other|" + shiftDay, "session|rate|" + shiftDay

// いなかったと分かれば、lower は 1 段下げ、keep と書かない設定は変えない。送り元の値は出さない。
func TestWAFCollateralSignedInAbsent(t *testing.T) {
	m := signedSeed(t)
	m.blocked("other", "block-example", "03", 5, "192.0.2.1", "192.0.2.2")
	m.blocked("rate", "rate-example", "04", 5, "192.0.2.1", "192.0.2.2", "192.0.2.3")
	for absent, want := range map[string][2]Severity{"lower": {Medium, Low}, "keep": {High, Medium}} {
		got, notes := runSigned(t, m, signedCheck(absent))
		if got[otherKey].Severity != want[0] || got[rateKey].Severity != want[1] || notes != "" {
			t.Fatalf("%s: %+v\n%s", absent, got, notes)
		}
		b := collHourOf(t, got[otherKey], "03")
		if b.Count != 10 || b.IPs != 2 || b.NoUser != 2 || b.SignedIn != 0 || b.UnknownIPs != 0 || !b.BelowLine {
			t.Fatalf("%s: %+v", absent, b)
		}
		o := got[otherKey]
		if !strings.Contains(o.Summary, "止めた送り元 (時ごとの計 2) のうち、その日か前の日にログイン中の人がいたのは 0、いなかったのは 2") ||
			strings.Contains(o.Summary, "1 段下げた") != (absent == "lower") || strings.Contains(fmt.Sprintf("%+v", o), "192.0.2.") {
			t.Fatalf("%s: %+v", absent, o)
		}
	}
	got, _ := runSigned(t, m, collCheck())
	if o := got[otherKey]; o.Severity != High || o.Data["signed_in"] != nil || strings.Contains(o.Summary, "ログイン中の人がいた") || collHourOf(t, o, "03").BelowLine {
		t.Fatalf("書かない設定: %+v", o)
	}
}

// 印が重なれば、lower でも行に書いた重大度のまま。
func TestWAFCollateralSignedInKeepsHigh(t *testing.T) {
	prev := addDays(shiftDay, -1)
	type tc struct {
		name  string
		seed  func(m metricSeed)
		check func(t *testing.T, b collHour, notes string)
	}
	two := []string{"192.0.2.1", "192.0.2.2"}
	base := func(m metricSeed) { m.blocked("other", "block-example", "03", 5, two...) }
	unknown := func(t *testing.T, b collHour, notes string) {
		if b.UnknownIPs != 2 || b.NoUser != 0 || b.BelowLine || !strings.Contains(notes, "時 03 は、signed_in のソースのログを") {
			t.Fatalf("%+v\n%s", b, notes)
		}
	}
	for _, c := range []tc{
		{"前の日にいた送り元が 1 つ混ざる", func(m metricSeed) { base(m); m.usersOn(prev, "192.0.2.200", "192.0.2.2") }, func(t *testing.T, b collHour, _ string) {
			if b.SignedIn != 1 || b.SignedInToday != 0 || b.NoUser != 1 {
				t.Fatalf("%+v", b)
			}
		}},
		{"その日にいた送り元が 1 つ混ざる", func(m metricSeed) { base(m); m.usersOn(shiftDay, "192.0.2.200", "192.0.2.2") }, func(t *testing.T, b collHour, _ string) {
			if b.SignedIn != 1 || b.SignedInToday != 1 || b.NoUser != 1 {
				t.Fatalf("%+v", b)
			}
		}},
		{"止めた時のアプリのログを切れて読んだ", func(m metricSeed) { base(m); m.put(shiftDay, "app", cwlogs.MetricWAFCollateralUsersRead, "03", 1) }, unknown},
		{"前の日の時が切れている", func(m metricSeed) { base(m); m.put(prev, "app", cwlogs.MetricWAFCollateralUsersRead, "20", 1) }, unknown},
		// 全員を止めた形: 前の日は使っていて、その日はアプリに誰も届かない
		{"その日の利用者が 0 人", func(m metricSeed) { base(m); m.usersOn(shiftDay) }, unknown},
		{"全員を止めた (前の日の人が止まる)", func(m metricSeed) { base(m); m.usersOn(prev, two...); m.usersOn(shiftDay) }, func(t *testing.T, b collHour, _ string) {
			if b.SignedIn != 2 {
				t.Fatalf("%+v", b)
			}
		}},
		{"残さなかった送り元がある", func(m metricSeed) {
			base(m)
			m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSession, "other|BLOCK|block-example|03", 11)
			m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionHourIPs, "other|03", 3)
			m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionBlockIPs, "other|03", 3)
		}, func(t *testing.T, b collHour, _ string) {
			if b.NoUser != 2 || b.UnknownIPs != 1 || b.BelowLine {
				t.Fatalf("%+v", b)
			}
		}},
		{"送り元ごとの和が時の数より多い (食い違い)", func(m metricSeed) {
			base(m)
			m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralStoppedIP, "other|03|192.0.2.9", 90)
		}, func(t *testing.T, b collHour, _ string) {
			if b.NoUser != 0 || b.BelowLine {
				t.Fatalf("%+v", b)
			}
		}},
		{"解けなかった送り元に、いた人が混ざる", func(m metricSeed) {
			m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSession, "other|CHALLENGE|block-example|03", 2)
			m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionIPs, "other|CHALLENGE|block-example|03", 2)
			m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionUnsolved, "other|CHALLENGE|block-example|03", 2)
			m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionHourIPs, "other|03", 2)
			for _, ip := range two {
				m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralUnsolvedIP, "other|03|"+ip, 1)
			}
			m.usersOn(prev, "192.0.2.200", "192.0.2.1")
		}, func(t *testing.T, b collHour, _ string) {
			if b.Count != 2 || b.SignedIn != 1 || b.NoUser != 1 || b.BelowLine {
				t.Fatalf("%+v", b)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := signedSeed(t)
			c.seed(m)
			got, notes := runSigned(t, m, signedCheck("lower"))
			if got[otherKey].Severity != High {
				t.Fatalf("下げてはいけない: %+v\n%s", got, notes)
			}
			c.check(t, collHourOf(t, got[otherKey], "03"), notes)
		})
	}
	// まだ読み終えていない時 (アプリのログが WAF より遅れている)
	t.Run("止めた時を読み終えていない", func(t *testing.T) {
		m := metricSeed{newStore(t), t}
		m.hoursRead("waf", shiftDay, 0, 8)
		m.usersRead(prev, 0, 23)
		m.usersRead(shiftDay, 0, 2)
		m.usersOn(prev, "192.0.2.200")
		m.usersOn(shiftDay, "192.0.2.200")
		base(m)
		got, notes := runSigned(t, m, signedCheck("lower"))
		if got[otherKey].Severity != High {
			t.Fatalf("%+v", got)
		}
		unknown(t, collHourOf(t, got[otherKey], "03"), notes)
		// 読み終えれば下げる
		m.usersRead(shiftDay, 3, 3)
		if got, _ := runSigned(t, m, signedCheck("lower")); got[otherKey].Severity != Medium {
			t.Fatalf("%+v", got)
		}
	})
	// 送り元の数の線 (rate は 3): いた送り元だけで線を超えれば、いなかった送り元がいくつ混ざっても下げない。届かなければ下げる
	t.Run("送り元の数の線", func(t *testing.T) {
		m := signedSeed(t)
		m.blocked("rate", "rate-example", "05", 2, "192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5")
		m.usersOn(prev, "192.0.2.200", "192.0.2.1", "192.0.2.2")
		if got, _ := runSigned(t, m, signedCheck("lower")); got[rateKey].Severity != Low {
			t.Fatalf("%+v", got)
		}
		m.usersOn(shiftDay, "192.0.2.200", "192.0.2.3")
		if got, _ := runSigned(t, m, signedCheck("lower")); got[rateKey].Severity != Medium {
			t.Fatalf("%+v", got)
		}
	})
	// 同じ日の後の時に、いた人が止まれば high に上がる。入口とラベルは下げない
	t.Run("後の時で上がる", func(t *testing.T) {
		m := signedSeed(t)
		base(m)
		m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralEndpoint, "payment-notify|BLOCK|block-example|03", 1)
		got, _ := runSigned(t, m, signedCheck("lower"))
		if got[otherKey].Severity != Medium || got["endpoint|payment-notify|"+shiftDay].Severity != High {
			t.Fatalf("%+v", got)
		}
		m.blocked("other", "block-example", "06", 1, "192.0.2.200")
		got, _ = runSigned(t, m, signedCheck("lower"))
		if o := got[otherKey]; o.Severity != High || strings.Contains(o.Summary, "1 段下げた") {
			t.Fatalf("%+v", o)
		}
	})
}
