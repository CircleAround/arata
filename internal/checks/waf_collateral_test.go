package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
)

// waf_collateral (ADR 0142)。値はすべて架空。窓は appWindow (評価する日は 10-20 と 10-21)。

const collLabel = "awswaf:managed:aws:bot-control:bot:verified"

func collCheck() WAFCollateral {
	c := config.DefaultChecks().WAFCollateral
	c.Endpoints = []config.WAFCollateralEndpoint{
		{Name: "payment-notify", Method: "POST", Path: "/webhooks/payment", Severity: "high"},
		{Name: "qr", Methods: []string{"GET"}, Path: "/qr/*", Severity: "medium"},
	}
	c.Labels = []config.WAFCollateralLabel{{Label: collLabel, Severity: "medium"}}
	c.Session = config.WAFCollateralSession{Match: config.WAFCollateralCookieName, Cookie: "_example_session", Countries: []string{"JP"},
		Lines: []config.WAFCollateralLine{
			{Name: "rate", Rules: []string{"rate-example"}, MinIPs: 3, Severity: "medium"},
			{Name: "other", Rules: []string{"block-example"}, MinCount: 1, Severity: "high"},
		}}
	return WAFCollateral{Config: c, Sources: []string{"waf"}}
}

// hoursRead は日 d の時 [from, to] を読み終えたことにする (切れた分は 0)。
func (m metricSeed) hoursRead(source, d string, from, to int) {
	for h := from; h <= to; h++ {
		m.put(d, source, cwlogs.MetricWAFCollateralHoursRead, fmt.Sprintf("%02d", h), 0)
	}
}

func runColl(t *testing.T, m metricSeed, c WAFCollateral) map[string]Observation {
	t.Helper()
	obs, err := c.Evaluate(context.Background(), m.st, appWindow, appAllowlist(t))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Observation{}
	for _, o := range obs {
		if _, dup := got[o.Key]; dup {
			t.Fatalf("同じ Key が 2 つ: %s", o.Key)
		}
		got[o.Key] = o
	}
	return got
}

func collHourOf(t *testing.T, o Observation, h string) collHour {
	t.Helper()
	b, ok := o.Data["by_hour"].(map[string]collHour)[h]
	if !ok {
		t.Fatalf("時 %s が無い: %+v", h, o.Data)
	}
	return b
}

// 入口: BLOCK は止めた要求の数、CAPTCHA・Challenge は解けなかった送り元の数。重大度は設定のまま。同じ日の時は 1 つにまとめる。
func TestWAFCollateralEndpoint(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.hoursRead("waf", shiftDay, 0, 9)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralEndpoint, "payment-notify|BLOCK|block-example|01", 4)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralEndpointIPs, "payment-notify|BLOCK|block-example|01", 2)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralEndpoint, "payment-notify|BLOCK|block-example|05", 1)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralEndpointIPs, "payment-notify|BLOCK|block-example|05", 1)
	// CAPTCHA: 出した送り元 3、次の時の終わりまでに解けなかった 2 (そのうち 1 は後で解いた)
	for metric, v := range map[string]float64{cwlogs.MetricWAFCollateralEndpoint: 4, cwlogs.MetricWAFCollateralEndpointIPs: 3,
		cwlogs.MetricWAFCollateralEndpointUnsolved: 2, cwlogs.MetricWAFCollateralEndpointSolvedLater: 1} {
		m.put(shiftDay, "waf", metric, "qr|CAPTCHA|captcha-example|02", v)
	}
	// 全部解いた時は数えない (出しただけでは巻き添えと言えない)
	for metric, v := range map[string]float64{cwlogs.MetricWAFCollateralEndpoint: 2, cwlogs.MetricWAFCollateralEndpointIPs: 2, cwlogs.MetricWAFCollateralEndpointUnsolved: 0} {
		m.put(shiftDay, "waf", metric, "qr|CHALLENGE|challenge-example|03", v)
	}
	// 設定に無い名前・形の違う key は読まない
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralEndpoint, "old-name|BLOCK|block-example|01", 9)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralEndpoint, "payment-notify|BLOCK|01", 9)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralEndpoint, "payment-notify|BLOCK|block-example|24", 9)
	m.put(shiftDay, "other", cwlogs.MetricWAFCollateralEndpoint, "payment-notify|BLOCK|block-example|06", 9)
	got := runColl(t, m, collCheck())
	if keysOf(got) != "endpoint|payment-notify|"+shiftDay+",endpoint|qr|"+shiftDay {
		t.Fatalf("%v", keysOf(got))
	}
	o := got["endpoint|payment-notify|"+shiftDay]
	if o.Severity != High || fmt.Sprint(o.Data["hours"]) != "[01 05]" || o.Data["kind"] != "endpoint" || o.Data["name"] != "payment-notify" ||
		fmt.Sprint(o.Data["methods"]) != "[POST]" || o.Data["path"] != "/webhooks/payment" {
		t.Fatalf("%s %+v", o.Severity, o.Data)
	}
	if b := collHourOf(t, o, "01"); b.Count != 4 || b.Blocked != 4 || b.BlockedIPs != 2 || fmt.Sprint(b.Rules) != "[block-example]" {
		t.Fatalf("%+v", b)
	}
	q := got["endpoint|qr|"+shiftDay]
	if q.Severity != Medium || fmt.Sprint(q.Data["hours"]) != "[02]" {
		t.Fatalf("%s %+v", q.Severity, q.Data)
	}
	if b := collHourOf(t, q, "02"); b.Count != 2 || b.Issued != 4 || b.IssuedIPs != 3 || b.UnsolvedIPs != 2 || b.SolvedIPs != 1 || b.SolvedLaterIPs != 1 || b.Pending {
		t.Fatalf("%+v", b)
	}
	if e := EvidenceOf(q); fmt.Sprint(e.Sets["hours"]) != "[02]" {
		t.Fatalf("%s", e.String())
	}
	if !strings.Contains(o.Summary, "payment-notify") || !strings.Contains(o.Summary, "01") {
		t.Fatal(o.Summary)
	}
	if _, err := json.Marshal(o.Data); err != nil {
		t.Fatal(err)
	}
}

// CAPTCHA・Challenge は、次の時を読み終えてから判定する (その間に解く人がいる)。23 時はその日のうちに次の時が無いので待たない。
// BLOCK は待たない。min_count は時の数 (止めた要求と解けなかった送り元の和)。
func TestWAFCollateralWaitsForNextHour(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.hoursRead("waf", shiftDay, 0, 3) // 04 時はまだ読んでいない
	m.hoursRead("waf", octDay(20), 23, 23)
	put := func(d, key string, unsolved float64) {
		m.put(d, "waf", cwlogs.MetricWAFCollateralEndpoint, key, 1)
		m.put(d, "waf", cwlogs.MetricWAFCollateralEndpointIPs, key, 1)
		m.put(d, "waf", cwlogs.MetricWAFCollateralEndpointUnsolved, key, unsolved)
	}
	put(shiftDay, "qr|CAPTCHA|captcha-example|02", 1) // 03 時を読み終えた
	put(shiftDay, "qr|CAPTCHA|captcha-example|03", 1) // 04 時を待つ
	put(octDay(20), "qr|CAPTCHA|captcha-example|23", 1)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralEndpoint, "qr|BLOCK|block-example|03", 1)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralEndpointIPs, "qr|BLOCK|block-example|03", 1)
	c := collCheck()
	got := runColl(t, m, c)
	if keysOf(got) != "endpoint|qr|"+octDay(20)+",endpoint|qr|"+shiftDay {
		t.Fatalf("%v", keysOf(got))
	}
	if h := got["endpoint|qr|"+octDay(20)].Data["hours"]; fmt.Sprint(h) != "[23]" {
		t.Fatalf("%v", h)
	}
	q := got["endpoint|qr|"+shiftDay]
	if fmt.Sprint(q.Data["hours"]) != "[02 03]" {
		t.Fatalf("%+v", q.Data)
	}
	if b := collHourOf(t, q, "03"); b.Count != 1 || b.Blocked != 1 || !b.Pending || b.UnsolvedIPs != 0 {
		t.Fatalf("待つ時: %+v", b)
	}
	// 04 時を読み終えたら、03 時は解けなかった送り元を足す
	m.hoursRead("waf", shiftDay, 4, 4)
	c.Config.MinCount = 2
	got = runColl(t, m, c)
	if b := collHourOf(t, got["endpoint|qr|"+shiftDay], "03"); b.Count != 2 || b.Pending || b.UnsolvedIPs != 1 {
		t.Fatalf("%+v", b)
	}
}

// ラベル: 止めた数と出した数 (解いたかを結べない) を、WebACL をまたいで足す。ALLOW と COUNT は数えない。
func TestWAFCollateralLabel(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.put(shiftDay, "waf", cwlogs.MetricWAFLabelActionHour, "acl-a|"+collLabel+"|CAPTCHA|04", 3)
	m.put(shiftDay, "waf", cwlogs.MetricWAFLabelActionHour, "acl-b|"+collLabel+"|BLOCK|04", 1)
	m.put(shiftDay, "waf", cwlogs.MetricWAFLabelActionHour, "acl-a|"+collLabel+"|ALLOW|05", 100)
	m.put(shiftDay, "waf", cwlogs.MetricWAFLabelActionHour, "acl-a|"+collLabel+"|COUNT|06", 100)
	m.put(shiftDay, "waf", cwlogs.MetricWAFLabelActionHour, "acl-a|awswaf:managed:aws:bot-control:bot:other|BLOCK|04", 100)
	got := runColl(t, m, collCheck())
	key := "label|" + collLabel + "|" + shiftDay
	if keysOf(got) != key {
		t.Fatalf("%v", keysOf(got))
	}
	o := got[key]
	if o.Severity != Medium || fmt.Sprint(o.Data["hours"]) != "[04]" || o.Data["counted"] != "issued" {
		t.Fatalf("%+v", o.Data)
	}
	if b := collHourOf(t, o, "04"); b.Count != 4 || b.Blocked != 1 || b.Issued != 3 || b.Actions["CAPTCHA"] != 3 {
		t.Fatalf("%+v", b)
	}
}

// session: 行ごとに min_count (要求の数) か min_ips (送り元の数) を超えた時。推定であることを data に出す。
func TestWAFCollateralSession(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.hoursRead("waf", shiftDay, 0, 8)
	// rate: 07 時に 2 つの送り元を止め、1 つの送り元が CAPTCHA を解けなかった (合わせて 3)。06 時は 2 つの送り元だけ
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSession, "rate|BLOCK|rate-example|07", 40)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionIPs, "rate|BLOCK|rate-example|07", 2)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSession, "rate|CAPTCHA|rate-example|07", 1)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionIPs, "rate|CAPTCHA|rate-example|07", 1)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionUnsolved, "rate|CAPTCHA|rate-example|07", 1)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionBlockIPs, "rate|07", 2)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionHourIPs, "rate|07", 3)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSession, "rate|BLOCK|rate-example|06", 90)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionBlockIPs, "rate|06", 2)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionHourIPs, "rate|06", 2)
	// other: 1 件でも
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSession, "other|BLOCK|block-example|03", 1)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionBlockIPs, "other|03", 1)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionHourIPs, "other|03", 1)
	got := runColl(t, m, collCheck())
	if keysOf(got) != "session|other|"+shiftDay+",session|rate|"+shiftDay {
		t.Fatalf("%v", keysOf(got))
	}
	r := got["session|rate|"+shiftDay]
	if r.Severity != Medium || fmt.Sprint(r.Data["hours"]) != "[07]" || r.Data["estimated"] != true || r.Data["match"] != "cookie_name" ||
		fmt.Sprint(r.Data["countries"]) != "[JP]" || r.Data["min_ips"] != 3 {
		t.Fatalf("%+v", r.Data)
	}
	if b := collHourOf(t, r, "07"); b.IPs != 3 || b.Count != 41 || b.Blocked != 40 || b.UnsolvedIPs != 1 {
		t.Fatalf("%+v", b)
	}
	if o := got["session|other|"+shiftDay]; o.Severity != High || fmt.Sprint(o.Data["hours"]) != "[03]" {
		t.Fatalf("%+v", o.Data)
	}
	// 次の時を待つ間は、止めた送り元だけで数える
	m2 := metricSeed{newStore(t), t}
	m2.hoursRead("waf", shiftDay, 0, 7)
	m2.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSession, "rate|CAPTCHA|rate-example|07", 3)
	m2.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionUnsolved, "rate|CAPTCHA|rate-example|07", 3)
	m2.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionBlockIPs, "rate|07", 0)
	m2.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionHourIPs, "rate|07", 3)
	if got := runColl(t, m2, collCheck()); len(got) != 0 {
		t.Fatalf("%v", keysOf(got))
	}
}

// 何も書かなければ判定しない (ADR 0014)。
func TestWAFCollateralDisabled(t *testing.T) {
	c := WAFCollateral{Config: config.DefaultChecks().WAFCollateral, Sources: []string{"waf"}}
	if c.Disabled() == "" {
		t.Fatal("既定で判定する")
	}
	if collCheck().Disabled() != "" {
		t.Fatal("書いたのに判定しない")
	}
}

// ストアの値は信用しない入力 (ログ由来の名前を含む)。Key は <種類>|<設定の名前>|<窓の日>、重大度は設定の値、時は 00〜23、data は JSON に書ける。
func FuzzWAFCollateral(f *testing.F) {
	for _, s := range []struct {
		metric, key string
		v           float64
	}{{"endpoint", "payment-notify|BLOCK|block-example|01", 3}, {"endpoint_unsolved_ips", "qr|CAPTCHA|x|02", 2}, {"session", "rate|BLOCK|r|1", math.Inf(1)},
		{"session_hour_ips", "rate|07", 5}, {"label", "a|" + collLabel + "|BLOCK|04", 1e300}, {"hours_read", "03", -1}, {"endpoint", "qr|CAPTCHA|a|b|02", math.NaN()}} {
		f.Add(s.metric, s.key, s.v)
	}
	f.Fuzz(func(t *testing.T, metric, key string, v float64) {
		if math.IsNaN(v) {
			return // ストアに書けない
		}
		m := metricSeed{newStore(t), t}
		name := "waf_collateral_" + metric
		if metric == "label" {
			name = cwlogs.MetricWAFLabelActionHour
		}
		m.hoursRead("waf", shiftDay, 0, 23)
		m.put(shiftDay, "waf", name, key, v)
		c := collCheck()
		obs, err := c.Evaluate(context.Background(), m.st, appWindow, appAllowlist(t))
		if err != nil {
			t.Fatal(err)
		}
		sev := map[string]Severity{"endpoint|payment-notify": High, "endpoint|qr": Medium, "label|" + collLabel: Medium, "session|rate": Medium, "session|other": High}
		for _, o := range obs {
			p := strings.Split(o.Key, "|")
			if len(p) != 3 || p[2] != shiftDay || sev[p[0]+"|"+p[1]] == "" || o.Severity != sev[p[0]+"|"+p[1]] {
				t.Fatalf("%s %s", o.Key, o.Severity)
			}
			for h, b := range o.Data["by_hour"].(map[string]collHour) {
				if !validHour(h) || b.Count < 1 || math.IsInf(b.Count, 0) || math.IsNaN(b.Count) {
					t.Fatalf("%s %+v", h, b)
				}
				for _, r := range b.Rules {
					if !collateralRuleShape.MatchString(r) {
						t.Fatalf("rule %q", r)
					}
				}
			}
			if _, err := json.Marshal(o.Data); err != nil {
				t.Fatal(err)
			}
		}
	})
}
