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
		{"session_hour_ips", "rate|07", 5}, {"label", "a|" + collLabel + "|BLOCK|04", 1e300}, {"label_rule", "a|" + collLabel + "|BLOCK|crawler-limit-example|04", 1e300}, {"hours_read", "03", -1}, {"endpoint", "qr|CAPTCHA|a|b|02", math.NaN()}} {
		f.Add(s.metric, s.key, s.v)
	}
	f.Fuzz(func(t *testing.T, metric, key string, v float64) {
		if math.IsNaN(v) {
			return // ストアに書けない
		}
		m := metricSeed{newStore(t), t}
		name := "waf_collateral_" + metric
		switch metric {
		case "label":
			name = cwlogs.MetricWAFLabelActionHour
		case "label_rule":
			name = cwlogs.MetricWAFLabelRuleHour
		}
		m.hoursRead("waf", shiftDay, 0, 23)
		m.put(shiftDay, "waf", cwlogs.MetricWAFLabelActionHour, "a|"+collLabel+"|BLOCK|04", 3)
		m.put(shiftDay, "waf", name, key, v)
		c := collCheck()
		c.Config.Labels[0].ExcludeRules = []string{"crawler-limit-example"}
		obs, _, err := c.EvaluateWithNotes(context.Background(), m.st, appWindow, appAllowlist(t))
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
				// 除いた数は、除く前のラベルの数を超えない (終了ルールの値を信用しない)。ラベルでなければ除かない
				if b.Excluded < 0 || math.IsInf(b.Excluded, 0) || p[0] != "label" && b.Excluded != 0 || metric != "label" && b.Excluded > 3 {
					t.Fatalf("excluded %s %+v", h, b)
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

// signed_in の材料 (送り元ごとの値・読み終えた時の印) がどんな値でも、ログイン中の人がいた送り元が止まった時があれば下げない (ADR 0158)。
func FuzzWAFCollateralSignedIn(f *testing.F) {
	f.Add("waf", cwlogs.MetricWAFCollateralStoppedIP, "other|03|192.0.2.1", 1.0)
	f.Add("waf", cwlogs.MetricWAFCollateralStoppedIP, "other|03|192.0.2.200", math.Inf(1))
	f.Add("waf", cwlogs.MetricWAFCollateralUnsolvedIP, "other|3|x|y", -1.0)
	f.Add("waf", cwlogs.MetricWAFCollateralSession, "other|BLOCK|block-example|03", 0.5)
	f.Add("waf", cwlogs.MetricWAFCollateralSessionHourIPs, "other|03", 0.0)
	f.Add("app", cwlogs.MetricWAFCollateralUsersRead, "03", 1e300)
	f.Fuzz(func(t *testing.T, src, metric, key string, v float64) {
		if math.IsNaN(v) || src != "waf" && src != "app" {
			return
		}
		m := signedSeed(t)
		m.blocked("other", "block-example", "03", 2, "192.0.2.200", "192.0.2.7")
		m.blocked("other", "block-example", "04", 2, "192.0.2.8")
		m.put(shiftDay, src, metric, key, v)
		got, _ := runSigned(t, m, signedCheck("lower"))
		for k, o := range got {
			all := true
			for h, b := range o.Data["by_hour"].(map[string]collHour) {
				all = all && b.BelowLine
				if b.SignedIn < 0 || b.NoUser < 0 || b.UnknownIPs < 0 || b.SignedInToday > b.SignedIn || b.SignedIn > b.IPs || b.NoUser > b.IPs {
					t.Fatalf("%s %s %+v", k, h, b)
				}
				if k == otherKey && h == "03" && b.Blocked >= 4 && (b.BelowLine || o.Severity != High) {
					t.Fatalf("いた送り元が止まったのに下げた: %+v %s", b, o.Severity)
				}
			}
			if k == otherKey && (o.Severity == Medium) != all {
				t.Fatalf("%s: %+v", o.Severity, o.Data)
			}
			if _, err := json.Marshal(o.Data); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// ラベルの exclude_rules (ADR 0142 の追記): そのルールが終了ルールの行は、そのラベルの数に入れない。除いた数は data の excluded に出し、
// 除かなければ鳴っていた時と、評価した範囲の waf_lines に 1 度も出ていない名前は coverage の注記に出す (重大度は付けない)。
func TestWAFCollateralLabelExcludeRules(t *testing.T) {
	seed := func(t *testing.T) metricSeed {
		m := metricSeed{newStore(t), t}
		// 04 時: 止めた 5 (除くルール 4、ほかのルール 1)。WebACL をまたいで名前だけで当てる
		m.put(shiftDay, "waf", cwlogs.MetricWAFLabelActionHour, "acl-a|"+collLabel+"|BLOCK|04", 3)
		m.put(shiftDay, "waf", cwlogs.MetricWAFLabelActionHour, "acl-b|"+collLabel+"|BLOCK|04", 2)
		m.put(shiftDay, "waf", cwlogs.MetricWAFLabelRuleHour, "acl-a|"+collLabel+"|BLOCK|crawler-limit-example|04", 2)
		m.put(shiftDay, "waf", cwlogs.MetricWAFLabelRuleHour, "acl-b|"+collLabel+"|BLOCK|crawler-limit-example|04", 2)
		m.put(shiftDay, "waf", cwlogs.MetricWAFLabelRuleHour, "acl-a|"+collLabel+"|BLOCK|block-example|04", 1)
		// 05 時: CAPTCHA を出した 3 は全部が除くルール (除けば鳴らない)
		m.put(shiftDay, "waf", cwlogs.MetricWAFLabelActionHour, "acl-a|"+collLabel+"|CAPTCHA|05", 3)
		m.put(shiftDay, "waf", cwlogs.MetricWAFLabelRuleHour, "acl-a|"+collLabel+"|CAPTCHA|crawler-limit-example|05", 3)
		// 06 時: 終了ルールの値がラベルの数より大きい (信用しない。ラベルの数を超えて引かない)
		m.put(shiftDay, "waf", cwlogs.MetricWAFLabelActionHour, "acl-a|"+collLabel+"|CHALLENGE|06", 2)
		m.put(shiftDay, "waf", cwlogs.MetricWAFLabelRuleHour, "acl-a|"+collLabel+"|CHALLENGE|crawler-limit-example|06", 50)
		// グループの中のルールの形・前の部分が同じ名前・別のラベルは除かない
		m.put(shiftDay, "waf", cwlogs.MetricWAFLabelActionHour, "acl-a|"+collLabel+"|BLOCK|07", 2)
		m.put(shiftDay, "waf", cwlogs.MetricWAFLabelRuleHour, "acl-a|"+collLabel+"|BLOCK|crawler-limit-example/inner|07", 1)
		m.put(shiftDay, "waf", cwlogs.MetricWAFLabelRuleHour, "acl-a|"+collLabel+"|BLOCK|crawler-limit|07", 1)
		m.put(shiftDay, "waf", cwlogs.MetricWAFLabelRuleHour, "acl-a|awswaf:managed:aws:bot-control:bot:other|BLOCK|crawler-limit-example|07", 9)
		// 形の違う key は読まない
		m.put(shiftDay, "waf", cwlogs.MetricWAFLabelRuleHour, "acl-a|"+collLabel+"|BLOCK|07", 9)
		m.put(shiftDay, "other", cwlogs.MetricWAFLabelRuleHour, "acl-a|"+collLabel+"|BLOCK|crawler-limit-example|07", 9)
		// waf_lines の終了ルール (評価する範囲で crawler-limit-example は出ている)
		m.put(shiftDay, "waf", cwlogs.MetricWAFRuleHoursRead, "04", 100)
		m.put(shiftDay, "waf", cwlogs.MetricWAFRuleHour, "acl-a|crawler-limit-example|BLOCK|04", 4)
		return m
	}
	run := func(t *testing.T, m metricSeed, c WAFCollateral) (map[string]Observation, []string) {
		t.Helper()
		obs, notes, err := c.EvaluateWithNotes(context.Background(), m.st, appWindow, appAllowlist(t))
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]Observation{}
		for _, o := range obs {
			got[o.Key] = o
		}
		return got, notes
	}
	key := "label|" + collLabel + "|" + shiftDay

	// 書かなければ今までどおり (終了ルールの値を読んでも引かない)
	got, notes := run(t, seed(t), collCheck())
	if o := got[key]; fmt.Sprint(o.Data["hours"]) != "[04 05 06 07]" || o.Data["excluded"] != nil || o.Data["exclude_rules"] != nil {
		t.Fatalf("書かない: %+v", o.Data)
	}
	if b := collHourOf(t, got[key], "04"); b.Count != 5 || b.Excluded != 0 {
		t.Fatalf("%+v", b)
	}
	if len(notes) != 0 {
		t.Fatalf("書かないのに注記: %v", notes)
	}

	c := collCheck()
	c.Config.Labels[0].ExcludeRules = []string{"crawler-limit-example"}
	got, notes = run(t, seed(t), c)
	o := got[key]
	if fmt.Sprint(o.Data["hours"]) != "[04 07]" || fmt.Sprint(o.Data["exclude_rules"]) != "[crawler-limit-example]" || o.Data["excluded"] != float64(4) {
		t.Fatalf("除く: %+v", o.Data)
	}
	if b := collHourOf(t, o, "04"); b.Count != 1 || b.Blocked != 1 || b.Excluded != 4 || b.Actions["BLOCK"] != 1 {
		t.Fatalf("04: %+v", b)
	}
	if b := collHourOf(t, o, "07"); b.Count != 2 || b.Excluded != 0 {
		t.Fatalf("07: %+v", b)
	}
	// 除かなければ鳴っていた時 (05・06) は注記。名前は評価する範囲に出ているので、出ていないの注記は無い
	if len(notes) != 1 || !strings.Contains(notes[0], collLabel) || !strings.Contains(notes[0], shiftDay) || !strings.Contains(notes[0], "05・06") ||
		!strings.Contains(notes[0], "除かなければ鳴っていた") || !strings.Contains(notes[0], "計 5") {
		t.Fatalf("notes: %v", notes)
	}
	if _, err := json.Marshal(o.Data); err != nil {
		t.Fatal(err)
	}

	// 評価する範囲の waf_lines に 1 度も出ていない名前は注記 (綴りの誤りか、めったに当たらないルール)
	c.Config.Labels[0].ExcludeRules = []string{"crawler-limit-example", "typo-example"}
	_, notes = run(t, seed(t), c)
	var seen []string
	for _, n := range notes {
		if strings.Contains(n, "1 度も出ていない") {
			seen = append(seen, n)
		}
	}
	if len(seen) != 1 || !strings.Contains(seen[0], "typo-example") || strings.Contains(seen[0], "crawler-limit-example") {
		t.Fatalf("出ていない: %v", notes)
	}
	// waf_lines を 1 時も読み終えていない範囲では、出ていないと言わない
	m2 := metricSeed{newStore(t), t}
	m2.put(shiftDay, "waf", cwlogs.MetricWAFLabelActionHour, "acl-a|"+collLabel+"|BLOCK|04", 3)
	if _, notes := run(t, m2, c); len(notes) != 0 {
		t.Fatalf("読んでいない範囲: %v", notes)
	}
}

// session の除いた分 (exclude_paths) と、別のパスで解いた送り元 (ADR 0157)。除いただけなら鳴らさず注記に、鳴ったら報告の文と data に残す。
// 除いた分があっても、画面の巻き添えが線を超えれば、今までどおり設定の重大度で鳴る。
func TestWAFCollateralSessionExcluded(t *testing.T) {
	seed := func() metricSeed {
		m := metricSeed{newStore(t), t}
		m.hoursRead("waf", shiftDay, 0, 8)
		return m
	}
	eval := func(m metricSeed) (map[string]Observation, string) {
		t.Helper()
		obs, notes, err := collCheck().EvaluateWithNotes(context.Background(), m.st, appWindow, appAllowlist(t))
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]Observation{}
		for _, o := range obs {
			got[o.Key] = o
		}
		return got, strings.Join(notes, "\n")
	}
	// other (1 件で high): 02 時は除いた BLOCK だけ、03 時は除いた Challenge (解けなかった 1) だけ、04 時は別のパスで解いた 2 だけ
	m := seed()
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSession, "other|BLOCK|block-example|02", 0)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionExcluded, "other|BLOCK|block-example|02", 5)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionExcludedIPs, "other|BLOCK|block-example|02", 1)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionExcluded, "other|CHALLENGE|block-example|03", 2)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionExcludedIPs, "other|CHALLENGE|block-example|03", 1)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSession, "other|CHALLENGE|block-example|04", 2)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionIPs, "other|CHALLENGE|block-example|04", 2)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionUnsolved, "other|CHALLENGE|block-example|04", 0)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionElsewhere, "other|CHALLENGE|block-example|04", 2)
	// 05 時: 除いた Challenge を全部解いていた (除かなくても鳴らない) ので、注記もしない
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionExcluded, "other|CHALLENGE|block-example|05", 2)
	got, notes := eval(m)
	if len(got) != 0 {
		t.Fatalf("鳴らさない: %v", keysOf(got))
	}
	if !strings.Contains(notes, "時 02・03 は、exclude_paths で除いた要求 (計 7)") || !strings.Contains(notes, "時 04 は、CAPTCHA や Challenge を解けなかった送り元 (時ごとの計 2) を、同じ送り元の誰かが別のパスで解いた") ||
		strings.Contains(notes, "05") || strings.Contains(notes, "行 rate") {
		t.Fatalf("注記: %s", notes)
	}

	// 同じ時に画面の BLOCK と、どこでも解けない送り元があれば、high のまま鳴る
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSession, "other|BLOCK|block-example|02", 1)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionUnsolved, "other|CHALLENGE|block-example|04", 1)
	got, _ = eval(m)
	o := got["session|other|"+shiftDay]
	if o.Severity != High || fmt.Sprint(o.Data["hours"]) != "[02 04]" || o.Data["excluded"] != 5.0 || !strings.Contains(o.Summary, "計 2)。ほかに送り元 2 は、同じ送り元の誰かが別のパスで解いたので数えていない") {
		t.Fatalf("%+v", o)
	}
	if b := collHourOf(t, o, "02"); b.Count != 1 || b.Excluded != 5 || b.ExcludedIPs != 1 {
		t.Fatalf("%+v", b)
	}
	if b := collHourOf(t, o, "04"); b.Count != 1 || b.UnsolvedIPs != 1 || b.Elsewhere != 2 {
		t.Fatalf("%+v", b)
	}

	// 送り元の数の線 (rate は 3): 足せば届くときだけ注記する
	m = seed()
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSession, "rate|BLOCK|rate-example|06", 9)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionHourIPs, "rate|06", 2)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionExcluded, "rate|BLOCK|rate-example|06", 1)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionExcludedIPs, "rate|BLOCK|rate-example|06", 1)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionExcluded, "rate|BLOCK|rate-example|07", 90)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralSessionExcludedIPs, "rate|BLOCK|rate-example|07", 2)
	if got, notes := eval(m); len(got) != 0 || !strings.Contains(notes, "行 rate の "+shiftDay+" の時 06 は") || strings.Contains(notes, "07") {
		t.Fatalf("%v\n%s", keysOf(got), notes)
	}
}
