package checks

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/store"
)

// client_mismatch (JA4 と User-Agent の名乗りの食い違い。ADR 0100)。JA4 はすべて架空。窓は appWindow (10-20 と 10-21)。

const (
	cmApp     = "t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb" // 本物のアプリ
	cmTool    = "t13d311100_eeeeeeeeeeee_ffffffffffff" // 道具 (ALPN 00)
	cmToolC2  = "t13d311100_eeeeeeeeeeee_cccccccccccc" // 同じ a 部・b 部
	cmToolH1  = "t13d3111h1_eeeeeeeeeeee_ffffffffffff" // 道具 (ALPN h1)
	cmMonitor = "t12d311100_eeeeeeeeeeee_ffffffffffff" // allowlist の監視
)

func clientConfig() config.ClientMismatch {
	return config.ClientMismatch{Sources: []string{"waf"}, MinCount: 20, BaselineDays: 14, MinBaselineDays: 7, Families: []config.ClientFamily{
		{Name: "app_ios", Kind: config.FamilyApp, Claim: "x", Shape: "x", JA4: []string{cmApp}},
		{Name: "browser", Kind: config.FamilyBrowser, Claim: "x"},
	}}
}

// putClientDays は from から n 日、client_mix を読んだ日の印 (client_mix_hours) を置く。
func putClientDays(m metricSeed, from string, n int) {
	d, _ := time.Parse("2006-01-02", from)
	for i := 0; i < n; i++ {
		m.put(d.AddDate(0, 0, i).Format("2006-01-02"), "waf", cwlogs.MetricClientMixHours, "", 24)
	}
}

func putClient(m metricSeed, date, key string, n, ips float64, hours map[string]float64) {
	m.put(date, "waf", cwlogs.MetricClientMix, key, n)
	m.put(date, "waf", cwlogs.MetricClientMixIPs, key, ips)
	for hh, v := range hours {
		m.put(date, "waf", cwlogs.MetricClientMixHour, key+"|"+hh, v)
	}
}

func TestClientMismatch(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d := "2026-10-21"
	// 本物のアプリ (印の候補でないので時の値が無い)
	putClient(m, d, "app_ios|"+cmApp+"|ok", 5000, 800, nil)
	// A: 形の崩れ (一覧の JA4) と、一覧に無い JA4 (形を真似た道具)
	putClient(m, d, "app_ios|"+cmApp+"|ng", 30, 5, map[string]float64{"02": 25, "03": 5})
	putClient(m, d, "app_ios|"+cmTool+"|ok", 300, 40, map[string]float64{"02": 200, "05": 100})
	putClient(m, d, "app_ios|"+cmTool+"|ng", 12, 3, map[string]float64{"05": 12})
	// A に届かない: どの時も min_count 未満
	putClient(m, d, "app_ios|"+cmToolH1+"|ok", 30, 2, map[string]float64{"01": 15, "02": 15})
	// B: c 部だけ違う 2 つは 1 つに束ねる。束の時の和で min_count を見る (12 + 10 = 22)
	putClient(m, d, "browser|"+cmTool+"|-", 112, 9, map[string]float64{"02": 12, "04": 100})
	putClient(m, d, "browser|"+cmToolC2+"|-", 10, 3, map[string]float64{"02": 10})
	// B (h1) は別の束
	putClient(m, d, "browser|"+cmToolH1+"|-", 40, 1, map[string]float64{"06": 40})
	// allowlist の監視 (browser の系統で外す)
	putClient(m, d, "browser|"+cmMonitor+"|-", 500, 2, map[string]float64{"07": 500})
	// sources に無いソースは見ない
	m.put(d, "other", cwlogs.MetricClientMixHour, "browser|"+cmTool+"|-|02", 999)
	m.put(d, "waf", cwlogs.MetricClientMixTruncated, "", 1)
	putClientDays(m, "2026-10-13", 7) // B の常連かを決めるのに足りる日

	al, err := allowlist.Parse([]byte("client_fingerprints:\n  - ja4: " + cmMonitor + "\n    families: [browser]\n    note: 表示の監視\n"))
	if err != nil {
		t.Fatal(err)
	}
	c := ClientMismatch{Config: clientConfig()}
	obs, notes, err := c.EvaluateWithNotes(context.Background(), st, appWindow, al)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Observation{}
	for _, o := range obs {
		got[o.Key] = o
	}
	if len(got) != 4 {
		t.Fatalf("%d: %v", len(got), keysOf(got))
	}
	// A も (系統, a 部と b 部) で束ねる (ADR 0100 の追記)
	a := got["app_ios|t13d1516h2_aaaaaaaaaaaa|"+d]
	if a.Severity != High || a.Data["mark"] != "A" || a.Data["requests"] != 30.0 || !strings.Contains(strings.Join(a.Data["reasons"].([]string), ","), "shape_mismatch") ||
		strings.Contains(strings.Join(a.Data["reasons"].([]string), ","), "ja4_not_listed") {
		t.Fatalf("%+v", a)
	}
	tool := got["app_ios|t13d311100_eeeeeeeeeeee|"+d]
	if tool.Severity != High || tool.Data["requests"] != 312.0 || tool.Data["ips"] != 40.0 || strings.Join(tool.Data["reasons"].([]string), ",") != "ja4_not_listed,shape_mismatch" ||
		tool.Data["ja4_ab"] != "t13d311100_eeeeeeeeeeee" || tool.Data["ja4_count"] != 1 {
		t.Fatalf("%+v", tool)
	}
	if s := tool.Data["shapes"].(map[string]float64); s["ok"] != 300 || s["ng"] != 12 {
		t.Fatalf("%+v", s)
	}
	if h := tool.Data["hours"].(map[string]float64); h["02"] != 200 || h["05"] != 112 {
		t.Fatalf("%+v", h)
	}
	if r := tool.Data["ja4_a"].(map[string]any); r["alpn"] != "00" || r["ciphers"] != 31 || r["proto"] != "tcp" {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(tool.Summary, "312") || !strings.Contains(tool.Summary, "一覧に無い") {
		t.Fatal(tool.Summary)
	}
	b := got["browser|t13d311100_eeeeeeeeeeee|"+d]
	if b.Severity != Medium || b.Data["mark"] != "B" || b.Data["regular"] != false || b.Data["ja4_count"] != 2 || b.Data["requests"] != 122.0 || b.Data["ips"] != 9.0 {
		t.Fatalf("%+v", b)
	}
	if js := b.Data["ja4s"].([]map[string]any); len(js) != 2 || js[0]["ja4"] != cmTool {
		t.Fatalf("%+v", js)
	}
	if !strings.Contains(b.Summary, "ALPN を送らない") || !strings.Contains(b.Summary, "指紋 2 種") {
		t.Fatal(b.Summary)
	}
	if h1 := got["browser|t13d3111h1_eeeeeeeeeeee|"+d]; h1.Severity != Medium || !strings.Contains(h1.Summary, "http/1.1") {
		t.Fatalf("%+v", h1)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "行の上限") {
		t.Fatalf("%v", notes)
	}
	// 片付けの表: high は ack できない、medium (B) も ack できない (同じ Key で上がらない)
	for _, o := range obs {
		row, ok := TriageRowOf(o.Check, o.Key, o.Severity)
		if !ok || strings.Contains(strings.Join(row.Allowed, ","), TriageAck) {
			t.Fatalf("%s %s: %+v", o.Key, o.Severity, row)
		}
	}
}

func TestClientMismatchDisabled(t *testing.T) {
	if (ClientMismatch{}).Disabled() == "" {
		t.Fatal("no sources")
	}
	c := clientConfig()
	c.Families = nil
	if (ClientMismatch{Config: c}).Disabled() == "" {
		t.Fatal("no families")
	}
	if (ClientMismatch{Config: clientConfig()}).Disabled() != "" {
		t.Fatal("enabled")
	}
}

// A の束: c 部だけ違う道具の JA4 は、JA4 ごとには min_count に届かなくても束で届く。一覧に当たるかは JA4 ごとに見て、
// 一覧に当たり形の合う JA4 (前の版の収集が残した値でも) は数えない。
func TestClientMismatchABundle(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d := "2026-10-21"
	for _, c := range []string{"c1c1c1c1c1c1", "c2c2c2c2c2c2", "c3c3c3c3c3c3"} {
		putClient(m, d, "app_ios|t13d311100_eeeeeeeeeeee_"+c+"|ok", 10, 2, map[string]float64{"02": 10})
	}
	putClient(m, d, "app_ios|t13d1516h2_aaaaaaaaaaaa_cccccccccccc|ok", 25, 9, map[string]float64{"03": 25})    // 一覧に無い c 部
	putClient(m, d, "app_ios|t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb|ok", 100, 50, map[string]float64{"03": 100}) // 一覧の JA4 で形が ok: 数えない
	putClient(m, d, "app_ios|t13d1999h2_dddddddddddd_cccccccccccc|ok", 90, 30, map[string]float64{"04": 90})   // b 部で一覧に当たる
	cfg := clientConfig()
	cfg.Families[0].JA4 = []string{cmApp, "*_dddddddddddd"}
	obs, _, err := ClientMismatch{Config: cfg}.EvaluateWithNotes(context.Background(), st, appWindow, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Observation{}
	for _, o := range obs {
		got[o.Key] = o
	}
	if len(got) != 2 {
		t.Fatalf("%v", keysOf(got))
	}
	tool := got["app_ios|t13d311100_eeeeeeeeeeee|"+d]
	if tool.Severity != High || tool.Data["requests"] != 30.0 || tool.Data["ja4_count"] != 3 || tool.Data["peak_hour_requests"] != 30.0 || len(tool.Data["ja4s"].([]map[string]any)) != 3 {
		t.Fatalf("%+v", tool.Data)
	}
	other := got["app_ios|t13d1516h2_aaaaaaaaaaaa|"+d]
	if other.Data["requests"] != 25.0 || other.Data["ja4_count"] != 1 || strings.Join(other.Data["reasons"].([]string), ",") != "ja4_not_listed" {
		t.Fatalf("%+v", other.Data)
	}
}

// B の常連と新顔 (ADR 0100 の追記): 前の baseline_days の日に、束の 1 時間が min_count 以上の時が 1 度でもあれば常連で low、無ければ新顔で medium。
// 記録のある前の日が min_baseline_days に満たない間は、新顔か分からないので low にし、coverage.notes に残りの日数を出す。A は変えない。
func TestClientMismatchBRegular(t *testing.T) {
	seed := func(t *testing.T, days int) *store.Dir {
		st := newStore(t)
		m := metricSeed{st, t}
		d := "2026-10-21"
		putClient(m, d, "browser|"+cmTool+"|-", 300, 9, map[string]float64{"02": 300})          // 常連 (10-15 にも出た)
		putClient(m, d, "browser|"+cmToolH1+"|-", 300, 9, map[string]float64{"02": 300})        // 新顔 (前の日は min_count 未満)
		putClient(m, d, "app_ios|"+cmTool+"|ok", 300, 9, map[string]float64{"02": 300})         // A は常連でも high
		m.put("2026-10-15", "waf", cwlogs.MetricClientMixHour, "browser|"+cmToolC2+"|-|05", 25) // 同じ束の別の c 部
		m.put("2026-10-15", "waf", cwlogs.MetricClientMixHour, "browser|"+cmToolH1+"|-|05", 19)
		m.put("2026-10-15", "waf", cwlogs.MetricClientMixHour, "app_ios|"+cmTool+"|ok|05", 300)
		m.put("2026-10-06", "waf", cwlogs.MetricClientMixHour, "browser|"+cmToolH1+"|-|05", 99) // 14 日より前
		putClientDays(m, "2026-10-20", 1)
		putClientDays(m, "2026-10-14", days-1)
		return st
	}
	run := func(st *store.Dir) (map[string]Observation, []string) {
		obs, notes, err := ClientMismatch{Config: clientConfig()}.EvaluateWithNotes(context.Background(), st, appWindow, nil)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]Observation{}
		for _, o := range obs {
			got[o.Key] = o
		}
		return got, notes
	}
	d := "2026-10-21"
	got, notes := run(seed(t, 7))
	if o := got["browser|t13d311100_eeeeeeeeeeee|"+d]; o.Severity != Low || o.Data["regular"] != true || !strings.Contains(o.Summary, "前の 14 日にも") {
		t.Fatalf("%+v", o)
	}
	if o := got["browser|t13d3111h1_eeeeeeeeeeee|"+d]; o.Severity != Medium || o.Data["regular"] != false {
		t.Fatalf("%+v", o)
	}
	if o := got["app_ios|t13d311100_eeeeeeeeeeee|"+d]; o.Severity != High {
		t.Fatalf("%+v", o)
	}
	if len(notes) != 0 {
		t.Fatalf("%v", notes)
	}
	// 記録のある前の日が 3 日: 新顔か分からないので low。残りの日数を出す
	got, notes = run(seed(t, 3))
	if o := got["browser|t13d3111h1_eeeeeeeeeeee|"+d]; o.Severity != Low || o.Data["regular"] != nil {
		t.Fatalf("%+v", o)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "あと 4 日") {
		t.Fatalf("%v", notes)
	}
	for _, o := range got {
		if row, ok := TriageRowOf(o.Check, o.Key, o.Severity); !ok || strings.Contains(strings.Join(row.Allowed, ","), TriageAck) {
			t.Fatalf("%s %s: %+v", o.Key, o.Severity, row)
		}
	}
}

// 道具の束 (a 部と b 部)。
const cmToolAB = "t13d311100_eeeeeeeeeeee"

// 止める案 (block_hint。ADR 0100 の 5 節): 規則の案は束 (a 部と b 部) の頭の一致と名乗りの組 (A も B も束)。前の 14 日の client_mix で、規則に当たったはずの数と、
// そのうち本物に見える数 (A は形が ok で一覧の JA4。B は分からないので null)。IP は収集が引いた /32 (IPv6 は /128) だけ。
// 巻き添えの根拠は ip_user_days の前の 14 日の和 (ソースごとの最大)。表に記録の無い間は null。
func TestClientMismatchBlockHint(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d := "2026-10-21"
	h2 := float64(time.Date(2026, 10, 21, 2, 0, 0, 0, time.UTC).Unix())
	putClient(m, d, "app_ios|"+cmTool+"|ok", 300, 40, map[string]float64{"02": 200})
	putClient(m, d, "app_ios|"+cmApp+"|ng", 30, 5, map[string]float64{"02": 25})
	putClient(m, d, "browser|"+cmTool+"|-", 112, 9, map[string]float64{"02": 112})
	// 前の 14 日 (10-07〜10-20) の client_mix。10-06 は外
	m.put("2026-10-20", "waf", cwlogs.MetricClientMix, "app_ios|"+cmTool+"|ok", 100)
	m.put("2026-10-08", "waf", cwlogs.MetricClientMix, "app_ios|"+cmTool+"|ng", 7)
	m.put("2026-10-06", "waf", cwlogs.MetricClientMix, "app_ios|"+cmTool+"|ok", 999)
	m.put("2026-10-20", "waf", cwlogs.MetricClientMix, "app_ios|"+cmApp+"|ok", 5000)
	m.put("2026-10-20", "waf", cwlogs.MetricClientMix, "app_ios|"+cmApp+"|ng", 10)
	m.put("2026-10-20", "waf", cwlogs.MetricClientMix, "browser|"+cmTool+"|-", 50)
	m.put("2026-10-19", "waf", cwlogs.MetricClientMix, "browser|"+cmToolC2+"|-", 20)
	m.put("2026-10-20", "waf", cwlogs.MetricClientMixHours, "", 24)
	// 収集が引いた IP (A) と、上限で引かなかった組 (B)
	m.put(d, "waf", cwlogs.MetricClientIPHour, "app_ios|"+cmToolAB, h2)
	m.put(d, "waf", cwlogs.MetricClientIP, "app_ios|"+cmToolAB+"|203.0.113.7", 120)
	m.put(d, "waf", cwlogs.MetricClientIP, "app_ios|"+cmToolAB+"|2001:db8::5", 40)
	m.put(d, "waf", cwlogs.MetricClientIP, "app_ios|"+cmToolAB+"|192.0.2.200", 30) // allowlist の source_ips
	m.put(d, "waf", cwlogs.MetricClientIPSkipped, "browser|"+cmToolAB, 1)
	// ip_user_days: 2 つのアプリのソースは IP ごとに大きい方を日ごとに足す
	for _, r := range []struct {
		src, date, ip string
		users         int
	}{{"app", "2026-10-20", "2001:db8::5", 3}, {"app2", "2026-10-20", "2001:db8::5", 5}, {"app", "2026-10-10", "2001:db8::5", 1}, {"app", "2026-10-21", "203.0.113.7", 9}} {
		if err := st.ReplaceIPUserDay(t.Context(), r.src, r.date, []store.IPUserRow{{IP: r.ip, Users: r.users}}, ""); err != nil {
			t.Fatal(err)
		}
	}
	al, err := allowlist.Parse([]byte("source_ips:\n  - cidr: 192.0.2.200/32\n    note: 社内\n"))
	if err != nil {
		t.Fatal(err)
	}
	obs, _, err := ClientMismatch{Config: clientConfig()}.EvaluateWithNotes(context.Background(), st, appWindow, al)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Observation{}
	for _, o := range obs {
		got[o.Key] = o
	}
	a := got["app_ios|"+cmToolAB+"|"+d].Data["block_hint"].(map[string]any)
	if r := a["rule"].(map[string]any); r["ja4_prefix"] != cmToolAB || r["ua_claim_family"] != "app_ios" {
		t.Fatalf("%+v", r)
	}
	if a["rule_matches_14d"] != 107.0 || a["rule_legit_requests_14d"] != 0.0 || a["basis_days"] != 14 || a["days_with_data"] != 1 || a["ip_lookup"] != "done" {
		t.Fatalf("%+v", a)
	}
	ips := a["ips"].([]map[string]any)
	if len(ips) != 2 || ips[0]["ip"] != "203.0.113.7/32" || ips[0]["requests"] != 120.0 || ips[0]["other_users_14d"] != 0 ||
		ips[1]["ip"] != "2001:db8::5/128" || ips[1]["other_users_14d"] != 6 {
		t.Fatalf("%+v", ips)
	}
	// 一覧の JA4 で形が崩れた組: 規則は本物のアプリにも当たる (本物に見える 5000 件)。IP は引いていない
	listed := got["app_ios|t13d1516h2_aaaaaaaaaaaa|"+d].Data["block_hint"].(map[string]any)
	if listed["rule_legit_requests_14d"] != 5000.0 || listed["rule_matches_14d"] != 5010.0 || listed["ip_lookup"] != "not_looked_up" {
		t.Fatalf("%+v", listed)
	}
	b := got["browser|t13d311100_eeeeeeeeeeee|"+d].Data["block_hint"].(map[string]any)
	if r := b["rule"].(map[string]any); r["ja4_prefix"] != "t13d311100_eeeeeeeeeeee" || r["ua_claim_family"] != "browser" {
		t.Fatalf("%+v", r)
	}
	if b["rule_matches_14d"] != 70.0 || b["rule_legit_requests_14d"] != nil || b["ip_lookup"] != "skipped" {
		t.Fatalf("%+v", b)
	}
	if _, ok := b["ips"]; ok {
		t.Fatalf("%+v", b)
	}
}

// related (ADR 0100 の 3 節): 引いた IP が、同じ日の signup_burst・user_multi_source の送り元にあれば指す。
func TestClientMismatchRelated(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d := "2026-10-21"
	putClient(m, d, "app_ios|"+cmTool+"|ok", 300, 40, map[string]float64{"02": 200})
	m.put(d, "waf", cwlogs.MetricClientIPHour, "app_ios|"+cmToolAB, 1)
	m.put(d, "waf", cwlogs.MetricClientIP, "app_ios|"+cmToolAB+"|203.0.113.7", 120)
	m.put(d, "waf", cwlogs.MetricClientIP, "app_ios|"+cmToolAB+"|198.51.100.23", 20)
	m.put(d, "web", cwlogs.MetricSignupWindowMax, "203.0.113.7", 30)
	m.put(d, "app", cwlogs.MetricMultiIPs, "user:80|198.51.100.23", 1)
	m.put("2026-10-19", "web", cwlogs.MetricSignupWindowMax, "198.51.100.23", 30) // 別の日
	obs, _, err := ClientMismatch{Config: clientConfig()}.EvaluateWithNotes(context.Background(), st, appWindow, nil)
	if err != nil || len(obs) != 1 {
		t.Fatal(err, obs)
	}
	if r := obs[0].Data["related"]; fmt.Sprint(r) != "[signup_burst user_multi_source]" {
		t.Fatalf("%v", obs[0].Data)
	}
	if r := obs[0].Data["related_ips"]; fmt.Sprint(r) != "map[signup_burst:[203.0.113.7] user_multi_source:[198.51.100.23]]" {
		t.Fatalf("%v", r)
	}
	// 利用者の ID と IP の組が無くても (ADR 0131)、欠けるのは user_multi_source との関連だけで、指摘と重大度は同じ
	without, _, err := ClientMismatch{Config: clientConfig()}.EvaluateWithNotes(context.Background(), noPairs{st}, appWindow, nil)
	if err != nil || len(without) != 1 || without[0].Key != obs[0].Key || without[0].Severity != obs[0].Severity || fmt.Sprint(without[0].Data["related"]) != "[signup_burst]" {
		t.Fatalf("%v %+v", err, without)
	}
}

// 逆向きの related: signup_burst と user_multi_source は、送り元が client_mismatch の引いた IP なら client_mismatch を指す。
func TestRelatedToClientMismatch(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d := "2026-10-21"
	m.put(d, "waf", cwlogs.MetricClientIP, "app_ios|"+cmToolAB+"|198.51.100.77", 120)
	m.put(d, "waf", cwlogs.MetricClientIP, "app_ios|"+cmToolAB+"|10.1.0.5", 20)
	m.put(d, "web", cwlogs.MetricSignupWindowMax, "198.51.100.77", 30)
	m.put(d, "web", cwlogs.MetricSignupCount, "198.51.100.77", 30)
	m.put(d, "web", cwlogs.MetricSignupWindowMax, "198.51.100.40", 30)
	m.put(d, "web", cwlogs.MetricSignupCount, "198.51.100.40", 30)
	sb := evaluate(t, SignupBurst{Config: signupConfig("web")}, st, appAllowlist(t))
	if r := fmt.Sprint(sb["198.51.100.77|"+d].Data["related"]); r != "[client_mismatch]" {
		t.Fatalf("%v", sb["198.51.100.77|"+d].Data)
	}
	if _, ok := sb["198.51.100.40|"+d].Data["related"]; ok {
		t.Fatalf("%v", sb["198.51.100.40|"+d].Data)
	}
	h := time.Date(2026, 10, 21, 2, 0, 0, 0, time.UTC)
	putMulti(m, d, "app", "user:80", multiSeed{wide: 6, hour: h, ips: []string{"192.0.2.10", "198.51.100.2", "192.168.0.4", "10.1.0.5", "172.16.0.6", "2001:db8::1"}})
	ms := evaluate(t, UserMultiSource{Config: multiConfig("app")}, st, nil)
	if r := fmt.Sprint(ms["user:80|"+d].Data["related"]); r != "[client_mismatch]" {
		t.Fatalf("%v", ms["user:80|"+d].Data)
	}
}

// WAF のラベル・規則で B から外した要求 (ADR 0100 の追記)。数は見えないところで消さず、束の finding の data と coverage.notes に出す。
func TestClientMismatchWAFExcluded(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d := "2026-10-21"
	putClientDays(m, "2026-10-13", 7)
	putClient(m, d, "browser|"+cmTool+"|-", 112, 9, map[string]float64{"04": 100})
	// 外した要求 (束 eeee の 2 つの JA4 と、finding の無い h1 の束)
	m.put(d, "waf", cwlogs.MetricClientMixExcluded, "browser|"+cmTool, 300)
	m.put(d, "waf", cwlogs.MetricClientMixExcluded, "browser|"+cmToolC2, 50)
	m.put(d, "waf", cwlogs.MetricClientMixExcluded, "browser|"+cmToolH1, 70)
	// 読まないもの: sources に無いソース、形の崩れた key、知らない系統
	m.put(d, "other", cwlogs.MetricClientMixExcluded, "browser|"+cmTool, 999)
	m.put(d, "waf", cwlogs.MetricClientMixExcluded, "browser|not-a-ja4", 5)
	m.put(d, "waf", cwlogs.MetricClientMixExcluded, "nope|"+cmTool, 5)

	cfg := clientConfig()
	cfg.ExcludeWAFLabels, cfg.ExcludeWAFRules = []string{"awswaf:managed:aws:bot-control:bot:verified"}, []string{"allow-good-bots"}
	obs, notes, err := ClientMismatch{Config: cfg}.EvaluateWithNotes(context.Background(), st, appWindow, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 1 {
		t.Fatalf("%+v", obs)
	}
	b := obs[0]
	if b.Data["requests"] != 112.0 || b.Data["waf_excluded_requests"] != 350.0 {
		t.Fatalf("%+v", b.Data)
	}
	// 止める案の規則は、外したラベルの要求に当てない (検証済みのボットを止める案にしない)。外した規則で通る要求は、その規則の後ろに置けば当たらない
	rule := b.Data["block_hint"].(map[string]any)["rule"].(map[string]any)
	if l, _ := rule["except_labels"].([]string); len(l) != 1 || l[0] != "awswaf:managed:aws:bot-control:bot:verified" {
		t.Fatalf("%+v", rule)
	}
	if r, _ := rule["after_rules"].([]string); len(r) != 1 || r[0] != "allow-good-bots" {
		t.Fatalf("%+v", rule)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "420 件") || !strings.Contains(notes[0], "束 2") || !strings.Contains(notes[0], d) || !strings.Contains(notes[0], "exclude_waf") {
		t.Fatalf("%v", notes)
	}
}
