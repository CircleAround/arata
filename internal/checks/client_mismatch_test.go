package checks

import (
	"context"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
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
	return config.ClientMismatch{Sources: []string{"waf"}, MinCount: 20, Families: []config.ClientFamily{
		{Name: "app_ios", Kind: config.FamilyApp, Claim: "x", Shape: "x", JA4: []string{cmApp}},
		{Name: "browser", Kind: config.FamilyBrowser, Claim: "x"},
	}}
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
	a := got["app_ios|"+cmApp+"|"+d]
	if a.Severity != High || a.Data["mark"] != "A" || a.Data["requests"] != 30.0 || !strings.Contains(strings.Join(a.Data["reasons"].([]string), ","), "shape_mismatch") ||
		strings.Contains(strings.Join(a.Data["reasons"].([]string), ","), "ja4_not_listed") {
		t.Fatalf("%+v", a)
	}
	tool := got["app_ios|"+cmTool+"|"+d]
	if tool.Severity != High || tool.Data["requests"] != 312.0 || tool.Data["ips"] != 40.0 || strings.Join(tool.Data["reasons"].([]string), ",") != "ja4_not_listed,shape_mismatch" {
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
	if b.Severity != Medium || b.Data["mark"] != "B" || b.Data["ja4_count"] != 2 || b.Data["requests"] != 122.0 || b.Data["ips"] != 9.0 {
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
