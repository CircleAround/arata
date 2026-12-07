package checks

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// waf_label_spike (ADR 0106 の 3 節の 2 段目)。値はすべて架空。窓は appWindow (評価する日は 10-20 と 10-21)。

const (
	spikeCreate = "awswaf:managed:aws:acfp:signal:creation_page"
	spikeRisk   = "awswaf:managed:aws:acfp:risk_score:high"
	spikeATP    = "awswaf:managed:aws:atp:aggregate:volumetric:ip:high"
)

func labelSpikeCheck(labels ...string) WAFLabelSpike {
	c := config.DefaultChecks().WAFLabelSpike
	c.Labels = labels
	return WAFLabelSpike{Config: c, Managed: config.WAFManagedLabels{Sources: []string{"waf"}, Labels: []string{spikeCreate, spikeRisk, spikeATP}}}
}

// seedWAFDays は wafv2 のソース waf を [from, 10-21] の日に読んだことにする (lines_total)。
func seedWAFDays(m metricSeed, from int) {
	for d := from; d <= 21; d++ {
		m.put(fmt.Sprintf("2026-10-%02d", d), "waf", cwlogs.MetricLinesTotal, "", 5000)
	}
}

func TestWAFLabelSpike(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	seedWAFDays(m, 1)
	// ACFP は 10-07 から付き始めた (それより前の日は平常帯に数えない)。作成の印の 02 時は平常 10
	for d := 7; d <= 20; d++ {
		m.put(fmt.Sprintf("2026-10-%02d", d), "waf", cwlogs.MetricWAFLabelHour, "acl-a|"+spikeCreate+"|02", 10)
	}
	day := "2026-10-21"
	m.put(day, "waf", cwlogs.MetricWAFLabelHour, "acl-a|"+spikeCreate+"|02", 20)
	m.put(day, "waf", cwlogs.MetricWAFLabelHour, "acl-b|"+spikeCreate+"|02", 11)                                       // WebACL をまたいで足す: 31 > 10 × 3
	m.put(day, "waf", cwlogs.MetricWAFLabelHour, "acl-a|"+spikeCreate+"|03", 20)                                       // 平常 0 の時は下限 20。超えない
	m.put(day, "waf", cwlogs.MetricWAFLabelHour, "acl-a|"+spikeRisk+"|04", 25)                                         // 平常 0 → 下限 20 を超える
	m.put(day, "waf", cwlogs.MetricWAFLabelHour, "acl-a|awswaf:managed:aws:atp:signal:credential_compromised|04", 500) // 見ないラベル (labels に無い)
	// ATP のラベルの急増: 同じ日の登録の集中を related で指すが、with_signup_burst は ACFP のラベルだけ
	for d := 7; d <= 20; d++ {
		m.put(fmt.Sprintf("2026-10-%02d", d), "waf", cwlogs.MetricWAFLabelHour, "acl-a|"+spikeATP+"|06", 1)
	}
	m.put(day, "waf", cwlogs.MetricWAFLabelHour, "acl-a|"+spikeATP+"|06", 40)
	m.put(day, "other", cwlogs.MetricWAFLabelHour, "acl-a|"+spikeRisk+"|05", 500) // 数えないソース
	// 同じ日の登録の集中 (signup_burst の finding)
	putSignup(m, day, "nginx", "198.51.100.7", 4, 5, trapAt(21, 2, 0))

	c := labelSpikeCheck(spikeCreate, spikeRisk, spikeATP)
	c.Signup = signupConfig("nginx")
	obs, notes, err := c.EvaluateWithNotes(context.Background(), st, appWindow, appAllowlist(t))
	if err != nil || len(notes) != 0 {
		t.Fatalf("%v %v", notes, err)
	}
	got := map[string]Observation{}
	for _, o := range obs {
		got[o.Key] = o
	}
	if keysOf(got) != spikeRisk+"|2026-10-21,"+spikeCreate+"|2026-10-21,"+spikeATP+"|2026-10-21" {
		t.Fatalf("%v", keysOf(got))
	}
	o := got[spikeCreate+"|2026-10-21"]
	if o.Severity != Medium || fmt.Sprint(o.Data["hours"]) != "[02]" || o.Data["label"] != spikeCreate || o.Data["namespace"] != "acfp" ||
		fmt.Sprint(o.Data["related"]) != "[signup_burst]" || o.Data["with_signup_burst"] != true || o.Data["baseline_start"] != "2026-10-07" {
		t.Fatalf("%+v", o.Data)
	}
	if r := got[spikeRisk+"|2026-10-21"]; fmt.Sprint(r.Data["hours"]) != "[04]" {
		t.Fatalf("数えないソースの時を混ぜない: %+v", r.Data)
	}
	if a := got[spikeATP+"|2026-10-21"]; fmt.Sprint(a.Data["related"]) != "[signup_burst]" || a.Data["with_signup_burst"] != nil || a.Data["namespace"] != "atp" {
		t.Fatalf("%+v", a.Data)
	}
	if b := o.Data["by_hour"].(map[string]hourBand)["02"]; b.Count != 31 || b.Median != 10 || b.Threshold != 30 {
		t.Fatalf("%+v", b)
	}
	if !strings.Contains(o.Summary, spikeCreate) || !strings.Contains(o.Summary, "02") {
		t.Fatalf("%s", o.Summary)
	}
	if e := EvidenceOf(o); fmt.Sprint(e.Sets["hours"]) != "[02]" {
		t.Fatalf("%s", e.String())
	}
}

// 名前空間のどれかのラベルが初めて付いた日より前は、平常帯の日に数えない。数えた日が min_baseline_days に満たない間は判定せず、注記を出す。
func TestWAFLabelSpikeWarmup(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	seedWAFDays(m, 1) // 読んだ日は 3 週間
	for d := 1; d <= 20; d++ {
		m.put(fmt.Sprintf("2026-10-%02d", d), "waf", cwlogs.MetricWAFLabelHour, "acl-a|"+spikeCreate+"|01", 1) // ACFP は 10-01 から (時の値の始まりも 10-01)
	}
	for d := 17; d <= 20; d++ {
		m.put(fmt.Sprintf("2026-10-%02d", d), "waf", cwlogs.MetricWAFLabelHour, "acl-a|"+spikeATP+"|01", 1) // ATP は 10-17 から (4 日)
	}
	m.put("2026-10-21", "waf", cwlogs.MetricWAFLabelHour, "acl-a|"+spikeATP+"|01", 100)
	obs, notes, err := labelSpikeCheck(spikeATP).EvaluateWithNotes(context.Background(), st, appWindow, appAllowlist(t))
	if err != nil || len(obs) != 0 {
		t.Fatalf("%v %v", obs, err)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "atp") || !strings.Contains(notes[0], "あと 3 日") {
		t.Fatalf("%v", notes)
	}
}

// ソースが時の値を書き始める前 (日の頭から読んでいた日) と、時の単位で読まないソースだけを読んだ日は、平常帯の日に数えない。
func TestWAFLabelSpikeHourlyStart(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	// waf は 10-10〜10-16 に読めなかった。waf-daily は毎日読んだが時の値を書かない (collect: hourly でない)
	for d := 1; d <= 21; d++ {
		date := fmt.Sprintf("2026-10-%02d", d)
		if d < 10 || d > 16 {
			m.put(date, "waf", cwlogs.MetricLinesTotal, "", 5000)
		}
		m.put(date, "waf-daily", cwlogs.MetricLinesTotal, "", 5000)
	}
	for _, d := range []int{7, 8, 9, 17, 18, 19, 20} {
		m.put(fmt.Sprintf("2026-10-%02d", d), "waf", cwlogs.MetricWAFLabelHour, "acl-a|"+spikeCreate+"|02", 10)
	}
	m.put("2026-10-21", "waf", cwlogs.MetricWAFLabelHour, "acl-a|"+spikeCreate+"|02", 25) // 平常 10 × 3 = 30 を超えない (読めなかった日を 0 と数えると超える)
	c := labelSpikeCheck(spikeCreate)
	c.Managed.Sources = []string{"waf", "waf-daily"}
	obs, notes, err := c.EvaluateWithNotes(context.Background(), st, appWindow, appAllowlist(t))
	if err != nil || len(obs) != 0 || len(notes) != 0 {
		t.Fatalf("%v %v %v", obs, notes, err)
	}
}

func TestWAFLabelSpikeDisabled(t *testing.T) {
	if r := labelSpikeCheck().Disabled(); !strings.Contains(r, "waf_label_spike.labels") {
		t.Fatalf("%q", r)
	}
	if r := labelSpikeCheck(spikeATP).Disabled(); r != "" {
		t.Fatalf("%q", r)
	}
}

// 時の値の key はログ由来 (WebACL の名前は WAF の設定から来る。ADR 0041)。任意の key と値で判定する。
// 守る規則:
//   - Key は `<labels のラベル>|<日>` で、日は窓の日。重大度は medium
//   - data の時 (hours) は 00〜23 の 2 桁だけで、by_hour の値はしきい値を超え、しきい値は min_count 以上
func FuzzWAFLabelSpike(f *testing.F) {
	f.Add("acl-a|"+spikeCreate+"|02", "acl-a|"+spikeCreate+"|02", 31.0, 10.0)
	f.Add("acl|a|"+spikeCreate+"|02", spikeCreate+"|2", 1e308, math.NaN())
	f.Add("acl-a|"+spikeRisk+"|99", "|"+spikeRisk+"|", math.Inf(1), -1.0)
	f.Add("acl-a|"+spikeCreate+"x|02", "acl-a|"+spikeCreate+"|0１", 21.0, 0.0)
	f.Fuzz(func(t *testing.T, key, baseKey string, v, base float64) {
		var hours, lines []record.Metric
		for d := 7; d <= 20; d++ {
			date := fmt.Sprintf("2026-10-%02d", d)
			hours = append(hours, record.Metric{Date: date, Source: "waf", Key: baseKey, Value: base})
			lines = append(lines, record.Metric{Date: date, Source: "waf", Value: 100})
		}
		hours = append(hours, record.Metric{Date: "2026-10-21", Source: "waf", Key: key, Value: v})
		lines = append(lines, record.Metric{Date: "2026-10-21", Source: "waf", Value: 100})
		q := suspensionQuery{metrics: map[string][]record.Metric{cwlogs.MetricWAFLabelHour: hours, cwlogs.MetricLinesTotal: lines}}
		c := labelSpikeCheck(spikeCreate, spikeRisk)
		obs, _, err := c.EvaluateWithNotes(context.Background(), q, appWindow, appAllowlist(t))
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range obs {
			label, date, ok := cutLast(o.Key, "|")
			if !ok || !slices.Contains(c.Config.Labels, label) || date != "2026-10-21" && date != "2026-10-20" || o.Severity != Medium {
				t.Fatalf("%q %s", o.Key, o.Severity)
			}
			for _, h := range evStrings(o.Data["hours"]) {
				b, ok := o.Data["by_hour"].(map[string]hourBand)[h]
				if !validHour(h) || !ok || !(b.Count > b.Threshold) || b.Threshold < c.Config.Baseline.MinCount {
					t.Fatalf("時 %q %+v", h, b)
				}
			}
		}
	})
}
