package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// waf_rule_shift (ADR 0141)。値はすべて架空。窓は appWindow (評価する日は 10-20 と 10-21)。

const (
	shiftBlock = "block-example"
	shiftAllow = "allow-example"
	shiftDay   = "2026-10-21"
)

func shiftRule(rule, direction, severity string) config.WAFRuleShiftRule {
	return config.WAFRuleShiftRule{Rule: rule, Direction: direction, Severity: severity}
}

func shiftCheck(rules ...config.WAFRuleShiftRule) WAFRuleShift {
	c := config.DefaultChecks().WAFRuleShift
	c.Rules = rules
	return WAFRuleShift{Config: c, Sources: []string{"waf"}}
}

func octDay(d int) string { return fmt.Sprintf("2026-10-%02d", d) }

// read は日 [from, to] の時 hour を読み終えたことにする (その時の行の数は 5000)。
func (m metricSeed) read(source string, from, to int, hour string) {
	for d := from; d <= to; d++ {
		m.put(octDay(d), source, cwlogs.MetricWAFRuleHoursRead, hour, 5000)
	}
}

// rule は日 [from, to] の時の値 (key は <WebACL>|<ルール>|<action>|<時>)。
func (m metricSeed) rule(source string, from, to int, key string, v float64) {
	for d := from; d <= to; d++ {
		m.put(octDay(d), source, cwlogs.MetricWAFRuleHour, key, v)
	}
}

func runShift(t *testing.T, m metricSeed, c WAFRuleShift) (map[string]Observation, []string) {
	t.Helper()
	obs, notes, err := c.EvaluateWithNotes(context.Background(), m.st, appWindow, appAllowlist(t))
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
	return got, notes
}

func shiftHour(t *testing.T, o Observation, h string) ruleHour {
	t.Helper()
	b, ok := o.Data["by_hour"].(map[string]ruleHour)[h]
	if !ok {
		t.Fatalf("時 %s が無い: %+v", h, o.Data)
	}
	return b
}

// 減り: 中央値 ≥ drop_min_median で、時の数 ≤ 中央値 × drop_ratio。行の無い時は、読み終えていれば 0。読んでいない時は判定しない。
func TestWAFRuleShiftDrop(t *testing.T) {
	m := metricSeed{newStore(t), t}
	for _, h := range []string{"01", "02", "03", "04"} {
		m.read("waf", 6, 21, h)
	}
	m.read("waf", 6, 20, "05") // 10-21 の 05 時はまだ読んでいない
	for h, v := range map[string]float64{"01": 100, "02": 100, "03": 100, "04": 19, "05": 100} {
		m.rule("waf", 6, 20, "acl-a|"+shiftBlock+"|BLOCK|"+h, v)
	}
	m.rule("waf", 21, 21, "acl-a|"+shiftBlock+"|BLOCK|01", 15) // WebACL をまたいで足す: 15 + 5 = 20 ≤ 100 × 0.2
	m.rule("waf", 21, 21, "acl-b|"+shiftBlock+"|BLOCK|01", 5)
	m.rule("waf", 21, 21, "acl-a|"+shiftBlock+"|BLOCK|02", 21) // しきい値を 1 件超える
	// 03 時は 0 件 (読み終えた)、04 時は平常が drop_min_median に届かない、05 時は読んでいない
	got, notes := runShift(t, m, shiftCheck(shiftRule(shiftBlock, "drop", "high")))
	key := shiftBlock + "|" + shiftDay + "|drop"
	if keysOf(got) != key || len(notes) != 0 {
		t.Fatalf("%v %v", keysOf(got), notes)
	}
	o := got[key]
	if o.Severity != High || fmt.Sprint(o.Data["hours"]) != "[01 03]" || o.Data["rule"] != shiftBlock || o.Data["direction"] != "drop" || o.Data["date"] != shiftDay {
		t.Fatalf("%s %+v", o.Severity, o.Data)
	}
	if b := shiftHour(t, o, "01"); b.Count != 20 || b.Median != 100 || b.Threshold != 20 || b.Actions["BLOCK"] != 20 || b.Lines != 5000 {
		t.Fatalf("%+v", b)
	}
	if b := shiftHour(t, o, "03"); b.Count != 0 || len(b.Actions) != 0 {
		t.Fatalf("%+v", b)
	}
	if e := EvidenceOf(o); fmt.Sprint(e.Sets["hours"]) != "[01 03]" {
		t.Fatalf("%s", e.String())
	}
	if !strings.Contains(o.Summary, shiftBlock) || !strings.Contains(o.Summary, "減") {
		t.Fatal(o.Summary)
	}
}

// 増え: 時の数 > max(中央値 × factor, min_count)。action をまたいで足し、action ごとの数を残す。
func TestWAFRuleShiftRise(t *testing.T) {
	m := metricSeed{newStore(t), t}
	for _, h := range []string{"01", "02", "03"} {
		m.read("waf", 6, 21, h)
	}
	m.rule("waf", 6, 20, "acl-a|"+shiftAllow+"|ALLOW|01", 10)
	m.rule("waf", 21, 21, "acl-a|"+shiftAllow+"|ALLOW|01", 21)
	m.rule("waf", 21, 21, "acl-a|"+shiftAllow+"|COUNT|01", 10) // 31 > 10 × 3
	m.rule("waf", 21, 21, "acl-a|"+shiftAllow+"|ALLOW|02", 20) // 平常 0 の時は下限 20。超えない
	m.rule("waf", 21, 21, "acl-a|"+shiftAllow+"|ALLOW|03", 21)
	m.rule("waf", 21, 21, "acl-a|other-example|ALLOW|02", 900) // 書いていないルール
	got, notes := runShift(t, m, shiftCheck(shiftRule(shiftAllow, "rise", "medium")))
	key := shiftAllow + "|" + shiftDay + "|rise"
	if keysOf(got) != key || len(notes) != 0 {
		t.Fatalf("%v %v", keysOf(got), notes)
	}
	o := got[key]
	if o.Severity != Medium || fmt.Sprint(o.Data["hours"]) != "[01 03]" {
		t.Fatalf("%s %+v", o.Severity, o.Data)
	}
	if b := shiftHour(t, o, "01"); b.Count != 31 || b.Threshold != 30 || b.Actions["ALLOW"] != 21 || b.Actions["COUNT"] != 10 || b.LowerBound {
		t.Fatalf("%+v", b)
	}
	if b := shiftHour(t, o, "03"); b.Threshold != 20 {
		t.Fatalf("%+v", b)
	}
}

// both は両方の向きを、同じルールの 2 行はそれぞれの向きを、書いた重大度のまま出す。
func TestWAFRuleShiftDirections(t *testing.T) {
	m := metricSeed{newStore(t), t}
	for _, h := range []string{"01", "02"} {
		m.read("waf", 6, 21, h)
		m.rule("waf", 6, 20, "acl-a|"+shiftAllow+"|ALLOW|"+h, 100)
	}
	m.rule("waf", 21, 21, "acl-a|"+shiftAllow+"|ALLOW|01", 1000)
	rise, drop := shiftAllow+"|"+shiftDay+"|rise", shiftAllow+"|"+shiftDay+"|drop"
	got, _ := runShift(t, m, shiftCheck(shiftRule(shiftAllow, "both", "medium")))
	if len(got) != 2 || got[rise].Severity != Medium || got[drop].Severity != Medium {
		t.Fatalf("both: %v", keysOf(got))
	}
	got, _ = runShift(t, m, shiftCheck(shiftRule(shiftAllow, "rise", "medium"), shiftRule(shiftAllow, "drop", "high")))
	if len(got) != 2 || got[rise].Severity != Medium || got[drop].Severity != High {
		t.Fatalf("2 行: %v", keysOf(got))
	}
	if got, _ = runShift(t, m, shiftCheck(shiftRule(shiftAllow, "drop", "high"))); keysOf(got) != drop {
		t.Fatalf("drop だけ: %v", keysOf(got))
	}
}

// 行数の上限で切れた時 (数はあるが、読み終えた印が無い) は、減りを判定せず、増えは判定する。平常にも数えない。
func TestWAFRuleShiftTruncated(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.read("waf", 6, 20, "01")
	m.read("waf", 6, 20, "02")
	m.rule("waf", 6, 20, "acl-a|"+shiftAllow+"|ALLOW|01", 100)
	m.rule("waf", 6, 20, "acl-a|"+shiftAllow+"|ALLOW|02", 100)
	m.rule("waf", 21, 21, "acl-a|"+shiftAllow+"|ALLOW|01", 5)
	m.rule("waf", 21, 21, "acl-a|"+shiftAllow+"|ALLOW|02", 301)
	got, notes := runShift(t, m, shiftCheck(shiftRule(shiftAllow, "both", "high")))
	if keysOf(got) != shiftAllow+"|"+shiftDay+"|rise" || len(notes) != 0 {
		t.Fatalf("%v %v", keysOf(got), notes)
	}
	if b := shiftHour(t, got[shiftAllow+"|"+shiftDay+"|rise"], "02"); !b.LowerBound || b.Lines != 0 {
		t.Fatalf("%+v", b)
	}

	// 平常の日の切れた時 (小さく数えている) は、中央値に入れない
	m = metricSeed{newStore(t), t}
	m.read("waf", 13, 21, "01")
	m.rule("waf", 6, 12, "acl-a|"+shiftAllow+"|ALLOW|01", 1)
	m.rule("waf", 13, 20, "acl-a|"+shiftAllow+"|ALLOW|01", 100)
	m.rule("waf", 21, 21, "acl-a|"+shiftAllow+"|ALLOW|01", 250)
	if got, notes := runShift(t, m, shiftCheck(shiftRule(shiftAllow, "rise", "high"))); len(got) != 0 || len(notes) != 0 {
		t.Fatalf("%v %v", keysOf(got), notes)
	}
}

// 平常に数える日が min_baseline_days に満たない間は判定せず、超えた時があれば残りの日数を注記する。
func TestWAFRuleShiftWarmup(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.read("waf", 17, 21, "01")
	m.read("waf", 17, 21, "02")
	m.rule("waf", 17, 20, "acl-a|"+shiftBlock+"|BLOCK|01", 100) // 10-21 は 0 (減り)
	m.rule("waf", 17, 20, "acl-a|"+shiftAllow+"|ALLOW|02", 30)
	m.rule("waf", 21, 21, "acl-a|"+shiftAllow+"|ALLOW|02", 30) // 変わらない
	got, notes := runShift(t, m, shiftCheck(shiftRule(shiftBlock, "drop", "high"), shiftRule(shiftAllow, "drop", "high")))
	if len(got) != 0 || len(notes) != 1 || !strings.Contains(notes[0], shiftBlock) || !strings.Contains(notes[0], "4 / 7") || !strings.Contains(notes[0], "あと 3 日") {
		t.Fatalf("%v %v", keysOf(got), notes)
	}
}

// since より前の日は平常に数えない。同じルールでも行ごとに効く。since が評価する日より後なら、判定していないことを注記する。
func TestWAFRuleShiftSince(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.read("waf", 6, 21, "01")
	m.rule("waf", 6, 13, "acl-a|"+shiftAllow+"|ALLOW|01", 1000)
	m.rule("waf", 14, 21, "acl-a|"+shiftAllow+"|ALLOW|01", 50) // 10-14 にわざと変えた
	c := shiftCheck(shiftRule(shiftAllow, "drop", "high"))
	if got, _ := runShift(t, m, c); len(got) != 3 {
		t.Fatalf("since が無ければ評価する 3 日 (窓の 2 日と前の日。ADR 0147) とも減り: %v", keysOf(got))
	}
	c.Config.Rules[0].Since = octDay(14)
	if got, notes := runShift(t, m, c); len(got) != 0 || len(notes) != 0 {
		t.Fatalf("since から: %v %v", keysOf(got), notes)
	}
	// since の日を含めて数え直す: 10-15 からなら 10-21 の平常は 6 日で、まだ判定しない
	m.rule("waf", 21, 21, "acl-a|"+shiftAllow+"|ALLOW|01", 0)
	c.Config.Rules[0].Since = octDay(15)
	got, notes := runShift(t, m, c)
	if len(got) != 0 || len(notes) != 1 || !strings.Contains(notes[0], "6 / 7") || !strings.Contains(notes[0], octDay(15)) {
		t.Fatalf("%v %v", keysOf(got), notes)
	}
	c.Config.Rules[0].Since = octDay(14)
	if got, _ = runShift(t, m, c); keysOf(got) != shiftAllow+"|"+shiftDay+"|drop" || got[shiftAllow+"|"+shiftDay+"|drop"].Data["since"] != octDay(14) {
		t.Fatalf("since から 7 日: %v", keysOf(got))
	}
	c.Config.Rules[0].Since = "2027-10-14"
	if got, notes = runShift(t, m, c); len(got) != 0 || len(notes) != 1 || !strings.Contains(notes[0], "2027-10-14") {
		t.Fatalf("%v %v", keysOf(got), notes)
	}
}

// 書いたルールが 1 度も出てこなければ注記する。読み終えた時が 1 つも無ければ (版を入れた直後)、名前の誤りとは言わない。
func TestWAFRuleShiftUnknownRule(t *testing.T) {
	m := metricSeed{newStore(t), t}
	c := shiftCheck(shiftRule("blok-example", "rise", "medium"), shiftRule("blok-example", "drop", "high"))
	if got, notes := runShift(t, m, c); len(got) != 0 || len(notes) != 0 {
		t.Fatalf("記録が無い: %v %v", keysOf(got), notes)
	}
	m.read("waf", 6, 21, "01")
	m.rule("waf", 6, 21, "acl-a|"+shiftBlock+"|BLOCK|01", 100)
	got, notes := runShift(t, m, c)
	if len(got) != 0 || len(notes) != 1 || !strings.Contains(notes[0], "blok-example") || !strings.Contains(notes[0], "ログに無い") {
		t.Fatalf("%v %v", keysOf(got), notes)
	}
}

// ソースが 2 つ: そのルールの出るソースが読み終えていない時を、もう一方のソースの印で 0 と数えない。設定に無いソースの値は使わない。
func TestWAFRuleShiftSources(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.read("waf", 6, 20, "01")
	m.read("waf-b", 6, 21, "01")
	m.rule("waf", 6, 20, "acl-a|"+shiftBlock+"|BLOCK|01", 100)
	m.rule("old", 21, 21, "acl-a|"+shiftBlock+"|BLOCK|01", 9000)
	c := shiftCheck(shiftRule(shiftBlock, "both", "high"))
	c.Sources = []string{"waf", "waf-b"}
	if got, notes := runShift(t, m, c); len(got) != 0 || len(notes) != 0 {
		t.Fatalf("%v %v", keysOf(got), notes)
	}
	m.read("waf", 21, 21, "01")
	if got, _ := runShift(t, m, c); keysOf(got) != shiftBlock+"|"+shiftDay+"|drop" {
		t.Fatalf("%v", keysOf(got))
	}
}

func TestWAFRuleShiftDisabled(t *testing.T) {
	if r := shiftCheck().Disabled(); !strings.Contains(r, "waf_rule_shift.rules") {
		t.Fatalf("%q", r)
	}
	if r := shiftCheck(shiftRule(shiftBlock, "drop", "high")).Disabled(); r != "" {
		t.Fatalf("%q", r)
	}
}

// 時の値の key と値はログ由来 (WebACL・ルール・action の名前はログから来る。ADR 0041)。任意の key と値で判定する。
// 守る規則:
//   - Key は `<rules に書いたルール>|<窓の日>|<rise か drop>` で、その向きは設定に書いたもの
//   - 重大度は、そのルールのその向きに書いた値だけ
//   - data の時は 00〜23 の 2 桁だけ。増えはしきい値を超え (しきい値は min_count 以上)、減りはしきい値以下で、中央値は drop_min_median 以上、読み終えた時だけ
//   - action の名前は英大文字と _ だけ。data は JSON に書ける (Inf・NaN を出さない)
func FuzzWAFRuleShift(f *testing.F) {
	f.Add("acl-a|"+shiftBlock+"|BLOCK|02", "acl-a|"+shiftBlock+"|BLOCK|02", "02", 1.0, 100.0, 5000.0)
	f.Add("acl-a|"+shiftAllow+"|ALLOW|02", "acl-a|"+shiftAllow+"|ALLOW|02", "02", 1000.0, 10.0, 5000.0)
	f.Add("a|cl|"+shiftBlock+"|BLOCK|02", shiftBlock+"|02", "2", 1e308, math.NaN(), math.Inf(1))
	f.Add("acl-a|"+shiftAllow+"|<b>\n|23", "acl-a|"+shiftAllow+"||23", "23", 1e308, 1e308, -1.0)
	f.Add("acl-a|"+shiftBlock+"x|BLOCK|02", "acl-a|"+shiftBlock+"|BLOCK|0２", "24", math.Inf(1), -5.0, 0.0)
	c := shiftCheck(shiftRule(shiftBlock, "both", "medium"), shiftRule(shiftAllow, "rise", "medium"), shiftRule(shiftAllow, "drop", "high"))
	want := map[string]Severity{shiftBlock + "|rise": Medium, shiftBlock + "|drop": Medium, shiftAllow + "|rise": Medium, shiftAllow + "|drop": High}
	f.Fuzz(func(t *testing.T, key, baseKey, readKey string, v, base, lines float64) {
		var hours, read []record.Metric
		for d := 7; d <= 20; d++ {
			hours = append(hours, record.Metric{Date: octDay(d), Source: "waf", Key: baseKey, Value: base}, record.Metric{Date: octDay(d), Source: "waf", Key: "b" + baseKey, Value: base})
			read = append(read, record.Metric{Date: octDay(d), Source: "waf", Key: readKey, Value: lines})
		}
		hours = append(hours, record.Metric{Date: shiftDay, Source: "waf", Key: key, Value: v}, record.Metric{Date: shiftDay, Source: "waf", Key: "b" + key, Value: v})
		read = append(read, record.Metric{Date: shiftDay, Source: "waf", Key: readKey, Value: lines})
		q := suspensionQuery{metrics: map[string][]record.Metric{cwlogs.MetricWAFRuleHour: hours, cwlogs.MetricWAFRuleHoursRead: read}}
		obs, _, err := c.EvaluateWithNotes(context.Background(), q, appWindow, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range obs {
			p := strings.Split(o.Key, "|")
			if len(p) != 3 || p[1] != shiftDay && p[1] != "2026-10-20" {
				t.Fatalf("Key %q", o.Key)
			}
			if sev, ok := want[p[0]+"|"+p[2]]; !ok || o.Severity != sev {
				t.Fatalf("%q %s", o.Key, o.Severity)
			}
			hs, by := evStrings(o.Data["hours"]), o.Data["by_hour"].(map[string]ruleHour)
			if len(hs) == 0 || len(hs) != len(by) || !slices.IsSorted(hs) {
				t.Fatalf("時 %v %v", hs, by)
			}
			for _, h := range hs {
				b, ok := by[h]
				if !ok || !validHour(h) {
					t.Fatalf("時 %q %+v", h, b)
				}
				if p[2] == "rise" && (!(b.Count > b.Threshold) || b.Threshold < c.Config.Baseline.MinCount) {
					t.Fatalf("増え %+v", b)
				}
				if p[2] == "drop" && (b.Count > b.Threshold || b.Median < c.Config.DropMinMedian || b.LowerBound || h != readKey) {
					t.Fatalf("減り %+v", b)
				}
				for a := range b.Actions {
					if strings.Trim(a, "ABCDEFGHIJKLMNOPQRSTUVWXYZ_") != "" || a == "" {
						t.Fatalf("action %q", a)
					}
				}
			}
			if _, err := json.Marshal(o.Data); err != nil {
				t.Fatal(err)
			}
		}
	})
}
