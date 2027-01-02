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

// waf_rule_expect (ADR 0178)。値はすべて架空。窓は appWindow (窓の日は 10-20 と 10-21。前の日 10-19 も評価する)。

var (
	expectMay  = config.WAFExpectIf{Methods: []string{"GET", "HEAD"}, CountriesNot: []string{"JP"}}
	expectMust = config.WAFExpectIf{Methods: []string{"POST"}, Labels: []string{"awswaf:example:tool"}}
)

func expectCheck(window string) WAFRuleExpect {
	return WAFRuleExpect{Sources: []string{"waf"}, Config: config.WAFRuleExpect{Window: window,
		Rules:    []config.WAFRuleExpectRule{{Rule: shiftBlock, MayStop: expectMay, MinCount: 5, Severity: "high"}},
		MustStop: []config.WAFRuleExpectMustRow{{Name: "tool-a", Match: expectMust, MinCount: 3, Severity: "medium"}}}}
}

// expectRead は、日 [from, to] の時 [h0, h1] を、両方の条件の印で読み終えたことにする。ルールの名前もログに出たことにする。
func (m metricSeed) expectRead(source string, from, to, h0, h1 int) {
	for d := from; d <= to; d++ {
		for h := h0; h <= h1; h++ {
			hh := fmt.Sprintf("%02d", h)
			for _, c := range []config.WAFExpectIf{expectMay, expectMust} {
				m.put(octDay(d), source, cwlogs.MetricWAFExpectHoursRead, cwlogs.WAFExpectMark(c, nil)+"|"+hh, 100)
			}
			m.put(octDay(d), source, cwlogs.MetricWAFRuleHoursRead, hh, 100)
		}
	}
	m.put(octDay(from), source, cwlogs.MetricWAFRuleHour, "acl-a|"+shiftBlock+"|BLOCK|"+fmt.Sprintf("%02d", h0), 1)
}

func (m metricSeed) stopped(source string, day int, action, side, hour string, v float64) {
	m.put(octDay(day), source, cwlogs.MetricWAFExpectRuleHour, shiftBlock+"|"+cwlogs.WAFExpectMark(expectMay, nil)+"|"+action+"|"+side+"|"+hour, v)
}

func (m metricSeed) passed(source string, day int, side, hour string, v float64) {
	m.put(octDay(day), source, cwlogs.MetricWAFExpectPassHour, cwlogs.WAFExpectMark(expectMust, nil)+"|"+side+"|"+hour, v)
}

func runExpect(t *testing.T, m metricSeed, c WAFRuleExpect) (map[string]Observation, []string) {
	t.Helper()
	obs, notes, err := c.EvaluateWithNotes(context.Background(), m.st, appWindow, nil)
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

func TestWAFRuleExpect(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.expectRead("waf", 20, 20, 0, 23)
	m.expectRead("waf", 21, 21, 0, 4)
	// 01 時: 止めた数と出した数を足して線に届く。02 時: 線に 1 つ足りない。03 時: 想定の内だけ
	m.stopped("waf", 21, "BLOCK", "out", "01", 3)
	m.stopped("waf", 21, "CAPTCHA", "out", "01", 2)
	m.stopped("waf", 21, "BLOCK", "in", "01", 40)
	m.stopped("waf", 21, "BLOCK", "out", "02", 4)
	m.stopped("waf", 21, "BLOCK", "in", "03", 400)
	m.passed("waf", 21, "pass", "04", 3)
	m.passed("waf", 21, "stop", "04", 9)
	m.passed("waf", 21, "pass", "02", 2)
	got, notes := runExpect(t, m, expectCheck("1h"))
	if keysOf(got) != "pass=tool-a|2026-10-21,rule="+shiftBlock+"|2026-10-21" || len(notes) != 0 {
		t.Fatalf("%s %v", keysOf(got), notes)
	}
	o := got["rule="+shiftBlock+"|2026-10-21"]
	x := o.Data["by_hour"].(map[string]expectHour)["01"]
	if o.Severity != High || fmt.Sprint(o.Data["hours"]) != "[01]" || x.Count != 5 || x.Expected != 40 || x.Actions["BLOCK"] != 3 || x.Actions["CAPTCHA"] != 2 || x.LowerBound {
		t.Fatalf("%s %+v", o.Severity, o.Data)
	}
	if !strings.Contains(o.Summary, "出した数") || !strings.Contains(o.Summary, "最大 5 件") || fmt.Sprint(EvidenceOf(o).Sets["hours"]) != "[01]" {
		t.Fatalf("%s %s", o.Summary, EvidenceOf(o).String())
	}
	p := got["pass=tool-a|2026-10-21"]
	wantTrial(t, o, map[string]float64{"count": 5, "line": 5})
	wantTrial(t, p, map[string]float64{"count": 3, "line": 3})
	if y := p.Data["by_hour"].(map[string]expectHour)["04"]; p.Severity != Medium || y.Count != 3 || y.Expected != 9 || fmt.Sprint(p.Data["match"]) == "" || strings.Contains(p.Summary, "出した数") {
		t.Fatalf("%+v", p)
	}
}

// 窓は 1 時間ごとに終わり、日をまたぐ。前の日の側がもう知らせた要求は、次の日に数え直さない。
func TestWAFRuleExpectWindow(t *testing.T) {
	run := func(seed func(m metricSeed)) map[string]Observation {
		m := metricSeed{newStore(t), t}
		m.expectRead("waf", 18, 20, 0, 23)
		m.expectRead("waf", 21, 21, 0, 6)
		seed(m)
		got, _ := runExpect(t, m, expectCheck("3h"))
		return got
	}
	hours := func(o Observation) string { return fmt.Sprint(o.Data["hours"]) }
	r20, r21 := "rule="+shiftBlock+"|2026-10-20", "rule="+shiftBlock+"|2026-10-21"
	got := run(func(m metricSeed) { // 23 時 3 件 + 00 時 2 件: 日をまたいだ窓で線に届く
		m.stopped("waf", 20, "BLOCK", "out", "23", 3)
		m.stopped("waf", 21, "BLOCK", "out", "00", 2)
	})
	if keysOf(got) != r21 || hours(got[r21]) != "[00]" {
		t.Fatalf("%s", keysOf(got))
	}
	got = run(func(m metricSeed) { // 前の日で知らせた: 次の日は、その日の分だけ
		m.stopped("waf", 20, "BLOCK", "out", "23", 9)
		m.stopped("waf", 21, "BLOCK", "out", "00", 2)
		m.stopped("waf", 21, "BLOCK", "out", "01", 2)
	})
	if keysOf(got) != r20 || hours(got[r20]) != "[23]" {
		t.Fatalf("%s", keysOf(got))
	}
	got = run(func(m metricSeed) { // 前の日で知らせた後も、その日だけで線に届けば知らせる
		m.stopped("waf", 20, "BLOCK", "out", "23", 9)
		m.stopped("waf", 21, "BLOCK", "out", "00", 2)
		m.stopped("waf", 21, "BLOCK", "out", "01", 3)
	})
	if keysOf(got) != r20+","+r21 || hours(got[r21]) != "[01]" {
		t.Fatalf("%s", keysOf(got))
	}
	r19 := "rule=" + shiftBlock + "|2026-10-19"
	got = run(func(m metricSeed) { // 評価する最初の日 (前の日) の窓も、その前の日の数を足す
		m.stopped("waf", 18, "BLOCK", "out", "23", 3)
		m.stopped("waf", 19, "BLOCK", "out", "00", 2)
	})
	if keysOf(got) != r19 || got[r19].Data["by_hour"].(map[string]expectHour)["00"].LowerBound {
		t.Fatalf("%v", got)
	}
	got = run(func(m metricSeed) { // 増えていない時は書かない。窓から出た時は数えない
		m.stopped("waf", 21, "BLOCK", "out", "00", 4)
		m.stopped("waf", 21, "BLOCK", "out", "03", 4)
		m.stopped("waf", 21, "BLOCK", "out", "05", 4)
	})
	if keysOf(got) != r21 || hours(got[r21]) != "[05]" {
		t.Fatalf("%s %v", keysOf(got), got)
	}
}

// 読み終えていない・切れた・条件を書く前に読んだ時は「分からない」。超えていれば下限として知らせる。
func TestWAFRuleExpectUnknown(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.expectRead("waf", 20, 20, 0, 23)
	m.expectRead("waf", 21, 21, 2, 2)
	m.expectRead("waf", 21, 21, 5, 5)
	m.put("2026-10-21", "waf", cwlogs.MetricWAFRuleHoursRead, "00", 100)                      // 条件を書く前に読んだ
	m.put("2026-10-21", "waf", cwlogs.MetricWAFRuleHour, "acl-a|"+shiftBlock+"|BLOCK|03", 10) // 切れた
	m.stopped("waf", 21, "BLOCK", "out", "03", 7)                                             // 下限でも線を超えている
	m.stopped("waf", 21, "BLOCK", "out", "04", 4)                                             // 読み終えていず、線に届かない
	got, notes := runExpect(t, m, expectCheck("1h"))
	key := "rule=" + shiftBlock + "|2026-10-21"
	if keysOf(got) != key || fmt.Sprint(got[key].Data["hours"]) != "[03]" || !got[key].Data["by_hour"].(map[string]expectHour)["03"].LowerBound {
		t.Fatalf("%v", got)
	}
	n := strings.Join(notes, "\n")
	both := ": " + shiftBlock + "・tool-a"
	for _, want := range []string{"2026-10-21 の時 00 は分からない (ソース waf。条件を書く前か、変える前に読んだ)" + both,
		"2026-10-21 の時 03 は分からない (ソース waf。行数の上限で切れた。数は下限)" + both, "2026-10-21 の時 01・04 は分からない (ソース waf。まだ読んでいない)" + both} {
		if !strings.Contains(n, want) {
			t.Errorf("注記に %q が無い:\n%s", want, n)
		}
	}
	if strings.Contains(n, "06") || len(notes) != 3 {
		t.Errorf("まだ来ていない時か、読み終えた日を書いた:\n%s", n)
	}
	// 条件の中身を変えると、前の条件で読んだ値は使わない
	c := expectCheck("1h")
	c.Config.Rules[0].MayStop.Methods = []string{"GET"}
	if got, _ := runExpect(t, m, c); len(got) != 0 {
		t.Fatalf("前の条件の値で知らせた: %v", got)
	}
	// 2 つ目のソースの記録がまだ無い
	c = expectCheck("1h")
	c.Sources = []string{"waf", "waf2"}
	if _, notes := runExpect(t, m, c); !strings.Contains(strings.Join(notes, "\n"), "ソース waf2 の時の値がまだ無い") {
		t.Fatalf("%v", notes)
	}
}

// ソースをまたいで足す。片方が読み終えていなければ下限。
func TestWAFRuleExpectSources(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.expectRead("waf", 20, 20, 0, 23)
	m.expectRead("waf", 21, 21, 0, 3)
	m.expectRead("waf2", 20, 20, 0, 23)
	m.expectRead("waf2", 21, 21, 0, 2)
	for _, h := range []string{"02", "03"} {
		m.stopped("waf", 21, "BLOCK", "out", h, 3)
		m.stopped("waf2", 21, "BLOCK", "out", h, 2)
	}
	c := expectCheck("1h")
	c.Sources = []string{"waf", "waf2"}
	got, notes := runExpect(t, m, c)
	by := got["rule="+shiftBlock+"|2026-10-21"].Data["by_hour"].(map[string]expectHour)
	if len(by) != 2 || by["02"].Count != 5 || by["02"].LowerBound || !by["03"].LowerBound {
		t.Fatalf("%+v %v", by, notes)
	}
}

func TestWAFRuleExpectNotes(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.expectRead("waf", 20, 20, 0, 23)
	m.expectRead("waf", 21, 21, 0, 4)
	m.stopped("waf", 20, "BLOCK", "out", "01", 50)
	m.stopped("waf", 21, "BLOCK", "out", "01", 50)
	c := expectCheck("1h")
	c.Config.Rules[0].Expires = "2026-10-20" // この日までは見る
	c.Config.Rules = append(c.Config.Rules, config.WAFRuleExpectRule{Rule: "blok-example", MayStop: expectMay, MinCount: 1, Severity: "high"})
	got, notes := runExpect(t, m, c)
	n := strings.Join(notes, "\n")
	if keysOf(got) != "rule="+shiftBlock+"|2026-10-20" || len(notes) != 2 || !strings.Contains(n, shiftBlock+" は expires (2026-10-20) を過ぎた") {
		t.Fatalf("%s\n%s", keysOf(got), n)
	}
	// 「無い・変わった」と「当たった要求が無かっただけ」の両方の見込みを書く
	if !strings.Contains(n, "blok-example") || !strings.Contains(n, "名前が変わった") || !strings.Contains(n, "当たった要求が無かっただけ") {
		t.Fatal(n)
	}
	if (WAFRuleExpect{}).Disabled() == "" || c.Disabled() != "" {
		t.Fatal("Disabled")
	}
}

// ストアの値は信用しない。Key は設定に書いた名前と窓の日だけ、数は線以上の有限の数、時は 00〜23、data は JSON に書ける。
func FuzzWAFRuleExpect(f *testing.F) {
	may, must := cwlogs.WAFExpectMark(expectMay, nil), cwlogs.WAFExpectMark(expectMust, nil)
	f.Add(shiftBlock+"|"+may+"|BLOCK|out|02", must+"|pass|02", may+"|02", 7.0, uint8(1))
	f.Add(shiftBlock+"|"+may+"|ALLOW|out|02", must+"|pass|24", may+"|2", math.Inf(1), uint8(3))
	f.Add(shiftBlock+"|"+may+"|ALLOW|out|02", must+"|pass|02", may+"|02", 7.0, uint8(0))
	f.Add(shiftBlock+"|"+may+"|BLOCK|out|02", must+"|pass|02", may+"|02", math.Inf(1), uint8(0))
	f.Add("a|b|"+shiftBlock+"|"+may+"|BLOCK|out|23", must+"|x|00", "|", 1e308, uint8(24))
	f.Add(shiftBlock+"|"+may+"|CAPTCHA|out|23", must+"|pass|00", may+"|23", math.NaN(), uint8(0))
	f.Fuzz(func(t *testing.T, key, pass, read string, v float64, window uint8) {
		ms := map[string][]record.Metric{}
		for d := 18; d <= 21; d++ {
			for name, k := range map[string]string{cwlogs.MetricWAFExpectRuleHour: key, cwlogs.MetricWAFExpectPassHour: pass, cwlogs.MetricWAFExpectHoursRead: read} {
				ms[name] = append(ms[name], record.Metric{Date: octDay(d), Source: "waf", Key: k, Value: v})
			}
		}
		c := expectCheck(fmt.Sprintf("%dh", window%24+1))
		obs, _, err := c.EvaluateWithNotes(context.Background(), suspensionQuery{metrics: ms}, appWindow, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(obs) > 0 && (!(v >= 0) || math.IsInf(v, 1)) {
			t.Fatalf("数でない値 %v で知らせた", v)
		}
		for _, o := range obs {
			name, day, _ := strings.Cut(o.Key, "|")
			line, ok := map[string]float64{"rule=" + shiftBlock: 5, "pass=tool-a": 3}[name]
			if !ok || day != "2026-10-19" && day != "2026-10-20" && day != shiftDay {
				t.Fatalf("Key %q", o.Key)
			}
			by := o.Data["by_hour"].(map[string]expectHour)
			hs := evStrings(o.Data["hours"])
			if len(by) == 0 || len(hs) != len(by) || !slices.IsSorted(hs) {
				t.Fatalf("%v %v", hs, by)
			}
			for h, x := range by {
				if !validHour(h) || !(x.Count >= line) || math.IsInf(x.Count, 1) {
					t.Fatalf("%s %+v", h, x)
				}
				for a := range x.Actions {
					if !slices.Contains(cwlogs.WAFExpectActions, a) {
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
