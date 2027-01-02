package checks

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
)

// WAF のチェックの、途中まで読んだ時の数 (ADR 0187、#384)。値はすべて架空。

// readMinutes は、ソース source の時 hour を 15 分の部品で v 分読んだことにする。
func (m metricSeed) readMinutes(source, material, hour string, v float64) {
	m.put(shiftDay, source, cwlogs.MetricHourMinutes, material+"|"+hour, v)
}

// 途中の印は、読んだ分・1 時間の部品で読み終えたソース・まだ読んでいないソースの、最も読めていない方で決まる。
// 15 分の部品のソースが 1 つも無ければ付けない。
func TestWAFHours(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.readMinutes("a", cwlogs.MinutesWAFLines, "03", 30)
	m.readMinutes("a", cwlogs.MinutesWAFLines, "04", 60)
	m.readMinutes("a", cwlogs.MinutesWAFBlocks, "04", 15) // 別の材料の分は使わない
	m.readMinutes("a", cwlogs.MinutesWAFLines, "05", 60)
	m.readMinutes("a", cwlogs.MinutesWAFLines, "06", 60)
	m.put(shiftDay, "b", cwlogs.MetricWAFRuleHoursRead, "04", 10)
	m.put(shiftDay, "b", cwlogs.MetricWAFRuleHour, "acl-a|r|BLOCK|05", 10) // 行数の上限で切れた時 (印は無い)
	w, err := loadWAFHours(t.Context(), m.st, cwlogs.MinutesWAFLines, shiftDay, shiftDay)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		hour    string
		sources []string
		want    hourPart
	}{
		{"03", []string{"a"}, hourPart{true, 30}}, {"03", []string{"a", "b"}, hourPart{true, 0}}, {"04", []string{"a", "b"}, hourPart{}},
		{"05", []string{"a", "b"}, hourPart{}}, {"06", []string{"a", "b"}, hourPart{true, 0}}, {"06", []string{"a"}, hourPart{}}, {"07", []string{"a", "b"}, hourPart{}},
	} {
		if got := w.of(shiftDay, c.hour, c.sources); got != c.want {
			t.Errorf("%s %v: %+v, want %+v", c.hour, c.sources, got, c.want)
		}
	}
}

// waf_blocks を 1 時間の部品で読んだソースは、読み終えた印で見る。
func TestWAFHoursBlocks(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.readMinutes("a", cwlogs.MinutesWAFBlocks, "03", 60)
	m.readMinutes("a", cwlogs.MinutesWAFBlocks, "04", 60)
	m.hoursRead("b", shiftDay, 3, 3)
	m.read("b", 21, 21, "04") // waf_lines の印は使わない
	w, err := loadWAFHours(t.Context(), m.st, cwlogs.MinutesWAFBlocks, shiftDay, shiftDay)
	if err != nil {
		t.Fatal(err)
	}
	if p, q := w.of(shiftDay, "03", []string{"a", "b"}), w.of(shiftDay, "04", []string{"a", "b"}); p != (hourPart{}) || q != partOf(0) {
		t.Errorf("%+v %+v", p, q)
	}
}

// ストアの途中の印が範囲の外なら、その data は信用せず、今回の観測で置き換える。
func TestPartialCollateralBadMinutes(t *testing.T) {
	for _, raw := range []hourPart{{true, 75}, {true, -1}, {false, 15}} {
		if _, ok := collHours(map[string]collHour{"03": {Count: 1, hourPart: raw}}); ok {
			t.Errorf("%+v を受けた", raw)
		}
	}
}

// 増えは途中でも鳴らし、減りは 1 時間を読み終えるまで鳴らさない。
func TestPartialRuleShift(t *testing.T) {
	for _, minutes := range []float64{0, 15, 60} {
		m := metricSeed{newStore(t), t}
		m.read("waf", 6, 20, "03")
		m.rule("waf", 6, 20, "acl-a|"+shiftBlock+"|BLOCK|03", 10)
		m.rule("waf", 6, 20, "acl-a|"+shiftAllow+"|ALLOW|03", 4000)
		m.put(shiftDay, "waf", cwlogs.MetricWAFRuleHour, "acl-a|"+shiftBlock+"|BLOCK|03", 900)
		m.put(shiftDay, "waf", cwlogs.MetricWAFRuleHour, "acl-a|"+shiftAllow+"|ALLOW|03", 1) // 途中なので、まだ少ない
		if minutes > 0 {
			m.readMinutes("waf", cwlogs.MinutesWAFLines, "03", minutes)
		}
		if minutes != 15 {
			m.read("waf", 21, 21, "03")
		}
		got, _ := runShift(t, m, shiftCheck(shiftRule(shiftBlock, config.WAFRuleRise, "high"), shiftRule(shiftAllow, config.WAFRuleDrop, "high")))
		rise, drop := shiftBlock+"|"+shiftDay+"|rise", shiftAllow+"|"+shiftDay+"|drop"
		if _, fell := got[drop]; fell != (minutes != 15) {
			t.Fatalf("%v 分: 減り %v", minutes, got)
		}
		want := hourPart{}
		if minutes == 15 {
			want = partOf(15)
		}
		if h := shiftHour(t, got[rise], "03"); h.hourPart != want || h.LowerBound != want.Partial {
			t.Errorf("%v 分: %+v", minutes, h)
		}
		if strings.Contains(got[rise].Summary, "途中") != want.Partial {
			t.Errorf("%v 分: %s", minutes, got[rise].Summary)
		}
	}
}

// 途中の時を「行数の上限で切れた」と書かない。読んでいる途中の最後の時は注記にせず、通り過ぎたのに途中のままの時は書く。
func TestPartialRuleExpect(t *testing.T) {
	seed := func(minutes map[string]float64) (Observation, string) {
		m := metricSeed{newStore(t), t}
		m.expectRead("waf", 20, 20, 0, 23)
		m.expectRead("waf", 21, 21, 0, 2)
		for h, v := range minutes {
			m.readMinutes("waf", cwlogs.MinutesWAFLines, h, v)
			m.put(shiftDay, "waf", cwlogs.MetricWAFRuleHour, "acl-a|"+shiftBlock+"|BLOCK|"+h, 10)
			m.stopped("waf", 21, "BLOCK", "out", h, 7)
		}
		got, notes := runExpect(t, m, expectCheck("1h"))
		return got["rule="+shiftBlock+"|"+shiftDay], strings.Join(notes, "\n")
	}
	part := func(o Observation, h string) hourPart { return o.Data["by_hour"].(map[string]expectHour)[h].hourPart }
	o, notes := seed(map[string]float64{"03": 15})
	if part(o, "03") != partOf(15) || !strings.Contains(o.Summary, "03 時は途中 (15 分ぶん)") || notes != "" {
		t.Errorf("%+v\n%s", o, notes)
	}
	o, notes = seed(map[string]float64{"03": 45, "04": 15})
	if part(o, "03") != partOf(45) || part(o, "04") != partOf(15) || !strings.Contains(notes, "2026-10-21 の時 03 は分からない (ソース waf。途中までしか読んでいない。数は下限)") || strings.Contains(notes, "切れた") || strings.Contains(notes, "04") {
		t.Errorf("%+v\n%s", o, notes)
	}
	// 1 時間ぶん読んだのに印が無いのは、行数の上限で切れた時
	if o, notes = seed(map[string]float64{"03": 60}); part(o, "03") != (hourPart{}) || !strings.Contains(notes, "時 03 は分からない (ソース waf。行数の上限で切れた") {
		t.Errorf("%+v\n%s", o, notes)
	}
}

func TestPartialLabelSpike(t *testing.T) {
	for _, c := range []struct {
		minutes float64
		want    hourPart
	}{{0, hourPart{}}, {30, partOf(30)}, {60, hourPart{}}} {
		m := metricSeed{newStore(t), t}
		seedWAFDays(m, 1)
		for d := 1; d <= 20; d++ {
			m.put(octDay(d), "waf", cwlogs.MetricWAFLabelHour, "acl-a|"+spikeCreate+"|02", 10)
		}
		m.put(shiftDay, "waf", cwlogs.MetricWAFLabelHour, "acl-a|"+spikeCreate+"|02", 90)
		if c.minutes > 0 {
			m.readMinutes("waf", cwlogs.MinutesWAFLines, "02", c.minutes)
		}
		m.readMinutes("other", cwlogs.MinutesWAFLines, "02", 15) // 数えないソース
		obs, err := labelSpikeCheck(spikeCreate).Evaluate(t.Context(), m.st, appWindow, nil)
		if err != nil || len(obs) != 1 {
			t.Fatal(obs, err)
		}
		if b := obs[0].Data["by_hour"].(map[string]hourBand)["02"]; b.hourPart != c.want || strings.Contains(obs[0].Summary, "途中") != c.want.Partial {
			t.Errorf("%v 分: %+v %s", c.minutes, b, obs[0].Summary)
		}
	}
}

// 入口と session は waf_blocks の分、ラベルは waf_lines の分で決める。CAPTCHA・Challenge は途中では数えない。
func TestPartialCollateral(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.hoursRead("waf", shiftDay, 0, 2)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralEndpoint, "payment-notify|BLOCK|block-example|03", 4)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralEndpointIPs, "payment-notify|BLOCK|block-example|03", 2)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralEndpoint, "payment-notify|CAPTCHA|captcha-example|03", 9)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralEndpointIPs, "payment-notify|CAPTCHA|captcha-example|03", 9)
	m.put(shiftDay, "waf", cwlogs.MetricWAFCollateralEndpointUnsolved, "payment-notify|CAPTCHA|captcha-example|03", 9)
	m.blocked("other", "block-example", "03", 5, "192.0.2.1")
	m.put(shiftDay, "waf", cwlogs.MetricWAFLabelActionHour, "acl-a|"+collLabel+"|BLOCK|03", 30)
	m.readMinutes("waf", cwlogs.MinutesWAFBlocks, "03", 15)
	m.readMinutes("waf", cwlogs.MinutesWAFLines, "03", 45)
	got := runColl(t, m, collCheck())
	for key, want := range map[string]struct{ count, minutes float64 }{"endpoint|payment-notify|": {4, 15}, otherKey[:len(otherKey)-len(shiftDay)]: {5, 15}, "label|" + collLabel + "|": {30, 45}} {
		o, ok := got[key+shiftDay]
		if !ok {
			t.Fatalf("%s が無い: %v", key, keysOf(got))
		}
		if b := collHourOf(t, o, "03"); b.Count != want.count || b.hourPart != partOf(want.minutes) || !strings.Contains(o.Summary, fmt.Sprintf("03 時は途中 (%.0f 分ぶん)", want.minutes)) {
			t.Errorf("%s: %+v %s", key, b, o.Summary)
		}
	}
}

// アプリのログがまだ無いのは、途中の時なら当たり前なので注記にしない。1 時間を読み終えた時は書く。
func TestPartialCollateralUnreadNote(t *testing.T) {
	for minutes, want := range map[float64]bool{15: false, 60: true} {
		m := signedSeed(t)
		m.blocked("other", "block-example", "09", 5, "192.0.2.1")
		m.readMinutes("waf", cwlogs.MinutesWAFBlocks, "09", minutes)
		if _, notes := runSigned(t, m, signedCheck("lower")); strings.Contains(notes, "時 09 は、signed_in") != want {
			t.Errorf("%v 分: %q", minutes, notes)
		}
	}
}

// 4 回に分けて読んだ結果が、1 度に読んだ時と同じになる。知らせは最初だけで、終わった時の数は変えない。
func TestPartialCollateralGrows(t *testing.T) {
	signed := map[string]any{"signed_in": map[string]any{"absent": "lower"}, "min_ips": 1.0}
	obs := func(n, minutes float64) Observation {
		return collObs(map[string]collHour{"03": {Count: n, Blocked: n, IPs: n, SignedIn: n, Actions: map[string]float64{"BLOCK": n}, hourPart: partOf(minutes)}}, signed)
	}
	st := newStore(t)
	if r := growStep(t, st, now, obs(10, 15)); r.Class != ClassNew {
		t.Fatal(r.Class)
	}
	for k, n := range []float64{20, 30, 40, 50} {
		minutes := min(float64(30+15*k), 60)
		r := growStep(t, st, now.Add(time.Duration(k+1)*15*time.Minute), obs(n, minutes))
		f, by := storedFinding(t, st)
		want := min(n, 40) // 50 は、終わった後に届いた分
		if r.Class != ClassStillOpen || by["03"].Count != want || by["03"].hourPart != partOf(minutes) || strings.Contains(f.Summary, "途中") != (minutes < 60) {
			t.Fatalf("%v 分: %s %+v %s", minutes, r.Class, by, f.Summary)
		}
	}
	f, _ := storedFinding(t, st)
	whole := obs(40, 60)
	whole.Summary += signedText(whole.Data["by_hour"].(map[string]collHour), false, true)
	if f.Summary != whole.Summary || asJSON(t, f.Data) != asJSON(t, whole.Data) {
		t.Errorf("1 度に読んだ時と違う:\n%s\n%s\n%s\n%s", f.Summary, whole.Summary, asJSON(t, f.Data), asJSON(t, whole.Data))
	}
	// 短くしか読めていない観測では戻さない
	st = newStore(t)
	growStep(t, st, now, obs(30, 45))
	growStep(t, st, now.Add(time.Hour), obs(10, 15))
	if _, by := storedFinding(t, st); by["03"].Count != 30 {
		t.Errorf("%+v", by)
	}
}

// 続きを読んで「いなかった」と分かっても、知らせた重大度は下げず、下げたとも書かない。
func TestPartialCollateralKeepsSeverity(t *testing.T) {
	signed := map[string]any{"signed_in": map[string]any{"absent": "lower"}}
	st := newStore(t)
	growStep(t, st, now, collObs(map[string]collHour{"03": {Count: 12, IPs: 12, UnknownIPs: 12, hourPart: partOf(45)}}, signed))
	growStep(t, st, now.Add(time.Hour), WAFCollateral{}.observe("session", "other", "medium", shiftDay, map[string]collHour{"03": {Count: 13, IPs: 13, NoUser: 13, BelowLine: true}}, signed))
	f, by := storedFinding(t, st)
	if f.Severity != "high" || strings.Contains(f.Summary, "1 段下げた") || !strings.Contains(f.Summary, "除くと線を超えない") || by["03"].NoUser != 13 {
		t.Fatalf("%s %s %+v", f.Severity, f.Summary, by)
	}
	// 初めから下げて知らせた物に時を足しても、下げたという文は残る
	st = newStore(t)
	low := func(h string) Observation {
		return WAFCollateral{}.observe("session", "other", "medium", shiftDay, map[string]collHour{h: {Count: 12, IPs: 12, NoUser: 12, BelowLine: true}}, signed)
	}
	growStep(t, st, now, low("03"))
	growStep(t, st, now.Add(time.Hour), low("05"))
	if f, _ := storedFinding(t, st); f.Severity != "medium" || !strings.Contains(f.Summary, "1 段下げた") {
		t.Fatalf("%s", f.Summary)
	}
}
