package checks

import (
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// 15 分の部品で読んだ、途中の時の数 (ADR 0187)。値はすべて架空。

// partialNames は途中の印を持つ種類。
func partialName(name string) bool {
	return strings.HasPrefix(name, "write_repeat") || strings.HasPrefix(name, "user_watch") || strings.HasPrefix(name, "waf_") || name == "signup_burst の方法"
}

// partialObs は種類 i の、時 03 を minutes 分読んで n だった時の観測 (60 なら終わった時)。
func partialObs(i int, n, minutes float64) Observation {
	return grownCasesPart(map[string]hourPart{"03": partOf(minutes)})[i].obs(map[string]float64{"03": n})
}

// 15 分ずつ 4 回読んだ結果が、1 時間を 1 回で読んだ時と同じになる。知らせは最初の 1 度だけ。未対応でも、途中で片付けた後でも同じ。
func TestPartialHour(t *testing.T) {
	for i, c := range grownCases() {
		if !partialName(c.name) {
			continue
		}
		for _, status := range []string{store.FindingOpen, store.FindingResolved, store.FindingSnoozed, store.FindingAcked} {
			st := newStore(t)
			if r := growStep(t, st, now, partialObs(i, 60, 15)); r.Class != ClassNew {
				t.Fatal(c.name, r.Class)
			}
			before := openFinding(t, st, partialObs(i, 60, 15).Check)
			if !strings.Contains(before.Summary, "03 時は途中 (15 分ぶん)") {
				t.Fatalf("%s: 見出しに途中が無い: %s", c.name, before.Summary)
			}
			if status != store.FindingOpen {
				if err := st.SetFindingStatus(t.Context(), before.ID, status, now.Add(48*time.Hour), now, store.Action{}); err != nil {
					t.Fatal(err)
				}
			}
			told := map[string]Class{store.FindingOpen: ClassStillOpen, store.FindingResolved: ClassSettled}
			for k, n := range []float64{90, 120, 140} {
				minutes := float64(30 + 15*k)
				r := growStep(t, st, now.Add(time.Duration(k+1)*15*time.Minute), partialObs(i, n, minutes))
				if want, ok := told[status]; ok && r.Class != want || !ok && r.Class != ClassSuppressed {
					t.Fatalf("%s %s %v 分: %s", c.name, status, minutes, r.Class)
				}
				f := openFinding(t, st, r.Finding.Check)
				if got := hourCounts(t, f.Data, c.count)["03"]; got != n || strings.Contains(f.Summary, "途中") != (minutes < 60) {
					t.Fatalf("%s %s %v 分: %v %s", c.name, status, minutes, got, f.Summary)
				}
			}
			f, whole := openFinding(t, st, before.Check), c.obs(map[string]float64{"03": 140})
			if f.Summary != whole.Summary || asJSON(t, f.Data) != asJSON(t, whole.Data) || strings.Contains(asJSON(t, f.Data), "minutes") || !f.LastChanged.Equal(before.LastChanged) {
				t.Fatalf("%s %s: 1 度に読んだ時と違う:\n%s\n%s", c.name, status, asJSON(t, f.Data), asJSON(t, whole.Data))
			}
			// 終わった時の数は、もう変えない (ADR 0159)
			if status == store.FindingOpen || status == store.FindingResolved {
				growStep(t, st, now.Add(2*time.Hour), partialObs(i, 145, 60))
				if got := hourCounts(t, openFinding(t, st, f.Check).Data, c.count)["03"]; got != 140 {
					t.Fatalf("%s: 終わった時を書き換えた: %v", c.name, got)
				}
			}
		}
	}
}

// 前より短くしか読めていない観測では書き換えない。印の無い旧い行は終わった時とみなす。
func TestPartialHourKeepsLonger(t *testing.T) {
	for i, c := range grownCases() {
		if !partialName(c.name) {
			continue
		}
		for _, x := range []struct{ first, second, want float64 }{{45, 30, 100}, {60, 15, 100}, {60, 60, 100}, {30, 30, 150}, {0, 15, 150}, {0, 0, 150}} {
			st := newStore(t)
			growStep(t, st, now, partialObs(i, 100, x.first))
			growStep(t, st, now.Add(time.Hour), partialObs(i, 150, x.second))
			if got := hourCounts(t, openFinding(t, st, partialObs(i, 1, 60).Check).Data, c.count)["03"]; got != x.want {
				t.Errorf("%s %v → %v 分: %v, want %v", c.name, x.first, x.second, got, x.want)
			}
		}
	}
}

// 続きを読んで重大度が上がれば changed で 1 度だけ知らせる。散っていると分かっても、知らせた重大度は下げない。
func TestPartialHourSeverity(t *testing.T) {
	wr := func(h writeHour) Observation {
		return WriteRepeat{}.observeOne("", "app", shiftDay, "101", "POST /orders", map[string]writeHour{"03": h}, writeBand{}, false, WriteRule{MinCount: 50, HighCount: 300}, nil)
	}
	for _, first := range []string{store.FindingOpen, store.FindingResolved} {
		st := newStore(t)
		growStep(t, st, now, wr(writeHour{Count: 120, Paths: 1, Severity: "medium", hourPart: partOf(15)}))
		if first == store.FindingResolved {
			if err := st.SetFindingStatus(t.Context(), "f-1", first, time.Time{}, now, store.Action{}); err != nil {
				t.Fatal(err)
			}
		}
		got := ""
		for k, n := range []float64{240, 360, 480} {
			sev := "medium"
			if n >= 300 {
				sev = "high"
			}
			got += string(growStep(t, st, now.Add(time.Duration(k+1)*15*time.Minute), wr(writeHour{Count: n, Paths: 1, Severity: sev, hourPart: partOf(float64(30 + 15*k))})).Class) + " "
		}
		want := "still_open changed still_open "
		if first == store.FindingResolved {
			want = "settled new still_open "
		}
		if f := openFinding(t, st, writeRepeatName); got != want || f.Severity != "high" || hourCounts(t, f.Data, "count")["03"] != 480 {
			t.Errorf("%s: %s %+v", first, got, f)
		}
	}
	st := newStore(t)
	growStep(t, st, now, wr(writeHour{Count: 120, Paths: 1, Severity: "medium", hourPart: partOf(15)}))
	growStep(t, st, now.Add(time.Hour), wr(writeHour{Count: 480, Paths: 400, Severity: "low", Scattered: true}))
	f := openFinding(t, st, writeRepeatName)
	if by, _ := storedHours[writeHour](f.Data["by_hour"], nil); f.Severity != "medium" || by["03"].Severity != "medium" || by["03"].Count != 480 || strings.Contains(f.Summary, "散っている") {
		t.Errorf("%+v", f)
	}
}

// 登録の方法の偏り: 材料から判定まで。15 分の部品で読んだ時だけ途中と書く。
func TestPartialSignupVia(t *testing.T) {
	for _, c := range []struct{ minutes, want float64 }{{0, 60}, {15, 15}, {60, 60}} {
		st := newStore(t)
		for i := 1; i <= 7; i++ {
			metricSeed{st, t}.put(addDays(shiftDay, -i), "app", cwlogs.MetricSignupHours, "", 24)
		}
		metricSeed{st, t}.put(shiftDay, "app", cwlogs.MetricSignupHours, "", 4)
		metricSeed{st, t}.put(shiftDay, "app", cwlogs.MetricSignupViaHour, "form|03", 40)
		if c.minutes > 0 {
			metricSeed{st, t}.put(shiftDay, "app", cwlogs.MetricHourMinutes, cwlogs.MinutesSignup+"|03", c.minutes)
		}
		sb := SignupBurst{Config: config.SignupBurst{Sources: []string{"app"}, ViaBaselineDays: 7, ViaMinBaselineDays: 7, ViaFactor: 3, ViaMinCount: 10}}
		got, err := sb.evaluateVia(t.Context(), st, []string{shiftDay})
		if err != nil || len(got[shiftDay]["form"].hours) != 1 {
			t.Fatal(got, err)
		}
		if p := got[shiftDay]["form"].byHour["03"].hourPart; p != partOf(c.want) {
			t.Errorf("%v: %+v", c.minutes, p)
		}
	}
}

// 途中の印の決め方: 足すソースの、最も読めていないもの。15 分の部品が 1 つも無い時は付けない。
func TestMinutesRead(t *testing.T) {
	r := minutesRead{}
	for _, m := range []record.Metric{
		{Source: "a", Key: cwlogs.MinutesWatch + "|03", Value: 60}, {Source: "b", Key: cwlogs.MinutesWatch + "|03", Value: 30},
		{Source: "a", Key: cwlogs.MinutesWatch + "|04", Value: 60}, {Source: "a", Key: cwlogs.MinutesWrite + "|05", Value: 15},
		{Source: "a", Key: cwlogs.MinutesWatch + "|25", Value: 15}, {Source: "a", Key: cwlogs.MinutesWatch + "|06", Value: 90}, {Source: "a", Key: "06", Value: 15},
	} {
		m.Date = shiftDay
		r.add(m, cwlogs.MinutesWatch)
	}
	both, one := map[string]bool{"a": true, "b": true}, map[string]bool{"a": true}
	no, yes := func(string) bool { return false }, func(string) bool { return true }
	for _, c := range []struct {
		hour    string
		sources map[string]bool
		whole   func(string) bool
		want    hourPart
	}{
		{"03", both, no, hourPart{true, 30}}, {"03", one, no, hourPart{}}, {"04", one, no, hourPart{}},
		{"04", both, no, hourPart{true, 0}}, {"04", both, yes, hourPart{}}, {"05", both, no, hourPart{}}, {"06", both, no, hourPart{}},
	} {
		if got := r.of(shiftDay, c.hour, c.sources, c.whole); got != c.want {
			t.Errorf("%s %v: %+v, want %+v", c.hour, c.sources, got, c.want)
		}
	}
	// 登録の方法: 1 時間の部品のソース b は、読んだ時の数で見る
	m := minutesRead{shiftDay + "|03": {"a": 60}, shiftDay + "|04": {"a": 60}}
	read := map[string]map[string]float64{"a": {shiftDay: 5}, "b": {shiftDay: 4}}
	if p, q := signupPart(m, read, shiftDay, "03"), signupPart(m, read, shiftDay, "04"); p != (hourPart{}) || q != (hourPart{true, 0}) {
		t.Errorf("%+v %+v", p, q)
	}
	if p := signupPart(minutesRead{}, maps.Clone(read), shiftDay, "04"); p != (hourPart{}) {
		t.Errorf("1 時間の部品だけ: %+v", p)
	}
	// 15 分の部品のソースは、この時の行が無ければ、まだ読んでいない
	m[shiftDay+"|03"]["b"] = 60
	if p := signupPart(m, map[string]map[string]float64{"a": {shiftDay: 5}, "b": {shiftDay: 5}}, shiftDay, "04"); p != (hourPart{true, 0}) {
		t.Errorf("%+v", p)
	}
}

// 判定の通り道: 多くの人・操作・全体でも、材料の分から途中の印が付く。操作は、アプリの側と WAF の側の、読めていない方で決める。
func TestPartialFromMetrics(t *testing.T) {
	for _, c := range []struct{ app, waf, action, total float64 }{{0, 0, 60, 60}, {60, 60, 60, 60}, {30, 60, 30, 60}, {60, 15, 15, 15}, {0, 45, 45, 45}} {
		m := metricSeed{newStore(t), t}
		m.watchIP(watchAdmin, "02", watchIP, 0)
		m.wafAction(watchIP, 2, 5, "deletes", 9)
		m.wafAction(watchIP, 2, 6, "bulk", 9)
		if c.app > 0 {
			m.put(watchDay, "web", cwlogs.MetricHourMinutes, cwlogs.MinutesWatch+"|02", c.app)
		}
		if c.waf > 0 {
			m.put(watchDay, "waf", cwlogs.MetricHourMinutes, cwlogs.MinutesWatchWAF+"|02", c.waf)
		}
		got, _ := runWatch(t, m, watchWAFCheck())
		if p := actionHours(t, got[watchAdmin+"|"+watchDay+"|action:deletes"])["02"].hourPart; p != partOf(c.action) {
			t.Errorf("操作 %+v: %+v", c, p)
		}
		if p := got["*|"+watchDay+"|total:bulk"].Data["by_hour"].(map[string]watchTotal)["02"].hourPart; p != partOf(c.total) {
			t.Errorf("全体 %+v: %+v", c, p)
		}
	}
	m := metricSeed{newStore(t), t}
	m.wrHistory(wrPay, 30)
	for _, u := range []string{"user:1", "user:2", "user:3", "user:4"} {
		m.wrHour(u, wrPay, 40, 1)
	}
	m.put(wrDay, "web", cwlogs.MetricHourMinutes, cwlogs.MinutesWrite+"|06", 45)
	m.put(wrDay, "web", cwlogs.MetricHourMinutes, cwlogs.MinutesWriteIP+"|06", 15) // 別の単位の分は使わない
	got, _ := runWriteRepeat(t, m, writeRepeatCheck())
	if p := got[wrMany(wrPay)].Data["by_hour"].(map[string]writeManyHour)["06"].hourPart; p != partOf(45) {
		t.Errorf("多くの人: %+v", p)
	}
}
