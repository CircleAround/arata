package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/report/schema"
)

// source_hour_gap (ADR 0162)。値はすべて架空。評価する日は 10-20 と 10-21 (2026-10-21 は水曜)。

func gapConfig(sources ...string) config.SourceHourGap {
	c := config.DefaultChecks().SourceHourGap
	c.Sources = sources
	return c
}

func gapAt(day, hour, min int) time.Time {
	return time.Date(2026, 10, day, hour, min, 0, 0, time.UTC)
}

// gapFill は、ソース src の [from, to) の部品 (長さ length) を、始まりの時刻から決まる数 count で埋める。
func gapFill(in gapInput, src, basis string, from, to time.Time, length time.Duration, count func(t time.Time) float64) {
	s := in[src]
	if s == nil {
		s = &gapSeries{basis: basis, parts: map[time.Time]gapPart{}}
		in[src] = s
	}
	for t := from; t.Before(to); t = t.Add(length) {
		s.parts[t] = gapPart{count: count(t), minutes: int(length / time.Minute)}
	}
}

// busy は昼 (UTC の 00〜11 時) に 1 時間 1000、夜 (12〜23 時) に 1 時間 40 のソース。土日は 2 割。
func busy(perHour float64) func(time.Time) float64 {
	return func(t time.Time) float64 {
		v := perHour
		if t.Hour() >= 12 {
			v = perHour * 0.04
		}
		if wd := t.Weekday(); wd == time.Saturday || wd == time.Sunday {
			v *= 0.2
		}
		return v
	}
}

// gapHistory は 09-20 から 10-22 の頭までを busy(1000) で埋めた web の材料。
func gapHistory(srcs ...string) gapInput {
	in := gapInput{}
	for _, src := range srcs {
		gapFill(in, src, gapBasisLines, time.Date(2026, 9, 20, 0, 0, 0, 0, time.UTC), gapAt(22, 0, 0), time.Hour, busy(1000))
	}
	return in
}

// set は [from, to) の部品の数を、今の値の frac 倍にする。
func (in gapInput) scale(src string, from, to time.Time, frac float64) {
	for t, p := range in[src].parts {
		if !t.Before(from) && t.Before(to) {
			p.count *= frac
			in[src].parts[t] = p
		}
	}
}

func (in gapInput) truncate(src string, at ...time.Time) {
	for _, t := range at {
		p := in[src].parts[t]
		p.truncated, p.count = true, 0
		in[src].parts[t] = p
	}
}

func (in gapInput) drop(src string, from, to time.Time) {
	for t := range in[src].parts {
		if !t.Before(from) && t.Before(to) {
			delete(in[src].parts, t)
		}
	}
}

// gapEval は、評価する日を 10-20 と 10-21 として判定する。
func gapEval(t *testing.T, c config.SourceHourGap, in gapInput) (map[string]Observation, hourGapResult) {
	t.Helper()
	return gapEvalDays(t, c, in, gapAt(20, 0, 0), gapAt(22, 0, 0))
}

func gapEvalDays(t *testing.T, c config.SourceHourGap, in gapInput, from, to time.Time) (map[string]Observation, hourGapResult) {
	t.Helper()
	res := SourceHourGap{Config: c}.judge(in, from, to)
	got := map[string]Observation{}
	for _, o := range res.obs {
		if _, dup := got[o.Key]; dup {
			t.Fatalf("同じ Key が 2 つ: %s", o.Key)
		}
		got[o.Key] = o
	}
	return got, res
}

func suspectHours(res hourGapResult) []string {
	var out []string
	for _, s := range res.suspect {
		out = append(out, fmt.Sprintf("%s %s/%d %.2f", s.Source, s.Hour[5:16], s.Minutes, s.Ratio))
	}
	return out
}

func TestSourceHourGapShape(t *testing.T) {
	c := SourceHourGap{}
	if c.Name() != "source_hour_gap" || c.Cadence() != Hourly || c.Mode() != ModeEvent || len(c.Needs()) != 0 || c.Disabled() == "" {
		t.Fatalf("%v %v %v %v %q", c.Name(), c.Cadence(), c.Mode(), c.Needs(), c.Disabled())
	}
	if (SourceHourGap{Config: gapConfig("web")}).Disabled() != "" {
		t.Fatal("sources を書いたのに skip")
	}
}

// 全部欠けた: 1 時間の部品 1 つが 0 なら、止まったが 60 分で high。Key は欠けの始まり。coverage.hours_suspect にも出る。
func TestSourceHourGapStopped(t *testing.T) {
	in := gapHistory("web")
	in.scale("web", gapAt(21, 3, 0), gapAt(21, 4, 0), 0)
	obs, res := gapEval(t, gapConfig("web"), in)
	o, ok := obs["web|2026-10-21T03:00Z"]
	if !ok || len(obs) != 1 || o.Severity != High {
		t.Fatalf("%+v", obs)
	}
	d := o.Data
	if d["source"] != "web" || d["basis"] != gapBasisLines || d["start"] != "2026-10-21T03:00:00Z" || d["end"] != "2026-10-21T04:00:00Z" ||
		d["minutes"] != 60 || d["stopped_minutes"] != 60 || d["contrast_minutes"] != 0 || d["other_sources"] != 0 || fmt.Sprint(d["hours"]) != "[2026-10-21T03]" {
		t.Fatalf("%+v", d)
	}
	parts := d["by_part"].([]gapPartData)
	if len(parts) != 1 || parts[0].Hour != "2026-10-21T03:00:00Z" || parts[0].Minutes != 60 || parts[0].Count != 0 || parts[0].Baseline != 1000 || parts[0].Ratio != 0 || !parts[0].Stopped {
		t.Fatalf("%+v", parts)
	}
	if want := []schema.HourSuspect{{Source: "web", Hour: "2026-10-21T03:00:00Z", Minutes: 60, Ratio: 0, Basis: gapBasisLines}}; !reflect.DeepEqual(res.suspect, want) {
		t.Fatalf("%+v", res.suspect)
	}
	if !strings.Contains(o.Summary, "web") || !strings.Contains(o.Summary, "2026-10-21T03:00Z") {
		t.Fatal(o.Summary)
	}
}

// 半分欠けた: 平常の 5 割は欠けでない。3 割ちょうどは欠け (medium。止まっていない・比べるソースが無い)。
func TestSourceHourGapPartial(t *testing.T) {
	in := gapHistory("web")
	in.scale("web", gapAt(21, 3, 0), gapAt(21, 5, 0), 0.5)
	if obs, res := gapEval(t, gapConfig("web"), in); len(obs) != 0 || len(res.suspect) != 0 {
		t.Fatalf("半分の減りで鳴った: %+v %+v", obs, res.suspect)
	}
	in = gapHistory("web")
	in.scale("web", gapAt(21, 3, 0), gapAt(21, 4, 0), 0.3)
	in.scale("web", gapAt(21, 4, 0), gapAt(21, 5, 0), 0.31)
	obs, res := gapEval(t, gapConfig("web"), in)
	o := obs["web|2026-10-21T03:00Z"]
	if len(obs) != 1 || o.Severity != Medium || o.Data["minutes"] != 60 || o.Data["stopped_minutes"] != 0 {
		t.Fatalf("%+v", obs)
	}
	if got := suspectHours(res); fmt.Sprint(got) != "[web 10-21T03:00/60 0.30]" {
		t.Fatalf("%v", got)
	}
}

// 止まった (平常の 5% 以下) と、それより上の欠けの境目。
func TestSourceHourGapStopRatio(t *testing.T) {
	for frac, want := range map[float64]Severity{0.05: High, 0.06: Medium} {
		in := gapHistory("web")
		in.scale("web", gapAt(21, 3, 0), gapAt(21, 4, 0), frac)
		obs, _ := gapEval(t, gapConfig("web"), in)
		if o := obs["web|2026-10-21T03:00Z"]; o.Severity != want {
			t.Errorf("平常の %v: %q, want %q", frac, o.Severity, want)
		}
	}
}

// 夜・元から少ないソース・休日 (土日) では鳴らない。夜は 0 でも、平常が min_lines 未満なので判定しない。
func TestSourceHourGapQuietHours(t *testing.T) {
	// 夜 (平常 40) が 0
	in := gapHistory("web")
	in.scale("web", gapAt(20, 14, 0), gapAt(20, 20, 0), 0)
	if obs, res := gapEval(t, gapConfig("web"), in); len(obs) != 0 || len(res.suspect) != 0 {
		t.Fatalf("夜に鳴った: %+v %+v", obs, res.suspect)
	}
	// 元から少ないソース (昼でも 1 時間 100) が 0
	in = gapInput{}
	gapFill(in, "small", gapBasisLines, time.Date(2026, 9, 20, 0, 0, 0, 0, time.UTC), gapAt(22, 0, 0), time.Hour, busy(100))
	in.scale("small", gapAt(21, 0, 0), gapAt(21, 9, 0), 0)
	obs, res := gapEval(t, gapConfig("small"), in)
	if len(obs) != 0 || len(res.suspect) != 0 {
		t.Fatalf("少ないソースで鳴った: %+v", obs)
	}
	if n := strings.Join(res.notes, "\n"); !strings.Contains(n, "small") || !strings.Contains(n, "min_lines") {
		t.Fatalf("どの部品も判定していないことの注記が無い: %q", n)
	}
	// 休日: 土日 (10-17・10-18) は平日の 2 割。同じ曜日の平常と比べるので鳴らない
	in = gapHistory("web")
	if obs, res := gapEvalDays(t, gapConfig("web"), in, gapAt(17, 0, 0), gapAt(19, 0, 0)); len(obs) != 0 || len(res.suspect) != 0 {
		t.Fatalf("土日に鳴った: %+v %+v", obs, res.suspect)
	}
	// 同じ曜日の点が足りない間 (min_weekday_points) は、直近の平常だけと比べるので、土日が欠けに見える (ADR 0109 と同じ引き受け)
	c := gapConfig("web")
	c.WeekdayWeeks, c.MinWeekdayPoints = 1, 1
	in.drop("web", gapAt(10, 0, 0), gapAt(12, 0, 0)) // 前の週の土日を読んでいない
	if _, res := gapEvalDays(t, c, in, gapAt(17, 0, 0), gapAt(19, 0, 0)); len(res.suspect) == 0 {
		t.Fatal("比べになっていない (曜日の平常が無ければ土日は欠けに見えるはず)")
	}
}

// 切れた部品・読んでいない部品は「分からない」: 欠けとも無事とも言わず、切れた部品は hours_unjudged に出す。平常にも数えない。
func TestSourceHourGapTruncatedAndUnread(t *testing.T) {
	in := gapHistory("web")
	in.truncate("web", gapAt(21, 3, 0))
	in.drop("web", gapAt(21, 5, 0), gapAt(21, 6, 0))
	obs, res := gapEval(t, gapConfig("web"), in)
	if len(obs) != 0 || len(res.suspect) != 0 {
		t.Fatalf("切れた・読んでいない部品で鳴った: %+v %+v", obs, res.suspect)
	}
	if want := []schema.HourUnjudged{{Source: "web", Hour: "2026-10-21T03:00:00Z", Minutes: 60, Reason: gapReasonTruncated}}; !reflect.DeepEqual(res.unjudged, want) {
		t.Fatalf("%+v", res.unjudged)
	}
	// 平常の側の切れた部品は数えない: 14 日のうち 8 日が切れていれば、点は 6 で蓄積待ち
	in = gapHistory("web")
	for d := 7; d <= 14; d++ {
		in.truncate("web", gapAt(d, 3, 0))
	}
	in.scale("web", gapAt(21, 3, 0), gapAt(21, 4, 0), 0)
	obs, res = gapEval(t, gapConfig("web"), in)
	if len(obs) != 0 || len(res.suspect) != 0 {
		t.Fatalf("平常の点が足りないのに判定した: %+v", obs)
	}
	if n := strings.Join(res.notes, "\n"); !strings.Contains(n, "蓄積待ち") || !strings.Contains(n, "6 / 7") {
		t.Fatalf("蓄積待ちの注記: %q", n)
	}
}

// 平常が貯まる前 (読み始めて 6 日) は判定しない。7 日目から判定する。
func TestSourceHourGapBaselineWaiting(t *testing.T) {
	for days, want := range map[int]int{6: 0, 7: 1} {
		in := gapInput{}
		gapFill(in, "web", gapBasisLines, gapAt(21-days, 0, 0), gapAt(22, 0, 0), time.Hour, func(time.Time) float64 { return 1000 })
		in.scale("web", gapAt(21, 3, 0), gapAt(21, 4, 0), 0)
		obs, res := gapEval(t, gapConfig("web"), in)
		if len(obs) != want || len(res.suspect) != want {
			t.Errorf("平常 %d 日: 観測 %d、欠けた部品 %d (want %d)", days, len(obs), len(res.suspect), want)
		}
		if days == 6 && !strings.Contains(strings.Join(res.notes, "\n"), "蓄積待ち") {
			t.Errorf("注記: %v", res.notes)
		}
	}
	// 材料がまだ 1 つも無いソースは、注記に出す
	_, res := gapEval(t, gapConfig("web", "app"), gapHistory("web"))
	if n := strings.Join(res.notes, "\n"); !strings.Contains(n, "app") || strings.Contains(n, "web") {
		t.Fatalf("材料の無いソースの注記: %q", n)
	}
}

// 指摘にするのは、欠けた部品が合わせて 60 分以上の時だけ。45 分は coverage.hours_suspect にだけ出る (15 分の部品)。
func TestSourceHourGapMinMinutes(t *testing.T) {
	quarter := func(stopped int) (map[string]Observation, hourGapResult) {
		in := gapInput{}
		gapFill(in, "app", gapBasisUserRequests, time.Date(2026, 9, 20, 0, 0, 0, 0, time.UTC), gapAt(22, 0, 0), 15*time.Minute, func(t time.Time) float64 { return busy(1000)(t) / 4 })
		in.scale("app", gapAt(21, 2, 45), gapAt(21, 2, 45).Add(time.Duration(stopped)*15*time.Minute), 0)
		return gapEval(t, gapConfig("app"), in)
	}
	obs, res := quarter(3)
	if len(obs) != 0 {
		t.Fatalf("45 分で指摘にした: %+v", obs)
	}
	if got := suspectHours(res); fmt.Sprint(got) != "[app 10-21T02:45/15 0.00 app 10-21T03:00/15 0.00 app 10-21T03:15/15 0.00]" || res.suspect[0].Basis != gapBasisUserRequests {
		t.Fatalf("%v", got)
	}
	// 60 分: 時の境目をまたいでも 1 つの欠け (02:45〜03:45)。止まったが 60 分なので high
	obs, res = quarter(4)
	o := obs["app|2026-10-21T02:45Z"]
	if len(obs) != 1 || o.Severity != High || o.Data["minutes"] != 60 || o.Data["end"] != "2026-10-21T03:45:00Z" || len(res.suspect) != 4 || fmt.Sprint(o.Data["hours"]) != "[2026-10-21T02 2026-10-21T03]" {
		t.Fatalf("%+v", obs)
	}
}

// min_lines は 1 時間あたりの数。15 分の部品には 1/4 を当てる。
func TestSourceHourGapMinLinesScalesWithPart(t *testing.T) {
	for perHour, want := range map[float64]int{200: 4, 196: 0} {
		in := gapInput{}
		gapFill(in, "app", gapBasisUserRequests, time.Date(2026, 9, 20, 0, 0, 0, 0, time.UTC), gapAt(22, 0, 0), 15*time.Minute, func(time.Time) float64 { return perHour / 4 })
		in.scale("app", gapAt(21, 3, 0), gapAt(21, 4, 0), 0)
		if _, res := gapEval(t, gapConfig("app"), in); len(res.suspect) != want {
			t.Errorf("1 時間 %v: 欠けた部品 %d, want %d", perHour, len(res.suspect), want)
		}
	}
}

// 部品の長さを切り替えた後は、同じ長さの部品のある日だけを平常に数える (貯まるまで判定しない)。
func TestSourceHourGapMixedPartLengths(t *testing.T) {
	in := gapInput{}
	gapFill(in, "app", gapBasisUserRequests, time.Date(2026, 9, 20, 0, 0, 0, 0, time.UTC), gapAt(18, 0, 0), time.Hour, func(time.Time) float64 { return 1000 })
	gapFill(in, "app", gapBasisUserRequests, gapAt(18, 0, 0), gapAt(22, 0, 0), 15*time.Minute, func(time.Time) float64 { return 250 })
	in.scale("app", gapAt(21, 3, 0), gapAt(21, 5, 0), 0)
	if obs, res := gapEval(t, gapConfig("app"), in); len(obs) != 0 || len(res.suspect) != 0 {
		t.Fatalf("1 時間の部品を 15 分の部品の平常に数えた: %+v", obs)
	}
}

// 続く減りの high は、ほかのソースが同じ時刻に欠けていなかった分が high_after (2h) 以上の時だけ。
// 全部のソースが同じ割合で減った時 (祝日) は high にならず、1 つだけ減った時は high になる。比べるソースが無ければ medium のまま。
func TestSourceHourGapContrast(t *testing.T) {
	from, to := gapAt(21, 2, 0), gapAt(21, 5, 0)
	// 1 つだけ減った (3 時間)
	in := gapHistory("web", "waf")
	in.scale("web", from, to, 0.2)
	obs, _ := gapEval(t, gapConfig("web", "waf"), in)
	o := obs["web|2026-10-21T02:00Z"]
	if len(obs) != 1 || o.Severity != High || o.Data["contrast_minutes"] != 180 || o.Data["stopped_minutes"] != 0 || o.Data["other_sources"] != 1 {
		t.Fatalf("1 つだけ減った: %+v", obs)
	}
	// 全部が同じ割合で減った
	in = gapHistory("web", "waf")
	in.scale("web", from, to, 0.2)
	in.scale("waf", from, to, 0.2)
	obs, res := gapEval(t, gapConfig("web", "waf"), in)
	if len(obs) != 2 || obs["web|2026-10-21T02:00Z"].Severity != Medium || obs["waf|2026-10-21T02:00Z"].Severity != Medium || obs["web|2026-10-21T02:00Z"].Data["contrast_minutes"] != 0 || len(res.suspect) != 6 {
		t.Fatalf("全部が減った: %+v", obs)
	}
	// 比べるソースが無い
	in = gapHistory("web")
	in.scale("web", from, to, 0.2)
	if obs, _ := gapEval(t, gapConfig("web"), in); obs["web|2026-10-21T02:00Z"].Severity != Medium {
		t.Fatalf("比べるソースが無いのに high: %+v", obs)
	}
	// ほかのソースが「分からない」(読んでいない) 時は、平常と数えない
	in = gapHistory("web", "waf")
	in.scale("web", from, to, 0.2)
	in.drop("waf", from, to)
	if obs, _ := gapEval(t, gapConfig("web", "waf"), in); obs["web|2026-10-21T02:00Z"].Severity != Medium {
		t.Fatalf("ほかのソースを読んでいないのに high: %+v", obs)
	}
	// 境目: 平常だったほかのソースと重なる分が 105 分は medium、120 分は high (1 時間の部品と 15 分の部品を比べる)
	for minutes, want := range map[int]Severity{105: Medium, 120: High} {
		in = gapHistory("waf")
		gapFill(in, "app", gapBasisUserRequests, time.Date(2026, 9, 20, 0, 0, 0, 0, time.UTC), gapAt(22, 0, 0), 15*time.Minute, func(t time.Time) float64 { return busy(1000)(t) / 4 })
		in.scale("app", from, from.Add(time.Duration(minutes)*time.Minute), 0.2)
		obs, _ := gapEval(t, gapConfig("app", "waf"), in)
		if o := obs["app|2026-10-21T02:00Z"]; o.Severity != want || o.Data["contrast_minutes"] != minutes {
			t.Errorf("%d 分: %q (%v), want %q", minutes, o.Severity, o.Data["contrast_minutes"], want)
		}
	}
}

// 間の「分からない」が 12 時間ちょうどまでは 1 つの欠け、超えたら別の欠け。夜の前の減りと翌朝の別の減りを足して high にしない。
func TestSourceHourGapSplitsAfterLongUnknown(t *testing.T) {
	c := gapConfig("web")
	c.MinLines = 0
	run := func(unknown time.Duration) map[string]Observation {
		in := gapInput{}
		gapFill(in, "web", gapBasisLines, time.Date(2026, 9, 20, 0, 0, 0, 0, time.UTC), gapAt(22, 0, 0), time.Hour, func(time.Time) float64 { return 1000 })
		first := gapAt(20, 6, 0)
		second := first.Add(time.Hour + unknown)
		in.scale("web", first, first.Add(time.Hour), 0.2)
		in.scale("web", second, second.Add(time.Hour), 0.2)
		in.drop("web", first.Add(time.Hour), second) // 間は読んでいない (分からない)
		obs, _ := gapEval(t, c, in)
		return obs
	}
	obs := run(12 * time.Hour)
	if o := obs["web|2026-10-20T06:00Z"]; len(obs) != 1 || o.Data["minutes"] != 120 || o.Data["end"] != "2026-10-20T20:00:00Z" {
		t.Fatalf("12 時間ちょうど: %+v", obs)
	}
	obs = run(13 * time.Hour)
	if len(obs) != 2 || obs["web|2026-10-20T06:00Z"].Data["minutes"] != 60 || obs["web|2026-10-20T20:00Z"].Data["minutes"] != 60 {
		t.Fatalf("12 時間を超えた: %+v", obs)
	}
	// 判定できて欠けていない部品が挟まれば、間が短くても別の欠け
	in := gapHistory("web")
	in.scale("web", gapAt(21, 2, 0), gapAt(21, 3, 0), 0.2)
	in.scale("web", gapAt(21, 4, 0), gapAt(21, 5, 0), 0.2)
	if obs, _ := gapEval(t, gapConfig("web"), in); len(obs) != 2 {
		t.Fatalf("無事な部品を挟んだのに 1 つ: %+v", obs)
	}
	// 夜 (平常が少なく判定しない 12 時間) を挟んだ、夜の前の 1 時間の減りと翌朝の 1 時間の減りは 1 つ (12 時間ちょうど)。足しても止まっていないので medium
	in = gapHistory("web")
	in.scale("web", gapAt(20, 11, 0), gapAt(20, 12, 0), 0.2)
	in.scale("web", gapAt(21, 0, 0), gapAt(21, 1, 0), 0.2)
	if obs, _ := gapEval(t, gapConfig("web"), in); len(obs) != 1 || obs["web|2026-10-20T11:00Z"].Severity != Medium || obs["web|2026-10-20T11:00Z"].Data["minutes"] != 120 {
		t.Fatalf("夜を挟んだ欠け: %+v", obs)
	}
}

// 続く欠けは Key が変わらない: 評価する日より前に始まった欠けは、始まりを遡って同じ Key にする。日をまたいでも 1 つ。
func TestSourceHourGapKeyIsTheStart(t *testing.T) {
	c := gapConfig("web")
	c.MinLines = 0
	flat := func() gapInput {
		in := gapInput{}
		gapFill(in, "web", gapBasisLines, time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC), gapAt(22, 0, 0), time.Hour, func(time.Time) float64 { return 1000 })
		return in
	}
	in := flat()
	in.scale("web", gapAt(18, 22, 0), gapAt(21, 2, 0), 0.2)
	obs, res := gapEval(t, c, in)
	o := obs["web|2026-10-18T22:00Z"]
	if len(obs) != 1 || o.Data["minutes"] != 52*60 || o.Data["start"] != "2026-10-18T22:00:00Z" || o.Data["start_truncated"] != nil {
		t.Fatalf("%+v", obs)
	}
	// coverage に出すのは評価する日 (10-20・10-21) の部品だけ
	if len(res.suspect) != 26 || res.suspect[0].Hour != "2026-10-20T00:00:00Z" {
		t.Fatalf("%d %+v", len(res.suspect), res.suspect[0])
	}
	// data の部品は新しい側の 96 個まで。残りは数だけ
	in = flat()
	in.scale("web", gapAt(16, 0, 0), gapAt(21, 2, 0), 0.2)
	obs, _ = gapEval(t, c, in)
	o = obs["web|2026-10-16T00:00Z"]
	if parts := o.Data["by_part"].([]gapPartData); len(parts) != gapMaxDataParts || o.Data["parts"] != 122 || o.Data["parts_omitted"] != 122-gapMaxDataParts || parts[len(parts)-1].Hour != "2026-10-21T01:00:00Z" {
		t.Fatalf("%v %v", o.Data["parts"], o.Data["parts_omitted"])
	}
	// 評価する日の前に終わった欠けは、観測しない
	in = flat()
	in.scale("web", gapAt(19, 2, 0), gapAt(19, 5, 0), 0.2)
	if obs, res := gapEval(t, c, in); len(obs) != 0 || len(res.suspect) != 0 {
		t.Fatalf("%+v", obs)
	}
}

// 始まりを遡るのは、評価する最初の日の 7 日前の頭 (10-13 00:00) まで。その頭から 12 時間以内に、判定できて欠けていない部品を挟まずに
// 欠けた部品があるまとまりは、始まりが分からないので、始まりをその頭で切る (start_truncated)。
func TestSourceHourGapStartTruncated(t *testing.T) {
	c := gapConfig("web")
	c.MinLines, c.BaselineDays, c.MinBaselineDays, c.WeekdayWeeks = 0, 60, 7, 8
	// unreadTo までの、上限の頭からの部品は読んでいない (分からない)
	run := func(start, unreadTo time.Time) map[string]Observation {
		in := gapInput{}
		gapFill(in, "web", gapBasisLines, time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC), gapAt(22, 0, 0), time.Hour, func(time.Time) float64 { return 1000 })
		in.scale("web", start, gapAt(21, 2, 0), 0.2)
		in.drop("web", gapAt(13, 0, 0), unreadTo)
		obs, _ := gapEval(t, c, in)
		return obs
	}
	for _, x := range []struct {
		name            string
		start, unreadTo time.Time
		key             string
		truncated       bool
	}{
		{"上限より前から続く", gapAt(10, 0, 0), gapAt(13, 0, 0), "web|2026-10-13T00:00Z", true},
		{"上限の頭から 12 時間ちょうど、前は分からない", gapAt(13, 12, 0), gapAt(13, 12, 0), "web|2026-10-13T00:00Z", true},
		{"12 時間を超えた後、前は分からない", gapAt(13, 13, 0), gapAt(13, 13, 0), "web|2026-10-13T13:00Z", false},
		{"12 時間以内でも、前に欠けていない部品がある", gapAt(13, 6, 0), gapAt(13, 0, 0), "web|2026-10-13T06:00Z", false},
	} {
		obs := run(x.start, x.unreadTo)
		o, ok := obs[x.key]
		if !ok || len(obs) != 1 || (o.Data["start_truncated"] == true) != x.truncated || x.truncated && o.Data["start"] != "2026-10-13T00:00:00Z" {
			t.Errorf("%s: %v", x.name, obs)
		}
	}
}

// 同じ材料なら、1 時間ずつ回した時の最後の観測と、まとめて回した時の観測は、Key・重大度・data が同じ。
// 途中の回では、まだ読んでいない部品が無いだけで、Key は変わらない (重大度は上がるだけ)。
func TestSourceHourGapSameAcrossIntervals(t *testing.T) {
	full := gapHistory("web", "waf")
	full.scale("web", gapAt(20, 22, 0), gapAt(21, 3, 0), 0.2) // 夜 (判定しない) から朝にかけて。判定できるのは 21 日の 00〜02 時
	full.scale("waf", gapAt(21, 5, 0), gapAt(21, 6, 0), 0)
	c := gapConfig("web", "waf")
	all, _ := gapEval(t, c, full)
	if len(all) != 2 || all["web|2026-10-21T00:00Z"].Severity != High || all["waf|2026-10-21T05:00Z"].Severity != High {
		t.Fatalf("%+v", all)
	}
	seen := map[string]Severity{}
	var last map[string]Observation
	for h := 1; h <= 24; h++ { // 21 日の h 時まで読み終えた回
		in := gapInput{}
		for src, s := range full {
			in[src] = &gapSeries{basis: s.basis, parts: map[time.Time]gapPart{}}
			for at, p := range s.parts {
				if at.Before(gapAt(21, 0, 0).Add(time.Duration(h) * time.Hour)) {
					in[src].parts[at] = p
				}
			}
		}
		last, _ = gapEval(t, c, in)
		for k, o := range last {
			if _, ok := all[k]; !ok {
				t.Fatalf("%d 時の回だけの Key: %s", h, k)
			}
			if prev, ok := seen[k]; ok && o.Severity.Rank() < prev.Rank() {
				t.Fatalf("%d 時の回で重大度が下がった: %s", h, k)
			}
			seen[k] = o.Severity
		}
	}
	for k, o := range all {
		l := last[k]
		if l.Severity != o.Severity || !reflect.DeepEqual(l.Data, o.Data) || l.Fingerprint != o.Fingerprint || l.Summary != o.Summary {
			t.Errorf("%s: 毎時の最後\n%+v\nまとめて\n%+v", k, l, o)
		}
	}
	// 毎時の回の途中では medium (1 時間目) → high (2 時間目。ほかのソースは平常) に上がる
	in := gapInput{}
	for src, s := range full {
		in[src] = &gapSeries{basis: s.basis, parts: map[time.Time]gapPart{}}
		for at, p := range s.parts {
			if at.Before(gapAt(21, 1, 0)) {
				in[src].parts[at] = p
			}
		}
	}
	if obs, _ := gapEval(t, c, in); obs["web|2026-10-21T00:00Z"].Severity != Medium {
		t.Fatalf("1 時間目: %+v", obs)
	}
}

// 証拠は欠けた時の集合。続く欠けの伸びは、覆われていない証拠 (知らせずに data を置き換える) になり、Fingerprint も変わる。
func TestSourceHourGapEvidenceGrows(t *testing.T) {
	c := gapConfig("web")
	run := func(hours int) Observation {
		in := gapHistory("web")
		in.scale("web", gapAt(21, 2, 0), gapAt(21, 2, 0).Add(time.Duration(hours)*time.Hour), 0.2)
		obs, _ := gapEval(t, c, in)
		return obs["web|2026-10-21T02:00Z"]
	}
	a, b := run(1), run(2)
	ea, eb := EvidenceOf(a), EvidenceOf(b)
	if fmt.Sprint(ea.Sets) != "map[hours:[2026-10-21T02]]" || !ea.CoveredBy(&eb) || eb.CoveredBy(&ea) || a.Fingerprint == b.Fingerprint || a.Severity != b.Severity {
		t.Fatalf("%v %v / %q %q", ea, eb, a.Fingerprint, b.Fingerprint)
	}
}

// ストアの日の値から材料を読む: wafv2 は waf_rule_hours_read、ほかの時の単位のソースは hour_lines、利用者の動きの部品は activity_part_requests。
// 行の数があるソースは行の数を使う。形の違う key・範囲の外の値は読まない (ストアの値は信用しない)。
func TestSourceHourGapLoadsMetrics(t *testing.T) {
	m := metricSeed{newStore(t), t}
	for d := 6; d <= 21; d++ {
		day := octDay(d)
		for h := 0; h < 9; h++ {
			hh := fmt.Sprintf("%02d", h)
			m.put(day, "waf", cwlogs.MetricWAFRuleHoursRead, hh, 5000)
			m.put(day, "web", cwlogs.MetricHourLines, hh, 3000)
			m.put(day, "web", cwlogs.MetricActivityPartRequests, hh+":00|60", 1) // 行の数があるので使わない
			for q := 0; q < 60; q += 15 {
				m.put(day, "app", cwlogs.MetricActivityPartRequests, fmt.Sprintf("%s:%02d|15", hh, q), 400)
			}
		}
	}
	m.put(shiftDay, "waf", cwlogs.MetricWAFRuleHoursRead, "03", 0)
	m.put(shiftDay, "web", cwlogs.MetricHourLines, "04", 100)
	m.put(shiftDay, "web", cwlogs.MetricHourLinesTruncated, "05", 1)
	for q := 0; q < 60; q += 15 {
		m.put(shiftDay, "app", cwlogs.MetricActivityPartRequests, fmt.Sprintf("06:%02d|15", q), 10)
	}
	m.put(shiftDay, "app", cwlogs.MetricActivityPartTruncated, "07:00|15", 1)
	// 読まない値
	m.put(shiftDay, "web", cwlogs.MetricHourLines, "24", 0)
	m.put(shiftDay, "web", cwlogs.MetricHourLines, "3", 0)
	m.put(shiftDay, "app", cwlogs.MetricActivityPartRequests, "06:05|15", 0)
	m.put(shiftDay, "app", cwlogs.MetricActivityPartRequests, "06:00|30", 0)
	m.put(shiftDay, "app", cwlogs.MetricActivityPartRequests, "06:00", 0)
	m.put(shiftDay, "other", cwlogs.MetricHourLines, "03", 0) // sources に無いソース
	m.put(shiftDay, "web", cwlogs.MetricHourLines, "02", -5)

	c := SourceHourGap{Config: gapConfig("waf", "web", "app")}
	obs, notes, suspect, unjudged, err := c.EvaluateWithHours(context.Background(), m.st, appWindow, appAllowlist(t))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Severity{}
	for _, o := range obs {
		got[o.Key+" "+fmt.Sprint(o.Data["basis"])] = o.Severity
	}
	want := map[string]Severity{"waf|2026-10-21T03:00Z lines": High, "web|2026-10-21T04:00Z lines": High, "app|2026-10-21T06:00Z user_requests": High}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%v (%v)", got, notes)
	}
	if len(suspect) != 6 || suspect[0].Source != "app" || suspect[4].Source != "waf" || suspect[5].Source != "web" {
		t.Fatalf("%+v", suspect)
	}
	if want := []schema.HourUnjudged{{Source: "app", Hour: "2026-10-21T07:00:00Z", Minutes: 15, Reason: gapReasonTruncated}, {Source: "web", Hour: "2026-10-21T05:00:00Z", Minutes: 60, Reason: gapReasonTruncated}}; !reflect.DeepEqual(unjudged, want) {
		t.Fatalf("%+v", unjudged)
	}
	// Evaluate・EvaluateWithNotes も同じ観測
	o2, err := c.Evaluate(context.Background(), m.st, appWindow, appAllowlist(t))
	if err != nil || len(o2) != len(obs) {
		t.Fatalf("%v %d", err, len(o2))
	}
	// sources が空なら何も読まない
	if obs, notes, s, u, err := (SourceHourGap{Config: gapConfig()}).EvaluateWithHours(context.Background(), m.st, appWindow, appAllowlist(t)); err != nil || len(obs)+len(notes)+len(s)+len(u) != 0 {
		t.Fatalf("%v %v %v", err, obs, notes)
	}
}

// 毎時の回は、前の日の終わりの部品も評価する (ADR 0147): 次の日の 0 時台の回が、前の日の 23 時の欠けを観測する。
func TestSourceHourGapEvaluatesPreviousDay(t *testing.T) {
	m := metricSeed{newStore(t), t}
	for d := 6; d <= 20; d++ {
		m.put(octDay(d), "web", cwlogs.MetricHourLines, "23", 3000)
	}
	m.put(octDay(20), "web", cwlogs.MetricHourLines, "23", 0)
	at := time.Date(2026, 10, 21, 0, 20, 0, 0, time.UTC)
	obs, err := (SourceHourGap{Config: gapConfig("web")}).Evaluate(context.Background(), m.st, collect.Window{From: at.Add(-time.Hour), To: at}, appAllowlist(t))
	if err != nil || len(obs) != 1 || obs[0].Key != "web|2026-10-20T23:00Z" {
		t.Fatalf("%v %+v", err, obs)
	}
}

// ストアの日の値 (key と値) を解釈する (ADR 0162): 形の違う key・範囲の外の値で落ちず、観測は決まった形だけ。
// Key は <ソース>|<15 分の刻みの時刻>、重大度は medium か high、欠けた合計は 60 分以上、data は JSON にできる (有限の数だけ)。
func FuzzSourceHourGapEvaluate(f *testing.F) {
	f.Add("03", 0.0, "04:15|15", 10.0, "05", 1.0, "06:00|60", 1.0)
	f.Add("24", -1.0, "04:05|15", 1e308, "5", 2.0, "06:00|30", -1.0)
	f.Add("", math.Inf(1), "|", 0.0, "03", 0.0, "03:00|15", 0.5)
	keyRe := regexp.MustCompile(`^(web|app)\|2026-10-(?:1[3-9]|2[01])T(?:[01][0-9]|2[0-3]):(?:00|15|30|45)Z$`)
	f.Fuzz(func(t *testing.T, hourKey string, hourV float64, partKey string, partV float64, truncKey string, truncV float64, partTruncKey string, partTruncV float64) {
		m := metricSeed{newStore(t), t}
		for d := 6; d <= 21; d++ {
			for h := 2; h < 6; h++ {
				m.put(octDay(d), "web", cwlogs.MetricHourLines, fmt.Sprintf("%02d", h), 3000)
				for q := 0; q < 60; q += 15 {
					m.put(octDay(d), "app", cwlogs.MetricActivityPartRequests, fmt.Sprintf("%02d:%02d|15", h, q), 400)
				}
			}
		}
		m.put(shiftDay, "web", cwlogs.MetricHourLines, hourKey, hourV)
		m.put(shiftDay, "web", cwlogs.MetricHourLinesTruncated, truncKey, truncV)
		m.put(shiftDay, "app", cwlogs.MetricActivityPartRequests, partKey, partV)
		m.put(shiftDay, "app", cwlogs.MetricActivityPartTruncated, partTruncKey, partTruncV)
		c := SourceHourGap{Config: gapConfig("web", "app")}
		obs, _, suspect, unjudged, err := c.EvaluateWithHours(context.Background(), m.st, appWindow, appAllowlist(t))
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range obs {
			minutes, _ := o.Data["minutes"].(int)
			if !keyRe.MatchString(o.Key) || o.Severity != Medium && o.Severity != High || minutes < config.HourGapMinMinutes || minutes%15 != 0 {
				t.Fatalf("%s %q %v", o.Severity, o.Key, o.Data["minutes"])
			}
			if _, err := json.Marshal(o.Data); err != nil {
				t.Fatalf("data: %v", err)
			}
			for _, p := range o.Data["by_part"].([]gapPartData) {
				if !(p.Count >= 0) || p.Count > gapMaxCount || !(p.Ratio >= 0) || p.Ratio > c.Config.DropRatio || p.Minutes != 60 && p.Minutes != 15 {
					t.Fatalf("部品 %+v", p)
				}
			}
		}
		for _, s := range suspect {
			if _, err := time.Parse(time.RFC3339, s.Hour); err != nil || !(s.Ratio >= 0) || s.Ratio > c.Config.DropRatio || s.Minutes != 60 && s.Minutes != 15 {
				t.Fatalf("hours_suspect %+v", s)
			}
		}
		for _, u := range unjudged {
			if _, err := time.Parse(time.RFC3339, u.Hour); err != nil || u.Reason != gapReasonTruncated {
				t.Fatalf("hours_unjudged %+v", u)
			}
		}
	})
}
