package engine

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
)

// payment_probe (ADR 0165): クエリ A の口の軸の部品の行だけで、確定へ進まない登録のくり返しを知らせる (収集 → 日の値 → 判定)。
// クエリの本数も文も、このチェックを書かないときと同じ。値はすべて架空。実 AWS には接続しない。

const paymentProbeChecks = `  write_repeat:
    sources: [web]
`

const paymentProbeOn = `  payment_probe:
    sources: [web]
    flows: [{ register: card_register, complete: payment_charge, max_without_complete: 4 }]
    repeats: [{ use: payment_charge, max_per_user: 4 }]
`

// paymentLog は 2 日ぶんの架空のログ。1 つの要求の行の順は、要求ごとに入れ替わる (actor が Started より先の行もある)。
func paymentLog() []cwlogstest.Event {
	var ev []cwlogstest.Event
	n := 0
	add := func(day, hh, mm, ss int, user, path string, status int) {
		n++
		lines := []string{fmt.Sprintf(`Started POST "%s" for 10.0.0.%d at x`, path, 1+n%3), "actor kind=user id=" + user, fmt.Sprintf("Completed %d OK", status)}
		if n%2 == 0 {
			lines[0], lines[1] = lines[1], lines[0]
		}
		for i, body := range lines {
			at := time.Date(2026, 10, day, hh, mm, ss, i*int(time.Millisecond), time.UTC)
			ev = append(ev, cwlogstest.Event{Time: at, Fields: map[string]string{"@message": fmt.Sprintf("I, [x] INFO -- : [r%06d] %s", n, body)}})
		}
	}
	card := func(day, hh, mm, ss int, user string) { add(day, hh, mm, ss, user, "/cards", 200+222*(n%2)) }
	for i := 0; i < 6; i++ {
		card(21, 5, 10+i, 0, "42")                                      // 登録だけ
		card(21, 5, 10+i, 10, "43")                                     // 登録の後に確定
		card(21, 5, 30+i, 0, []string{"44", "45"}[i%2])                 // 2 人が交互に 3 回ずつ
		card(21, 5, 54+i, 0, "47")                                      // 次の時の初めに確定
		card(21, 5, 54+i, 20, "48")                                     // 確定しない (次の時を読むまで決まらない)
		add(21, 5, 40+i, 0, "49", "/orders/"+fmt.Sprint(i)+"/pay", 422) // 確定をくり返す (全部断られる)
		card(21, 7, 9*i, 30, "50")                                      // 9 分おき (窓に入るのは 2 回まで)
	}
	add(21, 5, 16, 30, "43", "/orders/7/pay", 302)
	add(21, 6, 2, 0, "47", "/orders/8/pay", 200)
	for _, m := range []int{56, 57, 58} {
		card(20, 23, m, 0, "46") // 日をまたぐ
		card(21, 0, m-55, 0, "46")
	}
	return ev
}

func paymentHarness(t *testing.T, parts, checks string, auth bool) *harness {
	t.Helper()
	src := activitySource
	if auth {
		src = strings.Replace(src, "      signup:\n", followupAuth, 1)
	}
	if parts != "" {
		src = strings.Replace(src, "    kind: cloudwatch-logs\n", "    kind: cloudwatch-logs\n    parts: "+parts+"\n", 1)
	}
	profiles := "  pay1h: { window: 1h, checks: [payment_probe, write_repeat] }\n  pay24h: { window: 24h, checks: [payment_probe, write_repeat] }\n" +
		"checks:\n  user_inactive_access: { sources: [web], states: [withdrawn] }\n"
	if strings.Contains(checks, "card_register") {
		profiles = withEndpoints(profiles, "  card_register: [{ methods: [POST], paths: [/cards] }]\n  payment_charge: [{ methods: [POST], paths: ['/orders/:id/pay'] }]\n")
	}
	h := newHarnessWith(t, src, profiles+checks)
	h.logs.On("stats", (&cwlogstest.Sim{Events: paymentLog()}).Response(nil))
	return h
}

// payRun は、profile を from から to まで step ごとに回し、「知らせた」(new・changed・recurred) を Key ごとに並べる。
func payRun(t *testing.T, h *harness, profile string, from, to time.Time, step time.Duration) (map[string][]string, *RunResult) {
	t.Helper()
	told := map[string][]string{}
	var last *RunResult
	h.now = from
	e := h.open(t)
	for at := from; !at.After(to); at = at.Add(step) {
		h.now = at
		r, err := e.Run(context.Background(), profile)
		if err != nil {
			t.Fatal(err)
		}
		last = r
		for class, l := range map[string][]string{"new": nil, "changed": nil, "recurred": nil} {
			_ = l
			fs := r.Report.Findings.New
			switch class {
			case "changed":
				fs = r.Report.Findings.Changed
			case "recurred":
				fs = r.Report.Findings.Recurred
			}
			for _, f := range fs {
				if f.Check == "payment_probe" {
					told[f.Key] = append(told[f.Key], class+":"+f.Severity)
					if s := fmt.Sprint(f.Summary, f.Data); strings.Contains(s, "10.0.0.") {
						t.Fatalf("送り元が出た: %s", s)
					}
				}
			}
		}
	}
	return told, last
}

func payText(told map[string][]string) string {
	var out []string
	for k, v := range told {
		out = append(out, k+" "+strings.Join(v, ","))
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}

// 回し方 (1 時間ごと・15 分の部品を 15 分ごと・日次) を変えても、同じ指摘が 1 度ずつ出る。
func TestPaymentProbeSameForAnySchedule(t *testing.T) {
	want := strings.Join([]string{
		"flows|web|user:42|2026-10-21|card_register new:high",
		"flows|web|user:46|2026-10-20|card_register new:high",
		"flows|web|user:48|2026-10-21|card_register new:high",
		"repeats|web|user:49|2026-10-21|payment_charge new:medium",
	}, "\n")
	at := func(day, hh, mm int) time.Time { return time.Date(2026, 10, day, hh, mm, 0, 0, time.UTC) }
	for _, x := range []struct {
		name, parts, profile string
		from, to             time.Time
		step                 time.Duration
	}{
		{"1 時間ごと", "", "pay1h", at(20, 22, 30), at(21, 12, 30), time.Hour},
		{"6 時間ごと", "", "pay1h", at(20, 20, 30), at(21, 20, 30), 6 * time.Hour},
		{"日次", "", "pay24h", at(20, 20, 30), at(22, 20, 30), 24 * time.Hour},
		{"15 分の部品を 15 分ごと", "15m", "pay1h", at(20, 23, 0), at(21, 8, 0), 15 * time.Minute},
	} {
		t.Run(x.name, func(t *testing.T) {
			told, last := payRun(t, paymentHarness(t, x.parts, paymentProbeChecks+paymentProbeOn, true), x.profile, x.from, x.to, x.step)
			if got := payText(told); got != want {
				t.Errorf("got\n%s\nwant\n%s\n注記 %v", got, want, last.Report.Coverage.Notes)
			}
		})
	}
}

// 書かなければ skip し、書いてもクエリの本数と文は変わらない。
func TestPaymentProbeKeepsQueries(t *testing.T) {
	at := time.Date(2026, 10, 21, 7, 30, 0, 0, time.UTC)
	off := paymentHarness(t, "", paymentProbeChecks, true)
	told, r := payRun(t, off, "pay1h", at, at, time.Hour)
	skipped := false
	for _, s := range r.Report.Coverage.ChecksSkipped {
		skipped = skipped || s.Check == "payment_probe" && strings.Contains(s.Reason, "sources is empty")
	}
	if len(told) != 0 || !skipped {
		t.Errorf("設定に無いのに出た・skip の理由が無い: %v %+v", told, r.Report.Coverage.ChecksSkipped)
	}
	on := paymentHarness(t, "", paymentProbeChecks+paymentProbeOn, true)
	if told, _ = payRun(t, on, "pay1h", at, at, time.Hour); len(told) == 0 {
		t.Error("書いたのに出ない")
	}
	if a, b := strings.Join(off.logs.Queries(), "\n---\n"), strings.Join(on.logs.Queries(), "\n---\n"); a != b {
		t.Errorf("クエリが変わった:\n%s\n\n%s", a, b)
	}
}

// 最後の時刻の列が無いソース (auth も罠の行も読まない): 幅が部品の端まで広がり、同じログが medium までになる。見落としはしない。
func TestPaymentProbeWithoutLastTime(t *testing.T) {
	at := time.Date(2026, 10, 21, 7, 30, 0, 0, time.UTC)
	told, _ := payRun(t, paymentHarness(t, "", paymentProbeChecks+paymentProbeOn, false), "pay1h", at, at, time.Hour)
	if got := payText(told); !strings.Contains(got, "user:42|2026-10-21|card_register new:medium") {
		t.Errorf("%s", got)
	}
}

// 試しの検査 (ADR 0168) として始められる: 記録も知らせもせず、数だけが出る。
func TestPaymentProbeTrial(t *testing.T) {
	h := paymentHarness(t, "", paymentProbeChecks+paymentProbeOn, true)
	p := h.cfg.Profiles["pay1h"]
	p.Trial = []string{"payment_probe"}
	h.cfg.Profiles["pay1h"] = p
	at := time.Date(2026, 10, 21, 7, 30, 0, 0, time.UTC)
	told, r := payRun(t, h, "pay1h", at, at, time.Hour)
	n := 0
	for _, d := range r.Report.DeferredItems {
		if d.Check == "payment_probe" && d.Trial {
			n++
			if v := d.Values; len(v) != 3 || v["count_min"] > v["count_max"] || v["count_max"] < v["line"] || v["line"] < 1 {
				t.Errorf("線を決めるための数: %+v", d)
			}
		}
	}
	if len(told) != 0 || n != 3 { // 42・48・49 (46 は前の日の部品を読んでいない)
		t.Errorf("知らせた %v、試しの観測 %d: %+v", told, n, r.Report.DeferredItems)
	}
}

// 最後の時刻の列の無いソースは、config check が知らせる。
func TestPaymentProbeNotice(t *testing.T) {
	for _, x := range []struct {
		checks string
		auth   bool
		want   string
	}{{paymentProbeChecks, false, ""}, {paymentProbeChecks + paymentProbeOn, true, ""}, {paymentProbeChecks + paymentProbeOn, false, "広くなるソース: web"}} {
		got := PaymentProbeNotice(paymentHarness(t, "", x.checks, x.auth).cfg)
		if (got == "") != (x.want == "") || !strings.Contains(got, x.want) {
			t.Errorf("auth=%v: %q", x.auth, got)
		}
	}
}

const paymentDirectOn = `  payment_probe:
    sources: [web]
    flows: [{ register: card_register, complete: payment_charge, max_without_complete: 99 }]
    direct: [{ use: payment_charge, severity: high }]
`

// directLog は、番号の要る口 (POST /orders/:id/pay) への要求。番号の無い要求は、断られた送り元 100 (05 時) と、その後に通った 1 つ (06 時) だけ。
// ほかは全部が番号ありで、行の順と部品の境を変えた物 (1 件でも番号なしに数えれば誤報になる)。
func directLog() []cwlogstest.Event {
	var ev []cwlogstest.Event
	n := 0
	add := func(start time.Time, ip, actor string, after time.Duration, status int) {
		n++
		put := func(at time.Time, body string) {
			ev = append(ev, cwlogstest.Event{Time: at, Fields: map[string]string{"@message": fmt.Sprintf("I, [x] INFO -- : [r%06d] %s", n, body)}})
		}
		put(start, fmt.Sprintf(`Started POST "/orders/%d/pay" for %s at x`, n, ip))
		if actor != "" {
			put(start.Add(after), "actor kind=user id="+actor)
		}
		put(start.Add(time.Second), fmt.Sprintf("Completed %d OK", status))
	}
	at := func(hh, mm, ss int) time.Time { return time.Date(2026, 10, 21, hh, mm, ss, 0, time.UTC) }
	for i := 1; i <= 100; i++ {
		add(at(5, i%50, i%60), fmt.Sprintf("198.51.100.%d", i), "", 0, 401)
	}
	add(at(6, 20, 0), "203.0.113.7", "", 0, 200)
	add(at(5, 10, 0), "10.0.0.1", "42", time.Millisecond, 200)
	add(at(5, 10, 0), "10.0.0.2", "42", -time.Millisecond, 200) // actor が先
	add(at(5, 59, 59), "10.0.0.3", "42", 2*time.Second, 200)    // actor が次の部品
	add(at(5, 5, 0), "10.0.0.4", "42", 5*time.Minute, 200)      // actor が遅い
	add(at(6, 0, 0), "10.0.0.5", "42", -time.Millisecond, 200)  // actor が先で、間に部品の境がある
	return ev
}

// 始まりの行が問い合わせの範囲より前の要求は、件数が 0 でどの読み手も数えない。偽の Insights は、その要求の欠けた項目の concat を受け付けないので渡さない。
func directResponse(ev []cwlogstest.Event) cwlogstest.Response {
	id := func(e cwlogstest.Event) string {
		_, s, _ := strings.Cut(e.Fields["@message"], "[")
		_, s, _ = strings.Cut(s, "[")
		return s[:7]
	}
	return cwlogstest.Response{RowsFor: func(in *cwl.StartQueryInput) []map[string]string {
		began := map[string]bool{}
		for _, e := range ev {
			if strings.Contains(e.Fields["@message"], "Started") && e.Time.Unix() >= *in.StartTime {
				began[id(e)] = true
			}
		}
		var l []cwlogstest.Event
		for _, e := range ev {
			if began[id(e)] {
				l = append(l, e)
			}
		}
		return (&cwlogstest.Sim{Events: l}).Response(nil).RowsFor(in)
	}}
}

// 番号の無い書き込み (direct): 回し方を変えても、断られた 100 の送り元は 1 件、後から通った送り元は 1 件の新しい指摘になる。番号ありの要求は 1 件も出ない。
func TestPaymentDirectSameForAnySchedule(t *testing.T) {
	const want = "direct|web|ip:203.0.113.7|2026-10-21|payment_charge new:high\ndirect|web|refused|2026-10-21|payment_charge new:medium"
	at := func(day, hh, mm int) time.Time { return time.Date(2026, 10, day, hh, mm, 0, 0, time.UTC) }
	checks := "  write_repeat:\n    sources: [web]\n    subjects: [user, ip]\n"
	for _, x := range []struct {
		name, parts, profile string
		from, to             time.Time
		step                 time.Duration
	}{
		{"1 時間ごと", "", "pay1h", at(21, 5, 30), at(21, 9, 30), time.Hour},
		{"日次", "", "pay24h", at(21, 20, 30), at(22, 20, 30), 24 * time.Hour},
		{"15 分の部品を 15 分ごと", "15m", "pay1h", at(21, 4, 30), at(21, 7, 45), 15 * time.Minute},
	} {
		t.Run(x.name, func(t *testing.T) {
			h := paymentHarness(t, x.parts, checks+paymentDirectOn, true)
			h.logs.On("stats", directResponse(directLog()))
			told, last := payRun(t, h, x.profile, x.from, x.to, x.step)
			if got := payText(told); got != want {
				t.Errorf("got\n%s\nwant\n%s\n注記 %v", got, want, last.Report.Coverage.Notes)
			}
			if x.name == "1 時間ごと" && !strings.Contains(strings.Join(last.Report.Coverage.Notes, "\n"), "1 件は、部品の境をまたいだ") {
				t.Errorf("境で引いた数の注記が無い: %v", last.Report.Coverage.Notes)
			}
		})
	}
	// direct を書いても、クエリの本数と文は変わらない
	var queries []string
	for _, body := range []string{checks, checks + paymentDirectOn} {
		h := paymentHarness(t, "", body, true)
		h.logs.On("stats", directResponse(directLog()))
		payRun(t, h, "pay1h", at(21, 8, 30), at(21, 8, 30), time.Hour)
		queries = append(queries, strings.Join(h.logs.Queries(), "\n---\n"))
	}
	if queries[0] != queries[1] {
		t.Error("クエリが変わった")
	}
}
