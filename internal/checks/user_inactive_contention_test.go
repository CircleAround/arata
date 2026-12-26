package checks

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/report/schema"
	"github.com/CircleAround/arata/internal/store"
)

// 再設定を「取り合い」と「別の場所からのアカウントの変更」で見る判定 (ADR 0150)。値はすべて架空。

const (
	contDay = "2026-10-21"
	home    = "172.20.0.0/16"  // 再設定の場所
	away    = "192.168.0.0/16" // 別の場所
	home6   = "2001:db8:1::/48"
)

func contentionSettings() config.ResetContention {
	return config.ResetContention{IPv4Prefix: 16, IPv6Prefix: 48, SurgeBaselineDays: 7, SurgeMinBaselineDays: 5, SurgeFactor: 3, SurgeMin: 5}
}

func contAt(h, m int) time.Time { return time.Date(2026, 10, 21, h, m, 0, 0, time.UTC) }

func contentionCheck(t *testing.T, st *store.Dir) UserInactiveAccess {
	c := flowCheck(t, st, contDay)
	c.Config.AfterReset.PayoutChange = []config.Endpoint{{Method: "PUT", Path: "/account/payout"}}
	c.Config.AfterReset.AccountClose = []config.Endpoint{{Method: "POST", Path: "/account/close"}}
	c.Config.Contention = contentionSettings()
	return c
}

// rev は再設定の日 contDay に付いた出来事 1 つ。
type rev struct {
	kind  string
	at    time.Time
	group string
}

func putEvents(m metricSeed, date, user string, evs ...rev) {
	for _, e := range evs {
		s := strconv.FormatInt(e.at.Unix(), 10)
		m.put(date, "app", cwlogs.MetricResetEvents, strings.Join([]string{user, e.kind, s, s, e.group}, "|"), 1)
	}
}

func putRead(m metricSeed, date string, hours, read float64) {
	m.put(date, "app", cwlogs.MetricActivityHours, "", hours)
	m.put(date, "app", cwlogs.MetricResetReadHours, "", read)
}

func evalResets(t *testing.T, c UserInactiveAccess, st *store.Dir) (map[string]Observation, []string, []schema.ResetCount) {
	t.Helper()
	obs, notes, counts, err := c.EvaluateWithResets(t.Context(), st, appWindow, strengthAllowlist(t))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Observation{}
	for _, o := range obs {
		if strings.Contains(o.Fingerprint, "2026-") {
			t.Fatalf("fingerprint に日付: %q", o.Fingerprint)
		}
		out[o.Key] = o
	}
	return out, notes, counts
}

func shapesOf(o Observation) string {
	c, _ := o.Data["contention"].(map[string]any)
	return strings.Join(evStrings(c["shapes"]), ",")
}

func TestResetContentionShapes(t *testing.T) {
	reset := rev{"reset", contAt(3, 0), home}
	fail := rev{"fail", contAt(4, 0), away}
	for _, c := range []struct {
		name   string
		evs    []rev
		sev    Severity // 空なら件数の側
		shapes string
	}{
		{"本人の再設定と送信", []rev{reset, {"outbound", contAt(3, 5), home}}, "", ""},
		{"申し込みだけ別の場所 (出来事は再設定だけ)", []rev{reset}, "", ""},
		{"追い出された側の失敗と退会", []rev{reset, fail, {"account_close", contAt(4, 5), home}}, High, "contention_close"},
		{"失敗と、同じ場所からの変更", []rev{reset, fail, {"payout_change", contAt(4, 5), home}}, High, "contention_change"},
		{"後の別の再設定と変更", []rev{reset, {"reset", contAt(5, 0), away}, {"email_change", contAt(5, 5), home}}, High, "contention_change,change_elsewhere"}, // 後の再設定から見ると、変更は別の場所
		{"別の場所からの変更", []rev{reset, {"payout_change", contAt(4, 0), away}}, High, "change_elsewhere"},
		{"別の場所からの退会だけ", []rev{reset, {"account_close", contAt(4, 0), away}}, "", ""},
		{"同じ場所からの変更だけ", []rev{reset, {"payout_change", contAt(4, 0), home}}, "", ""},
		{"失敗だけ", []rev{reset, fail}, "", ""},
		{"同じ場所の失敗と変更", []rev{reset, {"fail", contAt(4, 0), home}, {"payout_change", contAt(4, 5), home}}, "", ""},
		{"取り合いと送信", []rev{reset, fail, {"outbound", contAt(4, 5), home}}, Medium, "contention_outbound"},
		{"取り合いと送信と変更 (重なれば high)", []rev{reset, fail, {"outbound", contAt(4, 5), home}, {"email_change", contAt(4, 6), home}}, High, "contention_change"},
		{"再設定より前の失敗と変更", []rev{reset, {"fail", contAt(2, 59), away}, {"payout_change", contAt(4, 0), home}}, "", ""},
		{"24 時間ちょうどの失敗と変更", []rev{reset, {"fail", contAt(27, 0), away}, {"payout_change", contAt(4, 0), home}}, High, "contention_change"},
		{"24 時間を過ぎた失敗と変更", []rev{reset, {"fail", contAt(27, 1), away}, {"payout_change", contAt(4, 0), home}}, "", ""},
		{"24 時間を過ぎた変更", []rev{reset, {"payout_change", contAt(27, 1), away}}, "", ""},
		{"日をまたぐ失敗と変更", []rev{{"reset", contAt(23, 50), home}, {"fail", contAt(25, 0), away}, {"email_change", contAt(25, 5), home}}, High, "contention_change"},
		{"前の別の再設定と、同じ場所の変更", []rev{{"reset", contAt(-20, 0), away}, reset, {"payout_change", contAt(20, 0), home}}, High, "contention_change"},
		{"24 時間より前の再設定", []rev{{"reset", contAt(-22, 0), away}, reset, {"payout_change", contAt(4, 0), home}}, "", ""},
		{"同じ場所の前の再設定", []rev{{"reset", contAt(1, 0), home}, reset, {"payout_change", contAt(4, 0), home}}, "", ""},
		{"IPv4 と IPv6 のまたぎ", []rev{reset, {"payout_change", contAt(4, 0), home6}}, High, "change_elsewhere"},
		{"中継の同じ事業者", []rev{{"reset", contAt(3, 0), "relay:icloud_relay"}, {"payout_change", contAt(4, 0), "relay:icloud_relay"}}, "", ""},
		{"中継と別の場所", []rev{{"reset", contAt(3, 0), "relay:icloud_relay"}, {"payout_change", contAt(4, 0), home}}, High, "change_elsewhere"},
		{"読めない送り元の変更 (別とも同じとも言わない)", []rev{reset, {"payout_change", contAt(4, 0), "-"}}, "", ""},
		{"粒度の違う値は読まない", []rev{reset, {"payout_change", contAt(4, 0), "192.0.2.0/24"}}, "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			st := newStore(t)
			m := metricSeed{st, t}
			putRead(m, contDay, 24, 24)
			putEvents(m, contDay, "user:42", c.evs...)
			got, _, counts := evalResets(t, contentionCheck(t, st), st)
			o, ok := got["user:42|"+contDay]
			if ok != (c.sev != "") || o.Severity != c.sev || shapesOf(o) != c.shapes {
				t.Fatalf("%v %s %s", ok, o.Severity, shapesOf(o))
			}
			r := counts[len(counts)-1]
			if r.Date != contDay || r.Users != 1 || (r.Reported == 1) != ok || (r.Counted == 1) == ok || len(r.List) != r.Counted {
				t.Fatalf("件数の側: %+v", r)
			}
		})
	}
}

// 前の再設定だけで成り立つ取り合い・IPv4 と IPv6 のまたぎ・読めない送り元は、data で見分けられる。
func TestResetContentionData(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	putRead(m, contDay, 24, 24)
	putEvents(m, contDay, "user:1", rev{"reset", contAt(-20, 0), away}, rev{"reset", contAt(3, 0), home}, rev{"payout_change", contAt(4, 0), home})
	putEvents(m, contDay, "user:2", rev{"reset", contAt(-20, 0), away}, rev{"reset", contAt(3, 0), home}, rev{"fail", contAt(3, 30), away}, rev{"payout_change", contAt(4, 0), home})
	putEvents(m, contDay, "user:3", rev{"reset", contAt(3, 0), home}, rev{"payout_change", contAt(4, 0), home6}, rev{"fail", contAt(4, 0), "-"})
	got, _, _ := evalResets(t, contentionCheck(t, st), st)
	d := func(u string) map[string]any {
		c, _ := got[u+"|"+contDay].Data["contention"].(map[string]any)
		return c
	}
	if d("user:1")["previous_reset_only"] != true || d("user:1")["resets_elsewhere_before"] != 1 || d("user:1")["resets_elsewhere_after"] != 0 {
		t.Errorf("%v", d("user:1"))
	}
	if d("user:2")["previous_reset_only"] != nil || d("user:2")["failures_elsewhere"] != 1.0 {
		t.Errorf("%v", d("user:2"))
	}
	if d("user:3")["cross_family"] != true || d("user:3")["unknown_source"] != 1.0 || d("user:1")["cross_family"] != nil {
		t.Errorf("%v", d("user:3"))
	}
	for _, o := range got {
		if strings.Contains(o.Summary, "本人") || strings.Contains(o.Summary, "攻撃者") {
			t.Errorf("失敗した側を決めつけている: %s", o.Summary)
		}
	}
}

// 前の日の再設定に次の日の出来事が付けば、次の日の hourly でも high で出る。先に medium で出て ack・snooze・resolve した key が high に上がっても知らされる。
func TestResetContentionRisesAfterSettled(t *testing.T) {
	key := "user:42|" + contDay
	for _, status := range []string{store.FindingAcked, store.FindingSnoozed, store.FindingResolved} {
		t.Run(status, func(t *testing.T) {
			st := newStore(t)
			m := metricSeed{st, t}
			c := contentionCheck(t, st)
			eval := func(at time.Time) Observation {
				obs, _, _, err := c.EvaluateWithResets(t.Context(), st, collect.Window{From: at.Add(-time.Hour), To: at}, nil)
				if err != nil {
					t.Fatal(err)
				}
				i := slices.IndexFunc(obs, func(o Observation) bool { return o.Key == key })
				if i < 0 {
					t.Fatalf("%s に観測が無い", at)
				}
				return obs[i]
			}
			putRead(m, contDay, 24, 24)
			putEvents(m, contDay, "user:42", rev{"reset", contAt(22, 0), home}, rev{"fail", contAt(23, 0), away}, rev{"outbound", contAt(23, 5), home})
			r := newDiffRun(t, ModeEvent)
			at := contAt(24, 0)
			cl, res := r.run(at, eval(at))
			if cl != ClassNew || res.Finding.Severity != string(Medium) {
				t.Fatalf("%s %s", cl, res.Finding.Severity)
			}
			r.set(res.Finding.ID, status, at.Add(time.Minute))
			putEvents(m, contDay, "user:42", rev{"payout_change", contAt(25, 30), home})
			at = contAt(27, 0)
			cl, res = r.run(at, eval(at))
			if cl != ClassNew && cl != ClassChanged && cl != ClassRecurred || res.Finding.Severity != string(High) {
				t.Fatalf("上がったのに知らされない: %s %s", cl, res.Finding.Severity)
			}
		})
	}
}

// 今までの見方の印との関わり: 匿名の出口と reset_many は今の重さのまま、ほかの印は件数の側。S・N+D は変えない。
func TestResetContentionKeepsOtherShapes(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	putRead(m, contDay, 24, 24)
	for _, d := range []string{"2026-10-20", contDay} {
		m.put(d, "app", cwlogs.MetricResetFlowHours, "", 24)
	}
	reset := func(user string) { putEvents(m, contDay, user, rev{"reset", contAt(3, 0), home}) }
	ownFlow := func(ip string) { // 本人の形: 申し込み → リンク → 更新が同じ送り元
		putStep(m, "request", ip, contAt(2, 57), 1)
		putStep(m, "link", ip, contAt(2, 58), 1)
		putStep(m, "update", ip, contAt(3, 0), 1)
	}
	cand := func(user, combo, ip string) {
		prev := ""
		if strings.Contains(combo, "D") {
			prev = "2026-01-01"
		}
		putCand(m, contDay, user, combo, contAt(3, 0), prev, "reset", ip, "use", ip)
	}
	cand("user:1", "R", "198.51.100.66") // 匿名の出口
	reset("user:1")
	cand("user:2", "R", "192.168.114.20") // reset_many、流れは本人の形でない
	reset("user:2")
	m.put(contDay, "app", cwlogs.MetricResetIPs, "192.168.114.20", 2)
	cand("user:3", "R", "192.168.115.20") // reset_many、本人の形: medium のまま
	ownFlow("192.168.115.20")
	reset("user:3")
	m.put(contDay, "app", cwlogs.MetricResetIPs, "192.168.115.20", 2)
	cand("user:4", "R", "192.0.2.150") // waf_block (強い印) + no_link + 休眠
	cand("user:5", "R+D", "192.0.2.150")
	reset("user:4")
	reset("user:5")
	putInactive(m, contDay, "app", "user:6", "locked", "192.0.2.150", 2, 0, contAt(3, 10)) // 拒まれただけの S + R
	cand("user:6", "R", "192.0.2.150")
	reset("user:6")
	putInactive(m, contDay, "app", "user:7", "withdrawn", "192.0.2.150", 2, 1, contAt(3, 10)) // 通った S + 取り合い
	putEvents(m, contDay, "user:7", rev{"reset", contAt(3, 0), home}, rev{"payout_change", contAt(4, 0), away})
	putInactive(m, contDay, "app", "user:8", "locked", "192.0.2.150", 2, 0, contAt(3, 10)) // 拒まれただけの S + 別の場所からの変更
	putEvents(m, contDay, "user:8", rev{"reset", contAt(3, 0), home}, rev{"payout_change", contAt(4, 0), away})
	putCand(m, contDay, "user:9", "N+D", contAt(5, 0), "2026-01-01", "use", "192.0.2.150")

	c := contentionCheck(t, st)
	got, _, counts := evalResets(t, c, st)
	old := c
	old.Config.Contention = config.ResetContention{}
	before, _, none := evalResets(t, old, st)
	if none != nil {
		t.Fatalf("今までの見方で件数の側が出た: %+v", none)
	}
	sev := func(m map[string]Observation, u string) Severity { return m[u+"|"+contDay].Severity }
	for u, want := range map[string]Severity{"user:1": High, "user:2": High, "user:3": Medium, "user:4": "", "user:5": "", "user:6": Medium, "user:7": Critical, "user:8": High, "user:9": High} {
		if s := sev(got, u); s != want {
			t.Errorf("%s: %q, want %q", u, s, want)
		}
	}
	for _, u := range []string{"user:1", "user:2", "user:3", "user:9"} { // 今までと同じ観測
		k := u + "|" + contDay
		if got[k].Fingerprint != before[k].Fingerprint || got[k].Summary != before[k].Summary || got[k].Severity != before[k].Severity {
			t.Errorf("%s が変わった: %s / %s", u, got[k].Summary, before[k].Summary)
		}
	}
	for _, u := range []string{"user:4", "user:5", "user:6"} { // 今までは high
		if s := sev(before, u); s != High {
			t.Errorf("今までの見方の %s: %q", u, s)
		}
	}
	r := counts[len(counts)-1]
	if r.Users != 8 || r.Reported != 5 || r.Counted != 3 || r.Marks["ip_list"] != 3 || r.Marks["dormant"] != 1 || r.Marks["no_link"] != 3 || r.NoLink != 5 {
		t.Fatalf("%+v", r)
	}
	if s := r.Summary(); !strings.Contains(s, "再設定 8 人のうち、1 件ずつ出したのは 5 人、件数だけは 3 人") || strings.Contains(s, "user:") {
		t.Fatalf("%s", s)
	}
	if r.List[0].User != "user:4" || !slices.Contains(r.List[1].Marks, "dormant") {
		t.Fatalf("%+v", r.List)
	}
}

// 重さを下げた条件ごとに、取り合い・別の場所からの変更が重なれば high (見落とさない)。
func TestResetContentionLoweredMarksStillRise(t *testing.T) {
	for _, mark := range []string{"waf_block", "cloud", "dormant", "sensitive_after", "multi_source", "no_link", "update_repeat", "refused_state"} {
		for _, shape := range []string{"", "contention", "elsewhere"} {
			t.Run(mark+"/"+shape, func(t *testing.T) {
				st := newStore(t)
				m := metricSeed{st, t}
				putRead(m, contDay, 24, 24)
				ip, combo, prev := "192.168.114.20", "R", ""
				switch mark {
				case "waf_block":
					ip = "192.0.2.150"
				case "cloud":
					ip = "192.0.2.20"
				case "dormant":
					combo, prev = "R+D", "2026-01-01"
				case "sensitive_after":
					putAfter(m, contDay, "user:42", map[string]float64{"writes": 1, "email_change": 1})
				case "multi_source":
					m.put(contDay, "app", cwlogs.MetricSignalIPWide, "user:42|use|"+ip, 99)
				case "no_link", "update_repeat":
					m.put("2026-10-20", "app", cwlogs.MetricResetFlowHours, "", 24)
					m.put(contDay, "app", cwlogs.MetricResetFlowHours, "", 24)
					n := 1.0
					if mark == "update_repeat" {
						n = 30
						putStep(m, "request", ip, contAt(2, 57), 1)
						putStep(m, "link", ip, contAt(2, 58), 1)
					}
					putStep(m, "update", ip, contAt(3, 0), n)
				case "refused_state":
					putInactive(m, contDay, "app", "user:42", "locked", ip, 1, 0, contAt(3, 10))
				}
				putCand(m, contDay, "user:42", combo, contAt(3, 0), prev, "reset", ip, "use", ip)
				evs := []rev{{"reset", contAt(3, 0), home}}
				switch shape {
				case "contention":
					evs = append(evs, rev{"fail", contAt(4, 0), away}, rev{"account_close", contAt(5, 0), home})
				case "elsewhere":
					evs = append(evs, rev{"email_change", contAt(4, 0), away})
				}
				putEvents(m, contDay, "user:42", evs...)
				c := contentionCheck(t, st)
				c.Multi = config.UserMultiSource{Sources: []string{"app"}, CriticalWide: 4}
				got, _, _ := evalResets(t, c, st)
				want := High
				if shape == "" {
					want = ""
					if mark == "refused_state" {
						want = Medium
					}
				}
				if s := got["user:42|"+contDay].Severity; s != want {
					t.Fatalf("%q, want %q", s, want)
				}
			})
		}
	}
}

// 新しい見方で読めていない時は「0 件」でなく「分からない」。
func TestResetContentionUnknownHours(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	putRead(m, contDay, 24, 10)
	putEvents(m, contDay, "user:42", rev{"reset", contAt(3, 0), home}, rev{"payout_change", contAt(4, 0), away})
	m.put("2026-10-20", "app", cwlogs.MetricActivityHours, "", 24) // 古い版で読んだ日 (読めた時の数の値が無い)
	got, _, counts := evalResets(t, contentionCheck(t, st), st)
	if len(counts) != 2 || counts[0].UnknownHours != 24 || counts[1].UnknownHours != 14 || !strings.Contains(counts[0].Summary(), "分からない (0 件ではない)") {
		t.Fatalf("%+v", counts)
	}
	if c, _ := got["user:42|"+contDay].Data["contention"].(map[string]any); c["unknown_hours"] != 14 {
		t.Fatalf("%v", c)
	}
}

// no_link・update_repeat の急増は別々に、全部の時を読めた過去の日の最大と比べる。
func TestResetContentionSurge(t *testing.T) {
	seed := func(t *testing.T, baseDays, baseCount, today int, read float64) (map[string]Observation, []string) {
		st := newStore(t)
		m := metricSeed{st, t}
		day0 := time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC)
		put := func(ago, n int, read float64) {
			d := day0.AddDate(0, 0, -ago)
			date := d.Format(record.DateLayout)
			putRead(m, date, 24, read)
			m.put(date, "app", cwlogs.MetricResetFlowHours, "", 24)
			if err := st.UpsertMetric(t.Context(), record.Metric{Date: date, Source: "app", From: record.KindHTTPUserActivity, Metric: record.MetricUserIPRecorded, Value: 1}); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < n; i++ {
				ip := fmt.Sprintf("192.168.%d.20", 114+i)
				putCand(m, date, fmt.Sprintf("user:%d", i), "R", d.Add(3*time.Hour), "", "reset", ip, "use", ip)
				putStep(m, "update", ip, d.Add(3*time.Hour), 1) // リンクを開かない再設定
			}
		}
		for i := 1; i <= baseDays; i++ {
			put(i, baseCount, read)
		}
		m.put(day0.AddDate(0, 0, -baseDays-1).Format(record.DateLayout), "app", cwlogs.MetricResetFlowHours, "", 24)
		put(0, today, 24)
		got, notes, _ := evalResets(t, contentionCheck(t, st), st)
		return got, notes
	}
	key := "reset_surge=no_link|" + contDay
	for _, c := range []struct {
		name                       string
		baseDays, baseCount, today int
		read                       float64
		want, unknown              bool
	}{
		{"3 倍に届く", 7, 2, 6, 24, true, false},
		{"3 倍に届かない", 7, 2, 5, 24, false, false},
		{"下限に届く (過去は 0)", 7, 0, 5, 24, true, false},
		{"下限に届かない", 7, 0, 4, 24, false, false},
		{"過去の日が足りない", 4, 0, 9, 24, false, true},
		{"失敗を読めていない日は基準に入れない", 7, 0, 9, 23, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, notes := seed(t, c.baseDays, c.baseCount, c.today, c.read)
			o, ok := got[key]
			if ok != c.want || ok && (o.Severity != Medium || o.Data["count"] != c.today || o.Data["baseline_max"] != c.baseCount) {
				t.Fatalf("%v %+v", ok, o)
			}
			if _, ok := got["reset_surge=update_repeat|"+contDay]; ok {
				t.Error("別の印まで鳴った")
			}
			if u := slices.ContainsFunc(notes, func(n string) bool {
				return strings.Contains(n, contDay) && strings.Contains(n, "急増は分からない")
			}); u != c.unknown {
				t.Errorf("注記 %v", notes)
			}
		})
	}
}

// 日の値の key はログ由来の値を含む (ADR 0041)。受けるのは、組み直すと同じ文字列になる形だけで、時刻の前後・数・種類・まとまりの形が決まりのとおり。
func FuzzResetEvent(f *testing.F) {
	f.Add("user:42|fail|1792548600|1792549200|192.168.0.0/16", 2.0)
	f.Add("user:42|payout_change|1792548600|1792548600|-", 1.0)
	f.Add("user:42|reset|1792549200|1792548600|relay:icloud_relay", 1.0)
	f.Add("user:42|reset|+1|01|192.0.2.0/24", -1.0)
	f.Fuzz(func(t *testing.T, key string, v float64) {
		ct := contentionSettings()
		user, e, ok := parseResetEvent(key, v, ct)
		if !ok {
			return
		}
		group := e.group
		if group == "" {
			group = "-"
		}
		if back := strings.Join([]string{user, e.kind, strconv.FormatInt(e.from, 10), strconv.FormatInt(e.to, 10), group}, "|"); back != key {
			t.Fatalf("%q → %q", key, back)
		}
		if !validUserKey(user) || e.from <= 0 || e.to < e.from || e.to-e.from > 3600 || !(e.n >= 1) {
			t.Fatalf("%+v", e)
		}
		// 出来事が 1 つだけでは、どんな値でも指摘にならない (再設定と別の出来事の両方が要る)
		if u, ok := judgeUser(e.from, e.from+1, []resetEvent{e}); ok && u.best.sev != "" {
			t.Fatalf("1 つの出来事で %s", u.best.sev)
		}
	})
}
