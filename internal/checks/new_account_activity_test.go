package checks

import (
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
)

// new_account_activity (ADR 0174) の判定。値はすべて架空。

func newAccCheck(limit int) NewAccountActivity {
	return NewAccountActivity{Config: config.NewAccountActivity{Sources: []string{"web"}, MaxFindingsPerDay: limit, Rows: []config.NewAccountLine{
		{Name: "payout", Within: 24 * time.Hour, MinCount: 1, Severity: "high", Sig: "p1"},
		{Name: "send", Within: time.Hour, MinCount: 5, Severity: "high", Sig: "s1"},
		{Name: "card", Within: 24 * time.Hour, MinCount: 3, Severity: "medium", Sig: "c1"}}}}
}

type memNewAcc struct{ memSurge }

// hit は、利用者 user が at に登録し、after 分後に線へ届いた (after < 0 は「確かには言えない」)。
func (m *memNewAcc) hit(row, ip string, user int, at int64, after int, n, most float64) {
	reached := 0.0
	if after >= 0 {
		reached = float64(at + int64(after)*surgeMin)
	}
	sig := map[string]string{"payout": "p1", "send": "s1", "card": "c1", "old": "old"}[row]
	for f, v := range map[string]float64{"from=" + ip: float64(at), "n": n, "max": most, "reached": reached} {
		m.put(time.UnixMilli(at).UTC().Format("2006-01-02"), cwlogs.MetricNewAccountHit, fmt.Sprintf("%s|%s|user:%d|%s", row, sig, user, f), v)
	}
}

func (m *memNewAcc) day(date string, hours int, cut ...int) {
	for h := 0; h < hours; h++ {
		v := 0.0
		for _, c := range cut {
			if c == h {
				v = 1
			}
		}
		m.put(date, cwlogs.MetricNewAccountRead, fmt.Sprintf("%02d:00|60", h), v)
	}
	for _, k := range []string{"payout|p1", "send|s1", "card|c1"} {
		m.put(date, cwlogs.MetricNewAccountRows, k, 0)
	}
}

func newAccEval(t testing.TB, c NewAccountActivity, m *memNewAcc, day, hh int, al *allowlist.List) (keys string, obs []Observation, notes string) {
	t.Helper()
	obs, l, err := c.EvaluateWithNotes(t.Context(), m, surgeWindow(day, hh), al)
	if err != nil {
		t.Fatal(err)
	}
	var ks []string
	for _, o := range obs {
		ks = append(ks, o.Key+"="+string(o.Severity))
	}
	return strings.Join(ks, " "), obs, strings.Join(l, "\n")
}

func TestNewAccountEvaluate(t *testing.T) {
	c := newAccCheck(50)
	m := &memNewAcc{}
	for d := 19; d <= 21; d++ {
		m.day(surgeDate(d), 24)
	}
	at := surgeAt(21, 5, 0, 0, 0)
	m.hit("payout", "203.0.113.1", 41, at, 12, 1, 1)
	m.hit("send", "203.0.113.1", 41, at, 30, 5, 7)
	m.hit("card", "203.0.113.2", 42, surgeAt(20, 20, 0, 0, 0), 6*60, 3, 3) // 前の日に登録し、今日届いた
	m.hit("card", "203.0.113.2", 43, surgeAt(19, 20, 0, 0, 0), 60, 3, 3)   // 見る日より前に届いた
	m.hit("card", "203.0.113.2", 49, surgeAt(19, 23, 0, 0, 0), 120, 3, 3)  // その前の日に登録し、見る日 (前の日) に届いた
	m.hit("payout", "203.0.113.3", 44, at, -1, 0, 1)
	m.hit("payout", "198.51.100.9", 45, at, 3, 1, 1) // 社内の送り元からの登録
	m.hit("send", "203.0.113.1", 46, at, 30, 4, 7)   // 確かな数が線より小さいのに届いた事になっている、壊れた値
	m.hit("send", "203.0.113.1", 47, at, 61, 5, 7)   // within の外
	m.hit("old", "203.0.113.1", 48, at, 3, 9, 9)     // 今の設定に無い線
	al, err := allowlist.Parse([]byte("source_ips:\n  - { cidr: 198.51.100.0/24, note: office }\n"))
	if err != nil {
		t.Fatal(err)
	}
	keys, obs, notes := newAccEval(t, c, m, 21, 8, al)
	if keys != "user:41|2026-10-21|payout=high user:41|2026-10-21|send=high user:42|2026-10-20|card=medium user:49|2026-10-19|card=medium" {
		t.Fatalf("Key: %s", keys)
	}
	for _, want := range []string{"2026-10-21 に登録した 1 人は、回数が線に届いたかもしれない", "2026-10-21 に登録した 1 人は、allowlist の source_ips"} {
		if !strings.Contains(notes, want) {
			t.Errorf("注記に %q が無い:\n%s", want, notes)
		}
	}
	d := obs[1].Data
	if d["minutes_after_signup"] != int64(30) || d["count_min"] != 5.0 || d["count_max"] != 7.0 || d["ip"] != "203.0.113.1" || d["date"] != "2026-10-21" || d["related"] != nil || d["signup_by_unknown"] != nil ||
		!strings.Contains(obs[1].Summary, "5〜7 回") || !strings.Contains(obs[1].Summary, "30 分後") {
		t.Errorf("%s\n%v", obs[1].Summary, d)
	}
	c.WAFRisk, c.Config.NoSignupBy = true, []string{"web"}
	_, obs, notes = newAccEval(t, c, m, 21, 8, al)
	if r, _ := obs[2].Data["related"].(map[string]any); r["check"] != "signup_waf_risk" || r["key"] != "user:42|2026-10-20" || obs[2].Data["signup_by_unknown"] != true || !strings.Contains(notes, "signup_by_id") {
		t.Errorf("つなげる先・だれが作ったか: %v\n%s", obs[2].Data, notes)
	}
}

// 読んでいない・切れた・設定を変えた日は「分からない」と出し、0 件を無事と読ませない。
func TestNewAccountGaps(t *testing.T) {
	c := newAccCheck(50)
	if _, _, notes := newAccEval(t, c, &memNewAcc{}, 21, 8, nil); !strings.Contains(notes, "読んだ部品が無い") {
		t.Errorf("部品が無い時の注記: %s", notes)
	}
	m := &memNewAcc{}
	m.day(surgeDate(20), 24)
	for _, h := range []int{0, 1, 2, 5, 6} {
		v := 0.0
		if h == 6 {
			v = 1
		}
		m.put(surgeDate(21), cwlogs.MetricNewAccountRead, fmt.Sprintf("%02d:00|60", h), v)
	}
	m.put(surgeDate(21), cwlogs.MetricNewAccountRows, "payout|p1", 0)
	m.put(surgeDate(21), cwlogs.MetricNewAccountRows, "send|古い線", 0)
	m.put(surgeDate(21), cwlogs.MetricNewAccountCut, "send|s1|", 7)
	_, _, notes := newAccEval(t, c, m, 21, 7, nil)
	for _, want := range []string{"2026-10-21 の 03:00〜05:00 を読んでいない (その間に登録した人は見ていない", "06:00 からの部品は行の上限で切れた", "2026-10-21 に登録した人の send は、今の設定", "2026-10-21 に登録した人の card は、今の設定", "かもしれない 7 件は、多すぎて"} {
		if !strings.Contains(notes, want) {
			t.Errorf("注記に %q が無い:\n%s", want, notes)
		}
	}
	if strings.Contains(notes, "payout は、今の設定") {
		t.Errorf("数えた線まで「数えていない」と出た:\n%s", notes)
	}
}

// 1 日の上限: 重大度ごとの枠で、早い順。軽い物で重い物は押し出せない。high が超えた時は、残りを 1 件にまとめて出す。
func TestNewAccountDailyLimit(t *testing.T) {
	c := newAccCheck(3)
	m := &memNewAcc{}
	m.day(surgeDate(20), 24)
	m.day(surgeDate(21), 24)
	early, late := surgeAt(21, 1, 0, 0, 0), surgeAt(21, 9, 0, 0, 0)
	for u := 1; u <= 9; u++ {
		m.hit("card", "203.0.113.1", 100+u, early+int64(u)*surgeMin, 5, 3, 3)
	}
	m.hit("payout", "203.0.113.1", 201, late, 5, 1, 1)
	want := "user:101|2026-10-21|card=medium user:102|2026-10-21|card=medium user:103|2026-10-21|card=medium user:201|2026-10-21|payout=high"
	keys, _, notes := newAccEval(t, c, m, 21, 10, nil)
	if keys != want || !strings.Contains(notes, "2026-10-21 に medium で届いた件は 1 日の上限 (3 件) を超えた。ほかに 6 件 (6 人)") {
		t.Fatalf("%s\n%s", keys, notes)
	}
	for u := 1; u <= 4; u++ { // 1 人が 2 つの操作
		m.hit("payout", "203.0.113.1", 210+u, late+int64(u)*surgeMin, 5, 1, 1)
		m.hit("send", "203.0.113.1", 210+u, late+int64(u)*surgeMin, 50, 5, 5)
	}
	keys, obs, notes := newAccEval(t, c, m, 21, 11, nil)
	if !strings.HasSuffix(keys, "user:201|2026-10-21|payout=high user:211|2026-10-21|payout=high user:212|2026-10-21|payout=high web|2026-10-21|more=high") {
		t.Fatalf("Key: %s", keys)
	}
	more := obs[len(obs)-1]
	wantTrial(t, more, map[string]float64{"more_findings": 6, "max_findings_per_day": 3})
	if more.Data["more_findings"] != 6 || more.Data["more_users"] != 4 || !reflect.DeepEqual(more.Data["more_actions"], map[string]int{"payout": 2, "send": 4}) ||
		!strings.Contains(more.Summary, "ほかに 6 件 (4 人)") || !strings.Contains(notes, "high で届いた件は 1 日の上限 (3 件) を超えた。ほかに 6 件 (4 人)") || strings.Contains(fmt.Sprint(more), "user:") {
		t.Errorf("まとめの 1 件: %s\n%v\n%s", more.Summary, more.Data, notes)
	}
	// 収集の側の上限で残さなかった high も、まとめに入る (枠が空いていても)
	m = &memNewAcc{}
	m.day(surgeDate(20), 24)
	m.day(surgeDate(21), 24)
	m.put(surgeDate(20), cwlogs.MetricNewAccountCut, "payout|p1|2026-10-21", 9)
	m.put(surgeDate(20), cwlogs.MetricNewAccountCut, "card|c1|2026-10-21", 8)
	m.put(surgeDate(20), cwlogs.MetricNewAccountCut, "payout|p1|2026-10-25", 7) // 登録の日から届かない日
	keys, obs, notes = newAccEval(t, c, m, 21, 11, nil)
	if keys != "web|2026-10-21|more=high" || obs[0].Data["more_findings"] != 9 || obs[0].Data["lower_bound"] != true || !strings.Contains(notes, "ほかに 8 件 (1 人以上)") {
		t.Errorf("%s\n%s", keys, notes)
	}
}

// 片付けた後: 1 人ずつの指摘は出直さない。まとめは、残りの数がさらに枠 1 つ分増えるごとに出直す。
func TestNewAccountEvidence(t *testing.T) {
	c := newAccCheck(3)
	run := func(n int, most float64) []Observation {
		m := &memNewAcc{}
		m.day(surgeDate(20), 24)
		m.day(surgeDate(21), 24)
		for u := 0; u < 3+n; u++ {
			m.hit("payout", "203.0.113.1", 300+u, surgeAt(21, 5, u, 0, 0), 5, 1, most)
		}
		_, obs, _ := newAccEval(t, c, m, 21, 11, nil)
		return obs
	}
	one, two, three := run(1, 1), run(2, 9), run(3, 9)
	last := len(one) - 1
	covered := func(now, before Observation) bool { old := EvidenceOf(before); return EvidenceOf(now).CoveredBy(&old) }
	if !covered(two[0], one[0]) {
		t.Error("1 人ずつの指摘が、数が増えただけで新しい証拠になった")
	}
	if !covered(two[last], one[last]) || covered(three[last], two[last]) {
		t.Error("まとめの証拠: 枠の中の増えは覆われ、枠 1 つ分の増えは覆われない、になっていない")
	}
	if one[last].Fingerprint != three[last].Fingerprint {
		t.Error("数が増えただけで、未対応のまとめを知らせ直す")
	}
}

// 乱数の人の並びで、後から人が増えても、前に出た Key は消えず、重大度も変わらない。1 日・重大度ごとの数は上限まで。超えた数は必ず出る。
func checkNewAccRules(t *testing.T, seed int64, people, limit uint8) {
	r := rand.New(rand.NewSource(seed))
	c := newAccCheck(1 + int(limit%6))
	type person struct {
		row     string
		user    int
		at      int64
		after   int
		reached int64
	}
	var all []person
	for i := 0; i < int(people%60); i++ {
		p := person{row: []string{"payout", "card"}[r.Intn(2)], user: i, at: surgeAt(20, 0, 0, 0, 0) + r.Int63n(40*60)*surgeMin, after: r.Intn(24 * 60)}
		p.reached = p.at + int64(p.after)*surgeMin
		all = append(all, p)
	}
	seen := map[string]Severity{}
	for hh := 1; hh <= 23; hh += 2 {
		m := &memNewAcc{}
		m.day(surgeDate(20), 24)
		m.day(surgeDate(21), hh)
		now, total := surgeAt(21, hh, 0, 0, 0), map[string]int{}
		for _, p := range all {
			if p.reached < now {
				m.hit(p.row, "203.0.113.1", p.user, p.at, p.after, 3, 3)
				if p.reached >= surgeAt(20, 0, 0, 0, 0) {
					total[time.UnixMilli(p.reached).UTC().Format("2006-01-02")+p.row]++
				}
			}
		}
		_, obs, notes := newAccEval(t, c, m, 21, hh, nil)
		now2, n, more := map[string]Severity{}, map[string]int{}, map[string]int{}
		for _, o := range obs {
			now2[o.Key] = o.Severity
			if strings.HasSuffix(o.Key, "|more") {
				more[evStr(o.Data, "date")+"payout"] = o.Data["more_findings"].(int)
				continue
			}
			n[evStr(o.Data, "reached_at")[:10]+evStr(o.Data, "action")]++
		}
		for k, v := range total {
			if want := min(v, c.Config.MaxFindingsPerDay); n[k] != want {
				t.Fatalf("%s: %d 件, want %d", k, n[k], want)
			}
			if rest := v - n[k]; rest > 0 && strings.HasSuffix(k, "payout") && more[k] != rest || rest > 0 && strings.HasPrefix(k, surgeDate(21)) && !strings.Contains(notes, fmt.Sprintf("ほかに %d 件", rest)) {
				t.Fatalf("%s: 残りの %d 件が出ていない: %v\n%s", k, rest, more, notes)
			}
		}
		for k, sev := range seen {
			if now2[k] != sev {
				t.Fatalf("%d 時: 前に出た %s (%s) が %q になった", hh, k, sev, now2[k])
			}
		}
		seen = now2
	}
}

func TestNewAccountRules(t *testing.T) {
	for seed := int64(1); seed <= 60; seed++ {
		checkNewAccRules(t, seed, uint8(seed*7), uint8(seed))
	}
}

func FuzzNewAccountRules(f *testing.F) {
	f.Add(int64(1), uint8(30), uint8(2))
	f.Add(int64(9), uint8(59), uint8(5))
	f.Fuzz(func(t *testing.T, seed int64, people, limit uint8) { checkNewAccRules(t, seed, people, limit) })
}

// 登録の集まり (ADR 0175): 下げた線で届いた事・どの集まりかが data と要約に出る。人の多い送り元・社内の送り元にかかる範囲では使わない。
func TestNewAccountCluster(t *testing.T) {
	c := newAccCheck(50)
	c.Config.SignupCluster = &config.NewAccountCluster{Window: "60m", MinSignups: 3}
	c.Config.Rows[1].ClusterMin = 2 // send: 5 回 → 2 回
	m := &memNewAcc{}
	m.day(surgeDate(20), 24)
	m.day(surgeDate(21), 24)
	at := surgeAt(21, 5, 0, 0, 0)
	hit := func(row, ip string, user, low, group, reached int, n float64) {
		m.hit(row, ip, user, at, reached, n, n)
		sig := map[string]string{"payout": "p1", "send": "s1"}[row]
		for f, v := range map[string]int{"low": low, "group": group} {
			ms := 0.0
			if v >= 0 {
				ms = float64(at + int64(v)*surgeMin)
			}
			m.put(surgeDate(21), cwlogs.MetricNewAccountHit, fmt.Sprintf("%s|%s|user:%d|%s", row, sig, user, f), ms)
		}
		m.put(surgeDate(21), cwlogs.MetricNewAccountHit, fmt.Sprintf("%s|%s|user:%d|group_n", row, sig, user), 4)
	}
	hit("send", "10.0.0.1", 41, 5, 30, -1, 3)        // 集まりになって届いた
	hit("send", "2001:db8:0:1::9", 42, 5, 30, 40, 6) // 後で、ふだんの線にも届いた
	hit("send", "10.0.0.1", 43, 5, 30, 20, 5)        // 集まりになる前に、ふだんの線に届いた
	hit("send", "10.0.0.1", 44, 5, 60, -1, 3)        // 集まりの窓の外 (壊れた値)
	hit("send", "10.0.0.1", 45, -1, 30, -1, 3)       // 下げた線に、確かには届いていない
	hit("payout", "10.0.0.1", 46, 5, 30, 50, 1)      // 下げない行に付いた、壊れた集まりの値は使わない
	hit("send", "198.51.100.9", 51, 5, 30, -1, 3)    // 人の多い送り元
	hit("send", "198.51.100.9", 52, 5, 30, 40, 6)    // 同じ送り元でも、ふだんの線に届けば出る
	hit("send", "2001:db8:0:5::9", 53, 5, 30, -1, 3) // 同じ /64 に社内の番地がある
	al, err := allowlist.Parse([]byte("shared_sources:\n  - { cidr: 198.51.100.0/24, note: school }\nsource_ips:\n  - { cidr: '2001:db8:0:5::1/128', note: office }\n"))
	if err != nil {
		t.Fatal(err)
	}
	_, obs, notes := newAccEval(t, c, m, 21, 8, al)
	got := ""
	for _, o := range obs {
		got += fmt.Sprintf("%s %v %v %v\n", o.Data["user"], o.Data["minutes_after_signup"], o.Data["line"], o.Data["by_cluster"])
	}
	if want := "user:41 30 2 true\nuser:42 30 2 true\nuser:43 20 5 <nil>\nuser:46 50 1 <nil>\nuser:52 40 5 <nil>\n"; got != want {
		t.Fatalf("got\n%swant\n%s%s", got, want, notes)
	}
	for _, want := range []string{"登録した 3 人は、中継の出口か", "登録した 1 人は、回数が線に届いたかもしれない", "icloud_relay"} {
		if !strings.Contains(notes, want) {
			t.Errorf("注記に %q が無い:\n%s", want, notes)
		}
	}
	a, b := obs[0], obs[1]
	wantTrial(t, a, map[string]float64{"count_min": 3, "count_max": 3, "line": 2, "minutes_after_signup": 30, "cluster_signups": 4})
	wantTrial(t, obs[2], map[string]float64{"count_min": 5, "count_max": 5, "line": 5, "minutes_after_signup": 20})
	if a.Data["cluster_source"] != "10.0.0.1" || a.Data["cluster_signups"] != 4 || a.Data["cluster_at"] != "2026-10-21T05:30:00.000Z" || a.Data["min_count"] != 5 || a.Data["min_count_reached_at"] != nil ||
		b.Data["cluster_source"] != "2001:db8:0:1::/64" || b.Data["min_count_reached_at"] != "2026-10-21T05:40:00.000Z" || obs[2].Data["cluster_at"] != nil {
		t.Errorf("%v\n%v", a.Data, b.Data)
	}
	if !strings.Contains(a.Summary, "同じ送り元 10.0.0.1 から 60m に 4 人が登録した集まりなので、線を 5 回から 2 回に下げた") || strings.Contains(obs[2].Summary, "集まり") {
		t.Errorf("要約: %s\n%s", a.Summary, obs[2].Summary)
	}
	c.Ranges = relayTable(t) // 10.0.0.0/8 が中継の出口
	keys, _, notes := newAccEval(t, c, m, 21, 8, nil)
	if strings.Contains(keys, "user:41|") || !strings.Contains(keys, "user:43|") || strings.Contains(notes, "icloud_relay") {
		t.Errorf("中継の出口: %s\n%s", keys, notes)
	}
}
