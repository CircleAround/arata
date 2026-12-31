package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// 数える単位 (ADR 0154): 送り元の単位は、番号の無い書き込みだけを数えた別の日の値と平常帯で、利用者と同じ線で見る。値はすべて架空。

const (
	wsLogin   = "POST /login"
	wsWebhook = "POST /webhooks/pay"
	wsIP      = "198.51.100.60"
	wsNet6    = "2001:db8:1:2::/64"
)

// putIP は、送り元の単位の日の値を入れる (期限のある表の値は、種類が http_user_activity の記録だけ)。
func (m metricSeed) putIP(date, metric, key string, v float64) {
	m.t.Helper()
	if err := m.st.UpsertMetric(context.Background(), record.Metric{Date: date, Source: "web", From: record.KindHTTPUserActivity, Metric: metric, Key: key, Value: v}); err != nil {
		m.t.Fatal(err)
	}
}

// wsHistory は 10-06〜10-21 を、送り元の単位で読んだ日にし、10-06〜10-19 の口 ep の最大を v にする (0 なら残さない)。
func (m metricSeed) wsHistory(ep string, v float64) {
	for d := 6; d <= 21; d++ {
		m.putIP(wrDate(d), cwlogs.MetricWriteRepeatIPFloor, cwlogs.WriteRepeatPeakOf, 10)
		m.putIP(wrDate(d), cwlogs.MetricWriteRepeatIPFloor, cwlogs.WriteRepeatSubjOf, 0)
		if v > 0 && d <= 19 {
			m.putIP(wrDate(d), cwlogs.MetricWriteRepeatIPPeak, ep, v)
		}
	}
}

// wsHour は 10-21 の 06 時の (送り元, 口) の件数と異なる実パスの数を入れる。
func (m metricSeed) wsHour(ip, ep string, n, paths float64) {
	m.putIP(wrDay, cwlogs.MetricWriteRepeatIPHour, ip+"|06|"+cwlogs.WriteRepeatN+"|"+ep, n)
	m.putIP(wrDay, cwlogs.MetricWriteRepeatIPHour, ip+"|06|"+cwlogs.WriteRepeatPaths+"|"+ep, paths)
	m.putIP(wrDay, cwlogs.MetricWriteRepeatIPHoursRead, "06", 0)
}

func wsOne(ip, ep string) string { return "one_subject|web|ip:" + ip + "|" + wrDay + "|" + ep }
func wsMany(ep string) string    { return "many_subjects|web|ip|" + wrDay + "|" + ep }

// runWriteSubjects は runWriteRepeat と同じ (送り元の finding は IP を出すので、IP の検査をしない)。
func runWriteSubjects(t *testing.T, m metricSeed, c WriteRepeat, al *allowlist.List) (map[string]Observation, string) {
	t.Helper()
	obs, notes, err := c.EvaluateWithNotes(context.Background(), m.st, appWindow, al)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Observation{}
	for _, o := range obs {
		if _, dup := got[o.Key]; dup || o.Check != writeRepeatName {
			t.Fatalf("同じ Key が 2 つ・別のチェック: %s", o.Key)
		}
		got[o.Key] = o
	}
	return got, strings.Join(notes, "\n")
}

// ipRules は、送り元の単位も利用者と同じ線で見て、通知の受け口だけを送り元から外す。
func ipRules(c WriteRepeat) func(subject, ep string) WriteRule {
	return func(subject, ep string) WriteRule {
		return WriteRule{Skip: subject == WriteSubjectIP && ep == wsWebhook, MinCount: c.Config.MinCount, HighCount: c.Config.HighCount, MinSubjects: c.Config.MinSubjects}
	}
}

func ipCheck(subjects ...string) WriteRepeat {
	c := writeRepeatCheck()
	c.Subjects, c.Rules = subjects, ipRules(c)
	return c
}

func wsKeys(got map[string]Observation) string {
	var ks []string
	for k, o := range got {
		ks = append(ks, k+"="+string(o.Severity))
	}
	return strings.Join(sortedStrings(ks), "\n")
}

func sortedStrings(s []string) []string {
	out := append([]string(nil), s...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// 単位を書かないチェックは、送り元の日の値があっても利用者だけを見る (結果は 1 つも変わらない)。
func TestWriteSubjectsDefaultIsUser(t *testing.T) {
	seed := func() metricSeed {
		m := metricSeed{newStore(t), t}
		m.wrHistory(wrPay, 30)
		m.wrHour("user:300", wrPay, 120, 1)
		return m
	}
	base, baseNotes := runWriteRepeat(t, seed(), writeRepeatCheck())
	m := seed()
	m.wsHistory(wsLogin, 30)
	m.wsHour(wsIP, wsLogin, 500, 1)
	got, notes := runWriteRepeat(t, m, writeRepeatCheck())
	if len(base) != 1 || wsKeys(got) != wsKeys(base) || notes != baseNotes || wrJSON(got[wrOne("user:300", wrPay)]) != wrJSON(base[wrOne("user:300", wrPay)]) ||
		got[wrOne("user:300", wrPay)].Summary != base[wrOne("user:300", wrPay)].Summary {
		t.Fatalf("送り元の日の値で結果が変わった:\n%s\n%s", wsKeys(got), wsKeys(base))
	}
	if len(writeRepeatCheck().UserIPNeeds(appWindow)) != 0 || len(ipCheck(WriteSubjectUser, WriteSubjectIP).UserIPNeeds(appWindow)) != 1 {
		t.Fatalf("期限のある値を読む範囲が、単位と合っていない")
	}
}

// 送り元の単位: 利用者と同じ線。Key と data で単位が分かり、IP をそのまま出す (利用者の番号は出さない)。IPv6 は /64。
func TestWriteSubjectsIP(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.wsHistory(wsLogin, 30)
	m.wsHour(wsIP, wsLogin, 120, 1)              // 線を超え、平常帯の 3 倍も超えた → medium
	m.wsHour(wsNet6, wsLogin, 300, 1)            // 300 以上 → high
	m.wsHour("198.51.100.61", wsLogin, 19, 1)    // 線に届かない (many_subjects の「くり返した送り元」にも数えない)
	m.wsHour("198.51.100.62", wsWebhook, 900, 1) // 外した口
	m.wsHour("203.0.113.5", wsLogin, 900, 1)     // allowlist の source_ips (収集の後に足した項目も当てる)
	m.wsHour("198.51.100.7|x", wsLogin, 900, 1)  // 形の違う送り元
	m.wsHour("2001:db8:1:2::1", wsLogin, 900, 1) // まとめていない IPv6 (収集は残さない)
	m.wrHistory(wrPay, 30)
	m.wrHour("user:300", wrPay, 120, 1)
	got, _ := runWriteSubjects(t, m, ipCheck(WriteSubjectIP), appAllowlist(t))
	if want := wsOne(wsIP, wsLogin) + "=medium\n" + wsOne(wsNet6, wsLogin) + "=high"; wsKeys(got) != want {
		t.Fatalf("\n%s\n期待\n%s", wsKeys(got), want)
	}
	o := got[wsOne(wsIP, wsLogin)]
	if o.Data["ip"] != wsIP || o.Data["subject"] != "ip" || o.Data["user"] != nil || !strings.Contains(o.Summary, "送り元") || strings.Contains(wrJSON(o), "user") {
		t.Fatalf("data: %s\n%s", wrJSON(o), o.Summary)
	}
	// 両方の単位: 利用者の finding は、利用者だけのときと同じ
	both, _ := runWriteSubjects(t, m, ipCheck(WriteSubjectUser, WriteSubjectIP), appAllowlist(t))
	onlyUser, _ := runWriteSubjects(t, m, writeRepeatCheck(), appAllowlist(t))
	if len(both) != 3 || wrJSON(both[wrOne("user:300", wrPay)]) != wrJSON(onlyUser[wrOne("user:300", wrPay)]) || both[wrOne("user:300", wrPay)].Summary != onlyUser[wrOne("user:300", wrPay)].Summary {
		t.Fatalf("\n%s", wsKeys(both))
	}
}

// 平常帯は単位ごとに別に持つ (混ぜると、どちらかの線が甘くなる)。
func TestWriteSubjectsSeparateBaselines(t *testing.T) {
	c := ipCheck(WriteSubjectUser, WriteSubjectIP)
	// 利用者はふだんから多い口 (240)。送り元ではふだん少ない (30)。同じ 240 件でも、鳴るのは送り元だけ
	m := metricSeed{newStore(t), t}
	m.wrHistory(wsLogin, 240)
	m.wsHistory(wsLogin, 30)
	m.wrHour("user:300", wsLogin, 240, 1)
	m.wsHour(wsIP, wsLogin, 240, 1)
	got, _ := runWriteSubjects(t, m, c, nil)
	if want := wsOne(wsIP, wsLogin) + "=medium"; wsKeys(got) != want {
		t.Fatalf("\n%s\n期待\n%s", wsKeys(got), want)
	}
	if b := wrBandOf(got[wsOne(wsIP, wsLogin)]); !strings.Contains(b, `"max":30`) {
		t.Fatalf("送り元の平常帯に、利用者の値が混ざった: %s", b)
	}
	// 逆: 送り元ではふだんから多く、利用者ではふだん少ない
	m = metricSeed{newStore(t), t}
	m.wrHistory(wsLogin, 30)
	m.wsHistory(wsLogin, 240)
	m.wrHour("user:300", wsLogin, 240, 1)
	m.wsHour(wsIP, wsLogin, 240, 1)
	got, _ = runWriteSubjects(t, m, c, nil)
	if want := wrOne("user:300", wsLogin) + "=medium"; wsKeys(got) != want {
		t.Fatalf("\n%s\n期待\n%s", wsKeys(got), want)
	}
}

// 人の多い送信元 (shared_sources) は、下限を high_count に上げ、medium より上げない (dest_fanout と同じ扱い)。
func TestWriteSubjectsShared(t *testing.T) {
	al, err := allowlist.Parse([]byte("shared_sources:\n  - cidr: 198.51.100.60/32\n    note: 会場\n  - cidr: 2001:db8:1::/48\n    note: 学校\n"))
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		ip   string
		n    float64
		want Severity
	}{"下限 (high_count) に届かない": {wsIP, 299, ""}, "下限を超えても medium": {wsIP, 900, Medium}, "/64 を丸ごと含む項目": {wsNet6, 900, Medium}, "ふつうの送り元は high": {"198.51.100.61", 900, High}} {
		m := metricSeed{newStore(t), t}
		m.wsHistory(wsLogin, 30)
		m.wsHour(tc.ip, wsLogin, tc.n, 1)
		got, _ := runWriteSubjects(t, m, ipCheck(WriteSubjectIP), al)
		o, ok := got[wsOne(tc.ip, wsLogin)]
		if ok != (tc.want != "") || o.Severity != tc.want {
			t.Errorf("%s: %v %s", name, ok, o.Severity)
		}
		if shared := tc.want == Medium; ok && (o.Data["shared"] == true) != shared {
			t.Errorf("%s: shared の印: %s", name, wrJSON(o))
		}
	}
}

// many_subjects: 同じ口を、多くの送り元がそれぞれくり返した。
func TestWriteSubjectsMany(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.wsHistory(wsLogin, 30)
	for i := 0; i < 4; i++ {
		m.wsHour(fmt.Sprintf("198.51.100.%d", 70+i), wsLogin, 25, 1)
		m.wsHour(fmt.Sprintf("198.51.100.%d", 70+i), wsWebhook, 25, 1) // 外した口
	}
	got, _ := runWriteSubjects(t, m, ipCheck(WriteSubjectIP), nil)
	o, ok := got[wsMany(wsLogin)]
	if !ok || len(got) != 1 || o.Severity != High || o.Data["subject"] != "ip" {
		t.Fatalf("\n%s", wsKeys(got))
	}
	b, _ := json.Marshal(o.Data["by_hour"])
	if !strings.Contains(string(b), `"ips":["198.51.100.70","198.51.100.71","198.51.100.72","198.51.100.73"]`) || strings.Contains(string(b), "users") {
		t.Fatalf("by_hour: %s", b)
	}
}

// long_activity の送り元の単位。
func laIP(m metricSeed, ip string, start time.Time, n int, writes float64) {
	for i := 0; i < n; i++ {
		h := start.Add(time.Duration(i) * time.Hour)
		m.putIP(h.Format(record.DateLayout), cwlogs.MetricLongActivityIPHour, ip+"|"+h.Format("15"), writes)
	}
}

// 送り元の単位でも、多い口を出す (IPv6 の /64 は : と / を含むので、後ろから切る)。
func TestLongActivityIPTopEndpoints(t *testing.T) {
	m := metricSeed{newStore(t), t}
	const ip = "2001:db8:1:2::/64"
	start := laHour(21, 0)
	laIPRead(m, laHour(20, 0), laHour(21, 9))
	laIP(m, ip, start, 7, 40)
	m.putIP("2026-10-21", cwlogs.MetricLongActivityIPTop, ip+"|03|POST /login", 33)
	obs, _, err := LongActivity{Config: longActivityCheck().Config, Subjects: []string{WriteSubjectIP}}.EvaluateWithNotes(context.Background(), m.st, appWindow, appAllowlist(t))
	if err != nil || len(obs) != 1 || !strings.Contains(obs[0].Summary, "多い口: POST /login 33 回") {
		t.Fatalf("%v %+v", err, obs)
	}
}

func laIPRead(m metricSeed, from, to time.Time) {
	for h := from; h.Before(to); h = h.Add(time.Hour) {
		m.putIP(h.Format(record.DateLayout), cwlogs.MetricLongActivityIPHoursRead, h.Format("15"), 0)
	}
}

func runLongSubjects(t *testing.T, m metricSeed, c LongActivity, al *allowlist.List) (map[string]Observation, string) {
	t.Helper()
	obs, notes, err := c.EvaluateWithNotes(context.Background(), m.st, appWindow, al)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Observation{}
	for _, o := range obs {
		if _, dup := got[o.Key]; dup || o.Check != longActivityName || o.Severity != High {
			t.Fatalf("同じ Key が 2 つ・別のチェック・high でない: %s", o.Key)
		}
		got[o.Key] = o
	}
	return got, strings.Join(notes, "\n")
}

func TestLongActivityIP(t *testing.T) {
	seed := func() metricSeed {
		m := laSeed(t)
		laIPRead(m, laHour(10, 0), laHour(21, 9))
		m.laActive("user:300", laHour(21, 1), 6, 20)
		laIP(m, wsIP, laHour(20, 22), 7, 30)           // 日をまたぐ 7 時間
		laIP(m, wsNet6, laHour(21, 0), 6, 20)          // /64 の 6 時間
		laIP(m, "198.51.100.61", laHour(21, 0), 5, 99) // 5 時間は出ない
		laIP(m, "203.0.113.5", laHour(21, 0), 8, 99)   // allowlist の source_ips
		laIP(m, "198.51.100.7|x", laHour(21, 0), 8, 99)
		return m
	}
	ipKey := func(ip string, start time.Time) string { return "web|ip:" + ip + "|" + start.Format("2006-01-02T15") }
	c := longActivityCheck()
	// 単位を書かなければ利用者だけ
	onlyUser, userNotes := runLongSubjects(t, seed(), c, appAllowlist(t))
	if wsKeys(onlyUser) != laKey("user:300", laHour(21, 1))+"=high" || len(c.UserIPNeeds(appWindow)) != 0 {
		t.Fatalf("\n%s", wsKeys(onlyUser))
	}
	c.Subjects = []string{WriteSubjectUser, WriteSubjectIP}
	got, notes := runLongSubjects(t, seed(), c, appAllowlist(t))
	want := strings.Join(sortedStrings([]string{laKey("user:300", laHour(21, 1)) + "=high", ipKey(wsIP, laHour(20, 22)) + "=high", ipKey(wsNet6, laHour(21, 0)) + "=high"}), "\n")
	if wsKeys(got) != want || notes != userNotes || len(c.UserIPNeeds(appWindow)) != 1 {
		t.Fatalf("\n%s\n期待\n%s\n%s", wsKeys(got), want, notes)
	}
	u, o := got[laKey("user:300", laHour(21, 1))], got[ipKey(wsIP, laHour(20, 22))]
	if wrJSON(u) != wrJSON(onlyUser[laKey("user:300", laHour(21, 1))]) || u.Summary != onlyUser[laKey("user:300", laHour(21, 1))].Summary {
		t.Fatalf("利用者の finding が変わった: %s", wrJSON(u))
	}
	if o.Data["ip"] != wsIP || o.Data["subject"] != "ip" || o.Data["user"] != nil || o.Data["hours"] != 7 || !strings.Contains(o.Summary, "送り元") {
		t.Fatalf("data: %s\n%s", wrJSON(o), o.Summary)
	}
	// 続きが伸びても Key は同じ
	m := seed()
	laIP(m, wsIP, laHour(21, 5), 3, 30)
	if got, _ := runLongSubjects(t, m, c, appAllowlist(t)); got[ipKey(wsIP, laHour(20, 22))].Data["hours"] != 10 {
		t.Fatalf("伸びた連続の Key が変わった:\n%s", wsKeys(got))
	}
	// 人の多い送信元は知らせず、数を注記する
	al, err := allowlist.Parse([]byte("shared_sources:\n  - cidr: 198.51.100.60/32\n    note: 会場\n"))
	if err != nil {
		t.Fatal(err)
	}
	got, notes = runLongSubjects(t, seed(), c, al)
	if _, ok := got[ipKey(wsIP, laHour(20, 22))]; ok || !strings.Contains(notes, "送り元の単位: web は、人の多い送信元 (shared_sources) の 6 時間以上の連続が 1 個ある") {
		t.Fatalf("\n%s\n%s", wsKeys(got), notes)
	}
	// 始まりは 7 日前までさかのぼる。それより長い連続は切る
	m = seed()
	laIP(m, "198.51.100.90", laHour(10, 0), 11*24+5, 30)
	got, _ = runLongSubjects(t, m, c, appAllowlist(t))
	o, ok := got[ipKey("198.51.100.90", laHour(12, 0))]
	if !ok || o.Data["start_truncated"] != true {
		t.Fatalf("さかのぼる上限で切っていない:\n%s", wsKeys(got))
	}
}

// 日の値はストアの値 (ADR 0041)。どんな key と値からも: 送り元の finding の Key は ip: の付いた正規の形で、data に利用者の番号が出ない。
func FuzzWriteSubjectsEvaluate(f *testing.F) {
	f.Add(wsIP, "06", wsLogin, 500.0, 1.0)
	f.Add(wsNet6, "23", "PUT /a/:id", 1e300, -1.0)
	f.Add("198.51.100.7|x", "24", "GET /", 0.0, 0.0)
	f.Add("user:300", "06", wsLogin, 500.0, 1.0)
	f.Fuzz(func(t *testing.T, ip, hh, ep string, n, paths float64) {
		m := metricSeed{newStore(t), t}
		m.wsHistory(wsLogin, 30)
		m.putIP(wrDay, cwlogs.MetricWriteRepeatIPHour, ip+"|"+hh+"|"+cwlogs.WriteRepeatN+"|"+ep, n)
		m.putIP(wrDay, cwlogs.MetricWriteRepeatIPHour, ip+"|"+hh+"|"+cwlogs.WriteRepeatPaths+"|"+ep, paths)
		m.putIP(wrDay, cwlogs.MetricWriteRepeatIPHoursRead, "06", 0)
		m.putIP(wrDay, cwlogs.MetricLongActivityIPHour, ip+"|"+hh, n)
		wc, lc := ipCheck(WriteSubjectIP), longActivityCheck()
		lc.Subjects = []string{WriteSubjectIP}
		lc.Config.MinHours = 2
		obs, _, err := wc.EvaluateWithNotes(context.Background(), m.st, appWindow, nil)
		if err != nil {
			t.Fatal(err)
		}
		lobs, _, err := lc.EvaluateWithNotes(context.Background(), m.st, appWindow, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range append(obs, lobs...) {
			p := strings.Split(o.Key, "|")
			subj := ""
			for _, s := range p {
				if rest, ok := strings.CutPrefix(s, "ip:"); ok {
					subj = rest
				}
			}
			if !cwlogs.ValidWriteIPSubject(subj) || o.Data["user"] != nil || o.Data["subject"] != "ip" {
				t.Fatalf("Key %q data %v", o.Key, o.Data)
			}
			if _, err := json.Marshal(o.Data); err != nil {
				t.Fatalf("data を JSON にできない: %v", err)
			}
		}
	})
}

// 設定から読む単位 (Rules を渡さない。engine が組む形): 行の subjects がその口の単位を決め、行に無い口は検査の subjects。
// 単位を選んでいない口は、その単位の日の値があっても知らせない。除外した口は、どの単位でも知らせない。
func TestWriteSubjectsFromConfig(t *testing.T) {
	c := writeRepeatCheck()
	c.Config.Subjects = []string{WriteSubjectUser}
	c.Config.Overrides = []config.WriteRepeatOverride{
		{Path: "/webhooks/pay", Methods: []string{"POST"}, Exclude: true},
		{Path: "/login", Methods: []string{"POST"}, Subjects: []string{WriteSubjectIP}},
	}
	m := metricSeed{newStore(t), t}
	m.wsHistory(wsLogin, 30)
	m.wrHistory(wrPay, 30)
	m.wsHour(wsIP, wsLogin, 300, 1)              // 行が ip を選んだ口 → 送り元で見る
	m.wrHour("user:301", wsLogin, 300, 1)        // 同じ口の利用者の値は見ない (行は ip だけ)
	m.wrHour("user:300", wrPay, 120, 1)          // 行に無い口は、検査の単位 (user)
	m.wsHour("198.51.100.61", wrPay, 900, 1)     // 検査の単位に ip は無い
	m.wsHour("198.51.100.62", wsWebhook, 900, 1) // 除外した口
	m.wrHour("user:302", wsWebhook, 900, 1)      // 除外した口 (利用者も)
	got, _ := runWriteSubjects(t, m, c, nil)
	if want := wsOne(wsIP, wsLogin) + "=high\n" + wrOne("user:300", wrPay) + "=medium"; wsKeys(got) != want {
		t.Fatalf("\n%s\n期待\n%s", wsKeys(got), want)
	}
	// 設定に単位を書かなければ、利用者だけ
	c.Config.Subjects, c.Config.Overrides = nil, nil
	got, _ = runWriteSubjects(t, m, c, nil)
	for k := range got {
		if strings.Contains(k, "|ip") {
			t.Fatalf("単位を書いていないのに、送り元の finding が出た: %s", k)
		}
	}
}
