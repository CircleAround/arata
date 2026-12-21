package checks

import (
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/ipranges"
	"github.com/CircleAround/arata/internal/store"
)

// 再設定の流れの形と、再設定の後の書き込み (ADR 0107 の 3 節・4 節・8 節)。値はすべて架空 (範囲は strengthTable)。

func flowConfig() config.ResetFlow {
	return config.ResetFlow{Sources: []string{"app"},
		Request: []config.Endpoint{{Method: "POST", Path: "/password/reset"}},
		Link:    []config.Endpoint{{Method: "GET", Path: "/password/reset/edit"}},
		Update:  []config.Endpoint{{Method: "PUT", Path: "/password/reset"}},
		Window:  "15m", MaxUpdateAttempts: 5}
}

func afterConfig() config.AfterReset {
	return config.AfterReset{Outbound: []config.Endpoint{{Method: "POST", Path: "/messages"}}, EmailChange: []config.Endpoint{{Method: "PATCH", Path: "/account/email"}}}
}

// putStep は C の日の値 (段, 送り元, 分) を置く。
func putStep(m metricSeed, step, ip string, at time.Time, n float64) {
	m.put(at.UTC().Format("2006-01-02"), "app", cwlogs.MetricResetFlowSteps, step+"|"+ip+"|"+strconv.FormatInt(at.Truncate(time.Minute).Unix(), 10), n)
}

func putAfter(m metricSeed, date, user string, kv map[string]float64) {
	for k, v := range kv {
		m.put(date, "app", cwlogs.MetricSignalAfter, user+"|"+k, v)
	}
}

// putAfterGroup は再設定の後のアカウントの変更の、まとまりごとの数を置く (ADR 0115)。
func putAfterGroup(m metricSeed, date, user, kind, group string, n float64) {
	m.put(date, "app", cwlogs.MetricSignalAfterGroup, user+"|"+kind+"|"+group, n)
}

func flowCheck(t *testing.T, st *store.Dir, d string) UserInactiveAccess {
	c := strengthCheck(t, st, d)
	c.Config.Flow, c.Config.AfterReset = flowConfig(), afterConfig()
	return c
}

// 受け入れの条件 (ADR 0107 の 8 節) の、流れと書き込みの部分。
func TestResetFlowAcceptance(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d := "2026-10-21"
	at := func(h, mi, s int) time.Time { return time.Date(2026, 10, 21, h, mi, s, 0, time.UTC) }
	m.put("2026-10-20", "app", cwlogs.MetricResetFlowHours, "", 24)
	m.put(d, "app", cwlogs.MetricResetFlowHours, "", 24)

	// 乗っ取りの形: API の経路で申し込み 5 回・更新 13 回・リンク 0 回 (匿名のネットワークの出口)。退会済み。後で検索の POST 11 回
	putInactive(m, d, "app", "user:42", "withdrawn", "198.51.100.66", 30, 28, at(3, 10, 0))
	putCand(m, d, "user:42", "R", at(3, 0, 0), "", "reset", "198.51.100.66", "use", "198.51.100.66")
	putStep(m, "request", "198.51.100.66", at(2, 50, 0), 5)
	putStep(m, "update", "198.51.100.66", at(2, 55, 0), 12)
	putStep(m, "update", "198.51.100.66", at(3, 0, 0), 1)
	putAfter(m, d, "user:42", map[string]float64{"writes": 11, "outbound": 0, "email_change": 0})

	// 誤報の形: 申し込み → 12 秒後にリンク → 更新の失敗 2 回 → 成功。中継の出口 (一覧に sign_in_failure、クラウドにも当たる)
	if err := st.ReplaceIPListDay(t.Context(), "app", "2026-10-20", []store.IPListRow{{Date: "2026-10-20", Source: "app", Reason: "sign_in_failure", IP: "172.16.0.9", Count: 40}}, ""); err != nil {
		t.Fatal(err)
	}
	putCand(m, d, "user:43", "R", at(4, 1, 0), "", "reset", "172.16.0.9", "use", "172.16.0.9")
	putStep(m, "request", "172.16.0.9", at(3, 59, 48), 1)
	putStep(m, "link", "172.16.0.9", at(4, 0, 0), 1)
	putStep(m, "update", "172.16.0.9", at(4, 0, 30), 2)
	putStep(m, "update", "172.16.0.9", at(4, 1, 0), 1)
	// 同じ形で、一覧の理由が waf_block の中継の出口 (中継なので弱い X)。リンクは同じ事業者の別の出口から
	putCand(m, d, "user:44", "R", at(5, 1, 0), "", "reset", "10.9.0.2", "use", "10.9.0.2")
	putStep(m, "request", "10.9.0.2", at(4, 58, 0), 1)
	putStep(m, "link", "10.200.3.4", at(5, 0, 0), 1)
	putStep(m, "update", "10.9.0.2", at(5, 1, 0), 1)

	c := flowCheck(t, st, d)
	got := evaluate(t, c, st, strengthAllowlist(t))
	o := got["user:42|"+d]
	if o.Severity != Critical || o.Data["r_severity"] != "high" || marksOf(o) != "inactive_state=strong,no_link=strong,update_repeat=strong,x=strong" || o.Data["owner_shape"] != "no" {
		t.Fatalf("乗っ取りの形: %v %v %s %v\n%s", o.Severity, o.Data["r_severity"], marksOf(o), o.Data["owner_shape"], o.Summary)
	}
	a, _ := o.Data["after_reset"].(map[string]any)
	if a == nil || a["writes"] != 11.0 || a["approx"] != true || a["kinds"].(map[string]float64)["outbound"] != 0 || len(a["kinds"].(map[string]float64)) != 2 {
		t.Fatalf("after_reset: %#v", o.Data["after_reset"])
	}
	if f, _ := o.Data["flow"].(map[string]any); f["request"] != 5.0 || f["link"] != 0.0 || f["update"] != 13.0 || f["group"] != "198.51.100.0/24" {
		t.Fatalf("flow: %#v", o.Data["flow"])
	}
	for _, s := range []string{"再設定の後の書き込み 11 件 (他人に届く書き込み・アカウントの変更は 0)", "メールのリンクを開かない再設定"} {
		if !strings.Contains(o.Summary, s) {
			t.Errorf("summary に %q が無い: %s", s, o.Summary)
		}
	}
	if _, ok := got["user:43|"+d]; ok {
		t.Fatalf("誤報の形 (flow あり): 本人の形で弱い X が消え、R だけで報告しない: %v %s", got["user:43|"+d].Severity, marksOf(got["user:43|"+d]))
	}
	if _, ok := got["user:44|"+d]; ok {
		t.Fatalf("waf_block の中継の出口 (flow あり): 本人の形で報告しない: %s", marksOf(got["user:44|"+d]))
	}
	// flow を書いていない設定: 弱い X が 1 つで medium、本人の形は分からない
	c.Config.Flow = config.ResetFlow{}
	got = evaluate(t, c, st, strengthAllowlist(t))
	if o := got["user:43|"+d]; o.Severity != Medium || marksOf(o) != "x=weak" || o.Data["owner_shape"] != "unknown" || o.Data["flow"] != nil {
		t.Fatalf("誤報の形 (flow なし): %v %s %v", o.Severity, marksOf(o), o.Data["owner_shape"])
	}
	if o := got["user:42|"+d]; o.Data["r_severity"] != "high" || marksOf(o) != "inactive_state=strong,x=strong" {
		t.Fatalf("乗っ取りの形 (flow なし): %v %s", o.Data["r_severity"], marksOf(o))
	}
}

// 強い形・弱い印・分からない場合 (ADR 0107 の 3 節・5 節・8 節の「ほかに」)。
func TestResetFlowMarks(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d := "2026-10-21"
	at := func(h, mi int) time.Time { return time.Date(2026, 10, 21, h, mi, 0, 0, time.UTC) }
	m.put("2026-10-20", "app", cwlogs.MetricResetFlowHours, "", 24)
	m.put(d, "app", cwlogs.MetricResetFlowHours, "", 20) // 20:00 からは読んでいない
	owner := func(ip string, h int) {
		putStep(m, "request", ip, at(h, 0), 1)
		putStep(m, "link", ip, at(h, 2), 1)
		putStep(m, "update", ip, at(h, 3), 1)
	}
	type tc struct {
		user, ip     string
		h            int
		setup        func()
		sev          Severity
		marks, owner string
	}
	cases := []tc{
		// 本人の形なら、再設定の後の危ない書き込みは弱い印 (ADR 0115。0107 では強いまま本人の形を no にしていた)
		{"user:1", "192.0.2.221", 1, func() {
			owner("192.0.2.221", 1)
			putAfter(m, d, "user:1", map[string]float64{"writes": 3, "outbound": 2})
		}, Medium, "sensitive_after=weak", "yes"},
		// まとまりごとの日の値が無い (古いストア): 利用の送り元が再設定と同じまとまりなので弱い
		{"user:2", "192.0.2.222", 2, func() {
			owner("192.0.2.222", 2)
			putAfter(m, d, "user:2", map[string]float64{"writes": 1, "email_change": 1})
		}, Medium, "sensitive_after=weak", "yes"},
		// 申し込みが別の送り元 (リンクはある) と弱い X: 弱い印 2 つで high
		{"user:3", "192.0.2.151", 3, func() {
			putStep(m, "link", "192.0.2.151", at(3, 2), 1)
			putStep(m, "update", "192.0.2.151", at(3, 3), 1)
		}, High, "request_elsewhere=weak,x=weak", "no"},
		// 申し込みが別の送り元だけ: medium
		{"user:4", "192.0.2.223", 4, func() {
			putStep(m, "link", "192.0.2.223", at(4, 2), 1)
			putStep(m, "update", "192.0.2.223", at(4, 3), 1)
		}, Medium, "request_elsewhere=weak", "no"},
		// 本人の形で、強い X (攻撃の一覧の理由) は弱い X に下がる
		{"user:5", "192.0.2.150", 5, func() { owner("192.0.2.150", 5) }, Medium, "x=weak", "yes"},
		// 本人の形でも、休眠 (D) は下げない。弱い X は消える
		{"user:6", "192.0.2.151", 6, func() { owner("192.0.2.151", 6) }, Medium, "dormant=weak", "yes"},
		// 窓 (15m) の外の段は数えない: リンクが無い
		{"user:7", "192.0.2.224", 7, func() { owner("192.0.2.224", 6) }, High, "no_link=strong", "no"},
		// 同じ /24 の別の IP の段は数える
		{"user:8", "192.0.2.225", 8, func() { owner("192.0.2.226", 8) }, "", "", "yes"},
		// 中継の出口の本人の再設定。同じ事業者の別の出口から、同じ窓に他人の更新が 6 回あっても update_repeat にせず、本人の形 (レビューの指摘)
		{"user:11", "10.50.0.1", 11, func() { owner("10.50.0.1", 11); putStep(m, "update", "10.60.0.2", at(11, 1), 6) }, "", "", "yes"},
		// 同じで、出口が sign_in_failure の一覧に載っている (弱い X): 本人の形で X が消え、報告しない
		{"user:12", "10.9.0.1", 12, func() { owner("10.9.0.1", 12); putStep(m, "update", "10.70.0.3", at(12, 2), 6) }, "", "", "yes"},
		// shared_sources の送り元 (waf_block の一覧で弱い X): 同じ /24 の他人の更新 6 回でも update_repeat にしない
		{"user:13", "192.0.2.160", 13, func() { owner("192.0.2.160", 13); putStep(m, "update", "192.0.2.161", at(13, 1), 6) }, "", "", "yes"},
		// 中継でない送り元なら、同じ数の更新は update_repeat (強い)
		{"user:14", "192.0.2.228", 14, func() { owner("192.0.2.228", 14); putStep(m, "update", "192.0.2.229", at(14, 1), 6) }, High, "update_repeat=strong", "no"},
		// 更新の繰り返し
		{"user:9", "192.0.2.227", 9, func() { owner("192.0.2.227", 9); putStep(m, "update", "192.0.2.227", at(9, 1), 4) }, High, "update_repeat=strong", "no"},
	}
	for _, c := range cases {
		combo, prev := "R", ""
		if c.user == "user:6" {
			combo, prev = "R+D", "2026-05-01"
		}
		putCand(m, d, c.user, combo, at(c.h, 3), prev, "reset", c.ip, "use", c.ip)
		c.setup()
	}
	// 読んでいない日 (10-22 には C の日の値が無い) の再設定は分からない。弱い X は下げない
	d2 := "2026-10-22"
	putCand(m, d2, "user:10", "R", time.Date(2026, 10, 22, 1, 3, 0, 0, time.UTC), "", "reset", "192.0.2.151", "use", "192.0.2.151")
	ck := flowCheck(t, st, d)
	if err := st.ReplaceIPListDay(t.Context(), "app", d2, []store.IPListRow{{Date: d2, Source: "app", Reason: "sign_in_failure", IP: "192.0.2.151", Count: 40}}, ""); err != nil {
		t.Fatal(err)
	}
	obs, notes, err := ck.EvaluateWithNotes(t.Context(), st, flowWindow, strengthAllowlist(t))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Observation{}
	for _, o := range obs {
		got[o.Key] = o
	}
	for _, c := range cases {
		o, ok := got[c.user+"|"+d]
		if c.sev == "" {
			if ok {
				t.Errorf("%s: want no finding, got %v %s", c.user, o.Severity, marksOf(o))
			}
			continue
		}
		if !ok || o.Severity != c.sev || marksOf(o) != c.marks || o.Data["owner_shape"] != c.owner {
			t.Errorf("%s: %v %s %v, want %v %s %s\n%s", c.user, o.Severity, marksOf(o), o.Data["owner_shape"], c.sev, c.marks, c.owner, o.Summary)
		}
	}
	if o := got["user:10|"+d2]; o.Severity != Medium || marksOf(o) != "x=weak" || o.Data["owner_shape"] != "unknown" {
		t.Errorf("読んでいない日: %v %s %v", o.Severity, marksOf(o), o.Data["owner_shape"])
	}
	if !containsNote(notes, "再設定 (R) の流れの形") || !containsNote(notes, "流れを見ていない 1 人") || !containsNote(notes, "本人の形 8 人") {
		t.Errorf("notes: %v", notes)
	}
}

// flowWindow は 10-21 と 10-22 の 2 日。
var flowWindow = collect.Window{From: time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC), To: time.Date(2026, 10, 23, 0, 0, 0, 0, time.UTC)}

func containsNote(notes []string, s string) bool {
	for _, n := range notes {
		if strings.Contains(n, s) {
			return true
		}
	}
	return false
}

// Fingerprint は印の名前と強さで決まり、件数 (書き込み・更新の数) では変わらない (ADR 0107 の 6 節)。
func TestResetFlowFingerprint(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d := "2026-10-21"
	at := time.Date(2026, 10, 21, 3, 3, 0, 0, time.UTC)
	m.put(d, "app", cwlogs.MetricResetFlowHours, "", 24)
	putCand(m, d, "user:1", "R", at, "", "reset", "192.0.2.221", "use", "192.0.2.221")
	putStep(m, "update", "192.0.2.221", at, 6)
	putAfter(m, d, "user:1", map[string]float64{"writes": 3, "outbound": 0, "email_change": 0})
	c := flowCheck(t, st, d)
	fp := evaluate(t, c, st, strengthAllowlist(t))["user:1|"+d].Fingerprint
	putStep(m, "update", "192.0.2.221", at, 9)
	putAfter(m, d, "user:1", map[string]float64{"writes": 30})
	if o := evaluate(t, c, st, strengthAllowlist(t))["user:1|"+d]; o.Fingerprint != fp {
		t.Fatalf("件数で Fingerprint が変わった")
	}
	putAfter(m, d, "user:1", map[string]float64{"outbound": 1})
	if o := evaluate(t, c, st, strengthAllowlist(t))["user:1|"+d]; o.Fingerprint == fp || marksOf(o) != "no_link=strong,sensitive_after=strong,update_repeat=strong" {
		t.Fatalf("印が増えたのに Fingerprint が同じ: %s", marksOf(o))
	}
}

// reset_flow_steps の key はストアの値でもログ由来 (ADR 0041)。読む規則を確かめる。
func FuzzParseFlowKey(f *testing.F) {
	f.Add("link|203.0.113.7|1792544460", 1.0)
	f.Add("update|fe80::1%eth0|1792544460", 2.0)
	f.Add("request|::ffff:192.0.2.1|1792544461", 1e308)
	f.Add("other|192.0.2.1|60|x", -1.0)
	f.Fuzz(func(t *testing.T, key string, v float64) {
		h, ok := parseFlowKey(key, v)
		if !ok {
			return
		}
		// 規則: 段は決まった名前だけ、数は 1 以上の有限、送り元はゾーンなし・IPv4 に写した形なし、時刻は分で正
		if !slices.Contains(config.FlowSteps, h.step) || !(h.n >= 1) || math.IsInf(h.n, 0) {
			t.Fatalf("%+v", h)
		}
		if !h.ip.IsValid() || h.ip.Zone() != "" || h.ip.Is4In6() || h.t.Unix() <= 0 || h.t.Unix()%60 != 0 {
			t.Fatalf("%+v", h)
		}
		// 規則: まとまりは /24・/64 か中継の事業者の名前 (送り元の任意の文字列にならない)
		if g := flowGroup(h.ip, nil); !strings.Contains(g, "/") {
			t.Fatalf("group %q", g)
		}
	})
}

// 本人の形の再設定の後の危ない書き込み (ADR 0115)。本人の形 (sensitive_after を除いて決める) なら sensitive_after は弱い印。
// ただし、アカウントの変更 (email_change・password_change・link_change) が再設定と別のまとまりから来ていれば強いまま。
// まとまりごとの日の値が無ければ、利用の送り元がすべて再設定と同じまとまりのときだけ弱い。本人の形でない・分からないなら強いまま。
func TestResetFlowSensitiveAfterOwner(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d := "2026-10-21"
	at := func(h, mi int) time.Time { return time.Date(2026, 10, 21, h, mi, 0, 0, time.UTC) }
	m.put("2026-10-20", "app", cwlogs.MetricResetFlowHours, "", 24)
	m.put(d, "app", cwlogs.MetricResetFlowHours, "", 24)
	owner := func(ip string, h int) {
		putStep(m, "request", ip, at(h, 0), 1)
		putStep(m, "link", ip, at(h, 2), 1)
		putStep(m, "update", ip, at(h, 3), 1)
	}
	type tc struct {
		user, ip, useIP string
		h               int
		setup           func(user string)
		sev             Severity
		marks, owner    string
	}
	cases := []tc{
		// 本人の形 + 他人に届く書き込みだけ: medium
		{"user:21", "192.0.2.231", "192.0.2.231", 1, func(u string) {
			putAfter(m, d, u, map[string]float64{"writes": 2, "outbound": 2, "email_change": 0})
		}, Medium, "sensitive_after=weak", "yes"},
		// 本人の形 + 同じまとまりからのメールの変更: medium
		{"user:22", "192.0.2.232", "192.0.2.250", 2, func(u string) {
			putAfter(m, d, u, map[string]float64{"writes": 1, "outbound": 0, "email_change": 1})
			putAfterGroup(m, d, u, "email_change", "192.0.2.0/24", 1)
		}, Medium, "sensitive_after=weak", "yes"},
		// 本人の形 + 別のまとまりからのメールの変更: high
		{"user:23", "192.0.2.233", "192.0.2.233", 3, func(u string) {
			putAfter(m, d, u, map[string]float64{"writes": 2, "outbound": 0, "email_change": 2})
			putAfterGroup(m, d, u, "email_change", "192.0.2.0/24", 1)
			putAfterGroup(m, d, u, "email_change", "203.0.113.0/24", 1)
		}, High, "sensitive_after=strong", "yes"},
		// まとまりごとの数が種類の数に足りない (材料が欠けた): 安全側。利用の送り元が別のまとまりなので強い
		{"user:24", "192.0.2.234", "198.51.100.24", 4, func(u string) {
			putAfter(m, d, u, map[string]float64{"writes": 2, "outbound": 0, "email_change": 2})
			putAfterGroup(m, d, u, "email_change", "192.0.2.0/24", 1)
		}, High, "sensitive_after=strong", "yes"},
		// まとまりごとの日の値が無い (古いストア) + 利用の送り元が別のまとまり: 強いまま
		{"user:25", "192.0.2.235", "198.51.100.25", 5, func(u string) {
			putAfter(m, d, u, map[string]float64{"writes": 1, "outbound": 0, "email_change": 1})
		}, High, "sensitive_after=strong", "yes"},
		// 他人に届く書き込みだけなら、利用の送り元が別のまとまりでも弱い (まとまりで見るのはアカウントの変更だけ)
		{"user:26", "192.0.2.236", "198.51.100.26", 6, func(u string) {
			putAfter(m, d, u, map[string]float64{"writes": 1, "outbound": 1, "email_change": 0})
		}, Medium, "sensitive_after=weak", "yes"},
		// 中継の出口の再設定: 同じ事業者のまとまりからのメールの変更は同じまとまり
		{"user:27", "10.50.0.27", "10.50.0.27", 7, func(u string) {
			putAfter(m, d, u, map[string]float64{"writes": 1, "outbound": 0, "email_change": 1})
			putAfterGroup(m, d, u, "email_change", "relay:icloud_relay", 1)
		}, Medium, "sensitive_after=weak", "yes"},
		// 形の合わないまとまりの key (ログ由来の値) は材料にしない: 足りないので安全側。利用の送り元が同じまとまりなので弱い
		{"user:28", "192.0.2.238", "192.0.2.238", 8, func(u string) {
			putAfter(m, d, u, map[string]float64{"writes": 1, "outbound": 0, "email_change": 1})
			putAfterGroup(m, d, u, "email_change", "192.0.2.28/32", 1)
		}, Medium, "sensitive_after=weak", "yes"},
		// 本人の形でない (申し込みが別の送り元) + 危ない書き込み: high (強いまま)
		{"user:29", "192.0.2.239", "192.0.2.239", 9, func(u string) {
			putStep(m, "link", "192.0.2.239", at(9, 2), 1)
			putStep(m, "update", "192.0.2.239", at(9, 3), 1)
			putAfter(m, d, u, map[string]float64{"writes": 1, "outbound": 1, "email_change": 0})
		}, High, "request_elsewhere=weak,sensitive_after=strong", "no"},
		// no_link は今のまま high
		{"user:30", "192.0.2.240", "192.0.2.240", 10, func(u string) {
			putStep(m, "request", "192.0.2.240", at(10, 0), 1)
			putStep(m, "update", "192.0.2.240", at(10, 3), 1)
			putAfter(m, d, u, map[string]float64{"writes": 1, "outbound": 1, "email_change": 0})
		}, High, "no_link=strong,sensitive_after=strong", "no"},
		// update_repeat は今のまま high
		{"user:31", "192.0.2.241", "192.0.2.241", 11, func(u string) {
			owner("192.0.2.241", 11)
			putStep(m, "update", "192.0.2.241", at(11, 1), 4)
			putAfter(m, d, u, map[string]float64{"writes": 1, "outbound": 1, "email_change": 0})
		}, High, "sensitive_after=strong,update_repeat=strong", "no"},
	}
	for _, c := range cases {
		putCand(m, d, c.user, "R", at(c.h, 3), "", "reset", c.ip, "use", c.useIP)
		if c.user != "user:29" && c.user != "user:30" && c.user != "user:31" {
			owner(c.ip, c.h)
		}
		c.setup(c.user)
	}
	ck := flowCheck(t, st, d)
	got := evaluate(t, ck, st, strengthAllowlist(t))
	for _, c := range cases {
		o, ok := got[c.user+"|"+d]
		if !ok || o.Severity != c.sev || marksOf(o) != c.marks || o.Data["owner_shape"] != c.owner || o.Data["r_severity"] != string(c.sev) {
			t.Errorf("%s: %v %s %v (r_severity %v), want %v %s %s\n%s", c.user, o.Severity, marksOf(o), o.Data["owner_shape"], o.Data["r_severity"], c.sev, c.marks, c.owner, o.Summary)
		}
	}
	// flow を書いていない (本人の形が分からない): 今のまま強い
	ck.Config.Flow = config.ResetFlow{}
	got = evaluate(t, ck, st, strengthAllowlist(t))
	if o := got["user:21|"+d]; o.Severity != High || marksOf(o) != "sensitive_after=strong" || o.Data["owner_shape"] != "unknown" {
		t.Errorf("flow なし: %v %s %v", o.Severity, marksOf(o), o.Data["owner_shape"])
	}
}

// inactive_signal_after_group の key (ログ由来の日の値) の読み方 (ADR 0115・0041)。
func FuzzParseAfterGroupKey(f *testing.F) {
	f.Add("user:1|email_change|192.0.2.0/24", 1.0)
	f.Add("user:1|email_change|relay:icloud_relay", 2.5)
	f.Add("user:1|outbound|192.0.2.0/24", 1.0)
	f.Add("user:1|password_change|192.0.2.7/24", 1.0)
	f.Add("user:1|link_change|2001:db8::/64|x", 1e308)
	f.Add("|email_change|192.0.2.0/24", math.Inf(1))
	f.Add("user:1|account_update|198.51.100.0/24", 1.0)
	kinds := config.AccountChangeKinds
	f.Fuzz(func(t *testing.T, key string, v float64) {
		user, kind, group, n, ok := parseAfterGroupKey(key, v, kinds)
		if !ok {
			return
		}
		// 規則: 利用者は空でなく区切りを含まない、種類はアカウントの変更のどれか、まとまりは SourceGroup の返す形、数は 1 以上の有限の整数
		if user == "" || strings.Contains(user, "|") || !slices.Contains(kinds, kind) || !ipranges.ValidSourceGroup(group) {
			t.Fatalf("%q %q %q", user, kind, group)
		}
		if !(n >= 1) || math.IsInf(n, 0) || n != math.Floor(n) {
			t.Fatalf("n %v", n)
		}
		// 規則: 他人に届く書き込み (outbound) は、まとまりで見る種類に入らない
		if kind == "outbound" {
			t.Fatalf("outbound")
		}
	})
}

// flow.link_window (ADR 0113): 申し込みとリンクは link_window で遡り、update_repeat の更新の数は window のまま。
// 書かなければ window と同じ (今の動き)。値は架空。
func TestResetFlowLinkWindow(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d := "2026-10-21"
	at := func(h, mi int) time.Time { return time.Date(2026, 10, 21, h, mi, 0, 0, time.UTC) }
	m.put("2026-10-20", "app", cwlogs.MetricResetFlowHours, "", 24)
	m.put(d, "app", cwlogs.MetricResetFlowHours, "", 24)

	// リンクから 18 分後に更新した本人の再設定 (背景の誤報の形)
	putCand(m, d, "user:31", "R", at(3, 20), "", "reset", "192.0.2.241", "use", "192.0.2.241")
	putStep(m, "request", "192.0.2.241", at(3, 0), 1)
	putStep(m, "link", "192.0.2.241", at(3, 2), 1)
	putStep(m, "update", "192.0.2.241", at(3, 20), 1)
	// 窓の前の更新 4 回は、link_window の中でも update_repeat に数えない (更新は window で数える)
	putCand(m, d, "user:32", "R", at(5, 20), "", "reset", "192.0.2.242", "use", "192.0.2.242")
	putStep(m, "request", "192.0.2.242", at(5, 0), 1)
	putStep(m, "link", "192.0.2.242", at(5, 1), 1)
	putStep(m, "update", "192.0.2.242", at(5, 2), 4)
	putStep(m, "update", "192.0.2.242", at(5, 20), 1)
	// link_window (1h) より前のリンクは数えない
	putCand(m, d, "user:33", "R", at(7, 10), "", "reset", "192.0.2.243", "use", "192.0.2.243")
	putStep(m, "request", "192.0.2.243", at(6, 0), 1)
	putStep(m, "link", "192.0.2.243", at(6, 5), 1)
	putStep(m, "update", "192.0.2.243", at(7, 10), 1)
	// 日をまたぐ: 前の日のリンクから 40 分後の再設定
	putCand(m, d, "user:34", "R", at(0, 30), "", "reset", "192.0.2.244", "use", "192.0.2.244")
	putStep(m, "request", "192.0.2.244", time.Date(2026, 10, 20, 23, 48, 0, 0, time.UTC), 1)
	putStep(m, "link", "192.0.2.244", time.Date(2026, 10, 20, 23, 50, 0, 0, time.UTC), 1)
	putStep(m, "update", "192.0.2.244", at(0, 30), 1)

	c := flowCheck(t, st, d)
	// link_window を書かない: window (15m) で探すので、どれもリンクが見えず no_link
	got := evaluate(t, c, st, strengthAllowlist(t))
	for _, u := range []string{"user:31", "user:32", "user:33", "user:34"} {
		if o := got[u+"|"+d]; o.Severity != High || marksOf(o) != "no_link=strong" || o.Data["owner_shape"] != "no" {
			t.Errorf("link_window なし %s: %v %s %v", u, o.Severity, marksOf(o), o.Data["owner_shape"])
		}
	}
	if f, _ := got["user:31|"+d].Data["flow"].(map[string]any); f["window"] != "15m" || f["link_window"] != "15m" {
		t.Errorf("data の flow に、使った窓 (書かなければ window と同じ): %#v", f)
	}

	c.Config.Flow.LinkWindow = "1h"
	got = evaluate(t, c, st, strengthAllowlist(t))
	for _, u := range []string{"user:31", "user:32", "user:34"} {
		if o, ok := got[u+"|"+d]; ok {
			t.Errorf("link_window 1h %s: 本人の形で報告しない: %v %s %v %#v", u, o.Severity, marksOf(o), o.Data["owner_shape"], o.Data["flow"])
		}
	}
	if o := got["user:33|"+d]; o.Severity != High || marksOf(o) != "no_link=strong" {
		t.Errorf("link_window の外のリンク: %v %s", o.Severity, marksOf(o))
	}
	if f, _ := got["user:33|"+d].Data["flow"].(map[string]any); f["window"] != "15m" || f["link_window"] != "1h" || f["request"] != 0.0 || f["update"] != 1.0 {
		t.Errorf("data の flow: %#v", f)
	}
}

// evalFlow の窓の規則 (ADR 0113)。hits はストアの値 (ログ由来) から作る。
// 規則: 更新の数は link_window によらない。申し込み・リンクの数は link_window を広げても減らない。
// link_window が window と同じなら、今の数え方 (どれも window) と同じ。
func FuzzEvalFlowLinkWindow(f *testing.F) {
	f.Add([]byte{0, 1, 2, 10, 20, 30, 1, 2, 3}, uint8(15), uint8(45))
	f.Add([]byte{1, 255, 0, 2, 17, 4}, uint8(1), uint8(0))
	f.Fuzz(func(t *testing.T, raw []byte, win, extra uint8) {
		window := time.Duration(win%60+1) * time.Minute
		link := window + time.Duration(extra)*time.Minute
		at := time.Date(2026, 10, 21, 3, 0, 0, 0, time.UTC)
		in := &flowInput{known: map[string]bool{"2026-10-20": true, "2026-10-21": true}}
		ip := netip.MustParseAddr("192.0.2.1")
		for i := 0; i+2 < len(raw); i += 3 {
			h := flowHit{t: at.Add(-time.Duration(raw[i]) * time.Minute), ip: netip.AddrFrom4([4]byte{192, 0, 2, raw[i+1]}), step: config.FlowSteps[int(raw[i+2])%3], n: 1}
			in.hits = append(in.hits, h)
		}
		base := in.evalFlow(ip, at, window, window, nil)
		wide := in.evalFlow(ip, at, window, link, nil)
		if base.update != wide.update {
			t.Fatalf("更新の数が link_window で変わった: %v %v", base.update, wide.update)
		}
		if wide.link < base.link || wide.request < base.request || !wide.known || !base.known {
			t.Fatalf("広げて減った: %+v %+v", base, wide)
		}
		if base.link > 0 && wide.linkLag < base.linkLag {
			t.Fatalf("最後のリンクが早まった: %+v %+v", base, wide)
		}
	})
}

// 再設定の送り元のまとまりが中継の出口 (relay:<事業者>) なら、別の送り元からの申し込み (request_elsewhere) を印にしない (ADR 0119)。
// メールのアプリから中継を使うブラウザに移れば送り元が変わるのは中継の作りそのもの。data の flow に request_elsewhere: true と、印にしなかった理由 (relay) を残す。
// 本人の形の条件 2 (リンクの前に同じまとまりの申し込み) は満たさないまま (印にしないことを本人の形の根拠にしない)。中継の出口の弱い X は残る。
// 値はすべて架空 (10.0.0.0/8 は表の中継の出口。10.9.0.1 は一覧に sign_in_failure で載っている)。
func TestResetFlowRequestElsewhereRelay(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d := "2026-10-21"
	at := func(h, mi int) time.Time { return time.Date(2026, 10, 21, h, mi, 0, 0, time.UTC) }
	m.put("2026-10-20", "app", cwlogs.MetricResetFlowHours, "", 24)
	m.put(d, "app", cwlogs.MetricResetFlowHours, "", 24)
	// elsewhere は申し込みを reqIP から、リンクと更新を再設定の送り元 ip から
	elsewhere := func(reqIP, ip string, h int) {
		putStep(m, "request", reqIP, at(h, 0), 1)
		putStep(m, "link", ip, at(h, 2), 1)
		putStep(m, "update", ip, at(h, 3), 1)
	}
	type tc struct {
		name, user, ip string
		h              int
		setup          func(user string)
		sev            Severity
		marks          string
		unmarked       any // flow.request_elsewhere_unmarked (nil は書かない)
	}
	cases := []tc{
		// 背景の誤報の形: 家の回線で申し込み、メールのリンクを中継の出口 (一覧に sign_in_failure。弱い X) で開いて再設定。弱い印 2 つで high だった
		{"中継の出口の再設定", "user:51", "10.9.0.1", 1, func(u string) {
			elsewhere("198.51.100.51", "10.9.0.1", 1)
		}, Medium, "x=weak", "relay"},
		// 中継の出口が怪しい IP の一覧とクラウドの範囲に当たる (relay.not_x に ip_list・cloud。弱い X)。申し込みは別のまとまり: medium
		{"中継の出口が一覧とクラウドに当たる", "user:59", "172.16.0.9", 9, func(u string) {
			elsewhere("198.51.100.59", "172.16.0.9", 9)
		}, Medium, "x=weak", "relay"},
		// 中継の出口で X の無い再設定: 印が無く報告しない
		{"中継の出口の再設定 (X なし)", "user:52", "10.30.0.2", 2, func(u string) {
			elsewhere("198.51.100.52", "10.30.0.2", 2)
		}, "", "", "relay"},
		// 中継でない再設定 (一覧で弱い X): 今のまま弱い印 2 つで high
		{"中継でない再設定", "user:53", "192.0.2.151", 3, func(u string) {
			elsewhere("198.51.100.53", "192.0.2.151", 3)
		}, High, "request_elsewhere=weak,x=weak", nil},
		// 申し込みが中継の出口でも、再設定が中継でなければ今のまま
		{"申し込みだけ中継", "user:54", "192.0.2.151", 4, func(u string) {
			elsewhere("10.20.0.4", "192.0.2.151", 4)
		}, High, "request_elsewhere=weak,x=weak", nil},
		// shared_sources の送り元 (中継でない共有の出口。waf_block の一覧で弱い X) は対象にしない
		{"shared_sources の再設定", "user:55", "192.0.2.160", 5, func(u string) {
			elsewhere("198.51.100.55", "192.0.2.160", 5)
		}, High, "request_elsewhere=weak,x=weak", nil},
		// 他人に届く書き込みがあれば、今までどおり強い印で high (本人の形でないので sensitive_after は強い)
		{"中継の出口 + 危ない書き込み", "user:56", "10.9.0.1", 6, func(u string) {
			elsewhere("198.51.100.56", "10.9.0.1", 6)
			putAfter(m, d, u, map[string]float64{"writes": 1, "outbound": 1, "email_change": 0})
		}, High, "sensitive_after=strong,x=weak", "relay"},
		// 中継の出口でも、リンクが無ければ今のまま no_link (強い)
		{"中継の出口 + リンクなし", "user:57", "10.9.0.1", 7, func(u string) {
			putStep(m, "request", "198.51.100.57", at(7, 0), 1)
			putStep(m, "update", "10.9.0.1", at(7, 3), 1)
		}, High, "no_link=strong,x=weak", nil},
	}
	for _, c := range cases {
		putCand(m, d, c.user, "R", at(c.h, 3), "", "reset", c.ip, "use", c.ip)
		c.setup(c.user)
	}
	if err := st.ReplaceIPListDay(t.Context(), "app", "2026-10-20", []store.IPListRow{{Date: "2026-10-20", Source: "app", Reason: "sign_in_failure", IP: "172.16.0.9", Count: 40}}, ""); err != nil {
		t.Fatal(err)
	}
	// 中継の出口で同じまとまりの申し込みがある本人の形: 弱い X が消えて報告しない (今のまま)
	putCand(m, d, "user:58", "R", at(8, 3), "", "reset", "10.9.0.1", "use", "10.9.0.1")
	elsewhere("10.40.0.8", "10.9.0.1", 8)
	ck := flowCheck(t, st, d)
	got := evaluate(t, ck, st, strengthAllowlist(t))
	if o, ok := got["user:58|"+d]; ok {
		t.Errorf("中継の出口の本人の形: 報告しない: %v %s %#v", o.Severity, marksOf(o), o.Data["flow"])
	}
	for _, c := range cases {
		o, ok := got[c.user+"|"+d]
		if c.sev == "" {
			if ok {
				t.Errorf("%s: want no finding, got %v %s", c.name, o.Severity, marksOf(o))
			}
			continue
		}
		if !ok || o.Severity != c.sev || marksOf(o) != c.marks || o.Data["owner_shape"] != "no" {
			t.Errorf("%s: %v %s %v, want %v %s no\n%s", c.name, o.Severity, marksOf(o), o.Data["owner_shape"], c.sev, c.marks, o.Summary)
			continue
		}
		f, _ := o.Data["flow"].(map[string]any)
		if want := c.marks != "no_link=strong,x=weak"; (f["request_elsewhere"] == true) != want {
			t.Errorf("%s: flow.request_elsewhere: %#v", c.name, f)
		}
		if f["request_elsewhere_unmarked"] != c.unmarked {
			t.Errorf("%s: request_elsewhere_unmarked = %v, want %v", c.name, f["request_elsewhere_unmarked"], c.unmarked)
		}
		if strings.Contains(o.Summary, "別の送り元からの申し込み") != strings.Contains(c.marks, "request_elsewhere") {
			t.Errorf("%s: summary の印が marks と合わない: %s", c.name, o.Summary)
		}
	}
	// 中継の出口の一覧・クラウドの理由は x_reasons に入れず relay.not_x に残す (ADR 0104)。弱い X として数える (ADR 0107)
	if o := got["user:59|"+d]; o.Data["relay"] == nil || !strings.Contains(fmt.Sprint(o.Data["relay"]), "not_x:[ip_list cloud]") {
		t.Errorf("relay.not_x: %#v", o.Data["relay"])
	}
	// flow を書いていない (流れが分からない): 今のまま弱い X が 1 つで medium
	ck.Config.Flow = config.ResetFlow{}
	got = evaluate(t, ck, st, strengthAllowlist(t))
	if o := got["user:51|"+d]; o.Severity != Medium || marksOf(o) != "x=weak" || o.Data["owner_shape"] != "unknown" || o.Data["flow"] != nil {
		t.Errorf("flow なし: %v %s %v", o.Severity, marksOf(o), o.Data["owner_shape"])
	}
}

// requestElsewhereUnmarked の規則 (ADR 0119)。段はストアの値 (ログ由来) から作る。
// 規則: 理由があるのは flowMarks が request_elsewhere を付ける形のときだけ。理由は relay だけで、再設定のまとまりが中継の出口のときに限る。
// 印にしないかで本人の形は変わらない (ownerShape は印でなく流れの数で決める)。
func FuzzRequestElsewhereUnmarked(f *testing.F) {
	f.Add([]byte{0, 1, 2, 10, 20, 1}, true)
	f.Add([]byte{5, 255, 0, 2, 17, 1}, false)
	ranges := strengthTable(f)
	f.Fuzz(func(t *testing.T, raw []byte, relay bool) {
		at := time.Date(2026, 10, 21, 3, 0, 0, 0, time.UTC)
		in := &flowInput{known: map[string]bool{"2026-10-20": true, "2026-10-21": true}}
		ip := netip.MustParseAddr("192.0.2.200")
		if relay {
			ip = netip.MustParseAddr("10.9.0.1")
		}
		for i := 0; i+2 < len(raw); i += 3 {
			a := netip.AddrFrom4([4]byte{192, 0, 2, raw[i+1]})
			if raw[i+1]%2 == 1 {
				a = netip.AddrFrom4([4]byte{10, 9, 0, raw[i+1]})
			}
			in.hits = append(in.hits, flowHit{t: at.Add(-time.Duration(raw[i]%20) * time.Minute), ip: a, step: config.FlowSteps[int(raw[i+2])%3], n: 1})
		}
		r := in.evalFlow(ip, at, 15*time.Minute, 15*time.Minute, ranges)
		un := requestElsewhereUnmarked(r)
		marks := flowMarks(r, 5)
		if un != "" && marks[markRequestElsewhere] == "" {
			t.Fatalf("request_elsewhere でないのに理由: %q %+v", un, r)
		}
		if un != "" && (un != unmarkedRelay || !strings.HasPrefix(r.group, "relay:")) {
			t.Fatalf("理由 %q group %q", un, r.group)
		}
		if marks[markRequestElsewhere] != "" && strings.HasPrefix(r.group, "relay:") != (un != "") {
			t.Fatalf("中継の出口の request_elsewhere を印にした: %+v", r)
		}
		before := ownerShape(r, 5, marks)
		delete(marks, markRequestElsewhere)
		if ownerShape(r, 5, marks) != before {
			t.Fatalf("印にしないことで本人の形が変わった")
		}
	})
}

// after_reset.account_update (ADR 0107 の追記): 項目を問わない更新の入口。通知の言葉は「アカウントの情報の更新」。
// アカウントの変更として、本人の形でも別のまとまりから来たら強いまま (ADR 0115 の決まりと同じ)。値は架空。
func TestResetFlowAccountUpdate(t *testing.T) {
	for _, k := range config.AfterResetKinds {
		if afterKindLabels[k] == "" {
			t.Errorf("%s の通知の言葉が無い", k)
		}
	}
	if afterKindLabels["account_update"] != "アカウントの情報の更新" {
		t.Fatalf("label: %q", afterKindLabels["account_update"])
	}
	st := newStore(t)
	m := metricSeed{st, t}
	d := "2026-10-21"
	at := func(h, mi int) time.Time { return time.Date(2026, 10, 21, h, mi, 0, 0, time.UTC) }
	m.put("2026-10-20", "app", cwlogs.MetricResetFlowHours, "", 24)
	m.put(d, "app", cwlogs.MetricResetFlowHours, "", 24)
	owner := func(ip string, h int) {
		putStep(m, "request", ip, at(h, 0), 1)
		putStep(m, "link", ip, at(h, 2), 1)
		putStep(m, "update", ip, at(h, 3), 1)
	}
	// 本人の形 + 同じまとまりからの更新: medium (弱い)
	putCand(m, d, "user:61", "R", at(1, 3), "", "reset", "192.0.2.61", "use", "192.0.2.61")
	owner("192.0.2.61", 1)
	putAfter(m, d, "user:61", map[string]float64{"writes": 1, "outbound": 0, "account_update": 1})
	putAfterGroup(m, d, "user:61", "account_update", "192.0.2.0/24", 1)
	// 本人の形 + 別のまとまりからの更新: high (強いまま)
	putCand(m, d, "user:62", "R", at(2, 3), "", "reset", "192.0.2.62", "use", "192.0.2.62")
	owner("192.0.2.62", 2)
	putAfter(m, d, "user:62", map[string]float64{"writes": 2, "outbound": 0, "account_update": 2})
	putAfterGroup(m, d, "user:62", "account_update", "192.0.2.0/24", 1)
	putAfterGroup(m, d, "user:62", "account_update", "203.0.113.0/24", 1)
	ck := flowCheck(t, st, d)
	ck.Config.AfterReset = config.AfterReset{Outbound: []config.Endpoint{{Method: "POST", Path: "/messages"}}, AccountUpdate: []config.Endpoint{{Method: "PUT", Path: "/account"}}}
	got := evaluate(t, ck, st, strengthAllowlist(t))
	o := got["user:61|"+d]
	if o.Severity != Medium || marksOf(o) != "sensitive_after=weak" || o.Data["owner_shape"] != "yes" {
		t.Errorf("同じまとまり: %v %s %v\n%s", o.Severity, marksOf(o), o.Data["owner_shape"], o.Summary)
	}
	if !strings.Contains(o.Summary, "再設定の後の書き込み 1 件 (アカウントの情報の更新 1)") {
		t.Errorf("summary: %s", o.Summary)
	}
	if a, _ := o.Data["after_reset"].(map[string]any); a == nil || fmt.Sprint(a["kinds"]) != "map[account_update:1 outbound:0]" {
		t.Errorf("after_reset: %#v", o.Data["after_reset"])
	}
	if o := got["user:62|"+d]; o.Severity != High || marksOf(o) != "sensitive_after=strong" || o.Data["owner_shape"] != "yes" {
		t.Errorf("別のまとまり: %v %s %v\n%s", o.Severity, marksOf(o), o.Data["owner_shape"], o.Summary)
	}
}

// 再設定と同じまとまりにリンクが無くても、別のまとまりで申し込み → リンクの対が link_elsewhere_window の中にあれば、
// no_link (強い) の代わりに link_elsewhere (弱い) にする (ADR 0134)。本人の形は no のまま (X を下げない)。
// ほかの印が重なれば今までどおり high。どこにもリンクが無い・窓の外・申し込みがリンクより後・書いていない設定は no_link のまま。
// 値はすべて架空。再設定の送り元は案ごとに別の /64 (2001:db8:1:<n>::1)、別のまとまりは 2001:db8:2:<n>::7。
func TestResetFlowLinkElsewhere(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d := "2026-10-21"
	at := func(h, mi int) time.Time { return time.Date(2026, 10, 21, h, mi, 0, 0, time.UTC) }
	m.put("2026-10-20", "app", cwlogs.MetricResetFlowHours, "", 24)
	m.put(d, "app", cwlogs.MetricResetFlowHours, "", 24)
	home := func(n int) string { return fmt.Sprintf("2001:db8:1:%d::1", n) }
	away := func(n int) string { return fmt.Sprintf("2001:db8:2:%d::7", n) }
	type tc struct {
		user     string
		h        int // 再設定は h:03
		ip       string
		setup    func(h int)
		sev      Severity
		marks    string
		lag      float64 // link_elsewhere の秒 (0 なら見ない)
		elsewhre bool
	}
	cases := []tc{
		// 申し込みと更新は同じ送り元、リンクだけ別の送り元 (携帯の回線の切り替わり)。medium に下がるが報告は消えない
		{"user:61", 1, home(61), func(h int) {
			putStep(m, "request", home(61), at(h, 2), 1)
			putStep(m, "link", away(61), at(h, 2), 1)
			putStep(m, "update", home(61), at(h, 3), 1)
		}, Medium, "link_elsewhere=weak", 60, true},
		// 申し込みとリンクが別の送り元、更新だけ再設定の送り元
		{"user:62", 3, home(62), func(h int) {
			putStep(m, "request", away(62), at(h, 0), 1)
			putStep(m, "link", away(62), at(h, 1), 1)
			putStep(m, "update", home(62), at(h, 3), 1)
		}, Medium, "link_elsewhere=weak", 120, true},
		// 本物の no_link に、無関係な他人の対 (申し込み → リンク) が窓の中で重なった: medium に下がるが報告は消えない (引き受けるコスト)
		{"user:63", 5, home(63), func(h int) {
			putStep(m, "request", home(63), at(h, 0), 1)
			putStep(m, "update", home(63), at(h, 3), 1)
			putStep(m, "request", "2001:db8:ff:1::9", at(h, 1), 1)
			putStep(m, "link", "2001:db8:ff:1::9", at(h, 2), 1)
		}, Medium, "link_elsewhere=weak", 60, true},
		// 印が重なれば high: 弱い X (sign_in_failure の一覧)
		{"user:64", 7, "192.0.2.151", func(h int) {
			putStep(m, "request", "192.0.2.151", at(h, 1), 1)
			putStep(m, "link", away(64), at(h, 2), 1)
			putStep(m, "update", "192.0.2.151", at(h, 3), 1)
		}, High, "link_elsewhere=weak,x=weak", 0, true},
		// 強い X (waf_block の一覧)。本人の形でないので X は下げない
		{"user:65", 9, "192.0.2.150", func(h int) {
			putStep(m, "request", "192.0.2.150", at(h, 1), 1)
			putStep(m, "link", away(65), at(h, 2), 1)
			putStep(m, "update", "192.0.2.150", at(h, 3), 1)
		}, High, "link_elsewhere=weak,x=strong", 0, true},
		// 更新の繰り返し
		{"user:66", 11, home(66), func(h int) {
			putStep(m, "request", home(66), at(h, 0), 1)
			putStep(m, "link", away(66), at(h, 1), 1)
			putStep(m, "update", home(66), at(h, 3), 5)
		}, High, "link_elsewhere=weak,update_repeat=strong", 0, true},
		// 再設定の後の危ない書き込み
		{"user:67", 13, home(67), func(h int) {
			putStep(m, "request", home(67), at(h, 1), 1)
			putStep(m, "link", away(67), at(h, 2), 1)
			putStep(m, "update", home(67), at(h, 3), 1)
			putAfter(m, d, "user:67", map[string]float64{"writes": 2, "outbound": 1})
		}, High, "link_elsewhere=weak,sensitive_after=strong", 0, true},
		// 有効でない状態のアカウント
		{"user:68", 15, home(68), func(h int) {
			putInactive(m, d, "app", "user:68", "withdrawn", home(68), 3, 2, at(h, 5))
			putStep(m, "request", home(68), at(h, 1), 1)
			putStep(m, "link", away(68), at(h, 2), 1)
			putStep(m, "update", home(68), at(h, 3), 1)
		}, Critical, "inactive_state=strong,link_elsewhere=weak", 0, true}, // S (通った要求) と合わせて critical。R の組は high
		// どこにもリンクが無い: no_link のまま
		{"user:69", 17, home(69), func(h int) {
			putStep(m, "request", home(69), at(h, 0), 1)
			putStep(m, "request", away(69), at(h, 1), 1)
			putStep(m, "update", home(69), at(h, 3), 1)
		}, High, "no_link=strong", 0, false},
		// 別のまとまりのリンクが窓 (5m) の外: no_link のまま
		{"user:70", 19, home(70), func(h int) {
			putStep(m, "request", away(70), at(h-1, 50), 1)
			putStep(m, "link", away(70), at(h-1, 57), 1)
			putStep(m, "update", home(70), at(h, 3), 1)
		}, High, "no_link=strong", 0, false},
		// 申し込みがリンクより後 (リンクの前に対になる申し込みが無い): no_link のまま
		{"user:71", 21, home(71), func(h int) {
			putStep(m, "link", away(71), at(h, 0), 1)
			putStep(m, "request", home(71), at(h, 1), 1)
			putStep(m, "update", home(71), at(h, 3), 1)
		}, High, "no_link=strong", 0, false},
		// 申し込みが第三のまとまり (再設定ともリンクとも別): 対にならない。no_link のまま
		{"user:72", 23, home(72), func(h int) {
			putStep(m, "request", "2001:db8:ff:2::3", at(h, 0), 1)
			putStep(m, "link", away(72), at(h, 1), 1)
			putStep(m, "update", home(72), at(h, 3), 1)
		}, High, "no_link=strong", 0, false},
	}
	for _, c := range cases {
		putCand(m, d, c.user, "R", at(c.h, 3), "", "reset", c.ip, "use", c.ip)
		c.setup(c.h)
	}
	ck := flowCheck(t, st, d)
	ck.Config.Flow.LinkWindow = "1h"

	// 書いていない設定: 今の動き (no_link)
	got := evaluate(t, ck, st, strengthAllowlist(t))
	for _, c := range cases[:3] {
		if o := got[c.user+"|"+d]; o.Severity != High || marksOf(o) != "no_link=strong" {
			t.Errorf("link_elsewhere_window なし %s: %v %s", c.user, o.Severity, marksOf(o))
		}
		if f, _ := got[c.user+"|"+d].Data["flow"].(map[string]any); f["link_elsewhere"] != nil {
			t.Errorf("link_elsewhere_window なし %s: data に link_elsewhere: %#v", c.user, f)
		}
	}

	ck.Config.Flow.LinkElsewhereWindow = "5m"
	got = evaluate(t, ck, st, strengthAllowlist(t))
	for _, c := range cases {
		o, ok := got[c.user+"|"+d]
		if !ok || o.Severity != c.sev || marksOf(o) != c.marks || o.Data["owner_shape"] != "no" {
			t.Errorf("%s: %v %s %v, want %v %s no\n%s", c.user, o.Severity, marksOf(o), o.Data["owner_shape"], c.sev, c.marks, o.Summary)
			continue
		}
		if rs := string(c.sev); c.sev == Critical && o.Data["r_severity"] != "high" || c.sev != Critical && o.Data["r_severity"] != rs {
			t.Errorf("%s: r_severity %v", c.user, o.Data["r_severity"])
		}
		f, _ := o.Data["flow"].(map[string]any)
		if !c.elsewhre {
			if f["link_elsewhere"] != nil || strings.Contains(o.Summary, "リンクは別の送り元で開かれている") {
				t.Errorf("%s: no_link なのに link_elsewhere: %#v %s", c.user, f, o.Summary)
			}
			continue
		}
		if f["link_elsewhere"] == nil || f["link_elsewhere_window"] != "5m" || f["link"] != 0.0 {
			t.Errorf("%s: data の flow: %#v", c.user, f)
		}
		if c.lag > 0 && f["link_elsewhere_lag_seconds"] != c.lag {
			t.Errorf("%s: link_elsewhere_lag_seconds %v, want %v", c.user, f["link_elsewhere_lag_seconds"], c.lag)
		}
		// daily の報告で見分けられる: 指摘の文に「リンクは別の送り元で開かれている」と秒。別のまとまりの送り元の値は出さない
		if !strings.Contains(o.Summary, "リンクは別の送り元で開かれている") || (c.lag > 0 && !strings.Contains(o.Summary, fmt.Sprintf("%.0f 秒", c.lag))) {
			t.Errorf("%s: summary: %s", c.user, o.Summary)
		}
		n := strings.TrimPrefix(c.user, "user:")
		if strings.Contains(o.Summary, "2001:db8:2:"+n+"::") || strings.Contains(fmt.Sprint(o.Data), "2001:db8:2:"+n+"::") || strings.Contains(fmt.Sprint(o.Data), "2001:db8:ff:1::9") {
			t.Errorf("%s: 別のまとまりの送り元の値が出た: %s %v", c.user, o.Summary, o.Data)
		}
	}
}

// link_elsewhere の規則 (ADR 0134)。hits はストアの値 (ログ由来) から作る。
// 規則: 同じまとまりにリンクがあれば数えない。数えるリンクは別のまとまりの、窓の中のものだけで、その前 (同じ分を含む) の窓の中に、
// 再設定かそのリンクと同じまとまりからの申し込みがある。秒は 0 以上で窓を超えない。印は no_link と link_elsewhere のどちらか 1 つだけ。
func FuzzLinkElsewhere(f *testing.F) {
	f.Add([]byte{0, 1, 0, 2, 9, 1, 3, 1, 2}, uint8(5))
	f.Add([]byte{6, 9, 0, 7, 9, 1}, uint8(0))
	f.Fuzz(func(t *testing.T, raw []byte, win uint8) {
		w := time.Duration(win%30) * time.Minute
		at := time.Date(2026, 10, 21, 3, 0, 0, 0, time.UTC)
		in := &flowInput{known: map[string]bool{"2026-10-20": true, "2026-10-21": true}}
		ip := netip.MustParseAddr("192.0.2.1")
		for i := 0; i+2 < len(raw); i += 3 {
			in.hits = append(in.hits, flowHit{t: at.Add(-time.Duration(raw[i]%40) * time.Minute), ip: netip.AddrFrom4([4]byte{192, 0, raw[i+1] % 4, 1}), step: config.FlowSteps[int(raw[i+2])%3], n: 1})
		}
		r := in.evalFlow(ip, at, 15*time.Minute, 30*time.Minute, nil)
		in.linkElsewhere(&r, at, w, nil)
		if r.link > 0 && r.linkElsewhere > 0 {
			t.Fatalf("同じまとまりにリンクがあるのに数えた: %+v", r)
		}
		var max float64
		for _, h := range in.hits {
			if h.step == "link" && flowGroup(h.ip, nil) != r.group && !h.t.Before(at.Add(-w)) {
				max += h.n
			}
		}
		if r.linkElsewhere > max || w == 0 && r.linkElsewhere > 0 {
			t.Fatalf("窓の中の別のまとまりのリンクより多い: %v > %v (w=%v)", r.linkElsewhere, max, w)
		}
		if r.linkElsewhere > 0 && (r.linkElsewhereLag < 0 || r.linkElsewhereLag > w.Seconds()) {
			t.Fatalf("秒が窓の外: %v (w=%v)", r.linkElsewhereLag, w)
		}
		fm := flowMarks(r, 5)
		_, nl := fm[markNoLink]
		_, le := fm[markLinkElsewhere]
		if nl && le || r.link == 0 && !nl && !le || le && fm[markLinkElsewhere] != strengthWeak {
			t.Fatalf("印: %v %+v", fm, r)
		}
		if ownerShape(r, 5, fm) == ownerShapeYes && r.link == 0 {
			t.Fatalf("同じまとまりにリンクが無いのに本人の形")
		}
	})
}
