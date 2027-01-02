package cwlogs

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
)

// login_followup の proxy_label (ADR 0177)。ラベルの名前と送り元はすべて架空。

const (
	proxyExact  = "awswaf:managed:example:proxy"
	proxyPrefix = "awswaf:managed:example:reputation:"
)

func withProxy(c config.Checks, reset bool) config.Checks {
	marks := []string{config.MarkProxyLabel}
	if c.LoginFollowup.Enabled() {
		marks = append(marks, c.LoginFollowup.Marks...)
	}
	c.LoginFollowup = followupCfg(marks...)
	c.LoginFollowup.ProxyLabels = []string{proxyPrefix, proxyExact}
	if reset {
		c.LoginFollowup.Reset = true
		c.LoginFollowup.ResetEntries = []config.Endpoint{{Methods: []string{"POST", "PUT", "PATCH"}, Path: "/password"}}
	}
	return c
}

// proxyWAFCond は、印の付いたログイン・再設定も残す filter。
func proxyWAFCond(c config.Checks) func(map[string]string) bool {
	old := signupWAFCond(c)
	return func(f map[string]string) bool {
		return old(f) || f[followupProxied] != "" && (f["sw_login"] != "" || f[followupReset] != "")
	}
}

func proxyEvents() []cwlogstest.Event {
	at := func(m, s int) time.Time { return day21(10, m, s) }
	const number = "recipient_id=952"
	return []cwlogstest.Event{
		qev(at(10, 1), "203.0.113.60", "POST", "/login", "", "ALLOW", "awswaf:x", proxyExact),
		qev(at(10, 5), "203.0.113.60", "POST", "/login", "", "ALLOW"),
		qev(at(11, 0), "203.0.113.61", "POST", "/login", "", "ALLOW", proxyPrefix+"residential"),
		qev(at(12, 0), "203.0.113.62", "POST", "/login", "", "ALLOW", proxyExact+":other"), // 完全一致の行は、続きのある名前に当てない
		qev(at(13, 0), "203.0.113.63", "POST", "/login", "", "BLOCK", proxyExact),          // 止めた要求はログインにならない
		qev(at(14, 0), "203.0.113.64", "POST", "/password", "", "ALLOW", proxyExact),       // フォームの _method で、WAF には POST に見える
		qev(at(14, 1), "203.0.113.65", "PUT", "/password", "", "ALLOW", proxyExact),
		qev(at(14, 2), "203.0.113.66", "GET", "/password", "", "ALLOW", proxyExact),
		// 番号の query の付いた要求 (番号ごとに割れた行を足し戻しても、数は変わらない)
		qev(at(16, 0), "203.0.113.68", "POST", "/login", "recipient_id=950", "ALLOW", proxyExact),
		qev(at(16, 1), "203.0.113.68", "POST", "/login", "recipient_id=951", "ALLOW", proxyExact),
		qev(at(17, 0), "203.0.113.69", "POST", "/password", number, "ALLOW", proxyExact),
		qev(at(15, 0), "203.0.113.67", "POST", "/users", "", "ALLOW", proxyExact), // 登録の POST に付いた印は数えない
	}
}

func collectProxy(t *testing.T, c config.Checks, ev []cwlogstest.Event) queryRun {
	t.Helper()
	return collectWAFRows(t, c, ev, proxyWAFCond(c))
}

func isProxyMetric(k string) bool {
	for _, n := range []string{MetricWAFFollowupProxy, MetricWAFFollowupProxyRead, MetricWAFFollowupProxyDropped, MetricWAFFollowupParts, MetricWAFFollowupCut} {
		if strings.Contains(k, "|"+n+"|") {
			return true
		}
	}
	return false
}

func proxyValues(m map[string]float64) []string {
	var out []string
	for k, v := range m {
		if _, key, ok := strings.Cut(k, "|"+MetricWAFFollowupProxy+"|"); ok {
			p := strings.Split(key, "|")
			out = append(out, fmt.Sprintf("%s %s %g", p[0], p[2], v))
		}
	}
	slices.Sort(out)
	return out
}

// 書かなければ文は 1 文字も変わらない。書いた文は、この形で固定する。
func TestProxyWAFQuery(t *testing.T) {
	p, _ := ProfileFor(wafSource())
	for _, device := range []bool{false, true} {
		base := readerChecks(device)
		want, err := SignupWAFQuery(p, base)
		if err != nil {
			t.Fatal(err)
		}
		c := withProxy(base, true)
		c.LoginFollowup.Marks = slices.DeleteFunc(c.LoginFollowup.Marks, func(m string) bool { return m == config.MarkProxyLabel })
		if got, err := SignupWAFQuery(p, c); err != nil || got.Query != want.Query || got.fold != nil {
			t.Errorf("device=%v: marks に proxy_label が無いのに変わった: %v", device, err)
		}
	}
	q, err := SignupWAFQuery(p, withProxy(loginWAFChecks(), true))
	if err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "signup_waf_proxy_query.golden", strings.ReplaceAll(q.Query, uncaptureGroups(idSegment), "<:id>")+"\n")
}

// 印の付いたログイン・再設定だけを、送り元と分と起点ごとに残す。今までの読み手の日の値は 1 つも変わらない。
func TestEmitProxyLabels(t *testing.T) {
	ev := append(readerEvents(), proxyEvents()...)
	login := []string{"203.0.113.60 login 1", "203.0.113.61 login 1", "203.0.113.68 login 2"}
	for _, device := range []bool{false, true} {
		for _, ids := range []bool{false, true} {
			base := readerChecks(device)
			if ids {
				base = withQueryIDs(base, messageNew(2), queryEndpoint("over_reset", "recipient_id", 2, config.Endpoint{Methods: []string{"GET", "POST"}, Path: "/password"}),
					queryEndpoint("over_login", "recipient_id", 2, config.Endpoint{Method: "POST", Path: "/login"}))
			}
			want := collectWAFRows(t, base, ev, signupWAFCond(base))
			for _, reset := range []bool{false, true} {
				name := fmt.Sprintf("device=%v ids=%v reset=%v", device, ids, reset)
				c := withProxy(base, reset)
				got := collectProxy(t, c, ev)
				values := login
				if reset {
					values = append(slices.Clone(login), "203.0.113.64 reset 1", "203.0.113.65 reset 1")
					values = append(values, "203.0.113.69 reset 1")
					slices.Sort(values)
				}
				if v := proxyValues(got.metrics); !slices.Equal(v, values) {
					t.Errorf("%s: %v, want %v", name, v, values)
				}
				read := 0
				for k, v := range got.metrics {
					if strings.Contains(k, "|"+MetricWAFFollowupProxyRead+"|") && v == 60 {
						read++
					}
				}
				if read == 0 {
					t.Errorf("%s: 読んだ部品が無い", name)
				}
				a, b := maps.Clone(want.metrics), maps.Clone(got.metrics)
				maps.DeleteFunc(a, func(k string, _ float64) bool { return isProxyMetric(k) })
				maps.DeleteFunc(b, func(k string, _ float64) bool { return isProxyMetric(k) })
				if len(a) == 0 || !maps.Equal(a, b) {
					t.Errorf("%s: 今までの日の値が変わった\n want %v\n got  %v", name, a, b)
				}
			}
		}
	}
}

// 書く前 (か、違うラベル・口で) 読んだ部品は、読んだ事にしない。
func TestProxyPartDefinition(t *testing.T) {
	c := withProxy(loginWAFChecks(), true)
	row := lwRow("2026-10-21 10:00:00.000", "198.51.100.7", "POST", "ALLOW", loginPostColumn, "", 1)
	row[followupProxyCount] = "1"
	other := withProxy(loginWAFChecks(), true)
	other.LoginFollowup.ProxyLabels = []string{proxyExact}
	paths := withProxy(loginWAFChecks(), false)
	for _, x := range []struct {
		name string
		rows []map[string]string
		want int
	}{
		{"印の行が無い", []map[string]string{row}, 0},
		{"違うラベルで読んだ", []map[string]string{row, followupProxyStamp(other, day21(10, 0, 0))}, 0},
		{"違う口で読んだ", []map[string]string{row, followupProxyStamp(paths, day21(10, 0, 0))}, 0},
		{"今の設定で読んだ", []map[string]string{row, followupProxyStamp(c, day21(10, 0, 0))}, 2},
	} {
		n := 0
		for k := range putWAFParts(t, c, x.rows) {
			if strings.Contains(k, "|followup_waf_proxy") {
				n++
			}
		}
		if n != x.want {
			t.Errorf("%s: %d 個, want %d", x.name, n, x.want)
		}
	}
	// ラベルの並びの順は要約を変えない
	a, b := withProxy(loginWAFChecks(), true), withProxy(loginWAFChecks(), true)
	slices.Reverse(b.LoginFollowup.ProxyLabels)
	if followupProxyDefOf(a) != followupProxyDefOf(b) {
		t.Error("並びの順で要約が変わった")
	}
}

// 行の上限: 足した行だけが落ちた時は、今までの検査には切れたと伝えない。今までの行も落ちた時は両方に伝える。番号だけの行が落ちた時は、どちらにも伝えない。
func TestProxyTruncation(t *testing.T) {
	p, _ := ProfileFor(wafSource())
	mk := func(so, sl string) map[string]string {
		r := lwRow("2026-10-21 10:00:00.000", "198.51.100.7", "POST", "ALLOW", loginPostColumn, "", 1)
		if so != "" {
			r[followupOldCount] = so
		}
		if sl != "" {
			r[queryIDLoginCount] = sl
		}
		return r
	}
	for _, ids := range []bool{false, true} {
		c := withProxy(loginWAFChecks(), true)
		if ids {
			c = withQueryIDs(c, messageNew(2))
		}
		q, err := SignupWAFQuery(p, c)
		if err != nil {
			t.Fatal(err)
		}
		sorted := "\n| sort " + followupOldCount + " desc"
		if ids {
			sorted += ", " + queryIDLoginCount + " desc"
		}
		if !strings.Contains(q.Query, sorted+"\n| limit ") {
			t.Fatalf("ids=%v: 並べ替えが無い:\n%s", ids, q.Query)
		}
		for _, x := range []struct {
			name     string
			rows     []map[string]string
			old, cut bool
			only     bool // 番号を書いた設定だけ
		}{
			{"足した行が残っている", []map[string]string{mk("1", "1"), mk("", "1")}, false, true, false},
			{"今までの行だけが残っている", []map[string]string{mk("1", "1")}, true, true, false},
			{"番号だけの行が残っている", []map[string]string{mk("1", "1"), mk("", "")}, false, false, true},
		} {
			if x.only && !ids {
				continue
			}
			rows := x.rows
			if !ids {
				if err := annotateSignupWAF(followupAdded(c))(t.Context(), time.Time{}, rows, true); err != nil {
					t.Fatal(err)
				}
			}
			rows = q.fold(day21(10, 0, 0), rows, true)
			if old, cut := rows[0][wafSignupTrunc] == "1", rows[0][wafLoginCut] == "1"; old != x.old || cut != x.cut {
				t.Errorf("ids=%v %s: 今までの印 %v・足した行の印 %v", ids, x.name, old, cut)
			}
		}
	}
}

// 行の上限に当たるまで集めた時: 落ちたのは足した行だけなので、登録の検査には切れたと伝えず、印だけを切れたとする。
func TestProxyTruncatedCollect(t *testing.T) {
	ev := []cwlogstest.Event{qev(day21(10, 59, 0), "203.0.113.7", "POST", "/users", "", "ALLOW")}
	for i := range MaxRows + 5 {
		ev = append(ev, qev(day21(10, 1, 0), fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255), "POST", "/login", "", "ALLOW", proxyExact))
	}
	got := collectProxy(t, withProxy(loginWAFChecks(), false), ev).metrics
	if got["2026-10-21|"+MetricWAFSignupPostsTotal+"|"] != 1 || got["2026-10-21|"+MetricWAFSignupTruncated+"|"] != 0 {
		t.Errorf("登録の検査: 数 %v・切れた印 %v", got["2026-10-21|"+MetricWAFSignupPostsTotal+"|"], got["2026-10-21|"+MetricWAFSignupTruncated+"|"])
	}
	if !slices.ContainsFunc(slices.Collect(maps.Keys(got)), func(k string) bool { return strings.Contains(k, "|"+MetricWAFFollowupCut+"|") }) {
		t.Error("足した行が落ちた事を残していない")
	}
}

// 再設定の口が、ほかの入口と同じパス・同じメソッドでも、同じ字面の parse にしない (Insights が断る。Sim も止める)。
func TestProxySameEndpoint(t *testing.T) {
	c := withProxy(loginWAFChecks(), true)
	c.LoginWAFRisk.WAFPaths.AccountChange = []config.LoginWAFEntry{{Endpoint: c.LoginFollowup.ResetEntries[0]}}
	got := collectProxy(t, c, proxyEvents())
	if v := proxyValues(got.metrics); !slices.Contains(v, "203.0.113.64 reset 1") {
		t.Errorf("%v", v)
	}
}

// 守る規則: 止めた要求・印の無い行から値を作らない。数は行の要求の数を超えない。key は 3 つに分かれ、起点は 2 つの語だけ。
func FuzzFollowupProxyRows(f *testing.F) {
	f.Add("2026-10-21 10:00:00.000", "198.51.100.7", "ALLOW", "1", "", "3", "2")
	f.Add("2026-10-21 10:00:00.000", "::ffff:198.51.100.7", "ALLOW", "", "1", "1", "1e99")
	f.Add("x", "a|b", "BLOCK", "1", "1", "-1", "NaN")
	f.Fuzz(func(t *testing.T, at, ip, action, lp, rp, n, px string) {
		row := map[string]string{"t": at, "ip": ip, "action": action, loginPostColumn: lp, followupResetCol: rp, "n": n, followupProxyCount: px}
		out := map[string]float64{}
		if followupProxyRows([]map[string]string{row}, "d", out) || len(out) != 0 {
			t.Fatal("要約の無い部品を読んだ")
		}
		if !followupProxyRows([]map[string]string{row, {"t": at, followupProxyDef: "d"}}, "d", out) {
			t.Fatal("要約の合う部品を読まない")
		}
		for k, v := range out {
			ks := strings.Split(k, "|")
			if action != wafAllow || !(num(px) >= 1) || !(v >= 1) || v > num(n) || v > maxRequestCount || len(ks) != 3 || ks[2] != FollowupProxyLogin && ks[2] != FollowupProxyReset {
				t.Fatalf("%q = %v", k, v)
			}
		}
	})
}
