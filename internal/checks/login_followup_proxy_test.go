package checks

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
)

// login_followup の proxy_label (ADR 0177)。値はすべて架空。

func proxyCheck(t testing.TB, reset bool, marks ...string) LoginFollowup {
	c := followCheck(t, marks...)
	c.Config.ProxyLabels = []string{"awswaf:managed:example:proxy"}
	if reset {
		c.Config.Reset = true
		c.Config.ResetEntries = []config.Endpoint{{Methods: []string{"POST", "PUT", "PATCH"}, Path: "/password"}}
	}
	return c
}

func proxied(ip, origin string, s int) seed {
	return func(m metricSeed) {
		at := sec(s) / 60 * 60
		fput(m, at, "waf", cwlogs.MetricWAFFollowupProxy, fmt.Sprintf("%s|%d|%s", ip, at, origin), 1)
	}
}

var proxyRead = fparts("waf", cwlogs.MetricWAFFollowupProxyRead, 8, 9, 10, 11, 12)

func atHour(h int) int64 { return sec((h - 10) * 3600) }

func TestLoginFollowupProxyLabel(t *testing.T) {
	heavy, pay := heavyOp("email_change", 300), lightOp("payment", 300, 300, 1)
	mark := proxied(newIP, cwlogs.FollowupProxyLogin, 0)
	hosting, source := config.MarkHosting, config.MarkNewSource
	for _, x := range []struct {
		name  string
		marks []string
		ip    string
		seeds []seed
		want  Severity
		names string
	}{
		{"中 1 つと弱: 重い操作", []string{source}, newIP, []seed{proxyRead, mark, heavy}, High, "[new_source proxy_label]"},
		{"中 1 つと弱: 軽い操作", []string{source}, newIP, []seed{proxyRead, mark, pay}, Medium, "[new_source proxy_label]"},
		{"印が無ければ、今と同じ", []string{source}, newIP, []seed{proxyRead, heavy}, Medium, "[new_source]"},
		{"proxy_label だけ", nil, newIP, []seed{proxyRead, mark, heavy}, "", ""},
		// 弱い印が 2 つでも、段は上がらない
		{"hosting と proxy_label だけ", []string{hosting}, newHostingIP, []seed{proxyRead, proxied(newHostingIP, "login", 0), heavy}, "", ""},
		{"中 1 つと弱 2 つの、軽い操作は medium のまま", []string{source, hosting}, newHostingIP, []seed{proxyRead, proxied(newHostingIP, "login", 0), pay}, Medium, "[new_source hosting proxy_label]"},
		{"別の送り元の印", []string{source}, newIP, []seed{proxyRead, proxied(homeIP, "login", 0), heavy}, Medium, "[new_source]"},
		{"結ぶ幅の中 (前の分)", []string{source}, newIP, []seed{proxyRead, proxied(newIP, "login", -60), heavy}, High, "[new_source proxy_label]"},
		{"結ぶ幅の外", []string{source}, newIP, []seed{proxyRead, proxied(newIP, "login", -180), heavy}, Medium, "[new_source]"},
		{"再設定に付いた印は、ログインに付けない", []string{source}, newIP, []seed{proxyRead, proxied(newIP, "reset", 0), heavy}, Medium, "[new_source]"},
	} {
		c := proxyCheck(t, false, append(slices.Clone(x.marks), config.MarkProxyLabel)...)
		obs, _, _ := followRun(t, c, followStore(t, append([]seed{flogin(followUser, x.ip, 0)}, x.seeds...)...), appWindow, noAllowlist(t))
		o := obs[followKey]
		if o.Severity != x.want || x.want != "" && (fmt.Sprint(o.Data["marks"]) != x.names || o.Data["unknown"] != nil) {
			t.Errorf("%s: %q %v %v, want %q %s", x.name, o.Severity, o.Data["marks"], o.Data["unknown"], x.want, x.names)
		}
	}
}

// 欠けた・切れた時は「分からない」。遅れて届けば、後の回で付く。付いた印は、切れていても付いたまま。
func TestLoginFollowupProxyUnknown(t *testing.T) {
	c := proxyCheck(t, false, config.MarkNewSource, config.MarkProxyLabel)
	base := []seed{flogin(followUser, newIP, 0), heavyOp("email_change", 300)}
	cut := func(m metricSeed) {
		fput(m, atHour(10), "waf", cwlogs.MetricWAFFollowupCut, strconv.FormatInt(atHour(10), 10), 1)
	}
	dropped := func(m metricSeed) { fput(m, sec(0), "waf", cwlogs.MetricWAFFollowupProxyDropped, "", 3) }
	mark := proxied(newIP, cwlogs.FollowupProxyLogin, 0)
	for _, x := range []struct {
		name    string
		seeds   []seed
		want    Severity
		unknown bool
		note    string
	}{
		{"書く前に読んだ部品しか無い", nil, Medium, true, ""},
		{"その時だけ読んでいない", []seed{fparts("waf", cwlogs.MetricWAFFollowupProxyRead, 8, 9, 11, 12)}, Medium, true, ""},
		{"足した行が落ちた", []seed{proxyRead, cut}, Medium, true, "proxy_label は分からない"},
		{"残す数の上限を超えた", []seed{proxyRead, dropped}, Medium, true, "上限を超え"},
		{"遅れて届いた", []seed{proxyRead, mark}, High, false, ""},
		{"切れていても、在った印は付く", []seed{proxyRead, cut, mark}, High, false, "proxy_label は分からない"},
	} {
		obs, notes, _ := followRun(t, c, followStore(t, append(slices.Clone(base), x.seeds...)...), appWindow, noAllowlist(t))
		o := obs[followKey]
		if got := strings.Contains(fmt.Sprint(o.Data["unknown"]), config.MarkProxyLabel); o.Severity != x.want || got != x.unknown {
			t.Errorf("%s: %q unknown=%v, want %q %v", x.name, o.Severity, o.Data["unknown"], x.want, x.unknown)
		}
		if all := strings.Join(notes, "\n"); x.note != "" && !strings.Contains(all, x.note) || x.note == "" && all != "" {
			t.Errorf("%s: 注記 %q", x.name, all)
		}
	}
}

// 再設定の起点: reset_endpoints を書いた時だけ見る。弱い印だけでは知らせず、重い操作が続いた件数だけを注記に出す。
func TestLoginFollowupProxyReset(t *testing.T) {
	heavy := heavyOp("email_change", 300)
	marks := []string{config.MarkNewSource, config.MarkProxyLabel}
	mark := proxied(newIP, cwlogs.FollowupProxyReset, 0)
	run := func(c LoginFollowup, seeds ...seed) (Observation, string) {
		obs, notes, _ := followRun(t, c, followStore(t, seeds...), appWindow, noAllowlist(t))
		return obs[resetKey], strings.Join(notes, "\n")
	}
	if o, _ := run(proxyCheck(t, true, marks...), freset(followUser, newIP, 0), proxyRead, mark, heavy); o.Severity != High || fmt.Sprint(o.Data["marks"]) != "[new_source proxy_label]" {
		t.Errorf("初めての会社と業者の印: %q %v", o.Severity, o.Data["marks"])
	}
	if o, _ := run(proxyCheck(t, true, marks...), freset(followUser, newIP, 0), proxyRead, proxied(newIP, "login", 0), heavy); o.Severity != Medium {
		t.Errorf("ログインに付いた印を、再設定に付けた: %q", o.Severity)
	}
	if o, _ := run(proxyCheck(t, true, marks...), freset(followUser, newIP, 0), heavy); o.Severity != Medium || !strings.Contains(fmt.Sprint(o.Data["unknown"]), config.MarkProxyLabel) {
		t.Errorf("読んでいない: %q %v", o.Severity, o.Data["unknown"])
	}
	// 口を書かなければ、印も「分からない」も出さない
	c := proxyCheck(t, true, marks...)
	c.Config.ResetEntries = nil
	if o, _ := run(c, freset(followUser, newIP, 0), mark, heavy); o.Severity != Medium || fmt.Sprint(o.Data["marks"]) != "[new_source]" || o.Data["unknown"] != nil {
		t.Errorf("口を書かない: %q %v", o.Severity, o.Data)
	}
	// 弱い印だけ
	home := proxied(homeIP, cwlogs.FollowupProxyReset, 0)
	const note = "弱い印だけが付いた再設定の後に重い操作が続いた物が 1 件"
	o, notes := run(proxyCheck(t, true, marks...), freset(followUser, homeIP, 0), proxyRead, home, heavy)
	if o.Severity != "" || !strings.Contains(notes, note) || strings.Contains(notes, followUser) || strings.Contains(notes, homeIP) {
		t.Errorf("弱い印だけ: %q %q", o.Severity, notes)
	}
	for name, seeds := range map[string][]seed{
		"操作が無い":   {freset(followUser, homeIP, 0), proxyRead, home},
		"印が無い":    {freset(followUser, homeIP, 0), proxyRead, heavy},
		"ログインの起点": {flogin(followUser, homeIP, 0), proxyRead, proxied(homeIP, "login", 0), heavy},
		"中がある":    {freset(followUser, newIP, 0), proxyRead, mark, heavy},
	} {
		if _, notes := run(proxyCheck(t, true, marks...), seeds...); strings.Contains(notes, "弱い印だけ") {
			t.Errorf("%s: %s", name, notes)
		}
	}
}

// いつもの送り元の表は、WAF の材料を読み終えるまで変えない。再設定でも、口を書いた時は待つ。
func TestLoginFollowupProxyWaits(t *testing.T) {
	marks := []string{config.MarkNewSource, config.MarkProxyLabel}
	for _, reset := range []bool{false, true} {
		for _, late := range []bool{false, true} {
			s := flogin(followUser, newIP, 0)
			if reset {
				s = freset(followUser, newIP, 0)
			}
			st := followStore(t, s)
			if late { // WAF の部品の 10 時の分を、まだ読んでいない事にする
				st = newStore(t)
				for _, x := range []seed{s, fprev(1), fparts("app", cwlogs.MetricFollowupParts, 8, 9, 10, 11, 12), fparts("waf", cwlogs.MetricWAFFollowupParts, 8, 9)} {
					x(metricSeed{st, t})
				}
			}
			_, _, rows := followRun(t, proxyCheck(t, true, marks...), st, appWindow, noAllowlist(t))
			if got := len(rows) > 0; got == late {
				t.Errorf("reset=%v late=%v: 表の行 %d", reset, late, len(rows))
			}
		}
	}
}
