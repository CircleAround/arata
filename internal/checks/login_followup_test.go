package checks

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/iporgs"
	"github.com/CircleAround/arata/internal/ipranges"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// login_followup (ADR 0163)。値はすべて架空。ログインは 10-21 10:00:00 の user:42 で、秒はそこからの数。
//
//	198.51.100.0/24  会社 AS64500・JP (いつもの会社)。.128/25 はクラウドの範囲
//	203.0.113.0/24   会社 AS64501・JP (初めての会社)。.128/25 はクラウドの範囲
//	192.0.2.0/24     会社 AS64502・US (国の外)。.64/26 は中継の出口

const (
	homeIP        = "198.51.100.7"
	homeHostingIP = "198.51.100.200"
	newIP         = "203.0.113.9"
	newHostingIP  = "203.0.113.200"
	foreignIP     = "192.0.2.9"
	followRelayIP = "192.0.2.70"
	homeOrg       = "as64500"
	newOrg        = "as64501"
	followUser    = "user:42"
	followKey     = "user:42|2026-10-21"
	deviceOld     = "aaaaaaaaaaaaaaaa"
	deviceNew     = "bbbbbbbbbbbbbbbb"
)

var followT0 = time.Date(2026, 10, 21, 10, 0, 0, 0, time.UTC)

func sec(s int) int64 { return followT0.Unix() + int64(s) }

func followOrgs(t testing.TB) *iporgs.Table {
	t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n# %s\n", iporgs.Header, iporgs.Attribution)
	for _, d := range []string{iporgs.DatasetASN, iporgs.DatasetCountry} {
		fmt.Fprintf(&b, "#source\t%s\t2026-10\t%s-2026-10.csv.gz\t%s\n", d, d, strings.Repeat("a", 64))
	}
	b.WriteString("#names\n64500\tExample Net A\n64501\tExample Net B\n64502\tExample Net C\n#ipv4\n" +
		"192.0.2.0\t64502\tUS\n192.0.2.255\t\t\n198.51.100.0\t64500\tJP\n198.51.100.255\t\t\n203.0.113.0\t64501\tJP\n203.0.113.255\t\t\n#ipv6\n2001:db8::\t64500\tJP\n2001:db9::\t\t\n")
	tb, err := iporgs.Parse(strings.NewReader(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	return tb
}

func followRanges(t testing.TB) *ipranges.Table {
	t.Helper()
	sha := strings.Repeat("a", 64)
	tb, err := ipranges.Parse(strings.NewReader(ipranges.Header + "\n" +
		"#source\taws\tsyncToken=1\t2026-10-01\tip-ranges.json\t" + sha + "\n" +
		"#source\tazure\tchangeNumber=1\t2026-10-01\tServiceTags_Public_20261001.json\t" + sha + "\n" +
		"#source\ticloud_relay\tfetched=2026-10-01\t2026-10-01\tegress-ip-ranges.csv\t" + sha + "\n" +
		"#source\ttor_exit\tfetched=2026-10-01\t2026-10-01\ttorbulkexitlist\t" + sha + "\n" +
		"aws\tap-northeast-1\t198.51.100.128/25\n" +
		"azure\t\t203.0.113.128/25\n" +
		"icloud_relay\tJP\t192.0.2.64/26\n" +
		"tor_exit\t\t192.0.2.200/32\n"))
	if err != nil {
		t.Fatal(err)
	}
	return tb
}

// followCheck は marks だけを見る検査 (空なら全部)。重い操作はメールとパスワードの変更、軽い操作は支払い (1 回) と取り消し (5 回。いつもの送り元なら数えない)。
func followCheck(t testing.TB, marks ...string) LoginFollowup {
	c := config.DefaultChecks().LoginFollowup
	if len(marks) == 0 {
		// proxy_label は材料の要る設定 (proxy_labels) と一緒に login_followup_proxy_test.go で見る
		marks = slices.DeleteFunc(slices.Clone(config.LoginFollowupMarks), func(m string) bool { return m == config.MarkProxyLabel })
	}
	c.Sources, c.Marks, c.Countries, c.MinFailures, c.FailureWindow = []string{"app"}, marks, []string{"JP"}, 3, "10m"
	c.Heavy = []string{"email_change", "password_change"}
	c.Light = []config.LoginFollowupLight{{Name: "payment", Path: "/pay", MinCount: 1}, {Name: "cancel", Path: "/orders/:id", MinCount: 5, SkipKnown: true}}
	return LoginFollowup{Config: c, Risk: loginCheck().Config, WAF: config.SignupWAF{Sources: []string{"waf"}, CreationPaths: []string{"/users"}},
		Orgs: followOrgs(t), Ranges: followRanges(t)}
}

func fput(m metricSeed, at int64, source, metric, key string, v float64) {
	m.put(time.Unix(at, 0).UTC().Format(record.DateLayout), source, metric, key, v)
}

func flogin(user, ip string, s int) seed {
	return func(m metricSeed) {
		fput(m, sec(s), "app", cwlogs.MetricFollowupLogins, fmt.Sprintf("%s|%s|%d", user, ip, sec(s)), float64(sec(s)))
	}
}

func fop(metric, user, name string, from, to int, n float64) seed {
	return func(m metricSeed) {
		key := fmt.Sprintf("%s|%s|%d|%d", user, name, sec(from), sec(to))
		if name == "" {
			key = fmt.Sprintf("%s|%d|%d", user, sec(from), sec(to))
		}
		fput(m, sec(from), "app", metric, key, n)
	}
}

func heavyOp(kind string, s int) seed {
	return fop(cwlogs.MetricFollowupHeavy, followUser, kind, s, s, 1)
}
func lightOp(name string, from, to int, n float64) seed {
	return fop(cwlogs.MetricFollowupLight, followUser, name, from, to, n)
}
func fails(from, to int, n float64) seed {
	return fop(cwlogs.MetricFollowupFails, followUser, "", from, to, n)
}

// fprev は、その日より前の最後の活動の日 (days 日前。0 は記録なし、負は分からない)。
func fprev(days int) seed {
	return func(m metricSeed) {
		v := float64(days)
		if days > 0 {
			v = float64(followT0.AddDate(0, 0, -days).Truncate(24 * time.Hour).Unix())
		}
		fput(m, sec(0), "app", cwlogs.MetricFollowupPrev, followUser, v)
	}
}

// fparts は source の、10-21 の hours の時の部品 (読み終えた時)。
func fparts(source, metric string, hours ...int) seed {
	return func(m metricSeed) {
		for _, h := range hours {
			at := time.Date(2026, 10, 21, h, 0, 0, 0, time.UTC).Unix()
			fput(m, at, source, metric, strconv.FormatInt(at, 10), 60)
		}
	}
}

// leak は、送り元 ip の、ログインの分の、漏れたパスワードの印の付いた POST。
func leak(ip string) seed { return post(ip, 0, 1) }

func fdevice(ip, dev string) seed {
	return func(m metricSeed) {
		fput(m, sec(0), "waf", cwlogs.MetricWAFFollowupJA4, fmt.Sprintf("%s|%d|%s", ip, sec(0), dev), 1)
	}
}

// 3 人が同じ送り元から 10 分の中にログインする。
func sharedBy(ip string) seed {
	return func(m metricSeed) {
		flogin("user:50", ip, -120)(m)
		flogin("user:51", ip, 200)(m)
	}
}

func usRow(user, org, device string, first, last int64) store.UserSource {
	return store.UserSource{Source: "app", User: user, Org: org, Device: device, FirstSeen: first, LastSeen: last}
}

// followStore は、表が 60 日前に始まり、user:42 がいつもの会社 (と端末 deviceOld) を 30 日前から使っているストア。前の活動の日は前の日。10-21 の 8〜12 時は読み終えている。
func followStore(t testing.TB, seeds ...seed) *store.Dir {
	t.Helper()
	st := newStore(t.(*testing.T))
	day := int64(86400)
	rows := []store.UserSource{usRow("user:1", "as64999", "", sec(0)-60*day, sec(0)-60*day),
		usRow(followUser, homeOrg, "", sec(0)-30*day, sec(0)-day), usRow(followUser, homeOrg, deviceOld, sec(0)-30*day, sec(0)-day)}
	if err := st.PutUserSources(context.Background(), rows, store.UserSourceOptions{}); err != nil {
		t.Fatal(err)
	}
	all := append([]seed{fprev(1), fparts("app", cwlogs.MetricFollowupParts, 8, 9, 10, 11, 12), fparts("waf", cwlogs.MetricWAFFollowupParts, 8, 9, 10, 11, 12)}, seeds...)
	for _, s := range all {
		s(metricSeed{st, t})
	}
	return st
}

func noAllowlist(t testing.TB) *allowlist.List {
	t.Helper()
	al, err := allowlist.Parse([]byte("shared_sources:\n  - cidr: 2001:db8:9::/48\n    note: 試験の会場\n    approved_by: alice\n    approved_at: 2026-10-01\n"))
	if err != nil {
		t.Fatal(err)
	}
	return al
}

func followRun(t testing.TB, c LoginFollowup, st *store.Dir, w collect.Window, al *allowlist.List) (map[string]Observation, []string, []store.UserSource) {
	t.Helper()
	obs, notes, rows, err := c.EvaluateLearning(context.Background(), st, w, al)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Observation{}
	for _, o := range obs {
		out[o.Key] = o
	}
	return out, notes, rows
}

// followSev は、user:42 が ip から 0 秒にログインし、seeds が重なった時の重大度 (出なければ空)。
func followSev(t *testing.T, c LoginFollowup, ip string, seeds ...seed) Severity {
	t.Helper()
	st := followStore(t, append([]seed{flogin(followUser, ip, 0)}, seeds...)...)
	obs, _, _ := followRun(t, c, st, appWindow, noAllowlist(t))
	return obs[followKey].Severity
}

// 1 節の表の全部の組。
func TestLoginFollowupTable(t *testing.T) {
	heavy, pay := heavyOp("email_change", 300), lightOp("payment", 300, 300, 1)
	threeFails := fails(-200, -20, 3)
	for _, x := range []struct {
		name  string
		marks []string
		ip    string
		seeds []seed
		want  [3]Severity // 重い操作・軽い操作・操作なし
	}{
		{"強が 1 つ", []string{config.MarkForeign}, foreignIP, nil, [3]Severity{High, High, ""}},
		{"中が 2 つ", []string{config.MarkNewSource, config.MarkAfterFailures}, newIP, []seed{threeFails}, [3]Severity{High, High, ""}},
		{"中 1 つと弱", []string{config.MarkNewSource, config.MarkHosting}, newHostingIP, nil, [3]Severity{High, Medium, ""}},
		{"中 1 つだけ", []string{config.MarkNewSource}, newIP, nil, [3]Severity{Medium, "", ""}},
		{"弱だけ", []string{config.MarkHosting}, homeHostingIP, nil, [3]Severity{"", "", ""}},
		{"印なし", nil, homeIP, nil, [3]Severity{"", "", ""}},
	} {
		for i, op := range [][]seed{{heavy}, {pay}, nil} {
			if got := followSev(t, followCheck(t, x.marks...), x.ip, append(append([]seed(nil), x.seeds...), op...)...); got != x.want[i] {
				t.Errorf("%s・%s: %q, want %q", x.name, []string{"重い操作", "軽い操作", "操作なし"}[i], got, x.want[i])
			}
		}
	}
}

// 中の印は、どれも 1 つでは high にしない (重い操作で medium、軽い操作では出さない)。2 つ目の中の印が重なれば high、弱い印が重なれば重い操作で high。
func TestLoginFollowupEveryMiddleMark(t *testing.T) {
	heavy, pay := heavyOp("password_change", 600), lightOp("payment", 600, 600, 1)
	mid := map[string]struct {
		ip    string
		seeds []seed
	}{
		config.MarkNewSource:     {newIP, nil},
		config.MarkDormant:       {homeIP, []seed{fprev(45)}},
		config.MarkAfterFailures: {homeIP, []seed{fails(-300, -10, 4)}},
		config.MarkLeaked:        {homeIP, []seed{leak(homeIP)}},
		config.MarkSharedLogin:   {homeIP, []seed{sharedBy(homeIP)}},
	}
	for name, m := range mid {
		c := followCheck(t)
		if got := followSev(t, c, m.ip, append([]seed{heavy}, m.seeds...)...); got != Medium {
			t.Errorf("%s + 重い操作: %q, want medium", name, got)
		}
		if got := followSev(t, c, m.ip, append([]seed{pay}, m.seeds...)...); got != "" {
			t.Errorf("%s + 軽い操作: %q, want 出さない", name, got)
		}
		// 2 つ目の中の印 (失敗の続き。after_failures 自身には漏れた印) が重なれば high
		second, ip := fails(-300, -10, 4), m.ip
		if name == config.MarkAfterFailures {
			second = leak(ip)
		}
		for opName, op := range map[string]seed{"重い操作": heavy, "軽い操作": pay} {
			if got := followSev(t, c, ip, append([]seed{op, second}, m.seeds...)...); got != High {
				t.Errorf("%s + 中の印 + %s: %q, want high", name, opName, got)
			}
		}
	}
	// 弱い印 (クラウドの範囲) が重なれば、重い操作で high、軽い操作は medium
	c := followCheck(t)
	if got := followSev(t, c, homeHostingIP, heavy, leak(homeHostingIP)); got != High {
		t.Errorf("leaked + hosting + 重い操作: %q", got)
	}
	if got := followSev(t, c, homeHostingIP, pay, leak(homeHostingIP)); got != Medium {
		t.Errorf("leaked + hosting + 軽い操作: %q", got)
	}
}

// 正規の形で high を出さない (Issue の受け入れの条件)。同じ形でも、印が重なれば high になる。
func TestLoginFollowupLegitimate(t *testing.T) {
	c := followCheck(t)
	pay, cancel := lightOp("payment", 120, 120, 1), lightOp("cancel", 100, 900, 50)
	for _, x := range []struct {
		name  string
		ip    string
		seeds []seed
		want  Severity
	}{
		{"漏れた印 + いつもの送り元 + 支払い", homeIP, []seed{leak(homeIP), pay}, ""},
		{"打ち間違いの後の、本人のパスワードの変更", homeIP, []seed{fails(-90, -15, 3), heavyOp("password_change", 240)}, Medium},
		{"家庭・会社の共有の出口 (同じ送り元から 3 人)", homeIP, []seed{sharedBy(homeIP), heavyOp("email_change", 240)}, Medium},
		{"引っ越し (初めての会社 + 重い操作)", newIP, []seed{heavyOp("email_change", 240)}, Medium},
		{"引っ越し (初めての会社 + 支払い)", newIP, []seed{pay}, ""},
		{"いつもの送り元からの大量の取り消し", homeIP, []seed{cancel}, ""},
		{"いつもの送り元からの大量の取り消し (漏れた印と失敗の続きが付いても、取り消しは数えない)", homeIP, []seed{cancel, leak(homeIP), fails(-90, -15, 3)}, ""},
		{"業者の回線だけ", homeHostingIP, []seed{heavyOp("email_change", 240), pay, cancel}, ""},
		{"中継の出口 (多数の利用者が共有する) からの 3 人", followRelayIP, []seed{sharedBy(followRelayIP)}, ""},
	} {
		if got := followSev(t, c, x.ip, x.seeds...); got != x.want {
			t.Errorf("%s: %q, want %q", x.name, got, x.want)
		}
	}
	// 同じ形に印が重なれば high
	for _, x := range []struct {
		name  string
		ip    string
		seeds []seed
	}{
		{"漏れた印 + 初めての会社 + 支払い", newIP, []seed{leak(newIP), pay}},
		{"失敗の続き + 漏れた印 + パスワードの変更", homeIP, []seed{fails(-90, -15, 3), leak(homeIP), heavyOp("password_change", 240)}},
		{"同じ送り元から 3 人 + 初めての会社 + メールの変更", newIP, []seed{sharedBy(newIP), heavyOp("email_change", 240)}},
		{"初めての会社 + 長く動きの無かった利用者 + 重い操作", newIP, []seed{fprev(90), heavyOp("email_change", 240)}},
		{"初めての会社 + 失敗の続き + 大量の取り消し", newIP, []seed{fails(-90, -15, 3), cancel}},
		{"国の外 + 大量の取り消し", foreignIP, []seed{cancel}},
		{"業者の回線 + 初めての会社 + 重い操作", newHostingIP, []seed{heavyOp("email_change", 240)}},
	} {
		if got := followSev(t, c, x.ip, x.seeds...); got != High {
			t.Errorf("%s: %q, want high", x.name, got)
		}
	}
	// 家庭・会社の出口を shared_sources に書けば、印にしない
	al, err := allowlist.Parse([]byte("shared_sources:\n  - cidr: 198.51.100.0/24\n    note: 会社の出口\n    approved_by: alice\n    approved_at: 2026-10-01\n"))
	if err != nil {
		t.Fatal(err)
	}
	st := followStore(t, flogin(followUser, homeIP, 0), sharedBy(homeIP), heavyOp("email_change", 240))
	if obs, _, _ := followRun(t, c, st, appWindow, al); len(obs) != 0 {
		t.Errorf("shared_sources の送り元: %v", obs)
	}
	// 国の外でも、その利用者のいつもの送り元なら付けない (海外に住む利用者)
	st = followStore(t, flogin(followUser, foreignIP, 0), heavyOp("email_change", 240))
	if err := st.PutUserSources(context.Background(), []store.UserSource{usRow(followUser, "as64502", "", sec(0)-20*86400, sec(0)-86400)}, store.UserSourceOptions{}); err != nil {
		t.Fatal(err)
	}
	if obs, _, _ := followRun(t, c, st, appWindow, noAllowlist(t)); len(obs) != 0 {
		t.Errorf("いつもの国の外の送り元: %v", obs)
	}
}

// 操作は時刻の窓 [T, T + follow_window] で数える。行の幅が窓をまたぐ時は、確かに入る数 (下限) と入りうる数 (上限) を出し、high は下限で決まる時だけ。
func TestLoginFollowupWindow(t *testing.T) {
	c := followCheck(t, config.MarkForeign)
	for _, x := range []struct {
		name  string
		seeds []seed
		want  Severity
	}{
		{"ログインの前の操作は数えない", []seed{heavyOp("email_change", -30)}, ""},
		{"ログインと同じ秒の操作は数える (見落とさない向き)", []seed{heavyOp("email_change", 0)}, High},
		{"窓の終わりの秒まで数える", []seed{heavyOp("email_change", 3600)}, High},
		{"窓を過ぎた操作は数えない", []seed{heavyOp("email_change", 3601)}, ""},
		{"行の幅がログインをまたぐ (最後の 1 回は確かに後)", []seed{fop(cwlogs.MetricFollowupHeavy, followUser, "email_change", -600, 600, 2)}, High},
		{"行の幅が窓の全部を覆う (前か後かを決められない)", []seed{fop(cwlogs.MetricFollowupHeavy, followUser, "email_change", -600, 4000, 2)}, Medium},
		{"軽い操作: 確かに窓に入る数が min_count に届かない", []seed{fop(cwlogs.MetricFollowupLight, followUser, "cancel", -600, 600, 9)}, Medium},
		{"軽い操作: 入りうる数も min_count に届かない", []seed{lightOp("cancel", 10, 600, 4)}, ""},
		{"軽い操作: 2 つの行を足して届く", []seed{lightOp("cancel", 10, 600, 3), lightOp("cancel", 700, 900, 2)}, High},
	} {
		st := followStore(t, append([]seed{flogin(followUser, foreignIP, 0)}, x.seeds...)...)
		obs, _, _ := followRun(t, c, st, appWindow, noAllowlist(t))
		o := obs[followKey]
		if o.Severity != x.want {
			t.Errorf("%s: %q, want %q", x.name, o.Severity, x.want)
		}
		if unknown, _ := o.Data["unknown"].(map[string]any); (unknown["order"] == true) != (x.want == Medium) {
			t.Errorf("%s: unknown = %v", x.name, o.Data["unknown"])
		}
	}
	// 同じ部品・同じ送り元の 2 回のログインは 1 行にまとまる (最初と最後の秒)。最後のログインの後の窓も数える
	twice := func(first, last int) seed {
		return func(m metricSeed) {
			fput(m, sec(first), "app", cwlogs.MetricFollowupLogins, fmt.Sprintf("%s|%s|%d", followUser, foreignIP, sec(first)), float64(sec(last)))
		}
	}
	short := c
	short.Config.FollowWindow = "10m"
	for _, x := range []struct {
		name  string
		c     LoginFollowup
		login seed
		op    seed
		want  Severity
		min   float64
	}{
		{"10:01 と 10:59 にログインし、11:30 に変えた (2 回目の 31 分後)", c, twice(60, 3540), heavyOp("email_change", 5400), High, 1},
		{"最後のログインの窓の終わりの秒まで数える", c, twice(60, 3540), heavyOp("email_change", 3540+3600), High, 1},
		{"最後のログインの窓を過ぎた操作は数えない", c, twice(60, 3540), heavyOp("email_change", 3540+3601), "", 0},
		{"窓が部品より短い: 最初のログインの窓の中", short, twice(60, 3000), heavyOp("email_change", 300), High, 1},
		{"窓が部品より短い: 最後のログインの窓の中", short, twice(60, 3000), heavyOp("email_change", 3300), High, 1},
		{"窓が部品より短い: 2 つの窓の間 (途中のログインの後かもしれない)", short, twice(60, 3000), heavyOp("email_change", 1800), Medium, 0},
		{"窓が部品より短い: 行の幅の両端が別々の窓に入る (どちらの端も確か)", short, twice(60, 3000), fop(cwlogs.MetricFollowupHeavy, followUser, "email_change", 300, 3300, 3), High, 2},
		{"ログインが 1 回の行は、間を作らない", short, twice(60, 60), heavyOp("email_change", 1800), "", 0},
	} {
		obs, _, _ := followRun(t, x.c, followStore(t, x.login, x.op), appWindow, noAllowlist(t))
		o := obs[followKey]
		if o.Severity != x.want {
			t.Errorf("%s: %q, want %q", x.name, o.Severity, x.want)
			continue
		}
		if x.want == "" {
			continue
		}
		counts, _ := o.Data["counts"].(map[string]any)
		got, _ := counts["email_change"].(map[string]any)
		if unknown, _ := o.Data["unknown"].(map[string]any); got["min"] != x.min || (unknown["order"] == true) != (x.want == Medium) {
			t.Errorf("%s: counts = %v, unknown = %v", x.name, o.Data["counts"], o.Data["unknown"])
		}
	}
	// 日をまたぐ窓: 23:50 のログインの後、次の日の 00:20 の操作。Key はログインの日
	late := 13*3600 + 50*60
	st := followStore(t, flogin(followUser, foreignIP, late), heavyOp("email_change", late+1800), fparts("app", cwlogs.MetricFollowupParts, 23), func(m metricSeed) {
		at := time.Date(2026, 10, 22, 0, 0, 0, 0, time.UTC).Unix()
		fput(m, at, "app", cwlogs.MetricFollowupParts, strconv.FormatInt(at, 10), 60)
	})
	obs, _, rows := followRun(t, c, st, collect.Window{From: now, To: now.Add(24 * time.Hour)}, noAllowlist(t))
	if o := obs[followKey]; o.Severity != High || len(obs) != 1 || len(rows) != 1 || rows[0].CleanFrom != store.UserSourceHeld {
		t.Fatalf("日をまたぐ窓: %v %+v", obs, rows)
	}
	// 窓の取り方 (1 時間・24 時間) を変えても、同じ日を 2 度評価しても、答えは同じ
	st = followStore(t, flogin(followUser, foreignIP, 0), heavyOp("email_change", 300))
	var want string
	for i, w := range []collect.Window{appWindow, {From: followT0.Add(time.Hour), To: followT0.Add(2 * time.Hour)}, {From: followT0.Add(2 * time.Hour), To: followT0.Add(135 * time.Minute)}, appWindow} {
		obs, _, rows := followRun(t, c, st, w, noAllowlist(t))
		got := fmt.Sprintf("%v %v %+v", obs[followKey].Severity, obs[followKey].Data, rows)
		if i == 0 {
			want = got
			if err := st.PutUserSources(context.Background(), rows, store.UserSourceOptions{}); err != nil {
				t.Fatal(err)
			}
		} else if got != want && !strings.HasPrefix(want, strings.TrimSuffix(got, "[]")) {
			t.Errorf("窓 %d: %s\nwant %s", i, got, want)
		}
		if len(obs) != 1 {
			t.Errorf("窓 %d: %v", i, obs)
		}
	}
}

// data は、印・操作・数の下限と上限を持つ。個人を特定する値 (メールアドレスなど) は持たない。
func TestLoginFollowupData(t *testing.T) {
	st := followStore(t, flogin(followUser, newIP, 0), flogin(followUser, newIP, 30), leak(newIP), heavyOp("email_change", 300), lightOp("cancel", 400, 800, 6))
	obs, _, _ := followRun(t, followCheck(t), st, appWindow, noAllowlist(t))
	o := obs[followKey]
	d := o.Data
	if o.Severity != High || fmt.Sprint(d["marks"]) != "[new_source leaked]" || fmt.Sprint(d["actions"]) != "[cancel email_change]" || d["stage"] != 1 || d["logins"] != 2 ||
		d["login_at"] != "2026-10-21T10:00:00Z" || d["source_org"] != newOrg || d["country"] != "JP" || d["ip"] != newIP ||
		fmt.Sprint(d["counts"]) != "map[cancel:map[max:6 min:6] email_change:map[max:1 min:1]]" || d["unknown"] != nil {
		t.Fatalf("%v %v", o.Severity, d)
	}
	ev := EvidenceOf(o)
	if fmt.Sprint(ev.Sets["marks"]) != "[leaked new_source]" || fmt.Sprint(ev.Sets["actions"]) != "[cancel email_change]" {
		t.Fatalf("証拠: %+v", ev)
	}
}

// 分からない事は印にしない (軽い側に倒さず、data の unknown に書く)。
func TestLoginFollowupUnknown(t *testing.T) {
	heavy := heavyOp("email_change", 300)
	// 表が若い (始まりから min_history_days 未満): 初めての会社とは言えない
	young := func(t *testing.T, seeds ...seed) *store.Dir {
		st := newStore(t)
		if err := st.PutUserSources(context.Background(), []store.UserSource{usRow("user:1", "as64999", "", sec(0)-3*86400, sec(0)-3*86400)}, store.UserSourceOptions{}); err != nil {
			t.Fatal(err)
		}
		for _, s := range append([]seed{fparts("app", cwlogs.MetricFollowupParts, 9, 10, 11), fparts("waf", cwlogs.MetricWAFFollowupParts, 9, 10, 11), flogin(followUser, newIP, 0), fprev(1)}, seeds...) {
			s(metricSeed{st, t})
		}
		return st
	}
	c := followCheck(t)
	obs0, notes0, _ := followRun(t, c, young(t, heavy), appWindow, noAllowlist(t))
	if len(obs0) != 0 || len(notes0) != 1 || !strings.Contains(notes0[0], "2026-10-18 に始まった。2026-10-25 まで new_source は分からない") {
		t.Errorf("若い表: %v %v", obs0, notes0)
	}
	obs, _, _ := followRun(t, c, young(t, heavy, leak(newIP)), appWindow, noAllowlist(t))
	if o := obs[followKey]; o.Severity != Medium || fmt.Sprint(o.Data["unknown"]) != "map[marks:[new_source]]" {
		t.Errorf("若い表 + 漏れた印: %v %v", o.Severity, o.Data)
	}
	// 表が空 (まだ 1 度も書いていない) でも同じ
	empty := newStore(t)
	for _, s := range []seed{fparts("app", cwlogs.MetricFollowupParts, 9, 10, 11), flogin(followUser, newIP, 0), heavy} {
		s(metricSeed{empty, t})
	}
	if obs, _, _ := followRun(t, followCheck(t, config.MarkNewSource), empty, appWindow, noAllowlist(t)); len(obs) != 0 {
		t.Errorf("空の表: %v", obs)
	}
	// 行の上限で古い行を消した利用者: 表に無い会社は「初めて」と言えない
	st := followStore(t, flogin(followUser, newIP, 0), heavy)
	if err := st.PutUserSources(context.Background(), []store.UserSource{usRow(followUser, "as64800", "", sec(0)-9*86400, sec(0)-8*86400), usRow(followUser, "as64801", "", sec(0)-9*86400, sec(0)-7*86400)},
		store.UserSourceOptions{Now: sec(0) - 86400, MaxPerUser: 2}); err != nil {
		t.Fatal(err)
	}
	if obs, _, _ := followRun(t, c, st, appWindow, noAllowlist(t)); len(obs) != 0 {
		t.Errorf("上限で消した利用者: %v", obs)
	}
	// 会社と国の表を読めない: new_source・foreign は分からない。注記に出す
	c.Orgs = nil
	obs, notes, rows := followRun(t, c, followStore(t, flogin(followUser, foreignIP, 0), heavy, fails(-90, -15, 3)), appWindow, noAllowlist(t))
	if o := obs[followKey]; o.Severity != Medium || fmt.Sprint(o.Data["unknown"]) != "map[marks:[foreign new_source]]" || len(rows) != 0 || !slices.ContainsFunc(notes, func(n string) bool { return strings.Contains(n, "ip_orgs") }) {
		t.Errorf("表なし: %v %v %v %v", o.Severity, o.Data, rows, notes)
	}
	// 前の活動の日が分からない・記録が無い: dormant にしない
	c = followCheck(t, config.MarkDormant, config.MarkAfterFailures)
	for _, days := range []int{0, -1} {
		obs, _, _ := followRun(t, c, followStore(t, flogin(followUser, homeIP, 0), heavy, fails(-90, -15, 3), fprev(days)), appWindow, noAllowlist(t))
		if o := obs[followKey]; o.Severity != Medium || fmt.Sprint(o.Data["unknown"]) != "map[marks:[dormant]]" {
			t.Errorf("前の活動の日 %d: %v %v", days, o.Severity, o.Data)
		}
	}
	// 後の窓を読み終えていない・行の上限で切れた: 分かった分で知らせ、data に書く。表は変えない
	st = newStore(t)
	for _, s := range []seed{fparts("app", cwlogs.MetricFollowupParts, 9, 10), flogin(followUser, foreignIP, 1800), heavyOp("email_change", 2400), func(m metricSeed) {
		fput(m, sec(0), "app", cwlogs.MetricFollowupTruncated, strconv.FormatInt(sec(0), 10), 1)
	}} {
		s(metricSeed{st, t})
	}
	obs, notes, rows = followRun(t, followCheck(t, config.MarkForeign), st, appWindow, noAllowlist(t))
	if o := obs[followKey]; o.Severity != High || fmt.Sprint(o.Data["unknown"]) != "map[follow_unread:true truncated:true]" || len(rows) != 0 ||
		!slices.ContainsFunc(notes, func(n string) bool { return strings.Contains(n, "行の上限") }) {
		t.Errorf("読み終えていない窓: %v %v %v %v", o.Severity, o.Data, rows, notes)
	}
}

// 端末の形 (new_device): いつもの会社の、初めての端末の形は弱い印。端末の形を 1 つも覚えていない会社・WAF に端末の形が無い時は分からない。
func TestLoginFollowupDevice(t *testing.T) {
	c := followCheck(t)
	heavy := heavyOp("email_change", 300)
	for _, x := range []struct {
		name    string
		seeds   []seed
		want    Severity
		unknown string
	}{
		{"いつもの端末", []seed{leak(homeIP), fdevice(homeIP, deviceOld)}, Medium, "<nil>"},
		{"初めての端末 + 漏れた印", []seed{leak(homeIP), fdevice(homeIP, deviceNew)}, High, "<nil>"},
		{"同じ送り元・同じ分に、いつもの端末と初めての端末 (どちらが本人か分からない。付けない)", []seed{leak(homeIP), fdevice(homeIP, deviceNew), fdevice(homeIP, deviceOld)}, Medium, "<nil>"},
		{"WAF に端末の形が無い", []seed{leak(homeIP)}, Medium, "map[marks:[new_device]]"},
		{"同じ送り元・同じ分に、初めての端末が 2 種類 (1 つに決まらない。分からない)", []seed{leak(homeIP), fdevice(homeIP, deviceNew), fdevice(homeIP, "cccccccccccccccc")}, Medium, "map[marks:[new_device]]"},
		{"初めての端末だけ (弱い印だけ)", []seed{fdevice(homeIP, deviceNew)}, "", ""},
	} {
		st := followStore(t, append([]seed{flogin(followUser, homeIP, 0), heavy}, x.seeds...)...)
		obs, _, _ := followRun(t, c, st, appWindow, noAllowlist(t))
		o := obs[followKey]
		if o.Severity != x.want || x.want != "" && fmt.Sprint(o.Data["unknown"]) != x.unknown {
			t.Errorf("%s: %q %v", x.name, o.Severity, o.Data["unknown"])
		}
	}
	// 端末の形を 1 つも覚えていない会社 (new_device を後から書いた設定): 分からない
	st := followStore(t, flogin(followUser, homeIP, 0), heavy, leak(homeIP), fdevice(homeIP, deviceNew))
	if err := st.PutUserSources(context.Background(), []store.UserSource{{Source: "app", User: followUser, Org: homeOrg, Device: deviceOld, LastSeen: sec(0) - 86400, CleanFrom: store.UserSourceHeld}}, store.UserSourceOptions{}); err != nil {
		t.Fatal(err)
	}
	obs, _, _ := followRun(t, c, st, appWindow, noAllowlist(t))
	if o := obs[followKey]; o.Severity != Medium || fmt.Sprint(o.Data["unknown"]) != "map[marks:[new_device]]" {
		t.Errorf("端末の行の無い会社: %q %v", o.Severity, o.Data)
	}
	// 指摘にならないログインは、端末の形を覚える
	st = followStore(t, flogin(followUser, homeIP, 0), fdevice(homeIP, deviceNew))
	_, _, rows := followRun(t, c, st, appWindow, noAllowlist(t))
	if !slices.ContainsFunc(rows, func(r store.UserSource) bool {
		return r.Device == deviceNew && r.Org == homeOrg && r.FirstSeen == sec(0)
	}) {
		t.Errorf("端末の形を覚えていない: %+v", rows)
	}
	// 1 つに決まらない時は覚えない
	st = followStore(t, flogin(followUser, homeIP, 0), fdevice(homeIP, deviceNew), fdevice(homeIP, "cccccccccccccccc"))
	_, _, rows = followRun(t, c, st, appWindow, noAllowlist(t))
	if slices.ContainsFunc(rows, func(r store.UserSource) bool { return r.Device != "" }) {
		t.Errorf("1 つに決まらない端末の形を覚えた: %+v", rows)
	}
}

// 表の行 (会社 org、端末なし) を rows から探す。
func orgRow(rows []store.UserSource, org string) (store.UserSource, bool) {
	i := slices.IndexFunc(rows, func(r store.UserSource) bool { return r.User == followUser && r.Org == org && r.Device == "" })
	if i < 0 {
		return store.UserSource{}, false
	}
	return rows[i], true
}

func dayWindow(day int) collect.Window {
	from := time.Date(2026, 10, day, 12, 0, 0, 0, time.UTC)
	return collect.Window{From: from.Add(-24 * time.Hour), To: from}
}

// 指摘にしたログインの会社は「止め」になり、同じ会社からの要求が続いても「いつもの」にならない。後の、指摘にならないログインで数え直しが始まる。
// 引っ越した本人 (初めての会社 + 重い操作) は medium が 1 回で、毎日は鳴らない。
func TestLoginFollowupHoldAndLearn(t *testing.T) {
	ctx := context.Background()
	c := followCheck(t)
	day := 86400
	opts := store.UserSourceOptions{}
	partsOn := func(d int) seed {
		return func(m metricSeed) {
			for h := 8; h <= 12; h++ {
				at := time.Date(2026, 10, d, h, 0, 0, 0, time.UTC).Unix()
				fput(m, at, "app", cwlogs.MetricFollowupParts, strconv.FormatInt(at, 10), 60)
				fput(m, at, "waf", cwlogs.MetricWAFFollowupParts, strconv.FormatInt(at, 10), 60)
			}
		}
	}
	run := func(st *store.Dir, d int) map[string]Observation {
		t.Helper()
		obs, _, rows := followRun(t, c, st, dayWindow(d), noAllowlist(t))
		if err := st.PutUserSources(ctx, rows, opts); err != nil {
			t.Fatal(err)
		}
		return obs
	}
	row := func(st *store.Dir) store.UserSource {
		t.Helper()
		rows, _, err := st.UserSources(ctx, "app", []string{followUser})
		if err != nil {
			t.Fatal(err)
		}
		r, _ := orgRow(rows, newOrg)
		return r
	}
	touch := func(st *store.Dir, from, to int) {
		t.Helper()
		if err := st.TouchUserSources(ctx, "app", []store.UserSourceSeen{{User: followUser, Org: newOrg, First: sec(from), Last: sec(to)}}, opts); err != nil {
			t.Fatal(err)
		}
	}
	// 1 日目: 初めての会社からログインし、メールを変える → medium。行は止め
	st := followStore(t, flogin(followUser, newIP, 0), heavyOp("email_change", 300))
	touch(st, 5, 3000) // 収集が、ログイン中の要求で行を作っている
	if obs := run(st, 22); obs[followKey].Severity != Medium {
		t.Fatalf("1 日目: %v", obs)
	}
	if r := row(st); r.FirstSeen != 0 || r.CleanFrom != store.UserSourceHeld {
		t.Fatalf("止めていない: %+v", r)
	}
	// 同じ会社からの要求だけが 3 日続く (ログインし直さない): 「いつもの」にならない
	touch(st, 4000, 3*day)
	if r := row(st); r.FirstSeen != 0 || r.CleanFrom != store.UserSourceHeld || r.LastSeen != sec(3*day) {
		t.Fatalf("要求で育った: %+v", r)
	}
	// 4 日目 (10-24): 同じ会社からログインし、また重い操作 → まだ初めての会社 (medium)
	for _, s := range []seed{partsOn(24), flogin(followUser, newIP, 3*day), heavyOp("password_change", 3*day+200)} {
		s(metricSeed{st, t})
	}
	if obs := run(st, 25); obs["user:42|2026-10-24"].Severity != Medium {
		t.Fatalf("居座った後のログイン: %v", obs)
	}
	// 5 日目 (10-25): 同じ会社からログインし、重い操作は無い → 指摘にならない。ここから数え直す
	for _, s := range []seed{partsOn(25), flogin(followUser, newIP, 4*day)} {
		s(metricSeed{st, t})
	}
	if obs := run(st, 26); obs["user:42|2026-10-25"].Severity != "" || obs["user:42|2026-10-24"].Severity != Medium {
		t.Fatalf("操作の無いログイン (前の日の指摘は、そのまま): %v", obs)
	}
	if r := row(st); r.FirstSeen != sec(4*day) || r.CleanFrom != sec(4*day) {
		t.Fatalf("数え直していない: %+v", r)
	}
	// 止めを外した時より前の要求を後から読んでも、first_seen は前へ戻らない
	touch(st, 2*day, 4*day+500)
	if r := row(st); r.FirstSeen != sec(4*day) {
		t.Fatalf("前へ戻った: %+v", r)
	}
	// 同じ回をもう 1 度評価しても、表は同じ
	run(st, 26)
	if r := row(st); r.FirstSeen != sec(4*day) || r.CleanFrom != sec(4*day) {
		t.Fatalf("2 度目の評価で変わった: %+v", r)
	}
	// 7 日目 (10-27): known_after (24h) を過ぎた。同じ会社からの重い操作は、もう指摘にならない (毎日は鳴らない)
	for _, s := range []seed{partsOn(27), flogin(followUser, newIP, 6*day), heavyOp("email_change", 6*day+200)} {
		s(metricSeed{st, t})
	}
	if obs := run(st, 28); len(obs) != 0 {
		t.Fatalf("いつものになった後: %v", obs)
	}

	// 指摘にならないログインは、その時から覚える。known_after の前は、まだ初めて
	st = followStore(t, flogin(followUser, newIP, 0), flogin(followUser, newIP, 6*3600), heavyOp("email_change", 6*3600+100), fparts("app", cwlogs.MetricFollowupParts, 13, 14, 15, 16, 17), fparts("waf", cwlogs.MetricWAFFollowupParts, 13, 14, 15, 16, 17))
	obs, _, rows := followRun(t, c, st, dayWindow(22), noAllowlist(t))
	if r, ok := orgRow(rows, newOrg); obs[followKey].Severity != Medium || !ok || r.CleanFrom != store.UserSourceHeld {
		t.Fatalf("6 時間後のログイン: %v %+v", obs, rows)
	}
	// source_ips の送り元からのログインは指摘にしない (表は育てる)
	al, err := allowlist.Parse([]byte("source_ips:\n  - cidr: 203.0.113.0/24\n    note: 本社\n"))
	if err != nil {
		t.Fatal(err)
	}
	st = followStore(t, flogin(followUser, newIP, 0), heavyOp("email_change", 300))
	obs, _, rows = followRun(t, c, st, dayWindow(22), al)
	if r, ok := orgRow(rows, newOrg); len(obs) != 0 || !ok || r.FirstSeen != sec(0) || r.CleanFrom != 0 {
		t.Fatalf("source_ips の送り元: %v %+v", obs, rows)
	}
	// 後の窓を読み終えていないログインは、表を変えない (判定は出す)。読み終えないまま前の日になったら、注記に数を出す
	st = newStore(t)
	for _, s := range []seed{fparts("app", cwlogs.MetricFollowupParts, 9, 10), flogin(followUser, newIP, 1800)} {
		s(metricSeed{st, t})
	}
	if err := st.PutUserSources(ctx, []store.UserSource{usRow("user:1", "as64999", "", sec(0)-60*int64(day), sec(0)-60*int64(day))}, opts); err != nil {
		t.Fatal(err)
	}
	_, notes, rows := followRun(t, c, st, dayWindow(22), noAllowlist(t))
	if len(rows) != 0 || len(notes) != 0 {
		t.Fatalf("読み終えていない: %+v %v", rows, notes)
	}
	_, notes, rows = followRun(t, c, st, collect.Window{From: time.Date(2026, 10, 22, 12, 0, 0, 0, time.UTC), To: time.Date(2026, 10, 22, 13, 0, 0, 0, time.UTC)}, noAllowlist(t))
	if len(rows) != 0 || len(notes) != 1 || !strings.Contains(notes[0], "1 件") {
		t.Fatalf("前の日になった: %+v %v", rows, notes)
	}
}

// login_waf_risk と同じ出来事を 2 件にしない: この回に login_waf_risk が走り、同じ Key で同じかそれより重い観測を出す時だけ、出さない。表の更新はする。
func TestLoginFollowupTwin(t *testing.T) {
	risk := loginCheck()
	base := []seed{flogin(followUser, newIP, 0), leak(newIP), heavyOp("email_change", 300),
		func(m metricSeed) {
			m.put("2026-10-21", "app", cwlogs.MetricLoginIDs, followUser+"|"+newIP+"|"+unix(loginAt(0)), float64(loginAt(0).Unix()))
		}}
	riskHigh := func(m metricSeed) {
		m.put("2026-10-21", "app", cwlogs.MetricLoginWrites, followUser+"|"+newIP+"|email_change|"+unix(loginAt(5))+"|"+unix(loginAt(5)), 1)
	}
	for _, x := range []struct {
		name  string
		twin  bool
		seeds []seed
		want  Severity
	}{
		{"login_waf_risk が high を出す", true, []seed{riskHigh}, ""},
		{"login_waf_risk は low (こちらが重い)", true, nil, High},
		{"login_waf_risk がこの回に走らない (設定には在る)", false, []seed{riskHigh}, High},
	} {
		c := followCheck(t)
		if x.twin {
			c.Twin = &risk
		}
		st := followStore(t, append(append([]seed(nil), base...), x.seeds...)...)
		other, _, err := risk.EvaluateWithNotes(context.Background(), st, dayWindow(22), noAllowlist(t))
		if err != nil || len(other) != 1 || other[0].Key != followKey || (other[0].Severity == High) != (len(x.seeds) > 0) {
			t.Fatalf("%s: login_waf_risk の観測が比べになっていない: %v %v", x.name, other, err)
		}
		obs, _, rows := followRun(t, c, st, dayWindow(22), noAllowlist(t))
		if obs[followKey].Severity != x.want {
			t.Errorf("%s: %q, want %q", x.name, obs[followKey].Severity, x.want)
		}
		if r, ok := orgRow(rows, newOrg); !ok || r.CleanFrom != store.UserSourceHeld {
			t.Errorf("%s: 出さない時も、表は止める: %+v", x.name, rows)
		}
	}
	// Registry: この回に走る時だけ渡す
	cfg := config.DefaultChecks()
	cfg.LoginFollowup, cfg.LoginWAFRisk, cfg.SignupWAF = followCheck(t).Config, risk.Config, risk.WAF
	for _, runs := range []bool{true, false} {
		r := NewRegistryFor(cfg)
		r.SetFollowupTwin(runs)
		c, _ := r.Get(loginFollowupName)
		if got := c.(LoginFollowup).Twin != nil; got != runs {
			t.Errorf("SetFollowupTwin(%v): %v", runs, got)
		}
	}
}

// 上限で残さなかったログイン・端末の形は、注記に出す (窓の日だけ)。
func TestLoginFollowupNotes(t *testing.T) {
	st := followStore(t, func(m metricSeed) {
		m.put("2026-10-21", "app", cwlogs.MetricFollowupLoginsDropped, "", 12)
		m.put("2026-10-21", "waf", cwlogs.MetricWAFFollowupDropped, "", 3)
		m.put("2026-10-19", "app", cwlogs.MetricFollowupLoginsDropped, "", 5)
	})
	_, notes, _ := followRun(t, followCheck(t), st, appWindow, noAllowlist(t))
	if len(notes) != 2 || !strings.Contains(notes[0], "max_logins_per_day") || !strings.Contains(notes[1], "端末の形") {
		t.Fatalf("%v", notes)
	}
	var c LoginFollowup
	if c.Disabled() == "" {
		t.Fatal("ソースが空なら動かない")
	}
	if obs, notes, rows, err := c.EvaluateLearning(context.Background(), st, appWindow, nil); err != nil || obs != nil || notes != nil || rows != nil {
		t.Fatalf("%v %v %v %v", obs, notes, rows, err)
	}
}

// 日の値の key と値はログ由来 (ADR 0041)。任意の key・値から判定する。
// 守る規則:
//   - パニックしない。観測の Key は <kind>:<id>|<日> の形、重大度は medium か high だけ、印は設定に書いた語だけ
//   - 表の行は、どれも形の正しい利用者・会社・端末の形で、このソースの行だけ
func FuzzLoginFollowup(f *testing.F) {
	f.Add("user:42|203.0.113.9|1792576800", float64(1792576800), "user:42|email_change|1792577100|1792577100", 1.0, "user:42|1792576700|1792576790", 3.0)
	f.Add("user:42|192.0.2.9|1792576800", float64(1792580000), "user:42|cancel|1792576000|1792590000", 50.0, "user:42|0|-1", -3.0)
	f.Add("a|b|c", 0.0, "|||", 1e300, "user:42|x|y", 1.0)
	f.Add("user:42|bad ip|1792576800", float64(1), "user:42|email_change|1792577100", 1.0, "", 0.0)
	c := aloneCheck(f, config.FollowupAlone{Marks: []string{config.MarkNewSource, config.MarkAfterFailures}, MinFailures: 1, Severity: "medium"})
	c.Config.Reset = true
	al := noAllowlist(f)
	f.Fuzz(func(t *testing.T, login string, last float64, op string, n float64, fail string, fn float64) {
		st, err := store.Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		ctx := context.Background()
		_ = st.PutUserSources(ctx, []store.UserSource{usRow("user:1", "as64999", "", sec(0)-60*86400, sec(0)-60*86400)}, store.UserSourceOptions{})
		for _, m := range []record.Metric{
			{Metric: cwlogs.MetricFollowupLogins, Key: login, Value: last}, {Metric: cwlogs.MetricFollowupHeavy, Key: op, Value: n},
			{Metric: cwlogs.MetricFollowupResets, Key: login, Value: last}, {Metric: cwlogs.MetricFollowupResetSelf, Key: op, Value: fn},
			{Metric: cwlogs.MetricFollowupLight, Key: op, Value: n}, {Metric: cwlogs.MetricFollowupFails, Key: fail, Value: fn},
			{Metric: cwlogs.MetricFollowupPrev, Key: login, Value: fn}, {Metric: cwlogs.MetricFollowupParts, Key: fail, Value: n},
			{Metric: cwlogs.MetricFollowupParts, Key: strconv.FormatInt(sec(0), 10), Value: 120}, {Metric: cwlogs.MetricFollowupTruncated, Key: op, Value: 1},
			{Metric: cwlogs.MetricWAFFollowupJA4, Source: "waf", Key: login, Value: n}, {Metric: cwlogs.MetricWAFFollowupParts, Source: "waf", Key: fail, Value: fn},
		} {
			m.Date, m.From = "2026-10-21", record.KindHTTPUserActivity
			if m.Source == "" {
				m.Source = "app"
			}
			if err := st.UpsertMetric(ctx, m); err != nil {
				t.Skip() // ストアが受けない値 (NaN など) は、収集も置けない
			}
		}
		obs, _, rows, err := c.EvaluateLearning(ctx, st, appWindow, al)
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range obs {
			user, date, ok := strings.Cut(strings.TrimSuffix(strings.TrimSuffix(o.Key, "|alone"), "|reset"), "|")
			if !ok || !validUserKey(user) || date != "2026-10-21" || o.Severity != Medium && o.Severity != High {
				t.Fatalf("観測の形: %+v", o)
			}
			for _, m := range o.Data["marks"].([]string) {
				if !slices.Contains(config.LoginFollowupMarks, m) {
					t.Fatalf("知らない印: %s", m)
				}
			}
		}
		for _, r := range rows {
			if r.Source != "app" || !store.ValidUserSource(r.User, r.Org, r.Device) || r.Org == store.UserSourceEvicted || r.LastSeen <= 0 || r.FirstSeen < 0 {
				t.Fatalf("表の行の形: %+v", r)
			}
		}
	})
}

// 前の活動の記録が無い人 (#406)。記録の始まりから dormant_days が過ぎていれば休眠と読む。
func TestLoginFollowupDormantWithoutRecord(t *testing.T) {
	c := followCheck(t, config.MarkDormant, config.MarkAfterFailures)
	since := func(name string, days int) seed {
		return func(m metricSeed) {
			fput(m, sec(0), "app", name, "", float64(followT0.AddDate(0, 0, -days).Truncate(24*time.Hour).Unix()))
		}
	}
	rec, reg := cwlogs.MetricFollowupRecordSince, cwlogs.MetricFollowupSignupSince
	const newcomer = "登録しただけの新しい人かもしれない"
	for _, x := range []struct {
		name  string
		seeds []seed
		want  string
		maybe bool // 新しい人かもしれない、と出す
	}{
		{"記録の始まりから 30 日。登録の日も 30 日残してある", []seed{fprev(0), since(rec, 30), since(reg, 30)}, "marked", false},
		{"登録の日を残し始めて 29 日", []seed{fprev(0), since(rec, 200), since(reg, 29)}, "marked", true},
		{"登録の日を残し始めた日", []seed{fprev(0), since(rec, 200), since(reg, 0)}, "marked", true},
		{"記録の始まりから 29 日", []seed{fprev(0), since(rec, 29), since(reg, 29)}, "unknown", false},
		{"始まりの日が読めない", []seed{fprev(0)}, "unknown", false},
		{"登録の行を読まないソース", []seed{fprev(0), since(rec, 200)}, "unknown", false},
		{"前の活動が分からない", []seed{fprev(-1), since(rec, 200), since(reg, 200)}, "unknown", false},
		{"前の活動か登録が 29 日前", []seed{fprev(29), since(rec, 200), since(reg, 10)}, "none", false},
		{"前の活動か登録が 30 日前", []seed{fprev(30), since(rec, 200), since(reg, 10)}, "marked", false},
	} {
		obs, _, _ := followRun(t, c, followStore(t, append([]seed{flogin(followUser, homeIP, 0), heavyOp("email_change", 240), fails(-90, -15, 3)}, x.seeds...)...), appWindow, noAllowlist(t))
		o := obs[followKey]
		got := "none"
		if slices.Contains(o.Data["marks"].([]string), config.MarkDormant) {
			got = "marked"
		} else if o.Data["unknown"] != nil {
			got = "unknown"
		}
		if got != x.want || (got == "marked") != (o.Severity == High) {
			t.Errorf("%s: %s %s, want %s", x.name, got, o.Severity, x.want)
		}
		if (o.Data["dormant_unrecorded"] == true) != x.maybe || strings.Contains(o.Summary, newcomer) != x.maybe {
			t.Errorf("%s: 新しい人かもしれない事: %v %s", x.name, o.Data["dormant_unrecorded"], o.Summary)
		}
	}
}
