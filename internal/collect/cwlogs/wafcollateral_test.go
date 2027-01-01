package cwlogs

import (
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
)

// WAF の巻き添えの時の値 (waf_collateral。ADR 0142 の 3・4 節)。値はすべて架空。実 AWS には接続しない (cwlogstest.Sim)。

// collMsg は WAF のログの @message (空白の無い JSON) のうち、要求のヘッダーの部分 (ほかの項目は省く)。headers は名前と値の組。
func collMsg(headers ...string) string {
	var h []string
	for i := 0; i+1 < len(headers); i += 2 {
		h = append(h, `{"name":"`+headers[i]+`","value":"`+headers[i+1]+`"}`)
	}
	return `{"httpRequest":{"headers":[` + strings.Join(h, ",") + `]}}`
}

// collEv は WAF のログ 1 行 (日は 2026-10-21)。msg は @message、country は国 (空なら無い)。
func collEv(hour, minute int, action, rule, method, uri, ip, msg, country string, n int, kv ...string) cwlogstest.Event {
	if msg != "" {
		kv = append(kv, "@message", msg)
	}
	if country != "" {
		kv = append(kv, "httpRequest.country", country)
	}
	e := wafEv(21, hour, "prod-waf", action, rule, "REGULAR", method, uri, ip, n, kv...)
	e.Time = e.Time.Add(time.Duration(minute) * time.Minute)
	return e
}

func collateralEvents() []cwlogstest.Event {
	sess := collMsg("host", "example.com", "cookie", "a=1; _example_session=abc")
	return []cwlogstest.Event{
		// 01 時: 止めてはいけない通知の入口を止めた (2 つの送り元)。同じパスへの GET は数えない (探りのことがある)
		collEv(1, 5, "BLOCK", "block-example", "POST", "/webhooks/payment", "192.0.2.10", "", "", 3),
		collEv(1, 6, "BLOCK", "block-example", "POST", "/webhooks/payment?x=1", "192.0.2.11", "", "", 1),
		collEv(1, 7, "BLOCK", "block-example", "GET", "/webhooks/payment", "192.0.2.12", "", "", 5),
		// 02 時: QR の画面に CAPTCHA を出した。.1 は次の時に解き、.2 は 06 時に解き、.3 は解かない
		collEv(2, 10, "CAPTCHA", "captcha-example", "GET", "/qr/123", "198.51.100.1", "", "", 1),
		collEv(2, 11, "CAPTCHA", "captcha-example", "GET", "/qr/124", "198.51.100.2", "", "", 2),
		collEv(2, 12, "CAPTCHA", "captcha-example", "GET", "/qr/125", "198.51.100.3", "", "", 1),
		collEv(3, 1, "ALLOW", "Default_Action", "GET", "/qr/123", "198.51.100.1", "", "", 1, "captchaResponse.solveTimestamp", "1792990000"),
		collEv(6, 1, "ALLOW", "Default_Action", "GET", "/qr/124", "198.51.100.2", "", "", 1, "captchaResponse.solveTimestamp", "1792990000"),
		// 種類が違う (Challenge のトークン) のは解いたと数えない
		collEv(3, 2, "ALLOW", "Default_Action", "GET", "/qr/125", "198.51.100.3", "", "", 1, "challengeResponse.solveTimestamp", "1792990000"),
		// 07 時: ログイン中らしい要求 (セッションの Cookie があり、国が当たる) を量のルールで止めた・CAPTCHA を出した
		collEv(7, 3, "BLOCK", "rate-example", "GET", "/home", "198.51.100.20", sess, "JP", 4),
		collEv(7, 4, "CAPTCHA", "rate-example", "GET", "/home", "198.51.100.21", sess, "JP", 1),
		// 入口にも当たる印のある要求は、入口に 1 度だけ数える
		collEv(7, 5, "CAPTCHA", "rate-example", "GET", "/qr/200", "198.51.100.27", sess, "JP", 1),
		// 数えない: 国が当たらない・Cookie が無い・名前の頭が違う・ほかのヘッダーの値に偽りの Cookie・ルールが違う
		collEv(7, 5, "BLOCK", "rate-example", "GET", "/home", "198.51.100.22", sess, "US", 2),
		collEv(7, 6, "BLOCK", "rate-example", "GET", "/home", "198.51.100.23", collMsg("host", "example.com"), "JP", 2),
		collEv(7, 7, "BLOCK", "rate-example", "GET", "/home", "198.51.100.24", collMsg("cookie", "x_example_session=1"), "JP", 2),
		collEv(7, 8, "BLOCK", "rate-example", "GET", "/home", "198.51.100.25", collMsg("x-note", `\"name\":\"cookie\",\"value\":\"_example_session=1`), "JP", 2),
		collEv(7, 9, "BLOCK", "block-example", "GET", "/home", "198.51.100.26", sess, "JP", 2),
	}
}

func collateralChecks(session bool) config.Checks {
	c := wafEquivChecks()
	c.WAFCollateral = config.WAFCollateral{
		Endpoints: []config.WAFCollateralEndpoint{
			{Name: "payment-notify", Method: "POST", Path: "/webhooks/payment", Severity: "high"},
			{Name: "qr", Methods: []string{"GET", "HEAD"}, Path: "/qr/:id", Severity: "medium"},
		},
		MinCount: 1,
	}
	if session {
		c.WAFCollateral.Session = config.WAFCollateralSession{Match: config.WAFCollateralCookieName, Cookie: "_example_session", Countries: []string{"JP"},
			Lines: []config.WAFCollateralLine{{Name: "rate", Rules: []string{"rate-example"}, MinIPs: 1, Severity: "medium"}}}
	}
	return c
}

// runCollateral は時の単位で読むソースを、10-21 の 00 時から 09:05 まで、2 回に分けて流す。
func runCollateral(t *testing.T, c config.Checks) (map[string]float64, *cwlogstest.Fake) {
	t.Helper()
	return runCollateralEvents(t, c, collateralEvents())
}

func runCollateralEvents(t *testing.T, c config.Checks, evs []cwlogstest.Event) (map[string]float64, *cwlogstest.Fake) {
	t.Helper()
	f := &cwlogstest.Fake{}
	sim := &cwlogstest.Sim{Events: evs}
	registerWAF(f, sim, wafPreds{c: c})
	f.On("as k by acl, grp, n", sim.Response(nil))
	src := wafSource()
	src.Collect, src.IngestDelay = config.CollectHourlyMode, 5*time.Minute
	col, err := New(src, c, f)
	if err != nil {
		t.Fatal(err)
	}
	col.Parts = &memParts{}
	col.Now = func() time.Time { return now.Add(5 * time.Minute) }
	got, _ := runHourly(t, col, DayStart(now), []time.Time{now.Add(-4 * time.Hour), now.Add(5 * time.Minute)})
	return got, f
}

func collateralMetrics(m map[string]float64) map[string]float64 {
	out := map[string]float64{}
	for k, v := range m {
		if p := strings.SplitN(k, "|", 3); strings.HasPrefix(p[1], "waf_collateral_") {
			out[p[1]+"|"+p[2]] = v
		}
	}
	return out
}

func TestWAFCollateralHours(t *testing.T) {
	got, _ := runCollateral(t, collateralChecks(true))
	want := map[string]float64{
		"waf_collateral_endpoint|payment-notify|BLOCK|block-example|01":     4,
		"waf_collateral_endpoint_ips|payment-notify|BLOCK|block-example|01": 2,
		// 出した送り元 3 のうち、.1 は次の時に解いた。.2 は次の時の後に解いた (解けなかったに数え、後で解いたにも数える)。.3 は解いていない
		"waf_collateral_endpoint|qr|CAPTCHA|captcha-example|02":                    4,
		"waf_collateral_endpoint_ips|qr|CAPTCHA|captcha-example|02":                3,
		"waf_collateral_endpoint_unsolved_ips|qr|CAPTCHA|captcha-example|02":       2,
		"waf_collateral_endpoint_solved_later_ips|qr|CAPTCHA|captcha-example|02":   1,
		"waf_collateral_session|rate|BLOCK|rate-example|07":                        4,
		"waf_collateral_session_ips|rate|BLOCK|rate-example|07":                    1,
		"waf_collateral_session|rate|CAPTCHA|rate-example|07":                      2,
		"waf_collateral_session_ips|rate|CAPTCHA|rate-example|07":                  2,
		"waf_collateral_session_unsolved_ips|rate|CAPTCHA|rate-example|07":         2,
		"waf_collateral_endpoint|qr|CAPTCHA|rate-example|07":                       1,
		"waf_collateral_endpoint_ips|qr|CAPTCHA|rate-example|07":                   1,
		"waf_collateral_endpoint_unsolved_ips|qr|CAPTCHA|rate-example|07":          1,
		"waf_collateral_endpoint_solved_later_ips|qr|CAPTCHA|rate-example|07":      0,
		"waf_collateral_session_solved_later_ips|rate|CAPTCHA|rate-example|07":     0,
		"waf_collateral_session_solved_elsewhere_ips|rate|CAPTCHA|rate-example|07": 0,
		"waf_collateral_session_excluded|rate|BLOCK|rate-example|07":               0,
		"waf_collateral_session_excluded_ips|rate|BLOCK|rate-example|07":           0,
		"waf_collateral_session_excluded|rate|CAPTCHA|rate-example|07":             0,
		"waf_collateral_session_excluded_ips|rate|CAPTCHA|rate-example|07":         0,
		"waf_collateral_session_block_ips|rate|07":                                 1,
		"waf_collateral_session_hour_ips|rate|07":                                  3,
	}
	for h := 0; h <= 8; h++ {
		want["waf_collateral_hours_read|"+hourKey(h)] = 0
	}
	if c := collateralMetrics(got); !reflect.DeepEqual(c, want) {
		t.Fatalf("時の値:\n%s", strings.Join(diffMetrics(c, want), "\n"))
	}
}

func hourKey(h int) string { return time.Date(2026, 1, 1, h, 0, 0, 0, time.UTC).Format("15") }

// 入口とラベルを書いても、session を書かなければ、クエリの文は 1 バイトも変わらない。日の値も変わらない。
// session を書くと 2' と 3' だけが変わり、本数と範囲は変わらない。日の値 (巻き添えの時の値のほか) も変わらない。
func TestWAFCollateralKeepsQueries(t *testing.T) {
	base, bf := runCollateral(t, wafEquivChecks())
	with, wf := runCollateral(t, collateralChecks(false))
	sess, sf := runCollateral(t, collateralChecks(true))
	if a, b := bf.Queries(), wf.Queries(); !reflect.DeepEqual(a, b) {
		t.Fatalf("session を書かないのにクエリが変わった:\n%v\n%v", a, b)
	}
	a, b := bf.Queries(), sf.Queries()
	if len(a) != len(b) {
		t.Fatalf("本数が変わった: %d → %d", len(a), len(b))
	}
	changed := 0
	for i := range a {
		if a[i] == b[i] {
			continue
		}
		changed++
		if !strings.Contains(a[i], blocksFilter) && !strings.Contains(a[i], challengesFilter) {
			t.Errorf("2' と 3' のほかが変わった: %s", a[i])
		}
		if strings.Contains(b[i], "_example_session=abc") || !strings.Contains(b[i], "ip, wc_sess, ") {
			t.Errorf("印の列: %s", b[i])
		}
	}
	if changed == 0 {
		t.Fatal("session を書いたのにクエリが変わらない")
	}
	if ra, rb := windows(bf, blocksFilter), windows(sf, blocksFilter); !reflect.DeepEqual(ra, rb) {
		t.Fatalf("範囲が変わった: %v %v", ra, rb)
	}
	for _, m := range []map[string]float64{with, sess} {
		for k := range m {
			if strings.Contains(k, "|waf_collateral_") {
				delete(m, k)
			}
		}
		if d := diffMetrics(m, base); len(d) > 0 {
			t.Errorf("日の値が変わった:\n%s", strings.Join(d, "\n"))
		}
	}
}

// 結果の行にも部品の行にも、Cookie の値とほかの Cookie を残さない (印だけ)。
func TestWAFCollateralNoCookieValues(t *testing.T) {
	c := collateralChecks(true)
	f := &cwlogstest.Fake{}
	sim := &cwlogstest.Sim{Events: collateralEvents()}
	registerWAF(f, sim, wafPreds{c: c})
	f.On("as k by acl, grp, n", sim.Response(nil))
	src := wafSource()
	src.Collect, src.IngestDelay = config.CollectHourlyMode, 5*time.Minute
	col, err := New(src, c, f)
	if err != nil {
		t.Fatal(err)
	}
	parts := &memParts{}
	col.Parts = parts
	col.Now = func() time.Time { return now.Add(5 * time.Minute) }
	runHourly(t, col, DayStart(now), []time.Time{now.Add(5 * time.Minute)})
	for _, q := range parts.m {
		for _, part := range q {
			for _, r := range part.rows {
				for k, v := range r {
					if strings.Contains(v, "abc") || strings.Contains(v, "a=1") || k == wcCookie || k == wcConcat || k == wcCountry {
						t.Fatalf("部品の行に Cookie が残った: %s=%s", k, v)
					}
				}
			}
		}
	}
}

// 時の単位で読まないソースは、巻き添えの時の値を作らない (時の軸が無い)。
func TestWAFCollateralDailySource(t *testing.T) {
	c := collateralChecks(true)
	f := &cwlogstest.Fake{}
	sim := &cwlogstest.Sim{Events: collateralEvents()}
	registerWAF(f, sim, wafPreds{c: c})
	f.On("as waf_ip_rate_p50", wafRateResp())
	col, err := New(wafSource(), c, f)
	if err != nil {
		t.Fatal(err)
	}
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: now.Add(-24 * time.Hour), To: now}, sink); err != nil {
		t.Fatal(err)
	}
	for k := range sink.metrics() {
		if strings.Contains(k, "waf_collateral_") {
			t.Fatalf("%s", k)
		}
	}
}

// Cookie の名前と国は、クエリの正規表現 /.../ から抜け出せない。印の行は改行で別の命令を足さない。
// 捕捉する名前は Cookie の名前の文字どおり (正規表現として広がらない)。stats の軸は印 (wc_sess) だけで、Cookie の値の列を作らない。
func FuzzWAFCollateralMark(f *testing.F) {
	for _, s := range [][2]string{{"_example_session", "JP"}, {"a.b", "US"}, {"a/b", "J/"}, {`a\`, `\`}, {"a)|(b", "JP|US"}, {"a\nb", "J\n"}, {".*", "[A-Z]"}, {"", ""}} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, cookie, country string) {
		for _, match := range config.WAFCollateralMatches {
			s := config.WAFCollateralSession{Match: match, Lines: []config.WAFCollateralLine{{Name: "x", MinIPs: 1, Severity: "high"}}}
			if match == config.WAFCollateralCookieName {
				if !config.ValidWAFCollateralCookie(cookie) {
					continue
				}
				s.Cookie = cookie
			}
			if country != "" {
				if !config.ValidWAFCollateralCountry(country) {
					continue
				}
				s.Countries = []string{country, "ZZ"}
			}
			lines, axis := sessionMark(s)
			if axis != ", "+wcMark || !strings.HasPrefix(lines, "\n| ") {
				t.Fatalf("%q %q", lines, axis)
			}
			doctor := WithCookieColumns("p\n| stats count(*) as lines_total by acl", s)
			if !strings.HasSuffix(doctor, " by acl") || strings.Count(doctor, "\n| stats ") != 1 {
				t.Fatalf("doctor: %q", doctor)
			}
			for _, l := range append(strings.Split(lines[1:], "\n"), strings.Split(doctor, "\n")[1:]...) {
				if strings.ContainsRune(l, '\r') {
					t.Fatalf("改行: %q", l)
				}
				i := strings.Index(l, " /")
				if !strings.HasPrefix(l, "| parse ") {
					if strings.Contains(l, "/") || !strings.HasPrefix(l, "| fields ") && !strings.HasPrefix(l, "| stats ") {
						t.Fatalf("parse でない行に /: %q", l)
					}
					continue
				}
				end := regexEnd(l[i+2:])
				if end < 0 || i+2+end+1 != len(l) {
					t.Fatalf("正規表現が行の終わりの前で閉じた: %q", l)
				}
				re, err := regexp.Compile(strings.ReplaceAll(l[i+2:i+2+end], `\/`, "/"))
				if err != nil {
					t.Fatalf("%q: %v", l, err)
				}
				var names []string
				for _, n := range re.SubexpNames() {
					if n != "" {
						names = append(names, n)
					}
				}
				if len(names) != 1 || !slices.Contains([]string{wcCookie, wcCountry, "wd_h", "wd_n"}, names[0]) {
					t.Fatalf("捕捉の名前: %v in %q", names, l)
				}
			}
			if match != config.WAFCollateralCookieName {
				continue
			}
			// 捕捉するのは Cookie の名前の文字どおりで、値は捕捉しない
			re := regexp.MustCompile(lines[strings.Index(lines, "/")+1 : strings.Index(lines, "=/")+1])
			msg := `{"httpRequest":{"headers":[{"name":"Cookie","value":"z=1; ` + cookie + `=secret"}]}}`
			m := re.FindStringSubmatch(msg)
			if m == nil || m[re.SubexpIndex(wcCookie)] != cookie {
				t.Fatalf("当たらない: %q %v", re, m)
			}
			if other := regexp.MustCompile(`[.]`).ReplaceAllString(cookie, "x"); other != cookie && re.MatchString(strings.Replace(msg, cookie+"=", other+"=", 1)) {
				t.Fatalf(". が任意の文字に当たった: %q", re)
			}
		}
	})
}

// session の数え方 (ADR 0157): exclude_paths のパスは数えず、別のパスで解いた送り元は解けなかったに数えない。どちらも数は残す。
// 入口 (endpoints) の数は変わらない。本物の巻き添え (画面が止まった・どこでも解けない) は今までどおり数える。
func TestWAFCollateralSessionExcludeAndElsewhere(t *testing.T) {
	sess := collMsg("cookie", "a=1; _example_session=abc")
	solved := []string{"challengeResponse.solveTimestamp", "1792990000"}
	evs := []cwlogstest.Event{
		// 02 時: 除くパスだけ (端末の自動の要求の BLOCK・アイコンへの Challenge)
		collEv(2, 1, "BLOCK", "rate-example", "GET", "/.well-known/passkey-endpoints", "198.51.100.1", sess, "JP", 2),
		collEv(2, 2, "CHALLENGE", "rate-example", "GET", "/apple-touch-icon-120x120.png", "198.51.100.2", sess, "JP", 3),
		// 除いた Challenge のうち、画面で解いた送り元は、除いた送り元に数えない (除かなくても鳴らない)
		collEv(2, 3, "CHALLENGE", "rate-example", "GET", "/favicon.ico", "198.51.100.10", sess, "JP", 1),
		collEv(2, 4, "ALLOW", "Default_Action", "GET", "/b", "198.51.100.10", "", "", 1, solved...),
		// 04 時: 画面に Challenge。.3 は同じ時に別のパスで解き、.4 は次の時に別のパスで解き、.5 は解かず、.6 は前の時に解いただけ、
		// .7 は 2 つ後の時に解き、.8 は種類の違うトークン
		collEv(3, 1, "ALLOW", "Default_Action", "GET", "/b", "198.51.100.6", sess, "JP", 1, solved...),
		collEv(4, 1, "CHALLENGE", "rate-example", "GET", "/a", "198.51.100.3", sess, "JP", 1),
		collEv(4, 1, "CHALLENGE", "rate-example", "GET", "/a", "198.51.100.4", sess, "JP", 1),
		collEv(4, 1, "CHALLENGE", "rate-example", "GET", "/a", "198.51.100.5", sess, "JP", 1),
		collEv(4, 1, "CHALLENGE", "rate-example", "GET", "/a", "198.51.100.6", sess, "JP", 1),
		collEv(4, 1, "CHALLENGE", "rate-example", "GET", "/a", "198.51.100.7", sess, "JP", 1),
		collEv(4, 1, "CHALLENGE", "rate-example", "GET", "/a", "198.51.100.8", sess, "JP", 1),
		collEv(4, 9, "ALLOW", "Default_Action", "GET", "/b", "198.51.100.3", "", "", 1, solved...),
		collEv(5, 9, "ALLOW", "Default_Action", "GET", "/b", "198.51.100.4", "", "", 1, solved...),
		collEv(6, 9, "ALLOW", "Default_Action", "GET", "/b", "198.51.100.7", "", "", 1, solved...),
		collEv(4, 9, "ALLOW", "Default_Action", "GET", "/b", "198.51.100.8", "", "", 1, "captchaResponse.solveTimestamp", "1792990000"),
		// 06 時: 画面の BLOCK と、除くパスの BLOCK が混ざる
		collEv(6, 1, "BLOCK", "rate-example", "GET", "/home", "198.51.100.1", sess, "JP", 4),
		collEv(6, 1, "BLOCK", "rate-example", "GET", "/favicon.ico", "198.51.100.9", sess, "JP", 7),
	}
	c := collateralChecks(true)
	// 除くパスと同じ glob を入口にも書いたら、入口は数える (利用者が名指ししている)
	c.WAFCollateral.Endpoints = []config.WAFCollateralEndpoint{{Name: "wk", Method: "GET", Path: "/.well-known/*", Severity: "high"}, {Name: "page", Method: "GET", Path: "/a", Severity: "high"}}
	c.WAFCollateral.Session.ExcludePaths = config.DefaultCollateralExcludePaths
	got, f := runCollateralEvents(t, c, evs)
	m := collateralMetrics(got)
	for k, want := range map[string]float64{
		"waf_collateral_session|rate|BLOCK|rate-example|02": 0, "waf_collateral_session_excluded|rate|BLOCK|rate-example|02": 2,
		"waf_collateral_session_excluded_ips|rate|BLOCK|rate-example|02": 1, "waf_collateral_session|rate|CHALLENGE|rate-example|02": 0,
		"waf_collateral_session_excluded|rate|CHALLENGE|rate-example|02": 4, "waf_collateral_session_excluded_ips|rate|CHALLENGE|rate-example|02": 1,
		"waf_collateral_session_hour_ips|rate|02": 0, "waf_collateral_session_block_ips|rate|02": 0,
		"waf_collateral_endpoint|wk|BLOCK|rate-example|02":          2,
		"waf_collateral_session_ips|rate|CHALLENGE|rate-example|04": 6, "waf_collateral_session_unsolved_ips|rate|CHALLENGE|rate-example|04": 4,
		"waf_collateral_session_solved_elsewhere_ips|rate|CHALLENGE|rate-example|04": 2, "waf_collateral_session_hour_ips|rate|04": 4,
		"waf_collateral_endpoint_unsolved_ips|page|CHALLENGE|rate-example|04": 6, // 入口は同じパスだけで見る (今までどおり)
		"waf_collateral_session|rate|BLOCK|rate-example|06":                   4, "waf_collateral_session_excluded|rate|BLOCK|rate-example|06": 7, "waf_collateral_session_hour_ips|rate|06": 1,
	} {
		if v, ok := m[k]; !ok || v != want {
			t.Errorf("%s = %v (%v), want %v", k, v, ok, want)
		}
	}
	// 何も除かない設定なら、除いたパスの要求も数える。流す文と、巻き添えのほかの日の値は変わらない (攻める側が除いたパスに寄せても、ほかの検査からは消えない)
	c.WAFCollateral.Session.ExcludePaths = []string{}
	all, f2 := runCollateralEvents(t, c, evs)
	if v := all["2026-10-21|waf_collateral_session|rate|BLOCK|rate-example|02"]; v != 2 {
		t.Errorf("除かないときの 02 時: %v", v)
	}
	if !reflect.DeepEqual(f.Queries(), f2.Queries()) {
		t.Error("exclude_paths で、流す文が変わった")
	}
	for _, x := range []map[string]float64{got, all} {
		for k := range x {
			if strings.Contains(k, "|waf_collateral_session") {
				delete(x, k)
			}
		}
	}
	if !reflect.DeepEqual(got, all) || len(got) == 0 {
		t.Errorf("session のほかの日の値が変わった:\n%s", strings.Join(diffMetrics(got, all), "\n"))
	}
}
