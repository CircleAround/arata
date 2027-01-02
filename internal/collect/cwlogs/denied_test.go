package cwlogs

import (
	"context"
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// endpoint_denied_spike の材料 (クエリ B の束の拒否の行。ADR 0112 の 2 節・5 節)。値はすべて架空。実 AWS には接続しない (cwlogstest.Sim)。

func deniedConfig() config.EndpointDeniedSpike {
	return config.EndpointDeniedSpike{Sources: []string{"web"}, Statuses: []int{401, 403, 422},
		Groups: []config.DeniedGroup{
			{Name: "login", Paths: []string{"/users/sign_in", "/api/v1/sessions"}, Methods: []string{"POST"}},
			{Name: "app_api", Paths: []string{"/api/v1/**"}},
		}}
}

func deniedChecks(signup bool) config.Checks {
	c := checksCfg()
	if signup {
		c = signupChecks()
	}
	c.EndpointDeniedSpike = deniedConfig()
	return c
}

// deniedPred はクエリ B の filter (登録の成功の条件 or 束の拒否の条件) を Go で書いたもの (Sim は複合の filter を読まないので、テストが渡す)。
func deniedPred(c config.Checks, statusCol string) func(map[string]string) bool {
	signup := signupPred(c.SignupBurst)
	return func(f map[string]string) bool {
		if c.SignupBurst.CountsPaths("web") && signup(f) {
			return true
		}
		if !intIn(f[statusCol], c.EndpointDeniedSpike.Statuses) {
			return false
		}
		for _, g := range c.EndpointDeniedSpike.Groups {
			for _, pt := range g.PathParts() {
				if len(pt.Methods) > 0 && !strIn(f["method"], pt.Methods) {
					continue
				}
				for _, p := range pt.Paths {
					if regexp.MustCompile(partPathRegex("", p, pt.AnyExtension)).MatchString(f["path"]) {
						return true
					}
				}
			}
		}
		return false
	}
}

func TestDeniedQueryShape(t *testing.T) {
	nginx, _ := ProfileFor(nginxSource())
	alb := nginxSource()
	alb.Format = config.FormatALBAccess
	albP, _ := ProfileFor(alb)

	// 束が無ければ、B は今までの形のまま (登録の部品の行を変えない)
	c := signupChecks()
	old, _ := SignupPathsQuery(nginx, c.SignupBurst)
	q, err := BQuery(nginx, "web", c)
	if err != nil || q.Query != old.Query {
		t.Fatalf("束の無い B が変わった: %v\n%s", err, q.Query)
	}

	// 束だけ (登録を数えないソース): 登録の印は無い
	q, err = BQuery(nginx, "web", deniedChecks(false))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"status in [401, 403, 422]", `parse path /^(?<ed0>\/)`, `parse path /^(?<ed1>\/)`,
		"| stats count(*) as " + signupHits + " by bin(1m) as t, ip, status, method, ed0, ed1", "| sort " + signupHits + " desc", "| limit 10000"} {
		if !strings.Contains(q.Query, want) {
			t.Errorf("束だけの B に %q が無い:\n%s", want, q.Query)
		}
	}
	if strings.Contains(q.Query, "s_mark") || q.Name != SignupPartsQuery {
		t.Fatalf("束だけの B:\n%s", q.Query)
	}

	// 登録と束の両方: 登録の行を先に並べる 1 つのキー
	q, err = BQuery(nginx, "web", deniedChecks(true))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"count(s_m) as s_mark", "| fields coalesce(s_mark, 0) * 1000000000 + " + signupHits + " as rk", "| sort rk desc",
		`path like /^\/users\/?([?#].*)?$/`, "status in [401, 403, 422]"} {
		if !strings.Contains(q.Query, want) {
			t.Errorf("両方の B に %q が無い:\n%s", want, q.Query)
		}
	}

	// ALB はターゲットのステータスで数える
	q, err = BQuery(albP, "web", deniedChecks(false))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(q.Query, "app_status in [401, 403, 422]") || !strings.Contains(q.Query, "by bin(1m) as t, ip, app_status, method,") {
		t.Fatalf("ALB の B:\n%s", q.Query)
	}

	// 同じパスの束は、印を 1 つにする (同じ正規表現の parse を 2 度当てると Insights が断る)
	c = deniedChecks(false)
	c.EndpointDeniedSpike.Groups = append(c.EndpointDeniedSpike.Groups, config.DeniedGroup{Name: "login_get", Paths: []string{"/users/sign_in", "/api/v1/sessions"}, Methods: []string{"GET"}})
	q, _ = BQuery(nginx, "web", c)
	if strings.Count(q.Query, "parse path /^(?<ed") != 2 {
		t.Fatalf("同じパスの束の印:\n%s", q.Query)
	}
	(&cwlogstest.Sim{}).Rows(q.Query, now, now, nil)

	// request_lines でも Sim が読める
	rq, err := BQuery(mustProfile(t, railsSource()), "web", deniedChecks(false))
	if err != nil {
		t.Fatal(err)
	}
	(&cwlogstest.Sim{}).Rows(rq.Query, now, now, nil)
}

var deniedNow = time.Date(2026, 10, 21, 12, 3, 0, 0, time.UTC)

func deniedEvents() []cwlogstest.Event {
	at := func(h, m int) time.Time { return time.Date(2026, 10, 21, h, m, 0, 0, time.UTC) }
	var ev []cwlogstest.Event
	// 10:20〜10:39 に 20 の送り元からログインの 401 (送り元を替える形)
	for i := 0; i < 20; i++ {
		ev = append(ev, nginxEv(at(10, 20+i), "203.0.113."+strconv.Itoa(10+i), "POST", "/users/sign_in", 401, "Browser/1", 2))
	}
	ev = append(ev,
		// 末尾の / も同じ入口
		nginxEv(at(10, 25), "203.0.113.10", "POST", "/users/sign_in/", 401, "Browser/1", 1),
		// /api/v1/sessions は app_api にも当たるが、先に書いた login に入れる
		nginxEv(at(10, 40), "198.51.100.1", "POST", "/api/v1/sessions", 422, "App/1", 3),
		nginxEv(at(11, 5), "198.51.100.2", "GET", "/api/v1/items/9", 403, "App/1", 4),
		// GET のログインは login の外。app_api でもない
		nginxEv(at(10, 30), "198.51.100.3", "GET", "/users/sign_in", 401, "Browser/1", 5),
		// 数えないステータス・束の外のパス
		nginxEv(at(10, 30), "198.51.100.4", "POST", "/users/sign_in", 404, "Browser/1", 5),
		nginxEv(at(10, 30), "198.51.100.4", "POST", "/admin", 401, "Browser/1", 5),
		// allowlist の source_ips は数えない。shared_sources は 1 つの送り元
		nginxEv(at(11, 10), "192.0.2.1", "GET", "/api/v1/items", 401, "App/1", 7),
		nginxEv(at(11, 10), "192.0.2.129", "GET", "/api/v1/items", 401, "App/1", 1),
		nginxEv(at(11, 11), "192.0.2.130", "GET", "/api/v1/items", 401, "App/1", 1),
		// 登録の成功 (signup_burst の行)
		nginxEv(at(10, 21), "203.0.113.7", "POST", "/users", 201, "Browser/1", 3),
		nginxEv(at(10, 22), "203.0.113.7", "POST", "/users", 422, "Browser/1", 1), // /users は束に無い
	)
	return ev
}

// deniedSourceKey は架空の allowlist: 192.0.2.1 は source_ips、192.0.2.128/25 は shared_sources。
func deniedSourceKey(ip string, _ time.Time) (string, bool) {
	switch {
	case ip == "192.0.2.1":
		return "", false
	case strings.HasPrefix(ip, "192.0.2.1") && len(ip) == len("192.0.2.129"):
		return "192.0.2.128/25", true
	}
	return ip, true
}

func deniedCollector(t *testing.T, c config.Checks, src config.Source, parts *memParts, kinds ...record.Kind) (*Collector, *cwlogstest.Fake) {
	t.Helper()
	sim := &cwlogstest.Sim{Events: deniedEvents()}
	f := &cwlogstest.Fake{}
	statusCol := "status"
	if src.Format == config.FormatALBAccess {
		statusCol = "app_status"
	}
	f.On("as "+signupHits, sim.Response(deniedPred(c, statusCol)))
	src.IngestDelay = 2 * time.Minute
	col, err := New(src, c, f)
	if err != nil {
		t.Fatal(err)
	}
	col.Sleep = func(context.Context, time.Duration) error { return nil }
	col.Now = func() time.Time { return deniedNow }
	col.Parts = parts
	col.DeniedSource = deniedSourceKey
	sel := map[record.Kind]bool{}
	for _, k := range kinds {
		sel[k] = true
	}
	col.Select(sel)
	return col, f
}

func TestCollectDenied(t *testing.T) {
	col, f := deniedCollector(t, deniedChecks(false), nginxSource(), &memParts{}, record.KindHTTPDenied)
	if got := col.Yields(); len(got) != 1 || got[0] != record.KindHTTPDenied {
		t.Fatalf("Yields = %v", got)
	}
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: deniedNow.Add(-time.Hour), To: deniedNow}, sink); err != nil {
		t.Fatal(err)
	}
	if n := len(f.Queries()); n != 12 {
		t.Fatalf("queries = %d, want 12 (00:00〜11:00)", n)
	}
	m := sink.metrics()
	day := "2026-10-21"
	for k, want := range map[string]float64{
		day + "|" + MetricDeniedHours + "|":                      12,
		day + "|" + MetricDeniedDay + "|login":                   44, // 40 + 末尾の / 1 + sessions 3
		day + "|" + MetricDeniedSourcesDay + "|login":            21,
		day + "|" + MetricDeniedStatus + "|login|401":            41,
		day + "|" + MetricDeniedStatus + "|login|422":            3,
		day + "|" + MetricDeniedDay + "|app_api":                 6, // 403 4 + shared 2 (source_ips の 7 は数えない)
		day + "|" + MetricDeniedSourcesDay + "|app_api":          2, // 198.51.100.2 と shared の束 1 つ
		day + "|" + MetricDeniedStatus + "|app_api|403":          4,
		day + "|" + MetricDeniedStatus + "|app_api|401":          2,
		day + "|" + MetricDeniedWindow + "|login|10:00":          44,
		day + "|" + MetricDeniedWindowSources + "|login|10:00":   21,
		day + "|" + MetricDeniedWindowPerSource + "|login|10:00": 3,
		day + "|" + MetricDeniedWindow + "|app_api|11:00":        6,
		day + "|" + MetricDeniedWindow + "|app_api|10:00":        4, // 1 時間の部品は正時の窓だけ。10:00 の窓に 11:05 は入らない → 下で確かめる
		day + "|" + MetricDeniedWindowMax + "|login":             44,
		day + "|" + MetricDeniedWindowAt + "|login":              float64(time.Date(2026, 10, 21, 10, 0, 0, 0, time.UTC).Unix()),
		day + "|" + MetricDeniedTruncated + "|":                  0,
	} {
		if k == day+"|"+MetricDeniedWindow+"|app_api|10:00" {
			if _, ok := m[k]; ok {
				t.Errorf("1 時間の部品で、10:00 の窓に 11:05 を入れた: %v", m[k])
			}
			continue
		}
		if got, ok := m[k]; !ok || got != want {
			t.Errorf("%s = %v (ok %v), want %v", k, got, ok, want)
		}
	}
	for _, r := range sink.recs {
		mm := r.(record.Metric)
		if mm.From != record.KindHTTPDenied {
			t.Fatalf("From = %q", mm.From)
		}
		if strings.Contains(mm.Key, "203.0.113.") || strings.Contains(mm.Key, "198.51.100.") || strings.Contains(mm.Key, "192.0.2.") {
			t.Fatalf("IP を key に残した: %+v", mm)
		}
	}
}

// 15 分の部品では、60 分の窓を 15 分の格子で滑らせる (ADR 0101 の 2 節)。
func TestCollectDeniedQuarterWindows(t *testing.T) {
	src := nginxSource()
	src.Parts = "15m"
	col, _ := deniedCollector(t, deniedChecks(false), src, &memParts{}, record.KindHTTPDenied)
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: deniedNow.Add(-time.Hour), To: deniedNow}, sink); err != nil {
		t.Fatal(err)
	}
	m := sink.metrics()
	day := "2026-10-21"
	// 10:15 の窓 [10:15, 11:15) は login の 44 と、app_api の 4 + 2
	for k, want := range map[string]float64{
		day + "|" + MetricDeniedWindow + "|login|10:15":   44,
		day + "|" + MetricDeniedWindow + "|login|10:30":   44 - 2*10 - 1, // 10:30 より前の 10 分 (20 件) と末尾の / (10:25) を除く
		day + "|" + MetricDeniedWindow + "|app_api|10:15": 6,
		day + "|" + MetricDeniedWindow + "|app_api|11:00": 6,
	} {
		if got, ok := m[k]; !ok || got != want {
			t.Errorf("%s = %v (ok %v), want %v", k, got, ok, want)
		}
	}
}

// 束を足しても、登録の日の値 (signup_burst の材料) は変わらない。
func TestCollectDeniedKeepsSignup(t *testing.T) {
	signupOnly := func(c config.Checks) map[string]float64 {
		col, _ := deniedCollector(t, c, nginxSource(), &memParts{}, record.KindHTTPSignup, record.KindHTTPDenied)
		sink := &sinkRecorder{}
		if err := col.Collect(t.Context(), collect.Window{From: deniedNow.Add(-time.Hour), To: deniedNow}, sink); err != nil {
			t.Fatal(err)
		}
		out := map[string]float64{}
		for _, r := range sink.recs {
			if mm := r.(record.Metric); mm.From == record.KindHTTPSignup && mm.Metric != MetricIngestLagMax { // 遅れは束の行も数える
				out[mm.Date+"|"+mm.Metric+"|"+mm.Key] = mm.Value
			}
		}
		return out
	}
	before := signupOnly(signupChecks())
	after := signupOnly(deniedChecks(true))
	if len(before) == 0 || len(before) != len(after) {
		t.Fatalf("before %v\nafter %v", before, after)
	}
	for k, v := range before {
		if after[k] != v {
			t.Errorf("%s: %v → %v", k, v, after[k])
		}
	}
	if before["2026-10-21|"+MetricSignupTotal+"|"] != 3 {
		t.Fatalf("登録の数: %v", before)
	}
}

// ALB はターゲットのステータスで数え、ターゲットに届いていない拒否 (app_status が "-") は数えない。
func TestCollectDeniedALB(t *testing.T) {
	src := nginxSource()
	src.Format = config.FormatALBAccess
	at := time.Date(2026, 10, 21, 10, 0, 0, 0, time.UTC)
	sim := &cwlogstest.Sim{Events: []cwlogstest.Event{
		{Time: at, Fields: map[string]string{"ip": "203.0.113.1", "method": "POST", "path": "/users/sign_in", "status": "401", "app_status": "401"}, N: 2},
		{Time: at, Fields: map[string]string{"ip": "203.0.113.2", "method": "POST", "path": "/users/sign_in", "status": "403", "app_status": "-"}, N: 5},
	}}
	c := deniedChecks(false)
	f := &cwlogstest.Fake{}
	f.On("as "+signupHits, sim.Response(deniedPred(c, "app_status")))
	col, err := New(src, c, f)
	if err != nil {
		t.Fatal(err)
	}
	col.Sleep = func(context.Context, time.Duration) error { return nil }
	col.Now = func() time.Time { return deniedNow }
	col.Parts = &memParts{}
	col.Select(map[record.Kind]bool{record.KindHTTPDenied: true})
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: deniedNow.Add(-time.Hour), To: deniedNow}, sink); err != nil {
		t.Fatal(err)
	}
	m := sink.metrics()
	if m["2026-10-21|"+MetricDeniedDay+"|login"] != 2 || m["2026-10-21|"+MetricDeniedStatus+"|login|401"] != 2 {
		t.Fatalf("ALB: %v", m)
	}
}

// 行の上限に当たった部品は、日の値 endpoint_denied_truncated に数える (件数も送り元の数も少なめ)。
func TestCollectDeniedTruncated(t *testing.T) {
	c := deniedChecks(false)
	f := &cwlogstest.Fake{}
	f.On("as "+signupHits, cwlogstest.Response{RowsFor: func(in *cwl.StartQueryInput) []map[string]string {
		start := time.Unix(*in.StartTime, 0).UTC()
		if start.Hour() != 10 {
			return nil
		}
		rows := make([]map[string]string, MaxRows)
		for i := range rows {
			rows[i] = map[string]string{"t": start.Format("2006-01-02 15:04:05.000"), "ip": "10.0." + strconv.Itoa(i/256) + "." + strconv.Itoa(i%256),
				"status": "401", "method": "POST", "ed0": "/", signupHits: "1"}
		}
		return rows
	}})
	col, err := New(nginxSource(), c, f)
	if err != nil {
		t.Fatal(err)
	}
	col.Sleep = func(context.Context, time.Duration) error { return nil }
	col.Now = func() time.Time { return deniedNow }
	col.Parts = &memParts{}
	col.Select(map[record.Kind]bool{record.KindHTTPDenied: true})
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: deniedNow.Add(-time.Hour), To: deniedNow}, sink); err != nil {
		t.Fatal(err)
	}
	m := sink.metrics()
	if m["2026-10-21|"+MetricDeniedTruncated+"|"] != 1 || m["2026-10-21|"+MetricDeniedDay+"|login"] != MaxRows {
		t.Fatalf("truncated: %v", m)
	}
}

// FuzzDeniedRows は B の結果の行 (Insights の結果は信用しない入力) から作る束の値の規則:
// key は設定した束の名前 (と <束>|<数えるステータス>・<束>|<HH:MM>) だけで、IP や任意の文字列を含まない。値は有限で負でなく、
// 送り元の数 ≤ 件数、窓の 1 つの送り元の最大 ≤ 窓の件数、窓の件数 ≤ その束の日の件数 + 次の日の分。
func FuzzDeniedRows(f *testing.F) {
	f.Add("2026-10-21 10:00:00.000", "203.0.113.1", "401", "POST", "/", "", "3", "0")
	f.Add("2026-10-21 23:59:00.000", "2001:DB8::1", "403", "GET", "", "/", "NaN", "")
	f.Add("x", "fe80::1%eth0", "500", "POST", "/", "/", "1e300", "1")
	f.Add("2026-10-21 10:00:00.000", "203.0.113.1|x", "401|y", "POST", "/", "", "-1", "0")
	f.Fuzz(func(t *testing.T, ts, ip, status, method, ed0, ed1, n, smark string) {
		c := deniedChecks(true).EndpointDeniedSpike
		r := map[string]string{"t": ts, "ip": ip, "status": status, "method": method, signupHits: n}
		if ed0 != "" {
			r["ed0"] = ed0
		}
		if ed1 != "" {
			r["ed1"] = ed1
		}
		if smark != "" {
			r["s_mark"] = smark
		}
		rows := []map[string]string{r, r}
		groups := deniedGroupsOf(c)
		vals := deniedDays(readDeniedRows(rows, groups, "status", c.Statuses, nil), time.Hour)
		names := map[string]bool{"login": true, "app_api": true}
		for day, byGroup := range vals {
			if _, err := time.Parse(record.DateLayout, day); err != nil {
				t.Fatalf("day %q", day)
			}
			for g, v := range byGroup {
				if !names[g] {
					t.Fatalf("束の名前でない key: %q", g)
				}
				for st, x := range v.status {
					if !intIn(st, c.Statuses) || !(x >= 1) || math.IsInf(x, 0) {
						t.Fatalf("status %q = %v", st, x)
					}
				}
				if !(v.count >= 1) || math.IsInf(v.count, 0) || float64(len(v.sources)) > v.count {
					t.Fatalf("count %v sources %d", v.count, len(v.sources))
				}
				for hm, w := range v.windows {
					if _, err := time.Parse("15:04", hm); err != nil || w.count > maxRequestCount || w.perSource > w.count || float64(w.sources) > w.count {
						t.Fatalf("window %q %+v", hm, w)
					}
				}
			}
		}
	})
}

// FuzzDeniedMarks は B の印の正規表現の規則: 束の印 (flagRegexAny) は、束のパスの glob のどれかに MatchGlob で当たるときだけ "/" を捕獲する。
// 登録の成功の印 (s_m) は、メソッド・ステータス・パスが登録の条件に合うときだけ捕獲する (Go の regexp で読める。Insights と同じ RE2)。
func FuzzDeniedMarks(f *testing.F) {
	for _, s := range [][4]string{{"/users/sign_in", "/api/v1/**", "/users/sign_in/", "201"}, {"/a/*", "/b/:id", "/b/12", "422"}, {"/**", "/x", "/", "201"}, {"/a", "/a/**", "/a?x=1", "201"}} {
		f.Add(s[0], s[1], s[2], "POST", s[3])
	}
	f.Fuzz(func(t *testing.T, g1, g2, path, method, status string) {
		for _, g := range []string{g1, g2} {
			if !config.ValidWAFPath(g) {
				return
			}
		}
		if strings.ContainsAny(path, "\n") || strings.ContainsAny(method, " \n") || strings.ContainsAny(status, " \n") {
			return
		}
		re := regexp.MustCompile(flagRegexAny("ed0", "", []string{g1, g2}))
		want := MatchGlob("", g1, path) || MatchGlob("", g2, path)
		m := re.FindStringSubmatch(path)
		// 印は先頭の "/" を捕獲する形なので、"/" で始まるパスだけを比べる (FuzzMatchGlob の flagRegex と同じ。ログのパスは "/" で始まる)
		if got := m != nil && m[1] == "/"; strings.HasPrefix(path, "/") && got != want {
			t.Fatalf("束の印 %q %q on %q: %v, MatchGlob %v (%s)", g1, g2, path, got, want, re)
		}
		c := deniedChecks(true)
		c.SignupBurst.Paths = []string{g1, g2}
		q, err := BQuery(mustProfile(t, nginxSource()), "web", c)
		if err != nil {
			t.Fatal(err)
		}
		var sre *regexp.Regexp
		for _, l := range strings.Split(q.Query, "\n") {
			if strings.HasPrefix(l, "| parse s_line /") {
				sre = regexp.MustCompile(strings.TrimSuffix(strings.TrimPrefix(l, "| parse s_line /"), "/"))
			}
		}
		if sre == nil {
			t.Fatalf("登録の印が無い:\n%s", q.Query)
		}
		line := method + " " + status + " " + path
		wantS := strIn(method, c.SignupBurst.Methods) && intIn(status, c.SignupBurst.SuccessStatuses) && want
		if got := sre.MatchString(line); got != wantS {
			t.Fatalf("登録の印 %q on %q: %v, want %v", sre, line, got, wantS)
		}
	})
}

func TestIsSignupRow(t *testing.T) {
	for _, c := range []struct {
		r    map[string]string
		want bool
	}{
		{map[string]string{"ip": "203.0.113.1", signupHits: "2"}, true},                               // 束を足す前の形
		{map[string]string{"ip": "203.0.113.1", signupHits: "2", signupMark: "2"}, true},              // 登録の印
		{map[string]string{"ip": "203.0.113.1", signupHits: "2", signupMark: "0", "ed0": "/"}, false}, // 束の拒否
		{map[string]string{"ip": "203.0.113.1", signupHits: "2", "ed1": "/"}, false},                  // 0 の数が項目ごと無くなっても
		{map[string]string{"ip": "203.0.113.1", signupHits: "2", "edx": "/"}, true},                   // 印でない列
	} {
		if got := isSignupRow(c.r); got != c.want {
			t.Errorf("%v: %v", c.r, got)
		}
	}
}
