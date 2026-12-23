package cwlogs

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
)

func abuseChecks() config.Checks {
	c := checksCfg()
	c.EndpointAbuse = config.EndpointAbuse{
		Window: "10m",
		Endpoints: []config.AbuseEndpoint{
			{Name: "signup", Paths: []string{"/signup"}, Methods: []string{"POST"}},
			{Name: "message", Paths: []string{"/messages", "/messages/*", "/**/messages"}, Methods: []string{"POST"}, Statuses: []int{200, 302}},
			{Name: "other_source", Paths: []string{"/x"}, Sources: []string{"api"}},
		},
		FollowUps:    []config.FollowUp{{From: "signup", To: "message", Within: "30m", MinIPs: 5}},
		ExcludePaths: []string{"/messages/preview"},
	}
	return c
}

// glob を Insights の正規表現にする。照合はクエリを落とし、数字・UUID の区間を :id とみなした (NormalizePath と同じ意味の) パスに対して行う。
func TestEndpointPathRegex(t *testing.T) {
	cases := []struct {
		glob     string
		match    []string
		notMatch []string
	}{
		{"/signup", []string{"/signup", "/signup?ref=x"}, []string{"/signup/x", "/signups", "/x/signup"}},
		{"/messages/*", []string{"/messages/123", "/messages/abc"}, []string{"/messages", "/messages/1/2"}},
		{"/**/messages", []string{"/messages", "/users/1/messages", "/a/b/messages"}, []string{"/messagesx", "/users/1/messages/2"}},
		{"/users/:id/messages", []string{"/users/42/messages", "/users/0f8fad5b-d9cb-469f-a165-70867728950e/messages"}, []string{"/users/me/messages", "/users/0f8fad5b-d9cb-469f-a165-70867728950/messages", "/users/0f8fad5b-d9cb-469f-a165-70867728950ex/messages"}},
		// パターンの数字の区間も :id とみなす (正規化したパスと比べるのと同じ)
		{"/users/1/messages", []string{"/users/42/messages"}, []string{"/users/me/messages"}},
		{"/a.b", []string{"/a.b"}, []string{"/axb"}},
		// 末尾の "/" は 1 つだけ無視する (ADR 0112 の追記 2 節)。2 つ以上は無視しない
		{"/signup", []string{"/signup/", "/signup/?ref=x", "/signup/#x"}, []string{"/signup//", "/signup/x/"}},
		{"/messages/*", []string{"/messages/1/"}, []string{"/messages/", "/messages//"}},
		{"/api/**", []string{"/api", "/api/", "/api/x", "/api/x/y/"}, []string{"/api//", "/api/x//", "/apix"}},
		{"/**/messages", []string{"/messages/", "/a/messages/"}, []string{"/messages//"}},
		// "/" で終わる glob (根を含む) は、書いた "/" をそのまま要り、さらに "/" を足さない
		{"/", []string{"/", "/?x"}, []string{"//", "/a"}},
		{"/docs/", []string{"/docs/"}, []string{"/docs", "/docs//"}},
	}
	for _, tc := range cases {
		re := regexp.MustCompile(EndpointPathRegex("", tc.glob))
		for _, p := range tc.match {
			if !re.MatchString(p) {
				t.Errorf("%s should match %s (%s)", tc.glob, p, re)
			}
		}
		for _, p := range tc.notMatch {
			if re.MatchString(p) {
				t.Errorf("%s should not match %s (%s)", tc.glob, p, re)
			}
		}
	}
	// strip_path_prefix はパターンの前に必須で付く
	re := regexp.MustCompile(EndpointPathRegex("/prod", "/signup"))
	if !re.MatchString("/prod/signup") || re.MatchString("/signup") {
		t.Fatalf("prefix: %s", re)
	}
}

func TestEndpointQueries(t *testing.T) {
	p, _ := ProfileFor(nginxSource())
	// sources: [api] の endpoint は web では数えない。全画面で 1 本
	q, ok := EndpointsQuery(p, "web", abuseChecks().EndpointAbuse)
	if !ok || strings.Join(q.Metrics, ",") != "endpoint_abuse:signup,endpoint_abuse:message" {
		t.Fatalf("query: %+v", q)
	}
	for _, want := range []string{
		`| filter (((path like /^\/signup\/?([?#].*)?$/) and method in ["POST"]) or ((path like /^\/messages\/?([?#].*)?$/ or path like /^\/messages\/[^\/?#]+\/?([?#].*)?$/ or `,
		`method in ["POST"] and status in [200, 302])) and path not like /^\/messages\/preview\/?([?#].*)?$/`,
		// glob ごとの印 (一致したときだけ "/" を捕獲する)。中のグループは名前付き
		`| parse path /^(?<ep0_0>\/)signup\/?(?<ep0_0_g1>[?#].*)?$/`,
		`| parse path /^(?<ep1_1>\/)messages\/[^\/?#]+\/?(?<ep1_1_g1>[?#].*)?$/`,
		`| parse path /^(?<ep1_2>\/)(?<ep1_2_g1>[^\/?#]+\/)*messages\/?(?<ep1_2_g2>[?#].*)?$/`,
		"stats count(*) as " + endpointHits + ", min(@timestamp) as first_seen, max(@timestamp) as last_seen by bin(10m) as t, ip, ua, method, status, ep0_0, ep1_0, ep1_1, ep1_2",
		"limit 10000",
	} {
		if !strings.Contains(q.Query, want) {
			t.Errorf("query lacks %q:\n%s", want, q.Query)
		}
	}
	// 印の正規表現は元の glob の正規表現と同じ行に一致する
	for _, path := range []string{"/messages", "/messages/1?x", "/a/b/messages", "/messages/1/2", "/messagesx", "/signup", "/", "/a", "/a/b?x", "/items/42/edit", "/x/items/42/edit",
		"/messages/", "/messages//", "/messages/1/", "//", "/a/", "/items/42/edit/?x"} {
		for _, g := range []string{"/messages", "/messages/*", "/**/messages", "/**", "/", "/items/:id/edit", "/**/items/*/edit", "/**/**/messages", "/mess*ges", "/a/"} {
			re := EndpointPathRegex("", g)
			flag := regexp.MustCompile(flagRegex("f", "", g))
			if regexp.MustCompile(re).MatchString(path) != flag.MatchString(path) {
				t.Errorf("%s %s: flag regex %s differs", g, path, flag)
			}
		}
	}
	// strip_path_prefix は印の正規表現でも必須
	for _, g := range []string{"/signup", "/**/messages"} {
		flag := regexp.MustCompile(flagRegex("f", "/prod", g))
		for _, path := range []string{"/prod/signup", "/signup", "/prod/a/messages", "/prod/messages", "/products/messages"} {
			if regexp.MustCompile(EndpointPathRegex("/prod", g)).MatchString(path) != flag.MatchString(path) {
				t.Errorf("prefix %s %s: flag regex %s differs", g, path, flag)
			}
		}
	}
	// UA を出さない形式 (json で ua の対応が無い) は ua で group by しない
	js := config.Source{ID: "web", Kind: config.KindCloudWatchLogs, LogGroup: "/app/rails", Format: config.FormatJSON, Yields: config.YieldsHTTPAccess,
		Fields: map[string]string{"ip": "remote_ip", "path": "path", "method": "method"}}
	jp, _ := ProfileFor(js)
	if q, _ := EndpointsQuery(jp, "web", abuseChecks().EndpointAbuse); !strings.Contains(q.Query, "as t, ip, method") {
		t.Fatalf("json without ua:\n%s", q.Query)
	}
	js.Fields["ua"] = "user_agent"
	jp, _ = ProfileFor(js)
	if q, _ := EndpointsQuery(jp, "web", abuseChecks().EndpointAbuse); !strings.Contains(q.Query, "as t, ip, ua") {
		t.Fatalf("json with ua:\n%s", q.Query)
	}
	// endpoints が空なら何も流さない
	if _, ok := EndpointsQuery(p, "web", config.DefaultChecks().EndpointAbuse); ok {
		t.Fatal("default must be empty")
	}
}

func ts(hm string, sec int) string {
	t, _ := time.Parse("2006-01-02 15:04", "2026-10-21 "+hm)
	return t.Add(time.Duration(sec) * time.Second).Format("2006-01-02 15:04:05.000")
}

func hit(bin, ip, ua string, n, firstSec, lastSec int) map[string]string {
	return cwlogstest.Rows("t", ts(bin, 0), "ip", ip, "ua", ua, endpointHits, fmt.Sprint(n),
		"first_seen", ts(bin, firstSec), "last_seen", ts(bin, lastSec))
}

const botUA = "Mozilla/5.0 (EvilBot-Test-UA)"

// abuseFake は endpoint_abuse の場面のログ (httpEvents) を Sim で返すフェイク。
func abuseFake() *cwlogstest.Fake {
	f := &cwlogstest.Fake{}
	registerHTTP(f, &cwlogstest.Sim{Events: httpEvents()}, httpPreds{c: abuseChecks()})
	return f
}

func TestCollectEndpoints(t *testing.T) {
	f := abuseFake()
	c, err := New(nginxSource(), abuseChecks(), f)
	if err != nil {
		t.Fatal(err)
	}
	c.Sleep = func(context.Context, time.Duration) error { return nil }
	var logs bytes.Buffer
	c.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	sink := &sinkRecorder{}
	if err := c.Collect(context.Background(), collect.Window{From: now.Add(-24 * time.Hour), To: now}, sink); err != nil {
		t.Fatal(err)
	}
	m := sink.metrics()
	d := "2026-10-21|"
	h := UAHash(botUA)
	if len(h) != 8 {
		t.Fatalf("hash: %q", h)
	}
	for k, want := range map[string]float64{
		d + MetricEndpointCount + "|signup|03:20":          25,
		d + MetricEndpointIPs + "|signup|03:20":            25,
		d + MetricEndpointUAIPs + "|signup|03:20|" + h:     22,
		d + MetricEndpointCount + "|signup|01:00":          3,
		d + MetricEndpointIPs + "|signup|01:00":            2,
		d + MetricEndpointCount + "|message|03:30":         6,
		d + MetricEndpointFollow + "|signup>message|03:20": 6,
	} {
		if got, ok := m[k]; !ok || got != want {
			t.Errorf("%s = %v (ok=%v), want %v", k, got, ok, want)
		}
	}
	for k := range m {
		// 1 IP しかない UA は残さない。01:00 は連鎖が無いので出さない
		if strings.HasPrefix(k, d+MetricEndpointUAIPs+"|signup|01:00") || strings.HasPrefix(k, d+MetricEndpointFollow+"|signup>message|01:00") {
			t.Errorf("unexpected %s", k)
		}
	}
	// UA の原文は metrics にもログにも出さない
	for _, r := range sink.recs {
		if s := fmt.Sprintf("%+v", r); strings.Contains(s, "EvilBot") || strings.Contains(s, "Browser/") {
			t.Fatalf("raw user agent stored: %s", s)
		}
	}
	if strings.Contains(logs.String(), "EvilBot") {
		t.Fatalf("raw user agent logged: %s", logs.String())
	}
	// 解釈率 + sign-in / 探索 + endpoint (全画面で 1 本。UTC の 1 日ずつ × 2 日)。sources が別の endpoint は流さない
	if len(f.Started) != 2+2 {
		t.Fatalf("queries: %d", len(f.Started))
	}
}

// endpoint を足しても既存の集計 (login_bruteforce・probe_paths の metrics とクエリ) は変わらない。
func TestEndpointsKeepExistingAggregates(t *testing.T) {
	run := func(checks config.Checks) (map[string]float64, []string) {
		f := abuseFake()
		c, _ := New(nginxSource(), checks, f)
		c.Sleep = func(context.Context, time.Duration) error { return nil }
		sink := &sinkRecorder{}
		if err := c.Collect(context.Background(), collect.Window{From: now.Add(-24 * time.Hour), To: now}, sink); err != nil {
			t.Fatal(err)
		}
		out := map[string]float64{}
		for k, v := range sink.metrics() {
			if !strings.Contains(k, "|endpoint_abuse_") {
				out[k] = v
			}
		}
		var qs []string
		for _, q := range f.Queries() {
			if !strings.Contains(q, endpointHits) {
				qs = append(qs, q)
			}
		}
		return out, qs
	}
	base, baseQ := run(checksCfg())
	with, withQ := run(abuseChecks())
	if fmt.Sprint(base) != fmt.Sprint(with) || strings.Join(baseQ, "\n---\n") != strings.Join(withQ, "\n---\n") {
		t.Fatalf("existing aggregates changed:\n%v\n%v", base, with)
	}
	if base["2026-10-21|sign_in_failures|198.51.100.7"] == 0 || base["2026-10-21|probe_hits|198.51.100.8"] == 0 {
		t.Fatalf("no existing metrics: %v", base)
	}
}

// 行数の上限に当たったら、その範囲を時間で半分に分けて引き直す (スキャン量は増えにくい)。1h まで分けても当たれば truncated に残す。
func TestCollectEndpointsSplitOnTruncation(t *testing.T) {
	f := &cwlogstest.Fake{}
	f.On("as lines_total", linesResp("2026-10-21", "1000", "1000"))
	full := make([]map[string]string, MaxRows)
	for i := range full {
		full[i] = hit("00:00", fmt.Sprintf("10.0.%d.%d", i/256, i%256), "", 1, 0, 0)
		full[i]["ep0_0"] = "/"
	}
	f.On(endpointHits, cwlogstest.Response{RowsFor: func(in *cwl.StartQueryInput) []map[string]string {
		// 2 時間より長い範囲は上限に当たる
		if aws.ToInt64(in.EndTime)+1-aws.ToInt64(in.StartTime) > int64(2*time.Hour/time.Second) {
			return full
		}
		r := hit("00:00", "192.0.2.1", "", 1, 0, 0)
		r["ep0_0"] = "/"
		return []map[string]string{r}
	}})
	c := abuseCollector(t, f, config.EndpointAbuse{Window: "10m", Endpoints: []config.AbuseEndpoint{{Name: "signup", Paths: []string{"/signup"}}}})
	if err := c.Collect(context.Background(), collect.Window{From: now.Add(-time.Hour), To: now}, &sinkRecorder{}); err != nil {
		t.Fatal(err)
	}
	var spans []string
	for _, in := range f.Started {
		if strings.Contains(aws.ToString(in.QueryString), endpointHits) {
			spans = append(spans, time.Unix(aws.ToInt64(in.StartTime), 0).UTC().Format("15:04")+"-"+time.Unix(aws.ToInt64(in.EndTime)+1, 0).UTC().Format("15:04"))
		}
	}
	// [00:00, 09:00) → 上限 → [00:00, 04:30) と [04:30, 09:00) → それぞれ上限 → 2h15m ずつ → さらに半分 (bin に揃える)
	if spans[0] != "00:00-09:00" || len(spans) < 5 {
		t.Fatalf("spans: %v", spans)
	}
	if len(c.FormatStats().Truncated) != 0 {
		t.Fatalf("truncated: %v", c.FormatStats().Truncated)
	}

	// 1h まで分けても当たる
	f.On(endpointHits, cwlogstest.Response{Rows: full})
	c = abuseCollector(t, f, config.EndpointAbuse{Window: "10m", Endpoints: []config.AbuseEndpoint{{Name: "signup", Paths: []string{"/signup"}}}})
	if err := c.Collect(context.Background(), collect.Window{From: now.Add(-time.Hour), To: now}, &sinkRecorder{}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.FormatStats().Truncated, ","); got != "endpoint_abuse:signup" {
		t.Fatalf("truncated: %q", got)
	}
}

func abuseCollector(t *testing.T, f *cwlogstest.Fake, ea config.EndpointAbuse) *Collector {
	t.Helper()
	ch := checksCfg()
	ch.EndpointAbuse = ea
	c, err := New(nginxSource(), ch, f)
	if err != nil {
		t.Fatal(err)
	}
	c.Sleep = func(context.Context, time.Duration) error { return nil }
	return c
}

// MatchGlob は glob の全体一致の Go の照合 (EndpointPathRegex と同じ意味。ADR 0112 の追記 2 節)。束の振り分けなど、Insights の外で同じ規則を使う所が呼ぶ。
func TestMatchGlob(t *testing.T) {
	cases := []struct {
		prefix, glob, path string
		want               bool
	}{
		{"", "/signup", "/signup", true},
		{"", "/signup", "/signup/", true},
		{"", "/signup", "/signup?ref=x", true},
		{"", "/signup", "/signup/?ref=x", true},
		{"", "/signup", "/signup//", false},
		{"", "/signup", "/signups", false},
		{"", "/signup", "/x/signup", false},
		{"", "/messages/*", "/messages/abc", true},
		{"", "/messages/*", "/messages/", false},
		{"", "/messages/*", "/messages/a/b", false},
		{"", "/**/messages", "/messages", true},
		{"", "/**/messages", "/a/b/messages/", true},
		{"", "/**/messages", "//messages", false},
		{"", "/api/**", "/api", true},
		{"", "/api/**", "/api/x/y/", true},
		{"", "/api/**", "/api//", false},
		{"", "/users/:id/edit", "/users/42/edit", true},
		{"", "/users/:id/edit", "/users/0f8fad5b-d9cb-469f-a165-70867728950e/edit", true},
		{"", "/users/:id/edit", "/users/me/edit", false},
		{"", "/users/1/edit", "/users/42/edit", true},
		{"", "/mess*ges", "/messages", true},
		{"", "/mess*ges", "/mess/ges", false},
		{"", "/a.b", "/axb", false},
		{"", "/", "/", true},
		{"", "/", "//", false},
		{"", "/docs/", "/docs/", true},
		{"", "/docs/", "/docs", false},
		{"/prod", "/signup", "/prod/signup/", true},
		{"/prod", "/signup", "/signup", false},
	}
	for _, tc := range cases {
		if got := MatchGlob(tc.prefix, tc.glob, tc.path); got != tc.want {
			t.Errorf("MatchGlob(%q, %q, %q) = %v, want %v", tc.prefix, tc.glob, tc.path, got, tc.want)
		}
		if got := regexp.MustCompile(EndpointPathRegex(tc.prefix, tc.glob)).MatchString(tc.path); got != tc.want {
			t.Errorf("EndpointPathRegex(%q, %q) on %q = %v, want %v", tc.prefix, tc.glob, tc.path, got, tc.want)
		}
	}
}

// 多くの "*" や "**" を並べた glob でも、照合は多項式時間 (ファズで見つけた: 覚えずに試すと 1 件に 20 秒を超えた)。
func TestMatchGlobManyStars(t *testing.T) {
	start := time.Now()
	MatchGlob("", "/***************0**********", "/ce-\x9d!\xf3m\x80@\xc75C\f\x19\xb9\xe9c?\xd3\xfd0")
	MatchGlob("", "/"+strings.Repeat("**/", 60)+"x", "/"+strings.Repeat("a/", 60)+"y")
	MatchGlob("", "/"+strings.Repeat("*a", 50), "/"+strings.Repeat("a", 150)+"b")
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("遅すぎる: %s", d)
	}
}
