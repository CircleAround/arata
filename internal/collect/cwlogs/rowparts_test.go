package cwlogs

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// 行の部分 (メソッドの組の違う口・any_extension の口) と、上から最初の 1 行 (ADR 0153 の 5 節) のテスト。

// resetParts は、表示 (GET)・申し込み (POST)・更新 (PUT・PATCH) を 1 つの名前にまとめた行の部分。同じパスをメソッド違いで 2 つの部分が持つ。
func resetParts() []config.PathPart {
	return []config.PathPart{
		{Paths: []string{"/password/new"}, Methods: []string{"GET"}},
		{Paths: []string{"/password"}, Methods: []string{"POST"}},
		{Paths: []string{"/password"}, Methods: []string{"PUT", "PATCH"}},
	}
}

// resetEvents は resetParts の場面。数えるのは GET /password/new 2 + POST /password 3 + PUT /password 1 = 6、送り元は 2。
func resetEvents(at time.Time, status int) []cwlogstest.Event {
	return []cwlogstest.Event{
		nginxEv(at, "203.0.113.1", "GET", "/password/new", status, "Browser/1", 2),
		nginxEv(at.Add(time.Minute), "203.0.113.1", "POST", "/password", status, "Browser/1", 3), // GET と同じ送り元
		nginxEv(at.Add(2*time.Minute), "203.0.113.2", "PUT", "/password", status, "Browser/1", 1),
		// 束に無いメソッドは数えない: どの部分のメソッドでもない DELETE、パスは合うがその部分のメソッドでない GET・POST
		nginxEv(at, "203.0.113.3", "DELETE", "/password", status, "Browser/1", 5),
		nginxEv(at, "203.0.113.3", "GET", "/password", status, "Browser/1", 4),
		nginxEv(at, "203.0.113.4", "POST", "/password/new", status, "Browser/1", 7),
	}
}

// extEvents は any_extension の口 /x と、その下の広い行の場面。/x に入るのは /x・/x.json・/x.json/ の 19、広い行は /xy・/x/y の 12。
func extEvents(at time.Time, status int) []cwlogstest.Event {
	return []cwlogstest.Event{
		nginxEv(at, "203.0.113.1", "POST", "/x", status, "Browser/1", 1),
		nginxEv(at, "203.0.113.2", "POST", "/x.json", status, "Browser/1", 2),
		nginxEv(at, "203.0.113.3", "POST", "/x.json/", status, "Browser/1", 16),
		nginxEv(at, "203.0.113.4", "POST", "/xy", status, "Browser/1", 4),
		nginxEv(at, "203.0.113.5", "POST", "/x/y", status, "Browser/1", 8),
	}
}

func extPart() []config.PathPart {
	return []config.PathPart{{Paths: []string{"/x"}, Methods: []string{"POST"}, AnyExtension: true}}
}

// abuseTotals は、画面ごとの件数の合計と、窓ごとの異なり IP 数の最大。
func abuseTotals(t *testing.T, eps []config.AbuseEndpoint, ev []cwlogstest.Event) (count, ips map[string]float64, queries []string) {
	t.Helper()
	c := checksCfg()
	c.EndpointAbuse = config.EndpointAbuse{Window: "10m", Endpoints: eps}
	f := &cwlogstest.Fake{}
	registerHTTP(f, &cwlogstest.Sim{Events: ev}, httpPreds{c: c})
	col, err := New(nginxSource(), c, f)
	if err != nil {
		t.Fatal(err)
	}
	col.Sleep = func(context.Context, time.Duration) error { return nil }
	sink := &sinkRecorder{}
	if err := col.Collect(context.Background(), collect.Window{From: now.Add(-24 * time.Hour), To: now}, sink); err != nil {
		t.Fatal(err)
	}
	count, ips = map[string]float64{}, map[string]float64{}
	for k, v := range sink.metrics() {
		p := strings.Split(k, "|")
		switch p[1] {
		case MetricEndpointCount:
			count[p[2]] += v
		case MetricEndpointIPs:
			ips[p[2]] = max(ips[p[2]], v)
		}
	}
	for _, q := range f.Started {
		queries = append(queries, *q.QueryString)
	}
	return count, ips, queries
}

func abuseAt() time.Time { return time.Date(2026, 10, 21, 3, 20, 0, 0, time.UTC) }

func TestAbuseRowWithMixedMethods(t *testing.T) {
	count, ips, queries := abuseTotals(t, []config.AbuseEndpoint{{Name: "password_reset", Parts: resetParts()}}, resetEvents(abuseAt(), 200))
	if count["password_reset"] != 6 || ips["password_reset"] != 2 || len(count) != 1 {
		t.Fatalf("count %v, ips %v (want 6 件・送り元 2。同じ送り元の GET と POST は 1 つ)", count, ips)
	}
	// 同じパスの印は 1 つだけ (名前だけが違う同じ正規表現の parse を、Insights は断る)
	var q string
	for _, s := range queries {
		if strings.Contains(s, "as "+endpointHits) {
			q = s
		}
	}
	if q == "" || strings.Count(q, "| parse path /") != 2 || strings.Contains(q, "ep0_2") {
		t.Fatalf("印は /password/new と /password の 2 つ: %s", q)
	}
	for _, want := range []string{`method in ["GET"]`, `method in ["POST"]`, `method in ["PUT","PATCH"]`} {
		if !strings.Contains(strings.ReplaceAll(q, `", "`, `","`), want) {
			t.Errorf("部分ごとのメソッドの条件 %s が無い: %s", want, q)
		}
	}
}

func TestAbuseAnyExtension(t *testing.T) {
	x := config.AbuseEndpoint{Name: "x", Parts: extPart()}
	wide := config.AbuseEndpoint{Name: "wide", Paths: []string{"/**"}, Methods: []string{"POST"}}
	count, _, _ := abuseTotals(t, []config.AbuseEndpoint{x, wide}, extEvents(abuseAt(), 200))
	if count["x"] != 19 || count["wide"] != 12 {
		t.Fatalf("count %v (want x 19: /x・/x.json・/x.json/、wide 12: /xy・/x/y)", count)
	}
	// 拡張子を当てない口では、/x.json は広い行に入る
	x.Parts[0].AnyExtension = false
	count, _, _ = abuseTotals(t, []config.AbuseEndpoint{x, wide}, extEvents(abuseAt(), 200))
	if count["x"] != 1 || count["wide"] != 30 {
		t.Fatalf("any_extension なし: count %v (want x 1、wide 30)", count)
	}
}

func TestAbuseCountsFirstRowOnly(t *testing.T) {
	ev := []cwlogstest.Event{
		nginxEv(abuseAt(), "203.0.113.1", "POST", "/a/b1", 200, "Browser/1", 3), // 2 行に当たる
		nginxEv(abuseAt(), "203.0.113.2", "POST", "/a/c", 200, "Browser/1", 5),  // a だけ
	}
	a := config.AbuseEndpoint{Name: "a", Paths: []string{"/a/*"}, Methods: []string{"POST"}}
	b := config.AbuseEndpoint{Name: "b", Paths: []string{"/a/b*"}}
	count, _, _ := abuseTotals(t, []config.AbuseEndpoint{a, b}, ev)
	if count["a"] != 8 || count["b"] != 0 {
		t.Fatalf("a が上: count %v (want a 8、b 0)", count)
	}
	count, _, _ = abuseTotals(t, []config.AbuseEndpoint{b, a}, ev)
	if count["b"] != 3 || count["a"] != 5 {
		t.Fatalf("b が上: count %v (want b 3、a 5)", count)
	}
}

// 結果の行の振り分け: 印があっても、その部分のメソッドでなければ当たらない (filter に頼らない)。
func TestEndpointSpecMatchesByPart(t *testing.T) {
	p, _ := ProfileFor(nginxSource())
	specs := endpointSpecs(p, "web", config.EndpointAbuse{Endpoints: []config.AbuseEndpoint{{Name: "password_reset", Parts: resetParts(), Statuses: []int{200}}}})
	if len(specs) != 1 || len(specs[0].parts) != 3 || specs[0].parts[1].flags[0] != specs[0].parts[2].flags[0] {
		t.Fatalf("specs: %+v", specs)
	}
	newF, pw := specs[0].parts[0].flags[0], specs[0].parts[1].flags[0]
	for _, tc := range []struct {
		flag, method, status string
		want                 bool
	}{
		{newF, "GET", "200", true}, {pw, "POST", "200", true}, {pw, "PATCH", "200", true},
		{pw, "GET", "200", false}, {newF, "POST", "200", false}, {pw, "DELETE", "200", false}, {pw, "POST", "500", false},
	} {
		if got := specs[0].matches(map[string]string{tc.flag: "/", "method": tc.method, "status": tc.status}); got != tc.want {
			t.Errorf("%s %s %s = %v", tc.flag, tc.method, tc.status, got)
		}
	}
}

// deniedTotals は、束ごとのその日の件数と異なる送り元の数。
func deniedTotals(t *testing.T, groups []config.DeniedGroup, ev []cwlogstest.Event) (count, sources map[string]float64, query string) {
	t.Helper()
	c := checksCfg()
	c.EndpointDeniedSpike = config.EndpointDeniedSpike{Sources: []string{"web"}, Statuses: []int{401}, Groups: groups}
	f := &cwlogstest.Fake{}
	f.On("as "+signupHits, (&cwlogstest.Sim{Events: ev}).Response(deniedPred(c, "status")))
	src := nginxSource()
	src.IngestDelay = 2 * time.Minute
	col, err := New(src, c, f)
	if err != nil {
		t.Fatal(err)
	}
	col.Sleep = func(context.Context, time.Duration) error { return nil }
	col.Now = func() time.Time { return deniedNow }
	col.Parts = &memParts{}
	col.DeniedSource = deniedSourceKey
	col.Select(map[record.Kind]bool{record.KindHTTPDenied: true})
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: deniedNow.Add(-time.Hour), To: deniedNow}, sink); err != nil {
		t.Fatal(err)
	}
	count, sources = map[string]float64{}, map[string]float64{}
	for k, v := range sink.metrics() {
		p := strings.Split(k, "|")
		switch p[1] {
		case MetricDeniedDay:
			count[p[2]] = v
		case MetricDeniedSourcesDay:
			sources[p[2]] = v
		}
	}
	return count, sources, f.Queries()[0]
}

func deniedAt() time.Time { return time.Date(2026, 10, 21, 10, 20, 0, 0, time.UTC) }

func TestDeniedRowWithMixedMethods(t *testing.T) {
	count, sources, q := deniedTotals(t, []config.DeniedGroup{{Name: "password_reset", Parts: resetParts()}}, resetEvents(deniedAt(), 401))
	if count["password_reset"] != 6 || sources["password_reset"] != 2 || len(count) != 1 {
		t.Fatalf("count %v, sources %v (want 6 件・送り元 2。同じ送り元の GET と POST は 1 つ)\n%s", count, sources, q)
	}
	// 印はパスの一覧ごと: /password/new と /password の 2 つ (同じ一覧の部分は印を共有する)
	if strings.Count(q, "| parse path /") != 2 {
		t.Fatalf("印は 2 つ: %s", q)
	}
}

func TestDeniedAnyExtension(t *testing.T) {
	x := config.DeniedGroup{Name: "x", Parts: extPart()}
	wide := config.DeniedGroup{Name: "wide", Paths: []string{"/**"}}
	count, _, q := deniedTotals(t, []config.DeniedGroup{x, wide}, extEvents(deniedAt(), 401))
	if count["x"] != 19 || count["wide"] != 12 {
		t.Fatalf("count %v (want x 19、wide 12)\n%s", count, q)
	}
	x.Parts[0].AnyExtension = false
	count, _, _ = deniedTotals(t, []config.DeniedGroup{x, wide}, extEvents(deniedAt(), 401))
	if count["x"] != 1 || count["wide"] != 30 {
		t.Fatalf("any_extension なし: count %v (want x 1、wide 30)", count)
	}
}

// 部分が 1 つ (拡張子なし) の行は、Parts で持っても、パスとメソッド 1 組で持っても、クエリの文が同じ。
func TestSinglePartKeepsQueries(t *testing.T) {
	p, _ := ProfileFor(nginxSource())
	paths, methods := []string{"/a", "/b/:id"}, []string{"POST"}
	one := []config.PathPart{{Paths: paths, Methods: methods}}
	c1, c2 := checksCfg(), checksCfg()
	c1.EndpointDeniedSpike = config.EndpointDeniedSpike{Sources: []string{"web"}, Statuses: []int{401}, Groups: []config.DeniedGroup{{Name: "a", Paths: paths, Methods: methods}}}
	c2.EndpointDeniedSpike = config.EndpointDeniedSpike{Sources: []string{"web"}, Statuses: []int{401}, Groups: []config.DeniedGroup{{Name: "a", Parts: one}}}
	b1, err1 := BQuery(p, "web", c1)
	b2, err2 := BQuery(p, "web", c2)
	if err1 != nil || err2 != nil || b1.Query != b2.Query {
		t.Fatalf("B: %v %v\n%s\n%s", err1, err2, b1.Query, b2.Query)
	}
	e1, _ := EndpointsQuery(p, "web", config.EndpointAbuse{Window: "10m", Endpoints: []config.AbuseEndpoint{{Name: "a", Paths: paths, Methods: methods, Statuses: []int{200}}}})
	e2, _ := EndpointsQuery(p, "web", config.EndpointAbuse{Window: "10m", Endpoints: []config.AbuseEndpoint{{Name: "a", Parts: one, Statuses: []int{200}}}})
	if e1.Query == "" || e1.Query != e2.Query {
		t.Fatalf("endpoints:\n%s\n%s", e1.Query, e2.Query)
	}
}

// filter の条件 (pathRegexExt)・印 (flagRegexExt・flagRegexAnyExt)・Go の照合 (matchGlob の ext) は、同じパスに当たる。
func TestPathRegexExtAgrees(t *testing.T) {
	for _, tc := range []struct {
		prefix, glob, path string
		want               bool
	}{
		{"", "/x", "/x", true}, {"", "/x", "/x.json", true}, {"", "/x", "/x.json/", true}, {"", "/x", "/x.json?a=1", true},
		{"", "/x", "/xy", false}, {"", "/x", "/x/y", false}, {"", "/x", "/x.json/y", false}, {"", "/x", "/x.a.b", false}, {"", "/x", "/x.", false},
		{"", "/items/:id", "/items/12.json", true}, {"", "/items/:id", "/items/a.json", false},
		{"", "/a/**", "/a.json", true}, {"", "/a/**", "/a/b/c.json", true}, {"", "/**", "/a.json", true}, {"", "/**", "/", true},
		{"/prod", "/x", "/prod/x.json", true}, {"/prod", "/x", "/x.json", false}, {"/prod", "/**", "/prod.json", true},
	} {
		if got := matchGlob(tc.prefix, tc.glob, tc.path, true); got != tc.want {
			t.Errorf("matchGlob(%q, %q, %q) = %v", tc.prefix, tc.glob, tc.path, got)
		}
		for name, re := range map[string]string{
			"filter":   pathRegexExt(tc.prefix, tc.glob),
			"flag":     flagRegexExt("f", tc.prefix, tc.glob, true),
			"flag any": flagRegexAnyExt("f", tc.prefix, []string{"/never-used-path", tc.glob}, true),
		} {
			if got := regexp.MustCompile(strings.ReplaceAll(re, "(?<", "(?P<")).MatchString(tc.path); got != tc.want {
				t.Errorf("%s: %q %q on %q = %v, want %v (%s)", name, tc.prefix, tc.glob, tc.path, got, tc.want, re)
			}
		}
	}
}

// 束の振り分け: 印があっても、その部分のメソッドでなければ入れない (filter に頼らない)。上から最初に当たった束に入れる。
func TestDeniedGroupOfByPart(t *testing.T) {
	gs := deniedGroupsOf(config.EndpointDeniedSpike{Groups: []config.DeniedGroup{{Name: "password_reset", Parts: resetParts()}, {Name: "wide", Paths: []string{"/**"}}}})
	if len(gs) != 2 || len(gs[0].parts) != 3 || gs[0].parts[1].mark != gs[0].parts[2].mark || gs[0].parts[0].mark == gs[0].parts[1].mark {
		t.Fatalf("groups: %+v", gs)
	}
	newM, pw, wide := gs[0].parts[0].mark, gs[0].parts[1].mark, gs[1].parts[0].mark
	for _, tc := range []struct {
		mark, method, want string
	}{
		{newM, "GET", "password_reset"}, {pw, "POST", "password_reset"}, {pw, "PUT", "password_reset"},
		{pw, "GET", "wide"}, {newM, "POST", "wide"}, {pw, "DELETE", "wide"},
	} {
		if got, _ := deniedGroupOf(map[string]string{tc.mark: "/", wide: "/", "method": tc.method}, gs); got != tc.want {
			t.Errorf("%s %s = %q, want %q", tc.mark, tc.method, got, tc.want)
		}
	}
}

// filter の文 (偽の Insights は読まない) を、文そのもので確かめる: 部分ごとの条件が全部あり、any_extension の口のパスには拡張子が付く。
func TestRowPartsFilterText(t *testing.T) {
	p, _ := ProfileFor(nginxSource())
	c := checksCfg()
	c.EndpointDeniedSpike = config.EndpointDeniedSpike{Sources: []string{"web"}, Statuses: []int{401},
		Groups: []config.DeniedGroup{{Name: "password_reset", Parts: resetParts()}, {Name: "x", Parts: extPart()}}}
	b, err := BQuery(p, "web", c)
	if err != nil {
		t.Fatal(err)
	}
	e, ok := EndpointsQuery(p, "web", config.EndpointAbuse{Window: "10m", Endpoints: []config.AbuseEndpoint{
		{Name: "password_reset", Parts: resetParts(), Statuses: []int{200}}, {Name: "x", Parts: extPart()}}})
	if !ok {
		t.Fatal("endpoints: no query")
	}
	ext := `path like /^\/x` + extensionRegex + `\/?([?#].*)?$/`
	parts := []string{
		`((path like /^\/password\/new\/?([?#].*)?$/) and method in ["GET"])`,
		`((path like /^\/password\/?([?#].*)?$/) and method in ["POST"])`,
		`((path like /^\/password\/?([?#].*)?$/) and method in ["PUT", "PATCH"])`,
	}
	for name, q := range map[string]string{"B": b.Query, "endpoints": e.Query} {
		for _, want := range append(parts, "(("+ext+`) and method in ["POST"])`) {
			if !strings.Contains(q, want) {
				t.Errorf("%s: %s が無い:\n%s", name, want, q)
			}
		}
	}
	// endpoint_abuse: 部分の or の全体に、画面のステータスを掛ける
	if want := "(" + strings.Join(parts, " or ") + `) and status in [200])`; !strings.Contains(e.Query, want) {
		t.Errorf("endpoints: %s が無い:\n%s", want, e.Query)
	}
	// 印も拡張子つき
	for name, q := range map[string]string{"B": b.Query, "endpoints": e.Query} {
		if !strings.Contains(q, `>\/)x`+extensionRegex+`\/?`) {
			t.Errorf("%s: 拡張子つきの印が無い:\n%s", name, q)
		}
	}
}

// 広い行が下に無くても、any_extension の口は拡張子つきの要求を数える (filter と印の両方が要る)。
func TestAnyExtensionAlone(t *testing.T) {
	count, _, _ := abuseTotals(t, []config.AbuseEndpoint{{Name: "x", Parts: extPart()}}, extEvents(abuseAt(), 200))
	if count["x"] != 19 {
		t.Fatalf("endpoint_abuse: count %v (want x 19)", count)
	}
	dc, _, q := deniedTotals(t, []config.DeniedGroup{{Name: "x", Parts: extPart()}}, extEvents(deniedAt(), 401))
	if dc["x"] != 19 {
		t.Fatalf("endpoint_denied_spike: count %v (want x 19)\n%s", dc, q)
	}
}
