package cwlogs

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
)

// stream_prefix の外のストリームの行 (ADR 0097) のテスト。

// streamTestSources は形式ごとのソース (stream_prefix なし)。日の単位と時の単位の両方。
func streamTestSources() []config.Source {
	alb := nginxSource()
	alb.ID, alb.Format = "alb", config.FormatALBAccess
	js := nginxSource()
	js.ID, js.Format, js.Fields = "json", config.FormatJSON, map[string]string{"ip": "remote_ip", "path": "path", "status": "status", "method": "method"}
	re := nginxSource()
	re.ID, re.Format, re.Regex = "regex", config.FormatRegex, `Started (?P<method>\w+) "(?P<path>[^"]*)" for (?P<ip>[\d.]+)`
	waf := wafSource()
	wafRes := wafSource()
	wafRes.ID, wafRes.Resources, wafRes.StripPathPrefix = "waf-res", []string{"arn:aws:apigateway:*::/restapis/abc/stages/prod"}, "/prod"
	srcs := []config.Source{nginxSource(), alb, js, re, waf, wafRes, railsSource(), userSource(actorRegex, authRegex), userOnlySource()}
	n := len(srcs)
	for i := 0; i < n; i++ {
		h := srcs[i]
		h.ID += "-hourly"
		h.Collect = config.CollectHourlyMode
		srcs = append(srcs, h)
	}
	return srcs
}

// dumpQueries は collector が流すクエリと doctor のクエリを、名前の順に並べる。
func dumpQueries(t *testing.T, srcs []config.Source, checks config.Checks) string {
	t.Helper()
	var b strings.Builder
	for _, src := range srcs {
		col, err := New(src, checks, &cwlogstest.Fake{})
		if err != nil {
			t.Fatalf("%s: %v", src.ID, err)
		}
		qs := col.Queries()
		p := col.Profile()
		qs["doctor:lines"] = LinesQuery(p)
		qs["doctor:sample"] = SampleQuery(p, 3)
		qs["doctor:rows"] = DoctorQuery(p, 100)
		names := make([]string, 0, len(qs))
		for k := range qs {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			fmt.Fprintf(&b, "# %s %s\n%s\n\n", src.ID, k, qs[k])
		}
	}
	return b.String()
}

// stream_prefix の無いソースのクエリは、この機能で 1 バイトも変わらない (ゴールデンは機能を足す前のコードで作った)。
func TestQueriesWithoutStreamPrefixUnchanged(t *testing.T) {
	checks := httpEquivChecks()
	checks.WAFReview = wafEquivChecks().WAFReview
	checkGolden(t, "queries_no_stream_prefix.golden", dumpQueries(t, streamTestSources(), checks))
}
