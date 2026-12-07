package cwlogs

import (
	"regexp"
	"strings"
	"testing"
	"time"

	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// WAF が検証済みのボットとして通した要求を B から外す (ADR 0100 の追記)。ラベル・規則の名前・JA4・IP はすべて架空。

const (
	labelVerified = "awswaf:managed:aws:bot-control:bot:verified"
	ruleGoodBots  = "allow-good-bots"
)

func excludeChecks() config.Checks {
	c := clientChecks()
	c.ClientMismatch.ExcludeWAFLabels = []string{labelVerified, "awswaf:managed:aws:bot-control:bot:developer_platform:verified"}
	c.ClientMismatch.ExcludeWAFRules = []string{ruleGoodBots}
	return c
}

// クエリの形をゴールデンで固定する (外す物が無ければ今までの形のまま。ADR 0014)。
func TestClientQueriesGolden(t *testing.T) {
	p, _ := ProfileFor(wafSource())
	var b strings.Builder
	for _, c := range []struct {
		name   string
		checks config.Checks
	}{{"client_mix (外す物なし)", clientChecks()}, {"client_mix (ラベルと規則で外す)", excludeChecks()}} {
		q, err := ClientMixQuery(p, c.checks)
		if err != nil {
			t.Fatal(err)
		}
		b.WriteString("== " + c.name + "\n" + q.Query + "\n\n")
	}
	ex := excludeChecks()
	for _, f := range ex.ClientMismatch.Families {
		q, err := ClientIPQuery(p, ex, f, []string{ja4Tool})
		if err != nil {
			t.Fatal(err)
		}
		b.WriteString("== client_ip (" + f.Name + "、ラベルと規則で外す)\n" + q + "\n\n")
	}
	checkGolden(t, "client_queries.golden", b.String())
}

// queryParse はクエリの `| parse @message /<re>/` のうち、項目 field を捕まえる正規表現を Go の正規表現にして返す。
func queryParse(t *testing.T, q, field string) *regexp.Regexp {
	t.Helper()
	for _, l := range strings.Split(q, "\n") {
		const head = "| parse @message /"
		if !strings.HasPrefix(l, head) || !strings.Contains(l, "(?<"+field+">") {
			continue
		}
		body := l[len(head):]
		end := regexEnd(body)
		if end < 0 || end != len(body)-1 {
			t.Fatalf("the regex does not end the line: %q", l)
		}
		return regexp.MustCompile(strings.ReplaceAll(body[:end], `\/`, "/"))
	}
	t.Fatalf("no parse for %s in\n%s", field, q)
	return nil
}

// 外す印の正規表現を、WAF のログの形の行に当てる。守る規則: ラベルは labels の配列の中の完全な名前だけ、規則は terminatingRuleId の完全な値だけに当たる。
// 要求の側 (ヘッダー・URI) に同じ文字列を入れても当たらない (JSON の文字列の中の " は \" になる)。
func TestClientExcludeParseOnLogs(t *testing.T) {
	p, _ := ProfileFor(wafSource())
	q, err := ClientMixQuery(p, excludeChecks())
	if err != nil {
		t.Fatal(err)
	}
	label, rule := queryParse(t, q.Query, clientExLabel), queryParse(t, q.Query, clientExRule)
	line := func(term, labels, ua string) string {
		return `{"timestamp":1,"formatVersion":1,"webaclId":"arn:aws:wafv2:ap-northeast-1:123456789012:regional/webacl/example/x","terminatingRuleId":"` + term +
			`","terminatingRuleType":"REGULAR","action":"ALLOW","httpRequest":{"clientIp":"203.0.113.5","headers":[{"name":"User-Agent","value":"` + ua +
			`"}],"uri":"/"},"labels":[` + labels + `],"ja4Fingerprint":"` + ja4Tool + `"}`
	}
	verified := `{"name":"awswaf:managed:aws:bot-control:bot:category:search_engine"},{"name":"` + labelVerified + `"}`
	for _, c := range []struct {
		name        string
		log         string
		label, rule bool
	}{
		{"検証済みのボット (ラベルが 2 つ目)", line("Default_Action", verified, "Mozilla/5.0 (compatible; Examplebot/2.1)"), true, false},
		{"検証済みのボットを規則で通した", line(ruleGoodBots, verified, "Mozilla/5.0 (compatible; Examplebot/2.1)"), true, true},
		{"規則だけ", line(ruleGoodBots, "", "Mozilla/5.0 "), false, true},
		{"ラベルの頭だけ同じ (別のラベル)", line("Default_Action", `{"name":"`+labelVerified+`_x"}`, "Mozilla/5.0 "), false, false},
		{"検証できないボット", line("Default_Action", `{"name":"awswaf:managed:aws:bot-control:bot:unverified"}`, "Mozilla/5.0 "), false, false},
		{"規則の頭だけ同じ", line(ruleGoodBots+"-2", "", "Mozilla/5.0 "), false, false},
		{"UA にラベルと規則を入れる (偽り)", line("Default_Action", "",
			`Mozilla/5.0 \"labels\":[{\"name\":\"`+labelVerified+`\"}] \"terminatingRuleId\":\"`+ruleGoodBots+`\"`), false, false},
	} {
		if got := label.MatchString(c.log); got != c.label {
			t.Errorf("%s: label %v, want %v", c.name, got, c.label)
		}
		if got := rule.MatchString(c.log); got != c.rule {
			t.Errorf("%s: rule %v, want %v", c.name, got, c.rule)
		}
	}
}

// 守る規則: config が受け付けたラベル・規則の名前は、クエリの /.../ から抜け出さず、改行も入れない。
func FuzzClientExcludeLiteral(f *testing.F) {
	for _, s := range []string{labelVerified, ruleGoodBots, "a/b", `a\`, `a"b`, "a\nb", "a]b", "a)|(b", "x:y-z_1"} {
		f.Add(s, s)
	}
	p, _ := ProfileFor(wafSource())
	f.Fuzz(func(t *testing.T, label, rule string) {
		c := clientChecks()
		c.ClientMismatch.ExcludeWAFLabels, c.ClientMismatch.ExcludeWAFRules = []string{label}, []string{rule}
		if config.ValidateClientExcludes(c.ClientMismatch) != nil {
			return
		}
		q, err := ClientMixQuery(p, c)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range strings.Split(q.Query, "\n") {
			const head = "| parse @message /"
			if !strings.HasPrefix(l, head) {
				continue
			}
			if end := regexEnd(l[len(head):]); end < 0 || len(head)+end+1 != len(l) {
				t.Fatalf("the regex closes at %d of %q", end, l)
			}
			if _, err := regexp.Compile(strings.ReplaceAll(l[len(head):len(l)-1], `\/`, "/")); err != nil {
				t.Fatalf("%q: %v", l, err)
			}
		}
		if n := strings.Count(q.Query, "\n"); n != strings.Count(mustQuery(t, p, excludeChecks()), "\n") {
			t.Fatalf("lines %d in\n%s", n, q.Query)
		}
	})
}

func mustQuery(t *testing.T, p Profile, c config.Checks) string {
	t.Helper()
	q, err := ClientMixQuery(p, c)
	if err != nil {
		t.Fatal(err)
	}
	return q.Query
}

// excludeRows は clientRows の 02 時に、外す印の列 (x_label・x_rule) のある行を足したもの。
func excludeRows(in *cwl.StartQueryInput) []map[string]string {
	h := time.Unix(*in.StartTime, 0).UTC()
	if h.Hour() != 2 {
		return clientRows(in)
	}
	t := h.Format("2006-01-02 15:04:05.000")
	row := func(ja4, cApp, sApp, cBrowser, xl, xr, n, ips string) map[string]string {
		return cwlogstest.Rows("t", t, "ja4", ja4, "has_ua", "1", "c_app_ios", cApp, "s_app_ios", sApp, "c_browser", cBrowser, "x_label", xl, "x_rule", xr, "n", n, "ips", ips)
	}
	return append(clientRows(in),
		row(ja4Tool, "0", "0", "1", "1", "0", "300", "20"),  // B の候補を検証済みのラベルで外す
		row(ja4ToolC2, "0", "0", "1", "0", "1", "50", "5"),  // B の候補を規則で外す
		row(ja4ToolC2, "0", "0", "1", "1", "1", "7", "1"),   // 両方
		row(ja4Browser, "0", "0", "1", "1", "0", "60", "6"), // ブラウザの名乗りで h2 (B の候補でない。今までどおり数える)
		row(ja4Tool, "1", "1", "0", "1", "0", "25", "2"),    // アプリの名乗り (A は外さない)
		row(ja4Tool, "0", "0", "0", "1", "0", "9", "1"),     // どの系統も名乗らない (今までどおり)
	)
}

func TestCollectClientMixExcluded(t *testing.T) {
	f := &cwlogstest.Fake{}
	f.On("ja4Fingerprint as ja4", cwlogstest.Response{RowsFor: excludeRows})
	f.On("stats count(*) as n by ip", cwlogstest.Response{RowsFor: clientIPRows})
	checks := excludeChecks()
	checks.ClientMismatch.MaxIPLookups = 6
	col, err := New(wafSource(), checks, f)
	if err != nil {
		t.Fatal(err)
	}
	col.Now = func() time.Time { return clientNow }
	col.Parts = &memParts{}
	col.Select(map[record.Kind]bool{record.KindWAFClient: true})
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: clientNow.Add(-3 * time.Hour), To: clientNow}, sink); err != nil {
		t.Fatal(err)
	}
	day := "2026-10-21"
	got := sink.metrics()
	want := map[string]float64{
		// 外した B の候補は、数と時の値に入れず、client_mix_excluded に数える
		day + "|" + MetricClientMixExcluded + "|browser|" + ja4Tool:         300,
		day + "|" + MetricClientMixExcluded + "|browser|" + ja4ToolC2:       57,
		day + "|" + MetricClientMix + "|browser|" + ja4Tool + "|-":          200,
		day + "|" + MetricClientMix + "|browser|" + ja4ToolC2 + "|-":        30,
		day + "|" + MetricClientMixIPs + "|browser|" + ja4Tool + "|-":       12,
		day + "|" + MetricClientMixHour + "|browser|" + ja4Tool + "|-|02":   120,
		day + "|" + MetricClientMixHour + "|browser|" + ja4ToolC2 + "|-|02": 30,
		// B の候補でないブラウザの名乗り・A・名乗らない要求は今までどおり
		day + "|" + MetricClientMix + "|browser|" + ja4Browser + "|-":      960,
		day + "|" + MetricClientMix + "|app_ios|" + ja4Tool + "|ok":        65,
		day + "|" + MetricClientMixHour + "|app_ios|" + ja4Tool + "|ok|02": 65,
		day + "|" + MetricClientMixUnclaimed + "|" + ja4Tool:               16,
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %v want %v", k, got[k], v)
		}
	}
	for k := range got {
		if strings.Contains(k, MetricClientMixExcluded+"|") && want[k] == 0 {
			t.Errorf("unexpected %s", k)
		}
	}
	// 止める案の IP を引き直すクエリも、B では外す要求を除く (検証済みのボットの IP を止める案に入れない)
	for _, in := range ipQueries(f) {
		q := *in.QueryString
		browser := strings.Contains(q, "cm_browser")
		if has := strings.Contains(q, "| filter not ispresent("+clientExLabel+")") && strings.Contains(q, "| filter not ispresent("+clientExRule+")"); has != browser {
			t.Errorf("exclusion filter %v in\n%s", has, q)
		}
	}
	if len(ipQueries(f)) != 2 {
		t.Fatalf("%d lookups", len(ipQueries(f)))
	}
}
