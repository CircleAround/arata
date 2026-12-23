package cwlogs

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
)

// WAF のマネージドのルールグループのラベルの件数 (ADR 0106 の 3 節の 1 段目)。値はすべて架空。

const (
	lblATPMissing   = "awswaf:managed:aws:atp:signal:missing_credential"
	lblATPVolume    = "awswaf:managed:aws:atp:aggregate:volumetric:ip:high"
	lblACFPCreate   = "awswaf:managed:aws:acfp:signal:creation_page"
	lblACFPRegister = "awswaf:managed:aws:acfp:signal:registration_page"
	lblACFPMissing  = "awswaf:managed:aws:acfp:signal:missing_credential"
	lblACFPRisk     = "awswaf:managed:aws:acfp:risk_score:high"
)

func labelChecks() config.Checks {
	c := wafEquivChecks()
	c.WAFManagedLabels = config.WAFManagedLabels{Sources: []string{"waf"}, Labels: []string{lblATPMissing, lblATPVolume, lblACFPCreate, lblACFPRegister, lblACFPMissing, lblACFPRisk},
		MissingCredentialShare: 0.95, MissingCredentialMin: 20}
	return c
}

// labelMsg は WAF のログの @message (空白の無い JSON) のうち、labels の配列の部分 (ほかの項目は省く)。
func labelMsg(labels ...string) string {
	var l []string
	for _, x := range labels {
		l = append(l, `{"name":"`+x+`"}`)
	}
	return `{"action":"ALLOW","labels":[` + strings.Join(l, ",") + `]}`
}

func labelEv(day, hour int, acl, action, path string, n int, labels ...string) cwlogstest.Event {
	e := wafEv(day, hour, acl, action, "Default_Action", "REGULAR", "POST", path, "198.51.100.50", n)
	e.Fields["@message"] = labelMsg(labels...)
	return e
}

func labelEvents() []cwlogstest.Event {
	ev := wafEvents()
	ev = append(ev,
		// ログイン: 3 件に missing_credential、2 件に別の ATP のラベル (分母は ATP のどれかが付いた要求 = 5)
		labelEv(21, 5, "prod-waf", "ALLOW", "/login", 3, lblATPMissing),
		labelEv(21, 6, "prod-waf", "ALLOW", "/login", 2, lblATPVolume, "awswaf:managed:aws:atp:signal:credential_compromised"),
		// 登録: 作成のパス 4 件 (うち 4 件に missing_credential、1 件は BLOCK)、登録のページ 6 件。ACFP の分母は作成のパスの印 (= 4)
		labelEv(21, 5, "prod-waf", "ALLOW", "/signup", 3, lblACFPCreate, lblACFPMissing),
		labelEv(21, 6, "prod-waf", "BLOCK", "/signup", 1, lblACFPCreate, lblACFPMissing, lblACFPRisk),
		labelEv(21, 5, "prod-waf", "ALLOW", "/signup", 6, lblACFPRegister),
		// 別の WebACL
		labelEv(21, 7, "stg-waf", "ALLOW", "/login", 2, lblATPMissing),
		// 似た名前 (後ろに続きがある) は数えない (名前の後ろの " まで当てる)
		labelEv(21, 7, "prod-waf", "ALLOW", "/x", 1, lblACFPRisk+"_x"),
	)
	// 要求の側 (ヘッダーの値) に同じ文字列があっても、JSON の文字列の中では " が \" になるので数えない (偽りのヘッダーで数を増やせない)
	spoof := wafEv(21, 7, "prod-waf", "ALLOW", "Default_Action", "REGULAR", "GET", "/", "198.51.100.51", 7)
	spoof.Fields["@message"] = `{"httpRequest":{"headers":[{"name":"X-A","value":"\"name\":\"` + lblATPMissing + `\""}]},"labels":[]}`
	return append(ev, spoof)
}

func runLabels(t *testing.T, src config.Source, c config.Checks, parts PartStore, ends ...time.Time) (*sinkRecorder, *Collector, *cwlogstest.Fake) {
	t.Helper()
	sim := &cwlogstest.Sim{Events: labelEvents()}
	f := &cwlogstest.Fake{}
	registerWAF(f, sim, wafPreds{c: c})
	f.On("as waf_ip_rate_p50", wafRateResp())
	f.On("as k by acl, grp, n", sim.Response(nil))
	col, err := New(src, c, f)
	if err != nil {
		t.Fatal(err)
	}
	col.Sleep = func(context.Context, time.Duration) error { return nil }
	sink := &sinkRecorder{}
	if parts == nil {
		if err := col.Collect(context.Background(), collect.Window{From: now.Add(-24 * time.Hour), To: now}, sink); err != nil {
			t.Fatal(err)
		}
		return sink, col, f
	}
	col.Parts = parts
	from := now.Add(-24 * time.Hour)
	for _, end := range ends {
		at := end
		col.Now = func() time.Time { return at }
		if err := col.Collect(context.Background(), collect.Window{From: from, To: end}, sink); err != nil {
			t.Fatal(err)
		}
		from = end
	}
	return sink, col, f
}

func TestWAFLabelsCollect(t *testing.T) {
	sink, c, _ := runLabels(t, wafSource(), labelChecks(), nil)
	m := sink.metrics()
	d := "2026-10-21|"
	want := map[string]float64{
		d + "waf_label|prod-waf|" + lblATPMissing + "|ALLOW":   3,
		d + "waf_label|prod-waf|" + lblATPVolume + "|ALLOW":    2,
		d + "waf_label|prod-waf|" + lblACFPCreate + "|ALLOW":   3,
		d + "waf_label|prod-waf|" + lblACFPCreate + "|BLOCK":   1,
		d + "waf_label|prod-waf|" + lblACFPMissing + "|ALLOW":  3,
		d + "waf_label|prod-waf|" + lblACFPMissing + "|BLOCK":  1,
		d + "waf_label|prod-waf|" + lblACFPRisk + "|BLOCK":     1,
		d + "waf_label|prod-waf|" + lblACFPRegister + "|ALLOW": 6,
		d + "waf_label|stg-waf|" + lblATPMissing + "|ALLOW":    2,
		// 分母: ATP はどれかの ATP のラベルが付いた要求、ACFP は作成のパスの印
		d + "waf_label_ns|prod-waf|atp":  5,
		d + "waf_label_ns|prod-waf|acfp": 4,
		d + "waf_label_ns|stg-waf|atp":   2,
	}
	got := map[string]float64{}
	for k, v := range m {
		if strings.Contains(k, "|waf_label") {
			got[k] = v
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %v\nwant %v", got, want)
	}
	// 日の頭から読むソースは時の値を作らない
	for k := range m {
		if strings.Contains(k, "|waf_label_hour|") || strings.Contains(k, "|waf_label_action_hour|") || strings.Contains(k, "|waf_label_rule_hour|") {
			t.Fatalf("daily source made %s", k)
		}
	}
	// coverage: 読んだ日 2、どれかのラベルが付いた日 1、名前空間ごとの missing_credential の割合
	st := c.FormatStats().WAFLabels
	if st == nil || st.Days != 2 || st.DaysWithAny != 1 {
		t.Fatalf("stats: %+v", st)
	}
	if fmt.Sprint(st.Shares) != "[{prod-waf acfp 4 4} {prod-waf atp 3 5} {stg-waf atp 2 2}]" {
		t.Fatalf("shares: %v", st.Shares)
	}
	// 既存の値は変わらない (同じクエリの列を足しただけ)
	if want := goldenMetrics(t, "equiv_waf.golden"); want[d+"waf_rule_action|prod-waf|AWS-AWSManagedRulesCommonRuleSet|BLOCK"] != m[d+"waf_rule_action|prod-waf|AWS-AWSManagedRulesCommonRuleSet|BLOCK"] {
		t.Fatal("waf_rule_action changed")
	}
}

// 時の単位で読むソースは時の値 waf_label_hour も作り、日の値は日の頭から読んだときと同じ。
func TestWAFLabelsHourly(t *testing.T) {
	daily, _, _ := runLabels(t, wafSource(), labelChecks(), nil)
	src := wafSource()
	src.Collect, src.IngestDelay = config.CollectHourlyMode, 5*time.Minute
	hourly, _, f := runLabels(t, src, labelChecks(), &memParts{}, now.Add(-3*time.Hour+5*time.Minute), now.Add(5*time.Minute))
	dm, hm := daily.metrics(), hourly.metrics()
	for k, v := range dm {
		if strings.Contains(k, "|waf_label") && hm[k] != v {
			t.Errorf("%s: hourly %v, daily %v", k, hm[k], v)
		}
	}
	d := "2026-10-21|"
	for k, want := range map[string]float64{
		d + "waf_label_hour|prod-waf|" + lblATPMissing + "|05":  3,
		d + "waf_label_hour|prod-waf|" + lblACFPMissing + "|05": 3,
		d + "waf_label_hour|prod-waf|" + lblACFPMissing + "|06": 1,
		d + "waf_label_hour|stg-waf|" + lblATPMissing + "|07":   2,
		// action ごとの時の値 (waf_collateral の材料。ADR 0142 の 3 節)
		d + "waf_label_action_hour|prod-waf|" + lblACFPMissing + "|ALLOW|05": 3,
		d + "waf_label_action_hour|prod-waf|" + lblACFPMissing + "|BLOCK|06": 1,
		d + "waf_label_action_hour|prod-waf|" + lblACFPRisk + "|BLOCK|06":    1,
		// 終了ルールごとの時の値 (waf_collateral の exclude_rules の材料。ADR 0142 の追記)。BLOCK・CAPTCHA・CHALLENGE だけ
		d + "waf_label_rule_hour|prod-waf|" + lblACFPMissing + "|BLOCK|Default_Action|06": 1,
		d + "waf_label_rule_hour|prod-waf|" + lblACFPRisk + "|BLOCK|Default_Action|06":    1,
	} {
		if hm[k] != want {
			t.Errorf("%s = %v, want %v", k, hm[k], want)
		}
	}
	for k := range hm {
		if strings.Contains(k, "|waf_label_rule_hour|") && (strings.Contains(k, "|ALLOW|") || strings.Contains(k, "|COUNT|")) {
			t.Errorf("数えない action の終了ルールごとの値: %s", k)
		}
	}
	for _, q := range f.Queries() {
		if strings.Contains(q, "as lines_total") && !strings.Contains(q, "strcontains(") {
			t.Fatalf("waf_lines without label columns: %s", q)
		}
	}
}

func TestWAFLabelsQuery(t *testing.T) {
	p, _ := ProfileFor(wafSource())
	plain := WAFQueries(p, wafEquivChecks())
	c := labelChecks()
	col, err := New(wafSource(), c, &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	qs := col.formatQueries()
	if len(qs) != len(plain) {
		t.Fatalf("本数は増えない: %d → %d", len(plain), len(qs))
	}
	// 2 本目以降は変わらない
	for i := 1; i < len(qs); i++ {
		if qs[i].Query != plain[i].Query {
			t.Fatalf("%s changed", qs[i].Name)
		}
	}
	q := qs[0].Query
	for _, want := range []string{
		`strcontains(@message, '"name":"` + lblATPMissing + `"') as ` + "lf_" + WAFLabelColumn(lblATPMissing)[3:],
		"sum(" + "lf_" + WAFLabelColumn(lblATPMissing)[3:] + ") as " + WAFLabelColumn(lblATPMissing),
		// ATP の分母 (どれかの ATP のラベル)。ACFP は作成のパスの印の列を使うので、名前空間の列を足さない
		`strcontains(@message, '"name":"awswaf:managed:aws:atp:') as lf_ns_atp`, "sum(lf_ns_atp) as wn_atp",
	} {
		if !strings.Contains(q, want) {
			t.Errorf("waf_lines lacks %q:\n%s", want, q)
		}
	}
	if strings.Contains(q, "wn_acfp") {
		t.Fatal("ACFP の分母は作成のパスの印")
	}
	// 軸は変えない ((日, WebACL, ルール, action))。列の名前はラベルの名前から作る (並べ替えても同じ列)
	if !strings.Contains(q, " by bin(1d) as day, acl, rule, action") {
		t.Fatalf("axes changed: %s", q)
	}
	r := labelChecks()
	r.WAFManagedLabels.Labels = []string{lblACFPRisk, lblACFPMissing, lblACFPRegister, lblACFPCreate, lblATPVolume, lblATPMissing}
	col2, _ := New(wafSource(), r, &cwlogstest.Fake{})
	if col2.formatQueries()[0].Query != q {
		t.Fatal("ラベルの順で列が変わった")
	}
	// 数えないソース (sources に無い) はクエリを変えない
	o := labelChecks()
	o.WAFManagedLabels.Sources = []string{"other"}
	col3, _ := New(wafSource(), o, &cwlogstest.Fake{})
	if col3.formatQueries()[0].Query != plain[0].Query {
		t.Fatal("sources に無いソースのクエリが変わった")
	}
	// 長さ: 上限 60 個の長い名前でも、Insights の上限を超えれば LongQueries が知らせる (run はそのソースを誤りにする)
	long := labelChecks()
	long.WAFManagedLabels.Labels = nil
	for i := 0; i < config.MaxWAFManagedLabels; i++ {
		long.WAFManagedLabels.Labels = append(long.WAFManagedLabels.Labels, fmt.Sprintf("awswaf:managed:aws:acfp:%s%02d", strings.Repeat("x", 150), i))
	}
	col4, _ := New(wafSource(), long, &cwlogstest.Fake{})
	if l := col4.LongQueries(); len(l) != 1 || !strings.Contains(l[0], "waf_managed_labels") {
		t.Fatalf("long: %v", l)
	}
	if l := col.LongQueries(); len(l) != 0 {
		t.Fatalf("推奨の数のラベルは収まる: %v", l)
	}
}

// 形を通ったラベルの名前は、クエリの文字列から抜け出さず (Sim が文を読める)、名前の項目にだけ当たる (要求の側の値には当たらない)。
func FuzzWAFLabelColumn(f *testing.F) {
	for _, s := range []string{lblATPMissing, lblACFPRisk, "awswaf:x", "awswaf:a'b", `awswaf:a"b`, "awswaf:a,b", "awswaf:a) as x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if !config.ValidWAFManagedLabel(s) {
			return
		}
		w := config.WAFManagedLabels{Sources: []string{"waf"}, Labels: []string{s}}
		q := withWAFLabels("x\n| stats count(*) as lines_total by acl", w)
		hit := cwlogstest.Event{Time: now.Add(-time.Hour), Fields: map[string]string{"acl": "a", "@message": labelMsg(s)}, N: 2}
		spoof := cwlogstest.Event{Time: now.Add(-time.Hour), Fields: map[string]string{"acl": "a", "@message": `{"headers":[{"value":"\"name\":\"` + s + `\""}],"labels":[]}`}, N: 3}
		rows := (&cwlogstest.Sim{Events: []cwlogstest.Event{hit, spoof}}).Rows(strings.TrimPrefix(q, "x\n"), now.Add(-2*time.Hour), now, nil)
		if len(rows) != 1 || rows[0][WAFLabelColumn(s)] != "2" || rows[0]["lines_total"] != "5" {
			t.Fatalf("%q: %v\n%s", s, rows, q)
		}
	})
}

// waf_collateral の labels[].exclude_rules (ADR 0142 の追記) は判定だけ。クエリの文も本数も変えない (終了ルールは waf_lines の軸に既にある)。
func TestWAFLabelsExcludeRulesKeepQueries(t *testing.T) {
	src := wafSource()
	src.Collect = config.CollectHourlyMode
	queries := func(c config.Checks) []string {
		col, err := New(src, c, &cwlogstest.Fake{})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, q := range col.formatQueries() {
			out = append(out, q.Name+"\n"+q.Query)
		}
		return out
	}
	plain := labelChecks()
	plain.WAFCollateral.Labels = []config.WAFCollateralLabel{{Label: lblACFPRisk, Severity: "medium"}}
	with := labelChecks()
	with.WAFCollateral.Labels = []config.WAFCollateralLabel{{Label: lblACFPRisk, Severity: "medium", ExcludeRules: []string{"crawler-limit-example", "Default_Action"}}}
	a, b := queries(plain), queries(with)
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("exclude_rules で文が変わった:\n%v\n---\n%v", a, b)
	}
	for _, q := range b {
		if strings.Contains(q, "crawler-limit-example") {
			t.Fatalf("exclude_rules の名前がクエリに入った: %s", q)
		}
	}
}
