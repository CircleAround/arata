package checks

import (
	"context"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// 組を読むチェックは、すべて UserIPReader を満たす (材料の無い日を黙って「該当なし」にしない。ADR 0131)。
func TestUserIPReaders(t *testing.T) {
	want := map[string]bool{"user_multi_source": true, "user_inactive_access": true, "signup_burst": true, "trap_hit": true, "client_mismatch": true, "signup_waf_risk": true, "login_waf_risk": true, "user_watch": true, "login_followup": true, "action_surge": true, "new_account_activity": true,
		"write_repeat": true, "long_activity": true, // この 2 つは、送り元の単位を選んだときだけ読む (ADR 0154)
		"user_id_enumeration": true} // hourly の新しい利用者の線を書いたときだけ読む (ADR 0164)
	r := NewRegistry()
	for _, n := range r.Names() {
		c, _ := r.Get(n)
		if _, ok := c.(UserIPReader); ok != want[n] {
			t.Errorf("%s: UserIPReader = %v", n, ok)
		}
	}
}

// onlyMetrics は日の値だけを持つ Query (種類 From も見る)。
type onlyMetrics struct {
	store.Query
	ms []record.Metric
}

func (q onlyMetrics) Metrics(_ context.Context, f store.MetricFilter) ([]record.Metric, error) {
	var out []record.Metric
	for _, m := range q.ms {
		if m.Metric == f.Metric && m.Date >= f.From && m.Date <= f.To {
			out = append(out, m)
		}
	}
	return out, nil
}

func TestMissingUserIPs(t *testing.T) {
	row := func(date, source, name string, from record.Kind) record.Metric {
		return record.Metric{Date: date, Source: source, From: from, Metric: name, Value: 1}
	}
	act, sig := record.KindHTTPUserActivity, record.KindHTTPSignup
	q := onlyMetrics{ms: []record.Metric{
		row("2026-10-19", "app", cwlogs.MetricTrapIPHours, act), row("2026-10-20", "app", cwlogs.MetricTrapIPHours, act), row("2026-10-21", "app", cwlogs.MetricTrapIPHours, act),
		row("2026-10-21", "other", cwlogs.MetricTrapIPHours, act),
		row("2026-10-20", "app", record.MetricUserIPRecorded, act), // 記録がある (0 件でもよい)
		row("2026-10-21", "app", record.MetricUserIPRecorded, sig), // 別の種類の印は数えない
	}}
	n := UserIPNeed{From: act, Read: cwlogs.MetricTrapIPHours, First: "2026-10-20", Last: "2026-10-22", Covers: func(s string) bool { return s == "app" }}
	got, err := missingUserIPs(context.Background(), q, n)
	if err != nil || len(got) != 1 || strings.Join(got["app"], " ") != "2026-10-21" {
		t.Fatalf("%v %v", got, err)
	}
	n.Covers = nil
	if got, err = missingUserIPs(context.Background(), q, n); err != nil || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
}

// signup_waf_risk: 後の罠の当たりの記録が無い日があれば、medium のまま「分からない」と書く (fingerprint は変えない)。記録があれば今までと同じ。
func TestSignupWAFRiskUnknownLater(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	putRisk(m, "waf", "198.51.100.7", riskAt(10, 0, 0), 1, 1, ja4Rare)
	putSignupID(m, "user:42", "198.51.100.7", riskAt(10, 0, 30))
	put := func(name, key string, v float64) {
		t.Helper()
		if err := st.UpsertMetric(context.Background(), record.Metric{Date: "2026-10-21", Source: "app", From: record.KindHTTPUserActivity, Metric: name, Key: key, Value: v}); err != nil {
			t.Fatal(err)
		}
	}
	eval := func() Observation {
		t.Helper()
		obs, err := wafRisk().Evaluate(context.Background(), st, appWindow, &allowlist.List{})
		if err != nil || len(obs) != 1 {
			t.Fatalf("%v %v", obs, err)
		}
		return obs[0]
	}
	put(cwlogs.MetricTrapIPHours, "", 24)
	o := eval()
	if o.Severity != Medium || o.Data["later_unknown"] == nil || !strings.Contains(o.Summary, "分からない (記録の無い日: 2026-10-21)") {
		t.Fatalf("%+v", o)
	}
	fp := o.Fingerprint
	put(record.MetricUserIPRecorded, "", 1)
	if o = eval(); o.Severity != Medium || o.Data["later_unknown"] != nil || strings.Contains(o.Summary, "分からない") || o.Fingerprint != fp {
		t.Fatalf("記録のある日: %+v", o)
	}
	put(cwlogs.MetricTrapIPIDs, "198.51.100.9|42", float64(riskAt(11, 0, 0).Unix()))
	if o = eval(); o.Severity != High {
		t.Fatalf("罠の当たり: %+v", o)
	}
}

// noPairs は組の無いストア (期限で消えた・原本だけから作り直した)。
type noPairs struct{ store.Query }

func (q noPairs) Metrics(ctx context.Context, f store.MetricFilter) ([]record.Metric, error) {
	if record.IsUserIPMetric(f.Metric) {
		return nil, nil
	}
	return q.Query.Metrics(ctx, f)
}
