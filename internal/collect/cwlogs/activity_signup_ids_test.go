package cwlogs

import (
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/record"
)

// signup_waf_risk の材料: その日の登録の成功をすべて signup_ids に残す (ADR 0106 の追記)。signup_waf_risk.labels を書いたときだけ。値はすべて架空。
func TestActivitySignupIDs(t *testing.T) {
	parts := &memParts{}
	col, _ := activityCollector(t, &cwlogstest.Sim{Events: activityEvents()}, parts, activityNow, record.KindHTTPUserActivity, record.KindHTTPSignup)
	col.LastSeen = &memLastSeen{since: "2026-06-01"}
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: activityNow.Add(-time.Hour), To: activityNow}, sink); err != nil {
		t.Fatal(err)
	}
	for k := range sink.metrics() {
		if strings.Contains(k, "|"+MetricSignupIDs+"|") {
			t.Fatalf("signup_waf_risk を書かずに残した: %s", k)
		}
	}
	// 書いたら、束の送り元でない登録も含めて全部残す。From は http_signup
	col.checks.SignupWAFRisk.Labels = []string{"awswaf:managed:aws:acfp:risk_score:high"}
	sink = &sinkRecorder{}
	if err := col.emitActivity(t.Context(), DayStart(activityNow), activityNow, sink); err != nil {
		t.Fatal(err)
	}
	m := sink.metrics()
	day := "2026-10-21|" + MetricSignupIDs + "|"
	if got := m[day+"user:60|203.0.113.7"]; got != float64(day21(4, 0, 0).Unix()) {
		t.Fatalf("user:60 = %v in %v", got, m)
	}
	n := 0
	for k := range m {
		if strings.HasPrefix(k, day) {
			n++
		}
	}
	if n != 4 {
		t.Fatalf("signup_ids = %d, want 4 (担当が作った登録は除く)", n)
	}
	for _, r := range sink.recs {
		if mm, ok := r.(record.Metric); ok && mm.Metric == MetricSignupIDs && mm.From != record.KindHTTPSignup {
			t.Fatalf("%+v", mm)
		}
	}
}
