package checks

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/ja4"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// signup_waf_risk (ADR 0106 の 3 節の 3 段目・追記)。値はすべて架空。評価する日は 10-20 と 10-21 (appWindow)。

const riskLabel = "awswaf:managed:aws:acfp:risk_score:high"

// riskQuery は本物のストアの日の値に、ほかのチェックの finding を足したもの。
type riskQuery struct {
	*store.Dir
	findings map[string][]store.Finding
}

func (q riskQuery) Findings(_ context.Context, check string, _ []string) ([]store.Finding, error) {
	return q.findings[check], nil
}

func wafRisk() SignupWAFRisk {
	return SignupWAFRisk{Config: config.SignupWAFRisk{Labels: []string{riskLabel}, JoinWindow: "2m", FollowDays: 3},
		WAF: config.SignupWAF{Sources: []string{"waf"}, CreationPaths: []string{"/users"}}}
}

func riskAt(h, m, s int) time.Time { return time.Date(2026, 10, 21, h, m, s, 0, time.UTC) }

func putRisk(m metricSeed, source, ip string, minute time.Time, risky, posts float64, ja4 string) {
	date := minute.Format(record.DateLayout)
	key := ip + "|" + strconv.FormatInt(minute.Unix(), 10)
	m.put(date, source, cwlogs.MetricWAFSignupRiskPosts, key, risky)
	m.put(date, source, cwlogs.MetricWAFSignupRiskMinutePosts, key, posts)
	m.put(date, source, cwlogs.MetricWAFSignupRiskLabels, key+"|"+riskLabel, risky)
	if ja4 != "" {
		m.put(date, source, cwlogs.MetricWAFSignupRiskJA4, key+"|"+ja4, risky)
	}
}

func putSignupID(m metricSeed, id, ip string, at time.Time) {
	m.put(at.Format(record.DateLayout), "app", cwlogs.MetricSignupIDs, id+"|"+ip, float64(at.Unix()))
}

func TestSignupWAFRisk(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	// user:1: 10:00 の危険な POST の 30 秒後に登録 → medium
	putRisk(m, "waf", "198.51.100.7", riskAt(10, 0, 0), 1, 1, ja4Rare)
	putSignupID(m, "user:1", "198.51.100.7", riskAt(10, 0, 30))
	// user:2: 危険な POST の 90 秒前の登録も結ぶ (差は 2 分の中)。同じ分の作成の POST が 3 件 → ambiguous。後に罠の当たり → high
	putRisk(m, "waf", "198.51.100.8", riskAt(11, 5, 0), 1, 3, "")
	putSignupID(m, "user:2", "198.51.100.8", riskAt(11, 3, 30))
	m.put("2026-10-21", "app", cwlogs.MetricTrapIPIDs, "203.0.113.50|2", float64(riskAt(15, 0, 0).Unix()))
	// user:3: 前の日の登録で、今日 user_multi_source の finding → high (follow_days の中)
	putRisk(m, "waf", "198.51.100.9", time.Date(2026, 10, 20, 23, 59, 0, 0, time.UTC), 2, 2, "")
	putSignupID(m, "user:3", "198.51.100.9", time.Date(2026, 10, 20, 23, 59, 40, 0, time.UTC))
	// 結ばないもの: 送り元が違う・3 分離れた・数えないソースの WAF・source_ips の送り元
	putSignupID(m, "user:4", "198.51.100.70", riskAt(10, 0, 30))
	putRisk(m, "waf", "198.51.100.10", riskAt(12, 0, 0), 1, 1, "")
	putSignupID(m, "user:5", "198.51.100.10", riskAt(12, 3, 1))
	putRisk(m, "waf", "198.51.100.12", riskAt(13, 0, 0), 1, 1, "")
	putSignupID(m, "user:8", "198.51.100.12", riskAt(12, 57, 59)) // 2 分 1 秒前
	putRisk(m, "other", "198.51.100.11", riskAt(12, 0, 0), 1, 1, "")
	putSignupID(m, "user:6", "198.51.100.11", riskAt(12, 0, 10))
	putRisk(m, "waf", "203.0.113.20", riskAt(12, 0, 0), 1, 1, "")
	putSignupID(m, "user:7", "203.0.113.20", riskAt(12, 0, 10))
	q := riskQuery{Dir: st, findings: map[string][]store.Finding{
		"user_multi_source":    {{Check: "user_multi_source", Key: "user:3|2026-10-21", Severity: "high"}},
		"user_inactive_access": {{Check: "user_inactive_access", Key: "user:9|2026-10-21", Severity: "critical"}},
	}}
	obs, err := wafRisk().Evaluate(context.Background(), q, appWindow, prefixAllowlist(t))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Observation{}
	for _, o := range obs {
		got[o.Key] = o
	}
	if keysOf(got) != "user:1|2026-10-21,user:2|2026-10-21,user:3|2026-10-20" {
		t.Fatalf("%v", keysOf(got))
	}
	o1 := got["user:1|2026-10-21"]
	if o1.Severity != Medium || fmt.Sprint(o1.Data["labels"]) != "["+riskLabel+"]" || fmt.Sprint(o1.Data["ja4"]) != "["+ja4Rare+"]" ||
		o1.Data["ip"] != "198.51.100.7" || o1.Data["gap_seconds"] != 30 || o1.Data["ambiguous"] != false || o1.Data["estimated"] != true {
		t.Fatalf("%+v", o1.Data)
	}
	o2 := got["user:2|2026-10-21"]
	if o2.Severity != High || o2.Data["ambiguous"] != true || o2.Data["gap_seconds"] != -90 ||
		fmt.Sprint(o2.Data["later"]) != "[trap_hit]" || fmt.Sprint(o2.Data["related"]) != "[trap_hit]" {
		t.Fatalf("%+v", o2.Data)
	}
	o3 := got["user:3|2026-10-20"]
	if o3.Severity != High || fmt.Sprint(o3.Data["later"]) != "[user_multi_source]" {
		t.Fatalf("%+v", o3.Data)
	}
	if e := EvidenceOf(o2); fmt.Sprint(e.Sets["later"]) != "[trap_hit]" || fmt.Sprint(e.Sets["labels"]) != "["+riskLabel+"]" {
		t.Fatalf("%s", e.String())
	}
}

// 後の動きは登録の日から follow_days の間だけ。登録より前の finding は数えない。
func TestSignupWAFRiskFollowDays(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	putRisk(m, "waf", "198.51.100.7", riskAt(10, 0, 0), 1, 1, "")
	putSignupID(m, "user:1", "198.51.100.7", riskAt(10, 0, 30))
	q := riskQuery{Dir: st, findings: map[string][]store.Finding{
		"user_inactive_access": {{Key: "user:1|2026-10-20"}, {Key: "user:1|2026-10-24"}},
	}}
	obs, err := wafRisk().Evaluate(context.Background(), q, appWindow, prefixAllowlist(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 1 || obs[0].Severity != Medium {
		t.Fatalf("%+v", obs)
	}
}

func TestSignupWAFRiskDisabled(t *testing.T) {
	if d := (SignupWAFRisk{}).Disabled(); d == "" {
		t.Fatal("labels が空でも動く")
	}
	if d := wafRisk().Disabled(); d != "" {
		t.Fatal(d)
	}
	c := wafRisk()
	if kinds(c.Needs()) != "waf_signup,http_signup" || c.Name() != "signup_waf_risk" {
		t.Fatalf("%v %s", c.Needs(), c.Name())
	}
}

// wafRiskObs は user:1 の登録 1 つの観測。trap なら同じ日に罠の当たりがある。
func wafRiskObs(t *testing.T, trap bool) Observation {
	t.Helper()
	st := newStore(t)
	m := metricSeed{st, t}
	putRisk(m, "waf", "198.51.100.7", riskAt(10, 0, 0), 1, 1, "")
	putSignupID(m, "user:1", "198.51.100.7", riskAt(10, 0, 30))
	if trap {
		m.put("2026-10-21", "app", cwlogs.MetricTrapIPIDs, "198.51.100.7|1", float64(riskAt(11, 0, 0).Unix()))
	}
	obs, err := wafRisk().Evaluate(context.Background(), riskQuery{Dir: st}, appWindow, prefixAllowlist(t))
	if err != nil || len(obs) != 1 {
		t.Fatalf("%v %+v", err, obs)
	}
	return obs[0]
}

// 日の値の key と値はログ由来 (ADR 0041)。任意の key と値で判定する。
// 守る規則:
//   - Key は `<kind>:<id>|<日>` で、日は評価する日から follow_days − 1 日前までの日。重大度は medium か high で、high なら later が空でない
//   - data の ip は IP の正規の形で、labels は設定したラベルだけ、ja4 は JA4 の形だけ。gap_seconds は join_window と 1 分の中
func FuzzSignupWAFRisk(f *testing.F) {
	f.Add("198.51.100.7|1792576800", "user:1|198.51.100.7", "198.51.100.7|1", riskLabel, ja4Rare, 1792576830.0, 1.0)
	f.Add("x|y", "user|", "|", "awswaf:x", "bad", math.NaN(), math.Inf(1))
	f.Add("2001:db8::1|1792576800", "a:b|2001:db8::1", "2001:db8::1|b", riskLabel, "", 1792576700.0, 1e308)
	f.Fuzz(func(t *testing.T, postKey, signupKey, trapKey, label, fp string, at, v float64) {
		m := func(date, key string, val float64) record.Metric {
			return record.Metric{Date: date, Source: "waf", Key: key, Value: val}
		}
		day := time.Unix(int64(math.Max(0, math.Min(at, 4e9))), 0).UTC().Format(record.DateLayout)
		q := metricsOnlyQuery{suspensionQuery{metrics: map[string][]record.Metric{
			cwlogs.MetricWAFSignupRiskPosts:       {m("2026-10-21", postKey, v)},
			cwlogs.MetricWAFSignupRiskMinutePosts: {m("2026-10-21", postKey, v)},
			cwlogs.MetricWAFSignupRiskLabels:      {m("2026-10-21", postKey+"|"+label, v)},
			cwlogs.MetricWAFSignupRiskJA4:         {m("2026-10-21", postKey+"|"+fp, v)},
			cwlogs.MetricSignupIDs:                {m(day, signupKey, at), m("2026-10-21", signupKey, at)},
			cwlogs.MetricTrapIPIDs:                {m("2026-10-21", trapKey, v)},
		}}}
		c := wafRisk()
		obs, err := c.Evaluate(context.Background(), q, appWindow, prefixAllowlist(t))
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range obs {
			user, date, ok := cutLast(o.Key, "|")
			if !ok || !validUserKey(user) || date < "2026-10-18" || date > "2026-10-21" {
				t.Fatalf("key %q", o.Key)
			}
			later, _ := o.Data["later"].([]string)
			if o.Severity != Medium && o.Severity != High || (o.Severity == High) != (len(later) > 0) {
				t.Fatalf("%s %v", o.Severity, later)
			}
			if ip, _ := o.Data["ip"].(string); !canonicalIP(ip) {
				t.Fatalf("ip %q", ip)
			}
			for _, l := range o.Data["labels"].([]string) {
				if l != riskLabel {
					t.Fatalf("label %q", l)
				}
			}
			for _, x := range o.Data["ja4"].([]string) {
				if !ja4.Valid(x) {
					t.Fatalf("ja4 %q", x)
				}
			}
			if g := o.Data["gap_seconds"].(int); g < -120 || g > 179 {
				t.Fatalf("gap %d", g)
			}
		}
	})
}

// metricsOnlyQuery は日の値だけのストアで、ほかのチェックの finding は無い。
type metricsOnlyQuery struct{ suspensionQuery }

func (metricsOnlyQuery) Findings(context.Context, string, []string) ([]store.Finding, error) {
	return nil, nil
}

// 評価する日より前 (follow_days − 1 日まで) の登録も見直し、窓の日の後の動きで high に上げる。
func TestSignupWAFRiskLookback(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	at := time.Date(2026, 10, 19, 8, 0, 0, 0, time.UTC)
	putRisk(m, "waf", "198.51.100.7", at, 1, 1, "")
	putSignupID(m, "user:9", "198.51.100.7", at.Add(20*time.Second))
	m.put("2026-10-20", "app", cwlogs.MetricTrapIPIDs, "203.0.113.50|9", float64(at.Add(30*time.Hour).Unix()))
	obs, err := wafRisk().Evaluate(context.Background(), riskQuery{Dir: st}, appWindow, prefixAllowlist(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 1 || obs[0].Key != "user:9|2026-10-19" || obs[0].Severity != High {
		t.Fatalf("%+v", obs)
	}
}
