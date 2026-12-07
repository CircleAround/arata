package cwlogs

import (
	"context"
	"math"
	"sort"
	"strconv"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/ja4"
	"github.com/CircleAround/arata/internal/record"
)

// 危険のラベルの付いた作成の POST の日の値 (signup_waf_risk の材料。ADR 0106 の 3 節の 3 段目・追記)。signup_waf の部分の行から作る (クエリは変えない)。
//
// 決定:
//   - 登録の成功との突き合わせはチェックの側で行う。WAF と登録は別のソースで、続きから読む位置が別々に進むので、収集の時に結ぶと片方だけ読み進んだ日を作り直せない
//   - 残すのは、危険のラベルが 1 つでも付いた作成の POST のある (送り元, 分) だけ。WAF のログに request_id は無いので、鍵は送り元と時刻だけ
//   - risky は、その分の危険のラベルごとの数の最大 (ラベルの和は同じ要求を重ねて数えるので、少なめに数える下限)。posts はその分の作成の POST の全数 (ambiguous の材料)
//   - 1 日に signupWAFRiskTop 組まで (risky の多い順、同じなら key の順)。超えた数は signup_waf_risk_dropped に残す
const (
	MetricWAFSignupRiskPosts       = "signup_waf_risk_posts"        // key = <送り元>|<分の頭の UNIX 秒>。危険のラベルの付いた作成の POST の数 (下限)
	MetricWAFSignupRiskMinutePosts = "signup_waf_risk_minute_posts" // key は同じ。その分のその送り元の作成の POST の全数
	MetricWAFSignupRiskLabels      = "signup_waf_risk_labels"       // key = <送り元>|<分>|<ラベル>。ラベルごとの数
	MetricWAFSignupRiskJA4         = "signup_waf_risk_ja4"          // key = <送り元>|<分>|<JA4>。危険のラベルの付いた行の JA4 ごとの数
	MetricWAFSignupRiskDropped     = "signup_waf_risk_dropped"      // key なし。signupWAFRiskTop を超えて残さなかった組の数

	signupWAFRiskTop = 500
)

// riskMinuteKey は (送り元, 分) の key。
func riskMinuteKey(ip string, minute time.Time) string {
	return ip + "|" + strconv.FormatInt(minute.UTC().Truncate(time.Minute).Unix(), 10)
}

// riskMinute は (送り元, 分) の危険な作成の POST。
type riskMinute struct {
	risky, posts float64
	labels       map[string]float64 // ラベルの名前 → 数
	ja4          map[string]float64 // 危険のラベルの付いた行の JA4 → 数
}

// signupWAFRiskMinutes は signup_waf の行から、日 → (送り元, 分) → 危険な作成の POST を作る。labels は列 → ラベルの名前。
func signupWAFRiskMinutes(rows []map[string]string, labels map[string]string) map[string]map[string]*riskMinute {
	all := map[string]map[string]float64{} // key → その分の作成の POST の全数
	out := map[string]map[string]*riskMinute{}
	for _, raw := range rows {
		r, ok := readSignupWAFRow(raw)
		if !ok || !r.creation || r.ip == "" {
			continue
		}
		day, key := r.t.Format(record.DateLayout), riskMinuteKey(r.ip, r.t)
		if all[day] == nil {
			all[day] = map[string]float64{}
		}
		all[day][key] = math.Min(all[day][key]+r.n, maxRequestCount)
		var risky float64
		found := map[string]float64{}
		for col, name := range labels {
			v := math.Min(math.Floor(num(raw[col])), r.n)
			if v >= 1 {
				found[name] = v
				risky = math.Max(risky, v)
			}
		}
		if risky < 1 {
			continue
		}
		if out[day] == nil {
			out[day] = map[string]*riskMinute{}
		}
		m := out[day][key]
		if m == nil {
			m = &riskMinute{labels: map[string]float64{}, ja4: map[string]float64{}}
			out[day][key] = m
		}
		m.risky = math.Min(m.risky+risky, maxRequestCount)
		for name, v := range found {
			addFloatKey(m.labels, name, v)
		}
		if r.ja4 != "" && ja4.Valid(r.ja4) {
			addFloatKey(m.ja4, r.ja4, risky)
		}
	}
	for day, d := range out {
		for key, m := range d {
			m.posts = math.Max(all[day][key], m.risky)
			for name, v := range m.labels {
				m.labels[name] = math.Min(v, m.risky)
			}
		}
	}
	return out
}

// riskLabelColumns は設定した危険のラベルの列 → 名前。
func riskLabelColumns(labels []string) map[string]string {
	out := make(map[string]string, len(labels))
	for _, l := range labels {
		out[signupWAFColumn(l)] = l
	}
	return out
}

// emitSignupWAFRisk は日 day の危険な作成の POST の日の値を出す。
func (c *Collector) emitSignupWAFRisk(ctx context.Context, day string, d map[string]*riskMinute, sink collect.RecordSink) error {
	emit := func(name, key string, v float64) error {
		return sink.Emit(ctx, record.Metric{Date: day, Source: c.src.ID, From: record.KindWAFSignup, Metric: name, Key: key, Value: v})
	}
	keys := make([]string, 0, len(d))
	for k := range d {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if a, b := d[keys[i]].risky, d[keys[j]].risky; a != b {
			return a > b
		}
		return keys[i] < keys[j]
	})
	if len(keys) > signupWAFRiskTop {
		if err := emit(MetricWAFSignupRiskDropped, "", float64(len(keys)-signupWAFRiskTop)); err != nil {
			return err
		}
		keys = keys[:signupWAFRiskTop]
	}
	for _, k := range keys {
		m := d[k]
		if err := emit(MetricWAFSignupRiskPosts, k, m.risky); err != nil {
			return err
		}
		if err := emit(MetricWAFSignupRiskMinutePosts, k, m.posts); err != nil {
			return err
		}
		for _, l := range sortedFloatKeys(m.labels) {
			if err := emit(MetricWAFSignupRiskLabels, k+"|"+l, m.labels[l]); err != nil {
				return err
			}
		}
		for _, fp := range sortedFloatKeys(m.ja4) {
			if err := emit(MetricWAFSignupRiskJA4, k+"|"+fp, m.ja4[fp]); err != nil {
				return err
			}
		}
	}
	return nil
}

func sortedFloatKeys(m map[string]float64) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
