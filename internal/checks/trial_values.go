package checks

import "math"

// trialValue は、試しの行に写す 1 つの数。out は報告の名前で、data の同じ名前から取る。in を書けば、data の in の中の key から取る
// (in が並びなら先頭の物)。of を書けば、data から計算する。
type trialValue struct {
	out, in, key string
	of           func(data map[string]any) any
}

// trialValues は、試しの検査 (ADR 0168) の報告の行に写してよい数。線を決めるのに要る物だけを、検査ごとに書く。
// 決定 (#437): 表に無い項目は写さない。数を写さない検査も nil と書き、書き忘れをテストで見分ける。個人の値 (利用者の ID・IP) を指す項目は書かない。
var trialValues = map[string][]trialValue{
	"payment_probe":        {{out: "count_min"}, {out: "count_max"}, {out: "line"}},
	"action_surge":         {{out: "users_min"}, {out: "users_max"}, {out: "line"}, {out: "day_peak_users"}, {out: "baseline_max_users", in: "baseline", key: "max_users"}, {out: "baseline_days", in: "baseline", key: "days"}},
	"new_account_activity": {{out: "count_min"}, {out: "count_max"}, {out: "line"}, {out: "minutes_after_signup"}, {out: "cluster_signups"}, {out: "more_findings"}, {out: "max_findings_per_day"}},
	"page_harvest":         {{out: "count"}, {out: "line"}, {out: "usual_max"}, {out: "baseline_days_read"}},
	"user_watch":           {{out: "count", of: watchMost}, {out: "line", of: watchLine}},
	"waf_rule_expect":      {{out: "count", of: expectMost}, {out: "line", of: func(d map[string]any) any { return d["min_count"] }}},
	"user_id_enumeration": {
		// 60 分の窓の判定 (利用者・クエリの番号)
		{out: "ids_min", in: "window", key: "ids_min"}, {out: "ids_max", in: "window", key: "ids_max"}, {out: "line", in: "window", key: "min_distinct"},
		{out: "ids_denied_min", in: "window", key: "ids_denied_min"}, {out: "high_min_denied"},
		// 1 日の判定 (ID の最も多い型) と、数日の窓の和
		{out: "ids", in: "templates", key: "ids"}, {out: "ids_denied", in: "templates", key: "ids_denied"}, {out: "app_band", of: probeAppBand}, {out: "user_band", in: "templates", key: "user_band"},
		{out: "templates_matched"}, {out: "window_sum", of: probeWindow("sum")}, {out: "window_app_band", of: probeWindow("app_band")}, {out: "window_user_band", of: probeWindow("user_band")},
	},

	// 写さない (試しで線を決めるのに要る数が決まったら、ここから上へ移す)
	"root_usage":             nil,
	"ecs_exec":               nil,
	"unknown_assume_role":    nil,
	"oidc_assume_role":       nil,
	"iam_changes":            nil,
	"access_denied":          nil,
	"defense_evasion":        nil,
	"public_exposure":        nil,
	"principal_new_source":   nil,
	"secret_access":          nil,
	"signin_session":         nil,
	"login_bruteforce":       nil,
	"probe_paths":            nil,
	"endpoint_abuse":         nil,
	"unused_region_activity": nil,
	"cost_anomaly":           nil,
	"waf_block_trend":        nil,
	"ai_path_usage":          nil,
	"user_denied":            nil,
	"user_path_breadth":      nil,
	"rate_limited_ip":        nil,
	"signup_burst":           nil,
	"endpoint_denied_spike":  nil,
	"endpoint_error_spike":   nil,
	"dest_fanout":            nil,
	"user_inactive_access":   nil,
	"user_multi_source":      nil,
	"client_mismatch":        nil,
	"trap_hit":               nil,
	"account_suspension":     nil,
	"waf_label_spike":        nil,
	"waf_rule_shift":         nil,
	"waf_collateral":         nil,
	"signup_waf_risk":        nil,
	"login_waf_risk":         nil,
	"write_repeat":           nil,
	"long_activity":          nil,
	"source_hour_gap":        nil,
	"login_followup":         nil,
	"watchlist":              nil,
}

// TrialValues は、試しの検査の観測から、線を決めるための数だけを返す。数でない値と、有限でない数は落とす。無ければ nil。
func TrialValues(o Observation) map[string]float64 {
	var out map[string]float64
	for _, v := range trialValues[o.Check] {
		raw := o.Data[v.out]
		switch {
		case v.of != nil:
			raw = v.of(o.Data)
		case v.in != "":
			raw = innerMap(o.Data[v.in])[v.key]
		}
		n, ok := finiteNumber(raw)
		if !ok {
			continue
		}
		if out == nil {
			out = map[string]float64{}
		}
		out[v.out] = n
	}
	return out
}

func finiteNumber(v any) (float64, bool) {
	var n float64
	switch x := v.(type) {
	case int:
		n = float64(x)
	case int64:
		n = float64(x)
	case float64:
		n = x
	default:
		return 0, false
	}
	return n, !math.IsNaN(n) && !math.IsInf(n, 0)
}

// innerMap は data の中の入れ子 (並びなら先頭の物)。無ければ nil (引いても何も返らない)。
func innerMap(v any) map[string]any {
	switch x := v.(type) {
	case map[string]any:
		return x
	case []map[string]any:
		if len(x) > 0 {
			return x[0]
		}
	}
	return nil
}

// probeWindow は、ID の最も多い型の、数日の窓の判定の値 (窓で当たった時だけ在る)。
func probeWindow(key string) func(map[string]any) any {
	return func(d map[string]any) any { return innerMap(innerMap(d["templates"])["window"])[key] }
}

// probeAppBand は 1 日の判定の、アプリの平常帯。数日の窓だけで当たり、1 日の平常帯を計算していない時は無い (0 と読ませない)。
func probeAppBand(d map[string]any) any {
	top := innerMap(d["templates"])
	if top["window"] != nil && top["app_band"] == 0.0 {
		return nil
	}
	return top["app_band"]
}

// watchLine は user_watch の、種類ごとの線。国外の指摘には数の線が無い。
func watchLine(d map[string]any) any {
	for _, k := range []string{"max_requests", "max_writes", "max_actions", "max_total"} {
		if v, ok := d[k]; ok {
			return v
		}
	}
	return nil
}

// watchMost は user_watch の、線と比べた数の、最も多い時の値。国外の指摘では無い。
func watchMost(d map[string]any) any {
	switch by := d["by_hour"].(type) {
	case map[string]watchHour:
		if _, ok := d["max_requests"]; ok {
			return mostOf(by, func(h watchHour) float64 { return h.Requests })
		}
		if _, ok := d["max_writes"]; ok {
			return mostOf(by, func(h watchHour) float64 {
				if h.Writes == nil {
					return 0
				}
				return *h.Writes
			})
		}
	case map[string]watchAction:
		return mostOf(by, func(h watchAction) float64 { return h.Count })
	case map[string]watchTotal:
		return mostOf(by, func(h watchTotal) float64 { return h.Count })
	}
	return nil
}

func expectMost(d map[string]any) any {
	by, ok := d["by_hour"].(map[string]expectHour)
	if !ok {
		return nil
	}
	return mostOf(by, func(h expectHour) float64 { return h.Count })
}

// mostOf は、時ごとの数の最大 (時が無ければ nil)。
func mostOf[H any](by map[string]H, n func(H) float64) any {
	if len(by) == 0 {
		return nil
	}
	most := 0.0
	for _, h := range by {
		most = max(most, n(h))
	}
	return most
}
