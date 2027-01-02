package checks

import "math"

// trialValue は、試しの行に写す 1 つの数。out は報告の名前で、data の同じ名前から取る。in を書けば、data の in の中の key から取る。
type trialValue struct{ out, in, key string }

// trialValues は、試しの検査 (ADR 0168) の報告の行に写してよい数。線を決めるのに要る物だけを、検査ごとに書く。
// 決定 (#437): 表に無い項目は写さない。数を写さない検査も nil と書き、書き忘れをテストで見分ける。個人の値 (利用者の ID・IP) を指す項目は書かない。
var trialValues = map[string][]trialValue{
	"payment_probe": {{out: "count_min"}, {out: "count_max"}, {out: "line"}},
	"action_surge":  {{out: "users_min"}, {out: "users_max"}, {out: "line"}, {out: "day_peak_users"}, {out: "baseline_max_users", in: "baseline", key: "max_users"}, {out: "baseline_days", in: "baseline", key: "days"}},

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
	"user_id_enumeration":    nil,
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
	"waf_rule_expect":        nil,
	"waf_collateral":         nil,
	"signup_waf_risk":        nil,
	"login_waf_risk":         nil,
	"user_watch":             nil,
	"write_repeat":           nil,
	"long_activity":          nil,
	"source_hour_gap":        nil,
	"login_followup":         nil,
	"new_account_activity":   nil,
	"page_harvest":           nil,
	"watchlist":              nil,
}

// TrialValues は、試しの検査の観測から、線を決めるための数だけを返す。数でない値と、有限でない数は落とす。無ければ nil。
func TrialValues(o Observation) map[string]float64 {
	var out map[string]float64
	for _, v := range trialValues[o.Check] {
		raw := o.Data[v.out]
		if v.in != "" {
			inner, _ := o.Data[v.in].(map[string]any)
			raw = inner[v.key]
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
