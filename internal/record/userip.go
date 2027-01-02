package record

// 利用者の ID と IP の組を持つ日の値 (ADR 0131)。
//
// 決定: 名前の一覧をここ 1 か所に持つ。ストアはこの名前の値を metrics でなく、期限 (retention.user_ip_days) のある user_ip_metrics に置き、
// 原本の JSONL には書かない。新しい日の値の key に利用者の ID と IP (まとめた /24・/64 も) の両方を入れるときは、ここに足す
// (足し忘れは internal/collect/cwlogs のテストが落とす)。
var userIPMetrics = []string{
	"multi_source_ips", "multi_source_ip_requests", "multi_source_ip_passed",
	"inactive_first", "inactive_signal_ips", "inactive_signal_ip_wide", "inactive_signal_after_group", "inactive_reset_events",
	"signup_window_ids", "signup_window_use", "signup_ids",
	"trap_ip_ids",
	"login_ids", "login_writes", "login_waf_path_users",
	"user_watch_ips",
	// login_followup の材料 (ADR 0163)。ログインの成功は利用者と送り元の組。操作・失敗は利用者と秒の時刻、端末の形は送り元と JA4 の要約を持つので、
	// 同じ期限のある表に置く (長く残さない)
	"followup_logins", "followup_resets", "followup_reset_self", "followup_heavy", "followup_light", "followup_fails", "followup_waf_ja4", "followup_waf_proxy",
	// 送り元だけを key に持つ値 (利用者の ID は無い。ADR 0154)。IP を長く残さないために、同じ期限のある表に置く
	"write_repeat_ip_hour", "long_activity_ip_hour", "long_activity_ip_top",
	// WAF が止めた・CAPTCHA や Challenge を解けなかった送り元 (ADR 0158)
	"waf_collateral_session_stopped_ip", "waf_collateral_session_unsolved_ip",
	// query の番号を数えた送り元と、その部品を読んだ印 (ADR 0169。番号は持たない)。印も同じ表に置く:
	// 原本だけから作り直した時に、印だけが戻って「読んだが 0 件」に見えないようにする
	"query_ids_part", "query_ids_part_read", "query_ids_part_cut",
	// 番号の無い書き込みの送り元と、その部品を読んだ印 (ADR 0165 の 6 節)
	"payment_probe_direct", "payment_probe_direct_read",
	// 見張りの一覧の対象の操作とログイン、作った印・読んだ部品の印 (ADR 0166)
	"watchlist_op", "watchlist_login", "watchlist_built", "watchlist_parts", "watchlist_gap",
	// 重い操作をした利用者ごとの時刻と、その部品を読んだ印・上限で落とした数 (ADR 0170。送り元は持たない)
	"action_surge_op", "action_surge_read", "action_surge_cut",
	// 登録したての利用者の操作 (利用者と登録の送り元) と、その部品を読んだ印・上限で落とした数 (ADR 0174)
	"new_account_hit", "new_account_read", "new_account_cut",
}

// MetricUserIPRecorded は、ある (日, ソース, From) の組を記録し終えた印 (key なし。値 1)。組と同じ表に置き、同じ期限で消える。
// 印の無い日は「組が 0 件」でなく「組が無いので分からない」(期限を過ぎた・原本だけから作り直したなど)。
const MetricUserIPRecorded = "user_ip_recorded"

// UserIPMetrics は利用者の ID と IP の組を持つ日の値の名前。
func UserIPMetrics() []string { return append([]string(nil), userIPMetrics...) }

// IsUserIPMetric は name の値を user_ip_metrics に置くか (組を持つ日の値と、記録の印)。
func IsUserIPMetric(name string) bool {
	if name == MetricUserIPRecorded {
		return true
	}
	for _, n := range userIPMetrics {
		if n == name {
			return true
		}
	}
	return false
}
