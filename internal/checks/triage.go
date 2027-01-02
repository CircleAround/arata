package checks

import (
	"sort"
	"strings"
)

// 片付けの表 (ADR 0068 の 4 節・6 節): チェック × 重大度 → 上がる余地・許す操作。
//
// 正は各 playbook (docs/ai/playbooks/<check>.md) の「片付け」の節の表。ここはその写しで、テストで突き合わせる。
// 決まり (テストが確かめる):
//   - ack を許すのは「上がる余地がある」(同じ Key のまま、より重い重大度で観測されうる) 行だけ。ack 中に出直すのは重大度が上がったときだけ
//     (ADR 0022) なので、上がる余地の無い行の ack は最後になる。余地があっても ack を許さない行はある (ecs_exec。ADR 0072 の 8 節)
//   - high・critical の行は ack を許さない (最も重い側。2 節)
//   - approve は arata approve が受け付けるチェック (ApproveChecks) だけ
//   - 余地のあり・なしは、同じ Key で軽い観測と重い観測を作れるか (triage_escalation_test.go)。一部の Key だけ上がるチェック
//     (iam_changes の信頼ポリシーの変更など) は、守りの側に倒して「なし」にする
//   - 決定 (ADR 0077): 一部の Key だけを守りの側に倒す行は、Key の接頭辞 (KeyPrefix) を持つ。接頭辞の行は上がる余地「なし」だけで、
//     その接頭辞の Key には接頭辞の行が先に当たる (無ければ接頭辞の無い行)。playbook では「medium (`<接頭辞>`)」と書く

// 片付けの操作の名前 (store.Action* と同じ値)。
const (
	TriageApprove = "approve"
	TriageAck     = "ack"
	TriageSnooze  = "snooze"
	TriageResolve = "resolve"
)

// ApproveChecks は arata approve が受け付けるチェック (主体・行き先の承認、access_denied の想定済みの拒否、
// rate_limited_ip・login_bruteforce の人の多い送信元 (--shared。ADR 0094 の 1 節))。
// oidc_assume_role は allowlist.yaml の oidc_subjects を人が書く (approve は書かない)。
var ApproveChecks = map[string]bool{"new_principal": true, "unknown_assume_role": true, "iam_changes": true, "access_denied": true,
	"rate_limited_ip": true, "login_bruteforce": true}

// TriageRow は片付けの表の 1 行。
type TriageRow struct {
	Severities []Severity
	// KeyPrefix が空でなければ、Key がこの接頭辞で始まる finding だけの行 (ADR 0077)。
	KeyPrefix string
	// Escalates は、同じ Key のまま、より重い重大度で観測されうるか。
	Escalates bool
	// Allowed は許す操作 (approve・ack・snooze・resolve の順)。
	Allowed []string
}

var (
	noAck   = []string{TriageSnooze, TriageResolve}
	withAck = []string{TriageAck, TriageSnooze, TriageResolve}
	apNoAck = []string{TriageApprove, TriageSnooze, TriageResolve}
	apAck   = []string{TriageApprove, TriageAck, TriageSnooze, TriageResolve}
)

func row(escalates bool, allowed []string, sevs ...Severity) TriageRow {
	return TriageRow{Severities: sevs, Escalates: escalates, Allowed: allowed}
}

// keyRow は Key の接頭辞の行 (上がる余地なし。ADR 0077)。
func keyRow(prefix string, allowed []string, sevs ...Severity) TriageRow {
	return TriageRow{Severities: sevs, KeyPrefix: prefix, Allowed: allowed}
}

var triageTable = map[string][]TriageRow{
	"root_usage": {row(false, noAck, Critical)},
	// low は想定済みの保持期間 (expected_log_retention。ADR 0026 の追記)。同じ Key のまま、書いた下限より短い保持が来れば high に上がるので ack できる
	// WAF の中身の変更 (ADR 0180) の low は上がる余地が無い (重大度は設定の値のまま)
	"defense_evasion":      {row(false, noAck, Critical, High, Medium), keyRow(wafKeyPrefix, noAck, Low), row(true, withAck, Low)},
	"ecs_exec":             {row(false, noAck, High), row(true, noAck, Medium, Low)},
	"unknown_assume_role":  {row(false, apNoAck, High, Info), row(true, apNoAck, Medium)},
	"oidc_assume_role":     {row(false, noAck, High, Medium), row(true, withAck, Low), row(false, noAck, Info)},
	"secret_access":        {row(false, noAck, High), keyRow(BulkExemptUnmatchedKeyPrefix, noAck, Medium), row(true, withAck, Medium, Low), row(false, noAck, Info)},
	"guardduty_findings":   {row(false, noAck, High, Medium, Low)},
	"iam_changes":          {row(false, apNoAck, High, Medium, Info)},
	"access_denied":        {row(false, apNoAck, High), row(true, apAck, Medium)},
	"new_principal":        {row(false, apNoAck, Medium)},
	"principal_new_source": {row(false, noAck, High), row(true, withAck, Medium, Low)},
	// signin_session (ADR 0092): low の new_prefix は、同じセッションが平常帯の外の /24 に移れば high で出直す。medium は平常帯が短い間の high
	// 決定 (ADR 0126 の 5 節): near_prefix の medium は同じ Key のまま high に上がりうるが、平常帯が短い間の medium は上がらないので、守りの側に倒して「なし」のまま
	// (TestSigninSessionNearPrefixThenOutside)
	"signin_session": {row(false, noAck, High, Medium), row(true, withAck, Low)},
	// unused_region_activity の low はサービスリンクロールの読み取り (ADR 0149)。同じ Key のまま、書き込みが来れば high に上がる
	"unused_region_activity": {row(false, noAck, Critical, High), row(true, withAck, Medium, Low)},
	"cost_anomaly":           {row(false, noAck, High, Medium)},
	"public_exposure":        {row(false, noAck, High, Medium, Low, Info)}, // info は Public Access Block を締めた操作 (ADR 0086)
	"login_bruteforce":       {row(false, apNoAck, Medium)},                // approve は --shared だけ (人の多い送信元。ADR 0094 の 1 節)
	"probe_paths":            {row(false, noAck, High, Medium, Low)},
	"endpoint_abuse":         {row(false, noAck, Medium), row(true, withAck, Low)},
	"waf_block_trend":        {row(false, noAck, Low)},
	"ai_path_usage":          {row(false, noAck, Info)},
	"credential_hygiene":     {row(false, noAck, High, Medium)},
	"access_analyzer":        {row(false, noAck, High, Medium)},
	"posture":                {row(false, noAck, High, Medium)},
	"waf_review":             {row(false, noAck, Low)},
	"log_hygiene":            {row(false, noAck, High, Medium, Low)},
	"source_volume_drop":     {row(false, noAck, High), keyRow(RiseKeyPrefix, noAck, Medium), row(true, noAck, Medium)}, // 意図した減りは snooze で平常帯が追いつくのを待つ (ADR 0109 の 5 節)
	// 利用者ごとの総当たり (ADR 0071): user_id_enumeration の medium は、同じ利用者が拒否に混ざる成功を出せば high で出直す
	"user_denied":         {row(false, noAck, Medium)},
	"user_id_enumeration": {row(false, noAck, High), row(true, withAck, Medium)},
	"user_path_breadth":   {row(false, noAck, Low)},
	// 429 の集まった IP (ADR 0094): low だけ。理由が変われば changed で出直す (重大度は上がらない)。approve は --shared だけ
	"rate_limited_ip": {row(false, apNoAck, Low)},
	// 登録の集中 (ADR 0098): high だけ (上がる余地が無い)。ack は止める (ADR 0068)
	// 送り元の束 (ADR 0106 の 4 節): 束だけの medium は、同じ日に方法の偏り・罠の当たりが重なれば同じ Key のまま high に上がるので ack できる。
	// 方法の偏り (via=)・JA4 の束ね (ja4=)・全体の増え (total=。ADR 0176) の medium は上がらない
	"signup_burst": {row(false, noAck, High), keyRow(signupViaKeyPrefix, noAck, Medium), keyRow(signupJA4KeyPrefix, noAck, Medium), keyRow(signupTotalKeyPrefix, noAck, Medium), row(true, withAck, Medium)},
	// user_inactive_access (ADR 0098 の 2 節): critical は ack できない。medium (すべて拒まれた) は同じ日に通った要求が来れば critical に上がる。
	// unknown_state (state の値ごと) は上がる余地が無いので ack できない (片付けは states か ignore_states に書いて resolve)。
	// 印の組 (ADR 0107) の high も ack できない (high 以上の ack は止める。ADR 0068)。弱い印 1 つの medium は、同じ日に印が増えれば high に上がるので ack できる
	// 急増 (reset_surge。ADR 0150) も medium のまま上がらない
	"user_inactive_access": {row(false, noAck, Critical, High), keyRow(unknownStateKeyPrefix, noAck, Medium), keyRow(resetSurgeKeyPrefix, noAck, Medium), row(true, withAck, Medium)},
	// user_multi_source (ADR 0099): high と critical の ack は止める (ADR 0068)。medium (組織と国で絞ったとき。ADR 0129) は、同じ日に海外・クラウドの窓が増えれば
	// 同じ Key のまま high に上がるので ack できる
	"user_multi_source": {row(false, noAck, Critical, High), row(true, withAck, Medium)},
	// client_mismatch (ADR 0100): A は high、B は medium (新顔) か low (常連・前の日の記録が足りない)。どれも同じ Key で上がらない (Key に日が入る) ので ack は止める。
	// ADR 0100 の 3 節は「medium は ack できる」としたが、片付けの規則 (ack は上がる余地のある行だけ) に合わせた (ADR 0100 の追記)
	"client_mismatch": {row(false, noAck, High, Medium, Low)},
	// trap_hit (ADR 0106 の 1 節): high (lock) は ack を止める (ADR 0068)。medium (record) は同じ Key のまま lock で high に上がるので ack できる
	"trap_hit": {row(false, noAck, High), row(true, withAck, Medium)},
	// signup_waf_risk (ADR 0106 の 3 節の 3 段目): high (後の動き) は ack を止める。medium は follow_days の間に後の動きが来れば同じ Key のまま high に上がるので ack できる
	"signup_waf_risk": {row(false, noAck, High), row(true, withAck, Medium)},
	// login_waf_risk (ADR 0140): high (後の動き) は ack を止める。low と medium は follow_window の間に後の動きが来れば同じ Key のまま上がるので ack できる
	"login_waf_risk": {row(false, noAck, High), row(true, withAck, Medium, Low)},
	// account_suspension (ADR 0106 の 2 節): 急増は medium、API の鍵は high。どちらも同じ Key で重大度が上がらない (Key に日と種類が入る) ので ack は止める
	"account_suspension": {row(false, noAck, High, Medium)},
	// 急増は medium のまま上がらない (ADR 0106 の 3 節。重さを上げる重なりは段 6 の signup_waf_risk が受け持つ)
	"waf_label_spike": {row(false, noAck, Medium)},
	// waf_rule_shift (ADR 0141): 重大度は設定に書いた値のままで上がらない (Key にルール・日・向きが入る)
	"waf_rule_shift": {row(false, noAck, High, Medium)},
	// waf_rule_expect (ADR 0178): 重大度は設定に書いた値のままで上がらない (Key に種類・名前・日が入る)
	"waf_rule_expect": {row(false, noAck, High, Medium)},
	// waf_collateral (ADR 0142): 重大度は設定に書いた値のままで上がらない (Key に種類・名前・日が入る)
	"waf_collateral": {row(false, noAck, High, Medium, Low)},
	// user_watch (ADR 0144): 重大度は設定に書いた値のままで上がらない (Key に利用者・日・種類が入る)
	"user_watch": {row(false, noAck, High, Medium)},
	// write_repeat (ADR 0151): high は ack を止める。medium と low (対象の散った形) は、同じ日の後の時に件数が増えれば同じ Key のまま上がるので ack できる
	"write_repeat": {row(false, noAck, High), row(true, withAck, Medium, Low)},
	// long_activity (ADR 0152): high だけ。続きが伸びても重大度は変わらない
	"long_activity": {row(false, noAck, High)},
	// source_hour_gap (ADR 0162): 欠けが続く・止まると、同じ Key のまま medium から high に上がる
	"source_hour_gap": {row(false, noAck, High), row(true, withAck, Medium)},
	// login_followup (ADR 0163): high は ack を止める。medium は follow_window の間に操作や印が増えれば同じ Key のまま high に上がるので ack できる
	"login_followup": {row(false, noAck, High), row(true, withAck, Medium)},
	// payment_probe (ADR 0165): repeats と direct は設定に書いた重大度のままで上がらない。flows の medium は、後の部品で登録が増えれば同じ Key のまま high に上がるので ack できる
	"payment_probe": {keyRow(paymentRepeatKeyPrefix, noAck, High, Medium), keyRow(paymentDirectKeyPrefix, noAck, High, Medium), row(false, noAck, High), row(true, withAck, Medium)},
	// action_surge (ADR 0170): 重大度は設定に書いた値のままで上がらない (Key に操作と日が入る)
	"action_surge": {row(false, noAck, High, Medium)},
	// new_account_activity (ADR 0174): 重大度は設定に書いた値のままで上がらない (Key に利用者と操作が入る)
	"new_account_activity": {row(false, noAck, High, Medium)},
	// page_harvest (ADR 0183): 平常の日が足りるかはその日で決まり、同じ Key で上がらない (Key に送り元と日が入る)
	"page_harvest": {row(false, noAck, Medium, Low)},
	// watchlist (ADR 0166): 重大度は一覧の型に書いた値のままで上がらない (Key に行の id・日・語が入る)。watchlist_unreadable はいつも high
	"watchlist":            {row(false, noAck, Critical, High, Medium, Low)},
	"watchlist_unreadable": {row(false, noAck, High)},
	// endpoint_denied_spike (ADR 0112 の 4 節): high (送り元の数も増えた) は ack を止める。medium は同じ Key のまま high に上がりうるので ack できる
	"endpoint_denied_spike": {row(false, noAck, High), row(true, withAck, Medium)},
	// endpoint_error_spike (ADR 0145): 片付けは endpoint_denied_spike と同じ。medium (件数だけ・新しい種類) は送り元が増えれば同じ Key のまま high に上がる
	"endpoint_error_spike": {row(false, noAck, High), row(true, withAck, Medium)},
	// dest_fanout (ADR 0117 の 6 節): high は ack を止める。IP の medium は同じ日に宛先が増える (high_dests) か印が重なれば同じ Key のまま high に上がるので ack できる。
	// まとまりの medium は上がらない
	"dest_fanout": {row(false, noAck, High), keyRow(destGroupKeyPrefix, noAck, Medium), row(true, withAck, Medium)},
	// account_suspension_open (state 型): 種類で重大度が決まり、上がらない。片付けは解除か max_open・open_days の見直し (数が戻れば resolved)
	"account_suspension_open": {row(false, noAck, Medium, Low)},
}

// TriageChecks は表のあるチェック (名前順)。
func TriageChecks() []string {
	out := make([]string, 0, len(triageTable))
	for c := range triageTable {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// TriageRows はチェックの表の行 (無ければ nil)。
func TriageRows(check string) []TriageRow { return triageTable[check] }

// TriageRowOf はチェック・Key・重大度の行。Key の接頭辞の行が先に当たる。表に無い組なら false (その組の ack は許さない側に倒す)。
func TriageRowOf(check, key string, sev Severity) (TriageRow, bool) {
	for _, prefixed := range []bool{true, false} {
		for _, r := range triageTable[check] {
			if (r.KeyPrefix != "") != prefixed || prefixed && !strings.HasPrefix(key, r.KeyPrefix) {
				continue
			}
			for _, s := range r.Severities {
				if s == sev {
					return r, true
				}
			}
		}
	}
	return TriageRow{}, false
}

// TriageAllows は表がその操作を許すか。表に無い組は ack だけを許さない (snooze・resolve は止めない。approve の可否は approve が決める)。
func TriageAllows(check, key string, sev Severity, action string) bool {
	r, ok := TriageRowOf(check, key, sev)
	if !ok {
		return action != TriageAck
	}
	for _, a := range r.Allowed {
		if a == action {
			return true
		}
	}
	return false
}
