package config

import (
	"fmt"
	"reflect"
	"sort"
	"strings"
)

// チェックのパラメータの由来 (`arata profiles` が表示する)。
const (
	OriginDefault  = "default"   // チェックの既定値 (設定に書いていない)
	OriginConfig   = "checks"    // 全体の checks: に書いた値
	OriginOverride = "overrides" // profiles.<name>.overrides に書いた値
)

// CollectionParams は収集 (Logs Insights の集計クエリ、CloudTrail の注目イベント) の条件に使うパラメータ。
// 決定: metrics は (date, source, metric, key) で全プロファイル共有・置き換え保存なので、プロファイルごとに集計条件を変えると
// プロファイルが交互に別条件の値で上書きし平常帯が壊れる。overrides では変えられず、全体の checks: でだけ変える。
// access_denied.error_codes も同じ (events に残す拒否の条件。保存はプロファイルに依らない)。
// waf_review の top_paths / rate_path_groups / trusted_cidrs も wafv2 の日次集計の条件 (ADR 0023)。
var CollectionParams = map[string]bool{"paths": true, "methods": true, "failure_statuses": true, "statuses": true, "exclude_paths": true, "error_codes": true,
	"top_paths": true, "rate_path_groups": true, "trusted_cidrs": true,
	// endpoint_abuse の画面・時間幅・連鎖も日次集計の条件 (ADR 0030)
	"endpoints": true, "window": true, "follow_ups": true,
	// cost_anomaly の GetAnomalies の範囲と下限も問い合わせの条件 (スナップショットは全プロファイル共有。ADR 0032)
	"lookback_days": true, "min_impact_usd": true,
	// log_hygiene の見るソース・種類・項目名も問い合わせの条件 (スナップショットは全プロファイル共有。ADR 0050)
	"sources": true, "kinds": true, "param_fields": true, "url_param_fields": true,
	// 利用者ごとのチェックの U1・U2 の条件と、日の値の残し方も日の値の形を決める (ADR 0071・0087)
	"success_statuses": true, "denied_statuses": true, "store_min": true, "store_top": true,
	// rate_limited_ip の U3 を流すソースと、ip_users の日の値の残し方も日の値の形を決める (ADR 0094。statuses・paths は上にある)
	"user_sources": true, "ip_users_store_min": true, "ip_users_store_top": true,
	// signup_burst のパスで数えるソースも時の部品と日の値の形を決める (ADR 0098。paths・methods・success_statuses・window は上にある)
	"path_sources": true,
	// user_inactive_access の状態の分け方も日の値の形を決める (states の利用者だけを key に残す。ADR 0098 の 2 節。sources は上にある)
	"states": true, "ignore_states": true,
	// passed_exempt もクエリ A の形 (入口の印と、除外に当たって通った数) を決める (ADR 0105)
	"passed_exempt": true,
	// 再設定の流れの入口と、再設定の後の書き込みの入口も、クエリの形 (段の列・書き込みの列) を決める (ADR 0107 の 7 節)
	"flow": true, "after_reset": true,
	// 入り直しの後の要求の数も、収集の側で日の値 (inactive_passed_relogin) にする (ADR 0123)
	"relogin": true,
	// 取り合いの見方もクエリ A の形と日の値 (inactive_reset_events) を決める (ADR 0150)
	"contention": true,
	// 休眠の日数も日の値 (inactive_signals) の形を決める (ADR 0098 の 2 節の D)
	"dormant_days": true,
	// 再設定の窓と復帰の間も、収集の側で決める印 (R・N) の形を決める (ADR 0098 の 2 節。X の材料は判定だけ)
	"reset_window": true, "return_gap": true,
	// 作ったばかりの id の長さも、収集の側で決める印 (new_id) の形を決める (ADR 0099 の 4 節。high_wide・critical_wide は判定だけ)
	"new_within": true,
	// client_mismatch の名乗りの系統も、クエリ client_mix の形と日の値の key を決める (ADR 0100 の 2 節。sources は上にある)
	"families": true,
	// 止める案の IP を引く回数も、日の値 (client_ip) の形を決める (ADR 0100 の 5 節)
	"max_ip_lookups": true,
	// B から外す WAF のラベルと規則も、クエリ client_mix の形と日の値 (client_mix_excluded) を決める (ADR 0100 の追記)
	"exclude_waf_labels": true, "exclude_waf_rules": true,
	// waf_managed_labels の数えるラベルも、クエリ waf_lines の列と日の値 (waf_label) の key を決める (ADR 0106 の 3 節。sources は上にある)
	"labels": true,
	// signup_waf の作成のパスと罠の入口のパスも、クエリ signup_waf の形を決める (ADR 0106 の 3 節。sources・labels は上にある)
	"creation_paths": true, "waf_paths": true,
	// login_waf_risk のログインのパスも signup_waf の形を、1 日の上限も日の値 (login_ids) の形を決める (ADR 0140。labels・waf_paths は上にある)
	"login_paths": true, "max_logins_per_day": true,
	// endpoint_denied_spike の束もクエリ B の形と日の値・時の値の key を決める (ADR 0112 の 2 節。sources・statuses は上にある)
	"groups": true,
	// endpoint_error_spike の数える 5xx も同じクエリ B の形と日の値を決める (ADR 0145 の 2 節)
	"error_statuses": true, "alb_own_errors": true,
	// dest_fanout の数える入口も、クエリ D の行と日の値の形を決める (ADR 0117。sources は上にある)
	"ops": true,
	// waf_collateral のログイン中らしい要求の見方は、クエリ waf_blocks・waf_challenges の印の列と時の値の key を決める (ADR 0142 の 4 節。endpoints は上にある)
	"session": true,
	// user_watch の利用者は、クエリ A の印と、日の値 (user_watch_hour・user_watch_country) の key を決める (ADR 0144 の 2 節。閾値も同じ行に書く)
	"users": true,
	// user_watch の操作の種類は、クエリ signup_waf の列と日の値 (user_watch_waf) の key を決める (ADR 0146 の 2 節。種類ごとの全体の閾値も同じ行に書く)
	"waf_actions": true,
	// write_repeat の利用者の足切り・残す下限・利用者の除外は、日の値 (write_repeat_*) の中身を決める (ADR 0151。sources は上にある)
	"subject_min": true, "exempt_users": true,
	// long_activity の稼働した時の線も、日の値に残す時を決める (ADR 0152)
	"active_writes": true}

// JudgmentParams は、CollectionParams と同じ名前でも判定にだけ使うパラメータ (<チェック>.<キー>)。overrides で変えられる。
// 利用者ごとのチェックの window は日の値を足し上げる日数で、日の値の形を変えない (endpoint_abuse の window は集計の時間幅)。
// waf_collateral の labels は判定だけ (時の値 waf_label_action_hour は waf_managed_labels.labels の全部を残す。ADR 0142 の 3 節)。
var JudgmentParams = map[string]bool{"user_denied.window": true, "user_id_enumeration.window": true, "waf_collateral.labels": true}

// Param はチェックのパラメータ 1 つ (checks.<Check>.<Key>)。
type Param struct {
	Check  string `json:"check"`
	Key    string `json:"key"`
	Value  any    `json:"value"`
	Origin string `json:"origin,omitempty"`
}

// paramField は Checks の葉のフィールド 1 つ。
type paramField struct {
	check, key string
	v          reflect.Value
}

// paramFields は Checks の葉のフィールドを yaml のキーで列挙する (宣言順。inline の Baseline は展開する)。
func paramFields(c *Checks) []paramField {
	var out []paramField
	cv := reflect.ValueOf(c).Elem()
	for i := 0; i < cv.NumField(); i++ {
		check := yamlName(cv.Type().Field(i))
		var walk func(v reflect.Value)
		walk = func(v reflect.Value) {
			for j := 0; j < v.NumField(); j++ {
				f := v.Type().Field(j)
				if strings.Contains(f.Tag.Get("yaml"), "inline") {
					walk(v.Field(j))
					continue
				}
				out = append(out, paramField{check: check, key: yamlName(f), v: v.Field(j)})
			}
		}
		walk(cv.Field(i))
	}
	return out
}

func yamlName(f reflect.StructField) string {
	return strings.Split(f.Tag.Get("yaml"), ",")[0]
}

// ParamChecks はパラメータを持つチェック名 (checks: のキー、宣言順)。
func ParamChecks() []string {
	var out []string
	seen := map[string]bool{}
	for _, f := range paramFields(&Checks{}) {
		if !seen[f.check] {
			seen[f.check] = true
			out = append(out, f.check)
		}
	}
	return out
}

// Params は c のパラメータを宣言順に返す (Origin は空)。
func (c Checks) Params() []Param {
	var out []Param
	for _, f := range paramFields(&c) {
		v := f.v
		if v.Kind() == reflect.Pointer && !v.IsNil() {
			// 「書かない」と「0 を書く」を分けるためのポインター (write_repeat の high_factor など) は、指す値を出す (アドレスを見せない)
			v = v.Elem()
		}
		out = append(out, Param{Check: f.check, Key: f.key, Value: v.Interface()})
	}
	return out
}

// overlay は o の非ゼロの葉を c に上書きする。
func (c *Checks) overlay(o Checks) {
	dst, src := paramFields(c), paramFields(&o)
	for i := range dst {
		if !src[i].v.IsZero() {
			dst[i].v.Set(src[i].v)
		}
	}
}

// validateOverrides は overrides に集計条件のパラメータが書かれていないかを確かめる。
func validateOverrides(o Checks) error {
	var bad []string
	for _, f := range paramFields(&o) {
		if CollectionParams[f.key] && !JudgmentParams[f.check+"."+f.key] && !f.v.IsZero() {
			bad = append(bad, f.check+"."+f.key)
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("overrides cannot change collection conditions (%s): they shape the shared daily metrics; set them in checks: instead", strings.Join(bad, ", "))
	}
	return nil
}

// ChecksFor はプロファイルで効くチェックのパラメータ (全体の checks: に overrides を重ねたもの) を返す。未定義のプロファイルなら全体の値。
func (c *Config) ChecksFor(profile string) Checks {
	out := c.Checks
	if p, ok := c.Profiles[profile]; ok {
		out.overlay(p.Overrides)
	}
	return out
}

// ParamsFor はプロファイルで効くパラメータとその由来を返す。
func (c *Config) ParamsFor(profile string) []Param {
	eff := c.ChecksFor(profile)
	p := c.Profiles[profile]
	raw, ov := paramFields(&c.checksRaw), paramFields(&p.Overrides)
	out := eff.Params()
	for i := range out {
		switch {
		case !ov[i].v.IsZero():
			out[i].Origin = OriginOverride
		case !raw[i].v.IsZero():
			out[i].Origin = OriginConfig
		default:
			out[i].Origin = OriginDefault
		}
	}
	return out
}

// ProfileNames はプロファイル名 (ソート済み)。
func (c *Config) ProfileNames() []string {
	out := make([]string, 0, len(c.Profiles))
	for n := range c.Profiles {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
