package config

import "time"

// SuspensionOpenDays は retention.suspension_open の日数。
func (r Retention) SuspensionOpenDays() int { return int(r.SuspensionOpen / (24 * time.Hour)) }

// RequestSuspensionFields は request.suspension.regex の名前付きキャプチャ (ADR 0106 の 2 節)。どれも必須。
var RequestSuspensionFields = []string{"susp_action", "susp_id", "susp_by_kind", "susp_by_id"}

// RequestSuspension は request.suspension (凍結の行。ADR 0106 の 2 節)。
// アプリが凍結・解除に成功したときだけ出す 1 行 `suspension action=<lock|release> id=<対象> by=<admin|api_key|system>:<操作者>` を読む。
type RequestSuspension struct {
	Regex string `yaml:"regex"`
}

// SuspensionGroups は request.suspension を検証し、正規表現の名前付きキャプチャを返す。書いていなければ nil。
func (r *Request) SuspensionGroups() ([]string, error) {
	if r.Suspension == nil {
		return nil, nil
	}
	return anchoredGroups("request.suspension", r.Suspension.Regex, RequestSuspensionFields, RequestSuspensionFields, "", "")
}
