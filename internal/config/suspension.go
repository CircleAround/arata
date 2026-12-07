package config

import (
	"fmt"
	"time"
)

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

// AccountSuspension は account_suspension・account_suspension_open (凍結の見張り。ADR 0106 の 2 節・7 節) の設定。
//
// 決定 (ADR 0106 の 2 節。閾値は 7 節の仮の値):
//   - sources は既定で空 (ADR 0014)。凍結の行の正規表現はソースの request.suspension に書く。行の読み取り (日の値・表) は request.suspension で決まり、
//     sources は判定だけを決める
//   - 急増: by の種類ごとの時の凍結の数を、直近 baseline_days のうち行を読んだ日の同じ時の中央値 × factor (下限 min_count) と比べる
//   - API の鍵: 鍵ごとの日の数・時の数を、その鍵の平常帯と比べる。平常の無い鍵は api_key_min_count 以上で鳴る
//   - 残る凍結: 表 suspension_open のうち open_days を過ぎたものが、種類ごとの max_open を超えたら
type AccountSuspension struct {
	// Sources は凍結を判定するソース (request.suspension を書いた request_lines)。空なら判定しない。
	Sources  []string `yaml:"sources"`
	Baseline Baseline `yaml:",inline"`
	// APIKeyMinCount は平常の無い API の鍵 (baseline_days に凍結の無い鍵) の、日の凍結の数の下限。
	APIKeyMinCount float64 `yaml:"api_key_min_count"`
	// OpenDays は「残る凍結」に数える、凍結から解除されないまま過ぎた日数。
	OpenDays int `yaml:"open_days"`
	// MaxOpen は by の種類ごとの、残る凍結の数の上限 (超えたら報告する)。
	MaxOpen MaxOpen `yaml:"max_open"`
}

// MaxOpen は by の種類ごとの数 (account_suspension.max_open)。0 は既定 (other は admin と同じ 50)。
type MaxOpen struct {
	Admin  int `yaml:"admin"`
	APIKey int `yaml:"api_key"`
	Other  int `yaml:"other"`
	System int `yaml:"system"`
}

// Covers はソース id の凍結を判定するか。
func (a AccountSuspension) Covers(id string) bool { return containsString(a.Sources, id) }

// MaxOpenFor は by の種類の上限 (知らない種類は other)。
func (a AccountSuspension) MaxOpenFor(kind string) int {
	switch kind {
	case "admin":
		return a.MaxOpen.Admin
	case "api_key":
		return a.MaxOpen.APIKey
	case "system":
		return a.MaxOpen.System
	}
	return a.MaxOpen.Other
}

func (a *AccountSuspension) applyDefaults() {
	a.Baseline.applyDefaults(5)
	setFloat(&a.APIKeyMinCount, 20)
	for _, p := range []struct {
		v   *int
		def int
	}{{&a.OpenDays, 30}, {&a.MaxOpen.Admin, 50}, {&a.MaxOpen.APIKey, 50}, {&a.MaxOpen.System, 200}, {&a.MaxOpen.Other, 50}} {
		if *p.v == 0 {
			*p.v = p.def
		}
	}
}

func (a AccountSuspension) validate() error {
	if err := a.Baseline.validate(); err != nil {
		return err
	}
	if a.APIKeyMinCount < 1 {
		return fmt.Errorf("api_key_min_count >= 1")
	}
	if a.OpenDays < 1 {
		return fmt.Errorf("open_days >= 1")
	}
	if a.MaxOpen.Admin < 0 || a.MaxOpen.APIKey < 0 || a.MaxOpen.System < 0 || a.MaxOpen.Other < 0 {
		return fmt.Errorf("max_open: each value >= 0")
	}
	return nil
}
