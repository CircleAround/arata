package config

import (
	"fmt"
	"regexp"
)

// RequestTrapFields は request.trap.regex の名前付きキャプチャ (ADR 0106 の 1 節)。trap_reason のほかは必須。
var RequestTrapFields = []string{"trap_result", "trap_name", "trap_kind", "trap_id", "trap_reason"}

// RequestTrap は request.trap (罠の当たりの行。ADR 0106 の 1 節)。
type RequestTrap struct {
	Regex string `yaml:"regex" jsonschema:"required" desc:"行を読む正規表現 (RE2)。trap_result・trap_name・trap_kind・trap_id を取り出し、$ で終える。trap_reason は任意"`
}

// TrapGroups は request.trap を検証し、正規表現の名前付きキャプチャを返す。書いていなければ nil。
func (r *Request) TrapGroups() ([]string, error) {
	if r.Trap == nil {
		return nil, nil
	}
	return anchoredGroups("request.trap", r.Trap.Regex, RequestTrapFields, []string{"trap_result", "trap_name", "trap_kind", "trap_id"}, "", "")
}

// MaxTrapNames は trap_hit.names に書ける名前の数 (ADR 0106 の 1 節)。
const MaxTrapNames = 50

// trapNamePattern は罠の名前の形 (アプリと設定が決める短い識別子)。
var trapNamePattern = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)

// ValidTrapName は罠の名前の形 (小文字・数字・_・- の 64 文字まで) か。
func ValidTrapName(s string) bool { return trapNamePattern.MatchString(s) }

// TrapHit は trap_hit (アプリの罠に当たった送り元。ADR 0106 の 1 節) の設定。
//
// 決定 (ADR 0106 の 0 節・1 節):
//   - sources は既定で空 (A を流さない。ADR 0014)。罠の行の正規表現はソースの request.trap に書く
//   - sources は収集の条件 (A の軸を決める)。names は判定だけ (数える罠を絞る。空なら形に合う全部)
type TrapHit struct {
	// Sources は罠の行を読む request_lines のソース (request.trap を書いたもの。A を時の単位で続きから読む)。空なら読まない。
	Sources []string `yaml:"sources" unset:"読まない" desc:"罠の当たりの行 (request.trap) を読むソースの id (request_lines で request.user_id と request.trap を書いたもの)。空なら読まない。集計条件"`
	// Names は数える罠の名前。空なら形に合う全部。
	Names []string `yaml:"names" unset:"形に合う罠を全部数える" pattern:"@trapNamePattern" maxItems:"@MaxTrapNames" desc:"数える罠の名前 (小文字・数字・_・- の 64 文字まで。50 個まで)。空なら形に合う全部"`
	// WAFPaths は罠の入口のパス (glob の全体一致・大小文字を問わない。メソッドは問わない)。signup_waf のクエリで送り元の JA4 を引き、
	// 同じ JA4 の別の送り元の finding を related で指す (ADR 0106 の 1 節)。signup_waf.sources が要る。
	WAFPaths []string `yaml:"waf_paths" unset:"送り元の JA4 を引かない" pattern:"@wafPathPattern" maxItems:"@MaxWAFPaths" desc:"罠の入口のパス (glob の全体一致・大小文字を問わない。メソッドは問わない)。signup_waf で送り元の JA4 を引く。signup_waf.sources が要る"`
}

// Covers はソース id で罠の行を読むか。
func (t TrapHit) Covers(id string) bool { return containsString(t.Sources, id) }

// Counts は罠の名前 name を数えるか (names が空なら全部)。
func (t TrapHit) Counts(name string) bool { return len(t.Names) == 0 || containsString(t.Names, name) }

func (t TrapHit) validate() error {
	if len(t.Names) > MaxTrapNames {
		return fmt.Errorf("names: at most %d names (got %d)", MaxTrapNames, len(t.Names))
	}
	seen := map[string]bool{}
	for _, n := range t.Names {
		if !ValidTrapName(n) {
			return fmt.Errorf("names: %q must be lower-case letters, digits, _ and - (up to 64)", n)
		}
		if seen[n] {
			return fmt.Errorf("names: %q is listed twice", n)
		}
		seen[n] = true
	}
	return nil
}
