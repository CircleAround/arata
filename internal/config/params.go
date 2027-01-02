package config

import (
	"reflect"
	"sort"
	"strings"
)

// チェックのパラメータの由来 (`arata profiles` が表示する)。
const (
	OriginDefault = "default" // チェックの既定値 (設定に書いていない)
	OriginConfig  = "checks"  // 全体の checks: に書いた値
)

// 決定: 収集の条件 (Logs Insights の集計クエリ、CloudTrail の注目イベントなど) は、周期ごとに変えられない。
// metrics は (date, source, metric, key) で全プロファイル共有・置き換え保存なので、プロファイルごとに条件を変えると、
// プロファイルが交互に別の条件の値で上書きし、平常帯が壊れる。
// 決定 (ADR 0153): 判定の値も周期ごとには変えられない (profiles.<名前>.overrides を無くした)。効いている値の出どころを
// 「検査の既定 → その検査の行」の 2 つだけにするため。周期で絞るのは、プロファイルの checks・window・min_severity。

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
		if check == "-" {
			continue // 読み込みが写す値 (WatchlistSet)。検査の設定ではない
		}
		var walk func(v reflect.Value)
		walk = func(v reflect.Value) {
			for j := 0; j < v.NumField(); j++ {
				f := v.Type().Field(j)
				if strings.Contains(f.Tag.Get("yaml"), "inline") {
					walk(v.Field(j))
					continue
				}
				if yamlName(f) == "-" {
					continue // 読み込みが作る内部の形 (ADR 0153)。設定の項目ではない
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

// ChecksFor はプロファイルで効くチェックのパラメータを返す。
// 決定 (ADR 0153): 周期ごとの上書き (profiles.<名前>.overrides) は無い。値を継ぐ層は「検査の既定 → その検査の行」の 2 つだけで、どのプロファイルでも同じ値になる。
// 周期で絞りたいときは、検査の値は 1 つにして、プロファイルの min_severity で絞る。
func (c *Config) ChecksFor(string) Checks { return c.Checks }

// ParamsFor はプロファイルで効くパラメータとその由来 (既定値か、checks: に書いた値か) を返す。
func (c *Config) ParamsFor(string) []Param {
	raw := paramFields(&c.checksRaw)
	out := c.Checks.Params()
	for i := range out {
		if raw[i].v.IsZero() {
			out[i].Origin = OriginDefault
		} else {
			out[i].Origin = OriginConfig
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
