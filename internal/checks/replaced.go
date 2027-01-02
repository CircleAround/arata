package checks

import (
	"maps"
	"regexp"
	"slices"

	"github.com/CircleAround/arata/internal/store"
)

// 毎回その日の全部から作り直すチェックの、finding の data の置き換え (ADR 0164 の 4 節・0185)。
//
// 決定 (ADR 0185):
//   - 最も重い窓だけを出すチェックは、後の窓のほうが重くても、重大度と理由が同じなら data が最初の窓のままだった。同じ日の観測で置き換える
//   - 後の窓に無くなった印・ID・送り元 (Observation.keep の項目) は earlier_values に残す。置き換えで根拠を消さない
//   - 片付けた finding (settled) の数も直す。状態・重大度・証拠は変えないので、知らせは増えない (Diff)

// earlierValuesKey は、前の観測にあって今の観測に無い値を残す data の項目。
const earlierValuesKey = "earlier_values"

// earlierValuesText は見出しに足す文。ストアの値は見出しに出さない。
const earlierValuesText = "。前の窓にだけあった値は " + earlierValuesKey

// maxEarlierValues は項目ごとに残す値の上限。
const maxEarlierValues = 100

// earlierValueShape は残す値の形 (印の名前・利用者の ID・IP)。ストアの値は信用しない。
var earlierValueShape = regexp.MustCompile(`^[A-Za-z0-9_.:/@+-]{1,200}$`)

// replaceSameDay は、未対応・片付けた finding の data を今回の観測で置き換える grow。
// 置き換えるのは、同じ日 (data の key) の数を作り直したときか、Fingerprint が変わったとき (今までの書き直しの決まり)。軽い観測では置き換えない
// (finding の重大度は下がらないので、重大度と data が食い違う)。
func replaceSameDay(key string) func(store.Finding, Observation) (Observation, bool) {
	return func(f store.Finding, o Observation) (Observation, bool) {
		if o.Severity.Rank() < Severity(f.Severity).Rank() {
			return o, false
		}
		return o, evStr(f.Data, key) == evStr(o.Data, key) || o.Fingerprint != f.Fingerprint
	}
}

// replaceLonger は long_activity の置き換え。Key が連続の始まりなので、長さの縮まない観測で置き換える。
func replaceLonger(f store.Finding, o Observation) (Observation, bool) {
	was, ok := evNum(f.Data["hours"])
	n, _ := evNum(o.Data["hours"])
	return o, o.Severity.Rank() >= Severity(f.Severity).Rank() && (!ok || n >= was)
}

// keepEarlier は、f の data の o.keep の項目の値のうち、o に無い物を earlier_values に足した観測を返す (o は変えない)。
// 未対応・確認済み・片付けた finding のどれの書き直しにも当てる (Diff)。
func keepEarlier(f store.Finding, o Observation) Observation {
	prior, _ := f.Data[earlierValuesKey].(map[string]any)
	out := map[string][]string{}
	for _, k := range o.keep {
		have := earlierValues(o.Data[k])
		seen := map[string]bool{}
		for _, v := range slices.Concat(earlierValues(f.Data[k]), evStrings(prior[k])) {
			if earlierValueShape.MatchString(v) && !slices.Contains(have, v) {
				seen[v] = true
			}
		}
		if vs := sortedKeys(seen); len(vs) > 0 {
			out[k] = vs[:min(len(vs), maxEarlierValues)]
		}
	}
	if len(out) == 0 {
		return o
	}
	o.Data = maps.Clone(o.Data)
	o.Data[earlierValuesKey] = out
	o.Summary += earlierValuesText
	return o
}

// earlierValues は文字の並びか、ip を持つ行の並び (user_multi_source の sources) の値。
func earlierValues(v any) []string {
	out := evStrings(v)
	for _, m := range evMaps(v) {
		if ip := evStr(m, "ip"); ip != "" {
			out = append(out, ip)
		}
	}
	return out
}
