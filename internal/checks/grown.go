package checks

import (
	"encoding/json"
	"maps"

	"github.com/CircleAround/arata/internal/store"
)

// 未対応 (open) のまま、同じ日に別の時が鳴ったときの data の足し方 (ADR 0159・0161)。
//
// 決定:
//   - 足すのは、finding の data にまだ無い時だけ。前から在る時の数は、最初に知らせたときのまま変えない (後から届いた値で黙って変わると、知らせと報告の数が合わない)。
//     例外は、途中 (partial) で知らせた時 (ADR 0187)
//   - 見出しと、時から作る値 (和・最大・国など) は、足した後の時の全部から作り直す。差分の分類 (still_open) と重大度は変えないので、知らせは増えない
//   - 証拠 (evidence の hours) が覆っていても、data に無い時があれば足す (この決定より前の版が、時だけを証拠に足した行を直す)
//   - ストアの data が読めない形なら、今回の観測で置き換える

// maxGrownNumber はストアの by_hour の数の上限 (ストアの値は信用しない。足しても JSON に書ける範囲に収める)。
const maxGrownNumber = 1e18

// diffDataKeys は、差分判定が finding の data に足す印。data に時を足しても残す。
var diffDataKeys = []string{"reopened", "new_evidence", "escalated_from_suppressed", "suppressed_status", "suppressed_severity"}

// growData は、finding の data に足りない分を今回の観測から足したものを返す。見出しと data だけを変える。
func growData(f store.Finding, o Observation) store.Finding {
	g, ok := o.grow(f, o)
	if !ok {
		return f
	}
	data := maps.Clone(g.Data)
	for _, k := range diffDataKeys {
		if v, in := f.Data[k]; in {
			data[k] = v
		}
	}
	f.Summary, f.Data = g.Summary, data
	return f
}

// growHours は、時ごとの数 over を持つ観測の grow を作る。valid は読み戻した時の値の検査 (nil なら数の範囲だけ)、rebuild は時の全部から観測を作る関数
// (最初の観測を作った関数と同じもの。見出しの作り方を 2 つにしない)。
func growHours[T any](over map[string]T, valid func(T) bool, rebuild func(map[string]T) Observation) func(store.Finding, Observation) (Observation, bool) {
	return func(f store.Finding, o Observation) (Observation, bool) {
		all, ok := storedHours(f.Data["by_hour"], valid)
		if !ok {
			return o, true
		}
		added := false
		for h, x := range over {
			old, in := all[h]
			if !in {
				all[h], added = x, true
			} else if n, ok := refreshHour(old, x); ok { // 途中だった時だけ (ADR 0187)
				all[h], added = n, true
			}
		}
		if !added {
			return o, false
		}
		return rebuild(all), true
	}
}

// storedHours は data の by_hour を読む (観測の型のままか、ストアから読み戻した map)。形の違うもの・範囲の外の数があれば ok=false。
func storedHours[T any](v any, valid func(T) bool) (map[string]T, bool) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, false
	}
	var raw map[string]map[string]any
	var out map[string]T
	if json.Unmarshal(b, &raw) != nil || json.Unmarshal(b, &out) != nil || out == nil {
		return nil, false
	}
	for h, x := range out {
		if !validHour(h) || raw[h] == nil || !grownNumbers(raw[h]) || valid != nil && !valid(x) {
			return nil, false
		}
		if p, ok := any(x).(partHour); ok && !p.readPart().valid() {
			return nil, false
		}
	}
	return out, true
}

// grownNumbers は、値の中の数がどれも 0 以上 maxGrownNumber 以下で、null が無いか。
func grownNumbers(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case float64:
		return x >= 0 && x <= maxGrownNumber
	case map[string]any:
		for _, y := range x {
			if !grownNumbers(y) {
				return false
			}
		}
	case []any:
		for _, y := range x {
			if !grownNumbers(y) {
				return false
			}
		}
	}
	return true
}
