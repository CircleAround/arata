package checks

import (
	"encoding/json"
	"maps"
	"regexp"
	"slices"

	"github.com/CircleAround/arata/internal/store"
)

// 未対応 (open) のまま、同じ日に別の時が鳴ったときの data の足し方 (ADR 0159)。
//
// 決定:
//   - 足すのは、finding の data にまだ無い時だけ。前から在る時の数は、最初に知らせたときのまま変えない (後から届いた値で黙って変わると、知らせと報告の数が合わない)
//   - 見出しと和は、足した後の時の全部から作り直す。差分の分類 (still_open) と重大度は変えないので、知らせは増えない
//   - 証拠 (evidence の hours) が覆っていても、data に無い時があれば足す (この決定より前の版が、時だけを証拠に足した行を直す)
//   - ストアの data が読めない形なら、今回の観測で置き換える

// dataGrowers は、still_open の data に足りない分を足すチェック。返す bool は、足す物があったか。
var dataGrowers = map[string]func(f store.Finding, o Observation) (Observation, bool){
	wafCollateralName: growCollateral,
}

// diffDataKeys は、差分判定が finding の data に足す印。data に時を足しても残す。
var diffDataKeys = []string{"reopened", "new_evidence", "escalated_from_suppressed", "suppressed_status", "suppressed_severity"}

// growData は、finding の data に足りない分を今回の観測から足したものを返す。見出しと data だけを変える。
func growData(f store.Finding, o Observation) store.Finding {
	g, ok := dataGrowers[o.Check](f, o)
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

func growCollateral(f store.Finding, o Observation) (Observation, bool) {
	cur, ok := collHours(o.Data["by_hour"])
	if !ok || len(cur) == 0 {
		return o, false
	}
	prior, ok := collHours(f.Data["by_hour"])
	if !ok {
		return o, true
	}
	added := false
	for h, b := range cur {
		if _, in := prior[h]; !in {
			prior[h], added = b, true
		}
	}
	if !added {
		return o, false
	}
	str := func(k string) string { s, _ := o.Data[k].(string); return s }
	extra := make(map[string]any, len(o.Data))
	for k, v := range o.Data {
		if !slices.Contains([]string{"hours", "by_hour", "excluded"}, k) {
			extra[k] = v
		}
	}
	out := WAFCollateral{}.observe(str("kind"), str("name"), string(o.Severity), str("date"), prior, extra)
	if s, ok := o.Data["signed_in"].(map[string]any); ok {
		absent := true
		for _, b := range prior {
			absent = absent && b.BelowLine
		}
		out.Summary += signedText(prior, absent, s["absent"] == "lower")
	}
	return out, true
}

// collActionShape は by_hour の actions の名前の形 (collActions のどれか)。
var collActionShape = regexp.MustCompile(`^(?:BLOCK|CAPTCHA|CHALLENGE)$`)

// collHours は data の by_hour を読む (観測の型のままか、ストアから読み戻した map)。形の違うもの・範囲の外の数があれば ok=false。
func collHours(v any) (map[string]collHour, bool) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, false
	}
	var out map[string]collHour
	if json.Unmarshal(b, &out) != nil || out == nil {
		return nil, false
	}
	for h, x := range out {
		if !validHour(h) {
			return nil, false
		}
		for _, n := range []float64{x.Count, x.Blocked, x.BlockedIPs, x.Issued, x.IssuedIPs, x.SolvedIPs, x.UnsolvedIPs, x.SolvedLaterIPs, x.Elsewhere,
			x.Excluded, x.ExcludedIPs, x.IPs, x.SignedIn, x.SignedInToday, x.NoUser, x.UnknownIPs} {
			if n < 0 || n > 10*maxCollCount {
				return nil, false
			}
		}
		for a, n := range x.Actions {
			if !collActionShape.MatchString(a) || n < 0 || n > 10*maxCollCount {
				return nil, false
			}
		}
		for _, r := range x.Rules {
			if !collateralRuleShape.MatchString(r) {
				return nil, false
			}
		}
	}
	return out, true
}
