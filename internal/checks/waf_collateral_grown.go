package checks

import (
	"encoding/json"
	"regexp"
	"slices"

	"github.com/CircleAround/arata/internal/store"
)

// growCollateral は waf_collateral の足し方 (ADR 0159)。ログイン中の人の数の文は、足した後の時の全部から作り直す。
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
		old, in := prior[h]
		if !in {
			prior[h], added = b, true
		} else if n, ok := refreshHour(old, b); ok { // 途中だった時だけ (ADR 0187)
			prior[h], added = n, true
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
		// 続きを読んで下げてよいと分かっても、知らせた重大度は下げない (ADR 0187)。下げたとも書かない
		lowered := s["absent"] == "lower" && Severity(f.Severity).Rank() <= o.Severity.Rank()
		out.Summary += signedText(prior, absent, lowered)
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
		if !validHour(h) || !x.hourPart.valid() {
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
