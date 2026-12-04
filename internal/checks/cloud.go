package checks

import (
	"github.com/CircleAround/arata/internal/ipranges"
)

// addCloud は ip がクラウドの事業者の範囲 (設定の ip_ranges。ADR 0095) に当たれば、data に cloud {provider, region} を足し、
// 見出しに「(クラウド: <事業者> <リージョン>)」を添えた文を返す。当たらない・一覧が無いときは何も足さない
// (「クラウドではない」と「引いていない」は、run の記録の一覧の版で分ける)。
//
// 決定 (ADR 0095 の 4 節): 重大度・理由・Fingerprint は変えない (添えるだけ)。機械が読むのは data の cloud だけ (見出しは人向け)。
// cloud を Fingerprint に入れないので、一覧の入れ替えで当たり方が変わっても changed にはならない。
func addCloud(t *ipranges.Table, data map[string]any, ip, summary string) string {
	r, ok := t.LookupString(ip)
	if !ok {
		return summary
	}
	data["cloud"] = map[string]any{"provider": r.Provider, "region": r.Region}
	label := r.Provider
	if r.Region != "" {
		label += " " + r.Region
	}
	return summary + " (クラウド: " + label + ")"
}

// SetCloudRanges は rate_limited_ip と login_bruteforce にクラウドの事業者の範囲 (config.Config.IPRanges を読んだもの) を渡す。nil なら引かない。
func (r *Registry) SetCloudRanges(t *ipranges.Table) {
	if c, ok := r.byName[rateLimitedIPName].(RateLimitedIP); ok {
		c.Ranges = t
		r.byName[c.Name()] = c
	}
	if c, ok := r.byName["login_bruteforce"].(LoginBruteforce); ok {
		c.Ranges = t
		r.byName[c.Name()] = c
	}
	if c, ok := r.byName[signupBurstName].(SignupBurst); ok {
		c.Ranges = t
		r.byName[c.Name()] = c
	}
}
