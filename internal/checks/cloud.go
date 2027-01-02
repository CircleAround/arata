package checks

import (
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/hosting"
	"github.com/CircleAround/arata/internal/iporgs"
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

// SetCloudRanges は rate_limited_ip・login_bruteforce・signup_burst・user_inactive_access (印 X)・user_multi_source・trap_hit (添えるだけ)・dest_fanout (Tor で上げ、ほかは添える)・login_waf_risk (中継の出口で WAF の印を外す)・new_account_activity (中継の出口では登録の集まりを見ない) にクラウドの事業者の範囲 (config.Config.IPRanges を読んだもの) を渡す。nil なら引かない。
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
	if c, ok := r.byName[userInactiveAccessName].(UserInactiveAccess); ok {
		c.Ranges = t
		r.byName[c.Name()] = c
	}
	if c, ok := r.byName[wafSignupRiskName].(SignupWAFRisk); ok && c.Inactive != nil {
		u := *c.Inactive // 今までの見方の評価にも同じ物を渡す (ADR 0150)
		u.Ranges = t
		c.Inactive = &u
		r.byName[c.Name()] = c
	}
	if c, ok := r.byName[userMultiSourceName].(UserMultiSource); ok {
		c.Ranges = t
		r.byName[c.Name()] = c
	}
	if c, ok := r.byName[trapHitName].(TrapHit); ok {
		c.Ranges = t
		r.byName[c.Name()] = c
	}
	if c, ok := r.byName[loginWAFRiskName].(LoginWAFRisk); ok {
		c.Ranges = t
		r.byName[c.Name()] = c
	}
	if c, ok := r.byName[newAccountName].(NewAccountActivity); ok {
		c.Ranges = t
		r.byName[c.Name()] = c
	}
	if c, ok := r.byName[loginFollowupName].(LoginFollowup); ok {
		c.Ranges = t
		r.byName[c.Name()] = c
	}
	if c, ok := r.byName[destFanoutName].(DestFanout); ok {
		c.Ranges = t
		r.byName[c.Name()] = c
	}
}

// SetIPList は user_inactive_access・user_multi_source・dest_fanout (strong_ip_reasons) に怪しい IP の一覧の設定 (config.Config.IPList。ADR 0069) を渡す (印 X の材料)。nil なら一覧を引かない。
func (r *Registry) SetIPList(l *config.IPList) {
	if c, ok := r.byName[userInactiveAccessName].(UserInactiveAccess); ok {
		c.IPList = l
		r.byName[c.Name()] = c
	}
	if c, ok := r.byName[wafSignupRiskName].(SignupWAFRisk); ok && c.Inactive != nil {
		u := *c.Inactive // 今までの見方の評価にも同じ物を渡す (ADR 0150)
		u.IPList = l
		c.Inactive = &u
		r.byName[c.Name()] = c
	}
	if c, ok := r.byName[userMultiSourceName].(UserMultiSource); ok {
		c.IPList = l
		r.byName[c.Name()] = c
	}
	if c, ok := r.byName[destFanoutName].(DestFanout); ok {
		c.IPList = l
		r.byName[c.Name()] = c
	}
}

// SetOrgs は user_multi_source・login_followup・signup_burst (国外の割合。ADR 0179) と user_watch (表の有無と古さの注記だけ) に組織と国の表 (config.Config.IPOrgs を読んだもの。ADR 0129) を渡す。t が nil で unreadable なら、書いてあるのに読めなかった。
func (r *Registry) SetOrgs(t *iporgs.Table, unreadable bool) {
	if c, ok := r.byName[userMultiSourceName].(UserMultiSource); ok {
		c.Orgs, c.OrgsUnreadable = t, unreadable
		r.byName[c.Name()] = c
	}
	if c, ok := r.byName[signupBurstName].(SignupBurst); ok {
		c.Orgs = t
		r.byName[c.Name()] = c
	}
	if c, ok := r.byName[userWatchName].(UserWatch); ok {
		c.Orgs, c.OrgsUnreadable = t, unreadable
		r.byName[c.Name()] = c
	}
	if c, ok := r.byName[loginFollowupName].(LoginFollowup); ok {
		c.Orgs, c.OrgsUnreadable = t, unreadable
		r.byName[c.Name()] = c
	}
}

// SetFollowupTwin は login_followup に、この回に login_waf_risk が走るかを渡す (ADR 0163 の 1 節)。走る時だけ、同じ Key で同じかそれより重い
// login_waf_risk の観測がある指摘を出さない。設定に書いてあっても、この回のプロファイルに無ければ出す (どちらも出ない事にしない)。
// ほかの Set* の後に呼ぶ (login_waf_risk の、その時の値を写す)。
func (r *Registry) SetFollowupTwin(runs bool) {
	c, ok := r.byName[loginFollowupName].(LoginFollowup)
	if !ok {
		return
	}
	c.Twin = nil
	if t, ok := r.byName[loginWAFRiskName].(LoginWAFRisk); ok && runs && t.Disabled() == "" {
		c.Twin = &t
	}
	r.byName[c.Name()] = c
}

// SetFollowupResetTwin は login_followup に、この回に user_inactive_access が走るかを渡す (ADR 0172)。決まりは SetFollowupTwin と同じ。再設定の指摘だけに使う。
func (r *Registry) SetFollowupResetTwin(runs bool) {
	c, ok := r.byName[loginFollowupName].(LoginFollowup)
	if !ok {
		return
	}
	c.ResetTwin = nil
	if t, ok := r.byName[userInactiveAccessName].(UserInactiveAccess); ok && runs && c.Config.Reset {
		c.ResetTwin = &t
	}
	r.byName[c.Name()] = c
}

// SetHosting は user_multi_source に、ホスティングの事業者の AS 番号の一覧 (ADR 0130) を渡す。nil なら読めなかった。
func (r *Registry) SetHosting(l *hosting.List) {
	if c, ok := r.byName[userMultiSourceName].(UserMultiSource); ok {
		c.Hosting = l
		r.byName[c.Name()] = c
	}
	if c, ok := r.byName[loginFollowupName].(LoginFollowup); ok {
		c.Hosting = l
		r.byName[c.Name()] = c
	}
}
