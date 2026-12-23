package engine

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
)

// responseLabels は応答の検査のラベルの印 (CloudFront に付けた WebACL だけで付く。ADR 0106 の背景の公式文書)。
var responseLabels = []string{":successful_login_response", ":failed_login_response", ":successful_creation_response", ":failed_creation_response"}

// wafLabels は waf_managed_labels を数える wafv2 のソースの、ラベルの名前と直近 24h の数を確かめる (ADR 0106 の 3 節)。
//
// 決定:
//   - 名前: ログの宛先がこのロググループの WebACL の、マネージドのグループの付けうるラベル (DescribeManagedRuleGroup の AvailableLabels) に無ければ warn
//     (版で名前が変わった・綴りの誤り)。どのグループの名前空間にも入らない名前も warn (グループが WebACL に無い)。読めなければ確かめずに warn
//   - 応答の検査のラベルを、CloudFront でない WebACL だけのソースに書いたら warn (付かない)
//   - 数: 費用の実測と同じ 1 本 (直近 24h) の行で、どのラベルも付いていなければ warn (グループが外れた・Count のラベルがログに載っていない・ログの形が変わった)。
//     ADR の「全部 0 の日が続けば」は、doctor がストアを開かないので直近 24h で見る (run の coverage の days_with_any が日ごとの材料)
//   - 守りの設定のずれ: 名前空間の missing_credential が「ほぼ全部」(missing_credential_share 以上、分母が missing_credential_min 以上) なら warn。
//     半分ほどでは鳴らさない (合った設定でも、パスワードの無い正規の送信に付く)
//   - --no-measure-scan は 24h を読まないので、数は見ない (名前だけ確かめる)
func (d *doctor) wafLabels(ctx context.Context, src config.Source) {
	w := d.cfg.Checks.WAFManagedLabels
	if !w.Enabled(src.ID) {
		return
	}
	var warns []string
	detail := fmt.Sprintf("%d 個のラベルを数える", len(w.Labels))
	r := d.wafConfig(ctx, src)
	if r.failed != "" {
		warns = append(warns, "WebACL の設定を読めないので、ラベルの名前を確かめていない "+r.failed)
	} else {
		warns = append(warns, d.labelNames(src, r, w)...)
	}
	rows, measured := d.labelRows[src.ID]
	switch {
	case !measured:
		detail += "。直近 24h の数は数えていない (--no-measure-scan。追加の読み取りをしない)"
	default:
		hits, shares := cwlogs.WAFLabelTotals(rows, w)
		if hits == 0 {
			warns = append(warns, "直近 24h にどのラベルも付いていない (ルールグループが WebACL から外れた・Count のラベルがログに載っていない・ログの形が変わった)")
		}
		var parts []string
		for _, s := range shares {
			share := 0.0
			if s.Total > 0 {
				share = s.Missing / s.Total
			}
			parts = append(parts, fmt.Sprintf("%s の %s %.2f (%.0f/%.0f)", s.ACL, s.Namespace, share, s.Missing, s.Total))
			if s.Total >= w.MissingCredentialMin && s.Total > 0 && share >= w.MissingCredentialShare {
				warns = append(warns, fmt.Sprintf("%s の %s: 直近 24h の要求の %.0f%% (%.0f/%.0f) に missing_credential が付いた。"+
					"ルールグループの設定の利用者名・パスワードの項目の名前が、フォームと合っていない疑い (資格の検査が効いていない)",
					s.ACL, strings.ToUpper(s.Namespace), share*100, s.Missing, s.Total))
			}
		}
		detail += fmt.Sprintf("。直近 24h にラベルの付いた数 %.0f", hits)
		if len(parts) > 0 {
			detail += "、missing_credential の割合: " + strings.Join(parts, "、")
		}
	}
	if len(warns) > 0 {
		d.add(src, "waf_labels", DoctorWarn, "", strings.Join(warns, "。")+"。"+detail)
		return
	}
	d.add(src, "waf_labels", DoctorOK, "", detail)
}

// labelNames は設定のラベルの名前を、ログの宛先がこのロググループの WebACL の設定と突き合わせた warn。
func (d *doctor) labelNames(src config.Source, r wafConfigRead, w config.WAFManagedLabels) []string {
	acls := map[string]bool{}
	cloudfront := false
	for _, it := range r.items {
		if it.String("item") != "web_acl" || !contains(strings.Split(it.String("log_destinations"), ","), src.LogGroup) {
			continue
		}
		acls[it.String("scope")+"|"+it.String("region")+"|"+it.String("acl")] = true
		if it.String("scope") == "CLOUDFRONT" {
			cloudfront = true
		}
	}
	if len(acls) == 0 {
		return []string{"ログの宛先が " + src.LogGroup + " の WebACL が見つからないので、ラベルの名前を確かめていない"}
	}
	type group struct {
		ns        string
		available map[string]bool
		known     bool
	}
	var groups []group
	for _, it := range r.items {
		if it.String("item") != "rule" || !acls[it.String("scope")+"|"+it.String("region")+"|"+it.String("acl")] || it.String("label_namespace") == "" {
			continue
		}
		g := group{ns: it.String("label_namespace"), available: map[string]bool{}}
		if a := it.String("available_labels"); a != "" {
			g.known = true
			for _, l := range strings.Split(a, ",") {
				g.available[l] = true
			}
		}
		groups = append(groups, g)
	}
	var unknown, noGroup, resp []string
	for _, l := range w.Labels {
		in, found, checked := false, false, false
		for _, g := range groups {
			if !strings.HasPrefix(l, g.ns) {
				continue
			}
			in = true
			if g.known {
				checked = true
				found = found || g.available[l]
			}
		}
		switch {
		case !in:
			noGroup = append(noGroup, l)
		case checked && !found:
			unknown = append(unknown, l)
		}
		if !cloudfront {
			for _, x := range responseLabels {
				if strings.Contains(l, x) {
					resp = append(resp, l)
					break
				}
			}
		}
	}
	var out []string
	if len(unknown) > 0 {
		out = append(out, "WebACL のマネージドのグループの付けうるラベル (AvailableLabels) に無い: "+strings.Join(unknown, ", ")+" (版で名前が変わったか、綴りの誤り)")
	}
	if len(noGroup) > 0 {
		out = append(out, "WebACL に、その名前空間のマネージドのグループが無い: "+strings.Join(noGroup, ", "))
	}
	if len(resp) > 0 {
		out = append(out, "CloudFront でない WebACL には付かない応答の検査のラベル: "+strings.Join(resp, ", "))
	}
	return out
}

// wafCookies は waf_collateral.session の見方が、このソースのログで使えるかを、直近 24h の行で確かめる (ADR 0142 の 4 節)。
//
// 決定:
//   - 費用の実測と同じ 1 本 (直近 24h) に足した列で数える (読みを増やさない)。--no-measure-scan は数えない
//   - Cookie のヘッダーが 1 つも無ければ warn (どちらの見方も使えない。WAF のログの設定でヘッダーを落としているか、要求に Cookie が無い)
//   - ヘッダーはあるが match: cookie_name の名前で 1 度も当たらなければ warn (値を伏せている見込み。cookie_header にする)
//   - 数だけを出し、Cookie の値も名前の一覧も出さない
func (d *doctor) wafCookies(src config.Source) {
	s := d.cfg.Checks.WAFCollateral.Session
	if !s.Enabled() || !src.CollectHourly() {
		return
	}
	rows, measured := d.cookieRows[src.ID]
	if !measured {
		d.add(src, "waf_collateral", DoctorOK, "", "session ("+s.Match+") の見方は確かめていない (--no-measure-scan。追加の読み取りをしない)")
		return
	}
	headers, names := cwlogs.CookieTotals(rows)
	detail := fmt.Sprintf("直近 24h に Cookie のヘッダーのある行 %.0f", headers)
	if s.Match == config.WAFCollateralCookieName {
		detail += fmt.Sprintf("、そのうち cookie の名前に当たった行 %.0f", names)
	}
	switch {
	case headers == 0:
		d.add(src, "waf_collateral", DoctorWarn, "", "直近 24h に Cookie のヘッダーが 1 つも無い (session のどちらの見方も使えない。WAF のログの設定でヘッダーを落としていないか、要求に Cookie が無いかを確かめる)。"+detail)
	case s.Match == config.WAFCollateralCookieName && names == 0:
		d.add(src, "waf_collateral", DoctorWarn, "", "Cookie のヘッダーはあるが、session.cookie の名前に 1 度も当たらない (WAF のログの設定で Cookie の値を伏せている見込み。その場合は match: cookie_header にする。名前の書き誤りも確かめる)。"+detail)
	default:
		d.add(src, "waf_collateral", DoctorOK, "", detail)
	}
}

// wafExcludeRules は waf_collateral.labels[].exclude_rules の名前を、ログの宛先がこのロググループの WebACL の設定と突き合わせる (ADR 0142 の追記)。
//
// 決定:
//   - ログを新しく読まない。WebACL の設定 (wafv2:GetWebACL。waf_labels・resources と同じ 1 回の読み取り) のルールの名前に無ければ warn。
//     名前は WebACL をまたいで当てるので、このソースの WebACL のどれにも無い名前を挙げる。文言は「誤りの疑い」(断定しない。WebACL から外したルールや、
//     ほかのソースの WebACL にだけあるルールもある)。Default_Action は WebACL の既定の action の終了ルールなので、どの WebACL にもあるとみなす
//   - 対象は、labels の材料のソース (collect: hourly で、waf_managed_labels の数えるソース)。checks: とプロファイルの overrides の名前を合わせて見る
//   - WebACL の設定を読めない・ログの宛先が合う WebACL が無いときは「確かめられない」を ok の行に書く。doctor の行の状態は ok・warn・ng だけで、
//     状態を足すと閉じた語彙が変わる (ADR 0054)。読めないことそのものは waf_labels の行 (同じ読み取り) が warn にするので、ここで warn を重ねない
func (d *doctor) wafExcludeRules(ctx context.Context, src config.Source) {
	if !src.CollectHourly() || !d.cfg.Checks.WAFManagedLabels.Covers(src.ID) {
		return
	}
	names := d.excludeRuleNames()
	if len(names) == 0 {
		return
	}
	detail := fmt.Sprintf("waf_collateral.labels の exclude_rules %d 個", len(names))
	r := d.wafConfig(ctx, src)
	if r.failed != "" {
		d.add(src, "waf_collateral_rules", DoctorOK, "", detail+"。WebACL の設定を読めないので、名前を確かめられない "+r.failed)
		return
	}
	acls := map[string]bool{}
	for _, it := range r.items {
		if it.String("item") == "web_acl" && contains(strings.Split(it.String("log_destinations"), ","), src.LogGroup) {
			acls[it.String("scope")+"|"+it.String("region")+"|"+it.String("acl")] = true
		}
	}
	if len(acls) == 0 {
		d.add(src, "waf_collateral_rules", DoctorOK, "", detail+"。ログの宛先が "+src.LogGroup+" の WebACL が見つからないので、名前を確かめられない")
		return
	}
	rules := map[string]bool{"Default_Action": true}
	for _, it := range r.items {
		if it.String("item") == "rule" && acls[it.String("scope")+"|"+it.String("region")+"|"+it.String("acl")] {
			rules[it.String("rule")] = true
		}
	}
	var missing []string
	for _, n := range names {
		if !rules[n] {
			missing = append(missing, n)
		}
	}
	if len(missing) > 0 {
		d.add(src, "waf_collateral_rules", DoctorWarn, "", "ログの宛先が "+src.LogGroup+" の WebACL に、その名前のルールが無い: "+strings.Join(missing, ", ")+
			" (名前の誤りの疑い。WebACL から外したルールなら exclude_rules からも外す)。"+detail)
		return
	}
	d.add(src, "waf_collateral_rules", DoctorOK, "", detail+"。どれも WebACL のルールの名前にある")
}

// excludeRuleNames は checks: とプロファイルの overrides の waf_collateral.labels[].exclude_rules の名前 (重なりを除き、名前の順)。
func (d *doctor) excludeRuleNames() []string {
	var names []string
	add := func(w config.WAFCollateral) {
		for _, l := range w.Labels {
			for _, r := range l.ExcludeRules {
				if !slices.Contains(names, r) {
					names = append(names, r)
				}
			}
		}
	}
	add(d.cfg.Checks.WAFCollateral)
	for p := range d.cfg.Profiles {
		add(d.cfg.ChecksFor(p).WAFCollateral)
	}
	sort.Strings(names)
	return names
}
