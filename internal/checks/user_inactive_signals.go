package checks

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/iplist"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// 印 R・N・D の候補に X (怪しい送り元) を足して、報告する組を決める (ADR 0098 の 2 節。3 段目の後半)。
// 重さは印の強さで決める (ADR 0107。0098 の「R と D か X で high」「N と D と X で high」を置き換えた)。
//
// 決定 (ADR 0107):
//   - 印に強い・弱いを持たせる。強い: 強い X、inactive_state (同じ日に states の状態の actor の行を持つ = 同じ (利用者, 日) の S がある)。
//     弱い: 弱い X、D (休眠。休眠の後に戻る正規の利用者は、パスワードを忘れていて再設定から戻ることが多い)
//   - R と強い印 1 つ以上、または R と弱い印 2 つ以上で high。R と弱い印 1 つは medium。R だけは報告しない
//   - N と D と強い X で high。N と D と弱い X は medium。ほかの組は報告しない
//   - X の強さ: 送り元が中継の出口 (ip_ranges の中継。relay_ranges によらない) か shared_sources なら、どの理由でも弱い。そうでなければ、
//     ip_list の理由が strong_ip_reasons にあれば強い・無ければ弱い、reset_many・signup_burst・multi_source は強い、cloud は弱い。
//     匿名のネットワークの出口 (ip_ranges の tor_exit) は、anonymous を書けば強い・書かなければ弱い (中継・共有の判定より先)。
//     弱い X は理由と送り元がいくつあっても 1 つ (中継の出口は複数の一覧に同時に当たりやすい)
//   - multi_source の「その時の広い送り元が中継・共有の範囲だけでない」は、材料に広い送り元の一覧が無いので、その送り元が中継・共有かで見る
//   - data に印の並び (marks: [{name, strength}]、名前の順)、R の組の重大度 (r_severity。S と重なって critical に埋もれても読めるように)、
//     匿名のネットワークの出口 (anonymous: {送り元: {provider}}) を書く。Fingerprint は重大度・組・印の名前と強さで作る (件数・送り元の数では変わらない)
//   - 報告しない組も含めて、X を足した組の数を coverage.notes に出す。報告した組の印ごとの数も出す
//
// 決定 (ADR 0098 の 3 段目の後半から):
//   - X は、候補の再設定と利用の送り元が、怪しい IP の一覧 (suspect_ip_reasons の理由で、評価する日にアクティブ)・クラウドの事業者の範囲 (cloud_ranges)・
//     その日に reset_window の中で 2 つ以上の id を再設定した送り元 (収集の inactive_reset_ips)・その日の signup_burst の送り元、のどれかに当たるとき。
//     allowlist の source_ips の送り元は X にしない
//   - X の multi_source (ADR 0099 の 6 節): 候補の再設定か利用の送り元の時に、その利用者が user_multi_source の critical_wide 以上の広い送り元から使われた
//     (収集の inactive_signal_ip_wide。user_multi_source も同じソースを読むときだけ)
//   - 中継の出口 (ADR 0104 の 4 節): relay_ranges を書けば、中継の出口は ip_list・cloud の理由を x_reasons に入れず、data の relay の not_x に残す。
//     ADR 0107 で、not_x の組は弱い X として数える (x_reasons の形は変えない)。relay_ranges を書かなくても relay は添える
//   - 同じ利用者・同じ日の S と重なれば 1 つの finding にまとめる (重大度は重い方。critical は critical のまま)
//   - 作られた ID が同じ日の signup_burst の送り元のものなら、related に signup_burst を、signup_ip にその送り元を書く

// xReason は X の理由。
const (
	xIPList      = "ip_list"
	xCloud       = "cloud"
	xResetMany   = "reset_many"
	xSignupBurst = "signup_burst"
	xMultiSource = "multi_source"
	xAnonymous   = "anonymous"
)

// 印の名前と強さ (ADR 0107。data の marks)。
const (
	markX             = "x"
	markInactiveState = "inactive_state"
	markDormant       = "dormant"
	strengthStrong    = "strong"
	strengthWeak      = "weak"
)

var markLabels = map[string]string{markX: "怪しい送り元", markInactiveState: "有効でない状態のアカウント", markDormant: "休眠",
	markNoLink: "メールのリンクを開かない再設定", markLinkElsewhere: "別の送り元で開いたリンク", markUpdateRepeat: "更新の繰り返し", markRequestElsewhere: "別の送り元からの申し込み", markSensitiveAfter: "再設定の後の危ない書き込み"}

// signalCandidate は候補 1 人の、ある日の値 (ソースをまたいで足したもの)。
type signalCandidate struct {
	flags   map[string]bool
	at      float64
	ips     map[string]map[string]float64 // reset・use → 送り元 → 時刻
	wide    map[string]float64            // reset・use|送り元 → その時の広い送り元の数 (X の multi_source)
	prev    float64
	hasPrev bool
	source  string
}

var signalLabels = map[string]string{"S": "有効でない利用者", "R": "再設定の後の利用", "N": "認証の行なしの復帰", "D": "休眠", "X": "怪しい送り元"}

func orderedSignals(flags map[string]bool) []string {
	var out []string
	for _, s := range []string{"S", "R", "N", "D", "X"} {
		if flags[s] {
			out = append(out, s)
		}
	}
	return out
}

func (c UserInactiveAccess) candidates(ctx context.Context, q store.Query, dates []string) (map[string]map[string]*signalCandidate, map[string]map[string]bool, error) {
	cands := map[string]map[string]*signalCandidate{}
	resetMany := map[string]map[string]bool{} // 日 → 送り元
	for _, name := range []string{cwlogs.MetricSignalUsers, cwlogs.MetricSignalIPs, cwlogs.MetricSignalIPWide, cwlogs.MetricSignalPrev, cwlogs.MetricResetIPs} {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: name, From: dates[0], To: dates[len(dates)-1]})
		if err != nil {
			return nil, nil, err
		}
		for _, m := range ms {
			if !c.Config.Covers(m.Source) {
				continue
			}
			ks := strings.Split(m.Key, "|")
			if name == cwlogs.MetricResetIPs {
				if resetMany[m.Date] == nil {
					resetMany[m.Date] = map[string]bool{}
				}
				resetMany[m.Date][m.Key] = true
				continue
			}
			v := cands[m.Date][ks[0]]
			if name != cwlogs.MetricSignalUsers && v == nil {
				continue // 候補の行の無い値 (残さなかった候補) は読まない
			}
			switch name {
			case cwlogs.MetricSignalUsers:
				if len(ks) != 2 {
					continue
				}
				if cands[m.Date] == nil {
					cands[m.Date] = map[string]*signalCandidate{}
				}
				if v == nil {
					v = &signalCandidate{flags: map[string]bool{}, ips: map[string]map[string]float64{}, wide: map[string]float64{}, source: m.Source}
					cands[m.Date][ks[0]] = v
				}
				for _, f := range strings.Split(ks[1], "+") {
					if f == "R" || f == "N" || f == "D" {
						v.flags[f] = true
					}
				}
				if v.at == 0 || m.Value < v.at {
					v.at = m.Value
				}
			case cwlogs.MetricSignalIPs:
				if len(ks) != 3 || ks[1] != "reset" && ks[1] != "use" {
					continue
				}
				if v.ips[ks[1]] == nil {
					v.ips[ks[1]] = map[string]float64{}
				}
				if t, ok := v.ips[ks[1]][ks[2]]; !ok || m.Value < t {
					v.ips[ks[1]][ks[2]] = m.Value
				}
			case cwlogs.MetricSignalIPWide:
				if len(ks) == 3 && c.Multi.Covers(m.Source) {
					v.wide[ks[1]+"|"+ks[2]] = max(v.wide[ks[1]+"|"+ks[2]], m.Value)
				}
			case cwlogs.MetricSignalPrev:
				v.prev, v.hasPrev = m.Value, true
			}
		}
	}
	return cands, resetMany, nil
}

// signupBursts は評価する窓の signup_burst の観測から、日 → 送り元 と、日 → 作られた ID → 送り元 を返す (signup_burst を読まない設定なら空)。
func (c UserInactiveAccess) signupBursts(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) (map[string]map[string]bool, map[string]map[string]string, error) {
	ips, created := map[string]map[string]bool{}, map[string]map[string]string{}
	sb := SignupBurst{Config: c.Signup}
	if sb.Disabled() != "" {
		return ips, created, nil
	}
	obs, err := sb.Evaluate(ctx, q, w, al)
	if err != nil {
		return nil, nil, err
	}
	for _, o := range obs {
		// 決定: X の材料は送り元 1 つの観測だけ。送り元の束・登録の方法の偏り・同じ JA4 の束ねは ip を持たないので飛ばす
		ip, okIP := o.Data["ip"].(string)
		date, okDate := o.Data["date"].(string)
		if !okIP || !okDate {
			continue
		}
		if ips[date] == nil {
			ips[date], created[date] = map[string]bool{}, map[string]string{}
		}
		ips[date][ip] = true
		ids, _ := o.Data["created_ids"].([]string)
		for _, id := range ids {
			created[date][id] = ip
		}
	}
	return ips, created, nil
}

// suspectIPs は怪しい IP の一覧のうち、日ごとにアクティブな IP (suspect_ip_reasons の理由だけ) と、そのうち強い理由 (strong_ip_reasons。ADR 0107) で載った IP。
func (c UserInactiveAccess) suspectIPs(ctx context.Context, q store.Query, al *allowlist.List, dates []string) (map[string]map[string]bool, map[string]map[string]bool, error) {
	out, strong := map[string]map[string]bool{}, map[string]map[string]bool{}
	if c.IPList == nil || len(c.Config.SuspectIPReasons) == 0 {
		return out, strong, nil
	}
	n := c.IPList.ActiveDays()
	for _, date := range dates {
		d, err := time.Parse(record.DateLayout, date)
		if err != nil {
			continue
		}
		rows, err := q.IPListDays(ctx, d.AddDate(0, 0, -(n-1)).Format(record.DateLayout), date)
		if err != nil {
			return nil, nil, err
		}
		known := func(ip string) bool { return al != nil && al.SourceIPAllowed(ip) }
		out[date], strong[date] = map[string]bool{}, map[string]bool{}
		for _, ip := range iplist.Select(rows, date, n, c.Config.SuspectIPReasons, known).IPs {
			out[date][ip] = true
		}
		if len(c.Config.StrongIPReasons) > 0 {
			for _, ip := range iplist.Select(rows, date, n, c.Config.StrongIPReasons, known).IPs {
				strong[date][ip] = true
			}
		}
	}
	return out, strong, nil
}

// xSource は X の材料のうち、送り元 1 つの値。
type xSource struct {
	reasons, notX []string // x_reasons に入れる理由、中継の出口のために外した理由 (ADR 0104)
	strong, weak  bool     // 強い X・弱い X の理由があるか (ADR 0107)
}

// addSignals は R・N・D の候補に X を足し、報告する組の観測を obs に足す (同じ利用者・同じ日の S にはまとめる)。
// 返す combos はソース → X を足した組 → 窓の中の日の和 (coverage.notes)。数えるのは own の日だけ (hourly が足した前の日は数えない。ADR 0147)。
// rs は取り合いの見方 (ADR 0150) の判定の途中 (選んでいなければ nil。今までの見方)。
func (c UserInactiveAccess) addSignals(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List, dates []string, own map[string]bool, obs []Observation, rs *resetJudge) ([]Observation, map[string]map[string]float64, error) {
	cands, resetMany, err := c.candidates(ctx, q, dates)
	if err != nil {
		return nil, nil, err
	}
	bursts, created, err := c.signupBursts(ctx, q, w, al)
	if err != nil {
		return nil, nil, err
	}
	suspect, strongIP, err := c.suspectIPs(ctx, q, al, dates)
	if err != nil {
		return nil, nil, err
	}
	flowIn, err := c.flowSteps(ctx, q, dates)
	if err != nil {
		return nil, nil, err
	}
	afters, err := c.afterResets(ctx, q, dates)
	if err != nil {
		return nil, nil, err
	}
	afterGroups, err := c.afterGroups(ctx, q, dates)
	if err != nil {
		return nil, nil, err
	}
	// source は送り元 1 つの X の理由・外した理由・強さ (at は送り元の時刻。shared_sources の期限を見る)
	source := func(date, ip string, at float64, wide bool) xSource {
		var x xSource
		if al != nil && al.SourceIPAllowed(ip) {
			return x
		}
		_, relay := c.Ranges.LookupRelayString(ip)
		shared := false
		if al != nil {
			_, shared = al.SharedSource(ip, time.Unix(int64(at), 0).UTC())
		}
		// strength は、中継・共有でなく strong なら強い、そうでなければ弱い
		add := func(reason string, strong, removable bool) {
			if removable && relay && c.Config.RelayRanges {
				x.notX = append(x.notX, reason)
			} else {
				x.reasons = append(x.reasons, reason)
			}
			if strong && !relay && !shared {
				x.strong = true
			} else {
				x.weak = true
			}
		}
		if _, ok := c.Ranges.LookupAnonymousString(ip); ok {
			x.reasons = append(x.reasons, xAnonymous)
			if c.Config.Anonymous {
				x.strong = true // 匿名のネットワークは中継・共有でも強い (ADR 0107 の 2 節)
			} else {
				x.weak = true
			}
		}
		if suspect[date][ip] {
			add(xIPList, strongIP[date][ip], true)
		}
		if c.Config.CloudRanges && c.Ranges != nil {
			if _, ok := c.Ranges.LookupString(ip); ok {
				add(xCloud, false, true)
			}
		}
		if resetMany[date][ip] {
			add(xResetMany, true, false)
		}
		if bursts[date][ip] {
			add(xSignupBurst, true, false)
		}
		if wide {
			add(xMultiSource, true, false)
		}
		return x
	}
	byKey := map[string]int{}
	for i, o := range obs {
		byKey[o.Key] = i
	}
	combos := map[string]map[string]float64{}
	marked := map[string]map[string]float64{} // ソース → 印=強さ → 報告した組の数 (coverage.notes)
	for _, date := range dates {
		for _, user := range sortedMapKeys(cands[date]) {
			v := cands[date][user]
			x := map[string][]string{}
			relay := map[string]map[string]any{}
			anon := map[string]map[string]any{}
			xStrong, xWeak := false, false
			for _, role := range []string{"reset", "use"} {
				for _, ip := range sortedMapKeys(v.ips[role]) {
					wide := c.Multi.CriticalWide > 0 && v.wide[role+"|"+ip] >= float64(c.Multi.CriticalWide)
					xs := source(date, ip, v.ips[role][ip], wide)
					xStrong, xWeak = xStrong || xs.strong, xWeak || xs.weak
					if e, ok := c.Ranges.LookupRelayString(ip); ok {
						if relay[ip] == nil {
							relay[ip] = map[string]any{"provider": e.Provider, "region": e.Region}
						}
						if len(xs.notX) > 0 {
							relay[ip]["not_x"] = xs.notX
						}
					}
					if e, ok := c.Ranges.LookupAnonymousString(ip); ok && !(al != nil && al.SourceIPAllowed(ip)) {
						anon[ip] = map[string]any{"provider": e.Provider}
					}
					for _, reason := range xs.reasons {
						if !slices.Contains(x[ip], reason) {
							x[ip] = append(x[ip], reason)
						}
					}
				}
			}
			flags := map[string]bool{}
			for f := range v.flags {
				flags[f] = true
			}
			flags["X"] = len(x) > 0
			combo := strings.Join(orderedSignals(flags), "+")
			count := func(k string) {
				if !own[date] {
					return
				}
				if combos[v.source] == nil {
					combos[v.source] = map[string]float64{}
				}
				combos[v.source][k]++
			}
			count(combo)
			// 印と重さ (ADR 0107)
			marks := map[string]string{}
			switch {
			case xStrong:
				marks[markX] = strengthStrong
			case xWeak:
				marks[markX] = strengthWeak
			}
			if flags["D"] {
				marks[markDormant] = strengthWeak
			}
			key := user + "|" + date
			if _, ok := byKey[key]; ok && flags["R"] {
				marks[markInactiveState] = strengthStrong // 同じ (利用者, 日) に S がある (states の状態の actor の行)
			}
			// 再設定の後の書き込みと、再設定の流れの形 (ADR 0107 の 3 節・4 節。R のときだけ)
			var afterData, flowData map[string]any
			afterLine, elsewhereLine, owner, resetGroup := "", "", "", ""
			rMarks := marks
			if flags["R"] {
				rMarks = map[string]string{}
				if a, ok := afters[date][user]; ok {
					var sensitive bool
					afterData, afterLine, sensitive = c.afterResetData(a)
					if sensitive {
						marks[markSensitiveAfter] = strengthStrong
					}
				}
				owner = ownerShapeUnknown
				if flowIn != nil {
					maxU := c.Config.Flow.MaxUpdateAttempts
					r := c.flowOf(flowIn, v, al)
					fm := flowMarks(r, maxU)
					// 印にしない別の送り元からの申し込み (ADR 0119)。本人の形の条件 2 は満たさないまま (ownerShape は r で決める)
					unmarked := requestElsewhereUnmarked(r)
					if unmarked != "" {
						delete(fm, markRequestElsewhere)
					}
					for k, st := range fm {
						marks[k] = st
					}
					owner = ownerShape(r, maxU, marks)
					resetGroup = r.group
					if r.known {
						flowData = map[string]any{"window": c.Config.Flow.Window, "link_window": c.Config.Flow.LinkWindowString(), "group": r.group, "request": r.request, "link": r.link, "update": r.update}
						if r.shared {
							flowData["shared"] = true // 中継・共有のまとまり: update_repeat を見ない
						}
						if r.linkLag >= 0 {
							flowData["link_lag_seconds"] = r.linkLag
						}
						if r.linkElsewhere > 0 {
							// 別のまとまりの送り元の値は出さない (数と秒だけ。ADR 0134)
							flowData["link_elsewhere"] = r.linkElsewhere
							flowData["link_elsewhere_window"] = c.Config.Flow.LinkElsewhereWindow
							flowData["link_elsewhere_lag_seconds"] = r.linkElsewhereLag
							elsewhereLine = fmt.Sprintf("リンクは別の送り元で開かれている (リンクから再設定まで %.0f 秒。分の単位)", r.linkElsewhereLag)
						}
						if r.link > 0 && !r.requestBeforeLink {
							flowData["request_elsewhere"] = true
							if unmarked != "" {
								flowData["request_elsewhere_unmarked"] = unmarked
							}
						}
					}
				}
				for k, st := range marks {
					rMarks[k] = st
				}
				if owner == ownerShapeYes {
					discountX(rMarks) // 本人の形は送り元の疑いだけを 1 段下げる (D・状態は下げない)
					// 本人の形の危ない書き込みは弱い。別のまとまりからのアカウントの変更は強いまま (ADR 0115)
					if rMarks[markSensitiveAfter] != "" && !changeElsewhere(c.Config.AfterReset.AccountChangeKinds(), afters[date][user], afterGroups[date][user], resetGroup, sortedMapKeys(v.ips["use"]), c.Ranges) {
						rMarks[markSensitiveAfter] = strengthWeak
					}
				}
				count(flowNotePrefix + owner)
			}
			var rSev, sev Severity
			if flags["R"] {
				rSev = resetSeverity(rMarks)
			}
			if rs != nil && flags["R"] {
				// 取り合いの見方 (ADR 0150): R の重さは出来事で決める。匿名の出口と reset_many の組だけ、今までの重さのまま残す
				rs.legacy(date, user, marks, x)
				if len(anon) == 0 && !hasReason(x, xResetMany) {
					rSev = ""
				} else if rSev != "" {
					rs.kept[date+"|"+user] = true
				}
			}
			sev = rSev
			if flags["N"] && flags["D"] && marks[markX] != "" {
				nSev := Medium
				if marks[markX] == strengthStrong {
					nSev = High
				}
				if sev == "" || nSev.Rank() > sev.Rank() {
					sev = nSev
				}
			}
			if sev == "" {
				continue
			}
			shown := marks
			if flags["R"] && rSev != "" {
				shown = rMarks // R の組を報告するときは、本人の形で下げた後の印を見せる
			}
			if own[date] {
				if marked[v.source] == nil {
					marked[v.source] = map[string]float64{}
				}
				for name, st := range shown {
					marked[v.source][name+"="+st]++
				}
			}
			o := c.observeSignals(user, date, flags, v, x, sev, shown)
			if rSev != "" {
				o.Data["r_severity"] = string(rSev)
			}
			if owner != "" {
				o.Data["owner_shape"] = owner
			}
			if flowData != nil {
				o.Data["flow"] = flowData
			}
			if elsewhereLine != "" {
				o.Summary += "。" + elsewhereLine
			}
			if afterData != nil {
				o.Data["after_reset"] = afterData
				o.Summary += "。" + afterLine
			}
			if len(relay) > 0 {
				o.Data["relay"] = relay
			}
			if len(anon) > 0 {
				o.Data["anonymous"] = anon
			}
			if i, ok := byKey[key]; ok {
				obs[i] = mergeSignals(obs[i], o)
				continue
			}
			byKey[key] = len(obs)
			obs = append(obs, o)
		}
	}
	if rs != nil {
		obs = rs.apply(obs, byKey)
	}
	// related: 作られた ID が同じ日の signup_burst の送り元のもの
	for i, o := range obs {
		user, _ := o.Data["user"].(string)
		date, _ := o.Data["date"].(string)
		if ip, ok := created[date][user]; ok && user != "" {
			obs[i].Data["related"] = []string{signupBurstName}
			obs[i].Data["signup_ip"] = ip
		}
	}
	sort.SliceStable(obs, func(i, j int) bool { return obs[i].Key < obs[j].Key })
	for src, ms := range marked {
		if combos[src] == nil {
			combos[src] = map[string]float64{}
		}
		for k, n := range ms {
			combos[src][marksNotePrefix+k] = n
		}
	}
	return obs, combos, nil
}

// flowOf は候補 v の (いちばん早い) 再設定の流れの形。
func (c UserInactiveAccess) flowOf(in *flowInput, v *signalCandidate, al *allowlist.List) flowResult {
	rip, rat := earliestIP(v.ips["reset"])
	addr, _ := netip.ParseAddr(rip)
	at := time.Unix(int64(rat), 0)
	r := in.evalFlow(addr, at, c.Config.Flow.WindowDuration(), c.Config.Flow.LinkWindowDuration(), c.Ranges)
	in.linkElsewhere(&r, at, c.Config.Flow.LinkElsewhereWindowDuration(), c.Ranges)
	if al != nil {
		if _, ok := al.SharedSource(rip, at.UTC()); ok {
			r.shared = true
		}
	}
	return r
}

// hasReason は X の理由 (送り元 → 理由) に reason があるか。
func hasReason(x map[string][]string, reason string) bool {
	for _, l := range x {
		if slices.Contains(l, reason) {
			return true
		}
	}
	return false
}

// marksNotePrefix は combos の中で、報告した組の印ごとの数を表す key の頭 (EvaluateWithNotes が別の注記に分ける)。
const marksNotePrefix = "mark:"

// flowNotePrefix は combos の中で、R の候補の本人の形 (yes・no・unknown) ごとの数を表す key の頭 (ADR 0107 の 3 節)。
const flowNotePrefix = "flow:"

// resetSeverity は R の組の重さ (ADR 0107 の 5 節)。強い印 1 つ以上か弱い印 2 つ以上で high、弱い印 1 つで medium、印が無ければ報告しない ("")。
func resetSeverity(marks map[string]string) Severity {
	strong, weak := 0, 0
	for _, st := range marks {
		if st == strengthStrong {
			strong++
		} else {
			weak++
		}
	}
	switch {
	case strong >= 1 || weak >= 2:
		return High
	case weak == 1:
		return Medium
	}
	return ""
}

// orderedMarks は印を名前の順に並べる (data の marks と Fingerprint)。
func orderedMarks(marks map[string]string) []map[string]string {
	var out []map[string]string
	for _, name := range sortedMapKeys(marks) {
		out = append(out, map[string]string{"name": name, "strength": marks[name]})
	}
	return out
}

func marksKey(ms []map[string]string) string {
	var parts []string
	for _, m := range ms {
		parts = append(parts, m["name"]+"="+m["strength"])
	}
	return strings.Join(parts, ",")
}

func earliestIP(m map[string]float64) (string, float64) {
	best, at := "", 0.0
	for ip, t := range m {
		if best == "" || t < at || t == at && ip < best {
			best, at = ip, t
		}
	}
	return best, at
}

func rfc3339(unix float64) string { return time.Unix(int64(unix), 0).UTC().Format(time.RFC3339) }

func (c UserInactiveAccess) observeSignals(user, date string, flags map[string]bool, v *signalCandidate, x map[string][]string, sev Severity, marks map[string]string) Observation {
	signals := orderedSignals(flags)
	ms := orderedMarks(marks)
	data := map[string]any{"user": user, "date": date, "signals": signals, "marks": ms}
	var detail []string
	if ip, at := earliestIP(v.ips["reset"]); ip != "" {
		data["reset_ip"], data["reset_at"] = ip, rfc3339(at)
		detail = append(detail, "再設定 "+rfc3339(at)+" "+ip)
	}
	if ip, at := earliestIP(v.ips["use"]); ip != "" {
		data["use_ip"], data["use_at"] = ip, rfc3339(at)
		detail = append(detail, "利用 "+rfc3339(at)+" "+ip)
	}
	if flags["D"] {
		prev := "none"
		if v.hasPrev && v.prev > 0 {
			prev = time.Unix(int64(v.prev), 0).UTC().Format(record.DateLayout)
		}
		data["prev_date"] = prev
		detail = append(detail, "前回の活動 "+prev)
	}
	if len(x) > 0 {
		data["x_reasons"] = x
		var xs []string
		for _, ip := range sortedMapKeys(x) {
			sort.Strings(x[ip])
			xs = append(xs, ip+" ("+strings.Join(x[ip], "・")+")")
		}
		detail = append(detail, "怪しい送り元 "+strings.Join(xs, "、"))
	}
	var labels []string
	for _, s := range signals {
		labels = append(labels, signalLabels[s])
	}
	var strong, weak []string
	for _, m := range ms {
		if m["strength"] == strengthStrong {
			strong = append(strong, markLabels[m["name"]])
		} else {
			weak = append(weak, markLabels[m["name"]])
		}
	}
	var ml []string
	if len(strong) > 0 {
		ml = append(ml, "強い印: "+strings.Join(strong, "・"))
	}
	if len(weak) > 0 {
		ml = append(ml, "弱い印: "+strings.Join(weak, "・"))
	}
	summary := fmt.Sprintf("アカウントの乗っ取りの兆候 (%s。%s): %s (%s)", strings.Join(labels, "・"), strings.Join(ml, "、"), user, strings.Join(detail, "、"))
	combo := strings.Join(signals, "+")
	return Observation{Check: c.Name(), Key: user + "|" + date, Severity: sev, Summary: summary, Fingerprint: fingerprint(sev, nil, combo, marksKey(ms)), Data: data}
}

// mergeSignals は同じ利用者・同じ日の S の観測 s に、印の組の観測 o をまとめる。
func mergeSignals(s, o Observation) Observation {
	for k, v := range o.Data {
		if _, ok := s.Data[k]; !ok || k == "signals" {
			s.Data[k] = v
		}
	}
	s.Data["signals"] = append([]string{"S"}, o.Data["signals"].([]string)...)
	if o.Severity.Rank() > s.Severity.Rank() {
		s.Severity = o.Severity
	}
	s.Summary += "。" + o.Summary
	states, _ := s.Data["states"].([]string)
	ms, _ := o.Data["marks"].([]map[string]string)
	s.Fingerprint = fingerprint(s.Severity, nil, strings.Join(states, ","), strings.Join(s.Data["signals"].([]string), "+"), marksKey(ms))
	return s
}
