package checks

import (
	"context"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/ipranges"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// 再設定の流れの形 (ADR 0107 の 3 節) と、再設定の後の書き込み (4 節)。
//
// 決定 (ADR 0107 の 3 節・追記):
//   - 段の数は C の日の値 (reset_flow_steps。分, 送り元, 段) から、再設定の成功ごとに、その前の窓の中の、再設定の送り元と同じまとまり
//     (IPv4 は /24、IPv6 は /64、中継の出口は同じ事業者) からの要求を数える。窓は [再設定の分 − 窓, 再設定の分] (両端を含む。分の単位)
//   - 窓は段で分ける (ADR 0113): 更新 (update。update_repeat と本人の形の条件 3) は flow.window、申し込みとリンクは flow.link_window
//     (書かなければ window と同じ)。リンクから更新まで時間のかかる本人を no_link にせず、同じまとまりの他人の更新を数え増やさない
//   - 再設定の送り元は A の材料 (reset の送り元のうち早いもの)。段の要求は actor の行が無いので、利用者でなく送り元と時刻で結ぶ
//   - 窓の日 (始まりと終わりの日) のどちらかで C を読んでいなければ「分からない」(owner_shape は unknown)。印にせず、X も下げない
//   - 本人の形の条件 4 (強い形に当たらない) は、X と sensitive_after を除く強い印 (no_link・update_repeat・inactive_state) で見る (ADR 0115。0107 では sensitive_after も含めていた)。
//     強い X は本人の形で弱い X に下がるので、強い X があっても本人の形になりうる (3 節の「強い X は弱い X として数え」と合わせた)
//   - 本人の形で下げるのは R の重さの X だけ。N+D の重さは下げない (本人の形は再設定の流れの根拠)
//   - client_mismatch との重なり (3 節の強い形) は、この段では入れない (追記。A の finding の IP を読む材料が無い)
//   - まとまりが中継の出口 (事業者で 1 つ) か、再設定の送り元が shared_sources なら、update_repeat を印にせず、本人の形の条件 3 (更新の数) も見ない。
//     窓の update は出口を共有する他人の更新の和で、本人の再設定でも上限を超えうる (誤報の向き)。他人の要求と取り違える数は、弱い X と同じく中継・共有では使わない (追記)。
//     no_link が他人のリンクで消えるのは見落とす向きなので、そのまま数える (ADR の「引き受けるコスト」)
//
// 決定 (ADR 0119):
//   - 再設定の送り元のまとまりが中継の出口 (relay:<事業者>) なら request_elsewhere を印にしない (data の flow に request_elsewhere と理由を残す)。
//     本人の形の条件 2 は満たさないまま (ownerShape は印でなく流れの数で決める)。shared_sources は対象にしない
//
// 決定 (ADR 0115):
//   - 本人の形 (owner_shape=yes) なら sensitive_after は弱い印。ただし、アカウントの変更 (email_change・password_change・link_change・account_update) が
//     再設定の送り元と別のまとまりから来ていれば強いまま (再設定の後、別の場所からアカウントを奪い切る形)
//   - 別のまとまりかは、収集の inactive_signal_after_group (利用者 × 種類 × まとまり) で見る。まとまりごとの数が種類の数に足りない
//     (古いストア・まとまりの読めない送り元・形の合わない key) ときは、利用の送り元がすべて再設定と同じまとまりのときだけ弱くする (安全側)
//   - owner_shape が no・unknown (flow を書いていない場合を含む) なら、今のまま強い
//
// 決定 (ADR 0134):
//   - flow.link_elsewhere_window を書いた設定だけ、再設定と同じまとまりにリンクが無いとき、[再設定の分 − 窓, 再設定の分] の中の、別のまとまりのリンクを探す。
//     そのリンクの前 (同じ分を含む) の同じ窓の中に、再設定かそのリンクと同じまとまりからの申し込みがあれば (申し込み → リンクの対)、no_link (強い) の代わりに link_elsewhere (弱い)
//   - 本人の送り元はリンクの前後で変わりうる (携帯の回線、メールのアプリとブラウザ)。対を条件にするのは、無関係な他人のリンク 1 つで no_link を下げないため
//   - 本人の形は no のまま (同じまとまりにリンクが無い)。X は下げない。ほかの印が 1 つでも重なれば high
//   - request_elsewhere は重ねない (弱い印 2 つで high に戻るため)
//   - 分の単位で数えるので、実際の幅は窓より最大 1 分ほど長い (5m なら 6 分ほど)
const (
	markNoLink           = "no_link"
	markLinkElsewhere    = "link_elsewhere"
	markUpdateRepeat     = "update_repeat"
	markRequestElsewhere = "request_elsewhere"
	markSensitiveAfter   = "sensitive_after"

	ownerShapeYes     = "yes"
	ownerShapeNo      = "no"
	ownerShapeUnknown = "unknown"
)

// flowHit は C の日の値の 1 つ (分, 送り元, 段, 数)。
type flowHit struct {
	t    time.Time
	ip   netip.Addr
	step string
	n    float64
}

// flowInput は評価の窓の C の材料。
type flowInput struct {
	hits  []flowHit
	known map[string]bool // C を読んだ日 (reset_flow_hours のある日)
}

// flowDates は窓の日と、その前の日 (窓が日をまたぐ再設定のため)。
func flowDates(dates []string) (from, to string) {
	from, to = dates[0], dates[len(dates)-1]
	if d, err := time.Parse(record.DateLayout, from); err == nil {
		from = d.AddDate(0, 0, -1).Format(record.DateLayout)
	}
	return from, to
}

// flowSteps は flow.sources の C の日の値を読む。flow を書いていなければ nil。
// 日の値はストアの値でもログ由来なので、形の合わない key は読まない (段は FlowSteps のどれか、送り元は netip、時刻は分)。
func (c UserInactiveAccess) flowSteps(ctx context.Context, q store.Query, dates []string) (*flowInput, error) {
	if !c.Config.Flow.Enabled() {
		return nil, nil
	}
	in := &flowInput{known: map[string]bool{}}
	from, to := flowDates(dates)
	for _, name := range []string{cwlogs.MetricResetFlowHours, cwlogs.MetricResetFlowSteps} {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: name, From: from, To: to})
		if err != nil {
			return nil, err
		}
		for _, m := range ms {
			if !c.Config.Flow.Covers(m.Source) {
				continue
			}
			if name == cwlogs.MetricResetFlowHours {
				if m.Value > 0 {
					in.known[m.Date] = true
				}
				continue
			}
			if h, ok := parseFlowKey(m.Key, m.Value); ok {
				in.hits = append(in.hits, h)
			}
		}
	}
	return in, nil
}

// parseFlowKey は reset_flow_steps の key (<段>|<送り元>|<分の UNIX 秒>) と値を読む。
func parseFlowKey(key string, v float64) (flowHit, bool) {
	ks := strings.Split(key, "|")
	if len(ks) != 3 || !validFlowStep(ks[0]) || !(v >= 1) || math.IsInf(v, 0) {
		return flowHit{}, false
	}
	ip, err := netip.ParseAddr(ks[1])
	if err != nil || ip.Zone() != "" {
		return flowHit{}, false
	}
	sec, err := strconv.ParseInt(ks[2], 10, 64)
	if err != nil || sec <= 0 || sec%60 != 0 {
		return flowHit{}, false
	}
	return flowHit{t: time.Unix(sec, 0).UTC(), ip: ip.Unmap(), step: ks[0], n: v}, true
}

func validFlowStep(s string) bool {
	for _, x := range config.FlowSteps {
		if s == x {
			return true
		}
	}
	return false
}

// flowGroup は送り元のまとまり (中継の出口は事業者、IPv4 は /24、IPv6 は /64)。読めない送り元は空。
func flowGroup(ip netip.Addr, ranges *ipranges.Table) string { return ranges.SourceGroup(ip) }

// flowResult は再設定 1 つの流れの形。
type flowResult struct {
	known                 bool
	shared                bool // まとまりが中継の出口か、再設定の送り元が shared_sources (他人の要求と混ざる)
	group                 string
	request, link, update float64
	requestBeforeLink     bool
	linkLag               float64 // 最後の link の分から再設定の分までの秒 (link が無ければ -1)
	linkElsewhere         float64 // 別のまとまりの、申し込みと対になるリンクの数 (ADR 0134。同じまとまりにリンクがあれば 0)
	linkElsewhereLag      float64 // その最後のリンクの分から再設定の分までの秒 (無ければ -1)
}

// linkElsewhere は、同じまとまりにリンクが無い再設定について、窓 w の中の別のまとまりの、申し込みと対になるリンクを数える (ADR 0134)。
// 対: リンクの分以前 (同じ分を含む) の窓の中に、再設定のまとまりかリンクのまとまりからの申し込みがある。w が 0 (書いていない) なら数えない。
func (in *flowInput) linkElsewhere(r *flowResult, at time.Time, w time.Duration, ranges *ipranges.Table) {
	r.linkElsewhere, r.linkElsewhereLag = 0, -1
	if !r.known || r.link > 0 || w <= 0 {
		return
	}
	at = at.UTC().Truncate(time.Minute)
	from := at.Add(-w)
	type groupedHit struct {
		h flowHit
		g string
	}
	var reqs, links []groupedHit
	for _, h := range in.hits {
		if h.t.Before(from) || h.t.After(at) {
			continue
		}
		switch h.step {
		case "request":
			reqs = append(reqs, groupedHit{h, flowGroup(h.ip, ranges)})
		case "link":
			if g := flowGroup(h.ip, ranges); g != "" && g != r.group {
				links = append(links, groupedHit{h, g})
			}
		}
	}
	var last time.Time
	for _, l := range links {
		paired := false
		for _, q := range reqs {
			if !q.h.t.After(l.h.t) && q.g != "" && (q.g == r.group || q.g == l.g) {
				paired = true
				break
			}
		}
		if !paired {
			continue
		}
		r.linkElsewhere += l.h.n
		if l.h.t.After(last) {
			last = l.h.t
		}
	}
	if !last.IsZero() {
		r.linkElsewhereLag = at.Sub(last).Seconds()
	}
}

// evalFlow は再設定 (分 at、送り元 ip) の前の、同じまとまりからの段の数を数える。
// 更新 (update) は window の中、申し込み (request) とリンク (link) は linkWindow の中を数える (ADR 0113。linkWindow は window 以上)。
func (in *flowInput) evalFlow(ip netip.Addr, at time.Time, window, linkWindow time.Duration, ranges *ipranges.Table) flowResult {
	at = at.UTC().Truncate(time.Minute)
	from, linkFrom := at.Add(-window), at.Add(-max(window, linkWindow))
	r := flowResult{linkLag: -1, group: flowGroup(ip, ranges)}
	r.shared = strings.HasPrefix(r.group, "relay:")
	r.known = r.group != "" && in.known[at.Format(record.DateLayout)] && in.known[linkFrom.Format(record.DateLayout)]
	if !r.known {
		return r
	}
	var lastLink, firstReq time.Time
	for _, h := range in.hits {
		if h.t.Before(linkFrom) || h.t.After(at) || flowGroup(h.ip, ranges) != r.group {
			continue
		}
		if h.step == "update" && h.t.Before(from) {
			continue
		}
		switch h.step {
		case "request":
			r.request += h.n
			if firstReq.IsZero() || h.t.Before(firstReq) {
				firstReq = h.t
			}
		case "link":
			r.link += h.n
			if h.t.After(lastLink) {
				lastLink = h.t
			}
		case "update":
			r.update += h.n
		}
	}
	if !lastLink.IsZero() {
		r.linkLag = at.Sub(lastLink).Seconds()
		r.requestBeforeLink = !firstReq.IsZero() && !firstReq.After(lastLink)
	}
	return r
}

// flowMarks は流れの形の印 (no_link・update_repeat は強い、request_elsewhere・link_elsewhere は弱い)。分からなければ印にしない。
func flowMarks(r flowResult, maxUpdates int) map[string]string {
	out := map[string]string{}
	if !r.known {
		return out
	}
	if r.link == 0 && r.linkElsewhere > 0 {
		out[markLinkElsewhere] = strengthWeak // 別のまとまりで申し込み → リンクの対がある (ADR 0134)
	} else if r.link == 0 {
		out[markNoLink] = strengthStrong
	} else if !r.requestBeforeLink {
		out[markRequestElsewhere] = strengthWeak
	}
	if r.update >= float64(maxUpdates) && !r.shared {
		out[markUpdateRepeat] = strengthStrong
	}
	return out
}

// unmarkedRelay は request_elsewhere を印にしない理由 (ADR 0119。data の flow.request_elsewhere_unmarked): 再設定の送り元のまとまりが中継の出口。
const unmarkedRelay = "relay"

// requestElsewhereUnmarked は、request_elsewhere の形 (リンクはあるが、その前に同じまとまりからの申し込みが無い) のとき、印にしない理由を返す (ADR 0119)。
// 再設定のまとまりが中継の出口 (relay:<事業者>) なら印にしない。メールのアプリから中継を使うブラウザに移れば送り元が変わるのは中継の作りそのもの。
// shared_sources の送り元 (中継でない共有の出口) は対象にしない。
func requestElsewhereUnmarked(r flowResult) string {
	if !r.known || r.link == 0 || r.requestBeforeLink {
		return ""
	}
	if strings.HasPrefix(r.group, "relay:") {
		return unmarkedRelay
	}
	return ""
}

// ownerShape は本人の形か (ADR 0107 の 3 節)。marks は印 (流れの印・inactive_state・sensitive_after・D・X を含む)。X と sensitive_after は見ない (ADR 0115)。
func ownerShape(r flowResult, maxUpdates int, marks map[string]string) string {
	if !r.known {
		return ownerShapeUnknown
	}
	if r.link == 0 || !r.requestBeforeLink || r.update >= float64(maxUpdates) && !r.shared {
		return ownerShapeNo
	}
	for name, st := range marks {
		if name != markX && name != markSensitiveAfter && st == strengthStrong {
			return ownerShapeNo
		}
	}
	return ownerShapeYes
}

// discountX は本人の形で X を 1 段下げる (強い → 弱い、弱い → 無し)。
func discountX(marks map[string]string) {
	switch marks[markX] {
	case strengthStrong:
		marks[markX] = strengthWeak
	case strengthWeak:
		delete(marks, markX)
	}
}

// afterResets は再設定の後の書き込みの日の値 (inactive_signal_after) を、日 → 利用者 → writes か種類 → 数で返す (ソースをまたいで足す)。
func (c UserInactiveAccess) afterResets(ctx context.Context, q store.Query, dates []string) (map[string]map[string]map[string]float64, error) {
	out := map[string]map[string]map[string]float64{}
	if c.Config.AfterReset.IsZero() {
		return out, nil
	}
	ms, err := q.Metrics(ctx, store.MetricFilter{Metric: cwlogs.MetricSignalAfter, From: dates[0], To: dates[len(dates)-1]})
	if err != nil {
		return nil, err
	}
	kinds := append([]string{"writes"}, c.Config.AfterReset.Kinds()...)
	for _, m := range ms {
		ks := strings.Split(m.Key, "|")
		if !c.Config.Covers(m.Source) || len(ks) != 2 || !slices.Contains(kinds, ks[1]) || !(m.Value >= 0) || math.IsInf(m.Value, 0) {
			continue
		}
		if out[m.Date] == nil {
			out[m.Date] = map[string]map[string]float64{}
		}
		if out[m.Date][ks[0]] == nil {
			out[m.Date][ks[0]] = map[string]float64{}
		}
		out[m.Date][ks[0]][ks[1]] += math.Floor(m.Value)
	}
	return out, nil
}

// afterResetData は data の after_reset (件数と種類だけ。値は出さない) と、通知の 1 行と、sensitive_after か。
func (c UserInactiveAccess) afterResetData(v map[string]float64) (map[string]any, string, bool) {
	kinds := map[string]float64{}
	var parts []string
	sensitive := false
	for _, k := range c.Config.AfterReset.Kinds() {
		kinds[k] = v[k]
		if v[k] > 0 {
			sensitive = true
			parts = append(parts, afterKindLabels[k]+" "+strconv.FormatFloat(v[k], 'f', 0, 64))
		}
	}
	line := "再設定の後の書き込み " + strconv.FormatFloat(v["writes"], 'f', 0, 64) + " 件"
	if sensitive {
		line += " (" + strings.Join(parts, "、") + ")"
	} else {
		line += " (他人に届く書き込み・アカウントの変更は 0)"
	}
	data := map[string]any{"window": c.Config.ResetWindow, "writes": v["writes"], "kinds": kinds, "approx": true}
	return data, line, sensitive
}

// afterKindLabels は after_reset の種類の、通知の言葉。
var afterKindLabels = map[string]string{"outbound": "他人に届く書き込み", "email_change": "メールの変更", "password_change": "パスワードの変更", "link_change": "連携の付け外し", "account_update": "アカウントの情報の更新", "payout_change": "お金の受け取り先の変更", "account_close": "退会"} // #nosec G101 -- 入口の種類の名前と表示の言葉で、秘密の値ではない

// afterGroups は再設定の後のアカウントの変更の、まとまりごとの日の値 (inactive_signal_after_group) を、日 → 利用者 → 種類 → まとまり → 数で返す (ADR 0115)。
func (c UserInactiveAccess) afterGroups(ctx context.Context, q store.Query, dates []string) (map[string]map[string]map[string]map[string]float64, error) {
	out := map[string]map[string]map[string]map[string]float64{}
	kinds := c.Config.AfterReset.AccountChangeKinds()
	if len(kinds) == 0 {
		return out, nil
	}
	ms, err := q.Metrics(ctx, store.MetricFilter{Metric: cwlogs.MetricSignalAfterGroup, From: dates[0], To: dates[len(dates)-1]})
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		if !c.Config.Covers(m.Source) {
			continue
		}
		user, kind, group, n, ok := parseAfterGroupKey(m.Key, m.Value, kinds)
		if !ok {
			continue
		}
		if out[m.Date] == nil {
			out[m.Date] = map[string]map[string]map[string]float64{}
		}
		if out[m.Date][user] == nil {
			out[m.Date][user] = map[string]map[string]float64{}
		}
		if out[m.Date][user][kind] == nil {
			out[m.Date][user][kind] = map[string]float64{}
		}
		out[m.Date][user][kind][group] += n
	}
	return out, nil
}

// parseAfterGroupKey は inactive_signal_after_group の key (<kind>:<id>|<種類>|<まとまり>) と値を読む。
// 日の値はストアの値でもログ由来なので、種類は kinds のどれか、まとまりは ipranges.SourceGroup の返す形、数は 1 以上の有限の値 (切り捨て) だけを受ける。
func parseAfterGroupKey(key string, v float64, kinds []string) (user, kind, group string, n float64, ok bool) {
	ks := strings.Split(key, "|")
	if len(ks) != 3 || ks[0] == "" || !slices.Contains(kinds, ks[1]) || !ipranges.ValidSourceGroup(ks[2]) || !(v >= 1) || math.IsInf(v, 0) {
		return "", "", "", 0, false
	}
	return ks[0], ks[1], ks[2], math.Floor(v), true
}

// changeElsewhere は、再設定の後のアカウントの変更が、再設定のまとまり resetGroup と別のまとまりから来たか (ADR 0115)。
// kinds は種類ごとの数 (afterResets)、groups はまとまりごとの数 (afterGroups)、useIPs は利用の送り元。
// まとまりごとの数が種類の数に足りなければ、利用の送り元のどれかが別のまとまりなら別とみなす (安全側)。
func changeElsewhere(accountKinds []string, kinds map[string]float64, groups map[string]map[string]float64, resetGroup string, useIPs []string, ranges *ipranges.Table) bool {
	if resetGroup == "" {
		return true
	}
	for _, k := range accountKinds {
		if kinds[k] <= 0 {
			continue
		}
		sum := 0.0
		for g, n := range groups[k] {
			if g != resetGroup {
				return true
			}
			sum += n
		}
		if sum < kinds[k] {
			for _, ip := range useIPs {
				addr, err := netip.ParseAddr(ip)
				if err != nil || flowGroup(addr.Unmap(), ranges) != resetGroup {
					return true
				}
			}
		}
	}
	return false
}
