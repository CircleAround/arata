package checks

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// WAFCollateral は、WAF が止めてはいけない要求を止めた・CAPTCHA や Challenge を出して解けなかったのを、時ごとに数えて報告する (ADR 0142)。
// 材料は cwlogs の waf_collateral_* と waf_label_action_hour (collect: hourly の wafv2 のソースだけ)。Insights は流さない。
//
// 決定 (ADR 0142 の 1・2・4 節):
//   - 種類は endpoint (止めてはいけない入口)・label (止めてはいけない要求に付くラベル)・session (ログイン中らしい要求。推定)。
//     Key は `<種類>|<名前>|<日>` (label の名前はラベル、session は lines の名前)。同じ日の時は 1 つにまとめ、data の by_hour に時ごとの数を残す
//   - 時の数: BLOCK は止めた要求の数。CAPTCHA・Challenge は、入口と session では次の時の終わりまでに解けなかった送り元の数、label では出した数
//     (クエリ 1' に送り元の軸が無く、解いたかを結べない)。COUNT と ALLOW は数えない
//   - CAPTCHA・Challenge は、次の時を読み終えてから数える (waf_collateral_hours_read。23 時は同じ日の次の時が無いので待たない)。
//     待つ間は BLOCK だけで判定し、by_hour に challenge_pending を出す。後で解いた送り元は取り消さず、solved_later_ips に出す
//   - 重大度は設定に書いた値のまま (下げるのは session.signed_in の absent: lower だけ)。endpoints と labels は min_count、session の行は min_count (要求の数) か min_ips (送り元の数) のどちらかを超えたら
//   - 送り元の値そのものは data に出さない (件数だけ)。ログ由来の終了ルールの名前は形を確かめて写す (合わなければ OTHER)
//
// 決定 (ADR 0142 の追記。labels[].exclude_rules):
//   - そのルールが終了ルールの行は、そのラベルの数に入れない。材料は waf_label_rule_hour (終了ルールを軸に持つ時の値)。クエリの文は変えない。
//     waf_label_action_hour の数から、終了ルールの値の除く分を action ごとに引く (ラベルの数を超えては引かない。ログ由来の値を信用しない)。
//     終了ルールの値の無い日 (この版より前に読んだ日) は、除かずに数える
//   - ルール名は完全一致で、WebACL をまたいで名前だけで当てる。書かなければ今までどおり
//   - 除いた数は by_hour の excluded と、data の excluded (鳴らした時の和) に出す。除かなければ鳴っていた時 (除いた後の数で判定が変わった時) は
//     coverage の注記に出す (除きすぎに気づけるように)
//   - 評価する範囲の waf_lines (waf_rule_hour) に 1 度も出ていない名前は coverage の注記に出す。重大度は付けない (めったに当たらないルールもある)。
//     その範囲の waf_lines を 1 時も読み終えていなければ (waf_rule_hours_read が無い) 言わない
//
// 決定 (ADR 0157。session の数え方):
//   - exclude_paths のパスへの要求は数えない。除いた数は by_hour の excluded・excluded_ips と data の excluded に出す
//   - 別のパスで解いた送り元は、解けなかったに数えない。数は solved_elsewhere_ips と報告の文に出す。同じ送り元の別の人が解いたのかもしれない
//     (携帯の回線などは 1 つの IP を多くの人が分け合う)
//   - どちらも、数えていれば線を超えていた時は、鳴らさなくても coverage の注記に出す (黙って消さない)
//
// session.signed_in (ADR 0158。止めた送り元にログイン中の人がいたか) の決定は waf_collateral_signed.go。
//
// 決定 (実装): wafv2 のソースが 2 つ以上あるときは、ソースごとに次の時を読み終えたかを見て、数を足す (送り元の数も足す。異なりの数ではない)。
type WAFCollateral struct {
	Config config.WAFCollateral
	// Sources は時の単位で読む wafv2 のソースの ID (config.Config.HourlyWAFSources。Registry.SetHourlyWAFSources)。
	Sources []string
}

const wafCollateralName = "waf_collateral"

func (WAFCollateral) Name() string         { return wafCollateralName }
func (WAFCollateral) Cadence() Cadence     { return Hourly }
func (WAFCollateral) Mode() Mode           { return ModeEvent }
func (WAFCollateral) Needs() []record.Kind { return []record.Kind{record.KindWAFAction} }

// Disabled は、判定する物が無いとき (既定) に理由を返す (ADR 0014)。
func (c WAFCollateral) Disabled() string {
	if !c.Config.Enabled() {
		return "checks." + wafCollateralName + ".endpoints, labels and session are empty (nothing to judge; see `arata help ai playbook " + wafCollateralName + "`)"
	}
	return ""
}

// collHour は鳴らした時 1 つの数 (送り元の値は持たない)。
type collHour struct {
	// Count は判定に使った数 (BLOCK の要求の数 + 解けなかった送り元の数。label では出した数)。
	Count          float64            `json:"count"`
	Blocked        float64            `json:"blocked,omitempty"`     // BLOCK の要求の数
	BlockedIPs     float64            `json:"blocked_ips,omitempty"` // BLOCK の送り元の数
	Issued         float64            `json:"issued,omitempty"`      // CAPTCHA・Challenge を出した要求の数
	IssuedIPs      float64            `json:"issued_ips,omitempty"`  // 出した送り元の数
	SolvedIPs      float64            `json:"solved_ips,omitempty"`  // 出した送り元のうち、次の時の終わりまでに解いた数
	UnsolvedIPs    float64            `json:"unsolved_ips,omitempty"`
	SolvedLaterIPs float64            `json:"solved_later_ips,omitempty"`     // 解けなかったに数えた送り元のうち、その日の後で解いた数 (取り消さない)
	Elsewhere      float64            `json:"solved_elsewhere_ips,omitempty"` // session: 同じ送り元の誰かが別のパスで解いたので、解けなかったに数えない送り元の数
	Excluded       float64            `json:"excluded,omitempty"`             // label: exclude_rules、session: exclude_paths で除いた要求の数 (Count には入っていない)
	ExcludedIPs    float64            `json:"excluded_ips,omitempty"`         // session: 除いた送り元の数 (CAPTCHA・Challenge は、そのうち解けなかった送り元だけ)
	IPs            float64            `json:"ips,omitempty"`                  // session: 止めた送り元と解けなかった送り元の異なりの数 (min_ips に比べる)
	Actions        map[string]float64 `json:"actions,omitempty"`              // action ごとの要求の数
	Rules          []string           `json:"rules,omitempty"`                // 終了ルール
	Pending        bool               `json:"challenge_pending,omitempty"`    // 次の時を読み終えていないので、CAPTCHA・Challenge を数えていない
	LowerBound     bool               `json:"lower_bound,omitempty"`          // 行数の上限で切れた時 (数は下限)
	// SignedIn・NoUser・UnknownIPs は、IPs のうち、その日か前の日にログイン中の人がいた・いなかった・分からない送り元の数 (session.signed_in。ADR 0158)。
	SignedIn float64 `json:"signed_in_ips,omitempty"`
	// SignedInToday は SignedIn のうち、前の日にはいたと分からず、その日だけにいた送り元の数。
	SignedInToday float64 `json:"signed_in_today_only_ips,omitempty"`
	NoUser        float64 `json:"no_user_ips,omitempty"`
	UnknownIPs    float64 `json:"unknown_ips,omitempty"`
	// BelowLine は、いなかった送り元を除くと線を超えない時 (この時だけで absent: lower なら、重大度を 1 段下げる)。
	BelowLine bool `json:"below_line_without_no_user,omitempty"`
	hourPart
	// masked・maskedIPs は、除かなければ Count・IPs に足された数の上限 (session は除いた分と別のパスで解いた分。注記の判定だけに使う)。
	masked, maskedIPs float64
}

// maxCollCount はストアの値の上限 (信用しない。足しても JSON に書ける範囲に収める)。
const maxCollCount = 1e15

// collateralRuleShape は data に写す終了ルールの形 (cwlogs の key の形と同じ)。
var collateralRuleShape = regexp.MustCompile(`^[0-9A-Za-z_-]{1,128}(?:/[0-9A-Za-z_-]{1,128})?$`)

// collActions は数える action (ログの action は大文字)。
var collActions = []string{"BLOCK", "CAPTCHA", "CHALLENGE"}

// collSlot は (ソース, 日, 時)。
type collSlot struct{ src, date, hour string }

// collPart は時の値 1 つ (action, 終了ルールごと)。
type collPart struct {
	action, rule                      string
	n, ips, unsolved, later, hasUnsol float64
	elsewhere, excl, exclIPs          float64 // session だけ
}

// collInput は判定の材料。
type collInput struct {
	read  map[collSlot]float64               // 読み終えた時 → 切れた分
	parts map[string]map[collSlot][]collPart // <種類>|<名前> → (ソース, 日, 時) → 値
	hips  map[string]map[collSlot][2]float64 // session の行 → (ソース, 日, 時) → [止めた送り元, 合わせた送り元]
	// lines・blocks は途中の印。ラベルは waf_lines、入口と session は waf_blocks の部品から数える
	lines, blocks wafHours
}

func collValue(v float64) (float64, bool) {
	if math.IsNaN(v) || v < 0 || math.IsInf(v, 1) {
		return 0, false
	}
	return min(v, maxCollCount), true
}

func (c WAFCollateral) load(ctx context.Context, q store.Query, from, to string) (*collInput, error) {
	in := &collInput{read: map[collSlot]float64{}, parts: map[string]map[collSlot][]collPart{}, hips: map[string]map[collSlot][2]float64{}}
	get := func(metric string, fn func(m record.Metric)) error {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: metric, From: from, To: to, Sources: c.Sources})
		if err != nil {
			return err
		}
		for _, m := range ms {
			if v, ok := collValue(m.Value); ok && slices.Contains(c.Sources, m.Source) && m.Date >= from && m.Date <= to {
				m.Value = v
				fn(m)
			}
		}
		return nil
	}
	if err := get(cwlogs.MetricWAFCollateralHoursRead, func(m record.Metric) {
		if validHour(m.Key) {
			in.read[collSlot{m.Source, m.Date, m.Key}] = m.Value
		}
	}); err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, e := range c.Config.Endpoints {
		names["endpoint|"+e.Name] = true
	}
	for _, l := range c.Config.Session.Lines {
		names["session|"+l.Name] = true
	}
	// <名前>|<action>|<ルール>|<時> の値
	type field struct {
		metric string
		set    func(p *collPart, v float64)
	}
	for _, kind := range []struct {
		kind   string
		fields []field
	}{
		{"endpoint", []field{{cwlogs.MetricWAFCollateralEndpoint, func(p *collPart, v float64) { p.n += v }},
			{cwlogs.MetricWAFCollateralEndpointIPs, func(p *collPart, v float64) { p.ips += v }},
			{cwlogs.MetricWAFCollateralEndpointUnsolved, func(p *collPart, v float64) { p.unsolved += v; p.hasUnsol = 1 }},
			{cwlogs.MetricWAFCollateralEndpointSolvedLater, func(p *collPart, v float64) { p.later += v }}}},
		{"session", []field{{cwlogs.MetricWAFCollateralSession, func(p *collPart, v float64) { p.n += v }},
			{cwlogs.MetricWAFCollateralSessionIPs, func(p *collPart, v float64) { p.ips += v }},
			{cwlogs.MetricWAFCollateralSessionUnsolved, func(p *collPart, v float64) { p.unsolved += v; p.hasUnsol = 1 }},
			{cwlogs.MetricWAFCollateralSessionSolvedLater, func(p *collPart, v float64) { p.later += v }},
			{cwlogs.MetricWAFCollateralSessionElsewhere, func(p *collPart, v float64) { p.elsewhere += v }},
			{cwlogs.MetricWAFCollateralSessionExcluded, func(p *collPart, v float64) { p.excl += v }},
			{cwlogs.MetricWAFCollateralSessionExcludedIPs, func(p *collPart, v float64) { p.exclIPs += v }}}},
	} {
		for _, f := range kind.fields {
			if err := get(f.metric, func(m record.Metric) {
				p := strings.Split(m.Key, "|")
				if len(p) != 4 || !names[kind.kind+"|"+p[0]] || !slices.Contains(collActions, p[1]) || !validHour(p[3]) {
					return
				}
				in.add(kind.kind+"|"+p[0], collSlot{m.Source, m.Date, p[3]}, p[1], p[2], func(x *collPart) { f.set(x, m.Value) })
			}); err != nil {
				return nil, err
			}
		}
	}
	labels := map[string]bool{}
	for _, l := range c.Config.Labels {
		labels[l.Label] = true
	}
	excludes := map[string]config.WAFCollateralLabel{}
	for _, l := range c.Config.Labels {
		if len(l.ExcludeRules) > 0 {
			excludes[l.Label] = l
		}
	}
	if len(excludes) > 0 {
		if err := get(cwlogs.MetricWAFLabelRuleHour, func(m record.Metric) {
			// <WebACL>|<ラベル>|<action>|<終了ルール>|<時>
			p := strings.Split(m.Key, "|")
			if len(p) != 5 || !slices.Contains(collActions, p[2]) || !validHour(p[4]) {
				return
			}
			if l, ok := excludes[p[1]]; ok && l.Excludes(p[3]) {
				in.add(labelExcluded+p[1], collSlot{m.Source, m.Date, p[4]}, p[2], p[3], func(x *collPart) { x.n += m.Value })
			}
		}); err != nil {
			return nil, err
		}
	}
	if err := get(cwlogs.MetricWAFLabelActionHour, func(m record.Metric) {
		// <WebACL>|<ラベル>|<action>|<時>。ラベルの名前に | は無い (設定の形)
		p := strings.Split(m.Key, "|")
		if len(p) != 4 || !labels[p[1]] || !slices.Contains(collActions, p[2]) || !validHour(p[3]) {
			return
		}
		in.add("label|"+p[1], collSlot{m.Source, m.Date, p[3]}, p[2], "", func(x *collPart) { x.n += m.Value })
	}); err != nil {
		return nil, err
	}
	for i, metric := range []string{cwlogs.MetricWAFCollateralSessionBlockIPs, cwlogs.MetricWAFCollateralSessionHourIPs} {
		if err := get(metric, func(m record.Metric) {
			p := strings.Split(m.Key, "|")
			if len(p) != 2 || !names["session|"+p[0]] || !validHour(p[1]) {
				return
			}
			k := "session|" + p[0]
			if in.hips[k] == nil {
				in.hips[k] = map[collSlot][2]float64{}
			}
			at := collSlot{m.Source, m.Date, p[1]}
			v := in.hips[k][at]
			v[i] += m.Value
			in.hips[k][at] = v
		}); err != nil {
			return nil, err
		}
	}
	return in, nil
}

// labelExcluded は、ラベルの数から除く分 (exclude_rules の終了ルールの行) を置く対象の頭。
const labelExcluded = "label-excluded|"

func (in *collInput) add(target string, at collSlot, action, rule string, fn func(*collPart)) {
	if in.parts[target] == nil {
		in.parts[target] = map[collSlot][]collPart{}
	}
	if rule != "" && !collateralRuleShape.MatchString(rule) {
		rule = "OTHER"
	}
	l := in.parts[target][at]
	for i := range l {
		if l[i].action == action && l[i].rule == rule {
			fn(&l[i])
			return
		}
	}
	p := collPart{action: action, rule: rule}
	fn(&p)
	in.parts[target][at] = append(l, p)
}

// ready は、ソース src の日 d の時 h の CAPTCHA・Challenge を数えてよいか (次の時を読み終えた。23 時は、その時を読み終えた)。
func (in *collInput) ready(src, d, h string) bool {
	n, err := strconv.Atoi(h)
	if err != nil {
		return false
	}
	if n == 23 {
		_, ok := in.read[collSlot{src, d, h}]
		return ok
	}
	_, ok := in.read[collSlot{src, d, fmt.Sprintf("%02d", n+1)}]
	return ok
}

// hour は対象 target の日 d の時 h の数 (ソースを足す)。label は出した数で数える。
func (c WAFCollateral) hour(in *collInput, target, d, h string) (out collHour, found bool) {
	label := strings.HasPrefix(target, "label|")
	rules := map[string]bool{}
	for _, src := range c.Sources {
		at := collSlot{src, d, h}
		if cut, ok := in.read[at]; ok && cut > 0 {
			out.LowerBound = true
		}
		ready := in.ready(src, d, h)
		// 除く分 (label の exclude_rules。action ごと)
		var excl map[string]float64
		if label {
			for _, p := range in.parts[labelExcluded+strings.TrimPrefix(target, "label|")][at] {
				if excl == nil {
					excl = map[string]float64{}
				}
				excl[p.action] += p.n
			}
		}
		for _, p := range in.parts[target][at] {
			if p.excl > 0 {
				found = true
				out.Excluded += p.excl
				out.ExcludedIPs += p.exclIPs
				out.maskedIPs += p.exclIPs
				if p.action == "BLOCK" {
					out.masked += p.excl
				} else {
					out.masked += p.exclIPs
				}
			}
			if p.n == 0 && p.ips == 0 {
				continue
			}
			if e := min(excl[p.action], p.n); e > 0 {
				// ラベルの部品は action ごとに 1 つ (終了ルールを持たない)。ラベルの数を超えては引かない
				p.n -= e
				excl[p.action] -= e
				out.Excluded += e
				out.masked += e
			}
			found = true
			if label && p.n == 0 {
				continue // 全部を除いた
			}
			if out.Actions == nil {
				out.Actions = map[string]float64{}
			}
			out.Actions[p.action] += p.n
			if p.rule != "" {
				rules[p.rule] = true
			}
			if p.action == "BLOCK" {
				out.Blocked += p.n
				out.BlockedIPs += p.ips
				out.Count += p.n
				continue
			}
			out.Issued += p.n
			out.IssuedIPs += p.ips
			if label {
				out.Count += p.n
				continue
			}
			if !ready {
				out.Pending = true
				continue
			}
			elsewhere := min(p.elsewhere, p.ips)
			out.Elsewhere += elsewhere
			out.masked += elsewhere
			out.maskedIPs += elsewhere
			unsol := min(p.unsolved, p.ips)
			out.UnsolvedIPs += unsol
			out.SolvedIPs += p.ips - unsol
			out.SolvedLaterIPs += min(p.later, unsol)
			out.Count += unsol
		}
		if v, ok := in.hips[target][at]; ok {
			if ready {
				out.IPs += v[1]
			} else {
				out.IPs += v[0]
			}
		}
	}
	for r := range rules {
		out.Rules = append(out.Rules, r)
	}
	sort.Strings(out.Rules)
	parts := in.blocks
	if label {
		parts = in.lines
	}
	out.hourPart = parts.of(d, h, c.Sources)
	return out, found
}

func (c WAFCollateral) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	obs, _, err := c.EvaluateWithNotes(ctx, q, w, al)
	return obs, err
}

// EvaluateWithNotes は Evaluate と同じ観測に、coverage.notes の注記 (labels の exclude_rules で除かなければ鳴っていた時と、
// 評価する範囲の waf_lines に 1 度も出ていない exclude_rules の名前。ADR 0142 の追記) を添えて返す (Noter)。
func (c WAFCollateral) EvaluateWithNotes(ctx context.Context, q store.Query, w collect.Window, _ *allowlist.List) ([]Observation, []string, error) {
	// hourly はいつも前の日も評価する (ADR 0147)。注記は窓の日だけ (own)
	dates, own := hourlyDates(w), ownDates(w)
	if len(own) == 0 || !c.Config.Enabled() || len(c.Sources) == 0 {
		return nil, nil, nil
	}
	in, err := c.load(ctx, q, dates[0], dates[len(dates)-1])
	if err != nil {
		return nil, nil, err
	}
	if in.lines, err = loadWAFHours(ctx, q, cwlogs.MinutesWAFLines, dates[0], dates[len(dates)-1]); err != nil {
		return nil, nil, err
	}
	if in.blocks, err = loadWAFHours(ctx, q, cwlogs.MinutesWAFBlocks, dates[0], dates[len(dates)-1]); err != nil {
		return nil, nil, err
	}
	ownDays := sortedMapKeys(own)
	notes, err := c.unseenExcludeRules(ctx, q, ownDays[0], ownDays[len(ownDays)-1])
	if err != nil {
		return nil, nil, err
	}
	signed, err := c.loadSigned(ctx, q, dates[0], dates[len(dates)-1])
	if err != nil {
		return nil, nil, err
	}
	type target struct {
		kind, name, sev string
		hit             func(collHour) bool
		data            map[string]any
	}
	minCount := func(b collHour) bool { return b.Count >= float64(c.Config.MinCount) && b.Count > 0 }
	var targets []target
	for _, e := range c.Config.Endpoints {
		targets = append(targets, target{"endpoint", e.Name, e.Severity, minCount,
			map[string]any{"methods": e.Endpoint().MethodList(), "path": e.Path, "min_count": c.Config.MinCount}})
	}
	for _, l := range c.Config.Labels {
		// 出した数で数える (解いたかを結べない。確かめ済みのクローラーは CAPTCHA を解かない)
		data := map[string]any{"label": l.Label, "counted": "issued", "min_count": c.Config.MinCount}
		if len(l.ExcludeRules) > 0 {
			data["exclude_rules"] = l.ExcludeRules
		}
		targets = append(targets, target{"label", l.Label, l.Severity, minCount, data})
	}
	s := c.Config.Session
	for _, l := range s.Lines {
		l := l
		data := map[string]any{"estimated": true, "match": s.Match}
		if len(s.ExcludePaths) > 0 {
			data["exclude_paths"] = s.ExcludePaths
		}
		if len(s.Countries) > 0 {
			data["countries"] = s.Countries
		}
		if len(l.Rules) > 0 {
			data["rules"] = l.Rules
		}
		if l.MinCount > 0 {
			data["min_count"] = l.MinCount
		}
		if l.MinIPs > 0 {
			data["min_ips"] = l.MinIPs
		}
		if signed != nil {
			data["signed_in"] = map[string]any{"sources": s.SignedIn.Sources, "lookback_days": s.SignedIn.LookbackDays, "absent": s.SignedIn.Absent}
		}
		targets = append(targets, target{"session", l.Name, l.Severity, func(b collHour) bool {
			return l.MinCount > 0 && b.Count >= float64(l.MinCount) && b.Count > 0 || l.MinIPs > 0 && b.IPs >= float64(l.MinIPs) && b.IPs > 0
		}, data})
	}
	var obs []Observation
	for _, t := range targets {
		for _, d := range dates {
			over := map[string]collHour{}
			var masked, elsewhere []string // 除かなければ・別のパスで解いたのを認めなければ、鳴っていた時
			var maskedN, elsewhereN float64
			low := signed != nil && t.kind == "session" // 鳴らした時が全部、下げてよい時か
			var unread []string
			for _, h := range hoursOfDay {
				b, ok := c.hour(in, t.kind+"|"+t.name, d, h)
				if !ok {
					continue
				}
				if t.hit(b) {
					if signed != nil && t.kind == "session" {
						var rest collHour
						b, rest = signed.apply(in, c.Sources, t.name, d, h, b)
						b.BelowLine = !t.hit(rest)
						low = low && b.BelowLine
						if b.UnknownIPs > 0 && !b.Partial && !signed.complete(d, h) {
							unread = append(unread, h)
						}
					}
					over[h] = b
					continue
				}
				before := b
				before.Count += b.masked
				before.IPs += b.maskedIPs
				if b.masked+b.maskedIPs == 0 || !t.hit(before) {
					continue
				}
				if b.Excluded > 0 {
					masked = append(masked, h)
					maskedN += b.Excluded
				}
				if b.Elsewhere > 0 {
					elsewhere = append(elsewhere, h)
					elsewhereN += b.Elsewhere
				}
			}
			if len(over) > 0 {
				sev := t.sev
				if low && s.SignedIn.Lowers() {
					sev = lowered(sev)
				}
				o := c.observe(t.kind, t.name, sev, d, over, t.data)
				if signed != nil && t.kind == "session" {
					o.Summary += signedText(over, low, s.SignedIn.Lowers())
				}
				obs = append(obs, o)
			}
			if len(unread) > 0 && own[d] {
				notes = append(notes, unreadNote(t.name, d, unread))
			}
			if len(masked) > 0 && own[d] && t.kind == "session" {
				notes = append(notes, fmt.Sprintf("%s: session の行 %s の %s の時 %s は、exclude_paths で除いた要求 (計 %.0f) を数えていれば鳴っていた (画面まで除いていないかを確かめる)",
					wafCollateralName, t.name, d, strings.Join(masked, "・"), maskedN))
			}
			if len(elsewhere) > 0 && own[d] {
				notes = append(notes, fmt.Sprintf("%s: session の行 %s の %s の時 %s は、CAPTCHA や Challenge を解けなかった送り元 (時ごとの計 %.0f) を、同じ送り元の誰かが別のパスで解いたので数えなかった (数えていれば鳴っていた。1 つの回線を多くの人で分け合うと、解いたのは別の人のことがある)",
					wafCollateralName, t.name, d, strings.Join(elsewhere, "・"), elsewhereN))
			}
			if len(masked) > 0 && own[d] && t.kind == "label" {
				notes = append(notes, fmt.Sprintf("%s: ラベル %s の %s の時 %s は、exclude_rules で除いた数 (計 %.0f) を除かなければ鳴っていた (除きすぎていないかを確かめる)",
					wafCollateralName, t.name, d, strings.Join(masked, "・"), maskedN))
			}
		}
	}
	return obs, notes, nil
}

// unseenExcludeRules は、labels の exclude_rules の名前のうち、評価する範囲 [from, to] の waf_lines の終了ルール (waf_rule_hour) に
// 1 度も出ていないものの注記。その範囲の waf_lines を 1 時も読み終えていなければ言わない (出ていないと言えない)。
func (c WAFCollateral) unseenExcludeRules(ctx context.Context, q store.Query, from, to string) ([]string, error) {
	var names []string
	for _, l := range c.Config.Labels {
		for _, r := range l.ExcludeRules {
			if !slices.Contains(names, r) {
				names = append(names, r)
			}
		}
	}
	if len(names) == 0 {
		return nil, nil
	}
	read := func(metric string) ([]record.Metric, error) {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: metric, From: from, To: to, Sources: c.Sources})
		if err != nil {
			return nil, err
		}
		var out []record.Metric
		for _, m := range ms {
			if slices.Contains(c.Sources, m.Source) && m.Date >= from && m.Date <= to {
				out = append(out, m)
			}
		}
		return out, nil
	}
	hours, err := read(cwlogs.MetricWAFRuleHoursRead)
	if err != nil || len(hours) == 0 {
		return nil, err
	}
	rules, err := read(cwlogs.MetricWAFRuleHour)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, m := range rules {
		// <WebACL>|<終了ルール>|<action>|<時>
		if p := strings.Split(m.Key, "|"); len(p) == 4 && m.Value > 0 {
			seen[p[1]] = true
		}
	}
	var unseen []string
	for _, n := range names {
		if !seen[n] {
			unseen = append(unseen, n)
		}
	}
	if len(unseen) == 0 {
		return nil, nil
	}
	sort.Strings(unseen)
	return []string{fmt.Sprintf("%s: labels の exclude_rules の %s は、評価した範囲 (%s〜%s) の WAF のログの終了ルールに 1 度も出ていない (名前の誤りか、めったに当たらないルール。名前は arata doctor で WebACL の設定と突き合わせられる)",
		wafCollateralName, strings.Join(unseen, ", "), from, to)}, nil
}

// collKinds は種類の言い方 (報告の文)。
var collKinds = map[string]string{"endpoint": "止めてはいけない入口", "label": "止めてはいけない要求のラベル", "session": "ログイン中らしい要求 (推定)"}

func (c WAFCollateral) observe(kind, name, sev, date string, over map[string]collHour, extra map[string]any) Observation {
	hours := make([]string, 0, len(over))
	var total float64
	for h, b := range over {
		hours = append(hours, h)
		total += b.Count
	}
	sort.Strings(hours)
	data := map[string]any{"kind": kind, "name": name, "date": date, "hours": hours, "by_hour": over}
	var excluded, elsewhere float64
	for _, b := range over {
		excluded += b.Excluded
		elsewhere += b.Elsewhere
	}
	if excluded > 0 {
		data["excluded"] = excluded // 鳴らした時に除いた数の和 (時ごとは by_hour の excluded)
	}
	for k, v := range extra {
		data[k] = v
	}
	s := Severity(sev)
	var also string
	if elsewhere > 0 {
		also = fmt.Sprintf("。ほかに送り元 %.0f は、同じ送り元の誰かが別のパスで解いたので数えていない", elsewhere)
	}
	return Observation{Check: wafCollateralName, Key: kind + "|" + name + "|" + date, Severity: s,
		Summary:     fmt.Sprintf("WAF が%sを止めた・解けない CAPTCHA や Challenge を出した: %s の %s (時 %s、計 %.0f)", collKinds[kind], date, name, strings.Join(hours, "・"), total) + also + partialText(over),
		Fingerprint: fingerprint(s, nil), Data: data, grow: growCollateral}
}
