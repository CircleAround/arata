package notify

import (
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/CircleAround/arata/internal/report/schema"
)

// WAF の改善提案の通知を短くする (ADR 0128)。
//
// 決定 (ADR 0128):
//   - 候補が多い run では通知が長くなって読まれず、書き起こしも長さの上限に当たる。Slack には上位 topProposals 件だけを今の形で載せ、
//     残りの提案は種類ごとの件数の 1 行、観察は分け方ごとの件数の 1 行にする。全部は waf-proposals.md に載せる。
//   - 上位は規則で決める (LLM に任せない)。種類の順 → 巻き込まれた規模の数字の大きい順 → report.json の順。
//   - 提案の id (p1..) は、並べ替えた後の通し番号。splitProposals が並べ替えた順で返すので、LLM の入力・書き起こしの検査・Slack・
//     waf-proposals.md が同じ番号を使う (上位 3 件は必ず p1〜p3)。

// topProposals は Slack に今の形で載せ、LLM が書き起こす提案の件数。
// 決定 (ADR 0128): 定数にし、設定の項目にしない (増やすと通知が長くなり、書き起こしが長さの上限に近づく。暗黙の既定も増やさない)。
const topProposals = 3

// tallySeparator は 1 行にまとめた件数の区切り。
const tallySeparator = " ・ "

// otherLabel は、知らない種類・理由をまとめる名前。
// 決定 (ADR 0128): 知らない値は report.json (ログ由来の値を含み得る) の文字列をそのまま出さず、1 つにまとめる (行の長さが種類の数で決まる)。
const otherLabel = "その他"

// proposalTiers は提案の種類の順 (小さいほど先)。同じ段の種類は、規模の数字で混ぜて並べる。対応表に無い種類は最後 (unknownTier)。
//
// 決定 (ADR 0128): 本物の利用者が止められている物 (false_positive・challenge_on_app_path) を先にし、次に、止められるおそれのある物
// (rate_limit_tight)、守りの穴 (probe_allowed・rate_limit_missing・rate_limit_loose)、片付け (unused_rule) の順。
var proposalTiers = map[string]int{
	"false_positive":        0,
	"challenge_on_app_path": 0,
	"rate_limit_tight":      1,
	"probe_allowed":         2,
	"rate_limit_missing":    3,
	"rate_limit_loose":      4,
	"unused_rule":           5,
}

const unknownTier = 6

// proposalKindOrder は、同じ段・同じ数字のときの種類の順と、件数の行で同数のときの順。
var proposalKindOrder = []string{"false_positive", "challenge_on_app_path", "rate_limit_tight", "probe_allowed", "rate_limit_missing", "rate_limit_loose", "unused_rule"}

// proposalScaleKeys は、同じ種類の中の順に使う「巻き込まれた規模」の evidence のキー (前にあるキーを持つ物が先)。
//
// 決定 (ADR 0128):
//   - false_positive・challenge_on_app_path: 日ごとの異なる IP の最大 (何人が止められたかに一番近い)。無ければ件数 (count / issued)。
//     IP の数を持つ物は、件数しか持たない物より先 (件数は 1 つの IP の繰り返しでも増える)。
//   - rate_limit_*: 観測の最大 (1 IP の 5 分あたり)。probe_allowed: 件数。unused_rule: 一致していない日数。
var proposalScaleKeys = map[string][]string{
	"false_positive":        {"distinct_ips_max_per_day", "count"},
	"challenge_on_app_path": {"distinct_ips_max_per_day", "issued"},
	"rate_limit_tight":      {"max_per_5min"},
	"probe_allowed":         {"count"},
	"rate_limit_missing":    {"max_per_5min"},
	"rate_limit_loose":      {"max_per_5min"},
	"unused_rule":           {"days_without_match"},
}

// noScale は、規模の数字が無い (キーが無い・型が違う・数として比べられない) ときの段。
const noScale = math.MaxInt

// proposalScale は規模の数字。level は使ったキーの位置 (小さいほど先。無ければ noScale)、v はその値。
// 数は report.json から読んだ float64 だけを見る。NaN・無限大は比べられないので、無い物として扱う。
func proposalScale(p schema.Proposal) (level int, v float64) {
	for i, k := range proposalScaleKeys[p.Kind] {
		if x, ok := p.Evidence[k].(float64); ok && !math.IsNaN(x) && !math.IsInf(x, 0) {
			return i, x
		}
	}
	return noScale, 0
}

func proposalTier(kind string) int {
	if t, ok := proposalTiers[kind]; ok {
		return t
	}
	return unknownTier
}

func kindOrder(kind string) int {
	for i, k := range proposalKindOrder {
		if k == kind {
			return i
		}
	}
	return len(proposalKindOrder)
}

// rankProposals は提案を優先の順に並べた新しい並びを返す (引数は並べ替えない)。
// 順: 種類の段 → 規模の数字のキーの位置 → 数字の大きい順 → 種類の順 → report.json の順 (安定な並べ替え)。
func rankProposals(props []schema.Proposal) []schema.Proposal {
	type ranked struct {
		p     schema.Proposal
		tier  int
		level int
		v     float64
		kind  int
	}
	rs := make([]ranked, len(props))
	for i, p := range props {
		level, v := proposalScale(p)
		rs[i] = ranked{p: p, tier: proposalTier(p.Kind), level: level, v: v, kind: kindOrder(p.Kind)}
	}
	sort.SliceStable(rs, func(a, b int) bool {
		x, y := rs[a], rs[b]
		switch {
		case x.tier != y.tier:
			return x.tier < y.tier
		case x.level != y.level:
			return x.level < y.level
		case x.v != y.v:
			return x.v > y.v
		}
		return x.kind < y.kind
	})
	out := make([]schema.Proposal, len(rs))
	for i, r := range rs {
		out[i] = r.p
	}
	return out
}

// splitTop は並べ替えた提案を、今の形で載せる上位 (topProposals 件まで) と残りに分ける。
func splitTop(props []schema.Proposal) (top, rest []schema.Proposal) {
	n := min(len(props), topProposals)
	return props[:n], props[n:]
}

// tally は名前ごとの件数。
type tally struct {
	label string
	n     int
}

// tallyText は件数を 1 行にする (件数の多い順。同数は ts の順。0 件は出さない)。「その他」は件数によらず最後。
func tallyText(ts []tally, other int) string {
	sort.SliceStable(ts, func(a, b int) bool { return ts[a].n > ts[b].n })
	var parts []string
	for _, t := range ts {
		if t.n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", t.label, t.n))
		}
	}
	if other > 0 {
		parts = append(parts, fmt.Sprintf("%s %d", otherLabel, other))
	}
	return strings.Join(parts, tallySeparator)
}

// restLine は、上位に入らなかった提案の 1 行 (「ほか 16 件: レート制限が無い 9 ・ …」)。無ければ空。
// 名前は種類の日本語の名前 (決まった文字列)。件数の合計は rest の件数と一致する。
func restLine(rest []schema.Proposal) string {
	if len(rest) == 0 {
		return ""
	}
	counts := map[string]int{}
	other := 0
	for _, p := range rest {
		if _, ok := proposalTiers[p.Kind]; ok {
			counts[p.Kind]++
		} else {
			other++
		}
	}
	ts := make([]tally, 0, len(proposalKindOrder))
	for _, k := range proposalKindOrder {
		ts = append(ts, tally{kindLabel(k), counts[k]})
	}
	return fmt.Sprintf("ほか %d 件: %s", len(rest), tallyText(ts, other))
}

// 観察の分け方の名前 (about で数える物)。
const (
	countRuleLabel = "COUNT のルール"
	labelRuleLabel = "目印のルール"
)

// observationReasonOrder は、提案しなかった理由の順 (件数が同じときの順)。
var observationReasonOrder = []string{"below_threshold", "undetermined", "excluded_by_config", "excluded_by_rule", "position_limit"}

// observationLine は観察の 1 行 (「観察 49 件: 閾値未満 30 ・ COUNT のルール 12 ・ …」)。無ければ空。
//
// 決定 (ADR 0128): 1 件の観察は 1 つの分け方にだけ数える (合計が見出しの「観察 N 件」と必ず一致する)。
//   - COUNT のルールの状況 (count_rule_status)・目印のルール (label_rule)・Challenge / CAPTCHA の状況 (challenge_impact) は about で数える
//     (理由はどれも informational で、分ける手がかりにならない)。
//   - それ以外は、提案しなかった理由 (閾値未満・判断できない・除外設定に一致・決まった除外に一致・数え漏れの可能性) で数える。
//   - どれにも当たらない物は「その他」。
func observationLine(obs, status []schema.Proposal) string {
	n := len(obs) + len(status)
	if n == 0 {
		return ""
	}
	counts := map[string]int{}
	other := 0
	for _, p := range append(append([]schema.Proposal{}, obs...), status...) {
		switch {
		case p.About == aboutCountRule, p.About == aboutLabelRule, p.About == aboutChallengeImpact:
			counts[p.About]++
		case observationReasonLabels[p.Reason] != "":
			counts[p.Reason]++
		default:
			other++
		}
	}
	var ts []tally
	for _, r := range observationReasonOrder {
		ts = append(ts, tally{observationReasonLabels[r], counts[r]})
	}
	ts = append(ts, tally{countRuleLabel, counts[aboutCountRule]}, tally{labelRuleLabel, counts[aboutLabelRule]},
		tally{kindLabel(aboutChallengeImpact), counts[aboutChallengeImpact]})
	return fmt.Sprintf("観察 %d 件: %s", n, tallyText(ts, other))
}
