package notify

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/report/schema"
)

// 決定: 通知 (provider: none と、LLM が使えなかったときの原文) では、finding の data を全部は出さず、チェックごとの主要キーだけを 1 行に出す。
// report.md は data の全キーを列挙するので 1 件が 10 行を超え、Slack では読めないため。全部見たい人向けに末尾へ report.md のパスを添える。
// 対応表に無いチェックは count と ips だけ。summary の文に既に入っている値は繰り返さない。
var keyFields = map[string][]string{
	"root_usage": {"count", "ips", "event_names", "last_time"},
	// 決定 (ADR 0072 の 5 節): commands は出さない (作業者が打った秘匿値が入りうる)。分類と件数だけ
	"ecs_exec":            {"cluster", "container", "command_kinds", "sessions", "count", "ips", "last_time"},
	"unknown_assume_role": {"caller", "count", "ips", "last_time"},
	"oidc_assume_role":    {"provider", "role_arn", "count", "ips", "run_ids", "last_time"},
	"new_principal":       {"kind", "count", "ips", "external_account"},
	"iam_changes":         {"principal", "target", "policy_arn", "count", "ips"},
	"login_bruteforce":    {"ip", "count", "date", "reason", "threshold"},
	"probe_paths":         {"ip", "count", "date", "reason", "top_paths_of_day"},
	"waf_block_trend":     {"rule", "ip", "count", "date", "reason"},
	"guardduty_findings":  {"type", "count", "region"},
	"access_analyzer":     {"resource", "is_public"},
	"credential_hygiene":  {"key", "last_used", "days_unused"},
	"ai_path_usage":       {"ip", "last_seen"},
	"access_denied":       {"apis", "ips", "allowlist_status"},
}

var defaultKeyFields = []string{"count", "ips"}

// timeKeys は主要キーのうち値が時刻 (RFC 3339) のもの。設定のゾーンに直して出す (時刻でない値はそのまま)。
var timeKeys = map[string]bool{"last_time": true, "last_used": true, "last_seen": true}

// maxListItems はリストの値を何個まで出すか (残りは「他 N」)。
const maxListItems = 3

// detail は finding の主要キー・初出と、末尾の id の表記 (`id: …`。blocks と同じ。aratam 設計書 3-5 章) の 1 行。何も無ければ空。
// 値のバッククォートは ' にする (末尾の id のコード表記を崩させない)。
func detail(f schema.Finding, z Zone) string {
	keys, ok := keyFields[f.Check]
	if !ok {
		keys = defaultKeyFields
	}
	var parts []string
	for _, k := range keys {
		v, ok := f.Data[k]
		if !ok || v == nil {
			continue
		}
		// 決定 (account_only.go): アカウントしか分からない主体の ARN (`...:root`) は「外部アカウント NNN (呼び出した主体は記録に無い)」と書く
		if x, isStr := v.(string); isStr {
			v = f.AccountOnlyText(x)
		}
		s, ok := valueText(v, f.Summary)
		if !ok {
			continue
		}
		switch {
		case k == "date":
			s += " (UTC)" // 日次集計の日は arata が UTC の日として決めた値。ゾーンを設定しても直さない
		case timeKeys[k]:
			s = z.Stamp(s)
		}
		parts = append(parts, k+" "+s)
	}
	if f.FirstSeen != "" {
		parts = append(parts, "初出 "+z.Stamp(f.FirstSeen))
	}
	var out []string
	if s := Escape(noTick(oneLine(strings.Join(parts, " · ")))); s != "" {
		out = append(out, s)
	}
	if tag := idTag(f.ID); tag != "" {
		out = append(out, tag)
	}
	return strings.Join(out, " · ")
}

// valueText は値を短い文字列にする。summary に既に入っている値なら false。
func valueText(v any, summary string) (string, bool) {
	switch x := v.(type) {
	case []any:
		var items []string
		for _, e := range x {
			items = append(items, fmt.Sprint(e))
		}
		all := len(items) > 0
		for _, it := range items {
			all = all && strings.Contains(summary, it)
		}
		if len(items) == 0 || all {
			return "", false
		}
		if len(items) > maxListItems {
			return fmt.Sprintf("%s 他 %d", strings.Join(items[:maxListItems], ", "), len(items)-maxListItems), true
		}
		return strings.Join(items, ", "), true
	case float64:
		s := fmt.Sprintf("%g", x)
		// 数値は「52 件」「3 回」の形で summary にあれば繰り返さない (日付などの数字と取り違えないよう単位付きで見る)
		for _, unit := range []string{" 件", " 回", "件", "回"} {
			if strings.Contains(summary, s+unit) {
				return "", false
			}
		}
		return s, true
	case string:
		if x == "" || strings.Contains(summary, x) {
			return "", false
		}
		return x, true
	default:
		return fmt.Sprint(x), true
	}
}

// findingLines は finding 1 件の 2 行 (重大度・概要・チェック名の行と、主要キー・id の行)。値は report.json のもの。
func findingLines(f schema.Finding, z Zone) string {
	return withDetail(fmt.Sprintf("• *[%s]* %s `%s`", Escape(f.Severity), Escape(oneLine(f.Summary)), Escape(f.Check)), detail(f, z))
}

// withDetail は finding の行の下に、字下げした 2 行目を足す (空なら足さない)。
func withDetail(line, detail string) string {
	if detail == "" {
		return line
	}
	return line + "\n    " + detail
}

// RunText は run の report.json から作る通知の本文 (件数が 0 の区分は出さない)。
func RunText(r *schema.Report, z Zone) string {
	lines := []string{"*" + Escape(fmt.Sprintf("arata %s (%s)", r.Profile, r.Name)) + "* " + Escape(z.Stamp(r.Window.From)+" 〜 "+z.Stamp(r.Window.To)), runCounts(r)}
	for _, s := range []struct {
		title string
		l     []schema.Finding
	}{
		{"新規", r.Findings.New}, {"変化", r.Findings.Changed}, {"再発", r.Findings.Recurred},
		{"解消", r.Findings.Resolved}, {"未対応", r.Findings.StillOpen}, {"本日報告済み", r.AlreadyReported}, {"情報", r.Info},
	} {
		if len(s.l) == 0 {
			continue
		}
		lines = append(lines, "", fmt.Sprintf("*%s (%d)*", s.title, len(s.l)))
		for _, f := range s.l {
			lines = append(lines, findingLines(f, z))
		}
	}
	lines = append(lines, runCoverageLines(r, z)...)
	return strings.Join(lines, "\n")
}

// runCounts は件数の行。
func runCounts(r *schema.Report) string {
	s := fmt.Sprintf("新規 %d / 変化 %d / 再発 %d / 解消 %d / 未対応 %d", r.Summary.New, r.Summary.Changed, r.Summary.Recurred, r.Summary.Resolved, r.Summary.StillOpen)
	if r.Summary.MaxSeverity != "" {
		s += " / 最大重大度 *" + Escape(r.Summary.MaxSeverity) + "*"
	}
	return s
}

// runCoverageLines は取れていなかったもの (取得に失敗したソース、解釈率の警告、スキップしたチェック)。問題が無ければ何も出さない。
func runCoverageLines(r *schema.Report, z Zone) []string {
	var out []string
	if len(r.Coverage.SourcesFailed) > 0 {
		out = append(out, "", "*取れなかったソース*")
		for _, f := range r.Coverage.SourcesFailed {
			l := fmt.Sprintf("• %s: `%s`", Escape(f.Source), Escape(f.Code))
			if f.Action != "" {
				l += " (不足: " + Escape(f.Action) + ")"
			}
			switch {
			case f.Partial:
				l += " 一部の項目だけ取れず"
			case f.EvaluatedUntil != "":
				l += fmt.Sprintf(" %s より前の値で評価、それから後は未評価", Escape(z.Stamp(f.EvaluatedUntil)))
			case f.CoveredFrom != "":
				l += fmt.Sprintf(" 取れた期間 %s 〜 %s", Escape(z.Stamp(f.CoveredFrom)), Escape(z.Stamp(f.CoveredUntil)))
			default:
				l += " 取れた期間なし"
			}
			out = append(out, l)
		}
	}
	var fmts []string
	for _, f := range r.Coverage.Formats {
		if f.Code != "" {
			rate := "行なし"
			if f.MatchRate != nil {
				rate = fmt.Sprintf("%.2f", *f.MatchRate)
			}
			fmts = append(fmts, fmt.Sprintf("• %s (%s): 解釈率 %s、閾値 %.2f `%s`", Escape(f.Source), Escape(f.Format), rate, f.Expected, Escape(f.Code)))
		}
		// 決定 (ADR 0097): stream_prefix の外の行は、下限を超えたとき (outside_code) だけ規則で 1 行を足す
		if f.OutsideCode != "" {
			fmts = append(fmts, fmt.Sprintf("• %s (%s): stream_prefix の外のストリームに形式に合う行 %d (集めていない) `%s`", Escape(f.Source), Escape(f.Format), f.OutsideMatched, Escape(f.OutsideCode)))
		}
	}
	if len(fmts) > 0 {
		out = append(out, "", "*形式の解釈率の警告*")
		out = append(out, fmts...)
	}
	// 決定 (ADR 0118 の 3 節): 設定のせいで何も見ないチェック (cause: idle) は「スキップしたチェック」に出さない
	// (今回取れなかったのではなく設定の状態で、hourly のたびに同じ行が出ると読み飛ばされる)。週次の報告にだけ 1 行で出す (idleLine)
	var ss []string
	for _, s := range r.Coverage.ChecksSkipped {
		if s.Cause == "idle" {
			continue
		}
		ss = append(ss, s.Check+" ("+s.Reason+")")
	}
	if len(ss) > 0 {
		sort.Strings(ss)
		out = append(out, "", "*スキップしたチェック*: "+Escape(strings.Join(ss, ", ")))
	}
	if l := idleLine(r); l != "" {
		out = append(out, "", l)
	}
	return out
}

// idleWeeklyWindow は idle の行を出す報告の窓の下限 (weekly のプロファイル。窓の 7 日に、ずれの余裕を見た値)。
const idleWeeklyWindow = 6 * 24 * time.Hour

// idleLine は、窓が idleWeeklyWindow 以上の報告に、設定のせいで何も見ないチェック (cause: idle) の名前を 1 行で出す (ADR 0118 の 3 節)。
// 規則で決め、LLM に任せない。窓が読めない報告と、idle が無い報告では "" (何も出さない)。理由はチェックごとに長いので出さず、doctor を案内する。
func idleLine(r *schema.Report) string {
	from, err1 := time.Parse(time.RFC3339, r.Window.From)
	to, err2 := time.Parse(time.RFC3339, r.Window.To)
	if err1 != nil || err2 != nil || to.Sub(from) < idleWeeklyWindow {
		return ""
	}
	var names []string
	for _, s := range r.Coverage.ChecksSkipped {
		if s.Cause == "idle" {
			names = append(names, s.Check)
		}
	}
	if len(names) == 0 {
		return ""
	}
	sort.Strings(names)
	return fmt.Sprintf("*設定上動いていないチェック* %d 個 (0 件は平常ではなく、何も見ていない。理由は `arata doctor`): %s", len(names), Escape(oneLine(strings.Join(names, ", "))))
}

var emptySection = regexp.MustCompile(`^## .* \(0\)$`)

// dropEmptySections は Markdown から件数 0 の節 (`## 見出し (0)` から次の `## ` の手前まで) を除く。
func dropEmptySections(md string) string {
	var out []string
	skip := false
	for _, l := range strings.Split(md, "\n") {
		if strings.HasPrefix(l, "## ") {
			skip = emptySection.MatchString(l)
		}
		if !skip {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
