package schema

import (
	"fmt"
	"sort"
	"strings"
)

// Markdown は人向けの report.md を返す。新規 / 変化 / 解消 / 未対応 / 報告済み / 情報 / カバレッジ の順。
func (r *Report) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# arata %s レポート (%s)\n\n", r.Profile, r.Name)
	if r.DryRun {
		// 決定 (ADR 0049): 冒頭に書く。report.md は人がそのまま読み、aratam の原文送信の本文にもなるので、定時の報告と取り違えさせない
		b.WriteString("- **試しの実行 (--dry-run)**: ストアに何も書いていません。ここに出た指摘は報告済みになっておらず、次の定時の実行でも出ます。新規の指摘の id は定時の実行で変わります\n")
	}
	fmt.Fprintf(&b, "- 期間: %s 〜 %s\n", r.Window.From, r.Window.To)
	if r.MinSeverity != "" {
		// 決定 (ADR 0082): 下限より下の数だけを出す (中身は記録していない)
		fmt.Fprintf(&b, "- 重大度の下限: %s 以上だけを見ています。下限より下は記録せず、次の下限なしの run (daily) で報告します", inline(r.MinSeverity))
		if r.Summary.Deferred > 0 {
			fmt.Fprintf(&b, " (この回は %d 件)", r.Summary.Deferred)
		}
		b.WriteString("\n")
	}
	if len(r.TrialChecks) > 0 {
		// 決定 (ADR 0168): 名前と数だけを出す。Key は出さない (deferred_items と同じ)
		names := make([]string, len(r.TrialChecks))
		for i, n := range r.TrialChecks {
			names[i] = "`" + inline(n) + "`"
		}
		fmt.Fprintf(&b, "- 試しの検査: %s は判定だけをして、記録も通知もしていません (この回は %d 件)\n", strings.Join(names, "・"), r.Summary.Trial)
	}
	fmt.Fprintf(&b, "- 新規 %d / 変化 %d / 再発 %d / 解消 %d / 未対応 %d", r.Summary.New, r.Summary.Changed, r.Summary.Recurred, r.Summary.Resolved, r.Summary.StillOpen)
	if r.Summary.MaxSeverity != "" {
		fmt.Fprintf(&b, " / 最大重大度 **%s**", r.Summary.MaxSeverity)
	}
	b.WriteString("\n")
	if len(r.Summary.CollectErrors) > 0 {
		fmt.Fprintf(&b, "- **収集エラー %d 件** (カバレッジ参照)\n", len(r.Summary.CollectErrors))
	}
	b.WriteString("\n")
	section(&b, "新規", r.Findings.New, "新規の指摘はありません。")
	section(&b, "変化", r.Findings.Changed, "変化した指摘はありません。")
	section(&b, "再発", r.Findings.Recurred, "再発した指摘はありません。")
	section(&b, "解消", r.Findings.Resolved, "解消した指摘はありません。")
	section(&b, "未対応", r.Findings.StillOpen, "未対応の指摘はありません。")
	if len(r.AlreadyReported) > 0 {
		section(&b, "本日報告済み", r.AlreadyReported, "")
	}
	if len(r.Info) > 0 {
		section(&b, "情報", r.Info, "")
	}
	proposals(&b, r.Proposals)
	silencedMarkdown(&b, r.Silenced)
	b.WriteString("## カバレッジ\n\n")
	for _, n := range r.Coverage.Notes {
		fmt.Fprintf(&b, "- **注意**: %s\n", inline(n))
	}
	fmt.Fprintf(&b, "- 取得できたソース: %s\n", orNone(r.Coverage.SourcesOK))
	if len(r.Coverage.SourcesFailed) == 0 {
		b.WriteString("- 取得に失敗したソース: なし\n")
	} else {
		b.WriteString("- 取得に失敗したソース:\n")
		for _, e := range r.Summary.CollectErrors {
			fmt.Fprintf(&b, "  - %s: `%s` %s\n", e.Source, e.Code, e.Message)
			if e.Partial {
				b.WriteString("    - 一部の項目だけ取れなかった (取れた項目で評価し、取れなかった項目は前回の状態を維持)\n")
				continue
			}
			if e.EvaluatedUntil != "" {
				fmt.Fprintf(&b, "    - %s より前の値で評価した (それから後の値はこの報告に入っていない)\n", e.EvaluatedUntil)
				continue
			}
			if e.CoveredFrom != "" {
				fmt.Fprintf(&b, "    - 取得できた期間: %s 〜 %s (それより古い側は未取得)\n", e.CoveredFrom, e.CoveredUntil)
			} else {
				b.WriteString("    - 取得できた期間: なし\n")
			}
		}
	}
	if len(r.Coverage.Formats) > 0 {
		b.WriteString("- 形式の解釈率:\n")
		for _, f := range r.Coverage.Formats {
			rate := "行なし"
			if f.MatchRate != nil {
				rate = fmt.Sprintf("%.2f (%d/%d)", *f.MatchRate, f.Matched, f.Total)
			}
			fmt.Fprintf(&b, "  - %s (%s): %s、閾値 %.2f", f.Source, f.Format, rate, f.Expected)
			if f.RecentAverage != nil {
				fmt.Fprintf(&b, "、直近平均 %.2f", *f.RecentAverage)
			}
			if f.Code != "" {
				fmt.Fprintf(&b, " `%s`", f.Code)
			}
			if len(f.Truncated) > 0 {
				fmt.Fprintf(&b, "、行の上限に当たった集計 (件数は少なめ): %s", strings.Join(f.Truncated, ", "))
			}
			if len(f.Yields) > 0 {
				fmt.Fprintf(&b, "、記録: %s", strings.Join(f.Yields, ", "))
			}
			b.WriteString("\n")
			if f.OutsideMatched > 0 {
				fmt.Fprintf(&b, "    - stream_prefix の外のストリームに形式に合う行: %d (集めていない)", f.OutsideMatched)
				if f.OutsideCode != "" {
					fmt.Fprintf(&b, " `%s`", f.OutsideCode)
				}
				b.WriteString("\n")
			}
			for _, q := range f.Queries {
				if q.TruncatedMinutes > 0 {
					fmt.Fprintf(&b, "    - %s\n", q.TruncatedSummary())
				}
			}
			if f.WAFLabels != nil {
				fmt.Fprintf(&b, "    - %s\n", f.WAFLabels.Summary())
			}
			if q := f.Requests; q != nil && q.CompleteRate != nil {
				fmt.Fprintf(&b, "    - リクエスト単位: まとめられた割合 %.2f (%d/%d)、閾値 %.2f、ステータスあり %d、request_id の使い回し %d、タグの無い最初の行 %d\n",
					*q.CompleteRate, q.Complete, q.Total, q.Expected, q.WithStatus, q.Reused, q.StartsUntagged)
				if q.Users != nil {
					fmt.Fprintf(&b, "    - %s\n", q.Users.Summary(q.Starts))
				}
				if q.Users != nil && q.Users.WithState != nil {
					fmt.Fprintf(&b, "    - %s\n", q.Users.StatesSummary())
				}
				if q.Auth != nil {
					fmt.Fprintf(&b, "    - %s\n", q.Auth.Summary())
				}
				if q.Signups != nil {
					fmt.Fprintf(&b, "    - %s\n", q.Signups.Summary())
				}
				if q.Traps != nil {
					fmt.Fprintf(&b, "    - %s\n", q.Traps.Summary())
				}
				if q.Suspensions != nil {
					fmt.Fprintf(&b, "    - %s\n", q.Suspensions.Summary())
				}
			}
		}
	}
	fmt.Fprintf(&b, "- 実行したチェック: %s\n", orNone(r.Coverage.ChecksRun))
	if len(r.Coverage.ChecksSkipped) == 0 {
		b.WriteString("- スキップしたチェック: なし\n")
	} else {
		b.WriteString("- スキップしたチェック:\n")
		for _, s := range r.Coverage.ChecksSkipped {
			fmt.Fprintf(&b, "  - %s: %s\n", s.Check, s.Reason)
		}
	}
	// 判定できないソース (ADR 0135)。チェックは走ったが、このソースは見ていない
	if len(r.Coverage.SourcesUnjudged) > 0 {
		b.WriteString("- 判定できないソース (設定のせいで、このソースは見ていない):\n")
		for _, u := range r.Coverage.SourcesUnjudged {
			fmt.Fprintf(&b, "  - %s: %s: %s\n", u.Check, u.Source, u.Reason)
		}
	}
	// 欠けた部品・判定できなかった部品 (ADR 0162)。その時間は、ほかのチェックの 0 件が無事を意味しない
	if len(r.Coverage.HoursSuspect) > 0 {
		b.WriteString("- ログが欠けた可能性のある時間 (UTC。読んだ数が平常より大きく少ない。その時間は見えていない可能性がある):\n")
		for _, h := range r.Coverage.HoursSuspect {
			fmt.Fprintf(&b, "  - %s: %s から %d 分 (平常の %.0f%%。%s)\n", h.Source, h.Hour, h.Minutes, h.Ratio*100, h.Basis)
		}
	}
	if len(r.Coverage.HoursUnjudged) > 0 {
		b.WriteString("- 欠けたかを判定できなかった時間 (UTC):\n")
		for _, h := range r.Coverage.HoursUnjudged {
			fmt.Fprintf(&b, "  - %s: %s から %d 分 (%s)\n", h.Source, h.Hour, h.Minutes, h.Reason)
		}
	}
	r.Watchlist.markdown(&b)
	if len(r.Coverage.TruncatedDays) > 0 {
		b.WriteString("- 行の上限に当たった日 (UTC。そのクエリから作る値は下限):\n")
		for _, d := range r.Coverage.TruncatedDays {
			fmt.Fprintf(&b, "  - %s: %s %s (%d 分ぶん)\n", d.Source, d.Query, d.Date, d.Minutes)
		}
	}
	// 材料の数 (ADR 0118 の 2 節)。指摘が 0 でも、材料が 0 なら何も見ていない
	if len(r.Coverage.Inputs) > 0 {
		b.WriteString("- 材料の数 (窓の日の和。収集した日の数。続けて 0 の日):\n")
		for _, in := range r.Coverage.Inputs {
			fmt.Fprintf(&b, "  - %s: %s %.0f (%d 日。続けて 0 が %d 日)\n", in.Check, in.Metric, in.Count, in.CollectedDays, in.ZeroDays)
		}
	}
	return b.String()
}

// TruncatedSummary は、行の上限に当たったクエリの、人が読む 1 行。
func (q QueryCoverage) TruncatedSummary() string {
	s := fmt.Sprintf("行の上限に当たったクエリ %s: 読んだ %d 分のうち %d 分 (%d 時間に分布)", q.Query, q.RangeMinutes, q.TruncatedMinutes, q.TruncatedHours)
	if q.RecordsMatched != nil && q.RecordsKept != nil {
		s += fmt.Sprintf("、当たった行 %.0f のうち数えた行 %.0f", *q.RecordsMatched, *q.RecordsKept)
	}
	return s
}

// proposals は WAF の修正提案の候補 (waf_review) の節。候補が無い run (waf_review が走らない run) では出さない。
func proposals(b *strings.Builder, l []Proposal) {
	if len(l) == 0 {
		return
	}
	var props, obs []Proposal
	for _, p := range l {
		if p.Kind == "observation" {
			obs = append(obs, p)
		} else {
			props = append(props, p)
		}
	}
	fmt.Fprintf(b, "## WAF の修正提案の候補 (%d)\n\n", len(props))
	b.WriteString("arata が決まった規則で作った候補。適用するかは人が判断する (段階: count_first = まず COUNT で様子を見る、review = 見直す)。\n\n")
	if len(props) == 0 {
		b.WriteString("提案はありません。\n\n")
	}
	for _, p := range props {
		fmt.Fprintf(b, "- **[%s / %s]** %s\n", p.Kind, p.Stage, inline(p.Summary))
		evidence(b, p.Evidence)
	}
	if len(props) > 0 {
		b.WriteString("\n")
	}
	if len(obs) > 0 {
		fmt.Fprintf(b, "### 観察 (提案なし。COUNT のルールの状況を含む) (%d)\n\n", len(obs))
		for _, p := range obs {
			fmt.Fprintf(b, "- **[%s / %s]** %s\n", p.About, p.Reason, inline(p.Summary))
			evidence(b, p.Evidence)
		}
		b.WriteString("\n")
	}
}

func evidence(b *strings.Builder, ev map[string]any) {
	keys := make([]string, 0, len(ev))
	for k := range ev {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, inline(fmt.Sprintf("%s=%v", k, ev[k])))
	}
	if len(parts) > 0 {
		fmt.Fprintf(b, "  - 根拠: %s\n", strings.Join(parts, ", "))
	}
}

func section(b *strings.Builder, title string, l []Finding, empty string) {
	fmt.Fprintf(b, "## %s (%d)\n\n", title, len(l))
	if len(l) == 0 {
		b.WriteString(empty + "\n\n")
		return
	}
	for _, f := range l {
		fmt.Fprintf(b, "- **[%s]** %s `%s`\n", f.Severity, inline(f.Summary), f.Check)
		keys := make([]string, 0, len(f.Data))
		for k := range f.Data {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if v, ok := f.Data[k].(string); ok && k != "date" {
				fmt.Fprintf(b, "  - %s: %s\n", k, inline(f.AccountOnlyText(v)))
				continue
			}
			if k == "date" {
				// 決定: 日次集計の日は UTC (設計書 3 章)。日本の顧客が JST の日と取り違えないよう明示する
				fmt.Fprintf(b, "  - %s: %s (UTC)\n", k, inline(fmt.Sprint(f.Data[k])))
				continue
			}
			if f.Check == "ecs_exec" && k == "commands" {
				// 決定 (ADR 0072 の 5 節): ECS Exec で始めたコマンドは利用者が打った文字列。1 つずつコードの囲みに入れ、Markdown として解釈させない
				// 同じ run の中では []string、report.json から読んだものは []any
				var l []any
				switch v := f.Data[k].(type) {
				case []any:
					l = v
				case []string:
					for _, x := range v {
						l = append(l, x)
					}
				}
				if l != nil {
					parts := make([]string, 0, len(l))
					for _, x := range l {
						parts = append(parts, codeSpan(fmt.Sprint(x)))
					}
					fmt.Fprintf(b, "  - %s: %s\n", k, strings.Join(parts, ", "))
					continue
				}
			}
			fmt.Fprintf(b, "  - %s: %s\n", k, inline(dataText(f.Data[k])))
		}
		fmt.Fprintf(b, "  - id: %s (初出 %s)\n", f.ID, f.FirstSeen)
	}
	b.WriteString("\n")
}

// dataText は data の値の表記。入れ子の対応表 (log_hygiene の fields: 項目名 → 行数 など) は、Go の map の書式 (`map[a:1 b:2]`) ではなく
// 「名前 値」を名前順に `, ` で並べる (空なら「なし」)。それ以外は今までどおり。
func dataText(v any) string {
	m, ok := v.(map[string]any)
	if !ok {
		return fmt.Sprint(v)
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+" "+fmt.Sprint(m[k]))
	}
	return orNone(parts)
}

// inline はログ由来の値の改行を空白にする (値の改行で偽の見出しや行を作らせない。ADR 0037)。
func inline(s string) string {
	return strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ").Replace(s)
}

func orNone(l []string) string {
	if len(l) == 0 {
		return "なし"
	}
	return strings.Join(l, ", ")
}
