package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/CircleAround/arata/internal/report/schema"
)

// WAF の改善提案の通知を短くする (ADR 0128): 上位 topProposals 件だけを今の形で載せ、残りと観察は 1 行ずつにする。
// 値はどれも架空。テストは偽の Summarizer だけを使い、実 LLM には繋がない。

func prop(kind, summary string, ev map[string]any) schema.Proposal {
	return schema.Proposal{Kind: kind, Stage: "count_first", WebACL: "prod-waf", Rule: "rule-" + summary, Summary: summary, Evidence: ev}
}

func summaries(ps []schema.Proposal) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.Summary
	}
	return out
}

// 種類の順: 本物の利用者が止められている物 (false_positive・challenge_on_app_path) → rate_limit_tight → probe_allowed →
// rate_limit_missing → rate_limit_loose → unused_rule → 知らない種類。
func TestRankProposalsByKind(t *testing.T) {
	in := []schema.Proposal{
		prop("brand_new_kind", "unknown", map[string]any{"count": 1e9}),
		prop("unused_rule", "unused", map[string]any{"days_without_match": 30.0}),
		prop("rate_limit_loose", "loose", map[string]any{"max_per_5min": 9.0}),
		prop("rate_limit_missing", "missing", map[string]any{"max_per_5min": 400.0}),
		prop("probe_allowed", "probe", map[string]any{"count": 14.0}),
		prop("rate_limit_tight", "tight", map[string]any{"max_per_5min": 90.0}),
		prop("challenge_on_app_path", "challenge", map[string]any{"distinct_ips_max_per_day": 5.0}),
		prop("false_positive", "fp", map[string]any{"distinct_ips_max_per_day": 5.0}),
	}
	before := summaries(in)
	got := summaries(rankProposals(in))
	want := []string{"fp", "challenge", "tight", "probe", "missing", "loose", "unused", "unknown"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
	if !reflect.DeepEqual(summaries(in), before) {
		t.Fatal("the input must not be reordered in place")
	}
}

// 同じ種類の中は、巻き込まれた規模の数字の大きい順。数字が無い・型が違う物は後ろ。同じなら report.json の順。
func TestRankProposalsByScale(t *testing.T) {
	in := []schema.Proposal{
		prop("probe_allowed", "no-number", map[string]any{}),
		prop("probe_allowed", "small", map[string]any{"count": 3.0}),
		prop("probe_allowed", "wrong-type", map[string]any{"count": "999"}),
		prop("probe_allowed", "big", map[string]any{"count": 70.0}),
		prop("probe_allowed", "tie-a", map[string]any{"count": 10.0}),
		prop("probe_allowed", "tie-b", map[string]any{"count": 10.0}),
		prop("probe_allowed", "nil-evidence", nil),
	}
	want := []string{"big", "tie-a", "tie-b", "small", "no-number", "wrong-type", "nil-evidence"}
	if got := summaries(rankProposals(in)); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
	for kind, key := range map[string]string{"rate_limit_tight": "max_per_5min", "rate_limit_missing": "max_per_5min", "rate_limit_loose": "max_per_5min", "unused_rule": "days_without_match"} {
		in := []schema.Proposal{prop(kind, "small", map[string]any{key: 1.0}), prop(kind, "big", map[string]any{key: 2.0})}
		if got := summaries(rankProposals(in)); got[0] != "big" {
			t.Errorf("%s must be ordered by %s: %v", kind, key, got)
		}
	}
}

// false_positive と challenge_on_app_path は 1 つの段として、日ごとの異なる IP の最大 (distinct_ips_max_per_day) の大きい順に混ぜる。
// それが無い物は後ろで、件数 (count / issued) の大きい順。同じなら false_positive (BLOCK で止まっている) が先。
func TestRankProposalsStoppedUsersTier(t *testing.T) {
	in := []schema.Proposal{
		prop("challenge_on_app_path", "ch-issued-900", map[string]any{"issued": 900.0}),
		prop("false_positive", "fp-ips-10", map[string]any{"distinct_ips_max_per_day": 10.0, "count": 5000.0}),
		prop("challenge_on_app_path", "ch-ips-40", map[string]any{"distinct_ips_max_per_day": 40.0}),
		prop("false_positive", "fp-count-900", map[string]any{"count": 900.0}),
		prop("challenge_on_app_path", "ch-ips-10", map[string]any{"distinct_ips_max_per_day": 10.0}),
		prop("false_positive", "fp-count-950", map[string]any{"count": 950.0}),
		prop("rate_limit_tight", "tight", map[string]any{"max_per_5min": 1e6}),
	}
	want := []string{"ch-ips-40", "fp-ips-10", "ch-ips-10", "fp-count-950", "fp-count-900", "ch-issued-900", "tight"}
	if got := summaries(rankProposals(in)); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
}

// 残りの提案は 1 行: 種類の日本語の名前と件数。件数の多い順、同数は種類の順。知らない種類は「その他」にまとめる。
func TestRestLine(t *testing.T) {
	var rest []schema.Proposal
	add := func(kind string, n int) {
		for i := 0; i < n; i++ {
			rest = append(rest, prop(kind, kind, nil))
		}
	}
	add("unused_rule", 5)
	add("probe_allowed", 2)
	add("rate_limit_missing", 9)
	add("rate_limit_loose", 2)
	add("kind_x <!channel>", 1)
	add("kind_y", 1)
	want := "ほか 20 件: レート制限が無い 9 ・ 一致していないルール 5 ・ 探索パスが WAF を通過 2 ・ レート制限が緩い 2 ・ その他 2"
	if got := restLine(rest); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if got := restLine(nil); got != "" {
		t.Fatalf("no line without the rest: %q", got)
	}
}

// 観察は 1 行: COUNT のルール・目印のルール・Challenge / CAPTCHA の状況は about で、ほかは提案しなかった理由で数える。合計は観察の件数と一致する。
func TestObservationLine(t *testing.T) {
	var obs, status []schema.Proposal
	add := func(dst *[]schema.Proposal, about, reason string, n int) {
		for i := 0; i < n; i++ {
			*dst = append(*dst, schema.Proposal{Kind: kindObservation, About: about, Reason: reason, Summary: "s"})
		}
	}
	add(&obs, "false_positive", "below_threshold", 30)
	add(&obs, "rate_limit_missing", "undetermined", 7)
	add(&obs, "false_positive", "excluded_by_config", 1)
	add(&obs, "false_positive", "excluded_by_rule", 1)
	add(&obs, "false_positive", "position_limit", 1)
	add(&obs, aboutChallengeImpact, "informational", 2)
	add(&obs, "false_positive", "reason <!here>", 1)
	add(&obs, "false_positive", "", 1)
	add(&status, aboutCountRule, "informational", 12)
	add(&status, aboutLabelRule, "informational", 2)
	want := "観察 58 件: 閾値未満 30 ・ COUNT のルール 12 ・ 判断できない 7 ・ 目印のルール 2 ・ Challenge / CAPTCHA の状況 2 ・ 除外設定に一致 1 ・ 決まった除外に一致 1 ・ 数え漏れの可能性 1 ・ その他 2"
	if got := observationLine(obs, status); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if got := observationLine(nil, nil); got != "" {
		t.Fatalf("no line without observations: %q", got)
	}
}

// manyProposals は、優先の低い種類から並べた n 件の提案 (架空) と、固定値の observation。
func manyProposals(t *testing.T, n int) []schema.Proposal {
	t.Helper()
	_, obs, status := splitProposals(testProposals(t))
	kinds := []string{"unused_rule", "rate_limit_missing", "probe_allowed", "false_positive"}
	var ps []schema.Proposal
	for i := 0; i < n; i++ {
		kind := kinds[i%len(kinds)]
		p := schema.Proposal{Kind: kind, Stage: "count_first", WebACL: "prod-waf", Rule: fmt.Sprintf("rule-%d", i), Method: "POST", Path: fmt.Sprintf("/v%d/items", i),
			Summary: fmt.Sprintf("候補 %d (%s)", i, kind)}
		switch kind {
		case "unused_rule":
			p.Evidence = map[string]any{"days_without_match": 30 + i}
		case "rate_limit_missing":
			p.Evidence = map[string]any{"path_group": fmt.Sprintf("/v%d/*", i), "max_per_5min": 100 + i, "p99_per_5min": 20, "proposed_limit": 100}
		case "probe_allowed":
			p.Evidence = map[string]any{"count": 10 + i, "paths": []string{"/.env (1 件)"}, "days": 7}
		case "false_positive":
			p.Evidence = map[string]any{"count": 100 + i, "distinct_ips_max_per_day": 10 + i, "days": 7, "matching_days": 7}
		}
		ps = append(ps, p)
	}
	// report.json から読んだ形 (数は float64、並びは []any) にそろえる
	var out []schema.Proposal
	if err := json.Unmarshal(marshal(t, append(append(ps, obs...), status...)), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// summaryFor は、要約の呼び出しに返す契約どおりの応答 (text と blocks で契約が違う)。
func summaryFor(t *testing.T, format string) string {
	t.Helper()
	if format == FormatBlocks {
		return `{"summary": "要約の文。", "next": []}`
	}
	return fixture(t, "ok.json")
}

// writeupsFor は ids の全部を書き起こした、契約どおりの応答。
func writeupsFor(ids ...string) string {
	type w struct {
		ID      string `json:"id"`
		What    string `json:"what"`
		Why     string `json:"why"`
		How     string `json:"how"`
		Example string `json:"example"`
		Next    string `json:"next"`
	}
	var out struct {
		Proposals []w `json:"proposals"`
	}
	for _, id := range ids {
		out.Proposals = append(out.Proposals, w{ID: id, What: id + " の書き起こし", Why: "根拠の数字から", How: "COUNT で様子を見る", Example: id + " の設定例", Next: id + " の次の一手"})
	}
	b, err := json.Marshal(out)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// 通知の形 (text と blocks で同じ): 上位 3 件だけを今の形で載せ、残りの提案は 1 行、観察は 1 行、最後に全文の場所。
// LLM に渡すのは上位 3 件だけ (呼び出しは 1 回)。id は並べ替えた後の通し番号で、Slack・waf-proposals.md・書き起こしの対応が同じになる。
func TestShortProposals(t *testing.T) {
	const n = 10
	all := manyProposals(t, n)
	ranked, obs, status := splitProposals(all)
	if len(ranked) != n || ranked[0].Kind != "false_positive" || ranked[n-1].Kind != "unused_rule" {
		t.Fatalf("splitProposals must return the proposals in the ranked order: %v", summaries(ranked))
	}
	for _, format := range []string{FormatText, FormatBlocks} {
		t.Run(format, func(t *testing.T) {
			dir := inputDir(t, withProposals(t, goldenRun(t), all), "")
			l := &writeupLLM{summary: summaryFor(t, format), script: func(context.Context) (string, error) {
				return writeupsFor("p1", "p2", "p3", "p4"), nil // p4 は渡していない id
			}}
			s := &fakeSender{}
			res, logs := run(t, dir, s, func(o *Options) { o.Summarizer, o.LLMTimeout, o.Format = l, time.Second, format })
			if res.Exit != ExitOK || len(s.got) != 2 {
				t.Fatalf("%+v\n%s", res, logs)
			}
			// LLM: 1 回、上位 3 件だけ、id は p1〜p3
			if len(l.inputs) != 1 {
				t.Fatalf("want 1 writeup call, got %d", len(l.inputs))
			}
			var items []struct{ ID, Summary string }
			if err := json.Unmarshal(l.inputs[0], &items); err != nil || len(items) != topProposals {
				t.Fatalf("the LLM gets only the top %d: %s", topProposals, l.inputs[0])
			}
			for i, it := range items {
				if it.ID != proposalID(i) || it.Summary != ranked[i].Summary {
					t.Fatalf("item %d = %+v, want %s %q", i, it, proposalID(i), ranked[i].Summary)
				}
			}
			if cs := logCodes(t, logs); countOf(cs, CodeLLMProposalRejected) != 1 {
				t.Fatalf("p4 was not given, so it must be rejected: %v", cs)
			}

			slack := s.got[1].text
			if format == FormatBlocks {
				var sb strings.Builder
				enc := json.NewEncoder(&sb)
				enc.SetEscapeHTML(false)
				if err := enc.Encode(s.got[1].msg.Blocks); err != nil {
					t.Fatal(err)
				}
				slack = sb.String()
			}
			// 上位 3 件だけが今の形で載る
			for i, p := range ranked {
				marker := Escape(oneLine(p.Summary)) // text は概要、blocks は「→」に LLM の次の一手
				if format == FormatBlocks {
					marker = proposalID(i) + " の次の一手"
				}
				if got := strings.Contains(slack, marker); got != (i < topProposals) {
					t.Errorf("%s in Slack = %v", proposalID(i), got)
				}
			}
			if strings.Contains(slack, "p4 の") {
				t.Errorf("the writeup of p4 must not be used:\n%s", slack)
			}
			// 残りは 1 行、観察は 1 行。件数の合計は見出しの数と一致する
			wantRest := restLine(ranked[topProposals:])
			wantObs := observationLine(obs, status)
			if !strings.HasPrefix(wantRest, fmt.Sprintf("ほか %d 件: ", n-topProposals)) || !strings.HasPrefix(wantObs, fmt.Sprintf("観察 %d 件: ", len(obs)+len(status))) {
				t.Fatalf("%q %q", wantRest, wantObs)
			}
			for _, want := range []string{wantRest, wantObs, fmt.Sprintf("提案 %d 件", n), fmt.Sprintf("観察 %d 件", len(obs)+len(status))} {
				if !strings.Contains(slack, want) {
					t.Errorf("Slack must contain %q:\n%s", want, slack)
				}
			}
			// 今までの一覧 (観察の行、COUNT のルールごとの行、一致なし) は Slack に無い
			for _, no := range []string{"*観察*", "*COUNT のルール", "*Challenge / CAPTCHA*", "一致なし", "report.json"} {
				if strings.Contains(slack, no) {
					t.Errorf("Slack must not contain %q:\n%s", no, slack)
				}
			}
			for _, p := range append(append([]schema.Proposal{}, obs...), status...) {
				if strings.Contains(slack, Escape(oneLine(p.Summary))) {
					t.Errorf("an observation must not be listed in Slack: %s", p.Summary)
				}
			}
			// 最後に全文の場所 (waf-proposals.md)
			file := filepath.Join(dir, ProposalsMD)
			if !strings.Contains(slack, file) || strings.Contains(slack, ReportMD) {
				t.Errorf("Slack must point to %s:\n%s", ProposalsMD, slack)
			}

			// waf-proposals.md: 全部の提案を上の順で。上位 3 件は書き起こしつき、4 件目からは規則の行だけ。観察は全部
			b, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			md := string(b)
			pos := -1
			for i, p := range ranked {
				head := fmt.Sprintf("\n## %s. ", proposalID(i))
				at := strings.Index(md, head)
				if at <= pos {
					t.Fatalf("%s is missing or out of order in %s", proposalID(i), ProposalsMD)
				}
				pos = at
				sec := md[at+1:]
				if j := strings.Index(sec, "\n## "); j >= 0 {
					sec = sec[:j]
				}
				for _, want := range []string{"- 概要: " + oneLine(p.Summary), "- 根拠: ", "- 次の一手: "} {
					if !strings.Contains(sec, want) {
						t.Errorf("%s must have %q:\n%s", proposalID(i), want, sec)
					}
				}
				written := strings.Contains(sec, "- 何を: "+proposalID(i)+" の書き起こし") && strings.Contains(sec, proposalID(i)+" の設定例")
				if written != (i < topProposals) {
					t.Errorf("%s written up = %v:\n%s", proposalID(i), written, sec)
				}
			}
			for _, p := range append(append([]schema.Proposal{}, obs...), status...) {
				if !strings.Contains(md, oneLine(p.Summary)) {
					t.Errorf("%s must keep every observation: %s", ProposalsMD, p.Summary)
				}
			}
		})
	}
}

// 書き起こしに失敗したら、上位 3 件も規則の行 (今と同じ注記・同じ code)。形は変わらない。
func TestShortProposalsWriteupFailure(t *testing.T) {
	all := manyProposals(t, 6)
	ranked, _, _ := splitProposals(all)
	for _, format := range []string{FormatText, FormatBlocks} {
		t.Run(format, func(t *testing.T) {
			dir := inputDir(t, withProposals(t, goldenRun(t), all), "")
			l := &writeupLLM{summary: summaryFor(t, format), script: func(context.Context) (string, error) { return "", truncatedErr{} }}
			s := &fakeSender{}
			res, logs := run(t, dir, s, func(o *Options) { o.Summarizer, o.LLMTimeout, o.Format = l, time.Second, format })
			if res.Exit != ExitOK || len(l.inputs) != 2 {
				t.Fatalf("%+v calls %d", res, len(l.inputs))
			}
			if cs := logCodes(t, logs); countOf(cs, CodeLLMProposalsFailed) != 1 {
				t.Fatalf("%v", cs)
			}
			b, _ := json.Marshal(s.got[1].msg.Blocks)
			slack := s.got[1].text + string(b)
			if !strings.Contains(slack, ProposalsFallbackNotice) || !strings.Contains(slack, restLine(ranked[topProposals:])) || strings.Contains(slack, "p1 の") {
				t.Fatalf("%s", slack)
			}
			md, err := os.ReadFile(filepath.Join(dir, ProposalsMD))
			if err != nil || !strings.Contains(string(md), ProposalsFallbackNotice) || strings.Count(string(md), "- 次の一手: ") != 6 {
				t.Fatalf("%v\n%s", err, md)
			}
		})
	}
}

// 提案が上位の件数以下なら「ほか」の行は出さない。--dry-run では waf-proposals.md を書かない (text でも)。
func TestShortProposalsFewAndDryRun(t *testing.T) {
	all := manyProposals(t, topProposals)
	dir := inputDir(t, withProposals(t, goldenRun(t), all), "")
	s := &fakeSender{}
	res, _ := run(t, dir, s, func(o *Options) { o.DryRun = true })
	if res.Exit != ExitOK || strings.Contains(s.got[1].text, "ほか ") {
		t.Fatalf("%+v\n%s", res, s.got[1].text)
	}
	if _, err := os.Stat(filepath.Join(dir, ProposalsMD)); !os.IsNotExist(err) {
		t.Fatalf("--dry-run must not write %s: %v", ProposalsMD, err)
	}
	if !strings.Contains(s.got[1].text, filepath.Join(dir, ProposalsMD)) {
		t.Fatalf("--dry-run still shows the path:\n%s", s.got[1].text)
	}
}

// text でも、waf-proposals.md を書けなければ report.md を案内する (通知は続ける)。
func TestShortProposalsTextFileFailure(t *testing.T) {
	dir := inputDir(t, withProposals(t, goldenRun(t), manyProposals(t, 5)), "")
	if err := os.Mkdir(filepath.Join(dir, ProposalsMD), 0o700); err != nil { // 同じ名前のディレクトリがあると置き換えられない
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ProposalsMD, "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s := &fakeSender{}
	res, logs := run(t, dir, s)
	text := s.got[1].text
	if res.Exit != ExitOK || !strings.Contains(text, "全文: "+filepath.Join(dir, ReportMD)) || strings.Contains(text, ProposalsMD) {
		t.Fatalf("%+v\n%s", res, text)
	}
	if cs := logCodes(t, logs); countOf(cs, CodeProposalsFileFailed) != 1 {
		t.Fatalf("%v", cs)
	}
}

// tallySum は件数の行 (「ほか 16 件: 名前 9 ・ 名前 7」) の、見出しの数と、名前ごとの数の合計を返す。
func tallySum(t *testing.T, line string) (head, sum int) {
	t.Helper()
	before, after, ok := strings.Cut(line, " 件: ")
	if !ok {
		t.Fatalf("件数の行の形でない: %q", line)
	}
	if _, err := fmt.Sscanf(before[strings.LastIndexByte(before, ' ')+1:], "%d", &head); err != nil {
		t.Fatalf("見出しの数が読めない: %q", line)
	}
	for _, part := range strings.Split(after, tallySeparator) {
		n := 0
		if _, err := fmt.Sscanf(part[strings.LastIndexByte(part, ' ')+1:], "%d", &n); err != nil || n <= 0 {
			t.Fatalf("件数が読めない・0 以下: %q in %q", part, line)
		}
		sum += n
	}
	return head, sum
}

// report.json の proposals は arata が書くが、中の値 (種類・理由・evidence) はログと WAF の設定に由来する。壊れた・想定外の形でも、
// 並べ替えと件数の行はパニックせず、規則 (ADR 0128) を守る: 件数が保たれる、同じ入力で同じ順、種類の段の順、上位は 3 件を超えない、
// 件数の行の合計が一致する、件数の行に入力の文字列が出ない。
func FuzzRankProposals(f *testing.F) {
	f.Add(readFile(f, "testdata", "proposals.json"))
	f.Add([]byte(`[{"kind":"unused_rule","evidence":{"days_without_match":30}},{"kind":"false_positive","evidence":{"count":"x","distinct_ips_max_per_day":null}},
{"kind":"challenge_on_app_path","evidence":{"issued":1e308}},{"kind":"<!channel>","summary":"s"},{"kind":"false_positive","evidence":{"distinct_ips_max_per_day":-1}},
{"kind":"observation","about":"count_rule_status","reason":"informational"},{"kind":"observation","about":"<@U1>","reason":"\n観察 99 件: x 99"},
{"kind":"observation","about":"challenge_impact"},{"kind":"observation","reason":"below_threshold"},{"kind":"rate_limit_tight","evidence":{"max_per_5min":[1]}}]`))
	f.Add([]byte(`[{"kind":"probe_allowed","evidence":{"count":1}},{"kind":"probe_allowed","evidence":{"count":1}},{"kind":"probe_allowed"},{"kind":"probe_allowed","evidence":{"count":2}}]`))
	f.Add([]byte(`[]`))
	// 種類・段階・理由に改行と制御文字 (waf-proposals.md に見出しを足そうとする形)
	f.Add([]byte(`[{"kind":"x\n## p9. 偽の見出し","stage":"s\n## p8. 偽","summary":"a"},{"kind":"observation","about":"a\n## p7. 偽","reason":"r\b\n- 次の一手: 偽","summary":"b"}]`))
	base := fuzzGoldenInput(f, false)
	f.Fuzz(func(t *testing.T, raw []byte) {
		var ps []schema.Proposal
		if err := json.Unmarshal(raw, &ps); err != nil || len(ps) > 200 {
			return
		}
		for i := range ps {
			ps[i].FindingKey = fmt.Sprint(i) // report.json の順の目印 (並べ替えは見ない項目)
		}
		props, obs, status := splitProposals(ps)
		if len(props)+len(obs)+len(status) != len(ps) {
			t.Fatalf("件数が保たれていない: %d + %d + %d != %d", len(props), len(obs), len(status), len(ps))
		}
		again, _, _ := splitProposals(ps)
		seen := map[string]bool{}
		for i, p := range props {
			if p.Kind == kindObservation || seen[p.FindingKey] {
				t.Fatalf("提案の並びに observation か重複がある: %+v", p)
			}
			seen[p.FindingKey] = true
			if again[i].FindingKey != p.FindingKey {
				t.Fatalf("同じ入力で順が変わった: %d 番目", i)
			}
			if i == 0 {
				continue
			}
			q := props[i-1]
			pl, pv := proposalScale(p)
			ql, qv := proposalScale(q)
			switch {
			case proposalTier(q.Kind) != proposalTier(p.Kind):
				if proposalTier(q.Kind) > proposalTier(p.Kind) {
					t.Fatalf("種類の段の順が逆: %s の後に %s", q.Kind, p.Kind)
				}
			case ql != pl:
				if ql > pl {
					t.Fatalf("規模の数字を持つ物が後ろにある: %+v の後に %+v", q.Evidence, p.Evidence)
				}
			case qv != pv:
				if qv < pv {
					t.Fatalf("規模の数字の小さい物が先にある: %v の後に %v", qv, pv)
				}
			case kindOrder(q.Kind) == kindOrder(p.Kind):
				a, b := 0, 0
				fmt.Sscan(q.FindingKey, &a)
				fmt.Sscan(p.FindingKey, &b)
				if a > b {
					t.Fatalf("同じ順位の物が report.json の順でない: %d の後に %d", a, b)
				}
			}
		}
		top, rest := splitTop(props)
		if len(top) > topProposals || len(top)+len(rest) != len(props) || len(rest) > 0 && len(top) != topProposals {
			t.Fatalf("上位 %d 件・残り %d 件 (全部で %d 件)", len(top), len(rest), len(props))
		}
		// 件数の行: 合計が一致し、決まった名前と数だけでできている (入力の文字列・改行・メンションが出ない)
		for _, c := range []struct {
			line string
			want int
		}{{restLine(rest), len(rest)}, {observationLine(obs, status), len(obs) + len(status)}} {
			if c.want == 0 {
				if c.line != "" {
					t.Fatalf("0 件なのに行がある: %q", c.line)
				}
				continue
			}
			if head, sum := tallySum(t, c.line); head != c.want || sum != c.want {
				t.Fatalf("件数の合計が合わない (見出し %d・合計 %d・正しくは %d): %q", head, sum, c.want, c.line)
			}
			if strings.ContainsAny(c.line, "<>@&\n\r`") || utf8.RuneCountInString(c.line) > 300 {
				t.Fatalf("件数の行に決まった名前と数以外がある・長すぎる: %q", c.line)
			}
		}

		// 通知と waf-proposals.md: 見出しの数と一致し、Slack の上限を守り、今の形で載る提案は上位の件数まで
		r := *base.Run
		r.Proposals = ps
		in := &Input{Kind: KindRun, Run: &r, Dir: base.Dir}
		text := ProposalsText(in, nil, nil, "", "")
		m := ProposalsBlocks(in, nil, nil, "", "/tmp/in/"+ProposalsMD)
		if len(ps) == 0 {
			if text != "" || len(m.Blocks) != 0 {
				t.Fatal("proposals が無いのに通知を作った")
			}
			return
		}
		report(t, limitProblems("ProposalsBlocks", m), inertProblems("ProposalsText", text, true), inertProblems("ProposalsBlocks", allText(m), false))
		if n := utf8.RuneCountInString(text); n > MaxTextRunes {
			t.Errorf("本文が %d 文字 (上限 %d)", n, MaxTextRunes)
		}
		if n := strings.Count(text, "\n• *["); n > topProposals {
			t.Errorf("text に提案が %d 件載っている", n)
		}
		shown := 0
		for _, b := range m.Blocks {
			if b.Type == "section" && b.Text != nil && strings.HasPrefix(b.Text.Text, "🛡️ *") {
				shown++
			}
		}
		if shown != len(top) {
			t.Errorf("blocks に提案が %d 件載っている (上位は %d 件)", shown, len(top))
		}
		for _, want := range []string{fmt.Sprintf("提案 %d 件", len(props)), fmt.Sprintf("観察 %d 件", len(obs)+len(status)), restLine(rest), observationLine(obs, status)} {
			if !strings.Contains(text, want) || !strings.Contains(allText(m), want) {
				t.Errorf("通知に %q が無い", want)
			}
		}
		md := ProposalsMarkdown(in, nil, "")
		if n := strings.Count(md, "\n- 次の一手: "); n != len(props) {
			t.Errorf("waf-proposals.md の提案が %d 件 (全部で %d 件)", n, len(props))
		}
		// report.json の値 (種類・段階・理由) で、waf-proposals.md に見出しや制御文字を足せない
		if n := strings.Count(md, "\n## p"); n != len(props) {
			t.Errorf("waf-proposals.md の提案の見出しが %d 個 (提案は %d 件)", n, len(props))
		}
		for _, r := range md {
			if invisible(r, true) {
				t.Errorf("waf-proposals.md に目に見えない文字 %U がある", r)
				break
			}
		}
	})
}

// 上位 3 件の概要が長くて 3,800 文字に収まらないときは、提案の行を切る。件数の行と全文の場所は残す。
func TestShortProposalsLongSummariesKeepTheCountLines(t *testing.T) {
	all := manyProposals(t, 6)
	for i := range all {
		if all[i].Kind != kindObservation {
			all[i].Summary = strings.Repeat("長い概要。", 400) + all[i].Summary
		}
	}
	ranked, obs, status := splitProposals(all)
	dir := inputDir(t, withProposals(t, goldenRun(t), all), "")
	s := &fakeSender{}
	run(t, dir, s)
	text := s.got[1].text
	if n := utf8.RuneCountInString(text); n > MaxTextRunes {
		t.Fatalf("%d runes", n)
	}
	want := proposalCutNotice + "\n\n" + restLine(ranked[topProposals:]) + "\n" + observationLine(obs, status) + "\n全文: " + filepath.Join(dir, ProposalsMD)
	if !strings.HasSuffix(text, want) {
		t.Fatalf("the count lines and the path must remain:\n%s", text[max(0, len(text)-600):])
	}
}
