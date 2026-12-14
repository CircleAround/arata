package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/codes"
)

// LLM の失敗の理由を code で出す (ADR 0054 の追記)。テストは偽の Summarizer だけを使い、実 LLM には繋がない。

// truncatedErr は、長さの上限で切れた応答のエラーの偽物 (internal/llm の ErrTruncated と同じく Truncated() を持つ。notify は llm を import しない)。
type truncatedErr struct{}

func (truncatedErr) Error() string   { return "fake: the response was cut at the length limit" }
func (truncatedErr) Truncated() bool { return true }

// writeupLLM は、要約には固定の応答を返し、提案の書き起こし (入力が候補の JSON 配列) には script の応答を返す偽の LLM。
type writeupLLM struct {
	summary string
	script  func(ctx context.Context) (string, error)
	inputs  [][]byte // 書き起こしの呼び出しに渡った入力
}

func (f *writeupLLM) Summarize(ctx context.Context, _ string, input []byte) ([]byte, error) {
	var items []json.RawMessage
	if err := json.Unmarshal(input, &items); err != nil { // 要約の入力は report.json (配列ではない)
		return []byte(f.summary), nil
	}
	f.inputs = append(f.inputs, input)
	out, err := f.script(ctx)
	if err != nil {
		return nil, err
	}
	return []byte(out), nil
}

// summarizerFunc は、どの呼び出しにも同じ応答を返す偽の LLM。
type summarizerFunc func(ctx context.Context) (string, error)

func (f summarizerFunc) Summarize(ctx context.Context, _ string, _ []byte) ([]byte, error) {
	out, err := f(ctx)
	if err != nil {
		return nil, err
	}
	return []byte(out), nil
}

// logCodes は JSON のログの code を出た順に返す。
func logCodes(t *testing.T, logs *bytes.Buffer) []string {
	t.Helper()
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		if line == "" {
			continue
		}
		var l struct {
			Code string `json:"code"`
		}
		if err := json.Unmarshal([]byte(line), &l); err != nil {
			t.Fatalf("log line is not JSON: %s", line)
		}
		if l.Code != "" {
			out = append(out, l.Code)
		}
	}
	return out
}

func countOf(list []string, s string) int {
	n := 0
	for _, v := range list {
		if v == s {
			n++
		}
	}
	return n
}

// 失敗の理由は code で分かる (要約・blocks の要約・提案の書き起こしで同じ語)。失敗した回ごとに 1 行。
// 今までの code (LLM_RETRY・LLM_FAILED・LLM_PROPOSALS_FAILED) は今までどおり出る。エラーの本文や LLM の出力は、理由の行に写さない。
func TestLLMFailureReasonCodes(t *testing.T) {
	const marker = "ATTACKER-TEXT-7f3a"
	reasons := []string{codes.LLMResponseTruncated, codes.LLMTimeout, codes.LLMOutputInvalid, codes.LLMCallFailed}
	cases := []struct {
		name   string
		script func(ctx context.Context) (string, error)
		code   string
	}{
		{"応答が長さの上限で切れた", func(context.Context) (string, error) { return "", fmt.Errorf("fake: %s: %w", marker, truncatedErr{}) }, codes.LLMResponseTruncated},
		{"時間切れ", func(ctx context.Context) (string, error) { <-ctx.Done(); return "", ctx.Err() }, codes.LLMTimeout},
		{"出力の形が合わない", func(context.Context) (string, error) { return `{"x": "` + marker + `"`, nil }, codes.LLMOutputInvalid},
		{"契約の項目が無い", func(context.Context) (string, error) { return `{"x": "` + marker + `"}`, nil }, codes.LLMOutputInvalid},
		{"呼び出しのエラー", func(context.Context) (string, error) { return "", errors.New("fake: " + marker) }, codes.LLMCallFailed},
	}
	for _, tc := range cases {
		for _, target := range []string{"summary", "blocks", "proposals"} {
			t.Run(tc.name+"/"+target, func(t *testing.T) {
				dir := inputDir(t, withProposals(t, goldenRun(t), testProposals(t)), "")
				var l Summarizer = summarizerFunc(tc.script)
				final := CodeLLMFailed
				if target == "proposals" {
					l, final = &writeupLLM{summary: fixture(t, "ok.json"), script: tc.script}, CodeLLMProposalsFailed
				}
				_, logs := run(t, dir, &fakeSender{}, func(o *Options) {
					o.Summarizer, o.LLMTimeout = l, 100*time.Millisecond
					if target == "blocks" {
						o.Format = FormatBlocks
					}
				})
				cs := logCodes(t, logs)
				if countOf(cs, tc.code) != 2 || countOf(cs, CodeLLMRetry) != 1 || countOf(cs, final) != 1 {
					t.Fatalf("want 2 × %s, 1 × %s, 1 × %s: %v", tc.code, CodeLLMRetry, final, cs)
				}
				for _, other := range reasons {
					if other != tc.code && countOf(cs, other) != 0 {
						t.Fatalf("unexpected %s: %v", other, cs)
					}
				}
				// 理由の行は決まった項目だけ (time・level・msg・code と、何回目か)。本文を写さない
				for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
					var m map[string]any
					if err := json.Unmarshal([]byte(line), &m); err != nil {
						t.Fatal(err)
					}
					if m["code"] != tc.code {
						continue
					}
					if strings.Contains(line, marker) || m["level"] != "WARN" {
						t.Fatalf("the reason line is a WARN without the error text or the LLM output: %s", line)
					}
					for k, v := range m {
						switch k {
						case "time", "level", "msg", "code":
						case "attempt":
							if n, ok := v.(float64); !ok || n != 1 && n != 2 {
								t.Fatalf("attempt must be 1 or 2: %s", line)
							}
						default:
							t.Fatalf("unexpected attribute %q in the reason line: %s", k, line)
						}
					}
				}
			})
		}
	}
}

// 成功した呼び出しでは理由の code は出ない。1 回目だけ失敗したら、理由は 1 行 (と LLM_RETRY)。
func TestLLMReasonCodeOnlyOnFailedAttempts(t *testing.T) {
	dir := inputDir(t, golden(t, "report.json"), "")
	_, logs := run(t, dir, &fakeSender{}, withLLM(&fakeLLM{responses: []string{fixture(t, "ok.json")}}))
	for _, c := range logCodes(t, logs) {
		if strings.HasPrefix(c, "LLM_") {
			t.Fatalf("no LLM code on success: %s", c)
		}
	}
	dir = inputDir(t, golden(t, "report.json"), "")
	res, logs := run(t, dir, &fakeSender{}, withLLM(&fakeLLM{responses: []string{"not json", fixture(t, "ok.json")}}))
	cs := logCodes(t, logs)
	if res.Exit != ExitOK || countOf(cs, codes.LLMOutputInvalid) != 1 || countOf(cs, CodeLLMRetry) != 1 || countOf(cs, CodeLLMFailed) != 0 {
		t.Fatalf("%+v %v", res, cs)
	}
}
