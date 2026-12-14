// Package notify は aratam の中心: 入力の検査、規則による振り分け、メッセージの組み立てと検証、送信と二重送信の防止 (aratam 設計書 2 章)。
// LLM とネットワークには依存しない (どちらもインターフェースで受ける)。
package notify

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"regexp"
	"time"

	"github.com/CircleAround/arata/internal/codes"
)

// 終了コード (aratam 設計書 5 章)。
const (
	ExitOK       = 0 // 送った (または on_quiet=silent / 通知済みで送らなかった)
	ExitConfig   = 2 // 設定エラー
	ExitFallback = 3 // LLM が使えず report.md で送った
	ExitInput    = 4 // 入力が無い・古い (その旨は送った)
	ExitSend     = 5 // 送信に失敗した
)

// ログの code (固定語彙)。
const (
	CodeConfigInvalid   = codes.ConfigInvalid
	CodeSendFailed      = codes.SendFailed
	CodeAlreadyNotified = codes.AlreadyNotified
	CodeNameMismatch    = codes.NameMismatch
	CodeMarkFailed      = codes.MarkFailed
	CodeLLMRetry        = codes.LLMRetry
	CodeLLMFailed       = codes.LLMFailed
	// CodeLLMOutputRejected は LLM の出力の項目を検査で捨てた (WARN。ADR 0037)。
	CodeLLMOutputRejected = codes.LLMOutputRejected
	// CodeDryRunReport は arata の試しの実行 (dry_run: true) の報告なので送らなかった (WARN。ADR 0049)。
	CodeDryRunReport = codes.DryRunReport
)

// FallbackNotice は LLM が使えず原文を送るときに冒頭へ書く注記。
const FallbackNotice = "要約に失敗したため原文を送ります"

// DryRunReportNotice は、arata の試しの実行の報告を aratam notify --dry-run で表示するときに冒頭へ書く注記。
const DryRunReportNotice = "arata の試しの実行 (run --dry-run) の報告です。実際の通知では送りません"

// ScopeNotice は重大度の下限 (min_severity) を書いたプロファイルの報告の冒頭に足す規則の 1 行 (ADR 0082 の 7 節)。
// min は report.json の値で、arata は決まった語彙 (critical / high / medium / low) だけを書く。決定 (ADR 0037): 語彙に無い値は通知に載せない。
func ScopeNotice(min string) string {
	if _, ok := severityRank[min]; !ok || min == "info" {
		return "この回は重大度の下限より上だけを見ています。下限より下は次の daily で知らせます"
	}
	return "この回は " + min + " 以上だけを見ています。" + min + " より下は次の daily で知らせます"
}

// Route は送り先。
type Route string

// 送り先の種類。
const (
	RouteNormal Route = "normal"
	RouteUrgent Route = "urgent"
)

// Rules は LLM に任せない規則 (設定から作る)。
type Rules struct {
	Name           string
	MaxAge         time.Duration
	UrgentSeverity string
	OnQuiet        string // short | silent
	// UrgentMention は緊急用を通常用の送り先 (Webhook かチャンネル) に送るときに冒頭へ付けるメンション (緊急用の送り先があれば空)。
	UrgentMention string
	// Zone は通知に出す時刻のタイムゾーン (設定の timezone。ゼロ値は UTC)。表示だけに使い、振り分けには使わない。
	Zone Zone
}

// Sender は送信先。aratam は Slack (Webhook か bot トークンの chat.postMessage)、--dry-run は標準出力。
// 返すのは投稿の ts (bot の方式の chat.postMessage の応答。分からなければ空)。m.ThreadTS があれば、その投稿のスレッドへの返信にする (ADR 0093)。
type Sender interface {
	Send(ctx context.Context, route Route, m Message) (string, error)
}

// Summarizer は LLM のプロバイダ (aratam 設計書 3-1)。system と report.json を渡し、LLM の出力をそのまま返す。
// JSON の検証と組み立てはプロバイダごとに書かず、ここ (ParseSummary / SummaryText) で行う。
type Summarizer interface {
	Summarize(ctx context.Context, system string, reportJSON []byte) ([]byte, error)
}

// Options は Run への入力。
type Options struct {
	Dir    string
	Now    time.Time
	Rules  Rules
	Force  bool // .aratam-notified に同じ報告があっても送る
	DryRun bool // .aratam-notified を書かない (Sender は呼び出し側が標準出力に向ける)
	Sender Sender
	Logger *slog.Logger
	// Summarizer は nil なら LLM を使わない (provider: none)。
	Summarizer Summarizer
	// LLMTimeout は LLM 呼び出し 1 回の時間切れ (再試行は 1 回まで)。
	LLMTimeout time.Duration
	// Context は利用者が書いた「この監査対象の前提」(llm.context_file の中身)。LLM の system に足すだけで、規則の判定には使わない。
	Context string
	// Format は slack.format (blocks | text)。空なら text (v0.3.0 までの mrkdwn の本文。設定では必須にしている)。
	Format string
	// Details は slack.details (inline | thread)。空なら inline (ADR 0093)。
	Details string
}

// Result は Run の結果。
type Result struct {
	Exit  int
	Route Route
	Sent  bool
}

// Decision は規則による振り分けの結果。
type Decision struct {
	Route Route
	// Quiet は新規・変化・再発が 0 件で、取れなかったものも無いこと (on_quiet に従う)。
	Quiet bool
}

// Decide は送り先と「静か」かを規則で決める (LLM を使わない)。
//
//   - 送り先: summary.max_severity が urgent_severity 以上、または coverage.sources_failed がある → 緊急用。それ以外 → 通常用。
//   - 期間レポートは常に通常用で、静かとはみなさない (決定: 月次などの定期の報告は件数が 0 でも送る)。
func Decide(in *Input, r Rules) Decision {
	if in.Run == nil {
		return Decision{Route: RouteNormal}
	}
	s := in.Run.Summary
	failed := len(in.Run.Coverage.SourcesFailed) > 0
	if in.Run.MinSeverity != "" {
		// 決定 (ADR 0082 の 7 節): 重大度の下限を書いた (1 時間ごとの) 報告では、取れなかったソースだけでは送らず、緊急用にもしない。
		// 送り先は指摘の重大度だけで決める。取れなかったことは daily が今の規則で知らせる
		failed = false
	}
	d := Decision{Route: RouteNormal, Quiet: s.New+s.Changed+s.Recurred == 0 && !failed}
	if failed || (s.MaxSeverity != "" && severityRank[s.MaxSeverity] >= severityRank[r.UrgentSeverity]) {
		d.Route = RouteUrgent
	}
	return d
}

// Run は aratam notify の本体。
func Run(ctx context.Context, o Options) Result {
	log := o.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	in, err := ReadInput(o.Dir, o.Now, o.Rules.MaxAge)
	if err != nil {
		var ie *InputError
		if !errors.As(err, &ie) {
			ie = &InputError{Code: CodeInputMissing, Reason: err.Error()}
		}
		log.Error("arata の出力が無いか古い", "code", ie.Code, "reason", ie.Reason)
		m := Message{Text: InputProblemText(o.Dir, ie, o.Rules)}
		if o.Format == FormatBlocks {
			m = InputProblemBlocks(o.Dir, ie, o.Rules)
		}
		if _, ok := send(ctx, o, log, RouteUrgent, m); !ok {
			return Result{Exit: ExitSend, Route: RouteUrgent}
		}
		return Result{Exit: ExitInput, Route: RouteUrgent, Sent: true}
	}

	in.Zone = o.Rules.Zone
	var warnings []string
	if in.Run != nil && in.Run.DryRun {
		// 決定 (ADR 0049): arata の試しの実行の報告は送らない。規則で止める (LLM も呼ばない)。--force でも送らず、通知済みの印も付けない。
		// 入力の問題 (終了コード 4) にはしない: 緊急用に「実行されていない」と送ると、試しただけで通知が飛ぶ。
		// 定時の経路に流れていれば、次の定時の報告が同じディレクトリを上書きするまで何も送られず、この WARN が残る。
		if !o.DryRun {
			log.Warn("arata の試しの実行 (run --dry-run) の報告のため送りません (文面は aratam notify --dry-run で見られます)", "code", CodeDryRunReport, "run_id", in.Run.RunID)
			return Result{Exit: ExitOK}
		}
		warnings = append(warnings, DryRunReportNotice)
	}
	key := in.Key()
	if !o.Force && Notified(o.Dir, key) {
		log.Info("通知済みのため送りません (再送は --force)", "code", CodeAlreadyNotified, "run_id", key)
		return Result{Exit: ExitOK}
	}
	if in.Name() != o.Rules.Name {
		w := fmt.Sprintf("設定の name (%s) と report.json の name (%s) が違います", o.Rules.Name, in.Name())
		log.Warn(w, "code", CodeNameMismatch)
		warnings = append(warnings, w)
	}

	// 決定 (ADR 0068 の 3 節): 黙らせているものの件数は規則の 1 行 (警告の行) で出す。high 以上の ack があれば on_quiet: silent でも送る
	silencedHigh := false
	if line, high := silencedLine(in.Run); line != "" {
		warnings = append(warnings, line)
		silencedHigh = high
	}
	d := Decide(in, o.Rules)
	// 決定 (ADR 0082 の 7 節): 重大度の下限を書いた報告は、静かなら on_quiet に依らず送らない (毎時の「新規なし」を作らない)。
	// 送るときは、下限より下を見ていないことを冒頭の 1 行で伝える
	scoped := in.Run != nil && in.Run.MinSeverity != ""
	if scoped && !d.Quiet {
		warnings = append([]string{ScopeNotice(in.Run.MinSeverity)}, warnings...)
	}
	exit := ExitOK
	// 決定 (ADR 0024): WAF の改善提案 (proposals) は 2 通目として常に通常用に送る。on_quiet: silent でも提案は送る (週 1 回の改善提案のまとめ)
	hasProposals := in.Run != nil && len(in.Run.Proposals) > 0
	llmOK := o.Summarizer != nil
	blocks := o.Format == FormatBlocks
	thread := o.Details == DetailsThread
	var msg Message
	// replies は 1 通目のスレッドへの返信 (slack.details: thread。ADR 0093)。縮退 (静か・原文の送信・入力の問題) では作らない
	var replies []Message
	threadBlocks := func(notes *BlockNotes, notice string) Message {
		if thread {
			if p, rs := RunThreadBlocks(in, d, o.Rules, warnings, notes, notice); rs != nil {
				replies = rs
				return p
			}
		}
		return RunBlocks(in, d, o.Rules, warnings, notes, notice)
	}
	threadText := func(s *Summary, inline func() string) Message {
		if thread {
			if p, rs := ThreadText(in, d, o.Rules, warnings, s); rs != nil {
				for _, r := range rs {
					replies = append(replies, Message{Text: r})
				}
				return Message{Text: p}
			}
		}
		return Message{Text: inline()}
	}
	switch {
	case d.Quiet && (scoped || o.Rules.OnQuiet == "silent" && !silencedHigh):
		if !hasProposals {
			mark(o, log, key)
			return Result{Exit: ExitOK, Route: d.Route}
		}
	case d.Quiet && blocks:
		msg = QuietBlocks(in, d, o.Rules, warnings)
	case d.Quiet:
		msg = Message{Text: QuietText(in, d, o.Rules, warnings)}
	case o.Summarizer == nil && blocks:
		msg = threadBlocks(nil, "")
	case o.Summarizer == nil:
		msg = threadText(nil, func() string { return ReportText(in, d, o.Rules, warnings, "") })
	case blocks:
		// 決定 (ADR 0029): blocks では LLM は要約と「→」だけを書く。失敗したら原文ではなく、規則だけの Block Kit を送る (終了コード 3 は同じ)
		if n, err := summarizeBlocks(ctx, o, log, in); err != nil {
			log.Error("LLM の要約に失敗したため規則で組み立てて送ります", "code", CodeLLMFailed, "error", err.Error())
			// 決定 (ADR 0093 の 4 節): 規則だけの Block Kit は詳細も規則で組めるので、thread の分け方を使う
			msg = threadBlocks(nil, BlocksFallbackNotice)
			exit = ExitFallback
			llmOK = false
		} else {
			msg = threadBlocks(n, "")
		}
	default:
		if s, err := summarize(ctx, o, log, in); err != nil {
			log.Error("LLM の要約に失敗したため原文を送ります", "code", CodeLLMFailed, "error", err.Error())
			msg = Message{Text: ReportText(in, d, o.Rules, warnings, FallbackNotice)}
			exit = ExitFallback
			llmOK = false // 決定: 要約が失敗したら提案の書き起こしは呼ばない (LLM が使えない見込みが高い)
		} else {
			msg = threadText(s, func() string { return SummaryText(in, d, o.Rules, warnings, s) })
		}
	}
	text := msg.Text
	res := Result{Exit: exit, Route: d.Route}
	if text != "" {
		ts, ok := send(ctx, o, log, d.Route, msg)
		if !ok {
			return Result{Exit: ExitSend, Route: d.Route}
		}
		res.Sent = true
		mark(o, log, key) // 本文を送れたら記録する (提案や返信の送信に失敗しても本文を二重に送らない)
		if !sendReplies(ctx, o, log, d.Route, ts, replies) {
			res.Exit = ExitSend
		}
	}
	if !hasProposals {
		return res
	}
	if text == "" {
		res.Route = RouteNormal
	}
	var writeups map[string]Writeup
	notice := ""
	if llmOK {
		var err error
		if writeups, err = writeUp(ctx, o, log, in); err != nil {
			log.Warn("提案の書き起こしに失敗したため、候補をそのまま載せます", "code", CodeLLMProposalsFailed, "error", err.Error())
			notice = ProposalsFallbackNotice
		}
	}
	// 決定 (ADR 0029・0128): Slack には短い形だけを載せ、全部の提案 (上位は何を・なぜ・進め方・設定例つき) と全部の観察は入力ディレクトリの
	// waf-proposals.md に書く。text でも書く (Slack から消える行の行き先)。
	// --dry-run では書かない (パスだけ出す)。書けなくても通知は続け、report.md を案内する
	file := filepath.Join(o.Dir, ProposalsMD)
	if o.DryRun {
		log.Info("--dry-run のため "+ProposalsMD+" は書きません", "path", file)
	} else if _, err := writeProposalsFile(o.Dir, ProposalsMarkdown(in, writeups, notice)); err != nil {
		log.Warn(ProposalsMD+" を書けませんでした (通知は続けます)", "code", CodeProposalsFileFailed, "error", err.Error())
		file = ""
	}
	pm := Message{Text: ProposalsText(in, warnings, writeups, notice, file)}
	if blocks {
		pm = ProposalsBlocks(in, warnings, writeups, notice, file)
	}
	if _, ok := send(ctx, o, log, RouteNormal, pm); !ok {
		res.Exit = ExitSend
		return res
	}
	if text == "" {
		mark(o, log, key)
	}
	res.Sent = true
	return res
}

// writeUp は提案の候補だけを LLM に渡して書き起こさせる (要約とは別の呼び出し。再試行は要約と同じく 1 回まで)。
// 決定 (ADR 0128): 渡すのは優先の順の上位 topProposals 件だけ (id は p1 から。呼び出しは 1 回のまま)。残りは規則の行で載せる。
func writeUp(ctx context.Context, o Options, log *slog.Logger, in *Input) (map[string]Writeup, error) {
	all, _, _ := splitProposals(in.Run.Proposals)
	props, _ := splitTop(all)
	if len(props) == 0 {
		return nil, nil // observation だけなら LLM に渡すものが無い (observation は規則の書式で載せる)
	}
	var got map[string]Writeup
	err := callLLM(ctx, o, log, ProposalsSystemPrompt(o.Context, playbooksPrompt([]string{"waf_review"}, log))+in.Zone.promptRule(in.GeneratedAt), proposalsInput(props), func(raw []byte) error {
		w, rejected, err := ParseWriteups(raw, props)
		if err != nil {
			return err
		}
		for _, r := range rejected {
			log.Warn("提案の書き起こしを捨てました (規則の行だけを載せます)", "code", CodeLLMProposalRejected, "reason", r)
		}
		got = w
		return nil
	})
	return got, err
}

// summarize は LLM に要約させ、出力を検証する。失敗 (エラー・時間切れ・形が合わない) なら 1 回だけ再試行する。
// 決定: 形が合わない出力も再試行の対象にする (同じ入力でも 2 回目は契約どおりに返すことが多いため)。
func summarize(ctx context.Context, o Options, log *slog.Logger, in *Input) (*Summary, error) {
	var s *Summary
	system := SystemPrompt(in.Kind, o.Context, playbooksPrompt(orderedChecks(in), log)) + in.Zone.promptRule(in.GeneratedAt)
	err := callLLM(ctx, o, log, system, in.JSON, func(raw []byte) error {
		var err error
		s, err = ParseSummary(raw, in, o.Rules.UrgentSeverity)
		return err
	})
	if err == nil {
		logRejected(log, s.Rejected)
	}
	return s, err
}

// summarizeBlocks は blocks の契約で LLM に要約と「→」を書かせる (再試行は 1 回まで)。
func summarizeBlocks(ctx context.Context, o Options, log *slog.Logger, in *Input) (*BlockNotes, error) {
	top, _ := splitUrgent(in, o.Rules.UrgentSeverity)
	var n *BlockNotes
	system := BlocksSystemPrompt(in.Kind, o.Context, playbooksPrompt(orderedChecks(in), log), top) + in.Zone.promptRule(in.GeneratedAt)
	err := callLLM(ctx, o, log, system, in.JSON, func(raw []byte) error {
		var err error
		n, err = ParseBlockNotes(raw, in, top)
		return err
	})
	if err == nil {
		logRejected(log, n.Rejected)
	}
	return n, err
}

// logRejected は検査で捨てた LLM の項目を警告に出す。理由だけを書き、文の中身は書かない (攻撃者の文をログに写さない)。
func logRejected(log *slog.Logger, rejected []string) {
	for _, r := range rejected {
		log.Warn("LLM の出力の項目を捨てました (規則の行を載せます)", "code", CodeLLMOutputRejected, "reason", r)
	}
}

// llmFailureCode は LLM の呼び出し 1 回の失敗の理由を、決まった語 (code) にする。invalid は、応答は返ったが形の検査 (parse) で落ちたこと。
//
// 決定 (ADR 0054 の追記):
//   - 監査のワークフローは level・code・source だけを出すので、理由は error の文でなく code で表す。語は 4 つ:
//     出力の形が合わない / 時間切れ / 応答が長さの上限で切れた / それ以外の呼び出しのエラー。
//   - プロバイダのエラーは文を照合せず、型で見分ける。notify は internal/llm を import しないので、Truncated() を持つエラーを errors.As で読む。
//   - 時間切れを先に見る (callLLM が ctx の期限で判定した値で、プロバイダの返すエラーの形によらない)。
func llmFailureCode(err error, invalid bool) string {
	var tr interface{ Truncated() bool }
	switch {
	case invalid:
		return codes.LLMOutputInvalid
	case errors.Is(err, context.DeadlineExceeded):
		return codes.LLMTimeout
	case errors.As(err, &tr) && tr.Truncated():
		return codes.LLMResponseTruncated
	}
	return codes.LLMCallFailed
}

// callLLM は LLM を呼び、parse で検証する。失敗 (エラー・時間切れ・形が合わない) なら 1 回だけ再試行する。timeout は 1 回ごと。
// 失敗した回ごとに、理由の code (llmFailureCode) の WARN を 1 行出す。要約・blocks の要約・提案の書き起こしで同じ語になる。
// 決定 (ADR 0054 の追記): 理由の行には code と何回目か (attempt) だけを書く。エラーの本文や LLM の出力は写さない (攻撃者の文を足さない)。
func callLLM(ctx context.Context, o Options, log *slog.Logger, system string, input []byte, parse func([]byte) error) error {
	var last error
	for attempt := 1; attempt <= 2; attempt++ {
		cctx, cancel := context.WithTimeout(ctx, o.LLMTimeout)
		raw, err := o.Summarizer.Summarize(cctx, system, input)
		if errors.Is(cctx.Err(), context.DeadlineExceeded) {
			err = fmt.Errorf("timed out after %s: %w", o.LLMTimeout, context.DeadlineExceeded)
		}
		cancel()
		invalid := false
		if err == nil {
			if err = parse(raw); err == nil {
				return nil
			}
			invalid = true
		}
		last = err
		log.Warn("LLM の呼び出しが失敗しました (理由は code)", "code", llmFailureCode(err, invalid), "attempt", attempt)
		if ctx.Err() != nil {
			break
		}
		if attempt == 1 {
			log.Warn("LLM の呼び出しに失敗したので再試行します", "code", CodeLLMRetry, "error", err.Error())
		}
	}
	return last
}

func send(ctx context.Context, o Options, log *slog.Logger, route Route, m Message) (string, bool) {
	ts, err := o.Sender.Send(ctx, route, m)
	if err != nil {
		log.Error("通知の送信に失敗しました", append([]any{"code", CodeSendFailed, "route", string(route)}, SendErrorAttrs(err)...)...)
		return "", false
	}
	return ts, true
}

// threadTS は投稿の ts の形 (internal/slack の ValidTS と同じ。notify はネットワークの層を import しない)。
var threadTS = regexp.MustCompile(`^[0-9]{1,16}\.[0-9]{1,16}$`)

// sendReplies は 1 通目 (ts) のスレッドに返信を順に送る。1 通目と同じ送り先 (チャンネル) に送る。
// 決定 (ADR 0093 の 3・4 節): ts は Slack の応答の値なので、形 (threadTS) が合わなければ返信せず失敗にする。
// 返信に失敗したら残りは送らず、false (終了コード 5)。返信だけの送り直しはしない (1 通目の通知済みの印は書いてある)。
func sendReplies(ctx context.Context, o Options, log *slog.Logger, route Route, ts string, replies []Message) bool {
	if len(replies) == 0 {
		return true
	}
	if !threadTS.MatchString(ts) {
		log.Error("1 通目の応答に投稿の ts が無いため、スレッドへの返信を送れません", "code", CodeSendFailed, "route", string(route), "thread", "reply")
		return false
	}
	for i, m := range replies {
		m.ThreadTS = ts
		if _, err := o.Sender.Send(ctx, route, m); err != nil {
			log.Error("スレッドへの返信の送信に失敗しました (残りの返信も送りません)", append([]any{"code", CodeSendFailed, "route", string(route), "thread", "reply", "reply_index", i + 1, "replies", len(replies)}, SendErrorAttrs(err)...)...)
			return false
		}
	}
	return true
}

// slackErrorCode は Slack の error コードの形 (not_in_channel など)。
var slackErrorCode = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

// SendErrorAttrs は、送信の失敗 (SEND_FAILED) のログの属性。error (人向けの文) と、Slack の Web API が error コードを返していれば slack_error。
//
// 決定 (ADR 0054): 機械が読む値を、人向けの error の文から切り出させない。コードは別の項目 (slack_error) で出す。
// コードは Slack の応答の値なので、形 (英小文字・数字・_ の 64 文字まで) に合うものだけを出す。合わなければ付けない (error の文には残る)。
// 送る側のエラーの型は知らずに済むよう、SlackErrorCode() を持つエラーから読む (notify は slack パッケージに依存しない)。
func SendErrorAttrs(err error) []any {
	attrs := []any{"error", err.Error()}
	var coded interface{ SlackErrorCode() string }
	if errors.As(err, &coded) {
		if c := coded.SlackErrorCode(); slackErrorCode.MatchString(c) {
			attrs = append(attrs, "slack_error", c)
		}
	}
	return attrs
}

// mark は .aratam-notified を書く。書けなくても送信は済んでいるので終了コードは変えず、警告だけ出す (次回は再送になる)。
func mark(o Options, log *slog.Logger, key string) {
	if o.DryRun {
		return
	}
	if err := MarkNotified(o.Dir, key); err != nil {
		log.Warn("通知済みの記録を書けませんでした (次回同じ報告を再送します)", "code", CodeMarkFailed, "error", err.Error())
	}
}
