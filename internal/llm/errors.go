package llm

// ErrTruncated は、LLM の応答が長さの上限 (出力トークンの上限) で切れたこと。プロバイダは、途中までの本文を返さずにこのエラーを包んで返す。
//
// 決定 (ADR 0054 の追記): 呼び出し側は、エラーの文の照合でなく errors.Is(err, ErrTruncated) で見分ける。
// notify は internal/llm を import しないので (LLM とネットワークに依存しない)、Truncated() を持つエラーとして errors.As で読む
// (送信の失敗の SlackErrorCode() と同じ方式)。
var ErrTruncated error = truncatedError{}

type truncatedError struct{}

func (truncatedError) Error() string { return "the response was cut at the length limit" }

// Truncated は、このエラーが「応答が長さの上限で切れた」であることを、型を知らない呼び出し側に伝える。
func (truncatedError) Truncated() bool { return true }
