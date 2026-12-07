package engine

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/CircleAround/arata/internal/checks"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/report/schema"
	"github.com/CircleAround/arata/internal/store"
)

// 片付けの理由と操作した人の形 (ADR 0068 の 1 節)。

const (
	// maxByLen は --by の上限 (バイト。ASCII だけなので文字数と同じ)。
	maxByLen = 64
	// maxReasonRunes は --reason の上限 (文字数)。見本のワークフローの入力の上限と同じ。
	maxReasonRunes = 300
)

// byPattern は --by の形。メールアドレス (@) と氏名 (空白) を受け付けない (レポートに個人を特定できる値を書かない)。
// GitHub のハンドルと OS のユーザー名はこの形に収まる。
var byPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ValidateBy は操作した人 (--by、approve の approved_by) の形を確かめる。
func ValidateBy(by string) error {
	if !byPattern.MatchString(by) {
		return fmt.Errorf("--by %q: want a handle of letters, digits, '.', '_' or '-' (up to %d, starting with a letter or digit; no e-mail address or name)", by, maxByLen)
	}
	return nil
}

// ValidateReason は片付けの理由 (--reason、approve の --note) の形を確かめる。空は「理由なし」として受け付ける。
// 1 行・300 文字まで。制御文字 (Cc)・書式の文字 (Cf)・行と段落の区切り (U+2028・U+2029) を受け付けない
// (報告・review・Actions の Summary に 1 行で出し、見えない文字で読み違えさせない)。
func ValidateReason(reason string) error {
	if !utf8.ValidString(reason) {
		return errors.New("--reason: not valid UTF-8")
	}
	if n := utf8.RuneCountInString(reason); n > maxReasonRunes {
		return fmt.Errorf("--reason: %d characters (up to %d, one line)", n, maxReasonRunes)
	}
	for _, r := range reason {
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return fmt.Errorf("--reason: control or invisible character %U is not allowed (one line of visible text)", r)
		}
	}
	return nil
}

// ackGuarded は ack を止めるか。片付けの表 (checks.TriageRows。正は playbook の「片付け」) が、その check × 重大度で ack を許さなければ止める
// (ADR 0068 の 2 節・6 節)。表は high・critical と、同じ Key で重大度の上がる余地の無い行で ack を許さない。
// 上がる余地が無いまま ack すると、ack 中に出直すのは重大度が上がったときだけ (ADR 0022) なので、後で本物が起きても再報告されない。
func ackGuarded(f store.Finding) bool {
	return !checks.TriageAllows(f.Check, f.Key, checks.Severity(f.Severity), checks.TriageAck)
}

// TriageInfo は review と report.json の各 finding に載せる、許す操作と根拠の文書 (ADR 0068 の 4 節)。
// 型は report.json と同じもの (schema パッケージ。aratam が SQLite を持ち込まずに読めるように)。
type TriageInfo = schema.TriageInfo

// triageOf は finding の許す操作。表に無い組 (この版が知らない重大度など) は snooze と resolve だけ。
func triageOf(f store.Finding) TriageInfo {
	info := TriageInfo{Doc: "arata help ai playbook " + f.Check, Section: "片付け"}
	row, ok := checks.TriageRowOf(f.Check, f.Key, checks.Severity(f.Severity))
	if !ok {
		info.Allowed = []string{checks.TriageSnooze, checks.TriageResolve}
		return info
	}
	info.Escalates = row.Escalates
	for _, a := range row.Allowed {
		if a == checks.TriageApprove && !approvable(f) {
			continue
		}
		info.Allowed = append(info.Allowed, a)
	}
	return info
}

// approvable は finding を arata approve で片付けられるか (主体・行き先の承認、access_denied の想定済みの拒否、人の多い送信元)。
func approvable(f store.Finding) bool {
	if !checks.ApproveChecks[f.Check] {
		return false
	}
	if _, err := ApproveTargetOf(f); err == nil {
		return true
	}
	if _, _, err := destinationTargetOf(f); err == nil {
		return true
	}
	if _, err := sharedTargetOf(f); err == nil {
		return true
	}
	return f.Check == "access_denied"
}

// AckRefusedError は ack を止めた理由と案内 (code: ACK_REFUSED)。CLI は Guidance を標準出力に出す。
type AckRefusedError struct {
	ID, Check, Severity string
	// Approvable は approve を案内するか。
	Approvable bool
	// NoReason は --force に --reason が無かった。
	NoReason bool
}

func (e *AckRefusedError) Error() string {
	if e.NoReason {
		return fmt.Sprintf("ack --force of finding %s needs --reason (why this %s finding may stay silent)", e.ID, e.Severity)
	}
	return fmt.Sprintf("finding %s (%s, %s) cannot be acked: the triage table allows no ack here (high or critical, or no room for the severity to rise for the same key); use approve / snooze --until / resolve (arata help ai playbook %s), or --force --reason", e.ID, e.Check, e.Severity, e.Check)
}

// Guidance は止めたときに人へ出す案内 (人向け。機械は code の ACK_REFUSED を読む)。
func (e *AckRefusedError) Guidance() string {
	var b strings.Builder
	if e.NoReason {
		fmt.Fprintf(&b, "--force には --reason (なぜ黙らせてよいか、1 行) が要ります。finding %s (%s、%s) は ack していません。\n", e.ID, e.Check, e.Severity)
		return b.String()
	}
	fmt.Fprintf(&b, "finding %s (%s、重大度 %s) は ack できません (ストアは変えていません)。\n", e.ID, e.Check, e.Severity)
	b.WriteString("このチェックのこの重大度は、同じ指摘のまま重大度が上がる余地が無い (または最も重い側) ので、ack すると後で本物が起きても二度と報告されません。次のどれかを使ってください:\n")
	if e.Approvable {
		b.WriteString("  - approve: 正規の主体だと確かめた (arata approve <id> --note \"<理由>\"。Actions の運用では allowlist.yaml を PR で直す)\n")
	}
	b.WriteString("  - snooze --until YYYY-MM-DD: 期日を決めて見直す (期日の後に再び観測されたら再報告される)\n")
	b.WriteString("  - resolve: 直した (再び観測されたら新規として報告される)\n")
	fmt.Fprintf(&b, "根拠: arata help ai playbook %s の「片付け」\n", e.Check)
	b.WriteString("終わった出来事だと確かめたうえでどうしても ack するなら、人が --force --reason \"<理由>\" を付けて実行します (記録に force が残り、週次の報告に出ます)。\n")
	return b.String()
}

// MaxFindingIDs は ack / snooze / resolve に 1 回で渡せる finding の数。
// 決定 (ADR 0080): 100。日次の片付けの実例 (42 件) の 2 倍を超え、ワークフローの Summary に ID ごとの中身を出しても
// 人が 1 画面ずつ確かめられる量に収まる。これを超える片付けは、確かめずに流す片付けになりやすいので、分けて実行する。
const MaxFindingIDs = 100

// maxIDErrorLen は ParseFindingIDs のエラーの文の上限 (バイト)。通らない値は 1 つ 20 文字までに切って挙げる。
const maxIDErrorLen = 32 << 10

// maxIDEchoRunes は、エラーの文に写す通らない値の長さ (文字)。
const maxIDEchoRunes = 20

var findingIDPattern = regexp.MustCompile(`^[0-9a-f]{12}$`)

// isIDSeparator は ID の並びの区切り。空白 (スペース・タブ・改行) とカンマだけ。見本のワークフローの入力の検査と同じ規則
// (全角の空白や CR は区切りにしない。どちらで分けても同じ並びになる)。
func isIDSeparator(r rune) bool {
	return r == ' ' || r == '\t' || r == '\n' || r == ','
}

// ParseFindingIDs は ack / snooze / resolve の引数を finding の ID の並びにする。引数ごとに、空白とカンマで分ける。
// 形 (arata が振る 12 桁の小文字の 16 進)・重複・件数 (1〜MaxFindingIDs) を確かめ、通らない値を全部挙げて止める (ストアを開く前。ADR 0080)。
// 返す並びは入力に現れた順。
func ParseFindingIDs(args []string) ([]string, error) {
	var ids []string
	for _, a := range args {
		ids = append(ids, strings.FieldsFunc(a, isIDSeparator)...)
	}
	if len(ids) == 0 {
		return nil, errors.New("no finding id (give one or more ids of `arata review`, separated by spaces or commas)")
	}
	if len(ids) > MaxFindingIDs {
		return nil, fmt.Errorf("%d finding ids: up to %d at a time (split the list and run again)", len(ids), MaxFindingIDs)
	}
	var bad []string
	seen := map[string]bool{}
	for _, id := range ids {
		switch {
		case !findingIDPattern.MatchString(id):
			bad = append(bad, fmt.Sprintf("%q is not a finding id (12 lowercase hex digits)", echoID(id)))
		case seen[id]:
			bad = append(bad, fmt.Sprintf("%q appears twice", id))
		}
		seen[id] = true
	}
	if len(bad) > 0 {
		return nil, errors.New("finding ids: " + strings.Join(bad, "; "))
	}
	return ids, nil
}

// echoID はエラーの文に写す値 (先頭の maxIDEchoRunes 文字。長ければ … を付ける)。%q で書くので制御文字は残らない。
func echoID(s string) string {
	n := 0
	for i := range s {
		if n == maxIDEchoRunes {
			return s[:i] + "…"
		}
		n++
	}
	return s
}

// ack / snooze / resolve の --format json のスキーマの名前と版 (ADR 0054・0080)。名前は `arata schema <名前>` の名前。
const (
	TriageResultSchema        = "triage-result"
	TriageResultSchemaVersion = 1
)

// TriageResult の各 ID の結果。
const (
	// TriageChanged は書いた (ストアの確定まで済んだ)。
	TriageChanged = "changed"
	// TriageWouldChange は試し (--dry-run) で、検査を通った。
	TriageWouldChange = "would_change"
	// TriageRefused は検査で止めた (Code に理由)。
	TriageRefused = "refused"
	// TriageNotWritten は検査を通ったが、ほかの ID を止めたか、ストアの確定に失敗したので書いていない。
	TriageNotWritten = "not_written"
	// TriageUnchanged は既に resolved の finding への resolve で、何もしていない (冪等。ADR 0103 の 3 節)。
	TriageUnchanged = "unchanged"
)

// TriageResult は ack / snooze / resolve の --format json の出力。ID ごとの結果 (渡した順)。
type TriageResult struct {
	// Schema と SchemaVersion はスキーマの名前と版 (ADR 0054)。
	Schema        string `json:"schema" jsonschema:"const=triage-result"`
	SchemaVersion int    `json:"schema_version" jsonschema:"const=1"`
	Action        string `json:"action" jsonschema:"enum=ack|snooze|resolve"`
	// DryRun は試し (ストアは書かない)。
	DryRun bool `json:"dry_run"`
	// Written はストアに書いて確定したか。止めた ID があるとき・試し・確定の失敗では false (どの ID も書いていない)。
	Written bool `json:"written"`
	// SnoozeUntil は snooze の期日 (YYYY-MM-DD、UTC)。snooze のときだけ。
	SnoozeUntil string             `json:"snooze_until,omitempty"`
	Items       []TriageResultItem `json:"items"`
}

// TriageResultItem は 1 つの ID の結果。
type TriageResultItem struct {
	ID     string `json:"id"`
	Result string `json:"result" jsonschema:"enum=changed|would_change|refused|not_written|unchanged"`
	// Check と Severity は finding のもの (見つからない ID では省く)。
	Check    string `json:"check,omitempty"`
	Severity string `json:"severity,omitempty"`
	// Before は操作の前の状態、After は操作の後の (試しでは、なるはずの) 状態。見つからない ID では省く。止めた ID では After を省く。
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
	// Forced は片付けの表が許さない ack を --force で通す (通した) か。
	Forced bool `json:"forced"`
	// Code は止めた理由 (ACK_REFUSED・FINDING_RESOLVED・FINDING_NOT_FOUND・CONFIG_INVALID)。機械はこれを読む。
	Code string `json:"code,omitempty"`
	// Error は止めた理由の文 (人向け。機械で読まない)。
	Error string `json:"error,omitempty"`
}

// Result は --format json の出力にする。written はストアの確定まで済んだか。
func (b *StatusBatch) Result(action string, written bool) TriageResult {
	r := TriageResult{Schema: TriageResultSchema, SchemaVersion: TriageResultSchemaVersion, Action: action, DryRun: b.DryRun, Written: written && b.Stopped == 0 && !b.DryRun, Items: []TriageResultItem{}}
	if b.Status == store.FindingSnoozed {
		r.SnoozeUntil = b.Until.UTC().Format(record.DateLayout)
	}
	for _, it := range b.Items {
		ri := TriageResultItem{ID: it.ID}
		switch {
		case it.Err != nil:
			ri.Result, ri.Code, ri.Error = TriageRefused, it.Code, it.Err.Error()
			if it.Found != nil {
				ri.Check, ri.Severity, ri.Before = it.Found.Check, it.Found.Severity, it.Found.Status
			}
		default:
			c := it.Change
			ri.Check, ri.Severity, ri.Before, ri.After, ri.Forced = c.Finding.Check, c.Finding.Severity, c.Before, b.Status, c.Forced
			switch {
			case c.Unchanged:
				ri.Result = TriageUnchanged
			case b.DryRun:
				ri.Result = TriageWouldChange
			case r.Written:
				ri.Result = TriageChanged
			default:
				ri.Result = TriageNotWritten
			}
		}
		r.Items = append(r.Items, ri)
	}
	return r
}
