// Package schema は arata が書く report.json (日次などのプロファイル実行と期間レポート) の型と、report.md の書き出し。
//
// 決定 (ADR 0018): 標準ライブラリだけに依存させる。arata の出力を読む aratam が import しても、
// ストア (SQLite) や AWS SDK のサービスがバイナリに入らないようにするため。組み立て (Build / BuildPeriod) は internal/report に置く。
package schema

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
)

// report.json のスキーマの名前と版 (ADR 0054)。名前は `arata schema <名前>` の名前。
// 版は、項目を消す・名前や型や意味を変えるときだけ上げる (足すのは互換)。上げたら Release の本文に書く。
const (
	ReportSchema        = "report"
	PeriodReportSchema  = "report-period"
	ReportSchemaVersion = 1
	// PeriodReportSchemaVersion は期間レポートの版。プロファイル実行の報告とは別に数える。
	PeriodReportSchemaVersion = 1
)

// Report は report.json の骨子。
type Report struct {
	// Schema と SchemaVersion はスキーマの名前と版 (ADR 0054)。読む側は、知らない項目を無視し、版が知る版より大きければ止まる。
	// 項目の無い報告 (この項目を足す前の arata が書いたもの) は版 1 として読む。
	Schema          string    `json:"schema" jsonschema:"const=report"`
	SchemaVersion   int       `json:"schema_version" jsonschema:"const=1"`
	Profile         string    `json:"profile"`
	Window          Window    `json:"window"`
	Name            string    `json:"name"`
	RunID           string    `json:"run_id"`
	GeneratedAt     string    `json:"generated_at"`
	Summary         Summary   `json:"summary"`
	Findings        Findings  `json:"findings"`
	AlreadyReported []Finding `json:"already_reported"`
	Info            []Finding `json:"info"`
	Coverage        Coverage  `json:"coverage"`
	// Proposals は WAF の修正提案の候補 (waf_review。ADR 0023)。finding ではなく、毎回その時点の候補を出す (差分判定に乗せない)。
	// waf_review が走らなかった run では出さない (omitempty)。読む側は無い節を「候補なし」として扱う。
	Proposals []Proposal `json:"proposals,omitempty"`
	// DryRun は試しの実行 (`arata run --dry-run`。ADR 0049) の報告にだけ付く。ストアに何も書いていないので、ここに出た指摘は
	// 報告済みになっておらず、次の定時の実行でも出る。新規の指摘の id はストアに無い (定時の実行で付け直される)。
	// window は実際に見た範囲で、定時の実行との違いは coverage.notes にある。aratam はこの報告を送らない。
	// 定時の実行の報告には出さない (omitempty。既存の報告の形を変えない)。
	DryRun bool `json:"dry_run,omitempty"`
	// Silenced は「黙らせているもの」(ADR 0068 の 3 節)。プロファイルに silenced: true を書いたときだけ出す (雛形では weekly)。
	// 出さない報告では項目が無い (omitempty)。読む側は、無い節を「出していない」と扱う (0 件とは違う)。
	Silenced *Silenced `json:"silenced,omitempty"`
	// MinSeverity はプロファイルの重大度の下限 (ADR 0082)。書いたプロファイルの報告にだけ付く (omitempty)。
	// この報告は下限以上だけを見ている。下限より下の観測は記録しておらず、次の下限なしの run (ふつうは daily) が新規として報告する。
	// aratam はこの項目がある報告を、静かなら送らず、取れなかったソースだけでは送らない (docs/aratam.md 2 章)。
	MinSeverity string `json:"min_severity,omitempty" jsonschema:"enum=critical|high|medium|low"`
	// TrialChecks は、この回に走った試しの検査 (profiles.<名前>.trial。ADR 0168)。書いたプロファイルの報告にだけ付く (omitempty)。
	// 判定はしたが、観測を記録も報告もしていない。数は summary.trial、中身は deferred_items の trial: true の行。次の run でも報告しない。
	TrialChecks []string `json:"trial_checks,omitempty"`
	// DeferredItems は、下限より下で捨てた観測 (summary.deferred の中身。ADR 0163 の 5 節)。下限を書いたプロファイルの報告で、捨てたときだけ付く (omitempty)。
	// finding ではない (記録していないので id も first_seen も無い)。次の下限なしの run が、同じ検査・同じ Key で新規として報告する。
	// 重い順、同じなら検査・Key の順に MaxDeferredItems 件まで。落とした数は DeferredItemsDropped。Key に利用者の ID と IP が入りうるので、
	// report.md には出さず、aratam は LLM にも通知にも渡さない。
	DeferredItems        []DeferredItem `json:"deferred_items,omitempty"`
	DeferredItemsDropped int            `json:"deferred_items_dropped,omitempty"`
	// Watchlist は、人が置いた見張りの一覧 (ADR 0166) の、この回の状態・もうすぐ来る期限・見えていない所。チェック watchlist の走った報告にだけ付く (omitempty)。
	Watchlist *Watchlist `json:"watchlist,omitempty"`
}

// MaxDeferredItems は報告に載せる、下限より下で捨てた観測の数の上限。
const MaxDeferredItems = 500

// DeferredItem は下限より下で捨てた観測 1 件。
type DeferredItem struct {
	Check    string `json:"check"`
	Severity string `json:"severity" jsonschema:"enum=critical|high|medium|low|info"`
	Key      string `json:"key"`
	// Trial は試しの検査の観測か (ADR 0168)。付いた行は、次の下限なしの run でも報告されない。
	Trial bool `json:"trial,omitempty"`
	// Marks・Alone は、観測の data の marks (ログインに付いた印) と alone (当たった印の組。印の名前を + でつなぐ。ADR 0171)。
	// 写すのは印の名前 (config.LoginFollowupMarks) だけで、それ以外の値は落とす。印を持たない観測には付かない (omitempty)。
	Marks []string `json:"marks,omitempty"`
	Alone []string `json:"alone,omitempty"`
	// Values は、試しの検査の線を決めるための数 (#437)。trial の付いた行だけで、検査ごとに決めた項目の数だけを写す。取れなかった項目は無い (0 ではない)。
	Values map[string]float64 `json:"values,omitempty"`
}

// Proposal は WAF の修正提案の候補 1 件。arata が決まった規則で作り、根拠の数字を Evidence に持つ。適用は人が判断する。
type Proposal struct {
	// Kind は候補の種類 (false_positive / challenge_on_app_path / probe_allowed / rate_limit_missing / rate_limit_loose / rate_limit_tight / unused_rule)、
	// または observation (提案はしないが、WAF の設定の観点で気づいた観測。COUNT のルールの状況 count_rule_status、
	// Challenge / CAPTCHA の状況 challenge_impact もここ)。
	Kind string `json:"kind"`
	// About は observation が関わる候補の種類 (false_positive など) か count_rule_status (COUNT のルールの状況)・
	// challenge_impact (Challenge / CAPTCHA の状況)。提案では空。
	About string `json:"about,omitempty"`
	// Reason は observation で提案しなかった理由: below_threshold (閾値未満) / undetermined (判断できない) /
	// excluded_by_config (除外設定に一致) / excluded_by_rule (決まった除外に一致。レートベースのルールなど) / position_limit (数え漏れの可能性) /
	// informational (提案の候補ではない情報。count_rule_status・challenge_impact)。
	Reason string `json:"reason,omitempty"`
	// Stage は提案の段階: count_first (まず COUNT で様子を見る) / review (人が見直す。変更は勧めない) / none (observation。提案なし)。
	// COUNT → BLOCK の切り替えは運用で計画して行うので、arata は勧めない (ADR 0023)。
	Stage  string `json:"stage"`
	WebACL string `json:"web_acl"`
	Scope  string `json:"scope,omitempty"`
	Region string `json:"region,omitempty"`
	// Rule は WebACL のルール名。RuleInGroup はルールグループの中のルール名 (グループの中の 1 つが対象のとき)。
	Rule        string `json:"rule,omitempty"`
	RuleInGroup string `json:"rule_in_group,omitempty"`
	Method      string `json:"method,omitempty"`
	// Path は正規化したパス (クエリを落とし、数字・UUID の区間は :id)。
	Path    string `json:"path,omitempty"`
	Summary string `json:"summary"`
	// Evidence は根拠の数字 (件数・異なり IP 数・日数・p99 など) と、提案する値 (レート制限の limit など)。
	Evidence map[string]any `json:"evidence"`
	// FindingKey は同じ候補を low の finding にもしたときの key (重大な候補だけ)。
	FindingKey string `json:"finding_key,omitempty"`
}

// Window は対象期間。
type Window struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// Summary は通知の分岐に使う要約。
type Summary struct {
	New           int            `json:"new"`
	Changed       int            `json:"changed"`
	Recurred      int            `json:"recurred"`
	Resolved      int            `json:"resolved"`
	StillOpen     int            `json:"still_open"`
	MaxSeverity   string         `json:"max_severity" jsonschema:"enum=|critical|high|medium|low"`
	CollectErrors []CollectError `json:"collect_errors"`
	// Deferred は下限 (min_severity) より下で、この run では記録せずに次へ回した観測の数 (ADR 0082)。下限を書いたプロファイルの報告にだけ付く。
	// 中身 (検査・重大度・Key) は deferred_items。
	Deferred int `json:"deferred,omitempty"`
	// Trial は試しの検査 (trial_checks) の観測の数 (ADR 0168)。deferred には入れない。
	Trial int `json:"trial,omitempty"`
	// SettledSeen は、片付け済み (resolve・期日後の snooze) の finding に、片付けた時点の証拠に覆われた観測が来た数 (ADR 0103 の 2 節)。
	// 新規にも再通知にもせず、一覧に出さない。黙っていることが見えるように数だけ出す。
	SettledSeen int `json:"settled_seen,omitempty"`
}

// CollectError は収集失敗 1 件。covered_from / covered_until は失敗するまでに取得できた期間 (取れていなければ空)。
// CloudTrail LookupEvents は新しい順に返すので、取りこぼすのは covered_from より古い側。
type CollectError struct {
	Source string `json:"source"`
	Code   string `json:"code"`
	// Action は不足した IAM action (ACCESS_DENIED のとき)。
	Action string `json:"action,omitempty"`
	// Partial は一部の項目だけ取れなかった (取れた項目でチェックは走った) こと。
	Partial      bool   `json:"partial,omitempty"`
	Message      string `json:"message"`
	CoveredFrom  string `json:"covered_from,omitempty"`
	CoveredUntil string `json:"covered_until,omitempty"`
	// EvaluatedUntil は、失敗したソースのうち、この時刻より前の値でチェックを評価したもの (RFC3339)。この時刻から後の値はこの報告に入っておらず、
	// 次の run が評価する。空なら、このソースの値を要るチェックは skip した (ADR 0096。FORMAT_MISMATCH が新しい UTC の日だけで起きたとき)。
	EvaluatedUntil string `json:"evaluated_until,omitempty"`
}

// SourceFailure は coverage.sources_failed の 1 件。
type SourceFailure struct {
	Source       string `json:"source"`
	Code         string `json:"code"`
	Action       string `json:"action,omitempty"`
	Partial      bool   `json:"partial,omitempty"`
	CoveredFrom  string `json:"covered_from,omitempty"`
	CoveredUntil string `json:"covered_until,omitempty"`
	// EvaluatedUntil は CollectError と同じ。
	EvaluatedUntil string `json:"evaluated_until,omitempty"`
}

// Findings は差分クラスごとの一覧。
type Findings struct {
	New       []Finding `json:"new"`
	Changed   []Finding `json:"changed"`
	Recurred  []Finding `json:"recurred"`
	Resolved  []Finding `json:"resolved"`
	StillOpen []Finding `json:"still_open"`
}

// Finding は finding 1 件の出力形。
type Finding struct {
	ID          string         `json:"id"`
	Check       string         `json:"check"`
	Key         string         `json:"key"`
	Severity    string         `json:"severity" jsonschema:"enum=critical|high|medium|low|info"`
	Summary     string         `json:"summary"`
	Status      string         `json:"status"`
	FirstSeen   string         `json:"first_seen"`
	LastSeen    string         `json:"last_seen"`
	LastChanged string         `json:"last_changed"`
	ReportedAt  string         `json:"reported_at,omitempty"`
	Data        map[string]any `json:"data"`
	// Triage は許す操作と根拠の文書 (`arata review --format json` の triage と同じ。ADR 0068 の 4 節)。run の report.json だけに載せる
	// (以前の版の report.json と、期間の報告の open には無い)。片付けの案は、ここに無い操作を提案しない。aratam は LLM に渡さない。
	Triage *TriageInfo `json:"triage,omitempty"`
	// Evidence は finding の証拠の和 (ADR 0103 の 1 節)。何が増えたら出直すかの材料。値は data と同じく伏せる。schema 12 より前のストアの行には無い。
	Evidence *Evidence `json:"evidence,omitempty"`
	// EvidenceGrown は still_open のうち、報告の後 (この run) に同じ重大度のまま証拠が増えたもの (ADR 0103 の 4 節)。通知はしない (aratam は件数の 1 行だけ)。
	EvidenceGrown bool `json:"evidence_grown,omitempty"`
}

// Evidence は finding の証拠 (ADR 0103)。重大度・名前付きの値の集合・名前付きの段。truncated なら集合を上限で切った (何にも覆われない)。
type Evidence struct {
	Severity  string              `json:"severity"`
	Sets      map[string][]string `json:"sets,omitempty"`
	Levels    map[string]int64    `json:"levels,omitempty"`
	Truncated bool                `json:"truncated,omitempty"`
}

// TriageInfo は finding の片付けで許す操作と、根拠の文書 (ADR 0068 の 4 節)。
type TriageInfo struct {
	// Allowed は許す操作 (approve・ack・snooze・resolve の順)。片付けの表の行から、この finding で approve できなければ approve を除く。
	Allowed []string `json:"allowed"`
	// Escalates は、同じ Key のまま重大度が上がりうるか (false なら ack は最後になるので許さない)。
	Escalates bool `json:"escalates"`
	// Doc は根拠の文書を引くコマンド、Section はその節。
	Doc     string `json:"doc"`
	Section string `json:"section" jsonschema:"const=片付け"`
}

// Coverage は「取れていたか」を示す。必ず出す。
type Coverage struct {
	SourcesOK     []string        `json:"sources_ok"`
	SourcesFailed []SourceFailure `json:"sources_failed"`
	ChecksRun     []string        `json:"checks_run"`
	ChecksSkipped []SkippedCheck  `json:"checks_skipped"`
	// Formats は cloudwatch-logs ソースの解釈率 (設計書 2-2)。「取れていたか」の一部として必ず出す。
	Formats []FormatCoverage `json:"formats"`
	// Notes は「取れていたか」についての注記 (人が読む文)。試しの実行が、見た範囲が定時の実行より狭いことと、
	// 日次集計を使うチェックが評価しなかった日、チェックが判定しなかった記録 (以前の版で集めた記録など。checks.Noter) を書く。注記が無ければ出さない (omitempty)。
	Notes []string `json:"notes,omitempty"`
	// IPRanges はこの run が引いたクラウドの事業者の範囲の一覧 (設定の ip_ranges。ADR 0095) の、事業者ごとの元の版。
	// 設定に書いていなければ出さない (omitempty)。項目があるのに finding の data に cloud が無い IP は「この版の一覧に無い」。
	// 項目が無い報告では引いていない (cloud が無いことは「クラウドではない」を意味しない)。
	IPRanges []IPRangesSource `json:"ip_ranges,omitempty"`
	// IPOrgs はこの run が引いた IP の組織と国の表 (設定の ip_orgs。ADR 0129) の、元の一覧ごとの版。user_multi_source が組織と国で high を絞る
	// プロファイルでだけ引く。引いていない・読めなかったときは出さない (omitempty)。
	IPOrgs []IPOrgsSource `json:"ip_orgs,omitempty"`
	// Inputs は、走ったチェックのうち材料 (判定に使う行) を数えられるものの、材料の数 (ADR 0118 の 2 節)。指摘が 0 なのは普通で、
	// 材料が 0 なのは「何も見ていない」。数えるチェックが走らなかった報告と、古い版の報告には無い (omitempty)。
	Inputs []CheckInput `json:"inputs,omitempty"`
	// TruncatedDays は、窓に重なる UTC の日のうち、WAF の集計のクエリが行の上限 (10000) に当たった日 (ADR 0132)。その日の、そのクエリから作る値は下限。
	// formats[].queries はこの run で読んだ分だけなので、前の回 (時ごとの収集) で当たった分はここに出る。止めた要求のクエリ (waf_blocks) が先。無ければ出さない。
	TruncatedDays []TruncatedDay `json:"truncated_days,omitempty"`
	// IngestLag は、窓に重なる時の部品で数えた行の、届くまでの遅れ (@ingestionTime − @timestamp) の最大 (ソースとクエリごと。ADR 0189)。
	// 時の部品は、終わってから wait_seconds だけ待って 1 度だけ読むので、それより遅れて届いた行は数えていないことがある。
	// 読んだ時にまだ届いていない行は、この値にも入らない。測っていないソースは出さない (omitempty。無いことは「遅れが無い」を意味しない)。
	IngestLag []IngestLag `json:"ingest_lag,omitempty"`
	// SourcesUnjudged は、走ったチェックが見るはずのソースのうち、設定のせいで判定できないもの (ADR 0135)。今は source_volume_drop だけで、
	// 窓が 24h 以下のどのプロファイルも形式を読まないソース (日の行の数が残らない)。設定を直すまで毎回同じ。無ければ出さない。
	SourcesUnjudged []SourceUnjudged `json:"sources_unjudged,omitempty"`
	// Resets は、user_inactive_access の取り合いの見方 (contention。ADR 0150) で、1 件ずつの指摘にしなかった再設定の、日ごとの数と一覧。
	// 選んでいない設定と、重大度の下限のあるプロファイル (hourly) では出さない (omitempty)。人が読む 1 行は notes に出る。
	Resets []ResetCount `json:"resets,omitempty"`
	// HoursSuspect は、source_hour_gap (ADR 0162) が評価した日の、欠けた部品 (読んだ数が、ふだんの同じ時刻の数より大きく少ない)。
	// その時間は、ほかのチェックの「0 件」が無事を意味しない (見えていない可能性がある)。判定は止めていない。指摘 (60 分以上の欠け) にならない短い欠けも、
	// 重大度の下限のあるプロファイルでも出す。このチェックが走らなかった報告と、欠けた部品が無い報告には無い (omitempty)。
	HoursSuspect []HourSuspect `json:"hours_suspect,omitempty"`
	// HoursUnjudged は、同じチェックが評価した日の、判定できなかった部品 (今は、行の上限で切れた部品だけ)。数は下限なので、欠けとも無事とも言えない。無ければ出さない。
	HoursUnjudged []HourUnjudged `json:"hours_unjudged,omitempty"`
}

// HourSuspect は、欠けた部品 1 つ。
type HourSuspect struct {
	Source string `json:"source"`
	// Hour は部品の始まり (RFC 3339、UTC)。Minutes は部品の長さ (60 か 15)。
	Hour    string `json:"hour"`
	Minutes int    `json:"minutes"`
	// Ratio は、読んだ数の、平常 (直近と同じ曜日の同じ時刻の中央値の小さいほう) に対する割合。
	Ratio float64 `json:"ratio"`
	// Basis は数えた物 (lines = ログの行の数、user_requests = 利用者の番号のある要求の数)。
	Basis string `json:"basis"`
}

// HourUnjudged は、判定できなかった部品 1 つと理由。
type HourUnjudged struct {
	Source  string `json:"source"`
	Hour    string `json:"hour"`
	Minutes int    `json:"minutes"`
	// Reason は理由 (truncated = 行の上限で切れた)。
	Reason string `json:"reason"`
}

// ResetCount は、1 日の再設定のあった利用者の数と、1 件ずつの指摘にしなかった利用者の一覧。
type ResetCount struct {
	Check string `json:"check"`
	Date  string `json:"date"` // UTC、YYYY-MM-DD
	// Users は再設定の成功のあった利用者の数、Reported はそのうち再設定の形で指摘にした数、Counted は残り (件数だけ)。
	Users    int `json:"users"`
	Reported int `json:"reported"`
	Counted  int `json:"counted"`
	// Marks は件数の側の利用者の印ごとの数 (1 人が複数の印を持てる)。NoLink・UpdateRepeat は、指摘にしたかによらないその日の数。
	Marks        map[string]int `json:"marks"`
	NoLink       int            `json:"no_link"`
	UpdateRepeat int            `json:"update_repeat"`
	// UnknownHours は、ログを読んだ時のうち、ログインの失敗と変更をこの見方で読めていない時の数 (設定を変える前に読んだ時など)。0 件ではなく「分からない」。
	UnknownHours int `json:"unknown_hours"`
	// Dropped は 1 日の上限を超えて見なかった利用者の数。
	Dropped int `json:"dropped,omitempty"`
	// List は件数の側の利用者 (ID の順)。
	List []CountedReset `json:"list"`
}

// CountedReset は件数の側の利用者 1 人と、その印。
type CountedReset struct {
	User  string   `json:"user"`
	Marks []string `json:"marks"`
}

// Summary は日次の 1 行。
func (r ResetCount) Summary() string {
	s := fmt.Sprintf("%s: %s の再設定 %d 人のうち、1 件ずつ出したのは %d 人、件数だけは %d 人", r.Check, r.Date, r.Users, r.Reported, r.Counted)
	var parts []string
	for _, k := range slices.Sorted(maps.Keys(r.Marks)) {
		parts = append(parts, fmt.Sprintf("%s %d", k, r.Marks[k]))
	}
	if len(parts) > 0 {
		s += " (印: " + strings.Join(parts, "、") + ")"
	}
	s += fmt.Sprintf("。リンクを開かない再設定 %d、更新の繰り返し %d", r.NoLink, r.UpdateRepeat)
	if r.UnknownHours > 0 {
		s += fmt.Sprintf("。%d 時間分は、ログインの失敗と変更を読んでいないので取り合いが分からない (0 件ではない)", r.UnknownHours)
	}
	if r.Dropped > 0 {
		s += fmt.Sprintf("。上限を超えた %d 人は見ていない", r.Dropped)
	}
	return s
}

// SourceUnjudged は、チェック 1 つが判定できないソース 1 つと理由。
type SourceUnjudged struct {
	Check  string `json:"check"`
	Source string `json:"source"`
	Reason string `json:"reason"`
}

// IngestLag は、ソースとクエリ 1 つの、行が届くまでの遅れ (ADR 0189)。
type IngestLag struct {
	Source string `json:"source"`
	Query  string `json:"query"`
	// Parts は遅れを測った部品 (1 時間か 15 分。行のある物だけ) の数、LateParts はそのうち遅れの最大が wait_seconds を超えた部品の数。
	Parts     int `json:"parts"`
	LateParts int `json:"late_parts"`
	// MaxSeconds は遅れの最大 (秒)、MaxPart はその行のある部品の始まり (RFC 3339、UTC)。
	MaxSeconds float64 `json:"max_seconds"`
	MaxPart    string  `json:"max_part"`
	// WaitSeconds は、部品が終わってから読むまでに待つ時間 (ソースの ingest_delay、秒)。
	WaitSeconds float64 `json:"wait_seconds"`
}

// TruncatedDay は、クエリ 1 つが行の上限に当たった日。
type TruncatedDay struct {
	Source string `json:"source"`
	// Query はクエリの名前 (waf_blocks = BLOCK と許可された探索、waf_challenges = Challenge / CAPTCHA)。
	Query string `json:"query"`
	Date  string `json:"date"` // UTC、YYYY-MM-DD
	// Minutes はその日のうち、上限に当たった範囲の分数。
	Minutes int `json:"minutes"`
}

// QueryCoverage はクエリ 1 つ (名前ごと) の、この run での読み取りの量・本数・時間と、行の上限で切れた量 (ADR 0132)。
type QueryCoverage struct {
	Query string `json:"query"`
	// Runs は流した本数、RangeMinutes は問い合わせた範囲の分数の和 (引き直した分を含む)、RereadMinutes はそのうち上限に当たって分けて引き直した範囲の分数の和。
	Runs          int `json:"runs"`
	RangeMinutes  int `json:"range_minutes"`
	RereadMinutes int `json:"reread_minutes"`
	// BytesScanned は Logs Insights が返した読み取りの量の和 (そのままの値)。
	BytesScanned float64 `json:"bytes_scanned"`
	// Seconds は問い合わせを始めてから結果を受け取るまでの秒数の和 (待ちを含む)。
	Seconds float64 `json:"seconds"`
	// LimitRetries は同時実行の上限で待って流し直した回数。
	LimitRetries int `json:"limit_retries"`
	// TruncatedMinutes は行の上限 (10000) に当たったまま使った範囲の分数の和、TruncatedHours はその範囲のある時 (UTC) の数。
	TruncatedMinutes int `json:"truncated_minutes"`
	TruncatedHours   int `json:"truncated_hours"`
	// RecordsMatched は Logs Insights の言う「クエリに当たった行の数」の和、RecordsKept は受け取った結果の件数の和。差が、切れて落ちた件数の目安。
	// 件数を比べられるクエリ (wafv2 の集計) だけに出す。
	RecordsMatched *float64 `json:"records_matched,omitempty"`
	RecordsKept    *float64 `json:"records_kept,omitempty"`
}

// CheckInput はチェック 1 つの材料の数 (ADR 0118 の 2 節)。
type CheckInput struct {
	Check string `json:"check"`
	// Metric は材料の日次集計の名前 (例 rate_limited = rate_limited_ip の statuses の行、sign_in_failures = login_bruteforce の失敗)。
	Metric string `json:"metric"`
	// Count は窓に重なる UTC の日のうち、材料のソースを収集した日の材料の数の和。
	Count float64 `json:"count"`
	// CollectedDays は Count に数えた日 (窓に重なる UTC の日のうち、材料のソースを収集した日) の数。0 なら Count は意味を持たない。
	CollectedDays int `json:"collected_days"`
	// ZeroDays は窓の終わりの日から遡って、材料のソースを収集し、材料が 0 だった日が続いた数 (7 で止める。収集していない日で途切れる)。
	// 7 なら CHECK_NO_INPUT を警告する。
	ZeroDays int `json:"zero_days"`
}

// IPRangesSource は、まとめた範囲の一覧の、事業者 1 つの元の版 (`arata ipranges build` がファイルの頭に書いたもの)。
type IPRangesSource struct {
	Provider string `json:"provider" jsonschema:"enum=aws|azure|gcp|icloud_relay|oci"`
	// Version は元の一覧の版 (AWS は syncToken と createDate、Google Cloud は syncToken と creationTime、Azure は changeNumber、
	// OCI は last_updated_timestamp、中継の出口 icloud_relay は取った日 fetched (一覧に版が無い。ADR 0104)。key=value を空白で区切る)。
	Version string `json:"version"`
	// Date は元の一覧の版の日 (UTC、YYYY-MM-DD。Azure はファイルの名前の日付、icloud_relay は取った日)。
	Date   string `json:"date"`
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}

// IPOrgsSource は、組織と国の表の元の一覧 1 つの版 (`arata iporgs build` がファイルの頭に書いたもの)。
type IPOrgsSource struct {
	Dataset string `json:"dataset" jsonschema:"enum=dbip-asn-lite|dbip-country-lite"`
	Month   string `json:"month"` // YYYY-MM
	File    string `json:"file"`
	SHA256  string `json:"sha256"`
}

// FormatCoverage はソース 1 つの解釈率。match_rate は行が無ければ null。
// code は FORMAT_MISMATCH (閾値未満。ソースは失敗扱い) / FORMAT_DRIFT (直近平均から急落。警告) / 空。
type FormatCoverage struct {
	Source        string   `json:"source"`
	Format        string   `json:"format"`
	LogGroup      string   `json:"log_group"`
	Total         int64    `json:"total"`
	Matched       int64    `json:"matched"`
	MatchRate     *float64 `json:"match_rate"`
	Expected      float64  `json:"expected"`
	RecentAverage *float64 `json:"recent_average,omitempty"`
	BytesScanned  float64  `json:"bytes_scanned"`
	Code          string   `json:"code,omitempty"`
	// Truncated は結果が行の上限 (10000) に当たった集計の名前 (件数は少なめ)。
	Truncated []string `json:"truncated,omitempty"`
	// Queries はこの run で流したクエリごとの、読み取りの量・本数・時間と、行の上限で切れた量 (流した順。ADR 0132)。流していなければ出さない。
	Queries []QueryCoverage `json:"queries,omitempty"`
	// Yields はこの run でこのソースが出した記録の種類 (http_access・http_user・waf_action。ADR 0075)。
	// 取れなかった種類 (ID の付いたリクエストが 0 件の run の http_user) と、失敗したソースの種類は入らない。
	Yields []string `json:"yields,omitempty"`
	// Requests は request_lines 形式のソースの、リクエスト単位にまとめた結果 (ADR 0051)。それ以外の形式では出さない。
	Requests *RequestCoverage `json:"requests,omitempty"`
	// OutsideMatched は stream_prefix のあるソースで、接頭辞の外のストリーム (同じロググループのほかのソースの接頭辞を除く) に出た、
	// 形式に合う行の数 (集めていない。ADR 0097)。0 なら出さない。
	OutsideMatched int64 `json:"outside_matched,omitempty"`
	// OutsideCode は、外の行が下限 (日ごとに 10 行以上、かつ中の形式に合う行の 1% 以上) を超えた日があれば STREAM_PREFIX_OUTSIDE (警告)。
	// code (解釈率) とは別に出す (行が外に移ると、解釈率の FORMAT_MISMATCH と同時に起きる)。
	OutsideCode string `json:"outside_code,omitempty"`
	// WAFLabels は wafv2 のソースの、マネージドのルールグループのラベルの件数の集計 (checks.waf_managed_labels を書いたソースだけ。ADR 0106 の 3 節)。
	WAFLabels *WAFLabelCoverage `json:"waf_labels,omitempty"`
	// ResetFlow は再設定の流れの段の数 (checks.user_inactive_access.flow の sources に書いたソースだけ。ADR 0107 の 7 節)。
	ResetFlow *ResetFlowCoverage `json:"reset_flow,omitempty"`
	// AfterReset は再設定の後の書き込みの数 (checks.user_inactive_access.after_reset を書いたときの、state を読むソースだけ。ADR 0107 の 4 節)。
	AfterReset *AfterResetCoverage `json:"after_reset,omitempty"`
}

// ResetFlowCoverage は、再設定の流れの段 (申し込み・リンク・更新) の要求の数 (この run が日の値を作り直した日の和)。
// 送り元と時刻は出さない (日の値にある)。段の数が続けて 0 なら、入口のパスかメソッドがアプリと合っていない疑い。
type ResetFlowCoverage struct {
	// Days は日の値を作り直した日の数、Hours はその日々の読み終えた時の数の和。
	Days  int `json:"days"`
	Hours int `json:"hours"`
	// Steps は段 (request・link・update) ごとの要求の数 (0 も出す)。
	Steps map[string]int64 `json:"steps"`
	// Dropped は日ごとの上限を超えて日の値に残さなかった (段, 送り元, 分) の数。0 なら出さない。
	Dropped int64 `json:"dropped,omitempty"`
}

// AfterResetCoverage は、再設定の印の付いた利用者の、再設定の後の書き込みの数 (この run が日の値を作り直した日の和)。利用者の ID は出さない。
type AfterResetCoverage struct {
	// Users は数えた利用者の数、Writes は通った書き込みの数の和。
	Users  int64 `json:"users"`
	Writes int64 `json:"writes"`
	// Kinds は after_reset に書いた種類ごとの、通った要求の数の和 (0 も出す)。
	Kinds map[string]int64 `json:"kinds"`
}

// WAFLabelCoverage は、設定のラベル (checks.waf_managed_labels.labels) の付いた要求を数えた結果 (この run が読んだ範囲)。
// days_with_any が 0 の日が続けば、ルールグループが外れたかログの形が変わった。missing_credential_share は守りの設定のずれの材料
// (割合がほぼ 1 なら、ルールグループの設定の利用者名・パスワードの項目の名前がフォームと合っていない疑い。doctor と waf_review が知らせる)。
type WAFLabelCoverage struct {
	// Days は読んだ日の数、DaysWithAny はどれかのラベルが付いた日の数。
	Days        int `json:"days"`
	DaysWithAny int `json:"days_with_any"`
	// MissingCredentialShare は WebACL と名前空間 (atp・acfp) ごとの signal:missing_credential の割合
	// (その名前空間の missing_credential を labels に書いたときだけ)。
	MissingCredentialShare []WAFLabelShare `json:"missing_credential_share,omitempty"`
}

// WAFLabelShare は WebACL と名前空間の、signal:missing_credential の数 (missing) と分母 (total。その名前空間のどれかのラベルが付いた要求か、
// ACFP は作成のパスの印 signal:creation_page の要求)。Share は missing / total (分母が 0 なら null)。
type WAFLabelShare struct {
	WebACL    string   `json:"web_acl"`
	Namespace string   `json:"namespace"`
	Missing   int64    `json:"missing"`
	Total     int64    `json:"total"`
	Share     *float64 `json:"share"`
}

// Summary は報告と doctor の 1 行。
func (w *WAFLabelCoverage) Summary() string {
	s := fmt.Sprintf("WAF のラベル: どれかが付いた日 %d/%d", w.DaysWithAny, w.Days)
	var parts []string
	for _, x := range w.MissingCredentialShare {
		v := "-"
		if x.Share != nil {
			v = fmt.Sprintf("%.2f", *x.Share)
		}
		parts = append(parts, fmt.Sprintf("%s の %s %s (%d/%d)", x.WebACL, x.Namespace, v, x.Missing, x.Total))
	}
	if len(parts) > 0 {
		s += "、missing_credential の割合: " + strings.Join(parts, "、")
	}
	return s
}

// RequestCoverage は request_lines 形式のソースが行を request_id でまとめた結果。
// complete_rate (complete / total。まとめられた割合) が expected 未満、または total が starts の半分未満 (鍵の取り違え) なら、
// そのソースは FORMAT_MISMATCH (FormatCoverage.Code)。
type RequestCoverage struct {
	// Total は request_id の異なりの数。Complete はそのうち最初の行 (送信元とパス) のある数。
	Total        int64    `json:"total"`
	Complete     int64    `json:"complete"`
	CompleteRate *float64 `json:"complete_rate"`
	Expected     float64  `json:"expected"`
	// WithStatus はステータスの取れた数。
	WithStatus int64 `json:"with_status"`
	// Starts は最初の行の数 (集計が数えるリクエストの数)。
	Starts int64 `json:"starts"`
	// Reused は最初の行が 2 つ以上ある request_id の数 (同じ ID の使い回し。項目が混ざる)。
	Reused int64 `json:"request_id_reused"`
	// StartsUntagged は request_id の付かない最初の行の数 (リクエストにまとめられず、どの集計にも入らない)。
	StartsUntagged int64 `json:"starts_untagged"`
	// Users はユーザー ID の付いたリクエストの集計 (request.user_id を書いたソースだけ。ADR 0052)。
	Users *UserCoverage `json:"users,omitempty"`
	// Auth はログインの結果の行 (auth) の集計 (request.auth を書いたソースだけ)。
	Auth *AuthCoverage `json:"auth,omitempty"`
	// Signups は登録の行 (signup) の集計 (request.signup を書いたソースだけ。ADR 0098 の 1 節)。アプリが行を出し始めたかを report で確かめる。
	Signups *SignupCoverage `json:"signups,omitempty"`
	// Traps は罠の当たりの行 (trap) の集計 (request.trap を書いたソースだけ。ADR 0106 の 1 節)。アプリが行を出しているかを report で確かめる。
	Traps *TrapCoverage `json:"traps,omitempty"`
	// Suspensions は凍結の行 (suspension) の集計 (request.suspension を書いたソースだけ。ADR 0106 の 2 節)。アプリが行を出しているかを report で確かめる。
	Suspensions *SuspensionCoverage `json:"suspensions,omitempty"`
}

// SuspensionCoverage は、凍結の行 (suspension) の集計。数は「数えたリクエスト」の単位。
type SuspensionCoverage struct {
	// Events は形に合った凍結の行のある要求の数。ByAction は <action>|<by の種類> ごと (action は lock・release・other、種類は admin・api_key・system・other)。
	Events   int64            `json:"events"`
	ByAction map[string]int64 `json:"by_action,omitempty"`
	// Unknown は action か by の種類が形に合うが知らない値で、other に寄せた数 (アプリが新しい値を出した日)。
	Unknown int64 `json:"unknown"`
	// Invalid は行はあるが、値が形に合わず捨てたリクエストの数。
	Invalid int64 `json:"invalid"`
	// LockWithoutSuspension は罠の lock なのに、同じ要求に system の lock の凍結の行が無い数 (アプリの凍結の失敗か、行の出し忘れ)。
	// 罠の行も読むソースだけ (ほかは出さない)。
	LockWithoutSuspension *int64 `json:"lock_without_suspension,omitempty"`
}

// Summary は人が読む 1 行 (report.md と doctor)。
func (s *SuspensionCoverage) Summary() string {
	out := fmt.Sprintf("凍結 (suspension): %d (%s)、知らない値 %d、形に合わず捨てた %d", s.Events, countsText(s.ByAction), s.Unknown, s.Invalid)
	if s.LockWithoutSuspension != nil {
		out += fmt.Sprintf("、罠の lock に凍結の行が無い %d", *s.LockWithoutSuspension)
	}
	return out
}

// TrapCoverage は、罠の当たりの行 (trap) の集計。数は「数えたリクエスト」の単位。
type TrapCoverage struct {
	// Hits は形に合った罠の当たりの数。ByResult は結果ごと (lock・record・skip・other)。
	Hits     int64            `json:"hits"`
	ByResult map[string]int64 `json:"by_result,omitempty"`
	// Unknown は結果か種類が形に合うが知らない値で、other に寄せた数 (アプリが新しい値を出した日)。
	Unknown int64 `json:"unknown"`
	// Invalid は行はあるが、値が形に合わず捨てたリクエストの数。
	Invalid int64 `json:"invalid"`
}

// Summary は人が読む 1 行 (report.md と doctor)。
func (t *TrapCoverage) Summary() string {
	return fmt.Sprintf("罠 (trap): 当たり %d (%s)、知らない値 %d、形に合わず捨てた %d", t.Hits, countsText(t.ByResult), t.Unknown, t.Invalid)
}

// UserCoverage は、ユーザー ID の付いたリクエストの集計。数は「数えたリクエスト」(RequestCoverage.Starts) の単位。
// with_user が 0 の run では、ユーザー ID の要るチェックは skip される (coverage.checks_skipped に理由が出る)。
// ユーザー ID の要るチェックが見るのは ID の付いたリクエストだけなので、user_rate は「見ている範囲」の広さを表す。
type UserCoverage struct {
	// From は取り方 (request.user_id.from。app_line / debug_sql)。debug_sql は消えうる取り方。
	From string `json:"from"`
	// WithUser は形に合った種類と ID の付いたリクエストの数。UserRate は WithUser / Starts (数えたリクエストが 0 なら null)。
	WithUser int64    `json:"with_user"`
	UserRate *float64 `json:"user_rate"`
	// Kinds は種類ごとの数。
	Kinds map[string]int64 `json:"kinds,omitempty"`
	// WithBy は代わりにログインした操作 (by) の付いた数 (WithUser の内数)。
	WithBy int64 `json:"with_by"`
	// Invalid は行はあるが、値が形 (種類は小文字と _、ID は英数字・_・- の 64 文字まで) に合わず捨てたリクエストの数。
	Invalid int64 `json:"user_id_invalid"`
	// WithState は state (ふつうに使える状態でない利用者。actor の行の state=) の付いた数 (WithUser の内数)。States はその状態ごと。
	// request.user_id に user_state を書いたソースだけ (ADR 0098 の 1 節)。アプリが state= を出し始めたかを report で確かめる。
	WithState *int64           `json:"with_state,omitempty"`
	States    map[string]int64 `json:"states,omitempty"`
}

// SignupCoverage は、登録の行 (signup) の集計。数は「数えたリクエスト」の単位。
type SignupCoverage struct {
	// Success は登録の成功の数。Via は経路ごと (経路の無いものは空の key)。
	Success int64            `json:"success"`
	Via     map[string]int64 `json:"via,omitempty"`
	// By はそのうち担当が作った (by の付いた) 数。
	By int64 `json:"by"`
	// Invalid は行はあるが、値が形に合わず捨てたリクエストの数。
	Invalid int64 `json:"invalid"`
}

// Summary は人が読む 1 行 (report.md と doctor)。
func (s *SignupCoverage) Summary() string {
	return fmt.Sprintf("登録 (signup): 成功 %d (%s)、担当が作った %d、形に合わず捨てた %d", s.Success, countsText(s.Via), s.By, s.Invalid)
}

// StatesSummary は state の付いたリクエストの 1 行 (state を読むソースだけ。読まなければ空)。
func (u *UserCoverage) StatesSummary() string {
	if u.WithState == nil {
		return ""
	}
	return fmt.Sprintf("有効でない利用者 (state) のリクエスト %d (%s)", *u.WithState, countsText(u.States))
}

// AuthCoverage は、ログインの結果の行 (auth) の集計。
type AuthCoverage struct {
	// Success は成功の数。Via は手段ごと (手段の無いものは空の key)。
	Success int64            `json:"success"`
	Via     map[string]int64 `json:"via,omitempty"`
	// Failure は失敗の数。Reasons は理由ごと (理由の無いものは空の key)。
	Failure int64            `json:"failure"`
	Reasons map[string]int64 `json:"reasons,omitempty"`
	// Impersonate は代わりのログインを始めた数。
	Impersonate int64 `json:"impersonate"`
	// Invalid は行はあるが、結果の値が形に合わず捨てたリクエストの数。
	Invalid int64 `json:"invalid"`
}

// Summary は人が読む 1 行 (report.md と doctor)。starts は数えたリクエストの数。
func (u *UserCoverage) Summary(starts int64) string {
	rate := 0.0
	if u.UserRate != nil {
		rate = *u.UserRate
	}
	return fmt.Sprintf("ユーザー ID (%s): 付いたリクエスト %d/%d (割合 %.2f)、種類 %s、代わりのログインの操作 %d、形に合わず捨てた %d",
		u.From, u.WithUser, starts, rate, countsText(u.Kinds), u.WithBy, u.Invalid)
}

// Summary は人が読む 1 行 (report.md と doctor)。
func (a *AuthCoverage) Summary() string {
	return fmt.Sprintf("ログインの結果 (auth): 成功 %d (%s)、失敗 %d (%s)、代わりのログインの開始 %d、形に合わず捨てた %d",
		a.Success, countsText(a.Via), a.Failure, countsText(a.Reasons), a.Impersonate, a.Invalid)
}

// countsText は key ごとの数を key の順に並べる (空の key は「なし」)。
func countsText(m map[string]int64) string {
	if len(m) == 0 {
		return "-"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		name := k
		if name == "" {
			name = "なし"
		}
		parts = append(parts, fmt.Sprintf("%s=%d", name, m[k]))
	}
	return strings.Join(parts, " ")
}

// SkippedCheck は走らなかったチェックと理由。
type SkippedCheck struct {
	Check  string `json:"check"`
	Reason string `json:"reason"`
	// Cause は skip の種類 (ADR 0118)。idle = 設定のせいで動かない (設定が空、または要る記録を出すソースが設定に無い。設定を直すまで毎回同じ)、
	// failed = 要る記録を出すソースがこの回の収集で失敗した、unavailable = collector が取れないと報告した (GuardDuty が無効など)、
	// not_collected = 要る記録を出すソースは設定にあるが、この回の run では読まなかった。古い版が書いた報告には無い (区別なしとして読む)。
	Cause string `json:"cause,omitempty" jsonschema:"enum=idle|failed|unavailable|not_collected"`
}

// JSON は整形済み JSON を返す。
// schema / schema_version は、ここで必ず今の版にする (保存済みの古い報告を読み直して出すときも、出す形は今の版)。
func (r *Report) JSON() ([]byte, error) {
	out := *r
	out.Schema, out.SchemaVersion = ReportSchema, ReportSchemaVersion
	b, err := json.MarshalIndent(&out, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Parse は JSON からレポートを復元する。
func Parse(b []byte) (*Report, error) {
	var r Report
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// PeriodReport は期間レポート (`report --from --to`、月次は `--month`) の report.json。
// 決定 (ADR 0016): 収集も評価もせず、ストア (finding_events / findings / principals / metrics / runs) だけから作る。
type PeriodReport struct {
	// Schema と SchemaVersion はスキーマの名前と版 (ADR 0054。Report と同じ決まり)。
	Schema        string `json:"schema" jsonschema:"const=report-period"`
	SchemaVersion int    `json:"schema_version" jsonschema:"const=1"`
	Kind          string `json:"kind" jsonschema:"const=period"`
	Name          string `json:"name"`
	Period        Period `json:"period"`
	GeneratedAt   string `json:"generated_at"`
	// HistorySince は状態遷移の履歴を記録し始めた時刻。Notes にこれより前は履歴が無いことを書く。
	HistorySince  string          `json:"history_since,omitempty"`
	Notes         []string        `json:"notes"`
	Summary       PeriodSummary   `json:"summary"`
	Events        PeriodEvents    `json:"events"`
	NewPrincipals []PrincipalRow  `json:"new_principals"`
	Open          []Finding       `json:"open"`
	Metrics       MetricTable     `json:"metrics"`
	RunsMissing   []RunProblem    `json:"runs_missing"`
	Profiles      []ProfileRunSum `json:"profiles"`
}

// Period は対象の日付 (UTC、両端を含む)。
type Period struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// PeriodSummary は件数。severity=info は数えない。
type PeriodSummary struct {
	New      int `json:"new"`
	Changed  int `json:"changed"`
	Recurred int `json:"recurred"`
	Resolved int `json:"resolved"`
	// BySeverity は期間内に新規・再発した finding (重複なし) の重大度別件数。
	BySeverity map[string]int `json:"by_severity"`
	// Open は期間の終わりの時点ではなく、レポート生成時点で未対応 (open / acked) の件数。
	Open int `json:"open"`
}

// PeriodEvents は期間内の状態遷移 (時刻順)。
type PeriodEvents struct {
	New      []EventRow `json:"new"`
	Changed  []EventRow `json:"changed"`
	Recurred []EventRow `json:"recurred"`
	Resolved []EventRow `json:"resolved"`
}

// EventRow は状態遷移 1 件。Profile が空なら人の操作 (resolve / approve) か allowlist の編集による解消。
type EventRow struct {
	FindingID string `json:"finding_id"`
	Check     string `json:"check"`
	Key       string `json:"key"`
	Severity  string `json:"severity" jsonschema:"enum=critical|high|medium|low|info"`
	Summary   string `json:"summary"`
	At        string `json:"at"`
	Profile   string `json:"profile,omitempty"`
}

// PrincipalRow は期間内に初めて観測した主体。
type PrincipalRow struct {
	ARN       string `json:"arn"`
	Label     string `json:"label"`
	Kind      string `json:"kind"`
	FirstSeen string `json:"first_seen"`
	Status    string `json:"status"`
}

// MetricTable はアプリ層の日次集計の推移 (日 × 指標、全ソース・全 key の合計)。日は UTC。
type MetricTable struct {
	Metrics []string    `json:"metrics"`
	Rows    []MetricRow `json:"rows"`
}

// MetricRow は 1 日分。Values は Metrics と同じ順。
type MetricRow struct {
	Date   string    `json:"date"`
	Values []float64 `json:"values"`
}

// RunProblem は取れなかった run (partial / failed) か、走らなかった期間 (RUN_MISSED)。
type RunProblem struct {
	Profile string `json:"profile"`
	Kind    string `json:"kind"` // partial / failed / RUN_MISSED
	RunID   string `json:"run_id,omitempty"`
	At      string `json:"at"`              // run の開始時刻、RUN_MISSED なら空いた期間の始まり
	Until   string `json:"until,omitempty"` // RUN_MISSED の空いた期間の終わり
	Detail  string `json:"detail,omitempty"`
}

// ProfileRunSum はプロファイルごとの run の件数。
type ProfileRunSum struct {
	Profile string `json:"profile"`
	Runs    int    `json:"runs"`
	OK      int    `json:"ok"`
	Partial int    `json:"partial"`
	Failed  int    `json:"failed"`
}

// JSON は整形済み JSON を返す。schema / schema_version は、ここで必ず今の版にする。
func (r *PeriodReport) JSON() ([]byte, error) {
	out := *r
	out.Schema, out.SchemaVersion = PeriodReportSchema, PeriodReportSchemaVersion
	b, err := json.MarshalIndent(&out, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Markdown は人向けの期間レポート。
//
// 決定 (ADR 0041。ファズで見つけた): summary と主体の表示はログ由来なので、run の report.md と同じく改行を空白にする (inline)。
// 期間レポートだけ抜けていて、summary の改行で偽の見出しや指摘の行を作れた (report.md は Slack の本文にもなる)。
func (r *PeriodReport) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# arata 期間レポート (%s)\n\n", r.Name)
	fmt.Fprintf(&b, "- 期間: %s 〜 %s (UTC、両端を含む)\n", r.Period.From, r.Period.To)
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "- **注意**: %s\n", n)
	}
	fmt.Fprintf(&b, "- 新規 %d / 変化 %d / 再発 %d / 解消 %d / 未対応の残存 %d (info は数えない)\n", r.Summary.New, r.Summary.Changed, r.Summary.Recurred, r.Summary.Resolved, r.Summary.Open)
	var sevs []string
	for _, s := range []string{"critical", "high", "medium", "low"} {
		if n := r.Summary.BySeverity[s]; n > 0 {
			sevs = append(sevs, fmt.Sprintf("%s %d", s, n))
		}
	}
	if len(sevs) > 0 {
		fmt.Fprintf(&b, "- 期間内に新規・再発した指摘の重大度: %s\n", strings.Join(sevs, " / "))
	}
	b.WriteString("\n")
	eventSection(&b, "新規", r.Events.New)
	eventSection(&b, "再発", r.Events.Recurred)
	eventSection(&b, "変化", r.Events.Changed)
	eventSection(&b, "解消", r.Events.Resolved)

	fmt.Fprintf(&b, "## 新規の主体 (%d)\n\n", len(r.NewPrincipals))
	if len(r.NewPrincipals) == 0 {
		b.WriteString("期間内に初めて観測した主体はありません。\n\n")
	} else {
		b.WriteString("| 主体 | 種類 | 初出 | 状態 |\n|---|---|---|---|\n")
		for _, p := range r.NewPrincipals {
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", inline(p.Label), p.Kind, p.FirstSeen, p.Status)
		}
		b.WriteString("\n")
	}

	fmt.Fprintf(&b, "## 未対応の残存 (%d)\n\n", len(r.Open))
	if len(r.Open) == 0 {
		b.WriteString("未対応 (open / acked) の指摘はありません。\n\n")
	} else {
		for _, f := range r.Open {
			fmt.Fprintf(&b, "- **[%s]** %s `%s` (%s、初出 %s、id %s)\n", f.Severity, inline(f.Summary), f.Check, f.Status, f.FirstSeen, f.ID)
		}
		b.WriteString("\n")
	}

	b.WriteString("## アプリ層の日次推移 (UTC)\n\n")
	if len(r.Metrics.Rows) == 0 {
		b.WriteString("日次集計はありません (cloudwatch-logs ソースが無いか、期間内に集計していない)。\n\n")
	} else {
		fmt.Fprintf(&b, "| 日 | %s |\n|---|%s\n", strings.Join(r.Metrics.Metrics, " | "), strings.Repeat("---:|", len(r.Metrics.Metrics)))
		for _, row := range r.Metrics.Rows {
			vals := make([]string, len(row.Values))
			for i, v := range row.Values {
				vals[i] = fmt.Sprintf("%.0f", v)
			}
			fmt.Fprintf(&b, "| %s | %s |\n", row.Date, strings.Join(vals, " | "))
		}
		b.WriteString("\n")
	}

	b.WriteString("## 実行の状況\n\n")
	if len(r.Profiles) == 0 {
		b.WriteString("期間内に run がありません。\n")
	}
	for _, p := range r.Profiles {
		fmt.Fprintf(&b, "- %s: run %d (ok %d / partial %d / failed %d)\n", p.Profile, p.Runs, p.OK, p.Partial, p.Failed)
	}
	if len(r.RunsMissing) == 0 {
		b.WriteString("- 取れなかった run: なし\n")
	} else {
		b.WriteString("- 取れなかった run:\n")
		for _, m := range r.RunsMissing {
			line := fmt.Sprintf("  - %s `%s` %s", m.Profile, m.Kind, m.At)
			if m.Until != "" {
				line += " 〜 " + m.Until
			}
			if m.Detail != "" {
				line += " (" + m.Detail + ")"
			}
			b.WriteString(line + "\n")
		}
	}
	return b.String()
}

func eventSection(b *strings.Builder, title string, l []EventRow) {
	fmt.Fprintf(b, "## %s (%d)\n\n", title, len(l))
	if len(l) == 0 {
		b.WriteString("ありません。\n\n")
		return
	}
	for _, e := range l {
		by := e.Profile
		if by == "" {
			by = "人の操作 / allowlist"
		}
		fmt.Fprintf(b, "- %s **[%s]** %s `%s` (%s、id %s)\n", e.At, e.Severity, inline(e.Summary), e.Check, by, e.FindingID)
	}
	b.WriteString("\n")
}
