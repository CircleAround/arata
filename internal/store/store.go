// Package store は JSONL 原本 + SQLite 派生の二層ストア (設計書 5 章)。
// Query は読み取り (チェックに渡す)、Store は読み書き全体。
package store

import (
	"context"
	"errors"
	"time"

	"github.com/CircleAround/arata/internal/record"
)

// ErrLocked は別プロセスがストアを掴んでいるときに Open が返す (code: STORE_LOCKED)。
var ErrLocked = errors.New("store: locked by another process")

// Run は runs テーブルの 1 行。
type Run struct {
	ID         string
	Profile    string
	WindowFrom time.Time
	WindowTo   time.Time
	StartedAt  time.Time
	FinishedAt time.Time // ゼロ値 = 未完了
	Status     string    // running / ok / partial / failed
	Stats      map[string]any
}

// 主体の状態 (principals.status)。
const (
	PrincipalUnknown  = "unknown"  // 未承認
	PrincipalApproved = "approved" // allowlist にある
	PrincipalExpired  = "expired"  // allowlist の expires を過ぎた
	PrincipalBaseline = "baseline" // init のベースライン収集で初出 (new_principal の対象外)
)

// Principal は principals テーブルの 1 行。
type Principal struct {
	ARN       string
	Kind      record.PrincipalKind
	FirstSeen time.Time
	LastSeen  time.Time
	Status    string
}

// PrincipalIP は principal_ips テーブルの 1 行。
type PrincipalIP struct {
	ARN       string
	IP        string
	Country   string
	FirstSeen time.Time
	LastSeen  time.Time
	Count     int
}

// finding の状態 (findings.status)。
const (
	FindingOpen     = "open"
	FindingResolved = "resolved"
	FindingAcked    = "acked"
	FindingSnoozed  = "snoozed"
)

// Finding は findings テーブルの 1 行。
type Finding struct {
	ID          string
	Check       string
	Key         string
	Severity    string
	Summary     string
	FirstSeen   time.Time
	LastSeen    time.Time
	LastChanged time.Time
	Status      string
	ReportedAt  time.Time // ゼロ値 = 未報告
	SnoozeUntil time.Time // snoozed のときの期日
	Fingerprint string
	Data        map[string]any
	// SuppressedSeverity は ack / snooze したときの重大度 (ADR 0022)。観測がこれより重くなったら再報告する。open / resolved では空。
	SuppressedSeverity string
	// Evidence は観測した証拠の和 (ADR 0103 の 1 節。checks.Evidence の JSON。ストアは中身を読まない)。空は「まだ作っていない」(schema 12 より前の行)。
	Evidence string
	// SettledEvidence は resolve / snooze の時点の証拠 (片付け済みの証拠。ADR 0103 の 2・3 節)。open・acked では空。
	SettledEvidence string
	// SettledAt は SettledEvidence を書いた時刻 (ゼロ値 = 書いていない)。古い版の resolve の見分けに使う (ADR 0103 の 9 節)。
	SettledAt time.Time
}

// EvidenceUpdate は SetFindingEvidence の 1 件 (engine が data から作った証拠と、片付け済みの証拠)。
type EvidenceUpdate struct {
	ID              string
	Evidence        string
	SettledEvidence string
	SettledAt       time.Time
}

// 人の片付けの操作の名前 (finding_actions の action。ADR 0068)。
const (
	ActionAck     = "ack"
	ActionSnooze  = "snooze"
	ActionResolve = "resolve"
	ActionApprove = "approve"
)

// Action は SetFindingStatus に渡す、人の操作の記録。Name が空なら記録しない。
type Action struct {
	Name   string // ack / snooze / resolve / approve
	By     string // 操作した人 (形は呼び出し側が確かめる)
	Reason string
	Forced bool // --force で守りを越えた (ADR 0068 の 2 節)
}

// FindingAction は finding_actions の 1 行。Severity と StatusBefore は操作したときの値。
type FindingAction struct {
	Seq          int64
	FindingID    string
	Check        string
	Key          string
	Action       string
	By           string
	Reason       string
	Forced       bool
	Severity     string
	StatusBefore string
	SnoozeUntil  time.Time // snooze のときの期日
	// Evidence は操作したときの証拠の和 (ADR 0103 の 9 節)。schema 12 より前の操作と、証拠の無い finding では空。
	Evidence string
	// Summary は操作したときの見出し (#435)。schema 20 より前の操作では空。
	Summary string
	At      time.Time
}

// FindingEvent は finding の状態遷移 1 件 (finding_events)。Severity / Summary / Data はその時点の値。
type FindingEvent struct {
	FindingID string
	Check     string
	Key       string
	Class     string // new / changed / recurred / resolved
	Severity  string
	Summary   string
	At        time.Time
	RunID     string // 人の操作 (resolve / approve) なら空
	Profile   string
	Data      map[string]any
}

// EventFilter は Events の絞り込み。空のフィールドは条件に含めない。
type EventFilter struct {
	Names          []string
	NamePrefixes   []string
	EventSources   []string
	PrincipalKinds []record.PrincipalKind
	WriteOnly      bool // read_only=false のみ
	// Sources は events.source (収集したソースの ID) がこの集合に入るもの、ExcludeSources は入らないもの。
	// 決定 (ADR 0032): ふだん使わないリージョン (cloudtrail-unused-regions) のイベントは unused_region_activity だけが見る。
	// engine が他のチェックに渡す Query は ExcludeSources でそのソースを除く (二重の報告と既存チェックの結果の変化を防ぐ)。
	Sources        []string
	ExcludeSources []string
	// ErrorCodes は error_code がこの集合に入るもの (完全一致)。拒否された呼び出し (access_denied) に使う。
	ErrorCodes []string
	// LateFrom と CollectedSince が両方あれば、[LateFrom, from) のうち collected_at >= CollectedSince のもの
	// (再走査で遅れて届いたイベント。ADR 0013) も返す。
	LateFrom       time.Time
	CollectedSince time.Time
}

// PrincipalFilter は Principals の絞り込み。
type PrincipalFilter struct {
	Statuses []string
}

// MetricFilter は Metrics の絞り込み。日付は YYYY-MM-DD (UTC) で、From / To とも含む。空なら条件に含めない。
type MetricFilter struct {
	Metric  string
	From    string
	To      string
	Sources []string
}

// IPListRow は怪しい IP の一覧の 1 行 (ip_list_days。ADR 0069)。Date は YYYY-MM-DD (UTC)、IP は正規の形 (netip.Addr.String())。
type IPListRow struct {
	Date   string
	Source string
	Reason string
	IP     string
	Count  float64
}

// IPUserRow は IP ごとの、通った要求をした異なる利用者の数の 1 行 (ip_user_days。ADR 0099 の 7 節)。IP は正規の形 (netip.Addr.String())。
type IPUserRow struct {
	Date   string
	Source string
	IP     string
	Users  int
}

// UserIPKeep は利用者の ID と IP の組を残す範囲 (ADR 0131)。日は YYYY-MM-DD (UTC) で、その日以後を残す。
type UserIPKeep struct {
	// From は組を持つ日の値 (user_ip_metrics・multi_source_windows) を残す最初の日。空なら何もしない。
	From string
	// PartsQuery は生の行に組の入る時の部品 (metric_parts) のクエリの名前、PartsFrom は残す最初の日 (空なら消さない)。ほかのクエリの部品には触れない。
	PartsQuery, PartsFrom string
}

// SuspensionEvent は対象 1 つの、ある日の凍結の材料 (ADR 0106 の 2 節)。時刻のゼロは「無い」。
type SuspensionEvent struct {
	ID     string // 対象の利用者の ID
	ByKind string // その日の最初の lock の種類 (admin・api_key・system・other)
	// LockFirst・LockLast はその日の最初と最後の lock、ReleaseLast は最後の release。
	LockFirst, LockLast, ReleaseLast time.Time
}

// SuspensionOpen は開いている (解除されていない) 凍結の 1 行。LockedAt は今の凍結の始まり (始まりの日からの凍結だけ見える)。
type SuspensionOpen struct {
	Source, ID, ByKind string
	LockedAt           time.Time
}

// Query は読み取り側。チェックの Evaluate にはこれだけを渡す。
type Query interface {
	Events(ctx context.Context, from, to time.Time, f EventFilter) ([]record.TrailEvent, error)
	Principals(ctx context.Context, f PrincipalFilter) ([]Principal, error)
	PrincipalIPs(ctx context.Context, arn string) ([]PrincipalIP, error)
	// LastRun は profile の直近の run。statuses が空でなければその状態のものに絞る。
	LastRun(ctx context.Context, profile string, statuses []string) (*Run, error)
	Findings(ctx context.Context, check string, statuses []string) ([]Finding, error)
	// Metrics は日次集計を (date, source, key) の順で返す。利用者の ID と IP の組を持つ値 (record.IsUserIPMetric) は、名前を指定したときだけ返す。
	Metrics(ctx context.Context, f MetricFilter) ([]record.Metric, error)
	// Snapshot は kind の最新のスナップショット (全 source、source → key の順)。一度も取れていなければ空。
	Snapshot(ctx context.Context, kind record.Kind) ([]record.SnapshotItem, error)
	// FindingEvents は [from, to) の状態遷移を時刻順に返す。
	FindingEvents(ctx context.Context, from, to time.Time) ([]FindingEvent, error)
	// Runs は started_at が [from, to) の run を時刻順に返す (init を含む)。
	Runs(ctx context.Context, from, to time.Time) ([]Run, error)
	// FindingActions は 1 つの finding の人の操作の記録を古い順に返す (ADR 0068)。
	FindingActions(ctx context.Context, findingID string) ([]FindingAction, error)
	// LastFindingActions は finding ごとの最後の人の操作 (finding の ID → 記録)。記録の無い finding は含まない。
	LastFindingActions(ctx context.Context) (map[string]FindingAction, error)
	// HistorySince は状態遷移の履歴を記録し始めた時刻 (schema 4 以降の最初の run の開始時刻)。まだ run が無ければゼロ。
	HistorySince(ctx context.Context) (time.Time, error)
	// IPListDays は怪しい IP の一覧の、date が [from, to] の行 (ADR 0069)。空の from / to は条件にしない。
	IPListDays(ctx context.Context, from, to string) ([]IPListRow, error)
	// IPUserDays は IP ごとの利用者の数の、date が [from, to] の行 (ADR 0099 の 7 節)。空の from / to は条件にしない。
	IPUserDays(ctx context.Context, from, to string) ([]IPUserRow, error)
	// MultiWindows は利用者ごとの 60 分の窓と窓ごとの IP の、date が [from, to] の行 (ADR 0129 の 3 節)。空の from / to は条件にしない。
	MultiWindows(ctx context.Context, from, to string) ([]MultiWindowUser, error)
	// OpenSuspensions はソースの開いている凍結 (ID の順) と、表の始まりの日 (まだ無ければ "") を返す (ADR 0106 の 2 節)。
	OpenSuspensions(ctx context.Context, source string) (rows []SuspensionOpen, since string, err error)
	// UserSources はソースの、利用者 users (<kind>:<id>) のいつもの送り元の行 (利用者の並びの順、会社・端末の形の順) と、
	// 表の始まりの時刻 (UNIX 秒。まだ無ければ 0) を返す (ADR 0163 の 2 節)。users が空なら始まりだけ。
	UserSources(ctx context.Context, source string, users []string) (rows []UserSource, since int64, err error)
}

// StatusUpdate は SetFindingStatuses の 1 件 (引数の意味は SetFindingStatus と同じ)。
type StatusUpdate struct {
	ID, Status      string
	SnoozeUntil, At time.Time
	Action          Action
}

// Store は読み書き全体。dir バックエンド (Dir: SQLite + JSONL) と s3 バックエンド (S3: Dir の作業用の複製を出し入れする) が実装する。
type Store interface {
	Query
	BeginRun(ctx context.Context, r Run) error
	FinishRun(ctx context.Context, id, status string, stats map[string]any) error
	// UpdateRun は実行中の run の窓の終わりと stats を更新する (init の進捗)。status は running に戻す。
	UpdateRun(ctx context.Context, id string, windowTo time.Time, stats map[string]any) error
	// AppendRaw は raw/<source>/<YYYY-MM-DD>.jsonl に追記する。
	AppendRaw(ctx context.Context, source string, rec record.Record) error
	// UpsertPrincipalSeen は principals / principal_ips を更新する。initialStatus は新規挿入時のみ使う。
	UpsertPrincipalSeen(ctx context.Context, p record.PrincipalSeen, initialStatus string) error
	SetPrincipalStatus(ctx context.Context, arn, status string) error
	// InsertEvent は event_id が既にあれば何もしない (再収集で重複しない)。
	InsertEvent(ctx context.Context, e record.TrailEvent) error
	// UpsertMetric は (date, source, metric, key) が同じ行を置き換える。
	UpsertMetric(ctx context.Context, m record.Metric) error
	// RecentRuns は完了した run を新しい順に最大 limit 件返す (FORMAT_DRIFT の判定に使う)。
	RecentRuns(ctx context.Context, limit int) ([]Run, error)
	UpsertFinding(ctx context.Context, f Finding) error
	// Finding は ID で 1 件引く。無ければ nil。
	Finding(ctx context.Context, id string) (*Finding, error)
	// SetFindingStatus は人の判断 (approve / ack / snooze / resolve) で状態を変える。snoozeUntil は snoozed のときだけ使う。
	// acked / snoozed にしたときはその時点の重大度を suppressed_severity に記録し、それ以外では空にする。
	// resolved にしたときは finding_events にも resolved を記録する (run_id 空)。
	// act.Name が空でなければ、同じトランザクションで finding_actions に操作を 1 行追記する (ADR 0068)。
	SetFindingStatus(ctx context.Context, id, status string, snoozeUntil, at time.Time, act Action) error
	// SetFindingStatuses は SetFindingStatus を複数の finding に、1 つのトランザクションで行う (全部か無しか)。同じ ID を 2 回含めない。
	SetFindingStatuses(ctx context.Context, ups []StatusUpdate) error
	// SetFindingEvidence は証拠と片付け済みの証拠を書き直す (engine の移行。ADR 0103 の 9 節)。1 つのトランザクションで書く。
	SetFindingEvidence(ctx context.Context, ups []EvidenceUpdate) error
	MarkReported(ctx context.Context, ids []string, at time.Time) error
	// ReplaceSnapshot は (kind, source) のスナップショットを items で丸ごと置き換える (空なら空にする)。
	// 置き換えたら raw に印 (record.SnapshotReplaced) を追記する (rebuild 用。ADR 0033)。項目そのものの raw への追記は呼び出し側 (AppendRaw)。
	ReplaceSnapshot(ctx context.Context, kind record.Kind, source string, items []record.SnapshotItem, at time.Time) error
	// PutParts / Parts は Logs Insights の部分の行 (ADR 0065)。PutParts は (source, query, hour) を丸ごと置き換え、retentionDays より古い日を消す。
	PutParts(ctx context.Context, source, query string, hour time.Time, rows []map[string]string, retentionDays int) error
	Parts(ctx context.Context, source, query string, from, to time.Time) ([]map[string]string, int, error)
	// PutPart / PartSpans は長さ付きの部品 (1 時間か 15 分。ADR 0101 の 1 節)。同じ時間の範囲に別の長さの部品は置けない (ErrPartOverlap)。
	PutPart(ctx context.Context, source, query string, start time.Time, length time.Duration, rows []map[string]string, retentionDays int) error
	PartSpans(ctx context.Context, source, query string, from, to time.Time) ([]PartSpan, error)
	// ReplaceIPListDay は (source, date) の一覧の行を丸ごと置き換え、keepFrom より前の日の行を消す (ADR 0069)。
	ReplaceIPListDay(ctx context.Context, source, date string, rows []IPListRow, keepFrom string) error
	// TouchUsers は date (YYYY-MM-DD) に活動した利用者 (<kind>:<id>) の、date より前の最後の活動の日を返し、最後の活動の日を date に進める (ADR 0098 の 4 節)。
	// 記録が無ければ ""、date より前の日が分からなければ "?" (読み残した前の日を後で読んだとき)。since はこのソースの表の始まりの日 (無ければ date で始める)。
	// keepFrom (空でなければ) より前に最後の活動の日がある行は消す。
	TouchUsers(ctx context.Context, source, date string, users []string, keepFrom string) (prev map[string]string, since string, err error)
	// TouchSignups は date (YYYY-MM-DD) に登録した created (<kind>:<id>) の日を残し (早いほう)、lookup のうち登録の日の残る利用者の日を返す (ADR 0163 の決定の直し)。
	// since はこのソースの登録を、いつから全部残しているか。keepFrom (空でなければ) より前の行は消し、since もそこまで進める。
	TouchSignups(ctx context.Context, source, date string, created, lookup []string, keepFrom string) (dates map[string]string, since string, err error)
	// ReplaceIPUserDay は (source, date) の IP ごとの利用者の数を丸ごと置き換え、keepFrom より前の日の行を消す (ADR 0099 の 7 節)。
	// rows の Date・Source は使わない。形に合わない IP・負の数の行は書かない。
	ReplaceIPUserDay(ctx context.Context, source, date string, rows []IPUserRow, keepFrom string) error
	// ReplaceMultiWindows は (source, date) の窓と IP を丸ごと置き換え、keepFrom より前の日の行を消す (ADR 0129 の 3 節)。users の Date・Source は使わない。
	// ClearMultiWindows は全部消す (使わない設定になったとき)。
	ReplaceMultiWindows(ctx context.Context, source, date string, users []MultiWindowUser, keepFrom string) error
	ClearMultiWindows(ctx context.Context) error
	// ApplySuspensions は日 date の凍結の材料 (ID ごと) を suspension_open に当て、keepFrom (ゼロでなければ) より前に最後の動きのある行を消す (ADR 0106 の 2 節)。
	// 返すのは消した行のうち開いていた (解除されていない) 凍結の数。形に合わない ID・知らない種類の材料は書かない。同じ日を何度当てても、前の日を後から当てても結果は同じ。
	ApplySuspensions(ctx context.Context, source, date string, evs []SuspensionEvent, keepFrom time.Time) (dropped int, err error)
	// TouchUserSources は、ログイン中の要求で見た (利用者, 会社) をいつもの送り元の表に当てる (ADR 0163 の 2 節)。最初と最後の時刻を min / max で進めるだけで、
	// 同じ時を何度当てても、順を入れ替えても同じ行になる。止めた行の first_seen は作らない。形に合わない値は書かない。
	// PutUserSources は、login_followup が決めた行を丸ごと置き換える。どちらも、期限を過ぎた行を全部のソースから消し、書いた利用者の行を上限まで減らす。
	TouchUserSources(ctx context.Context, source string, seen []UserSourceSeen, o UserSourceOptions) error
	PutUserSources(ctx context.Context, rows []UserSource, o UserSourceOptions) error
	// ReadFile は、ストアの場所の直下からの相対 rel のファイルを読む (見張りの一覧。ADR 0166 の 1 節)。書く操作は無い。version は版
	// (S3 の版の ID か、中身の sha256 の先頭 12 桁)。無ければ fs.ErrNotExist、max バイトを超えれば ErrObjectTooLarge。
	ReadFile(ctx context.Context, rel string, max int64) (data []byte, version string, err error)
	// WatchRows は前に読めた見張りの一覧と、その版を返す (ID の順)。1 度も読めていなければ ok = false (読めた一覧が空なのとは違う)。
	WatchRows(ctx context.Context) (rows []WatchRow, version string, ok bool, err error)
	// PutWatchRows は前に読めた一覧を丸ごと置き換える。
	PutWatchRows(ctx context.Context, rows []WatchRow, version string) error
	// ExpireWatchRows は期限が before 以前の行を消す。
	ExpireWatchRows(ctx context.Context, before time.Time) error
	// PrepareUserIPs は、前の版が metrics に書いた組のうち期限内で、まだ記録の無い日の分を user_ip_metrics へ写し、期限を過ぎた組を
	// 全部のソースから消す (ADR 0131)。metrics と raw に残る前の版の組は消さない。
	PrepareUserIPs(ctx context.Context, k UserIPKeep) error
	// AddFindingEvents は状態遷移を追記する。
	AddFindingEvents(ctx context.Context, evs []FindingEvent) error
	// Path はストアのファイルがあるローカルのディレクトリ (s3 では一時ディレクトリ)。
	Path() string
	// Commit は書き込みを確定する。書き込み系のコマンドが成功したときだけ呼ぶ。dir では何もしない。
	// s3 では S3 へ書き戻し、以後は読み書きできない (Close だけ)。呼ばずに Close すれば S3 は開始前のまま。
	// 別の実行が先に書いていたら ErrConflict で、何も上書きしない。
	Commit(ctx context.Context) error
	Close() error
}
