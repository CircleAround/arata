// Package record は collect が出力する正規化レコードの型を定義する。
// 設計書 4-1 の record パッケージに相当する。trail_event / principal_seen (CloudTrail) と metric (Logs Insights の日次集計)。
package record

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// Kind は正規化レコードの種類。チェックは Needs() でこの種類を宣言する。
type Kind string

const (
	KindTrailEvent    Kind = "trail_event"
	KindPrincipalSeen Kind = "principal_seen"
	// 後続 Step で追加する種類 (チェックの Needs 宣言とカバレッジ判定で使う)。
	KindHTTPAccess Kind = "http_access"
	KindWAFAction  Kind = "waf_action"
	// KindHTTPUser はユーザー ID の付いた http のリクエスト (ADR 0051・0052)。ユーザー ID を取り出す設定のあるソースが http_access に加えて出す。
	// ストアに置くのは日次の集計 (metrics の From) だけで、リクエストの行は置かない。
	KindHTTPUser Kind = "http_user"
	// KindHTTPSignup は登録の成功の (1 分, 送り元) ごとの数 (signup_burst のパスで数える形。ADR 0098)。ストアに置くのは日の値 (metrics の From) だけ。
	// http_access と分けるのは、日の頭から読み直すソースでも、この集計だけを時の単位で続きから読ませるため (hourly の run が形式の集計を読み直さない)。
	KindHTTPSignup Kind = "http_signup"
	// KindHTTPDenied は入口の束ごとの拒否の (1 分, 送り元) ごとの数 (endpoint_denied_spike。ADR 0112) と 5xx の数 (endpoint_error_spike。ADR 0145)。クエリ B の行から作り、ストアに置くのは日の値 (metrics の From) だけ。
	// http_signup と分けるのは、束だけを書いたソースでも B を時の単位で続きから読ませ、登録の日の値と別に求められるようにするため。
	KindHTTPDenied Kind = "http_denied"
	// KindHTTPUserActivity は有効でない利用者 (state) の要求の、利用者ごとの数 (user_inactive_access。ADR 0098 の 2 節)。
	// ストアに置くのは日の値 (metrics の From) だけ。http_signup と同じく、クエリ A を時の単位で続きから読むために分ける。
	KindHTTPUserActivity Kind = "http_user_activity"
	// KindWAFClient は WAF のログの、TLS の指紋 (JA4) と User-Agent の名乗りの組ごとの数 (client_mismatch。ADR 0100)。
	// ストアに置くのは日の値 (metrics の From) だけ。wafv2 の集計 (waf_action) と分けるのは、このクエリだけを時の単位で続きから読むため。
	KindWAFClient Kind = "waf_client"
	// KindWAFSignup は WAF のログの、作成のパスの POST と罠の入口の要求の (1 分, 送り元, JA4) ごとの数 (signup_waf。ADR 0106 の 3 節の 3 段目)。
	// ストアに置くのは日の値 (metrics の From) だけ。このクエリだけを時の単位で続きから読むために分ける。
	KindWAFSignup Kind = "waf_signup"
	// KindHTTPDest はアプリの dest の行の (1 分, 送り元, 入口, 宛先の 16 ビットの値) ごとの数 (dest_fanout。ADR 0117)。
	// ストアに置くのは日の値 (metrics の From) だけで、宛先の値は日の値に入れない。クエリ D だけを時の単位で続きから読むために分ける。
	KindHTTPDest Kind = "http_dest"
	// KindHTTPUserIDs は (部品, 利用者, パスの型) ごとの異なる対象 ID の数 (user_id_enumeration.hourly。ADR 0164)。対象 ID は結果の行にも日の値にも入れない。
	// ストアに置くのは日の値 (metrics の From) だけ。http_user と分けるのは、毎時の run に日の頭から読み直す U1 と形式の集計を流させないためと、
	// 日次の U2 の値 (本当の異なり) と部品の和の値を取り違えないため。
	KindHTTPUserIDs Kind = "http_user_ids"
	KindMetric      Kind = "metric"
	KindPostureItem Kind = "posture_item"
	KindGuardDuty   Kind = "guardduty"
	// KindCredentialReport は IAM 認証情報レポートの 1 行 (ユーザー 1 人)。
	KindCredentialReport Kind = "iam_credential_report" // #nosec G101 -- 名前に credential を含むだけの種類の識別子で、秘密の値ではない
	// KindAccessAnalyzer は IAM Access Analyzer の ACTIVE な finding 1 件。
	KindAccessAnalyzer Kind = "access_analyzer"
	// KindWAFConfig は WAFv2 の WebACL の設定 (WebACL 1 件か、その中のルール 1 件)。
	KindWAFConfig Kind = "waf_config"
	// KindUnusedRegionEvent はふだん使わないリージョン (cloudtrail-unused-regions) の書き込み。中身は TrailEvent として events に保存する。
	// 別の種類にするのは、そのソースが失敗したときに unused_region_activity を skip するため (trail_event があるだけで「0 件」と誤らない。ADR 0032)。
	KindUnusedRegionEvent Kind = "unused_region_event"
	// KindCostAnomaly は AWS Cost Anomaly Detection の異常 1 件 (ADR 0032)。
	KindCostAnomaly Kind = "cost_anomaly"
	// KindLogHygiene はアプリのログに残った「載せるべきでない値」の、種類ごとの行数 (ロググループ × 種類で 1 件。値は持たない。ADR 0050)。
	KindLogHygiene Kind = "log_hygiene"
	// KindSnapshotReplaced はスナップショットを (kind, source) 単位で置き換えた印 (raw にだけ書く。ADR 0033)。
	// チェックが読むレコードではない。rebuild が「どの収集で置き換えたか」(0 件の置き換えを含む) を知るために使う。
	KindSnapshotReplaced Kind = "snapshot_replaced"
)

// SnapshotKinds は「窓に依らない今の状態」を表すレコード種類。collector が取るたびに丸ごと置き換えて保存する (ADR 0015)。
var SnapshotKinds = map[Kind]bool{KindCredentialReport: true, KindGuardDuty: true, KindAccessAnalyzer: true, KindPostureItem: true, KindWAFConfig: true, KindCostAnomaly: true, KindLogHygiene: true}

// PrincipalKind は主体の種類。principals.kind に対応する。
type PrincipalKind string

const (
	PrincipalUser        PrincipalKind = "user"
	PrincipalRole        PrincipalKind = "role"
	PrincipalAssumedRole PrincipalKind = "assumed-role"
	PrincipalRoot        PrincipalKind = "root"
	PrincipalService     PrincipalKind = "service"
	PrincipalUnknown     PrincipalKind = "unknown"
)

var accountRootRe = regexp.MustCompile(`^arn:aws[a-z-]*:iam::(\d{12}):root$`)

// ExternalAccount は主体が「外部アカウントそのもの」(arn:aws:iam::NNN:root で、自アカウントの Root ではないもの) なら
// そのアカウント ID を返す。CloudTrail の userIdentity.type が AWSAccount (SaaS 連携のクロスアカウント AssumeRole など) のとき、
// collector はこの形に正規化する。自アカウントの Root は kind=root なので該当しない。
func ExternalAccount(arn string, kind PrincipalKind) (string, bool) {
	if kind == PrincipalRoot {
		return "", false
	}
	m := accountRootRe.FindStringSubmatch(arn)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// PrincipalLabel はレポートの文面に使う主体の表示。外部アカウントの root は「外部アカウント NNN」と書く (決定: 設計書 6 章)。
func PrincipalLabel(arn string, kind PrincipalKind) string {
	if acct, ok := ExternalAccount(arn, kind); ok {
		return "外部アカウント " + acct
	}
	return arn
}

// IdentityAccountOnly は finding の data (`caller_identity`・`principal_identity`) に書く値。
// 主体がアカウントしか分からない (ExternalAccount) ことを表す。主体の種類 (PrincipalKind。`caller_kind` など) とは別の項目にする。
//
// 決定 (設計書 6 章): `arn:aws:iam::NNN:root` はアカウントそのものを指す ARN で、そのアカウントのルートユーザーが使われたことを表さない。
// Key と data の ARN は変えない (既存の ack・既知リスト・approve との一致が外れる) ので、読む側 (人・LLM) が取り違えないよう、
// この値と AccountOnlyLabel の文で「呼び出した主体は記録に無い」ことを明示する。
const IdentityAccountOnly = "account_only"

// AccountOnlyLabel は、アカウントしか分からない主体を見出しに書くときの表記。root・ルートの語を含めない。
// report/schema の AccountOnlyLabel (report.md と通知の表記) と同じ文 (internal/report のテストが確かめる)。
func AccountOnlyLabel(account string) string {
	return "外部アカウント " + account + " (呼び出した主体は記録に無い)"
}

// serviceDomain は AWS のサービス名の形 (`<名前>.amazonaws.com`。小文字の英数字・`.`・`-`)。長さは ServiceName が見る。
const serviceDomain = `[a-z0-9][a-z0-9.-]*\.amazonaws\.com`

var (
	serviceNameRe       = regexp.MustCompile(`^` + serviceDomain + `$`)
	serviceLinkedRoleRe = regexp.MustCompile(`^arn:aws[a-z-]*:iam::\d{12}:role/aws-service-role/(` + serviceDomain + `)/[\w+=,.@-]+$`)
)

// maxServiceName は見出しと data に出すサービス名の長さの上限。
const maxServiceName = 64

// ServiceInternal は CloudTrail が AWS の内部の呼び出しに書く名前 (sourceIPAddress・userAgent・invokedBy)。
const ServiceInternal = "AWS Internal"

// ServiceName は CloudTrail の sourceIPAddress・userIdentity.invokedBy の値が AWS のサービス名なら、その値を返す。
// 決定 (ADR 0037・0041): ログ由来の値なので、見出しと data に出すのは決まった形だけにする。"AWS Internal" か、
// `<名前>.amazonaws.com` (小文字の英数字・`.`・`-`、64 文字まで)。それ以外 (空白・改行・記法の文字を含む値、IP) は受け入れない。
func ServiceName(s string) (string, bool) {
	if s == ServiceInternal || (len(s) <= maxServiceName && serviceNameRe.MatchString(s)) {
		return s, true
	}
	return "", false
}

// ServiceLinkedRole は主体の ARN がサービスリンクロール (`arn:aws:iam::NNN:role/aws-service-role/<サービス名>/<ロール名>`) なら、
// そのサービス名 (ServiceName の形) を返す。`aws-service-role/` のパスは AWS だけが作れる (利用者は付けられない)。
// ロールはそのサービスだけが引き受けられ、利用者が機能を有効にした結果としてサービスが書き込むときに使われる。
func ServiceLinkedRole(arn string) (string, bool) {
	m := serviceLinkedRoleRe.FindStringSubmatch(arn)
	if m == nil || len(m[1]) > maxServiceName {
		return "", false
	}
	return m[1], true
}

// Record は JSONL に書き出す 1 行。
type Record interface {
	RecordKind() Kind
	RecordTime() time.Time
}

// TrailEvent は CloudTrail の「注目イベント」1 件。
// 個人特定値 (氏名・メールアドレス) は入れない。セッション名も落とす。
type TrailEvent struct {
	EventID       string         `json:"event_id"`
	Time          time.Time      `json:"time"`
	Source        string         `json:"source"`
	Name          string         `json:"name"`
	EventSource   string         `json:"event_source"`
	PrincipalARN  string         `json:"principal_arn"`
	PrincipalKind PrincipalKind  `json:"principal_kind"`
	IP            string         `json:"ip,omitempty"`
	Region        string         `json:"region,omitempty"`
	Resource      string         `json:"resource,omitempty"`
	ReadOnly      bool           `json:"read_only"`
	ErrorCode     string         `json:"error_code,omitempty"`
	Data          map[string]any `json:"data,omitempty"`
	// CollectedAt は収集した run の時刻 (engine が付ける)。再走査で遅れて届いたイベントを見分ける (ADR 0013)。
	CollectedAt time.Time `json:"collected_at,omitzero"`
}

func (e TrailEvent) RecordKind() Kind      { return KindTrailEvent }
func (e TrailEvent) RecordTime() time.Time { return e.Time }

// PrincipalSeen は窓内で主体 × IP を観測した事実 (件数付き)。
type PrincipalSeen struct {
	Time      time.Time     `json:"time"` // 窓内の最終観測時刻
	FirstTime time.Time     `json:"first_time"`
	Source    string        `json:"source"`
	ARN       string        `json:"arn"`
	Kind      PrincipalKind `json:"kind"`
	IP        string        `json:"ip,omitempty"`
	Region    string        `json:"region,omitempty"`
	Count     int           `json:"count"`
	// RescanCount は再走査の区間 [ScanFrom, From) の件数 (Count には含めない)。前回の run で数え済みかもしれないので、
	// store は (arn, ip) の行を初めて作るときだけ足す (ADR 0013)。
	RescanCount int `json:"rescan_count,omitempty"`
	// CollectedAt は収集した run の時刻 (engine が付ける)。rebuild が (arn, ip) の行を「最初に」作った記録を決めるのに使う (ADR 0033)。
	// 以前の版で書いた行には無い (ゼロ値)。
	CollectedAt time.Time `json:"collected_at,omitzero"`
}

func (p PrincipalSeen) RecordKind() Kind      { return KindPrincipalSeen }
func (p PrincipalSeen) RecordTime() time.Time { return p.Time }

// Metric は日次集計 1 件 (metrics テーブルの 1 行)。Logs Insights の集計クエリの結果で、生ログは持たない (ADR 0006)。
// From は集計元の正規化レコード種類 (http_access / waf_action)。Key は IP・パス・ルール ID など (個人特定値は入れない)。
//
// 決定: 日付は UTC。同じ (Date, Source, Metric, Key) は後から来た値で置き換える (collector は日の頭から引き直すので、
// 後の値ほど完全)。raw JSONL には追記されるので、rebuild は行順に適用すれば最後の値になる。
type Metric struct {
	Date string `json:"date"` // YYYY-MM-DD (UTC)
	// Hour は時ごとの集計の時 (YYYY-MM-DDTHH、UTC。Date はその日)。空なら日次の集計。
	// 決定 (ADR 0064): 同じ (Hour, Source, Metric, Key) は置き換え、日の値は時の和で作る (ストアの Metrics が日の行として返す)。
	// 主体の活動の集計 (MetricPrincipalSource など) は時ごとにする: 続きだけを集めると、日の頭から引き直さないので「最後に引いた run の件数」で日の値が欠けるため
	Hour   string  `json:"hour,omitempty"`
	Source string  `json:"source"`
	From   Kind    `json:"from"`
	Metric string  `json:"metric"`
	Key    string  `json:"key"`
	Value  float64 `json:"value"`
}

// cloudtrail collector が出す主体の活動の日次集計 (principal_new_source / secret_access。ADR 0027)。Key は ActivityKey の形。
//
// 決定 (ADR 0064): 時ごとの集計 (Metric.Hour) にし、collector は時の頭から引き直す。日の値は時の和で、その日の全件になる
// (前の版は日の行を「最後にその日を引いた run が見た件数」で置き換えていたので下限だった)。前の版が書いた日の行は、時ごとの行の無い日にだけ使う。
const (
	// MetricPrincipalSource は主体 × 送信元 (/24・/48) の件数。
	MetricPrincipalSource = "principal_source"
	// MetricPrincipalSourceWrites はそのうち成功した書き込み (readOnly=false) の件数。0 なら出さない。
	MetricPrincipalSourceWrites = "principal_source_writes"
	// MetricPrincipalSourceRuntimeWrites は MetricPrincipalSourceWrites のうち、実行環境の下回りの書き込み (RuntimeWrite) の件数。0 なら出さない。
	// 決定 (ADR 0083): principal_new_source が、サービスが引き受けるロールのときだけ書き込みから差し引く。足す前の版で集めた日には無く、0 として扱う。
	MetricPrincipalSourceRuntimeWrites = "principal_source_runtime_writes"
	// MetricPrincipalWriteRegion は主体 × リージョンの、成功した書き込みの件数。
	MetricPrincipalWriteRegion = "principal_write_region"
	// MetricPrincipalSigninSession は主体 × aws login のログインのセッション (SigninSessionUUID) の件数 (ADR 0092 の 1 節)。
	// 送信元に依らず、ログインのセッションの載った全部の記録を数える。足す前の版で集めた日には無い。
	MetricPrincipalSigninSession = "principal_signin_session"
)

// runtimeWrites は実行環境 (Lambda など) が関数の代わりに必ず行う書き込みの一覧 (eventSource → eventName)。
// 決定 (ADR 0083): 固定の一覧にし、設定では足せない。足すのは「その操作だけをされても、資格を持ち出した側が得るものが無い」ものに限る
// (ログの置き場所を作るだけで、読み出し・権限・設定は変えない)。user agent や invokedBy では見分けない (名乗れる・付かない)。
var runtimeWrites = map[string]map[string]bool{
	"logs.amazonaws.com": {"CreateLogGroup": true, "CreateLogStream": true},
}

// RuntimeWrite は eventSource・eventName の書き込みが、実行環境の下回りの書き込みかを返す。
func RuntimeWrite(eventSource, name string) bool { return runtimeWrites[eventSource][name] }

// ActivityKey は活動の日次集計の Key (主体 ARN と値を "|" でつなぐ。ARN には "|" が入らない)。
func ActivityKey(arn, v string) string { return arn + "|" + v }

// SplitActivityKey は ActivityKey を分ける。
func SplitActivityKey(k string) (arn, v string, ok bool) {
	i := strings.LastIndex(k, "|")
	if i < 0 {
		return "", "", false
	}
	return k[:i], k[i+1:], true
}

// SourcePrefix は送信元 IP を /24 (IPv4) か /48 (IPv6) のネットワークにする。IP でないもの (サービス名・"AWS Internal") は false。
// 決定: 「初めての送信元」はこの単位で比べる (同じ回線・同じ事業者の近い IP の入れ替わりを新しい送信元にしない。ADR 0027)。
func SourcePrefix(ip string) (string, bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return "", false
	}
	a = a.Unmap()
	bits := 48
	if a.Is4() {
		bits = 24
	}
	p, err := a.Prefix(bits)
	if err != nil {
		return "", false
	}
	return p.String(), true
}

// SourceWidePrefix は SourcePrefix の値 (/24・/48) を、それを含む広い帯 (IPv4 は /16、IPv6 は /32) にする (ADR 0126)。
// 決定: 通すのは SourcePrefix が出す形 (端数の無い /24・/48) だけ。ストアの集計のキーから読む値なので、ほかの形 (もっと広い範囲など) は false にして、
// 重大度を下げる帯が /16・/32 より広がらないようにする。幅は設定にしない (ADR 0126 の 2 節)。
func SourceWidePrefix(prefix string) (string, bool) {
	p, err := netip.ParsePrefix(prefix)
	if err != nil || p.Masked() != p || p.String() != prefix {
		return "", false
	}
	from, to := 48, 32
	if p.Addr().Is4() {
		from, to = 24, 16
	}
	if p.Bits() != from {
		return "", false
	}
	w, err := p.Addr().Prefix(to)
	if err != nil {
		return "", false
	}
	return w.String(), true
}

// DateLayout は Metric.Date の書式。
const DateLayout = "2006-01-02"

// HourLayout は Metric.Hour の書式 (UTC の時。ADR 0064)。
const HourLayout = "2006-01-02T15"

func (m Metric) RecordKind() Kind { return KindMetric }
func (m Metric) RecordTime() time.Time {
	t, _ := time.Parse(DateLayout, m.Date)
	return t
}

// SnapshotItem はスナップショット (SnapshotKinds) の 1 項目。Key は種類の中で項目を一意に決める (ユーザー名、finding ID、姿勢の項目名など)。
// 決定 (ADR 0015): 種類ごとに型を分けず Data に持つ。保存は (kind, source) 単位で丸ごと置き換え、チェックは Data を読む。
// 個人特定値 (メールアドレスなど) は入れない。IAM ユーザー名は主体の識別子として入れる (ARN と同じ扱い)。
type SnapshotItem struct {
	Kind   Kind           `json:"kind"`
	Time   time.Time      `json:"time"` // 取得した時刻
	Source string         `json:"source"`
	Key    string         `json:"key"`
	Data   map[string]any `json:"data"`
}

func (s SnapshotItem) RecordKind() Kind      { return s.Kind }
func (s SnapshotItem) RecordTime() time.Time { return s.Time }

// SnapshotReplaced はスナップショットを置き換えた印 (store.ReplaceSnapshot が raw に書く。ADR 0033)。
// Time は置き換えた収集の時刻 (= その収集の SnapshotItem.Time、snapshot_items.collected_at)、Count は置き換えた項目数 (0 なら空にした)。
// 決定: 失敗した収集の項目も raw には残るので、rebuild は印のある収集の項目だけを表に入れる。
type SnapshotReplaced struct {
	SnapshotKind Kind      `json:"snapshot_kind"`
	Source       string    `json:"source"`
	Time         time.Time `json:"time"`
	Count        int       `json:"count"`
}

func (s SnapshotReplaced) RecordKind() Kind      { return KindSnapshotReplaced }
func (s SnapshotReplaced) RecordTime() time.Time { return s.Time }

// String は Data の文字列値 (無ければ "")。
func (s SnapshotItem) String(k string) string {
	v, _ := s.Data[k].(string)
	return v
}

// Bool は Data の真偽値 (無ければ false)。
func (s SnapshotItem) Bool(k string) bool {
	v, _ := s.Data[k].(bool)
	return v
}

// Number は Data の数値 (JSON から戻すと float64、Go から直接入れると int のことがある)。
func (s SnapshotItem) Number(k string) float64 {
	switch v := s.Data[k].(type) {
	case float64:
		return v
	case int:
		return float64(v)
	case int64:
		return float64(v)
	case int32:
		return float64(v)
	}
	return 0
}

// ErrUnknownKind はこの版が知らない種類の行 (新しい版で書いた raw など)。rebuild は飛ばして件数を出す。
var ErrUnknownKind = errors.New("record: unknown kind")

// Envelope は JSONL 1 行の外枠。
type Envelope struct {
	Kind Kind            `json:"kind"`
	Time time.Time       `json:"time"`
	Data json.RawMessage `json:"data"`
}

// Marshal はレコードを JSONL 1 行 (改行なし) に直列化する。
func Marshal(r Record) ([]byte, error) {
	data, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return json.Marshal(Envelope{Kind: r.RecordKind(), Time: r.RecordTime().UTC(), Data: data})
}

// Unmarshal は JSONL 1 行をレコードに戻す (rebuild 用)。
func Unmarshal(line []byte) (Record, error) {
	var env Envelope
	if err := json.Unmarshal(line, &env); err != nil {
		return nil, err
	}
	switch env.Kind {
	case KindTrailEvent:
		var e TrailEvent
		if err := json.Unmarshal(env.Data, &e); err != nil {
			return nil, err
		}
		return e, nil
	case KindPrincipalSeen:
		var p PrincipalSeen
		if err := json.Unmarshal(env.Data, &p); err != nil {
			return nil, err
		}
		return p, nil
	case KindMetric:
		var m Metric
		if err := json.Unmarshal(env.Data, &m); err != nil {
			return nil, err
		}
		return m, nil
	case KindSnapshotReplaced:
		var m SnapshotReplaced
		if err := json.Unmarshal(env.Data, &m); err != nil {
			return nil, err
		}
		return m, nil
	default:
		if SnapshotKinds[env.Kind] {
			var it SnapshotItem
			if err := json.Unmarshal(env.Data, &it); err != nil {
				return nil, err
			}
			return it, nil
		}
		return nil, fmt.Errorf("%w %q", ErrUnknownKind, env.Kind)
	}
}
