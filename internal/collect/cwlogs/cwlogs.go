package cwlogs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"

	"github.com/CircleAround/arata/internal/codes"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// API は SDK クライアントのうち使う部分。テストではフェイク (cwlogstest) を注入する。
type API interface {
	StartQuery(ctx context.Context, params *cwl.StartQueryInput, optFns ...func(*cwl.Options)) (*cwl.StartQueryOutput, error)
	GetQueryResults(ctx context.Context, params *cwl.GetQueryResultsInput, optFns ...func(*cwl.Options)) (*cwl.GetQueryResultsOutput, error)
	StopQuery(ctx context.Context, params *cwl.StopQueryInput, optFns ...func(*cwl.Options)) (*cwl.StopQueryOutput, error)
	DescribeLogGroups(ctx context.Context, params *cwl.DescribeLogGroupsInput, optFns ...func(*cwl.Options)) (*cwl.DescribeLogGroupsOutput, error)
}

// IAM action (doctor が列挙し、ACCESS_DENIED に添える)。
const (
	ActionStartQuery        = "logs:StartQuery"
	ActionGetQueryResults   = "logs:GetQueryResults"
	ActionStopQuery         = "logs:StopQuery"
	ActionDescribeLogGroups = "logs:DescribeLogGroups"
)

// RequiredActions は cloudwatch-logs ソースに必要な IAM action。
var RequiredActions = []string{ActionDescribeLogGroups, ActionStartQuery, ActionGetQueryResults, ActionStopQuery}

const (
	// SampleLines は FORMAT_MISMATCH に添えるサンプルの最大行数。
	SampleLines = 3
	// maxStartRetries は同時実行上限 (LimitExceededException) に当たった時の再試行回数。
	maxStartRetries = 5
	// DefaultMaxWait は 1 クエリの完了を待つ上限。超えたら StopQuery して QUERY_LIMIT。
	DefaultMaxWait = 15 * time.Minute
)

// Collector は cloudwatch-logs ソース 1 つ分。
type Collector struct {
	src     config.Source
	prof    Profile
	checks  config.Checks
	api     API
	Sleep   func(ctx context.Context, d time.Duration) error
	Logger  *slog.Logger
	MaxWait time.Duration
	// Now は保持期間の判定に使う今。
	Now func() time.Time

	stats      *collect.FormatStats
	scanned    float64
	partReread rereadState     // この収集の、定義の違う部品の読み直し (partdef.go)
	lags       []record.Metric // この収集で読んだ部品ごとの、行が届くまでの遅れの最大 (ingestlag.go)
	// uses はこの収集で流したクエリの名前ごとの記録 (流した順。querystats.go)。current はいま流しているクエリの記録 (無ければ nil)。
	uses    []*queryUse
	current *queryUse
	// clock はクエリにかかった時間を測る時計 (Now は保持期間の判定に使うので分ける)。
	clock func() time.Time
	// group はロググループの作成時刻と保持期間 (DescribeLogGroups から 1 回だけ引く。取れなければ nil で範囲を判定しない)。
	group       *types.LogGroup
	groupLoaded bool
	// HygieneFrom は log_hygiene の範囲の始まり (ゼロなら窓の From)。engine が run の窓の始まりを渡す。
	// 決定 (ADR 0050): 範囲は run の窓 (weekly なら 7 日)。失敗したソースの追いつき (ADR 0038) の分は足さない: 状態を見るチェックなので
	// 追いつく必要が無く、足すと読み取りが倍になって max_scan_gb を超え、失敗が続く (1 度の失敗から抜けられなくなる)。
	HygieneFrom time.Time
	// selected は Select で絞った、この収集で出す種類 (nil なら形式の集計だけ)。
	selected map[record.Kind]bool
	// Parts は時の単位で読むソース (collect: hourly) の部分の行の置き場所 (engine がストアを渡す。ADR 0065)。nil なら日の頭から読み直す。
	Parts PartStore
	// IPList は怪しい IP の一覧 (ADR 0069) の元の日の値 (waf_block_ip_suspect・waf_allow_probe_ip) を出すか (engine が ip_list: を見て決める)。
	IPList bool
	// PartRetentionDays は部分の行を残す日数 (0 なら DefaultPartRetentionDays)。
	PartRetentionDays int
	// LastSeen は利用者の最後の活動の日 (user_last_seen。ADR 0098 の 4 節) の置き場所 (engine がストアを渡す)。nil なら書き添えず、D は「分からない」。
	LastSeen LastSeenStore
	// Signups は登録の日 (user_signups。ADR 0163 の決定の直し) の置き場所 (engine がストアを渡す)。nil なら、記録の無い利用者の休眠は「分からない」。
	Signups SignupStore
	// Sources はいつもの送り元の表 (user_sources。ADR 0163 の 2 節) の置き場所 (engine がストアを渡す)。nil なら、ログイン中の要求を表に当てない。
	// SourceOrgs は会社と国の表 (ip_orgs。読めなければ nil で、その回は当てない)。SourceOptions は保持の期間と利用者ごとの行の上限。
	Sources       UserSourceStore
	SourceOrgs    sourceOrgs
	SourceOptions store.UserSourceOptions
	// LastSeenRetentionDays は user_last_seen を残す日数 (retention.user_last_seen。0 なら消さない)。
	LastSeenRetentionDays int
	// IPUsers は IP ごとの利用者の数 (ip_user_days。ADR 0099 の 7 節) の置き場所 (engine がストアを渡す)。nil なら書かない。
	IPUsers IPUserStore
	// Suspensions は凍結の状態 (suspension_open。ADR 0106 の 2 節) の置き場所 (engine がストアを渡す)。nil なら書かない。
	Suspensions SuspensionStore
	// SuspensionRetentionDays は suspension_open を残す日数 (retention.suspension_open。0 なら消さない)。
	SuspensionRetentionDays int
	// IPUsersRetentionDays は ip_user_days を残す日数 (retention.ip_user_days。0 なら消さない)。
	IPUsersRetentionDays int
	// MultiCount は user_multi_source の広い送り元の数え方 (allowlist の source_ips と中継。engine がチェックと同じ物を渡す)。日の値に残す窓を選ぶのに使う。
	MultiCount MultiCounter
	// MultiWindows は利用者ごとの 60 分の窓と IP の置き場所 (ADR 0129 の 3 節)。engine は組織と国の判定を使う設定のときだけ渡す。nil なら残さない。
	MultiWindows MultiWindowStore
	// Country は送り元の国 (2 文字の英大文字。引けなければ空) を引く (user_watch。ADR 0144)。engine は ip_orgs の表から渡す。nil ならどれも「分からない」。
	Country func(netip.Addr) string
	// readFrom は時の単位で読む収集の、読んでいる範囲の始まりの日 (部分の行をその日より前だけ消す)。
	readFrom time.Time
	// coveredTo は時の単位で読んだ終わり (CoveredTo)。limited は max_collect で止めたか (Limited)。
	coveredTo time.Time
	limited   bool
	// cutDays は、日の頭から読む読み方で行数の上限に当たった日 (クエリの名前 → 日。ADR 0181)。
	cutDays map[string]map[string]bool
	// signupTruncated は B (signup_burst のパスで数える形。signup.go) が行数の上限に当たった時があったか。
	signupTruncated bool
	// resetFlowTruncated は C (再設定の流れの段。resetflow.go) が行数の上限に当たった時があったか。
	resetFlowTruncated bool
	// destTruncated は D (送り元ごとの宛先の数。dest.go) が行数の上限に当たった時があったか。
	destTruncated bool
	// activityTruncated は A (user_activity。activity.go) が行数の上限に当たった時があったか。
	activityTruncated bool
	// Write は、番号の無い書き込みを送り元で数えるときの口と線 (ADR 0154。writeip.go)。nil なら数えない (A の文も変わらない)。
	Write *WritePlan
	// Watch は見張りの一覧 (ADR 0166) の、このソースで作る材料 (engine が渡す)。nil なら作らない (A の文はどちらでも同じ)。
	Watch *WatchPlan
	// writeIPTruncated は write_ip (利用者を読まないソースの書き込み。writeip.go) が行数の上限に当たった時があったか。
	writeIPTruncated bool
	// clientTruncated は client_mix (client.go) が行数の上限に当たった時があったか。
	clientTruncated bool
	// ClientAllowed は allowlist の client_fingerprints に (JA4, 系統) があるか (止める案の IP を引かない組。client_ip.go)。nil なら無い。
	ClientAllowed func(fp, family string, at time.Time) bool
	// SourceGroup は送り元のまとまり (ADR 0115。再設定の後のアカウントの変更の日の値の key)。engine が ip_ranges の表から渡す。
	// nil なら中継を引かない (IPv4 は /24、IPv6 は /64)。チェックの側は同じ表で再設定の送り元のまとまりを決めるので、渡さないと中継の再設定は別のまとまりに見える (強いまま。安全側)
	SourceGroup func(netip.Addr) string
	// GroupWith は長さを選べるまとまり (ADR 0150 の「別の場所」)。engine が ip_ranges の表から渡す。nil なら中継を引かない。
	GroupWith func(ip netip.Addr, v4, v6 int) string
	// DeniedSource は束の拒否の送り元の数え方 (ADR 0112 の 4 節): allowlist の source_ips は ok = false (数えない)、shared_sources は
	// その範囲を 1 つの送り元として返す。nil なら IP そのもの。日の値に IP を残さないので収集の側で当てる (denied.go)。
	DeniedSource func(ip string, at time.Time) (key string, ok bool)
	// DestGroup は dest_fanout の送り元のまとまり (ADR 0117 の 5 節): allowlist の source_ips・shared_sources・中継の出口は ok = false
	// (まとまりにしない。IP ごとには数える)。nil なら IPv4 の /24・IPv6 の /64 (dest.go の defaultDestGroup)。
	DestGroup func(ip netip.Addr, at time.Time) (group string, ok bool)
}

// 問い合わせ範囲が Insights に拒否される理由 (FormatStats.OutOfRange)。
const (
	OutOfRangeBeforeCreation = "before_log_group_creation"
	OutOfRangeRetention      = "beyond_retention"
)

// ErrOutOfRange は問い合わせの終わりがロググループの作成時刻より前、または保持期間より古いため問い合わせなかったことを表す。
var ErrOutOfRange = errors.New("query range is outside the log group's lifetime")

var (
	_ collect.Collector      = (*Collector)(nil)
	_ collect.FormatReporter = (*Collector)(nil)
)

// New は collector を作る。checks はアプリ層チェックの設定 (集計クエリのパス・ステータスに使う)。
func New(src config.Source, checks config.Checks, api API) (*Collector, error) {
	p, err := ProfileFor(src)
	if err != nil {
		return nil, err
	}
	return &Collector{src: src, prof: p, checks: checks, api: api, Sleep: sleepFor, Now: time.Now, clock: time.Now,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), MaxWait: DefaultMaxWait, Write: WritePlanOf(checks, src.ID)}, nil
}

func sleepFor(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (c *Collector) ID() string       { return c.src.ID }
func (c *Collector) Profile() Profile { return c.prof }

// Yields はこの収集で出す種類。既定は形式の集計 (http_access / waf_action) だけで、log_hygiene は Select で求められたときだけ出す。
func (c *Collector) Yields() []record.Kind {
	var out []record.Kind
	if c.formatSelected() {
		out = append(out, c.prof.Yields)
		// ユーザー ID を取り出す設定のあるソースは http_user も出す (ADR 0051 の 2 節。0 件の run は Unavailable で外す)。
		// yields: http_user のソースは http_user だけ (ADR 0075)
		if c.userConfigured() && c.prof.Yields != record.KindHTTPUser {
			out = append(out, record.KindHTTPUser)
		}
	}
	if c.hygieneSelected() {
		out = append(out, record.KindLogHygiene)
	}
	if c.signupSelected() {
		out = append(out, record.KindHTTPSignup)
	}
	if c.deniedSelected() {
		out = append(out, record.KindHTTPDenied)
	}
	// A (ADR 0098 の 2 節・3 節) から出す種類
	inactive, signup := c.activityKinds()
	// yields: http_user_activity のソース (ADR 0154) は、形式の種類として上で足してある
	if (inactive || c.activityMulti() || c.activityTrap() || c.resetFlowSelected() || c.writeIPSelected()) && !slices.Contains(out, record.KindHTTPUserActivity) {
		out = append(out, record.KindHTTPUserActivity)
	}
	if signup {
		out = append(out, record.KindHTTPSignup)
	}
	if c.clientSelected() {
		out = append(out, record.KindWAFClient)
	}
	if c.signupWAFSelected() {
		out = append(out, record.KindWAFSignup)
	}
	if c.destSelected() {
		out = append(out, record.KindHTTPDest)
	}
	if c.userIDHoursSelected() {
		out = append(out, record.KindHTTPUserIDs)
	}
	return out
}

// Select はこの収集で出す種類を、needs (プロファイルのチェックが必要とする種類) にあるものだけに絞る。
//
// 決定 (ADR 0050): 1 つのソースが形式の集計と log_hygiene の両方を出せる。weekly の run は衛生のクエリだけを、daily の run は
// 今までどおりの集計だけを流す (必要としない側のクエリを流さず、そのスナップショット・日次集計も置き換えない)。
// Select しない収集 (collect・init) は log_hygiene を流さない: 過去の期間を区切って引く用途で、状態のスナップショットを古い期間の値で置き換えないため。
func (c *Collector) Select(needs map[record.Kind]bool) {
	c.selected = map[record.Kind]bool{}
	for k, v := range needs {
		c.selected[k] = v
	}
}

func (c *Collector) formatSelected() bool {
	return c.prof.Yields != "" && c.prof.Yields != record.KindHTTPUserActivity && (c.selected == nil || c.selected[c.prof.Yields] || (c.userConfigured() && c.selected[record.KindHTTPUser]))
}

func (c *Collector) hygieneSelected() bool {
	return c.selected[record.KindLogHygiene] && c.hygieneCovered()
}

// DoctorJA4・DoctorIPs は、結果の値から文を作るクエリ (client_ip・waf_listed) を doctor が検査するときに入れる架空の値 (文書用)。
// 文の形 (head・tail・区切り) は収集と同じ関数で作る。
const DoctorJA4 = "t13d0000h2_000000000000_000000000000"

var DoctorIPs = []string{"192.0.2.1", "2001:db8::1"}

// Queries は Collect が流すクエリ (名前 → クエリ。doctor の構文検査用)。サンプルは含まない。
// client_ip (止める案の IP) は、系統ごとに DoctorJA4 で作った文を client_ip/<系統> の名前で入れる。
// waf_listed は ip_list の設定で流すので含まない (DoctorListedQuery)。
func (c *Collector) Queries() map[string]string {
	out := map[string]string{}
	if c.hygieneCovered() {
		if q, _, err := HygieneQuery(c.src, c.checks.LogHygiene); err == nil {
			out["log_hygiene"] = q
		}
	}
	if c.prof.Yields == "" {
		return out
	}
	if c.signupCovered() || c.deniedCovered() { // 収集が流す文 (束の拒否・5xx の行と並べ替えの式を含む) をそのまま検査する
		if q, err := BQuery(c.prof, c.src.ID, c.checks); err == nil {
			out[q.Name] = withIngestLag(q).Query
		}
	}
	if c.activityCovered() {
		if q, err := c.activityQuery(); err == nil {
			out[q.Name] = withIngestLag(q).Query
		}
	}
	if c.writeIPCovered() {
		if q, err := WriteIPQuery(c.prof); err == nil {
			out[q.Name] = withIngestLag(q).Query
		}
	}
	if c.resetFlowCovered() {
		if q, err := ResetFlowQuery(c.prof, c.checks.UserInactiveAccess.Flow); err == nil {
			out[q.Name] = q.Query
		}
	}
	if c.clientCovered() {
		if q, err := ClientMixQuery(c.prof, c.checks); err == nil {
			out[q.Name] = q.Query
		}
		for _, f := range c.checks.ClientMismatch.Families {
			if q, err := ClientIPQuery(c.prof, c.checks, f, []string{DoctorJA4}); err == nil {
				out[ClientIPPartsQuery+"/"+f.Name] = q
			}
		}
	}
	if c.HarvestCovered() {
		if q, err := PageHarvestQuery(c.prof, c.checks); err == nil {
			out[HarvestPartsQuery] = q
		}
	}
	if c.signupWAFCovered() {
		if q, err := SignupWAFQuery(c.prof, c.checks); err == nil {
			out[q.Name] = q.Query
		}
	}
	if c.destCovered() {
		if q, err := DestQuery(c.prof, c.src.Request); err == nil {
			out[q.Name] = q.Query
		}
	}
	if c.userIDHoursCovered() {
		q := UserIDHoursQuery(c.prof, c.checks)
		out[q.Name] = q.Query
	}
	for _, q := range c.queries() {
		out[q.Name] = q.Query
	}
	if c.prof.Yields == record.KindWAFAction {
		out["waf_ip_rate"] = WAFRateQuery(c.prof, c.checks)
		if c.src.CollectHourly() {
			out["waf_ip_rate"] = WAFRateHistQuery(out["waf_ip_rate"])
		}
	}
	return out
}

// queries は Collect が範囲全体に流すクエリ (解釈率を含む。順番どおり。レートは含まない)。
// 時の単位で読むソースは、日の軸を時の軸にする (ADR 0065)。
func (c *Collector) queries() []MergedQuery {
	qs := c.dayQueries()
	if c.src.CollectHourly() {
		for i := range qs {
			qs[i].Query = hourlyQuery(qs[i].Query)
		}
		if len(qs) > 0 {
			qs[0] = withIngestLag(qs[0]) // 全行を読む 1 本目だけで測る (ADR 0189)
		}
	}
	return qs
}

func (c *Collector) dayQueries() []MergedQuery {
	return append(c.formatQueries(), c.userQueries()...)
}

// formatQueries はソースの形式の集計 (解釈率が先頭)。
// 決定 (ADR 0097): stream_prefix のあるソースは、解釈率のクエリだけを印を付けたプロファイル (marked) で作る (stream.go)。
func (c *Collector) formatQueries() []MergedQuery {
	qs := c.formatQueriesOf(c.prof)
	if m := c.prof.marked(); m.streamAxis && len(qs) > 0 {
		qs[0] = c.formatQueriesOf(m)[0]
		// 部分の行 (ADR 0065) の名前を変える: 前の版が残した印の無い行を、外の行と取り違えない (その日は頭から読み直す)
		qs[0].Name += streamPartSuffix
	}
	return qs
}

func (c *Collector) formatQueriesOf(p Profile) []MergedQuery {
	switch p.Yields {
	case record.KindWAFAction:
		qs := WAFQueries(p, c.checks)
		if w, ok := c.wafLabels(); ok {
			qs[0].Query = withWAFLabels(qs[0].Query, w)
		}
		if marks := c.expectMarks(); len(marks) > 0 {
			qs[0] = withWAFExpect(p.StripPrefix, qs[0], marks)
		}
		return qs
	case record.KindHTTPUserActivity:
		// 決定 (ADR 0154): 番号の無い書き込みの集計だけを出すソースは、形式のクエリ (解釈率・http_access の集計) を 1 本も流さない。
		// 流すのは write_ip の問い合わせ 1 本だけ (writeip.go)。解釈率は測らない (限界。量の急落は source_volume_drop が見る)
		return nil
	case record.KindHTTPUser:
		// 決定 (ADR 0075): http_user だけを出すソースは、解釈率のクエリ (ユーザー ID と auth の割合を 2 段目の軸で数える) の 1 本だけ。
		// http_access の集計は入口のアクセスログの側が出すので、探索パスの印も付けない (checks を渡さない)
		return []MergedQuery{{Name: httpLines, Query: HTTPLinesQuery(p, config.Checks{}), Bin: p.binName("day")}}
	case record.KindHTTPAccess:
		qs := []MergedQuery{
			{Name: httpLines, Query: HTTPLinesQuery(p, c.checks), Metrics: []string{MetricProbePaths}, Bin: p.binName("day")},
			{Name: httpHits, Query: HTTPHitsQuery(p, c.checks), Metrics: []string{MetricSignInFailures, MetricProbeHits, MetricRateLimited}, Bin: p.binName("day")},
		}
		if q, ok := EndpointsQuery(p, c.src.ID, c.checks.EndpointAbuse); ok {
			qs = append(qs, q)
		}
		return qs
	}
	return []MergedQuery{{Name: MetricLinesTotal, Query: LinesQuery(p)}}
}

// SetLogGroup は DescribeLogGroups で引き済みのロググループを渡す (doctor が同じ API を 2 回呼ばないため)。
func (c *Collector) SetLogGroup(g types.LogGroup) {
	c.group, c.groupLoaded = &g, true
}

// loadGroup はロググループの作成時刻と保持期間を引く。失敗・見つからないときは WARN を出し、範囲を判定しない (従来どおり問い合わせる)。
func (c *Collector) loadGroup(ctx context.Context) {
	if c.groupLoaded {
		return
	}
	c.groupLoaded = true
	// 名前の前方一致で引くと、完全一致の名前は最も短いので名前順の先頭のページに入る
	out, err := c.api.DescribeLogGroups(ctx, &cwl.DescribeLogGroupsInput{LogGroupNamePrefix: aws.String(c.src.LogGroup)})
	if err != nil {
		c.Logger.Warn("failed to describe log group; querying without range check", "code", codes.LogGroupUnverified, "source", c.src.ID, "log_group", c.src.LogGroup,
			"action", ActionDescribeLogGroups, "error", err.Error())
		return
	}
	for _, g := range out.LogGroups {
		if aws.ToString(g.LogGroupName) == c.src.LogGroup {
			g := g
			c.group = &g
			return
		}
	}
	c.Logger.Warn("log group not found by DescribeLogGroups; querying without range check", "code", codes.LogGroupUnverified, "source", c.src.ID, "log_group", c.src.LogGroup)
}

// queryRange は [from, to) を Insights が受け付ける範囲にする。
//
// 決定: Insights は問い合わせの終わり (EndTime) がロググループの作成時刻より前、または保持期間 (今 - retentionInDays) より古いと
// MalformedQueryException で拒否する。始まりがそれより前でも終わりが範囲内なら受理される (2026-11 に実 AWS で確認)。
// そこで判定は終わりだけで行い、外れていれば reason を返して問い合わせない (データなし。エラーにしない)。
// 始まりは作成時刻までは寄せる (作成前のデータは無いので結果は同じ)。保持期間の境界には寄せない
// (日次集計は後の値で置き換えるので、日の頭を寄せると完全な日の値を一部だけの値で上書きし得る)。
func (c *Collector) queryRange(ctx context.Context, from, to time.Time) (time.Time, string) {
	c.loadGroup(ctx)
	if c.group == nil {
		return from, ""
	}
	end := time.Unix(to.Unix()-1, 0) // start() の EndTime と同じ
	if ms := aws.ToInt64(c.group.CreationTime); ms > 0 {
		created := time.UnixMilli(ms)
		if end.Before(created) {
			return from, OutOfRangeBeforeCreation
		}
		if from.Before(created) {
			from = created
		}
	}
	if days := aws.ToInt32(c.group.RetentionInDays); days > 0 && end.Before(c.Now().Add(-time.Duration(days)*24*time.Hour)) {
		return from, OutOfRangeRetention
	}
	return from, ""
}

// Scanned はこの collector がこれまでに Insights でスキャンした量 (バイト。Statistics.BytesScanned の合計)。doctor の費用の見積もりに使う。
func (c *Collector) Scanned() float64 { return c.scanned }

// QueryCount は 1 回の Collect で流すクエリの本数 (解釈率 + 集計。範囲全体のスキャン量で何本分かを表す。
// 日ごとに分けて流すクエリ・行数の上限で分けたクエリも 1 本と数える)。
func (c *Collector) QueryCount() int {
	if c.prof.Yields == "" {
		return 0
	}
	n := len(c.queries())
	if c.prof.Yields == record.KindWAFAction {
		n++ // レート
	}
	if c.signupCovered() || c.deniedCovered() {
		n++ // signup_burst・endpoint_denied_spike の B (時の単位で続きから読むので、1 日に読む量は 1 日分。ADR 0098 の 5 節)
	}
	if c.activityCovered() {
		n++ // A (同じく時の単位で続きから読む)
	}
	if c.writeIPCovered() {
		n++ // 利用者を読まないソースの書き込み (同じく時の単位で続きから読む。ADR 0154)
	}
	if c.resetFlowCovered() {
		n++ // C (再設定の流れの段。同じく時の単位で続きから読む。ADR 0107 の追記)
	}
	if c.clientCovered() {
		n++ // client_mix (同じく時の単位で続きから読む。ADR 0100 の 7 節)
	}
	if c.signupWAFCovered() {
		n++ // signup_waf (同じく時の単位で続きから読む。ADR 0106 の 3 節)
	}
	if c.destCovered() {
		n++ // D (送り元ごとの宛先の数。同じく時の単位で続きから読む。ADR 0117 の 4 節)
	}
	if c.userIDHoursCovered() {
		n++ // 時の部品の U2 (日次の U2 の代わり。ADR 0164 の 1 節)
	}
	return n
}

// FormatStats は直近の Collect で計測した解釈率。計測前なら nil。
func (c *Collector) FormatStats() *collect.FormatStats { return c.stats }

// DayStart は t の UTC の 0 時。
func DayStart(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
}

// Collect は窓の始まり (再走査を含む w.Start()) を含む日の 0 時 (UTC) から窓の終わりまでを集計し、日次の metric を出す。
//
// 決定: 日次集計を置き換えで保存するため、問い合わせは日の頭からにする (同じ日を何度引いても後の値ほど完全で、重複加算しない)。
// その代わり 1 回のスキャンは最大で窓 + 24h になる。
// 解釈率は最初のクエリ (集計とまとめたもの) で測り、expected_match_rate を下回ったら残りのクエリを流さず、metrics も出さずに
// FORMAT_MISMATCH を返す (誤った集計で平常帯を汚さないため)。
// 決定 (ADR 0031): 集計はソースごとに数本にまとめる (MergedQuery)。
// 決定 (ADR 0050): log_hygiene を求められていれば (Select)、最後に衛生のクエリを 1 本流す (hygiene.go)。どちらかが失敗すればソースの失敗。
func (c *Collector) Collect(ctx context.Context, w collect.Window, sink collect.RecordSink) (err error) {
	c.lags = nil
	defer func() {
		if e := c.emitLags(ctx, sink); err == nil {
			err = e
		}
	}()
	c.scanned, c.partReread = 0, rereadState{}
	c.stats, c.uses = nil, nil
	defer c.finishQueries()
	defer c.finishReread()
	if c.formatSelected() {
		if err := c.collectFormat(ctx, w, sink); err != nil {
			return err
		}
		if err := c.collectEarly(ctx, w, sink); err != nil {
			return err
		}
	}
	// 決定 (ADR 0098 の 5 節): signup_burst の B は、ソースの読み方に依らず時の単位で続きから読む (signup.go)。
	// endpoint_denied_spike の束の拒否も同じ B の行から作る (ADR 0112 の 2 節。denied.go)
	if c.signupSelected() || c.deniedSelected() {
		if err := c.collectSignup(ctx, w, sink); err != nil {
			return err
		}
	}
	// A も同じく時の単位で続きから読む (activity.go)
	if c.activitySelected() {
		if err := c.collectActivity(ctx, w, sink); err != nil {
			return err
		}
	}
	// 利用者を読まないソースの書き込み (ADR 0154 の (b)) も時の単位で続きから読む (writeip.go)
	if c.writeIPSelected() {
		if err := c.collectWriteIP(ctx, w, sink); err != nil {
			return err
		}
	}
	// C (ADR 0107) も時の単位で続きから読む (resetflow.go)
	if c.resetFlowSelected() {
		if err := c.collectResetFlow(ctx, w, sink); err != nil {
			return err
		}
	}
	// client_mix (ADR 0100) も時の単位で続きから読む (client.go)
	if c.clientSelected() {
		if err := c.collectClient(ctx, w, sink); err != nil {
			return err
		}
	}
	// signup_waf (ADR 0106 の 3 節) も時の単位で続きから読む (signupwaf.go)
	if c.signupWAFSelected() {
		if err := c.collectSignupWAF(ctx, w, sink); err != nil {
			return err
		}
	}
	// D (ADR 0117) も時の単位で続きから読む (dest.go)
	if c.destSelected() {
		if err := c.collectDest(ctx, w, sink); err != nil {
			return err
		}
	}
	// 時の部品の U2 (ADR 0164) も時の単位で続きから読む (useridhours.go)
	if c.userIDHoursSelected() {
		if err := c.collectUserIDHours(ctx, w, sink); err != nil {
			return err
		}
	}
	if c.hygieneSelected() {
		return c.collectHygiene(ctx, w, sink)
	}
	return nil
}

// collectFormat は形式プロファイルの集計 (解釈率と日次の metric)。
//
// 決定 (ADR 0096): 時の単位で読むソース (ADR 0065) は、解釈率を UTC の日ごとに、その日の頭から読み終えた時までの部分の行で判定する。
// 閾値を下回った日があれば、その日から後の値を出さず、位置もその日の頭より先に進めず、止めた所 (collect.Error の HeldFrom) を添えて
// FORMAT_MISMATCH を返す。それより前の日は判定を通ったので、値を出して位置をその日の頭まで進める (engine は、新しい日だけが止まったなら、
// 前の日の値でチェックを評価する)。範囲をまとめて測ると、新しい日の崩れが前の日の行に薄められて気づけない。
// 日の頭から読み直すソースは今までどおり範囲全体で判定する (ADR 0096 の残す課題)。
func (c *Collector) collectFormat(ctx context.Context, w collect.Window, sink collect.RecordSink) error {
	from, to := DayStart(w.Start()), w.To
	c.coveredTo, c.limited, c.cutDays = time.Time{}, false, nil
	qs := c.queries()
	if long := c.wafLinesLong(); long != "" {
		return errors.New(long)
	}
	if c.hourly() {
		var ok bool
		var err error
		if from, to, ok, err = c.hourlyRange(ctx, w, qs[0].Name); err != nil {
			return err
		} else if !ok {
			// 終わった時がまだ無い (前の収集から 1 時間たっていない)。位置は変えない
			return nil
		}
	}
	c.stats = &collect.FormatStats{Source: c.src.ID, Format: c.src.Format, LogGroup: c.src.LogGroup, Expected: c.src.ExpectedMatchRate}
	from, reason := c.queryRange(ctx, from, to)
	if reason != "" {
		c.stats.OutOfRange = reason
		c.Logger.Info("query range is outside the log group's lifetime; treating as no data", "source", c.src.ID, "log_group", c.src.LogGroup,
			"reason", reason, "from", from.Format(time.RFC3339), "to", to.Format(time.RFC3339))
		c.coveredTo = to
		return nil
	}
	if c.hourly() {
		var err error
		if from, err = c.firstReadableHour(ctx, qs[0].Name, from); err != nil {
			return err
		}
		if !from.Before(to) {
			c.stats.OutOfRange, c.coveredTo = OutOfRangeRetention, from // 次はここから読む
			return nil
		}
		if err := c.probeHeld(ctx, qs[0], from, to); err != nil {
			return err
		}
	}
	// request_lines の解釈率のクエリは 1 日ずつ流す (request_id の無い行の組が範囲の最初の日に寄らないように。request.go)
	linesRows, err := c.fetch(ctx, qs[0], from, to, c.dayAlign(), c.prof.req != nil)
	if err != nil {
		return err
	}
	// 決定 (ADR 0097): stream_prefix の外の行を数えて除く。崩れた日 (ADR 0096 の held) の外の数も出す (外に移ったのが崩れの原因なら、すぐ分かる)
	linesRows = c.separateOutside(linesRows)
	if c.prof.req != nil {
		rs := requestStats(linesRows, c.src.ExpectedCompleteRate, c.prof.req)
		c.stats.Requests = &rs
	}
	lines := linesByDay(linesRows)
	// held は値を出すのを止めた日の頭 (ゼロなら止めていない)。heldLines はその日の行数
	var held time.Time
	var heldLines map[string]float64
	heldTo := to
	if c.hourly() {
		if day, ok := c.brokenDay(lines); ok {
			held, _ = time.Parse(record.DateLayout, day)
			heldLines = lines[day]
			if !held.After(DayStart(from)) {
				// 読み始めの日が崩れている: 何も出さない
				c.setStats(heldLines)
				return c.mismatch(ctx, laterOf(from, held), to, held)
			}
			// 崩れた日より前の日だけを出す
			to, linesRows = held, rowsBefore(linesRows, day)
			for d := range lines {
				if d >= day {
					delete(lines, d)
				}
			}
		}
	}
	for _, day := range sortedDays(lines) {
		c.stats.Total += int64(lines[day][MetricLinesTotal])
		c.stats.Matched += int64(lines[day][MetricLinesMatched])
	}
	if rate, ok := c.stats.Rate(); ok && rate < c.src.ExpectedMatchRate {
		return c.mismatch(ctx, from, to, time.Time{})
	}
	// request_lines: まとめられた割合と鍵の取り違えの検査。行の解釈率と同じく、通らなければ metrics を出さない (平常帯を汚さない)
	if c.stats.Requests != nil {
		if reason := RequestProblem(*c.stats.Requests); reason != "" {
			return c.requestMismatch(reason)
		}
		if n := c.stats.Requests.StartsUntagged; n > 0 {
			c.Logger.Warn("first lines without a request id are not counted as requests", "code", codes.RequestsUntagged, "source", c.src.ID, "log_group", c.src.LogGroup, "lines", n)
		}
		c.warnUsers()
	}
	if err := c.emitFormat(ctx, qs, lines, linesRows, from, to, sink); err != nil || held.IsZero() {
		return err
	}
	// 前の日までは出して、位置を崩れた日の頭まで進めた。崩れた日を FORMAT_MISMATCH にする (報告の解釈率はその日の値)
	c.setStats(heldLines)
	return c.mismatch(ctx, held, heldTo, held)
}

// emitFormat は解釈率を通った行から日次の metric を出し、残りの集計のクエリを流す。時の単位で読むソースは位置を to まで進める。
func (c *Collector) emitFormat(ctx context.Context, qs []MergedQuery, lines dayCounts, linesRows []map[string]string, from, to time.Time, sink collect.RecordSink) error {
	var err error
	if c.stats.Total == 0 {
		c.Logger.Warn("no log lines in window; check log_group / stream_prefix", "code", codes.NoLogLines, "source", c.src.ID, "log_group", c.src.LogGroup,
			"from", from.Format(time.RFC3339), "to", to.Format(time.RFC3339))
	}
	for _, day := range sortedDays(lines) {
		for _, m := range []string{MetricLinesTotal, MetricLinesMatched} {
			if err := sink.Emit(ctx, c.metric(day, m, "", lines[day][m])); err != nil {
				return err
			}
		}
	}
	hours, err := c.linesHours(ctx, qs[0].Name, from, to)
	if err != nil {
		return err
	}
	for _, day := range sortedDays(hours) {
		if err := sink.Emit(ctx, c.metric(day, MetricLinesHours, "", hours[day][MetricLinesHours])); err != nil {
			return err
		}
	}
	// 行が 1 本も無いときも、読み終えた時の印は書く (ADR 0141 の 2 節)
	if err := c.emitWAFRuleHours(ctx, qs[0].Name, linesRows, from, to, sink); err != nil {
		return err
	}
	if err := c.emitWAFExpect(ctx, qs[0].Name, linesRows, from, to, sink); err != nil {
		return err
	}
	if err := c.emitEarlyDone(ctx, qs[0], from, to, sink); err != nil {
		return err
	}
	// 読み終えた時ごとの行の数と、切れた印 (ADR 0162 の 2 節)
	if err := c.emitHourLines(ctx, qs[0].Name, linesRows, from, to, sink); err != nil {
		return err
	}
	if c.stats.Total == 0 {
		if c.hourly() {
			if err := c.collectHarvest(ctx, qs[0].Name, from, to, sink); err != nil {
				return err
			}
			c.coveredTo = to // 行が無い時も読み終えた
		}
		return nil
	}
	if err := c.emitRequests(ctx, linesRows, sink); err != nil {
		return err
	}
	switch c.prof.Yields {
	case record.KindWAFAction:
		err = c.collectWAF(ctx, qs, linesRows, from, to, sink)
	case record.KindHTTPAccess:
		err = c.collectHTTP(ctx, qs, linesRows, from, to, sink)
	}
	if err == nil {
		err = c.collectUsers(ctx, from, to, sink)
	}
	if err == nil && c.hourly() {
		c.coveredTo = to
	}
	return err
}

// linesHours は [from の日の頭, to) の日ごとの、読み終えた時の数 (lines_hours。ADR 0109 の 2 節)。
//
// 決定: 行が 1 本も無い日は Insights の結果に行が出ず、lines_total が残らない。「完全に止まった日」と「収集していない日」を
// 見分けるため、行の有無によらず読み終えた時を数える。時の単位で読むソース (ADR 0065) は、その日の部分の行のある時の数
// (行が 0 の時も部分は残る)。日の頭から読むソースは、読んだ範囲 [from, to) が覆った時の数 (to は今 − ingest_delay より先にしない。
// 取り込み中の時を読み終えたと数えない)。FORMAT_MISMATCH で止めた日は呼ぶ側が to で外す (値を出さない日は読み終えていない)
func (c *Collector) linesHours(ctx context.Context, first string, from, to time.Time) (dayCounts, error) {
	out := dayCounts{}
	if c.hourly() {
		for d := DayStart(from); d.Before(to); d = d.AddDate(0, 0, 1) {
			_, n, err := c.Parts.Parts(ctx, c.src.ID, first, d, minTime(d.AddDate(0, 0, 1), to))
			if err != nil {
				return nil, err
			}
			out.add(d.Format(record.DateLayout), MetricLinesHours, float64(n))
		}
		return out, nil
	}
	if lim := c.Now().UTC().Add(-c.src.IngestDelay); to.After(lim) {
		to = lim
	}
	to = to.UTC().Truncate(time.Hour)
	for d := DayStart(from); d.Before(to); d = d.AddDate(0, 0, 1) {
		start := d
		if from.After(start) {
			start = from.UTC().Add(time.Hour - time.Nanosecond).Truncate(time.Hour) // 途中から読んだ時は数えない
		}
		if n := minTime(d.AddDate(0, 0, 1), to).Sub(start) / time.Hour; n > 0 {
			out.add(d.Format(record.DateLayout), MetricLinesHours, float64(n))
		}
	}
	return out, nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// linesByDay は解釈率の行を日ごとの lines_total・lines_matched にする。
func linesByDay(rows []map[string]string) dayCounts {
	lines := dayCounts{}
	for _, r := range rows {
		day, ok := parseDay(r["day"])
		if !ok {
			continue
		}
		lines.add(day, MetricLinesTotal, num(r[MetricLinesTotal]))
		lines.add(day, MetricLinesMatched, num(r[MetricLinesMatched]))
	}
	return lines
}

// brokenDay は解釈率が expected_match_rate を下回った最初の日 (行が無い日は判定しない)。
func (c *Collector) brokenDay(lines dayCounts) (string, bool) {
	for _, day := range sortedDays(lines) {
		st := collect.FormatStats{Total: int64(lines[day][MetricLinesTotal]), Matched: int64(lines[day][MetricLinesMatched])}
		if rate, ok := st.Rate(); ok && rate < c.src.ExpectedMatchRate {
			return day, true
		}
	}
	return "", false
}

// setStats は報告する解釈率の行数を、1 日分の lines_total・lines_matched にする。
func (c *Collector) setStats(day map[string]float64) {
	c.stats.Total, c.stats.Matched = int64(day[MetricLinesTotal]), int64(day[MetricLinesMatched])
}

// rowsBefore は day より前の日の行。
func rowsBefore(rows []map[string]string, day string) []map[string]string {
	out := rows[:0:0]
	for _, r := range rows {
		if d, ok := parseDay(r["day"]); ok && d < day {
			out = append(out, r)
		}
	}
	return out
}

func laterOf(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// probeHeld は、前の回に読んで残した部分の行が位置より先にある (FORMAT_MISMATCH で止めた) とき、まだ読んでいない時だけを流して判定する。
// 下回れば、日の頭から読み直さずに FORMAT_MISMATCH を返す。通れば nil (呼び出し側が日の頭から読み直し、その日全体で判定する)。
//
// 決定 (ADR 0096): 崩れが続く間、毎時の回が位置 (崩れた日の頭) から読み直すと、読み取り量が 1 時間ずつ増える (1 日続けば 1 + 2 + … + 24 = 300 時間分)。
// 新しい時だけで判定すれば、1 回の読み取りは新しい時の分だけになる。設定を直した (stream_prefix など) ときは、新しい時が直した設定で読めて通るので、
// 日の頭から読み直して、直した設定の行でその日を作り直す。通った回だけ、新しい時を 2 度読む。
func (c *Collector) probeHeld(ctx context.Context, q MergedQuery, from, to time.Time) error {
	_, n, err := c.Parts.Parts(ctx, c.src.ID, q.Name, from, to)
	if err != nil || n == 0 {
		return err
	}
	p := from.Add(time.Duration(n) * time.Hour)
	if !p.Before(to) {
		return nil
	}
	if err := c.fetchHours(ctx, q, p, to); err != nil {
		return err
	}
	rows, _, err := c.Parts.Parts(ctx, c.src.ID, q.Name, p, to)
	if err != nil {
		return err
	}
	in, _ := splitStream(rows, c.prof.streamPrefix)
	if !c.prof.marked().streamAxis {
		in = rows
	}
	var st map[string]float64
	for _, day := range linesByDay(in) {
		if st == nil {
			st = map[string]float64{}
		}
		for k, v := range day {
			st[k] += v
		}
	}
	probe := collect.FormatStats{Total: int64(st[MetricLinesTotal]), Matched: int64(st[MetricLinesMatched])}
	if rate, ok := probe.Rate(); !ok || rate >= c.src.ExpectedMatchRate {
		return nil
	}
	c.Logger.Info("source is still below expected_match_rate; reading only the new hours", "source", c.src.ID, "from", p.Format(time.RFC3339), "to", to.Format(time.RFC3339))
	c.setStats(st)
	if err := c.countHeldOutside(ctx, q.Name, from, to); err != nil {
		return err
	}
	return c.mismatch(ctx, p, to, DayStart(from))
}

// collectHTTP は http_access のまとめた集計から sign_in_failures / probe_hits / rate_limited / probe_paths と endpoint_abuse の metric を出す。
func (c *Collector) collectHTTP(ctx context.Context, qs []MergedQuery, linesRows []map[string]string, from, to time.Time, sink collect.RecordSink) error {
	lb, pp := c.checks.LoginBruteforce, c.checks.ProbePaths
	out := map[string]dayCounts{MetricSignInFailures: {}, MetricProbeHits: {}, MetricProbePaths: {}, MetricRateLimited: {}}
	if len(pp.Paths) > 0 {
		for _, r := range linesRows {
			day, ok := parseDay(r["day"])
			if !ok || r["probe_path"] == "" || !statusIn(r["status"], pp.Statuses) || hasPrefixAny(r["probe_path"], "", pp.ExcludePaths) {
				continue
			}
			out[MetricProbePaths].add(day, Mask(r["probe_path"]), c.rowCount(r))
		}
	}
	if err := c.emitProbeHits(ctx, qs[0].Name, linesRows, from, to, sink); err != nil {
		return err
	}
	rows, err := c.fetch(ctx, qs[1], from, to, c.dayAlign(), false)
	if err != nil {
		return err
	}
	signInHours := map[string]float64{}
	for _, r := range rows {
		day, ok := parseDay(r["day"])
		if !ok {
			continue
		}
		n, ip := num(r[httpHits]), Mask(r["ip"])
		if (len(lb.Methods) == 0 || containsStr(lb.Methods, r["method"])) && (len(lb.Paths) == 0 || r["sign_in"] != "") && statusIn(r["status"], lb.FailureStatuses) {
			out[MetricSignInFailures].add(day, ip, n)
			signInHours[r["day"]] += n
		}
		if statusIn(r["status"], pp.Statuses) && (len(pp.Paths) == 0 || r["probe"] != "") && r["probe_ex"] == "" {
			out[MetricProbeHits].add(day, ip, n)
		}
		if rateLimitedRow(c.checks.RateLimitedIP, r) {
			out[MetricRateLimited].add(day, ip, n)
		}
	}
	for _, m := range []string{MetricSignInFailures, MetricProbeHits, MetricRateLimited, MetricProbePaths} {
		for _, day := range sortedDays(out[m]) {
			for _, k := range sortedNames(out[m][day]) {
				if err := sink.Emit(ctx, c.metric(day, m, k, out[m][day][k])); err != nil {
					return err
				}
			}
		}
	}
	if c.hourly() {
		if err := c.emitSignInHourly(ctx, signInHours, sink); err != nil {
			return err
		}
	}
	for _, q := range qs {
		if q.Name == endpointAbuse {
			return c.collectEndpoints(ctx, q, from, to, sink)
		}
	}
	return nil
}

// statusIn は status が l に入るか (l が空なら絞らない。Insights の `status in [...]` と同じく数値として比べる)。
func statusIn(s string, l []int) bool {
	if len(l) == 0 {
		return true
	}
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return false
	}
	for _, v := range l {
		if v == n {
			return true
		}
	}
	return false
}

// hasPrefixAny は s が prefix + l のどれかで始まるか (`like /^prefix(l1|l2)/` と同じ。l は文字どおり)。
func hasPrefixAny(s, prefix string, l []string) bool {
	for _, p := range l {
		if strings.HasPrefix(s, prefix+p) {
			return true
		}
	}
	return false
}

// splitQuery は q を [from, to) に流す (perDay なら UTC の 1 日ずつ)。行数の上限に当たればその範囲を align に揃えて半分に分けて引き直し (1h まで)、
// それでも当たれば WARN を出して q.Metrics を truncated に残す (件数の多い組が残り、少なめに数える)。
// 決定 (ADR 0031): スキャン量は範囲に比例するので、分けて流しても増えない。増えるのは上限に当たって引き直した分だけ (INFO に残す)。
// 日次 (bin(1d)) の集計は範囲全体を 1 本で流し、当たったときだけ分ける (多くの日は上限に遠く、API の呼び出しを増やさない)。
func (c *Collector) splitQuery(ctx context.Context, q MergedQuery, from, to time.Time, align time.Duration, perDay bool) ([]map[string]string, error) {
	if !perDay {
		return c.splitRange(ctx, q, from, to, align)
	}
	var out []map[string]string
	for d := from; d.Before(to); d = DayStart(d).Add(24 * time.Hour) {
		end := DayStart(d).Add(24 * time.Hour)
		if end.After(to) {
			end = to
		}
		rows, err := c.splitRange(ctx, q, d, end, align)
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
	}
	return out, nil
}

func (c *Collector) splitRange(ctx context.Context, q MergedQuery, from, to time.Time, align time.Duration) ([]map[string]string, error) {
	rows, err := c.query(ctx, q, from, c.queryEnd(to))
	c.stats.BytesScanned = c.scanned
	if err != nil {
		return nil, err
	}
	if len(rows) < MaxRows {
		c.accept(q, from, to, rows)
		return inRange(rows, q.Bin, to), nil
	}
	span := to.Sub(from)
	mid := from.Add(span / 2).Truncate(align)
	if c.prof.req != nil && !mid.After(from) {
		// request_lines は区切りに揃う境目でしか分けられない (日次の集計は日)。半分の位置が最初の区切りの中なら、次の境目で分ける
		mid = mid.Add(align)
	}
	if span > minSplit && mid.After(from) && mid.Before(to) {
		c.Logger.Info("aggregate hit row limit; splitting the range", "source", c.src.ID, "query", q.Name,
			"from", from.Format(time.RFC3339), "to", to.Format(time.RFC3339))
		c.use(q).addReread(readSpan{from, to})
		a, err := c.splitRange(ctx, q, from, mid, align)
		if err != nil {
			return nil, err
		}
		b, err := c.splitRange(ctx, q, mid, to, align)
		if err != nil {
			return nil, err
		}
		return append(a, b...), nil
	}
	c.accept(q, from, to, rows)
	c.markCut(q.Name, from, to)
	for _, m := range q.Metrics {
		c.stats.AddTruncated(m)
	}
	return inRange(rows, q.Bin, to), nil
}

// dayAlign は日次の集計の範囲を分ける境目の揃え方。request_lines では日 (request.go)。
func (c *Collector) dayAlign() time.Duration {
	if c.prof.req != nil {
		return 24 * time.Hour
	}
	return time.Hour
}

// rowCount は解釈率のクエリの結果の 1 行の件数。request_lines では最初の行の数の和 (request_id の無い行の組は除く)。
func (c *Collector) rowCount(r map[string]string) float64 {
	if c.prof.req != nil {
		return readRequestRow(r).Hits()
	}
	return num(r[MetricLinesTotal])
}

// emitRequests は request_lines のリクエスト単位の集計を日次の metric にする (それ以外の形式では何もしない)。
func (c *Collector) emitRequests(ctx context.Context, rows []map[string]string, sink collect.RecordSink) error {
	if c.prof.req == nil {
		return nil
	}
	days := map[string]*collect.RequestStats{}
	for _, r := range rows {
		day, ok := parseDay(r["day"])
		if !ok {
			continue
		}
		if days[day] == nil {
			st := c.prof.req.newStats(0)
			days[day] = &st
		}
		addRequestRow(days[day], readRequestRow(r))
	}
	for _, day := range sortedDays(days) {
		st := days[day]
		for _, m := range []struct {
			name string
			v    int64
		}{{MetricRequestsTotal, st.Total}, {MetricRequestsComplete, st.Complete}, {MetricRequestIDReused, st.Reused}} {
			if err := sink.Emit(ctx, c.metric(day, m.name, "", float64(m.v))); err != nil {
				return err
			}
		}
		if err := c.emitUsers(ctx, day, st, sink); err != nil {
			return err
		}
	}
	return nil
}

func (c *Collector) metric(day, name, key string, v float64) record.Metric {
	return record.Metric{Date: day, Source: c.src.ID, From: c.prof.Yields, Metric: name, Key: key, Value: v}
}

// mismatch は FORMAT_MISMATCH を返す (解釈率は c.stats)。from〜to はサンプル行を引く範囲、held は値を出すのを止めた所 (collect.Error の HeldFrom)。
func (c *Collector) mismatch(ctx context.Context, from, to, held time.Time) error {
	rate, _ := c.stats.Rate()
	details := map[string]any{
		"log_group": c.src.LogGroup, "format": c.src.Format, "match_rate": round(rate), "expected": c.src.ExpectedMatchRate,
		"total": c.stats.Total, "matched": c.stats.Matched,
	}
	if c.src.SampleLines {
		samples := []string{}
		rows, err := c.query(ctx, MergedQuery{Name: "sample_lines", Query: SampleQuery(c.prof, SampleLines)}, from, to)
		c.stats.BytesScanned = c.scanned
		if err != nil {
			c.Logger.Info("failed to fetch sample lines", "source", c.src.ID, "error", err.Error())
		}
		for _, r := range rows {
			samples = append(samples, MaskSample(r["@message"]))
		}
		details["samples"] = samples
	}
	if !held.IsZero() {
		details["held_from"] = held.UTC().Format(time.RFC3339)
	}
	return &collect.Error{Code: collect.CodeFormatMismatch, Source: c.src.ID, Details: details, HeldFrom: held,
		Err: fmt.Errorf("match rate %.2f is below expected_match_rate %.2f (format %s, %d/%d lines)", rate, c.src.ExpectedMatchRate, c.src.Format, c.stats.Matched, c.stats.Total)}
}

// Query は Insights クエリを 1 本流し、結果の行 (フィールド名 → 値、@ptr は除く) を返す。
// 同時実行上限は待って再試行し、それでも駄目なら QUERY_LIMIT。スキャン量が max_scan_gb を超えたら StopQuery して QUERY_LIMIT。
//
// 範囲がロググループの作成前 / 保持期間外なら問い合わせず ErrOutOfRange を返す (queryRange)。
func (c *Collector) Query(ctx context.Context, query string, from, to time.Time) ([]map[string]string, error) {
	return c.query(ctx, MergedQuery{Query: query}, from, to)
}

// query は Query と同じで、読み取りの量・本数・時間を q.Name ごとに数える (querystats.go)。
func (c *Collector) query(ctx context.Context, q MergedQuery, from, to time.Time) ([]map[string]string, error) {
	u, began := c.use(q), c.clock()
	c.current, u.matched = u, 0
	defer func() {
		u.stat.Seconds += c.clock().Sub(began).Seconds()
		c.current = nil
	}()
	query := q.Query
	from, reason := c.queryRange(ctx, from, to)
	if reason != "" {
		return nil, fmt.Errorf("%w (%s)", ErrOutOfRange, reason)
	}
	id, err := c.start(ctx, query, from, to)
	if err != nil {
		return nil, err
	}
	u.stat.Runs++
	u.addRange(readSpan{from, to})
	wait, waited := time.Second, time.Duration(0)
	for {
		out, err := c.api.GetQueryResults(ctx, &cwl.GetQueryResultsInput{QueryId: aws.String(id)})
		if err != nil {
			return nil, collect.Classify(c.src.ID, ActionGetQueryResults, err)
		}
		bytes := 0.0
		if out.Statistics != nil {
			bytes, u.matched = out.Statistics.BytesScanned, out.Statistics.RecordsMatched
		}
		switch out.Status {
		case types.QueryStatusComplete:
			c.addScanned(bytes)
			if err := c.checkScan(0); err != nil {
				return nil, err
			}
			return rowsOf(out.Results), nil
		case types.QueryStatusFailed, types.QueryStatusCancelled, types.QueryStatusUnknown:
			c.addScanned(bytes)
			return nil, &collect.Error{Code: collect.CodeCollectFailed, Source: c.src.ID, Err: fmt.Errorf("query %s ended with status %s", id, out.Status)}
		case types.QueryStatusTimeout:
			c.addScanned(bytes)
			return nil, &collect.Error{Code: collect.CodeQueryLimit, Source: c.src.ID, Err: fmt.Errorf("query %s timed out in Logs Insights", id)}
		}
		if err := c.checkScan(bytes); err != nil {
			c.stop(ctx, id)
			c.addScanned(bytes)
			return nil, err
		}
		if waited >= c.MaxWait {
			c.stop(ctx, id)
			c.addScanned(bytes)
			return nil, &collect.Error{Code: collect.CodeQueryLimit, Source: c.src.ID, Err: fmt.Errorf("query %s did not finish within %s", id, c.MaxWait)}
		}
		if err := c.Sleep(ctx, wait); err != nil {
			return nil, err
		}
		waited += wait
		if wait < 5*time.Second {
			wait *= 2
		}
	}
}

func (c *Collector) start(ctx context.Context, query string, from, to time.Time) (string, error) {
	in := &cwl.StartQueryInput{
		LogGroupName: aws.String(c.src.LogGroup),
		QueryString:  aws.String(query),
		StartTime:    aws.Int64(from.Unix()),
		EndTime:      aws.Int64(to.Unix() - 1), // Insights の EndTime は含むので [from, to) にする
		Limit:        aws.Int32(MaxRows),
	}
	backoff := 2 * time.Second
	for attempt := 0; ; attempt++ {
		out, err := c.api.StartQuery(ctx, in)
		if err == nil {
			return aws.ToString(out.QueryId), nil
		}
		ce := collect.Classify(c.src.ID, ActionStartQuery, err)
		if ce.Code != collect.CodeQueryLimit || attempt >= maxStartRetries {
			if ce.Code == collect.CodeQueryLimit {
				ce.Err = fmt.Errorf("concurrent query limit (after %d retries): %w", attempt, ce.Err)
			}
			return "", ce
		}
		if c.current != nil {
			c.current.stat.LimitRetries++
		}
		c.Logger.Info("insights query limit; retrying", "source", c.src.ID, "attempt", attempt+1, "wait", backoff.String())
		if err := c.Sleep(ctx, backoff); err != nil {
			return "", err
		}
		backoff *= 2
	}
}

// addScanned は終わった (止めた) クエリの読み取りの量を、Insights が返した値のまま足す。
func (c *Collector) addScanned(bytes float64) {
	c.scanned += bytes
	if c.current != nil {
		c.current.stat.BytesScanned += bytes
	}
}

// checkScan は実行中のクエリの bytes を足すと上限を超えるか。
func (c *Collector) checkScan(running float64) error {
	if c.src.MaxScanGB <= 0 {
		return nil
	}
	limit := c.src.MaxScanGB * 1e9
	if c.scanned+running <= limit {
		return nil
	}
	return &collect.Error{Code: collect.CodeQueryLimit, Source: c.src.ID,
		Details: map[string]any{"bytes_scanned": c.scanned + running, "max_scan_gb": c.src.MaxScanGB},
		Err:     fmt.Errorf("scanned %.2f GB exceeds max_scan_gb %.2f", (c.scanned+running)/1e9, c.src.MaxScanGB)}
}

func (c *Collector) stop(ctx context.Context, id string) {
	if _, err := c.api.StopQuery(ctx, &cwl.StopQueryInput{QueryId: aws.String(id)}); err != nil {
		c.Logger.Info("failed to stop query", "source", c.src.ID, "query_id", id, "error", err.Error())
	}
}

func rowsOf(results [][]types.ResultField) []map[string]string {
	out := make([]map[string]string, 0, len(results))
	for _, row := range results {
		m := map[string]string{}
		for _, f := range row {
			name := aws.ToString(f.Field)
			if name == "@ptr" {
				continue
			}
			m[name] = aws.ToString(f.Value)
		}
		out = append(out, m)
	}
	return out
}

// parseDay は bin(1d) の値 ("2026-10-21 00:00:00.000") を YYYY-MM-DD にする。
func parseDay(s string) (string, bool) {
	for _, layout := range []string{"2006-01-02 15:04:05.000", "2006-01-02 15:04:05", time.RFC3339, record.DateLayout} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC().Format(record.DateLayout), true
		}
	}
	if t, ok := epochMillis(s); ok {
		return t.Format(record.DateLayout), true
	}
	return "", false
}

// num は Insights の結果の数値 (件数・パーセンタイル・時刻) を読む。読めない値は 0。
// 決定 (ADR 0041。ファズで見つけた): NaN・無限大・負の値も 0 にする。fmt.Sscan は "NaN" や "Inf" を数として読むので、
// そのまま metric の値にすると JSON に書けず、その run の保存が失敗する。件数に負の値は無い。
func num(s string) float64 {
	var f float64
	if _, err := fmt.Sscan(s, &f); err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
		return 0
	}
	return f
}

func round(f float64) float64 { return math.Round(f*1000) / 1000 }

// Validate はクエリを StartQuery して直ちに StopQuery する。Insights の構文検査と StartQuery / StopQuery の権限だけを確かめる (doctor 用)。
// 範囲がロググループの作成前 / 保持期間外なら検査できないので ErrOutOfRange を返す。
func (c *Collector) Validate(ctx context.Context, query string, from, to time.Time) error {
	from, reason := c.queryRange(ctx, from, to)
	if reason != "" {
		return fmt.Errorf("%w (%s)", ErrOutOfRange, reason)
	}
	id, err := c.start(ctx, query, from, to)
	if err != nil {
		return err
	}
	if _, err := c.api.StopQuery(ctx, &cwl.StopQueryInput{QueryId: aws.String(id)}); err != nil {
		ce := collect.Classify(c.src.ID, ActionStopQuery, err)
		// 既に完了したクエリの StopQuery は InvalidParameterException になる。それは問題ではない
		if ce.Code == collect.CodeAccessDenied {
			return ce
		}
	}
	return nil
}
