// Package engine は collect → evaluate → report の流れを束ねる (設計書 4 章)。
// CLI (cmd/arata) と後続の Lambda ハンドラの両方がこれを呼ぶ。
//
// 決定: 設計書 4-1 のパッケージ一覧に無いが、cmd と cmd/arata-lambda で同じ流れを共有するため internal/engine に置く。
package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/accessanalyzer"
	acc "github.com/aws/aws-sdk-go-v2/service/account"
	ct "github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	"github.com/aws/aws-sdk-go-v2/service/costexplorer"
	elbv2 "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"github.com/aws/aws-sdk-go-v2/service/guardduty"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3control"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/aws-sdk-go-v2/service/wafv2"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/checks"
	"github.com/CircleAround/arata/internal/codes"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/account"
	"github.com/CircleAround/arata/internal/collect/cloudtrail"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/collect/cwmetrics"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/iporgs"
	"github.com/CircleAround/arata/internal/ipranges"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/report"
	"github.com/CircleAround/arata/internal/report/schema"
	"github.com/CircleAround/arata/internal/store"
)

// エンジン自身のログの code (設計書 2-2)。収集側の語彙は collect パッケージにある。
const (
	CodeStoreLocked  = codes.StoreLocked
	CodeStoreCorrupt = codes.StoreCorrupt
	// CodeStoreConflict は s3:// のストアを別の実行が先に書いた (何も上書きしていない。もう一度実行する)。
	CodeStoreConflict = codes.StoreConflict
	// CodeAckRefused は high 以上の finding の ack を止めたとき (ADR 0068)。
	CodeAckRefused = codes.AckRefused
	// CodeFindingResolved は既に resolved の finding への ack・snooze を止めたとき (ADR 0103 の 3 節)。
	CodeFindingResolved = codes.FindingResolved
	// CodeFindingNotFound は片付けに渡した finding の ID がストアに無いとき (ADR 0103 の 3 節)。
	CodeFindingNotFound = codes.FindingNotFound
	// CodeStoreUnavailable は s3:// のストアに問い合わせられない (権限・通信)。破損ではないので rebuild はしない。
	CodeStoreUnavailable = codes.StoreUnavailable
	// CodeInterrupted は SIGINT / SIGTERM で止まった (設定の誤りではない。もう一度実行する)。
	CodeInterrupted   = codes.Interrupted
	CodeRunMissed     = codes.RunMissed
	CodeConfigInvalid = codes.ConfigInvalid
	// CodeCheckUnused はどのプロファイルにも入っていないチェックがある (警告。設定の雛形と照らして入れ忘れを疑う)。
	CodeCheckUnused = codes.CheckUnused
	// CodeCheckIdle はプロファイルに入っているが、設定のせいで何も見ないチェックがある (警告。ADR 0118)。
	CodeCheckIdle = codes.CheckIdle
	// CodeCheckNoInput は走ったチェックの材料が、収集した日の 7 日続けて 0 (警告。ADR 0118 の 2 節)。
	CodeCheckNoInput = codes.CheckNoInput
	// CodeVolumeUnjudged は source_volume_drop の見るソースのうち、量を判定できないものがある (警告。ADR 0135)。
	CodeVolumeUnjudged = codes.VolumeUnjudged
	// CodeSourceUnread はどのプロファイルのどのチェックも読まないソースがある (警告。ADR 0135)。
	CodeSourceUnread  = codes.SourceUnread
	CodeConfigIgnored = codes.ConfigIgnored
	// CodeIPOrgsUnreadable は設定の ip_orgs を読めず、user_multi_source の high を絞っていない (警告。ADR 0129)。
	CodeIPOrgsUnreadable = codes.IPOrgsUnreadable
	// CodeReportNotFound は report で再表示するレポートが無い (そのプロファイルの run がまだ無い)。
	CodeReportNotFound = codes.ReportNotFound
)

// Codes は arata の標準エラーの JSON 行ログに現れ得る code (一覧は internal/codes。ADR 0054)。
var Codes = codes.Names(codes.Arata)

// 終了コード (設計書 8 章)。
const (
	ExitOK      = 0
	ExitConfig  = 2 // 設定 / 権限エラー
	ExitPartial = 3 // 収集の一部失敗 (レポートは出す)
)

// ExitError は終了コードと code を持つエラー。
type ExitError struct {
	Code string
	Exit int
	Err  error
}

func (e *ExitError) Error() string { return fmt.Sprintf("%s: %v", e.Code, e.Err) }
func (e *ExitError) Unwrap() error { return e.Err }

// Deps は差し替え可能な依存。テストではフェイクと固定時計を注入する。
type Deps struct {
	Now   func() time.Time
	NewID func() string
	// CloudTrail はソースとリージョンごとのクライアントを作る。
	CloudTrail func(ctx context.Context, cfg *config.Config, src config.Source, region string) (cloudtrail.API, error)
	// CloudTrailS3 は cloudtrail-s3 ソースの、trail の配信先のバケットのクライアントを作る (ADR 0063)。監査対象の認証 (aws:) で、バケットのリージョンに向ける。
	CloudTrailS3 func(ctx context.Context, cfg *config.Config, src config.Source) (cloudtrail.S3API, error)
	// TrailInfo は doctor が trail の設定 (DescribeTrails・GetEventSelectors) を読むクライアントを作る (ADR 0063)。
	TrailInfo func(ctx context.Context, cfg *config.Config, region string) (cloudtrail.TrailInfoAPI, error)
	// CloudWatchLogs は cloudwatch-logs ソースのクライアントを作る。
	CloudWatchLogs func(ctx context.Context, cfg *config.Config, src config.Source, region string) (cwlogs.API, error)
	// CloudWatch は CloudWatch の指標 (IncomingLogEvents) のクライアントを作る (ADR 0136)。nil なら読まない (そのソースは「分からない」)。
	CloudWatch func(ctx context.Context, cfg *config.Config, src config.Source, region string) (cwmetrics.API, error)
	// Account はアカウント単位のソース (iam-credential-report / guardduty / access-analyzer / posture) のクライアントの束を作る。
	Account func(ctx context.Context, cfg *config.Config, src config.Source, region string) (account.Clients, error)
	// S3Store は s3:// のストアのクライアントを作る。監査対象の認証 (aws:) とは別に store_profile / store_region を使う。
	S3Store func(ctx context.Context, cfg *config.Config) (store.S3API, error)
	// Sleep は Insights のポーリングと、スロットル時の再試行の待ち。nil なら実時間で待つ。テストでは即時に返す関数を渡す。
	Sleep  func(ctx context.Context, d time.Duration) error
	Logger *slog.Logger
	// Registry はチェック名と周期の一覧 (default-* の展開と CHECK_UNUSED)。評価は設定の値で組み直す (Engine.registry)。
	Registry *checks.Registry
	// User は approve の approved_by の既定。Git は approve --commit の git 実行。
	User func() string
	Git  func(ctx context.Context, dir string, args ...string) ([]byte, error)
	// Limiter は LookupEvents のレート制限。nil なら既定 (2 req/s)。同じアカウントの上限なので全ソースで 1 つ共有する。
	Limiter cloudtrail.Limiter
}

// DefaultDeps は実 AWS SDK を使う依存。
func DefaultDeps(logger *slog.Logger) Deps {
	return Deps{
		Now:            time.Now,
		NewID:          RandomID,
		CloudTrail:     NewCloudTrailClient,
		CloudTrailS3:   NewCloudTrailS3Client,
		TrailInfo:      NewTrailInfoClient,
		CloudWatchLogs: NewCloudWatchLogsClient,
		CloudWatch:     NewCloudWatchClient,
		Account:        NewAccountClients,
		S3Store:        NewS3StoreClient,
		Logger:         logger,
	}
}

// RandomID は 12 桁の 16 進 ID を返す。
func RandomID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// CloudTrailMaxAttempts は LookupEvents の最大試行回数 (SDK 既定の 3 ではスロットルに足りない)。
const CloudTrailMaxAttempts = 10

// NewCloudTrailRetryer は adaptive モード (スロットルに応じて送信側で間引く) で最大 10 回まで試行するリトライを返す。
// ThrottlingException は SDK 既定のスロットル判定 (retry.DefaultThrottleErrorCodes) に含まれる。
func NewCloudTrailRetryer() aws.Retryer {
	return retry.NewAdaptiveMode(func(o *retry.AdaptiveModeOptions) {
		o.StandardOptions = append(o.StandardOptions, func(so *retry.StandardOptions) {
			so.MaxAttempts = CloudTrailMaxAttempts
		})
	})
}

// NewCloudTrailClient は SDK の標準認証チェーンで CloudTrail クライアントを作る。
func NewCloudTrailClient(ctx context.Context, cfg *config.Config, _ config.Source, region string) (cloudtrail.API, error) {
	ac, err := loadAWSConfig(ctx, cfg, region, awsconfig.WithRetryer(NewCloudTrailRetryer))
	if err != nil {
		return nil, err
	}
	return ct.NewFromConfig(ac), nil
}

// NewCloudTrailS3Client は SDK の標準認証チェーン (aws:) で、trail の配信先のバケット (bucket_region) の S3 クライアントを作る。
func NewCloudTrailS3Client(ctx context.Context, cfg *config.Config, src config.Source) (cloudtrail.S3API, error) {
	ac, err := loadAWSConfig(ctx, cfg, src.BucketRegion)
	if err != nil {
		return nil, err
	}
	return s3.NewFromConfig(ac, func(o *s3.Options) { o.DisableLogOutputChecksumValidationSkipped = true }), nil
}

// NewTrailInfoClient は trail の設定を読む CloudTrail のクライアントを作る。
func NewTrailInfoClient(ctx context.Context, cfg *config.Config, region string) (cloudtrail.TrailInfoAPI, error) {
	ac, err := loadAWSConfig(ctx, cfg, region)
	if err != nil {
		return nil, err
	}
	return ct.NewFromConfig(ac), nil
}

// NewCloudWatchLogsClient は SDK の標準認証チェーンで CloudWatch Logs クライアントを作る。
func NewCloudWatchLogsClient(ctx context.Context, cfg *config.Config, _ config.Source, region string) (cwlogs.API, error) {
	ac, err := loadAWSConfig(ctx, cfg, region)
	if err != nil {
		return nil, err
	}
	return cwl.NewFromConfig(ac), nil
}

// NewCloudWatchClient は SDK の標準認証チェーンで CloudWatch (指標) のクライアントを作る (ADR 0136)。
func NewCloudWatchClient(ctx context.Context, cfg *config.Config, _ config.Source, region string) (cwmetrics.API, error) {
	ac, err := loadAWSConfig(ctx, cfg, region)
	if err != nil {
		return nil, err
	}
	return cloudwatch.NewFromConfig(ac), nil
}

// NewAccountClients は SDK の標準認証チェーンでアカウント単位のソースのクライアントを作る。
func NewAccountClients(ctx context.Context, cfg *config.Config, _ config.Source, region string) (account.Clients, error) {
	ac, err := loadAWSConfig(ctx, cfg, region)
	if err != nil {
		return account.Clients{}, err
	}
	return account.Clients{Region: region, IAM: iam.NewFromConfig(ac), GuardDuty: guardduty.NewFromConfig(ac), AccessAnalyzer: accessanalyzer.NewFromConfig(ac),
		CloudTrail: ct.NewFromConfig(ac), S3Control: s3control.NewFromConfig(ac), STS: sts.NewFromConfig(ac), WAFV2: wafv2.NewFromConfig(ac),
		ELBV2: elbv2.NewFromConfig(ac), Account: acc.NewFromConfig(ac), CostExplorer: costexplorer.NewFromConfig(ac)}, nil
}

// NewS3StoreClient はストアのバケットのクライアントを作る。store_profile を省略すると SDK の標準の連鎖 (aws.profile は使わない)。
func NewS3StoreClient(ctx context.Context, cfg *config.Config) (store.S3API, error) {
	opts := []func(*awsconfig.LoadOptions) error{awsconfig.WithRegion(cfg.StoreRegion)}
	if cfg.StoreProfile != "" {
		opts = append(opts, awsconfig.WithSharedConfigProfile(cfg.StoreProfile))
	}
	ac, err := awsconfig.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, err
	}
	return s3.NewFromConfig(ac, func(o *s3.Options) { o.DisableLogOutputChecksumValidationSkipped = true }), nil
}

func loadAWSConfig(ctx context.Context, cfg *config.Config, region string, extra ...func(*awsconfig.LoadOptions) error) (aws.Config, error) {
	opts := append([]func(*awsconfig.LoadOptions) error{awsconfig.WithRegion(region)}, extra...)
	if cfg.AWS.Profile != "" {
		opts = append(opts, awsconfig.WithSharedConfigProfile(cfg.AWS.Profile))
	}
	return awsconfig.LoadDefaultConfig(ctx, opts...)
}

// Engine は 1 つの設定 + ストアに対する処理。
type Engine struct {
	// incoming は、この run が IncomingLogEvents を読んだときの、読めなかったソース (ADR 0136)。読まなかった (evaluate だけ) なら nil。
	incoming *[]report.SourceUnjudged
	// successors は、この run で source_volume_drop の止まった観測に引っ越しの見込みを添えるか (AWS に繋ぐ run だけ。ADR 0138)。
	successors bool
	// successorHook はテストの差し込み口 (候補を引く直前に呼ぶ)。
	successorHook func()
	cfg           *config.Config
	deps          Deps
	st            store.Store
	al            *allowlist.List
	// ranges はクラウドの事業者の範囲 (設定の ip_ranges。ADR 0095)。書いていなければ nil (引かない)。
	ranges *ipranges.Table
	// orgs は IP の組織と国の表 (設定の ip_orgs。ADR 0129)。使うプロファイルを評価するときに 1 度だけ読む (loadOrgs)。orgsUnreadable は読めなかった印。
	orgs           *iporgs.Table
	orgsUnreadable bool
	orgsOnce       sync.Once
	log            *slog.Logger
	// runID / runProfile は実行中の run (finding_events に残す)。
	runID, runProfile string
	// scratch はストアの複製を開いている (試しの実行。ADR 0049)。書き込みは複製に対してだけで、Close で捨てる。
	scratch bool
	// diffFrom は差分判定 (再発と「報告済み」) の境界。ゼロなら窓の始まり。試しの実行が定時の実行の境界に合わせるのに使う。
	diffFrom time.Time
	// userIPFrom は利用者の ID と IP の組を残す最初の日 (prepareUserIPs が決める。ADR 0131)。
	userIPFrom string
	// watch は、この回に使う見張りの一覧 (loadWatchlist。ADR 0166)。回の外では nil。
	watch *watchState
	// observe は、チェックの観測を差分判定に渡す前に受け取る (消す前と後の判定の比較。ADR 0131)。ふだんは nil。
	observe func(check string, obs []checks.Observation)
}

func (d *Deps) fill(cfg *config.Config) {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.NewID == nil {
		d.NewID = RandomID
	}
	if d.CloudTrail == nil {
		d.CloudTrail = NewCloudTrailClient
	}
	if d.CloudTrailS3 == nil {
		d.CloudTrailS3 = NewCloudTrailS3Client
	}
	if d.TrailInfo == nil {
		d.TrailInfo = NewTrailInfoClient
	}
	if d.CloudWatchLogs == nil {
		d.CloudWatchLogs = NewCloudWatchLogsClient
	}
	if d.CloudWatch == nil {
		d.CloudWatch = NewCloudWatchClient
	}
	if d.Account == nil {
		d.Account = NewAccountClients
	}
	if d.S3Store == nil {
		d.S3Store = NewS3StoreClient
	}
	if d.Logger == nil {
		d.Logger = slog.New(slog.NewJSONHandler(os.Stderr, nil))
	}
	if d.Registry == nil {
		d.Registry = checks.NewRegistryFor(cfg.Checks)
		d.Registry.SetAuditLogGroups(cfg.AuditLogGroups())
		d.Registry.SetWAFGlobalUnread(cfg.WAFGlobalUnread())
		d.Registry.SetUnusedRegionSources(cfg.UnusedRegionSources())
		d.Registry.SetPathIDSources(cfg.PathIDSources())
		d.Registry.SetHourlyWAFSources(cfg.HourlyWAFSources())
	}
	if d.Limiter == nil {
		d.Limiter = cloudtrail.NewLimiter()
	}
	if d.User == nil {
		d.User = OSUser
	}
	if d.Git == nil {
		d.Git = RunGit
	}
}

// Open は OpenContext の中断しない版。
func Open(cfg *config.Config, deps Deps) (*Engine, error) {
	return OpenContext(context.Background(), cfg, deps)
}

// OpenContext はストアを開き allowlist を読む。ロック失敗は STORE_LOCKED、S3 に問い合わせられないときは STORE_UNAVAILABLE (exit 2)。
//
// 決定: S3 に raw があるのに SQLite が無ければ STORE_CORRUPT で止める (ADR 0034)。続けると空の SQLite を Commit して findings・承認・ack の状態を
// 空で上書きし、次からは気づけない。止まれば aratam が「実行されていない」と知らせる。読むだけなら OpenForRead。
func OpenContext(ctx context.Context, cfg *config.Config, deps Deps) (*Engine, error) {
	return open(ctx, cfg, deps, openWrite)
}

// OpenForRead は Commit しないコマンド (report / review) 用。S3 に SQLite が無く raw があっても止めず、警告する。
func OpenForRead(ctx context.Context, cfg *config.Config, deps Deps) (*Engine, error) {
	return open(ctx, cfg, deps, openRead)
}

// OpenDryRun は試しの実行 (`arata run --dry-run`) 用。ストアを一時ディレクトリへ複製して開き、元のストアには何も書かない (ADR 0049)。
// 返したエンジンは RunWithOptions の DryRun だけを受ける。Commit は何もしない。
//
// 決定: dir:// は複製する間だけロックを取る (書き込み中の実行がいれば STORE_LOCKED。途中の状態を読まない)。複製の後は放すので、
// 試しの収集の間も定時の実行は動ける。s3:// はロックが無く、SQLite を 1 回取得するだけで整合した状態を読める。
// S3 に SQLite が無く raw があるときは OpenForRead と同じく警告して空の状態で進む (何も書かないので上書きの心配が無い)。
func OpenDryRun(ctx context.Context, cfg *config.Config, deps Deps) (*Engine, error) {
	return open(ctx, cfg, deps, openScratch)
}

// openMode はストアの開き方。
type openMode int

const (
	openWrite   openMode = iota // 書き込み系のコマンド
	openRead                    // Commit しないコマンド (report / review)
	openScratch                 // 試しの実行 (複製)
)

func open(ctx context.Context, cfg *config.Config, deps Deps, mode openMode) (*Engine, error) {
	deps.fill(cfg)
	readOnly := mode != openWrite
	st, err := openStore(ctx, cfg, deps, mode == openScratch)
	if err != nil {
		// 中断はここでは分類しない (CLI が INTERRUPTED にする)
		if errors.Is(err, context.Canceled) {
			return nil, err
		}
		if errors.Is(err, store.ErrLocked) {
			deps.Logger.Error("store is locked by another process", "code", CodeStoreLocked, "dir", cfg.Store.String())
			return nil, &ExitError{Code: CodeStoreLocked, Exit: ExitConfig, Err: err}
		}
		if isStoreUnavailable(err) {
			return nil, storeUnavailable(deps, cfg, err)
		}
		deps.Logger.Error("failed to open store", "code", CodeStoreCorrupt, "dir", cfg.Store.String(), "error", err.Error())
		return nil, &ExitError{Code: CodeStoreCorrupt, Exit: ExitConfig, Err: err}
	}
	if s, ok := st.(*store.S3); ok && s.RawWithoutDatabase() {
		attrs := []any{"code", CodeStoreCorrupt, "store", cfg.Store.String(), "action", lostDatabaseAction}
		if !readOnly {
			st.Close()
			deps.Logger.Error("the S3 store has raw files but no database; stopped so that the findings and approvals are not overwritten with an empty database", attrs...)
			return nil, &ExitError{Code: CodeStoreCorrupt, Exit: ExitConfig, Err: errLostDatabase}
		}
		deps.Logger.Warn("the S3 store has raw files but no database; showing an empty database", attrs...)
	}
	al, err := allowlist.Load(cfg.Allowlist)
	if err != nil {
		st.Close()
		deps.Logger.Error("invalid allowlist", "code", CodeConfigInvalid, "path", cfg.Allowlist, "error", err.Error())
		return nil, &ExitError{Code: CodeConfigInvalid, Exit: ExitConfig, Err: err}
	}
	ranges, err := LoadIPRanges(cfg)
	if err != nil {
		st.Close()
		deps.Logger.Error("invalid ip_ranges", "code", CodeConfigInvalid, "path", cfg.IPRanges, "error", err.Error())
		return nil, &ExitError{Code: CodeConfigInvalid, Exit: ExitConfig, Err: err}
	}
	return &Engine{cfg: cfg, deps: deps, st: st, al: al, ranges: ranges, log: deps.Logger, scratch: mode == openScratch}, nil
}

const lostDatabaseAction = "arata rebuild --from-scratch builds it from raw, or restore the previous version if the bucket has versioning"

var errLostDatabase = errors.New("the S3 store has raw files but no database")

func openStore(ctx context.Context, cfg *config.Config, deps Deps, scratch bool) (store.Store, error) {
	if cfg.Store.Scheme != "s3" {
		if scratch {
			return store.OpenScratch(cfg.Store.Dir)
		}
		return store.Open(cfg.Store.Dir)
	}
	api, err := deps.S3Store(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", store.ErrS3Unavailable, err)
	}
	if scratch {
		return store.OpenS3Scratch(ctx, api, s3Location(cfg))
	}
	return store.OpenS3(ctx, api, s3Location(cfg))
}

func s3Location(cfg *config.Config) store.S3Location {
	return store.S3Location{Bucket: cfg.Store.Bucket, Prefix: cfg.Store.Prefix}
}

// isStoreUnavailable は S3 に問い合わせられなかった (期限切れを含む) か。破損と区別する。中断 (context.Canceled) は含めない。
func isStoreUnavailable(err error) bool {
	return errors.Is(err, store.ErrS3Unavailable) || errors.Is(err, context.DeadlineExceeded)
}

func storeUnavailable(deps Deps, cfg *config.Config, err error) error {
	deps.Logger.Error("cannot reach the S3 store", "code", CodeStoreUnavailable, "store", cfg.Store.String(), "error", err.Error())
	return &ExitError{Code: CodeStoreUnavailable, Exit: ExitConfig, Err: err}
}

// Rebuild は raw JSONL から audit.sqlite を作り直す (ADR 0033)。ソースの順は設定に従う。
// ロック失敗は STORE_LOCKED、既存の SQLite が無い・読めないときは STORE_CORRUPT (exit 2。--from-scratch を案内する)。
// s3:// では別の実行が先に書いたら STORE_CONFLICT、問い合わせられなければ STORE_UNAVAILABLE。
func Rebuild(ctx context.Context, cfg *config.Config, deps Deps, o store.RebuildOptions) (*store.RebuildResult, error) {
	deps.fill(cfg)
	o.SourceOrder = nil
	for _, src := range cfg.Sources {
		o.SourceOrder = append(o.SourceOrder, src.ID)
	}
	if cfg.Retention.UserIPKeepDays() > 0 {
		o.UserIPKeepFrom = userIPKeepFrom(cfg, deps.Now())
	}
	o.Now = deps.Now()
	res, err := rebuildStore(ctx, cfg, deps, o)
	if err == nil {
		return res, nil
	}
	dir := cfg.Store.String()
	switch {
	case errors.Is(err, store.ErrLocked):
		deps.Logger.Error("store is locked by another process", "code", CodeStoreLocked, "dir", dir)
		return nil, &ExitError{Code: CodeStoreLocked, Exit: ExitConfig, Err: err}
	case errors.Is(err, store.ErrConflict):
		return nil, storeConflict(deps, cfg, err)
	case errors.Is(err, store.ErrS3Unavailable):
		return nil, storeUnavailable(deps, cfg, err)
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		deps.Logger.Error("rebuild interrupted; the store is unchanged", "code", CodeInterrupted, "dir", dir, "error", err.Error())
		return nil, err
	case errors.Is(err, store.ErrNoDatabase) || !o.FromScratch:
		deps.Logger.Error("cannot read the existing database to carry over runs, findings and principal status", "code", CodeStoreCorrupt, "dir", dir, "error", err.Error(),
			"action", "arata rebuild --from-scratch builds it from raw only (findings start empty; every open finding is reported again as new on the next run)")
		return nil, &ExitError{Code: CodeStoreCorrupt, Exit: ExitConfig, Err: err}
	}
	deps.Logger.Error("rebuild failed; the store is unchanged", "code", CodeStoreCorrupt, "dir", dir, "error", err.Error())
	return nil, &ExitError{Code: CodeStoreCorrupt, Exit: ExitConfig, Err: err}
}

func rebuildStore(ctx context.Context, cfg *config.Config, deps Deps, o store.RebuildOptions) (*store.RebuildResult, error) {
	if cfg.Store.Scheme == "s3" {
		api, err := deps.S3Store(ctx, cfg)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", store.ErrS3Unavailable, err)
		}
		return store.RebuildS3(ctx, api, s3Location(cfg), o)
	}
	if o.FromScratch {
		if err := os.MkdirAll(cfg.Store.Dir, 0o750); err != nil {
			return nil, err
		}
	}
	return store.Rebuild(ctx, cfg.Store.Dir, o)
}

func storeConflict(deps Deps, cfg *config.Config, err error) error {
	deps.Logger.Error("another run updated the store first; this run's results were not saved and nothing was overwritten", "code", CodeStoreConflict, "store", cfg.Store.String(),
		"error", err.Error(), "action", "run the same command again")
	return &ExitError{Code: CodeStoreConflict, Exit: ExitConfig, Err: err}
}

// Commit は書き込みを確定する (ADR 0034)。書き込み系のコマンドが成功したときだけ呼ぶ。dir:// では何もしない。
// s3:// では以後ストアを読み書きできないので、最後に呼ぶ (Close は別に要る)。別の実行が先に書いていたら STORE_CONFLICT。
func (e *Engine) Commit(ctx context.Context) error {
	err := e.st.Commit(ctx)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrConflict):
		return storeConflict(e.deps, e.cfg, err)
	case isStoreUnavailable(err):
		return storeUnavailable(e.deps, e.cfg, err)
	}
	return err
}

// Close はストアを閉じる。Commit していない s3:// の書き込みは捨てる。
func (e *Engine) Close() error { return e.st.Close() }

// Store は下層のストア (review など後続コマンド用)。
func (e *Engine) Store() store.Store { return e.st }

// CollectResult は収集の結果。
type CollectResult struct {
	SourcesOK     []string
	SourcesFailed []string
	Errors        []report.CollectError
	Records       int
	// DeniedEvents は拒否された呼び出し (access_denied の error_codes) として出した trail_event の数 (run の stats の目安。重複排除の前)。
	DeniedEvents int
	// SecretReadEvents は秘匿値の読み取り (secret_access が見る操作。成否・復号の有無を問わない) として出した trail_event の数
	// (保存量の目安。GetParameter はアプリの起動ごとに呼ばれて多い。重複排除の前。ADR 0027)。
	SecretReadEvents int
	// UnusedRegionEvents はふだん使わないリージョン (cloudtrail-unused-regions) の書き込みとして出した trail_event の数、
	// UnusedRegionsScanned はそのソースが引いたリージョン (ADR 0032。run の stats に残す)。
	UnusedRegionEvents   int
	UnusedRegionsScanned []string
	// Formats は cloudwatch-logs ソースの解釈率 (失敗したソースも計測できた分は入る)。
	Formats []report.FormatCoverage
	// yielded はソースごとに出せるレコード種類 (チェックの skip 判定に使う)
	yielded map[string][]record.Kind
	// attempted は収集を試みたソース (プロファイルが必要としないソースは試みない)
	attempted map[string]bool
	// unavailable は収集は成功したが取れないレコード種類と理由 (GuardDuty 無効など)。
	unavailable map[record.Kind]string
	// partialItems は一部の項目が取れなかったソースがある (posture の権限不足など。終了コード 3)。
	partialItems bool
	// outOfRange は範囲がロググループの作成前 / 保持期間外で問い合わせなかったソースと理由 (データなしとして成功扱い)。
	outOfRange map[string]string
	// scanFrom はソースごとに実際に読み始めた時刻 (再走査を含む)。途切れずに読めている始まり (source_covered_from) に使う (ADR 0064)。
	scanFrom map[string]time.Time
	// scanTo は max_collect で窓の終わりより前で止めたソースの、読み終えた時刻 (ADR 0064)。位置はここまで進める。
	scanTo map[string]time.Time
	// coveredTo は時の単位で読む cloudwatch-logs のソース (collect: hourly) が読み終えた時 (ADR 0065)。位置はここまで進める (partial にはしない)。
	// ゼロなら読む時が無かった (前の位置のまま)。
	coveredTo map[string]time.Time
	// ipList は作り直した怪しい IP の一覧の数 (ADR 0069。ip_list: が無ければ空)。
	ipList ipListStats
	// held は FORMAT_MISMATCH で値を出すのを止めた時の単位のソースと、止めた所 (UTC の日の頭。ADR 0096)。失敗したソースだが、
	// 止めた所より前の日の値は出してあるので、位置は読み終えた時 (coveredTo) まで進める。
	held map[string]time.Time
	// evaluated は held のうち、止めたのが run の終わりの日 (新しい日) だけのソース。前の日の値はそろっているので、
	// その種類を要るチェックを skip しない (coverage.sources_failed[].evaluated_until)。
	evaluated map[string]bool
	// positionless は、形式を読む種類を選ばずに読んだソース (signup_burst の B だけ。ADR 0098 の 5 節)。位置を進めない
	positionless map[string]bool
}

func (r CollectResult) partial() bool {
	return len(r.SourcesFailed) > 0 || r.partialItems || len(r.scanTo) > 0
}

// CollectOptions は Collect の対象の絞り込み。
type CollectOptions struct {
	// SourceIDs が空でなければそのソースだけ。
	SourceIDs []string
	// Needs が空でなければ、そのレコード種類を出すソースだけ (プロファイルのチェックが必要とするもの)。
	Needs map[record.Kind]bool
	// SourceNeeds はソースごとの Needs (あるソースは Needs の代わりにこれで選ぶ)。収集だけの run が、日の頭から読み直すソースの
	// signup_burst の B だけを読むのに使う (ADR 0098 の 5 節)。
	SourceNeeds map[string]map[record.Kind]bool
	// PrincipalStatus は新規主体の初期状態 (unknown / baseline)。
	PrincipalStatus string
	// RunID はログに添える。
	RunID string
	// Rescan は各ソースの ingest_delay だけ窓の前を再走査する (run。ADR 0013)。init のチャンクは取り込み済みの過去の日を
	// 続けて引くので再走査しない (最後の日の終わり側は次の run の再走査が拾う)。
	Rescan bool
	// BaseFrom は再走査の基準 (ゼロなら窓の From)。SourceFrom はそこより前から引くソース (失敗した期間の追いつき。ADR 0038)。
	BaseFrom   time.Time
	SourceFrom map[string]time.Time
	// SourceAhead は、別の run が窓の始まりより先まで読んだソースの位置 (ADR 0064)。そのソースは位置から続きだけを読む。
	SourceAhead map[string]time.Time
	// SourceStart はソースの読み始め (再走査の前) をそのまま決める (収集だけの run。ADR 0064)。SourceTo は max_collect で止める時刻。
	SourceStart map[string]time.Time
	SourceTo    map[string]time.Time
	// Listed は、確定した日の count_rule_status の listed (一覧の IP に絞った問い合わせ。ADR 0069) を流す (run と collect。init は流さない)。
	Listed bool
	// ListedWholeWindow は、listed を直近の確定した日だけでなく、読んだ範囲の確定した日の全部について流す (collect --window で過去を足すとき)。
	ListedWholeWindow bool
}

// Collect は設定の sources から窓内を収集し、ストアへ反映する。失敗したソースは記録して続行する。
//
// 決定: run はプロファイルのチェックが必要とするレコードを出すソースだけを引く (hourly で Logs Insights を回さないため。設計書 3 章)。
// 決定 (ADR 0013): o.Rescan なら各ソースは [From - ingest_delay, To) を引く (前回の窓の末尾に起きて遅れて記録されたイベントを拾う)。
// trail_event には収集の時刻 (w.CollectedAt、ゼロなら今) を付け、イベント型チェックが遅れて届いたものを見分けられるようにする。
func (e *Engine) Collect(ctx context.Context, w collect.Window, o CollectOptions) CollectResult {
	if w.CollectedAt.IsZero() {
		w.CollectedAt = e.deps.Now()
	}
	res := CollectResult{SourcesOK: []string{}, SourcesFailed: []string{}, Errors: []report.CollectError{}, Formats: []report.FormatCoverage{},
		yielded: map[string][]record.Kind{}, attempted: map[string]bool{}, unavailable: map[record.Kind]string{}, outOfRange: map[string]string{},
		scanFrom: map[string]time.Time{}, scanTo: map[string]time.Time{}, coveredTo: map[string]time.Time{}, ipList: ipListStats{},
		held: map[string]time.Time{}, evaluated: map[string]bool{}, positionless: map[string]bool{}}
	denied := map[string]bool{}
	for _, c := range e.cfg.Checks.AccessDenied.ErrorCodes {
		denied[c] = true
	}
	if !e.cfg.MultiWindowsWanted() {
		// 使わない設定になったら、利用者と IP の組を残さない (ADR 0129 の 3 節)
		if err := e.st.ClearMultiWindows(ctx); err != nil {
			e.log.Info("cannot clear the hourly sources of users (multi_source_windows); the next collection tries again", "error", err.Error())
		}
	}
	want := map[string]bool{}
	for _, id := range o.SourceIDs {
		want[id] = true
	}
	for _, src := range e.cfg.Sources {
		if len(want) > 0 && !want[src.ID] {
			continue
		}
		needs := o.Needs
		if n, ok := o.SourceNeeds[src.ID]; ok {
			needs = n
		}
		if len(needs) > 0 && !anyNeeded(kindsOf(e.cfg, src), needs) {
			continue
		}
		if len(needs) == 0 && len(formatKinds(src)) == 0 && src.Kind == config.KindCloudWatchLogs {
			// 決定 (ADR 0050): 種類を絞らない収集 (collect・init) は log_hygiene を流さない。format: text のソースには他に引くものが無い
			e.log.Debug("source has no format aggregates (it is read only in a run of a profile whose checks read it); skipping", "source", src.ID)
			continue
		}
		res.attempted[src.ID] = true
		// 決定 (ADR 0098 の 5 節): 形式を読む種類を選ばない収集 (hourly が signup_burst の B だけを読む) は、ソースの位置を進めない。
		// 位置はプロファイルをまたいで共有するので (ADR 0064)、進めると daily が形式の集計を続きからしか読まなくなる
		if len(needs) > 0 && len(formatKinds(src)) > 0 && !anyNeeded(formatKinds(src), needs) {
			res.positionless[src.ID] = true
		}
		c, err := e.collector(ctx, src)
		if err == nil {
			if lc, ok := c.(*cwlogs.Collector); ok {
				if len(needs) > 0 {
					lc.Select(needs)
				}
				// log_hygiene の範囲は run の窓。失敗したソースの追いつき (ADR 0038) の分は足さない (cwlogs.Collector.HygieneFrom)
				lc.HygieneFrom = w.From
				if !o.BaseFrom.IsZero() {
					lc.HygieneFrom = o.BaseFrom
				}
			}
			res.yielded[src.ID] = c.Yields()
			n := 0
			snapshots := map[record.Kind][]record.SnapshotItem{}
			sink := collect.SinkFunc(func(ctx context.Context, rec record.Record) error {
				n++
				switch v := rec.(type) {
				case record.TrailEvent:
					v.CollectedAt = w.CollectedAt
					if src.Kind == config.KindCloudTrailUnusedRegions {
						// 既存の stats (denied_events / secret_read_events) を変えない
						res.UnusedRegionEvents++
						rec = v
						break
					}
					if denied[v.ErrorCode] {
						res.DeniedEvents++
					}
					if checks.IsSecretRead(v) {
						res.SecretReadEvents++
					}
					rec = v
				case record.PrincipalSeen:
					// rebuild が (arn, ip) の行を最初に作った記録を決めるのに使う (ADR 0033)
					v.CollectedAt = w.CollectedAt
					rec = v
				case record.SnapshotItem:
					snapshots[v.Kind] = append(snapshots[v.Kind], v)
				}
				return e.ingest(ctx, src.ID, rec, o.PrincipalStatus)
			})
			sw := w
			sw.ScanFrom = time.Time{}
			if o.Rescan {
				if !o.BaseFrom.IsZero() {
					sw.From = o.BaseFrom
				}
				if t, ok := o.SourceFrom[src.ID]; ok && t.Before(sw.From) {
					sw.From = t
				}
				if t, ok := o.SourceAhead[src.ID]; ok && t.After(sw.From) {
					sw.From = t
				}
				if t, ok := o.SourceStart[src.ID]; ok {
					sw.From = t
				}
				if t, ok := o.SourceTo[src.ID]; ok && t.Before(sw.To) {
					sw.To = t
				}
				if sw.From.After(sw.To) {
					sw.From = sw.To
				}
				sw.ScanFrom = sw.From.Add(-src.IngestDelay)
				// 決定 (ADR 0064): CloudTrail は時の頭から引き直す (主体の活動の集計を時ごとに置き換えるので、その時の全件を数える)
				if src.Kind == config.KindCloudTrailLookup || src.Kind == config.KindCloudTrailS3 {
					sw.ScanFrom = sw.ScanFrom.Truncate(time.Hour)
				}
			}
			res.scanFrom[src.ID] = sw.Start()
			err = c.Collect(ctx, sw, sink)
			if lc, ok := c.(*cwlogs.Collector); ok && src.CollectHourly() {
				res.coveredTo[src.ID] = lc.CoveredTo()
				if err == nil && lc.Limited() {
					res.scanTo[src.ID] = lc.CoveredTo()
					e.log.Warn("source reached max_collect; collecting up to the limit and continuing next time", "code", CodeSourceCollectLimited, "source", src.ID,
						"until", lc.CoveredTo().UTC().Format(time.RFC3339), "max_collect", src.MaxCollectRaw, "run_id", o.RunID)
				}
			}
			res.Records += n
			if ur, ok := c.(*cloudtrail.UnusedRegions); ok {
				res.UnusedRegionsScanned = append(res.UnusedRegionsScanned, ur.ScannedRegions()...)
			}
			if fr, ok := c.(collect.FormatReporter); ok && fr.FormatStats() != nil {
				if r := fr.FormatStats().OutOfRange; r != "" {
					res.outOfRange[src.ID] = r
				}
				fc := e.formatCoverage(ctx, *fr.FormatStats(), err, o.RunID)
				if err == nil {
					fc.Yields = providedKinds(c)
				}
				res.Formats = append(res.Formats, fc)
			}
			if err == nil {
				err = e.replaceSnapshots(ctx, c, src.ID, snapshots, w.CollectedAt, &res)
			}
			if err == nil {
				e.partialProblems(c, src, o.RunID, &res)
			}
			if err == nil {
				to := sw.To.Add(-time.Nanosecond)
				if t, ok := res.coveredTo[src.ID]; ok && !t.IsZero() {
					to = t.Add(-time.Nanosecond)
				}
				err = e.updateIPList(ctx, src, sw.Start(), to, res.ipList)
			}
			if lc, ok := c.(*cwlogs.Collector); ok && err == nil && o.Listed {
				until := sw.To
				if t, ok := res.coveredTo[src.ID]; ok && !t.IsZero() {
					until = t.Add(src.IngestDelay) // 時の単位で読んだソースは、読み終えた時がもう ingest_delay を引いてある
				}
				from := time.Time{}
				if o.ListedWholeWindow {
					from = sw.Start()
				}
				err = e.updateListed(ctx, src, lc, from, sw.Start(), until, o.RunID)
				refreshScanned(res.Formats, lc.FormatStats())
			}
		}
		if err != nil {
			ce := collect.Classify(src.ID, "", err)
			attrs := []any{"code", ce.Code, "source", src.ID, "kind", src.Kind, "error", ce.Err.Error()}
			if ce.Action != "" {
				attrs = append(attrs, "action", ce.Action)
			}
			for _, k := range sortedKeys(ce.Details) {
				attrs = append(attrs, k, ce.Details[k])
			}
			if o.RunID != "" {
				attrs = append(attrs, "run_id", o.RunID)
			}
			e.log.Error("collect failed", attrs...)
			res.SourcesFailed = append(res.SourcesFailed, src.ID)
			// 決定 (ADR 0037): AWS のエラー文は主体の ARN (セッション名) を含むので、そのままレポートに写さない
			msg := record.MaskIdentity(ce.Err.Error())
			if ce.Action != "" {
				msg = ce.Action + ": " + msg
			}
			re := report.CollectError{Source: src.ID, Code: ce.Code, Action: ce.Action, Message: msg}
			// 決定 (ADR 0096): 時の単位で読むソースが、新しい日 (run の終わりの日) だけで解釈率を下回ったなら、前の日の値でチェックを評価する。
			// 評価した値の終わりを evaluated_until に出す (機械が読む値。この時刻から後の値はこの報告に入っていない)
			if ce.Code == collect.CodeFormatMismatch && !ce.HeldFrom.IsZero() {
				res.held[src.ID] = ce.HeldFrom
				if !ce.HeldFrom.Before(cwlogs.DayStart(w.To)) {
					res.evaluated[src.ID] = true
					re.EvaluatedUntil = ce.HeldFrom.UTC().Format(time.RFC3339)
				}
			}
			if !ce.CoveredFrom.IsZero() {
				re.CoveredFrom, re.CoveredUntil = ce.CoveredFrom.UTC().Format(time.RFC3339), ce.CoveredUntil.UTC().Format(time.RFC3339)
				e.log.Info("partial data kept for failed source", "source", src.ID, "covered_from", re.CoveredFrom, "covered_until", re.CoveredUntil)
			}
			res.Errors = append(res.Errors, re)
			continue
		}
		res.SourcesOK = append(res.SourcesOK, src.ID)
		if t, ok := o.SourceTo[src.ID]; ok && t.Before(w.To) {
			res.scanTo[src.ID] = t
		}
		attrs := []any{"source", src.ID, "from", w.From.UTC().Format(time.RFC3339), "to", w.To.UTC().Format(time.RFC3339)}
		if f, ok := c.(collect.FormatReporter); ok && f.FormatStats() != nil {
			// Logs Insights の読み取り量 (max_scan_gb に対してどれだけ使ったか)
			attrs = append(attrs, "bytes_scanned", f.FormatStats().BytesScanned)
		}
		if t, ok := res.coveredTo[src.ID]; ok && !t.IsZero() {
			attrs = append(attrs, "covered_to", t.UTC().Format(time.RFC3339))
		}
		if o.Rescan {
			attrs = append(attrs, "scan_from", w.From.Add(-src.IngestDelay).UTC().Format(time.RFC3339))
		}
		e.log.Info("collect ok", attrs...)
	}
	return res
}

// replaceSnapshots は成功した収集のスナップショットで (kind, source) を丸ごと置き換える (取れた項目が 0 件なら空にする)。
// 決定 (ADR 0015): 失敗した収集では置き換えない (前回のまま。チェックは skip されるので、権限を失ったことを解消と誤認しない)。
// 取れない種類 (GuardDuty 無効など) も置き換えず、理由を記録してチェックを skip させる。
func (e *Engine) replaceSnapshots(ctx context.Context, c collect.Collector, sourceID string, items map[record.Kind][]record.SnapshotItem, at time.Time, res *CollectResult) error {
	var unavailable map[record.Kind]string
	if ar, ok := c.(collect.AvailabilityReporter); ok {
		unavailable = ar.Unavailable()
	}
	for _, k := range c.Yields() {
		if reason, ok := unavailable[k]; ok {
			res.unavailable[k] = sourceID + ": " + reason
			e.log.Info("record kind is unavailable", "source", sourceID, "kind", string(k), "reason", reason)
			continue
		}
		if !record.SnapshotKinds[k] {
			continue
		}
		if err := e.st.ReplaceSnapshot(ctx, k, sourceID, items[k], at); err != nil {
			return err
		}
	}
	return nil
}

// partialProblems は一部の項目だけ取れなかった collector の問題を、標準エラーと coverage (partial) に出す (ソースは成功扱いで評価する)。
func (e *Engine) partialProblems(c collect.Collector, src config.Source, runID string, res *CollectResult) {
	pr, ok := c.(collect.PartialReporter)
	if !ok {
		return
	}
	for _, p := range pr.Problems() {
		attrs := []any{"code", p.Code, "source", src.ID, "kind", src.Kind, "action", p.Action, "error", p.Err.Error()}
		if runID != "" {
			attrs = append(attrs, "run_id", runID)
		}
		e.log.Error("collect partially failed; evaluating with the items that were fetched", attrs...)
		res.Errors = append(res.Errors, report.CollectError{Source: src.ID, Code: p.Code, Action: p.Action, Partial: true, Message: p.Action + ": " + p.Err.Error()})
		res.partialItems = true
	}
}

func (e *Engine) collector(ctx context.Context, src config.Source) (collect.Collector, error) {
	switch src.Kind {
	case config.KindCloudTrailUnusedRegions:
		// 有効なリージョンの一覧 (Account Management) はグローバルなので us-east-1 のクライアントで引く
		cl, err := e.deps.Account(ctx, e.cfg, src, config.GlobalRegion)
		if err != nil {
			return nil, err
		}
		c := cloudtrail.NewUnusedRegions(src.ID, cl.Account, e.cfg.ActiveRegions(), func(ctx context.Context, region string) (cloudtrail.API, error) {
			return e.deps.CloudTrail(ctx, e.cfg, src, region)
		})
		c.Limiter = e.deps.Limiter
		c.Logger = e.log
		if e.deps.Sleep != nil {
			c.Sleep = e.deps.Sleep
		}
		return c, nil
	case config.KindCredentialReport, config.KindGuardDuty, config.KindAccessAnalyzer, config.KindPosture, config.KindWAFConfig, config.KindCostAnomaly:
		clients := make([]account.Clients, 0, len(src.Regions))
		for _, region := range src.Regions {
			cl, err := e.deps.Account(ctx, e.cfg, src, region)
			if err != nil {
				return nil, err
			}
			clients = append(clients, cl)
		}
		var c interface {
			collect.Collector
			SetSleep(func(ctx context.Context, d time.Duration) error)
			SetLogger(*slog.Logger)
		}
		switch src.Kind {
		case config.KindCredentialReport:
			c = account.NewCredentialReport(src.ID, clients...)
		case config.KindGuardDuty:
			c = account.NewGuardDuty(src.ID, clients...)
		case config.KindAccessAnalyzer:
			c = account.NewAccessAnalyzer(src.ID, clients...)
		case config.KindCostAnomaly:
			// regions は us-east-1 に固定 (Cost Explorer の API。config で検証済み)
			c = account.NewCostAnomaly(src.ID, e.cfg.Checks.CostAnomaly.LookbackDays, e.cfg.Checks.CostAnomaly.MinImpactUSD, clients...)
		case config.KindWAFConfig:
			// CLOUDFRONT の WebACL は us-east-1 にしか無いので、regions に関係なく us-east-1 のクライアントを足す
			cf, err := e.deps.Account(ctx, e.cfg, src, config.GlobalRegion)
			if err != nil {
				return nil, err
			}
			c = account.NewWAFConfig(src.ID, cf, clients...)
		default:
			c = account.NewPosture(src.ID, clients...)
		}
		c.SetLogger(e.log)
		if e.deps.Sleep != nil {
			c.SetSleep(e.deps.Sleep)
		}
		return c, nil
	case config.KindCloudWatchLogs:
		api, err := e.deps.CloudWatchLogs(ctx, e.cfg, src, src.Regions[0])
		if err != nil {
			return nil, err
		}
		c, err := cwlogs.New(src, e.cfg.Checks, api)
		if err != nil {
			return nil, err
		}
		c.SetStreamSiblings(streamSiblings(e.cfg.Sources, src))
		if src.CollectHourly() || len(partKindsOf(e.cfg, src)) > 0 {
			// 部分の行の置き場所はストア (ADR 0065。signup_burst の B と、A (user_activity) も時の部分の行を置く。ADR 0098 の 5 節)
			c.Parts = e.st
		}
		if e.cfg.Checks.UserInactiveAccess.Covers(src.ID) {
			// 利用者の最後の活動の日 (ADR 0098 の 4 節)。A を読んだ時ごとに進める
			c.LastSeen = e.st
			c.LastSeenRetentionDays = int(e.cfg.Retention.UserLastSeen / (24 * time.Hour))
			// 再設定の後のアカウントの変更の送り元のまとまり (ADR 0115)。チェックが再設定の送り元に使うのと同じ表で中継を引く
			c.SourceGroup = e.ranges.SourceGroup
			c.GroupWith = e.ranges.GroupWith
		}
		if e.cfg.Checks.LoginFollowup.Covers(src.ID) {
			// いつもの送り元の表 (ADR 0163 の 2 節)。ログイン中の要求を、利用者と回線の会社にまとめて当てる。会社の表を読めない回は当てない
			c.Sources = e.st
			c.Signups = e.st
			c.SourceOrgs, _ = e.orgsTable()
			c.SourceOptions = e.userSourceOptions()
		}
		if e.cfg.Checks.UserMultiSource.Covers(src.ID) {
			// IP ごとの利用者の数 (ADR 0099 の 7 節)。user_multi_source の止める案の巻き添えの根拠
			c.IPUsers = e.st
			c.IPUsersRetentionDays = e.cfg.Retention.IPUserDaysDays()
			// 日の値に残す窓を、チェックと同じ数え方で選ぶ (ADR 0104 の追記)。日の値は全プロファイルで共有するので、全体の checks: の値
			c.MultiCount = checks.UserMultiSource{Config: e.cfg.Checks.UserMultiSource, Ranges: e.ranges}.Counter(e.al)
			if e.cfg.MultiWindowsWanted() {
				// 利用者ごとの 60 分の窓と IP (ADR 0129 の 3 節)。組織と国の判定を使う設定のときだけ、短い間だけ残す
				c.MultiWindows = e.st
			}
		}
		if e.cfg.Checks.UserWatch.Enabled() && contains(e.cfg.UserWatchSources(), src.ID) {
			// 見張る利用者の送り元の国 (ADR 0144 の 2 節)。送り元はその場で国に変え、残さない
			c.Country = e.watchCountry()
		}
		if src.Request != nil && src.Request.Suspension != nil {
			// 凍結の状態 (ADR 0106 の 2 節)。解釈率のクエリの日ごとの結果から当てる
			c.Suspensions = e.st
			c.SuspensionRetentionDays = e.cfg.Retention.SuspensionOpenDays()
		}
		if e.cfg.Checks.EndpointDeniedSpike.Covers(src.ID) {
			// 束の拒否の送り元の数え方 (ADR 0112 の 4 節)。日の値に IP を残さないので、allowlist を収集の側で当てる
			c.DeniedSource = deniedSourceKey(e.al)
		}
		if c.Write != nil && e.al != nil {
			// 番号の無い書き込みを送り元で数える (ADR 0154)。allowlist の source_ips の送り元は数えない (平常帯の値に IP を残さないので、収集の側で外す)
			al := e.al
			c.Write.Counted = func(ip netip.Addr, _ time.Time) bool { return !al.SourceIPAllowed(ip.Unmap().String()) }
		}
		if e.watch != nil && contains(e.cfg.WatchSources(), src.ID) {
			// 見張りの一覧の対象の材料 (ADR 0166 の 3 節)。一覧を読んだ回だけ
			c.Watch = e.watchPlan(src.ID)
		}
		if e.cfg.Checks.DestFanout.Covers(src.ID) {
			// 宛先の数の送り元のまとまり (ADR 0117 の 5 節)。source_ips・shared_sources・中継の出口はまとまりにしない
			c.DestGroup = destGroupKey(e.al, e.ranges)
		}
		if e.cfg.Checks.ClientMismatch.Covers(src.ID) && e.al != nil {
			// allowlist の client_fingerprints の組には、止める案の IP を引かない (ADR 0100 の 5 節)
			c.ClientAllowed = e.al.ClientFingerprintAllowed
		}
		// 怪しい IP の一覧の元の日の値は、一覧を作るときだけ出す (ADR 0069)
		c.IPList = e.cfg.IPList != nil
		if e.deps.Sleep != nil {
			c.Sleep = e.deps.Sleep
		}
		c.Now = e.deps.Now
		c.Logger = e.log
		return c, nil
	case config.KindCloudTrailLookup:
		clients := make([]cloudtrail.RegionClient, 0, len(src.Regions))
		for _, region := range src.Regions {
			api, err := e.deps.CloudTrail(ctx, e.cfg, src, region)
			if err != nil {
				return nil, err
			}
			clients = append(clients, cloudtrail.RegionClient{Region: region, API: api})
		}
		c := cloudtrail.New(src.ID, clients...)
		// 拒否された呼び出しを events に残すコードは設定に従う (access_denied。ADR 0021)
		c.Notable = cloudtrail.NotableWith(e.cfg.Checks.AccessDenied.ErrorCodes)
		c.WAFChanges = e.cfg.Checks.DefenseEvasion.WAF.EventNames()
		c.Limiter = e.deps.Limiter
		c.Logger = e.log
		if e.deps.Sleep != nil {
			c.Sleep = e.deps.Sleep
		}
		return c, nil
	case config.KindCloudTrailS3:
		api, err := e.deps.CloudTrailS3(ctx, e.cfg, src)
		if err != nil {
			return nil, err
		}
		c := cloudtrail.NewS3(src.ID, cloudtrail.TrailLocation{Bucket: src.Bucket, Prefix: src.Prefix, OrganizationID: src.OrganizationID,
			AccountID: src.AccountID, Regions: src.Regions}, api)
		c.Notable = cloudtrail.NotableWith(e.cfg.Checks.AccessDenied.ErrorCodes)
		c.WAFChanges = e.cfg.Checks.DefenseEvasion.WAF.EventNames()
		c.Delay = src.IngestDelay
		c.Logger = e.log
		return c, nil
	}
	return nil, fmt.Errorf("unsupported source kind %q", src.Kind)
}

func (e *Engine) ingest(ctx context.Context, source string, rec record.Record, principalStatus string) error {
	if m, ok := rec.(record.Metric); ok && record.IsUserIPMetric(m.Metric) {
		return e.ingestUserIP(ctx, m)
	}
	if err := e.st.AppendRaw(ctx, source, rec); err != nil {
		return err
	}
	switch v := rec.(type) {
	case record.TrailEvent:
		return e.st.InsertEvent(ctx, v)
	case record.PrincipalSeen:
		return e.st.UpsertPrincipalSeen(ctx, v, principalStatus)
	case record.Metric:
		return e.st.UpsertMetric(ctx, v)
	}
	return nil
}

// EvalResult は評価の結果。
type EvalResult struct {
	Results []checks.Result
	// Proposals は WAF の修正提案の候補 (waf_review。ADR 0023)。
	Proposals []schema.Proposal
	// CoverageNotes はチェックが返した注記 (判定しなかった記録など。checks.Noter)。report.json の coverage.notes に出す。
	CoverageNotes []string
	// Resets は 1 件ずつの指摘にしなかった再設定の数 (checks.ResetCounter)。report.json の coverage.resets に出す。
	Resets []schema.ResetCount
	// HoursSuspect・HoursUnjudged は、欠けた部品と、判定できなかった部品 (checks.HourCoverer。ADR 0162)。report.json の coverage.hours_suspect・hours_unjudged に出す。
	HoursSuspect  []schema.HourSuspect
	HoursUnjudged []schema.HourUnjudged
	ChecksRun     []string
	ChecksSkipped []report.SkippedCheck
	// Inputs は走ったチェックのうち材料を数えられるものの材料の数 (ADR 0118 の 2 節。report.json の coverage.inputs)。
	Inputs []report.CheckInput
	// Deferred はプロファイルの重大度の下限 (min_severity) より下で、差分判定に渡さずに捨てた観測の数 (ADR 0082)。
	Deferred int
	// Trial は試しの検査 (profiles.<名前>.trial。ADR 0168) の観測の数。TrialChecks は走った試しの検査。
	Trial       int
	TrialChecks []string
	// Watchlist は見張りの一覧の、この回の状態 (ADR 0166。報告の watchlist)。チェック watchlist が走らなければ nil。
	Watchlist *schema.Watchlist
	// DeferredItems は捨てた観測の検査・重大度・Key (ADR 0163 の 5 節。report.json の deferred_items)。ストアには書かない。
	DeferredItems []schema.DeferredItem
	// SourcesUnjudged は走ったチェックが判定できないソース (ADR 0135。report.json の coverage.sources_unjudged)。
	SourcesUnjudged []report.SourceUnjudged
}

// Evaluate はプロファイルのチェックを走らせ、差分判定の結果を返す。
// cr が nil なら「全ソースが取れた」とみなす (collect を伴わない evaluate コマンド用)。
func (e *Engine) Evaluate(ctx context.Context, profileName string, w collect.Window, cr *CollectResult) (EvalResult, error) {
	prof, ok := e.cfg.Profiles[profileName]
	if !ok {
		return EvalResult{}, e.configErr(fmt.Errorf("profile %q is not defined", profileName))
	}
	if ps := trialProblems(profileName, prof, e.registry(profileName)); len(ps) > 0 {
		return EvalResult{}, e.configErr(errors.New(ps[0]))
	}
	if err := e.syncPrincipalStatus(ctx, w.To); err != nil {
		return EvalResult{}, err
	}
	res := EvalResult{ChecksRun: []string{}, ChecksSkipped: []report.SkippedCheck{}}
	// 証拠の列を整える (schema 12 への移行と、古い版で片付けた行。ADR 0103 の 9 節)
	if err := e.reconcileEvidence(ctx); err != nil {
		return EvalResult{}, err
	}
	// 人が allowlist.yaml を直接編集して承認した主体の finding を解消する (approve を経由しない経路)
	resolved, err := e.resolveAllowlisted(ctx, e.al, w.To, e.deps.Now(), "")
	if err != nil {
		return EvalResult{}, err
	}
	for _, f := range resolved {
		res.Results = append(res.Results, checks.Result{Class: checks.ClassResolved, Finding: f})
	}
	available, failedKinds := e.availableKinds(cr)
	configured := configuredKinds(e.cfg)
	if ps := watchlistProblems(e.cfg, profileName, e.deps.Registry); len(ps) > 0 {
		return EvalResult{}, e.configErr(errors.New(ps[0]))
	}
	watch, excepts, err := e.watchInput(ctx, w)
	if err != nil {
		return EvalResult{}, err
	}
	reg := e.registry(profileName)
	reg.SetWatchlist(watch)
	reg.SetSurgeFollowup()
	// login_waf_risk が試しの検査 (ADR 0168) なら、二重にならない (知らせないので、login_followup が出す)
	reg.SetFollowupTwin(slices.Contains(prof.ExpandChecks(reg.Defaults()), "login_waf_risk") && !slices.Contains(prof.Trial, "login_waf_risk"))
	reg.SetFollowupResetTwin(slices.Contains(prof.ExpandChecks(reg.Defaults()), "user_inactive_access") && !slices.Contains(prof.Trial, "user_inactive_access"))
	var excepted []schema.WatchExcepted
	var noPairs []string // 利用者の ID と IP の組の無い日のあったチェック (ADR 0131)
	for _, name := range prof.ExpandChecks(reg.Defaults()) {
		c, ok := reg.Get(name)
		if !ok {
			return EvalResult{}, e.configErr(fmt.Errorf("profile %q: unknown check %q", profileName, name))
		}
		// 設定が空で何も見ないチェック (log_hygiene。ADR 0050) は、何を書けば動くかを理由にして skip する
		if d, ok := c.(checks.Disabler); ok && d.Disabled() != "" {
			res.ChecksSkipped = append(res.ChecksSkipped, report.SkippedCheck{Check: name, Reason: d.Disabled(), Cause: CauseIdle})
			continue
		}
		// 決定 (ADR 0082): 下限を書いたプロファイルには event 型だけを入れる。state 型は観測を捨てると既存の finding を解消してしまう
		// (いつも同じ重大度で出す検査は、捨てる観測が無いので入れてよい。ADR 0166)
		if !checks.FloorAllows(c, prof.MinSeverity) {
			return EvalResult{}, e.configErr(fmt.Errorf("profile %q: min_severity: check %q is a state check (only event checks can be used with min_severity)", profileName, name))
		}
		if reason, cause := skipReason(c, available, failedKinds, unavailableOf(cr), configured); reason != "" {
			res.ChecksSkipped = append(res.ChecksSkipped, report.SkippedCheck{Check: name, Reason: reason, Cause: cause})
			continue
		}
		if reason := e.storedSkipReason(c); reason != "" {
			res.ChecksSkipped = append(res.ChecksSkipped, report.SkippedCheck{Check: name, Reason: reason, Cause: CauseIdle})
			continue
		}
		var obs []checks.Observation
		q := e.queryFor(name)
		ipNotes, err := missingUserIPNotes(ctx, q, c, w)
		if err != nil {
			return EvalResult{}, fmt.Errorf("check %s: %w", name, err)
		}
		if len(ipNotes) > 0 {
			res.CoverageNotes = append(res.CoverageNotes, ipNotes...)
			noPairs = append(noPairs, name)
		}
		if p, ok := c.(checks.Proposer); ok {
			var props []schema.Proposal
			props, obs, err = p.Propose(ctx, q, w)
			res.Proposals = append(res.Proposals, props...)
		} else if n, ok := c.(checks.ResetCounter); ok {
			var notes []string
			var resets []schema.ResetCount
			obs, notes, resets, err = n.EvaluateWithResets(ctx, q, w, e.al)
			res.CoverageNotes = append(res.CoverageNotes, notes...)
			// 決定 (ADR 0150): 件数の側は日次に出す。重大度の下限のあるプロファイル (hourly) は、下限より下の観測と同じく次の下限なしの run に任せる
			if prof.MinSeverity == "" && !slices.Contains(prof.Trial, name) {
				res.Resets = append(res.Resets, resets...)
				for _, r := range resets {
					res.CoverageNotes = append(res.CoverageNotes, r.Summary())
				}
			}
		} else if n, ok := c.(checks.Learner); ok {
			var notes []string
			var rows []store.UserSource
			obs, notes, rows, err = n.EvaluateLearning(ctx, q, w, e.al)
			res.CoverageNotes = append(res.CoverageNotes, notes...)
			// 決定 (ADR 0163 の 2 節): いつもの送り元の表は、観測を下限で捨てる回でも進める (知らせるかと、覚えるかは別)。
			// --dry-run のストアは写しなので、元の表は変わらない
			if err == nil && len(rows) > 0 {
				err = e.st.PutUserSources(ctx, rows, e.userSourceOptions())
			}
		} else if n, ok := c.(checks.HourCoverer); ok {
			var notes []string
			var suspect []schema.HourSuspect
			var unjudged []schema.HourUnjudged
			obs, notes, suspect, unjudged, err = n.EvaluateWithHours(ctx, q, w, e.al)
			res.CoverageNotes = append(res.CoverageNotes, notes...)
			// 決定 (ADR 0162): 欠けた部品・判定できなかった部品は、重大度の下限に関係なく出す。その回のほかのチェックの「0 件」の読み方を変える事実で、
			// 次の下限なしの run に任せると、その回の報告が「見えていない」と言えない
			res.HoursSuspect = append(res.HoursSuspect, suspect...)
			res.HoursUnjudged = append(res.HoursUnjudged, unjudged...)
		} else if n, ok := c.(checks.Watcher); ok {
			var notes []string
			obs, notes, res.Watchlist, err = n.EvaluateWatch(ctx, q, w, e.al)
			res.CoverageNotes = append(res.CoverageNotes, notes...)
		} else if n, ok := c.(checks.Noter); ok {
			var notes []string
			obs, notes, err = n.EvaluateWithNotes(ctx, q, w, e.al)
			res.CoverageNotes = append(res.CoverageNotes, notes...)
		} else {
			obs, err = c.Evaluate(ctx, q, w, e.al)
		}
		if err != nil {
			return EvalResult{}, fmt.Errorf("check %s: %w", name, err)
		}
		// 決定 (ADR 0166 の 4 節): 例外は判定の側で外す。注記と、表の育ちは、例外の無い判定の物を使う
		obs, ex, err := checks.ApplyExceptions(ctx, c, excepts, obs, q, w, e.al)
		if err != nil {
			return EvalResult{}, fmt.Errorf("check %s: exceptions: %w", name, err)
		}
		excepted = append(excepted, ex...)
		if name == "source_volume_drop" && e.successors {
			obs = e.addSuccessors(ctx, profileName, obs)
		}
		if e.observe != nil {
			e.observe(name, obs)
		}
		// 決定 (ADR 0168): 試しの検査の観測は、重大度によらず差分判定に渡さない。下限より下の観測と違い、次の run でも報告しない
		if slices.Contains(prof.Trial, name) {
			for _, o := range obs {
				res.DeferredItems = append(res.DeferredItems, deferredItem(name, o, true))
			}
			res.Trial, obs = res.Trial+len(obs), nil
			res.TrialChecks = append(res.TrialChecks, name)
		}
		// 決定 (ADR 0082): 下限より下の観測は差分判定に渡さない。findings に書かず (first_seen も reported_at も付かない)、報告にも出さない。
		// 次の下限なしの run (daily) が同じ観測を新規として報告する。ack / snooze の状態も触らない
		var below []checks.Observation
		obs, below = splitMinSeverity(obs, prof.MinSeverity)
		res.Deferred += len(below)
		for _, o := range below {
			res.DeferredItems = append(res.DeferredItems, deferredItem(name, o, false))
		}
		dw := w
		if !e.diffFrom.IsZero() {
			dw.From = e.diffFrom
		}
		diff, err := checks.Diff(ctx, e.st, checks.DiffParams{Check: name, Mode: c.Mode(), Window: dw, Now: e.deps.Now(), NewID: e.deps.NewID}, obs)
		if err != nil {
			return EvalResult{}, err
		}
		res.Results = append(res.Results, diff...)
		res.ChecksRun = append(res.ChecksRun, name)
		if ic, ok := c.(checks.InputCounter); ok {
			in, err := checkInput(ctx, q, name, ic, w)
			if err != nil {
				return EvalResult{}, fmt.Errorf("check %s: inputs: %w", name, err)
			}
			res.Inputs = append(res.Inputs, in)
		}
		var evs []store.FindingEvent
		for _, r := range diff {
			switch r.Class {
			case checks.ClassNew, checks.ClassChanged, checks.ClassRecurred, checks.ClassResolved:
				evs = append(evs, findingEvent(r.Finding, string(r.Class), e.deps.Now(), e.runID, profileName))
			}
		}
		if err := e.st.AddFindingEvents(ctx, evs); err != nil {
			return EvalResult{}, err
		}
	}
	if len(excepted) > 0 {
		if res.Watchlist == nil { // チェック watchlist の無いプロファイルでも、外した数は黙らない
			res.Watchlist = &schema.Watchlist{State: watch.State, Version: watch.Version, Rows: len(watch.Rows)}
		}
		res.Watchlist.Excepted = excepted
	}
	e.warnIdleChecks(profileName, res.ChecksSkipped)
	e.warnIgnored()
	res.SourcesUnjudged = e.sourcesUnjudged(res.ChecksRun)
	e.warnVolumeUnjudged(profileName, res.SourcesUnjudged)
	e.warnNoInput(profileName, res.Inputs)
	e.warnMissingUserIPs(profileName, noPairs)
	return res, nil
}

// warnIgnored は、設定と既知リストの、書いてあるが読み込みが使わない行を、WARN の 1 行 (CONFIG_IGNORED) にまとめる (ADR 0139 の段 A)。
// 行と理由は config check が出すので、ログには場所 (「ファイルの種類: 項目」) だけを出す。終了コードと判定は変えない。
func (e *Engine) warnIgnored() {
	var keys []string
	for _, i := range e.cfg.Ignored {
		keys = append(keys, "config: "+i.Path)
	}
	if e.al != nil {
		for _, i := range e.al.Ignored {
			keys = append(keys, "allowlist: "+i.Path)
		}
	}
	if len(keys) == 0 {
		return
	}
	e.log.Warn("the config has lines arata ignores (a null key, or a setting the source's kind does not read)", "code", CodeConfigIgnored, "keys", keys,
		"hint", "`arata config check` shows each line; remove the line or fix its place")
}

// warnIdleChecks は、この run で設定のせいで何も見なかったチェック (cause: idle) を、WARN の 1 行 (CHECK_IDLE) にまとめる (ADR 0118)。
// 理由はチェックごとに report.json の coverage.checks_skipped に書くので、ログには名前だけを出す。終了コードは変えない。
func (e *Engine) warnIdleChecks(profileName string, skipped []report.SkippedCheck) {
	var names []string
	for _, s := range skipped {
		if s.Cause == CauseIdle {
			names = append(names, s.Check)
		}
	}
	if len(names) == 0 {
		return
	}
	sort.Strings(names)
	e.log.Warn("checks in the profile watch nothing because of the config; they report 0 findings without looking", "code", CodeCheckIdle, "profile", profileName, "checks", names,
		"hint", "see coverage.checks_skipped in report.json or `arata doctor`; fill the setting, add a source, or remove them from the profile")
}

// userSourceOptions は、いつもの送り元の表を書く時の、今の時刻・保持の期間・利用者ごとの行の上限。
func (e *Engine) userSourceOptions() store.UserSourceOptions {
	return store.UserSourceOptions{Now: e.deps.Now().Unix(), Retention: int64(e.cfg.Retention.UserSources / time.Second), MaxPerUser: e.cfg.Checks.LoginFollowup.MaxSourcesPerUser}
}

// splitMinSeverity は観測を、min (空なら下限なし) 以上と、それより下に分ける (ADR 0082)。
func splitMinSeverity(obs []checks.Observation, min string) (kept, below []checks.Observation) {
	if min == "" {
		return obs, nil
	}
	floor := checks.Severity(min).Rank()
	for _, o := range obs {
		if o.Severity.Rank() >= floor {
			kept = append(kept, o)
		} else {
			below = append(below, o)
		}
	}
	return kept, below
}

// queryFor はチェックに渡す Query。決定 (ADR 0032): ふだん使わないリージョンのイベント (cloudtrail-unused-regions のソース) は
// unused_region_activity だけが見る。他のチェックには除いた Query を渡す (二重の報告と、既存のチェックの結果・平常帯の変化を防ぐ)。
func (e *Engine) queryFor(check string) store.Query {
	ids := e.cfg.UnusedRegionSources()
	if len(ids) == 0 || check == "unused_region_activity" {
		return e.st
	}
	return excludeSources{Query: e.st, ids: ids}
}

// excludeSources は Events から ids のソースのイベントを除く Query。
type excludeSources struct {
	store.Query
	ids []string
}

func (q excludeSources) Events(ctx context.Context, from, to time.Time, f store.EventFilter) ([]record.TrailEvent, error) {
	f.ExcludeSources = append(append([]string(nil), f.ExcludeSources...), q.ids...)
	return q.Query.Events(ctx, from, to, f)
}

// registry はプロファイルで効くパラメータ (checks: の値。周期ごとの上書きは無い。ADR 0153) でチェックを組んだ Registry。
func (e *Engine) registry(profileName string) *checks.Registry {
	r := checks.NewRegistryFor(e.cfg.ChecksFor(profileName))
	r.SetAuditLogGroups(e.cfg.AuditLogGroups())
	r.SetWAFGlobalUnread(e.cfg.WAFGlobalUnread())
	r.SetUnusedRegionSources(e.cfg.UnusedRegionSources())
	r.SetPathIDSources(e.cfg.PathIDSources())
	r.SetHourlyWAFSources(e.cfg.HourlyWAFSources())
	// 決定 (ADR 0154): 同じロググループを別のソースが IncomingLogEvents で見るソースは、source_volume_drop が比べない
	same := map[string]string{}
	for _, u := range VolumeSameGroupSources(e.cfg, e.deps.Registry) {
		same[u.Source] = u.SameAs
	}
	r.SetVolumeSameGroup(same)
	r.SetCloudRanges(e.ranges)
	r.SetIPList(e.cfg.IPList)
	r.SetOrgs(e.loadOrgs(profileName))
	r.SetHosting(hostingList())
	return r
}

// trailCollected は ok のソースに cloudtrail-lookup か cloudtrail-s3 があるか。run の stats に checks.TrailCollectedStat を付ける条件
// (principal_new_source / secret_access が「収集し終えた日」に数える。ADR 0027)。
func (e *Engine) trailCollected(ok []string) bool {
	for _, src := range e.cfg.Sources {
		if (src.Kind == config.KindCloudTrailLookup || src.Kind == config.KindCloudTrailS3) && contains(ok, src.ID) {
			return true
		}
	}
	return false
}

// UnusedChecks は登録済みのチェックのうち、どのプロファイルにも入っていないもの (登録順)。
func UnusedChecks(cfg *config.Config, reg *checks.Registry) []string {
	used := map[string]bool{}
	for _, p := range cfg.Profiles {
		for _, n := range p.ExpandChecks(reg.Defaults()) {
			used[n] = true
		}
	}
	var out []string
	for _, n := range reg.Names() {
		if !used[n] {
			out = append(out, n)
		}
	}
	return out
}

// warnUnusedChecks はどのプロファイルにも入っていないチェックを CHECK_UNUSED で警告する (run / evaluate)。
func (e *Engine) warnUnusedChecks() {
	if unused := UnusedChecks(e.cfg, e.deps.Registry); len(unused) > 0 {
		e.log.Warn("checks are not in any profile; they never run", "code", CodeCheckUnused, "checks", unused,
			"hint", "add them to a profile, or compare with `arata config init --diff`")
	}
}

// findingEvent は状態遷移の履歴 1 件 (ADR 0016)。
func findingEvent(f store.Finding, class string, at time.Time, runID, profile string) store.FindingEvent {
	return store.FindingEvent{FindingID: f.ID, Check: f.Check, Key: f.Key, Class: class, Severity: f.Severity, Summary: f.Summary, At: at, RunID: runID, Profile: profile, Data: f.Data}
}

// availableKinds は取得できたソースが出すレコード種類と、失敗したソースが出すはずだった種類を返す。
func (e *Engine) availableKinds(cr *CollectResult) (map[record.Kind]bool, map[record.Kind]string) {
	available := map[record.Kind]bool{}
	failed := map[record.Kind]string{}
	for _, src := range e.cfg.Sources {
		if cr != nil && cr.attempted != nil && !cr.attempted[src.ID] {
			continue
		}
		var kinds []record.Kind
		if cr != nil {
			kinds = cr.yielded[src.ID]
		}
		if kinds == nil {
			kinds = kindsOf(e.cfg, src)
		}
		ok := cr == nil || contains(cr.SourcesOK, src.ID) || cr.evaluated[src.ID]
		for _, k := range kinds {
			if ok {
				available[k] = true
			} else if _, seen := failed[k]; !seen {
				failed[k] = src.ID
			}
		}
	}
	return available, failed
}

// providedKinds は collector がこの収集で出した種類 (取れなかった種類を除く。coverage.formats[].yields。ADR 0075)。
func providedKinds(c collect.Collector) []string {
	var unavailable map[record.Kind]string
	if ar, ok := c.(collect.AvailabilityReporter); ok {
		unavailable = ar.Unavailable()
	}
	var out []string
	for _, k := range c.Yields() {
		if _, ok := unavailable[k]; !ok {
			out = append(out, string(k))
		}
	}
	return out
}

// kindsOf はソースが出し得るレコード種類。cloudwatch-logs は形式の種類に加えて、checks.log_hygiene.sources にあれば log_hygiene も出す (ADR 0050)。
func kindsOf(cfg *config.Config, src config.Source) []record.Kind {
	out := formatKinds(src)
	if src.Kind != config.KindCloudWatchLogs {
		return out
	}
	// 決定 (ADR 0098 の 5 節): B・A を時の単位で続きから読むソースは、その種類も出す
	out = append(out, partKindsOf(cfg, src)...)
	if cfg.Checks.LogHygiene.Covers(src.ID) {
		out = append(out, record.KindLogHygiene)
	}
	return out
}

// formatKinds は log_hygiene を除いた、ソースの種類と形式で決まるレコード種類 (format: text の cloudwatch-logs は何も出さない)。
func formatKinds(src config.Source) []record.Kind {
	switch src.Kind {
	case config.KindCloudTrailLookup, config.KindCloudTrailS3:
		return []record.Kind{record.KindTrailEvent, record.KindPrincipalSeen}
	case config.KindCloudWatchLogs:
		// 決定 (ADR 0154): yields: http_user_activity のソースは、形式の集計 (解釈率・http_access) を出さない。出すのは時の部品で
		// 続きから読む番号の無い書き込みだけ (partKindsOf)。位置も追いつきも使わない (format: text のソースと同じ扱い)
		if src.Yields == "" || src.Yields == config.YieldsHTTPUserActivity {
			return nil
		}
		// ユーザー ID を取り出す設定のあるソースは http_user も出す (ADR 0051 の 2 節。0 件の run では collector が Unavailable で外す)。
		// yields: http_user のソースは http_user だけ (ADR 0075)
		if src.UserIDFrom() != config.UserIDFromNone && src.Yields != config.YieldsHTTPUser {
			return []record.Kind{record.Kind(src.Yields), record.KindHTTPUser}
		}
		return []record.Kind{record.Kind(src.Yields)}
	case config.KindCredentialReport:
		return []record.Kind{record.KindCredentialReport}
	case config.KindGuardDuty:
		return []record.Kind{record.KindGuardDuty}
	case config.KindAccessAnalyzer:
		return []record.Kind{record.KindAccessAnalyzer}
	case config.KindPosture:
		return []record.Kind{record.KindPostureItem}
	case config.KindWAFConfig:
		return []record.Kind{record.KindWAFConfig}
	case config.KindCloudTrailUnusedRegions:
		return []record.Kind{record.KindUnusedRegionEvent}
	case config.KindCostAnomaly:
		return []record.Kind{record.KindCostAnomaly}
	}
	return nil
}

func anyNeeded(kinds []record.Kind, needs map[record.Kind]bool) bool {
	for _, k := range kinds {
		if needs[k] {
			return true
		}
	}
	return false
}

// neededKinds はプロファイルのチェックが必要とするレコード種類。未知のチェックは Evaluate で CONFIG_INVALID にするのでここでは無視する。
// 決定 (ADR 0014・0087 の実装): 設定が空で何も見ないチェック (Disabler) は Evaluate で skip するので、その要る記録も引かない
// (default-daily に入る利用者ごとのチェックが、sources を書くまでユーザー ID のソースを引かせない)。
func (e *Engine) neededKinds(prof config.Profile) map[record.Kind]bool {
	out := map[record.Kind]bool{}
	for _, name := range prof.ExpandChecks(e.deps.Registry.Defaults()) {
		if c, ok := e.deps.Registry.Get(name); ok {
			if d, ok := c.(checks.Disabler); ok && d.Disabled() != "" {
				continue
			}
			// OptionalNeeds (rate_limited_ip の http_user。ADR 0094) も引かせる。取れなくても skipReason は見ない
			for _, k := range checks.CollectKinds(c) {
				out[k] = true
			}
		}
	}
	// 決定 (ADR 0075): records に書いた種類は、要るチェックが無くても引く (http_user だけを出すソースの日次の集計と coverage を貯める)
	for _, k := range prof.Records {
		out[record.Kind(k)] = true
	}
	return out
}

func unavailableOf(cr *CollectResult) map[record.Kind]string {
	if cr == nil {
		return nil
	}
	return cr.unavailable
}

// skipReason は、要る記録が無いチェックの理由と cause (ADR 0118) を返す (動けるなら "")。
// configured は設定のソースのどれかが出す種類。設定に出すソースが無い種類は idle、あるのにこの run で読まなかった種類は not_collected。
func skipReason(c checks.Check, available map[record.Kind]bool, failed map[record.Kind]string, unavailable map[record.Kind]string, configured map[record.Kind]bool) (string, string) {
	for _, k := range c.Needs() {
		if reason, ok := unavailable[k]; ok {
			return reason, CauseUnavailable
		}
		if available[k] {
			continue
		}
		if src, ok := failed[k]; ok {
			return fmt.Sprintf("source %s failed", src), CauseFailed
		}
		if !configured[k] {
			return fmt.Sprintf("no %s source", k), CauseIdle
		}
		return fmt.Sprintf("no %s source", k), CauseNotCollected
	}
	return "", ""
}

// storedSkipReason は保存済みのデータだけを読むチェック (checks.StoredNeeder) について、その種類を出すソースが設定に無ければ理由を返す。
// 決定 (ADR 0023): waf_review は daily が貯めた wafv2 の日次集計を読むだけで、weekly の run は wafv2 のソースを引かない (Insights の費用)。
func (e *Engine) storedSkipReason(c checks.Check) string {
	sn, ok := c.(checks.StoredNeeder)
	if !ok {
		return ""
	}
	configured := map[record.Kind]bool{}
	for _, src := range e.cfg.Sources {
		for _, k := range kindsOf(e.cfg, src) {
			configured[k] = true
		}
	}
	for _, k := range sn.StoredNeeds() {
		if !configured[k] {
			return fmt.Sprintf("no %s source (reads the daily metrics)", k)
		}
	}
	return ""
}

// syncPrincipalStatus は allowlist の内容を principals.status に反映する (ADR 0007)。
func (e *Engine) syncPrincipalStatus(ctx context.Context, at time.Time) error {
	ps, err := e.st.Principals(ctx, store.PrincipalFilter{})
	if err != nil {
		return err
	}
	for _, p := range ps {
		_, st := e.al.Principal(p.ARN, at)
		want := p.Status
		switch st {
		case allowlist.StatusApproved:
			want = store.PrincipalApproved
		case allowlist.StatusExpired:
			want = store.PrincipalExpired
		default:
			if p.Status == store.PrincipalApproved || p.Status == store.PrincipalExpired {
				want = store.PrincipalUnknown
			}
		}
		if want != p.Status {
			if err := e.st.SetPrincipalStatus(ctx, p.ARN, want); err != nil {
				return err
			}
		}
	}
	return nil
}

// RunResult は Run の結果。
type RunResult struct {
	Report *report.Report
	Exit   int
}

// Run は collect → evaluate → report → 保存 を行う (prune は後続 Step)。
func (e *Engine) Run(ctx context.Context, profileName string) (*RunResult, error) {
	return e.RunWith(ctx, profileName, nil)
}

// RunWith は Run に、報告済みの印を付ける前の準備 (prepare) を足す。prepare はレポートの出力の準備で、失敗したら run を failed にして印を付けない。
//
// 決定 (ADR 0038): 順序は 準備 → saveReport → markReported → FinishRun で、呼び出し側が Commit → 公開 と続ける。
// S3 の Commit は 1 回だけで、未確定の結果を通知しない (ADR 0034) ので、「公開してから印を付ける」はできない。
// 準備で失敗の多くを先に出し、残る失敗の窓は公開の rename と標準出力だけにする。
func (e *Engine) RunWith(ctx context.Context, profileName string, prepare func(*report.Report) error) (*RunResult, error) {
	return e.RunWithOptions(ctx, profileName, RunOptions{Prepare: prepare})
}

// RunOptions は RunWithOptions の指定。
type RunOptions struct {
	// Prepare は RunWith の prepare。
	Prepare func(*report.Report) error
	// DryRun は試しの実行 (ADR 0049)。OpenDryRun で開いたエンジンでだけ使える。
	DryRun bool
	// Window は試しの実行の窓の長さ (ゼロならプロファイルの window)。DryRun のときだけ使える。
	Window time.Duration
}

// RunWithOptions は run の本体。
//
// 決定 (試しの実行。ADR 0049): DryRun では窓を [now - Window, now) にし、前回の window_to からの追いつきと、失敗したソースの追いつき
// (ADR 0038) をしない (短く試すのが目的で、追いつきは定時の実行が行う)。ingest_delay の再走査は同じ。収集と評価はストアの複製の上で
// ふだんと同じ手順で行い、複製は捨てる。差分判定の境界は定時の実行の窓の始まりに合わせる (dryRunWindow)。
// 決定: 取り違えを両側で止める。複製でないエンジンは DryRun を断り (本番のストアに書かせない)、複製のエンジンは DryRun 以外を断る
// (結果が捨てられるのに成功に見える)。
func (e *Engine) RunWithOptions(ctx context.Context, profileName string, o RunOptions) (*RunResult, error) {
	prof, ok := e.cfg.Profiles[profileName]
	if !ok {
		return nil, e.configErr(fmt.Errorf("profile %q is not defined", profileName))
	}
	switch {
	case o.DryRun != e.scratch:
		return nil, e.configErr(errors.New("a dry run needs an engine opened with OpenDryRun, and such an engine runs nothing else"))
	case o.Window != 0 && !o.DryRun:
		return nil, e.configErr(errors.New("--window can be used only with --dry-run (a scheduled run continues from the previous window end)"))
	case o.Window < 0:
		return nil, e.configErr(errors.New("--window must be positive"))
	}
	e.warnUnusedChecks()
	now := e.deps.Now()
	var w collect.Window
	var dry *dryRunInfo
	cu := &catchup{covered: map[string]time.Time{}, from: map[string]time.Time{}}
	var err error
	if o.DryRun {
		if w, dry, err = e.dryRunWindow(ctx, profileName, prof, o.Window, now); err != nil {
			return nil, err
		}
		e.diffFrom = dry.diffFrom
		defer func() { e.diffFrom = time.Time{} }()
	} else if w, err = e.window(ctx, profileName, prof, now, true); err != nil {
		return nil, err
	}
	base := w.From
	if !o.DryRun {
		if cu, err = e.planCatchup(ctx, profileName, prof, base, now); err != nil {
			return nil, err
		}
	}
	// 集計のソースが遅れていれば、チェックの窓も広げる (日次集計は窓の中の日だけを見るため)
	if cu.metricsFrom.Before(w.From) && !cu.metricsFrom.IsZero() {
		w.From = cu.metricsFrom
	}
	// 再走査 (ADR 0013)。収集はソースごとの ingest_delay、評価は最大の ingest_delay まで遡って遅れて届いたイベントを見る。
	// 決定 (ADR 0064): CloudTrail は時の頭から引き直すので、評価もその時の頭まで遡る。遅れて届いたものは「このプロファイルの前回の評価の後に
	// 保存したもの」(どの run が拾ったものでも、このプロファイルが 1 回だけ評価する)
	w.ScanFrom, w.CollectedAt = w.From.Add(-e.cfg.MaxIngestDelay()).Truncate(time.Hour), now
	// ADR 0076 の追記: secret_access は窓の終わりからこの幅の bulk: exempt の読み取りを、ECS の発行の記録の到着まで次の run に待たせる
	w.TrailIngestDelay = e.cfg.MaxTrailIngestDelay()
	if !o.DryRun {
		last, err := e.st.LastRun(ctx, profileName, []string{"ok", "partial"})
		if err != nil {
			return nil, err
		}
		if last != nil {
			w.EvaluatedSince = last.StartedAt.Add(time.Nanosecond)
		}
	}
	// 追いついたイベントは「遅れて届いたもの」と同じ扱いで評価する
	if t := cu.eventsFrom.Add(-e.cfg.MaxIngestDelay()); !cu.eventsFrom.IsZero() && t.Before(w.ScanFrom) {
		w.ScanFrom = t
	}
	if err := e.prepareUserIPs(ctx, now); err != nil {
		return nil, err
	}
	// 見張りの一覧は回の初めに 1 度だけ読み、収集と判定で同じ内容を使う (ADR 0166 の 1 節)
	if err := e.loadWatchlist(ctx, now); err != nil {
		return nil, err
	}
	defer func() { e.watch = nil }()
	runID := e.deps.NewID()
	e.runID, e.runProfile = runID, profileName
	defer func() { e.runID, e.runProfile = "", "" }()
	if err := e.st.BeginRun(ctx, store.Run{ID: runID, Profile: profileName, WindowFrom: w.From, WindowTo: w.To, StartedAt: now, Status: "running"}); err != nil {
		return nil, err
	}
	limits := e.limitCollect(e.collectStarts(prof, base, cu), w.To, runID)
	cr := e.Collect(ctx, w, CollectOptions{Needs: e.neededKinds(prof), PrincipalStatus: store.PrincipalUnknown, RunID: runID, Rescan: true, BaseFrom: base,
		SourceFrom: cu.from, SourceAhead: cu.ahead, SourceStart: cu.start, SourceTo: limits, Listed: true})
	// 決定 (ADR 0136): 日の行の数が残らないソースは、評価の前に IncomingLogEvents を日の値に書く (source_volume_drop の走るプロファイルだけ)
	if volumeInProfile(e.cfg, e.deps.Registry, profileName) {
		inc := e.collectIncoming(ctx, profileName)
		e.incoming, e.successors = &inc, true
		defer func() { e.incoming, e.successors = nil, false }()
	}
	ev, err := e.Evaluate(ctx, profileName, w, &cr)
	if err != nil {
		_ = e.st.FinishRun(ctx, runID, "failed", map[string]any{"error": err.Error()})
		return nil, err
	}
	rep := e.buildReport(profileName, runID, w, now, cr, ev)
	if err := e.addSilenced(ctx, profileName, rep, now); err != nil {
		_ = e.st.FinishRun(ctx, runID, "failed", map[string]any{"error": err.Error()})
		return nil, err
	}
	if rep.Coverage.TruncatedDays, err = e.truncatedDays(ctx, w); err != nil {
		_ = e.st.FinishRun(ctx, runID, "failed", map[string]any{"error": err.Error()})
		return nil, err
	}
	rep.Coverage.Notes = append(rep.Coverage.Notes, limitedNotes(cr)...)
	rep.Coverage.Notes = append(rep.Coverage.Notes, heldNotes(cr)...)
	if rep.Coverage.IngestLag, err = e.ingestLags(ctx, w); err != nil {
		_ = e.st.FinishRun(ctx, runID, "failed", map[string]any{"error": err.Error()})
		return nil, err
	}
	rep.Coverage.Notes = append(rep.Coverage.Notes, lagNotes(rep.Coverage.IngestLag)...)
	if dry != nil {
		rep.DryRun = true
		rep.Coverage.Notes = append(e.dryRunNotes(prof, w, dry, ev), rep.Coverage.Notes...)
	}
	if o.Prepare != nil {
		if err := o.Prepare(rep); err != nil {
			_ = e.st.FinishRun(ctx, runID, "failed", map[string]any{"error": err.Error()})
			return nil, err
		}
	}
	if err := e.saveReport(profileName, rep); err != nil {
		return nil, err
	}
	if err := e.markReported(ctx, rep, now); err != nil {
		return nil, err
	}
	status, exit := "ok", ExitOK
	if cr.partial() {
		status, exit = "partial", ExitPartial
	}
	stats := map[string]any{
		"records": cr.Records, "denied_events": cr.DeniedEvents, "secret_read_events": cr.SecretReadEvents, "sources_ok": len(cr.SourcesOK), "sources_failed": len(cr.SourcesFailed),
		"new": rep.Summary.New, "changed": rep.Summary.Changed, "recurred": rep.Summary.Recurred, "resolved": rep.Summary.Resolved, "still_open": rep.Summary.StillOpen,
	}
	stats[collectResultStat] = collectSummary{OK: cr.SourcesOK, Failed: cr.SourcesFailed, Errors: cr.Errors}
	cr.addIPListStats(stats)
	stats[sourceCoveredStat], stats[sourceCoveredFromStat] = cu.advance(cr, base, w.To)
	if len(cu.from) > 0 {
		stats[catchupStat] = timesText(cu.from)
	}
	addFormatStats(stats, cr.Formats)
	if src := e.ipRangesSources(); src != nil {
		stats["ip_ranges"] = src
	}
	if src := IPOrgsSources(e.orgs); src != nil {
		stats["ip_orgs"] = src
	}
	if e.cfg.HasSourceKind(config.KindCloudTrailUnusedRegions) {
		stats["unused_region_events"] = cr.UnusedRegionEvents
		stats["unused_regions_scanned"] = strings.Join(cr.UnusedRegionsScanned, ",")
	}
	if e.trailCollected(cr.SourcesOK) {
		stats[checks.TrailCollectedStat] = true
	}
	if err := e.st.FinishRun(ctx, runID, status, stats); err != nil {
		return nil, err
	}
	if dry != nil {
		e.log.Info("dry run finished; nothing was written to the store", "profile", profileName, "run_id", runID, "status", status, "new", rep.Summary.New, "max_severity", rep.Summary.MaxSeverity,
			"from", w.From.UTC().Format(time.RFC3339), "to", w.To.UTC().Format(time.RFC3339))
		return &RunResult{Report: rep, Exit: exit}, nil
	}
	e.log.Info("run finished", "profile", profileName, "run_id", runID, "status", status, "new", rep.Summary.New, "max_severity", rep.Summary.MaxSeverity)
	return &RunResult{Report: rep, Exit: exit}, nil
}

// EvaluateOnly は収集せずに評価とレポート生成だけを行う (evaluate コマンド)。
func (e *Engine) EvaluateOnly(ctx context.Context, profileName string) (*RunResult, error) {
	return e.EvaluateWith(ctx, profileName, nil)
}

// EvaluateWith は EvaluateOnly に出力の準備を足す (RunWith と同じ)。
func (e *Engine) EvaluateWith(ctx context.Context, profileName string, prepare func(*report.Report) error) (*RunResult, error) {
	prof, ok := e.cfg.Profiles[profileName]
	if !ok {
		return nil, e.configErr(fmt.Errorf("profile %q is not defined", profileName))
	}
	e.warnUnusedChecks()
	now := e.deps.Now()
	w := collect.Window{From: now.Add(-prof.Window), To: now}
	if err := e.prepareUserIPs(ctx, now); err != nil {
		return nil, err
	}
	// 見張りの一覧は回の初めに 1 度だけ読み、収集と判定で同じ内容を使う (ADR 0166 の 1 節)
	if err := e.loadWatchlist(ctx, now); err != nil {
		return nil, err
	}
	defer func() { e.watch = nil }()
	runID := e.deps.NewID()
	e.runID, e.runProfile = runID, profileName
	defer func() { e.runID, e.runProfile = "", "" }()
	ev, err := e.Evaluate(ctx, profileName, w, nil)
	if err != nil {
		return nil, err
	}
	// 決定 (ADR 0037): evaluate は収集しないので、直近の collect の結果をそのまま報告する (全部取れたことにしない)
	cr, err := e.lastCollect(ctx)
	if err != nil {
		return nil, err
	}
	rep := e.buildReport(profileName, runID, w, now, cr, ev)
	if err := e.addSilenced(ctx, profileName, rep, now); err != nil {
		return nil, err
	}
	if prepare != nil {
		if err := prepare(rep); err != nil {
			return nil, err
		}
	}
	if err := e.saveReport(profileName, rep); err != nil {
		return nil, err
	}
	if err := e.markReported(ctx, rep, now); err != nil {
		return nil, err
	}
	exit := ExitOK
	if cr.partial() {
		exit = ExitPartial
	}
	return &RunResult{Report: rep, Exit: exit}, nil
}

// CollectOnly は collect コマンド用。窓の長さを直接指定する。
func (e *Engine) CollectOnly(ctx context.Context, window time.Duration, sourceIDs []string) (*CollectResult, error) {
	for _, id := range sourceIDs {
		found := false
		for _, s := range e.cfg.Sources {
			found = found || s.ID == id
		}
		if !found {
			return nil, e.configErr(fmt.Errorf("source %q is not defined", id))
		}
	}
	now := e.deps.Now()
	w := collect.Window{From: now.Add(-window), To: now}
	if err := e.prepareUserIPs(ctx, now); err != nil {
		return nil, err
	}
	runID := e.deps.NewID()
	if err := e.st.BeginRun(ctx, store.Run{ID: runID, Profile: collectRunProfile, WindowFrom: w.From, WindowTo: w.To, StartedAt: now, Status: "running"}); err != nil {
		return nil, err
	}
	cr := e.Collect(ctx, w, CollectOptions{SourceIDs: sourceIDs, PrincipalStatus: store.PrincipalUnknown, RunID: runID, Listed: true, ListedWholeWindow: true})
	status := "ok"
	if cr.partial() {
		status = "partial"
	}
	stats := map[string]any{collectResultStat: collectSummary{OK: cr.SourcesOK, Failed: cr.SourcesFailed, Errors: cr.Errors}}
	// 解釈率・読み取りの量・クエリごとの費用を、ほかの run と同じ形で残す (ADR 0132。過去の 1 日を引いて費用を測るときに読む)
	addFormatStats(stats, cr.Formats)
	cr.addIPListStats(stats)
	if err := e.st.FinishRun(ctx, runID, status, stats); err != nil {
		return nil, err
	}
	return &cr, nil
}

// collect コマンドの結果を evaluate に渡す run の記録 (ADR 0037)。
const (
	collectRunProfile = "collect-only"
	collectResultStat = "collect_result"
	// recentCollectRuns は収集の記録を探す run の数 (evaluate は記録の無い run を残さないので、ふつうは最新の 1 件で見つかる)。
	recentCollectRuns = 20
)

type collectSummary struct {
	OK     []string              `json:"ok"`
	Failed []string              `json:"failed"`
	Errors []report.CollectError `json:"errors"`
}

// lastCollect は直近の収集 (run または collect) の結果を返す。記録が無ければ「取れたソースは無い」とする (取れたと報告しない)。
func (e *Engine) lastCollect(ctx context.Context) (CollectResult, error) {
	cr := CollectResult{SourcesOK: []string{}, SourcesFailed: []string{}, Errors: []report.CollectError{}}
	recent, err := e.st.RecentRuns(ctx, recentCollectRuns)
	if err != nil {
		return cr, err
	}
	var result any
	for _, r := range recent {
		if v, ok := r.Stats[collectResultStat]; ok {
			result = v
			break
		}
	}
	if result == nil {
		return cr, nil
	}
	b, err := json.Marshal(result)
	if err != nil {
		return cr, err
	}
	var s collectSummary
	if err := json.Unmarshal(b, &s); err != nil {
		return cr, err
	}
	if s.OK != nil {
		cr.SourcesOK = s.OK
	}
	if s.Failed != nil {
		cr.SourcesFailed = s.Failed
	}
	if s.Errors != nil {
		cr.Errors = s.Errors
	}
	return cr, nil
}

// window は今回の run の窓を決める (設計書 3 章の決定)。
//
//   - 通常は [now - window, now)。
//   - 同じ profile の直近の ok / partial な run があれば From = min(now - window, 前回の WindowTo) とし、
//     cron の遅延・欠落で空いた期間を取りこぼさない。
//   - ただし追いつきは max_catchup (既定 7d) まで。超えた分は諦めて From = now - max_catchup とし、RUN_MISSED に gap と covered_from を添える。
//   - 前回の実行から周期の 2 倍以上空いていれば (追いつけた場合も) RUN_MISSED を警告する。
//   - 窓の終わりは now のまま。記録の遅れは収集側の再走査 [From - ingest_delay, To) で拾う (ADR 0013)。
//
// warn が false なら RUN_MISSED を出さない (試しの実行が定時の実行の窓を知るためだけに呼ぶ)。
func (e *Engine) window(ctx context.Context, profileName string, prof config.Profile, now time.Time, warn bool) (collect.Window, error) {
	w := collect.Window{From: now.Add(-prof.Window), To: now}
	last, err := e.st.LastRun(ctx, profileName, []string{"ok", "partial"})
	if err != nil {
		return w, err
	}
	if last == nil {
		return w, nil
	}
	truncated := false
	if last.WindowTo.Before(w.From) {
		w.From = last.WindowTo
		if floor := now.Add(-prof.MaxCatchup); w.From.Before(floor) {
			w.From = floor
			truncated = true
		}
	}
	if gap := now.Sub(last.StartedAt); warn && (gap >= 2*prof.Window || truncated) {
		attrs := []any{"code", CodeRunMissed, "profile", profileName,
			"last_started_at", last.StartedAt.UTC().Format(time.RFC3339), "last_window_to", last.WindowTo.UTC().Format(time.RFC3339),
			"gap", gap.String(), "covered_from", w.From.UTC().Format(time.RFC3339), "truncated", truncated}
		msg := "previous run is too old; catching up from its window end"
		if truncated {
			msg = "previous run is too old; gap exceeds max_catchup, events before covered_from are lost"
		}
		e.log.Warn(msg, attrs...)
	}
	return w, nil
}

func (e *Engine) buildReport(profileName, runID string, w collect.Window, now time.Time, cr CollectResult, ev EvalResult) *report.Report {
	rep := report.Build(report.Input{
		Profile: profileName, Name: e.cfg.Name, RunID: runID, Window: w, Now: now, DiffFrom: e.diffFrom,
		Results: ev.Results, CollectErrors: cr.Errors, SourcesOK: cr.SourcesOK, Formats: cr.Formats,
		ChecksRun: ev.ChecksRun, ChecksSkipped: ev.ChecksSkipped, Inputs: ev.Inputs, Proposals: ev.Proposals,
		Triage:      triageOf, // review と同じ許す操作 (ADR 0068 の 4 節)
		MinSeverity: e.cfg.Profiles[profileName].MinSeverity, Deferred: ev.Deferred, DeferredItems: ev.DeferredItems,
		Trial: ev.Trial, TrialChecks: ev.TrialChecks,
	})
	// 決定 (ADR 0055): チェックが判定しなかった記録 (以前の版で集めた記録など) は、黙って捨てずに coverage.notes に出す
	rep.Coverage.Notes = append(rep.Coverage.Notes, ev.CoverageNotes...)
	rep.Coverage.SourcesUnjudged = ev.SourcesUnjudged
	rep.Coverage.Resets = ev.Resets
	rep.Coverage.HoursSuspect = ev.HoursSuspect
	rep.Coverage.HoursUnjudged = ev.HoursUnjudged
	rep.Watchlist = ev.Watchlist
	rep.Coverage.IPRanges = e.ipRangesSources()
	rep.Coverage.IPOrgs = IPOrgsSources(e.orgs)
	return rep
}

// addSilenced は、プロファイルに silenced: true を書いたときだけ「黙らせているもの」の節を足す (ADR 0068。暗黙の既定を持たない)。
func (e *Engine) addSilenced(ctx context.Context, profileName string, rep *report.Report, now time.Time) error {
	if !e.cfg.Profiles[profileName].Silenced {
		return nil
	}
	s, err := e.silencedSection(ctx, now)
	if err != nil {
		return err
	}
	rep.Silenced = s
	return nil
}

func (e *Engine) markReported(ctx context.Context, rep *report.Report, now time.Time) error {
	var ids []string
	for _, l := range [][]report.Finding{rep.Findings.New, rep.Findings.Changed, rep.Findings.Recurred, rep.Info} {
		for _, f := range l {
			ids = append(ids, f.ID)
		}
	}
	sort.Strings(ids)
	return e.st.MarkReported(ctx, ids, now)
}

// saveReport は最新レポートを <store>/reports/<profile>.json と .md に保存する (report コマンドが読む)。
// 決定: report コマンド (期間指定なし) は再評価せず、保存済みの最新レポートを出す。
func (e *Engine) saveReport(profileName string, rep *report.Report) error {
	dir := filepath.Join(e.st.Path(), "reports")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	return WriteReport(dir, profileName, rep)
}

// WriteReport は dir に <name>.json と <name>.md を書く。
func WriteReport(dir, name string, rep *report.Report) error {
	j, err := rep.JSON()
	if err != nil {
		return err
	}
	// 決定: md を先に置く。aratam は json を入口にするので、json が見えたときに md も新しい
	if err := report.WriteFileAtomic(filepath.Join(dir, name+".md"), []byte(rep.Markdown())); err != nil {
		return err
	}
	return report.WriteFileAtomic(filepath.Join(dir, name+".json"), j)
}

// LastReport は保存済みの最新レポート (JSON) を返す。無ければ nil。
// 決定 (ADR 0037): 設定に無い profile は読まない (--profile の値をストアの外のパスにさせない)。
func (e *Engine) LastReport(profileName string) ([]byte, error) {
	if _, ok := e.cfg.Profiles[profileName]; !ok {
		return nil, nil
	}
	b, err := os.ReadFile(filepath.Join(e.st.Path(), "reports", profileName+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

func (e *Engine) configErr(err error) error {
	e.log.Error("invalid configuration", "code", CodeConfigInvalid, "error", err.Error())
	return &ExitError{Code: CodeConfigInvalid, Exit: ExitConfig, Err: err}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// partKindsOf は、ソースが時の部品 (B・A。ADR 0098 の 5 節) で続きから読んで出す種類。
//   - signup_burst のパスで数えるソース (http_access): http_signup (B)
//   - signup_burst の signup の行で数えるソース: http_signup (A)
//   - endpoint_denied_spike の束を数えるソース (http_access): http_denied (B。ADR 0112)
//   - user_inactive_access・user_multi_source・trap_hit のソース: http_user_activity (A)
//   - client_mismatch の wafv2 のソース: waf_client (client_mix。ADR 0100)
//   - signup_waf の wafv2 のソース: waf_signup (signup_waf。ADR 0106 の 3 節。user_id_enumeration.query_ids も読む。ADR 0169)
//   - dest_fanout の request_lines のソース: http_dest (D。ADR 0117)
//   - user_id_enumeration.hourly の、path_ids のあるソース: http_user_ids (時の部品の U2。ADR 0164)
func partKindsOf(cfg *config.Config, src config.Source) []record.Kind {
	if src.Kind != config.KindCloudWatchLogs {
		return nil
	}
	var out []record.Kind
	sb := cfg.Checks.SignupBurst
	if src.Yields == config.YieldsHTTPAccess && sb.CountsPaths(src.ID) || sb.CountsLines(src.ID) {
		out = append(out, record.KindHTTPSignup)
	}
	if src.Yields == config.YieldsHTTPAccess && cfg.Checks.EndpointDeniedSpike.Covers(src.ID) {
		out = append(out, record.KindHTTPDenied) // 同じ B の行から作る (ADR 0112 の 2 節)
	}
	// 利用者を読まないソースの、番号の無い書き込み (write_ip。ADR 0154 の (b)) も、時の単位で続きから読む
	writeIP := cfg.Checks.WriteIPSource(src)
	if cfg.Checks.UserInactiveAccess.Covers(src.ID) || cfg.Checks.UserMultiSource.Covers(src.ID) || cfg.Checks.TrapHit.Covers(src.ID) || writeIP {
		out = append(out, record.KindHTTPUserActivity)
	}
	if src.Format == config.FormatWAFv2 && cfg.Checks.ClientMismatch.Covers(src.ID) && len(cfg.Checks.ClientMismatch.Families) > 0 {
		out = append(out, record.KindWAFClient)
	}
	if src.Format == config.FormatWAFv2 && cfg.Checks.SignupWAF.Enabled(src.ID) {
		out = append(out, record.KindWAFSignup)
	}
	if cfg.Checks.DestFanout.Covers(src.ID) {
		out = append(out, record.KindHTTPDest)
	}
	if cfg.Checks.CountsUserIDHours(src) {
		out = append(out, record.KindHTTPUserIDs)
	}
	return out
}

// destGroupKey は dest_fanout の送り元のまとまり (IPv4 の /24・IPv6 の /64。ADR 0117 の 5 節)。
// allowlist の source_ips・shared_sources (期限内)・中継の出口 (ip_ranges の表) は、まとまりにしない (IP ごとにだけ数える)。
// 中継の出口を事業者で 1 つにまとめると、多くの利用者の正規の申し込みが 1 つの送り元に集まるため (user_multi_source とは逆の向き)。
func destGroupKey(al *allowlist.List, ranges *ipranges.Table) func(netip.Addr, time.Time) (string, bool) {
	return func(ip netip.Addr, at time.Time) (string, bool) {
		if !ip.IsValid() || ip.Zone() != "" {
			return "", false
		}
		ip = ip.Unmap()
		if al != nil {
			if al.SourceIPAllowed(ip.String()) {
				return "", false
			}
			if _, ok := al.SharedSource(ip.String(), at); ok {
				return "", false
			}
		}
		if _, ok := ranges.LookupRelay(ip); ok {
			return "", false
		}
		g := (*ipranges.Table)(nil).SourceGroup(ip)
		return g, g != ""
	}
}

// deniedSourceKey は束の拒否の送り元の数え方: allowlist の source_ips は数えず、shared_sources (期限内) はその範囲を 1 つの送り元にする。
// allowlist が無ければ nil (IP そのもの)。
func deniedSourceKey(al *allowlist.List) func(ip string, at time.Time) (string, bool) {
	if al == nil {
		return nil
	}
	return func(ip string, at time.Time) (string, bool) {
		if al.SourceIPAllowed(ip) {
			return "", false
		}
		if s, ok := al.SharedSource(ip, at); ok {
			return s.CIDR, true
		}
		return ip, true
	}
}
