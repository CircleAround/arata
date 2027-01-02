// Package codes は、標準エラーの構造化ログ (JSON 行) の code の一覧と、ログの行の安定な項目 (log スキーマ) を持つ。
//
// 決定 (ADR 0054): code の一覧を 1 か所に持つ。arata と aratam のどのパッケージも、ログの code にはここの定数を使う
// (各パッケージの Code* の定数はここを指す)。テストで次を固定する:
//
//   - コードの中で code として渡す値が、すべてここにある (文字列の直書きをしない)
//   - 文書の code の表 (arata help ai、docs/aratam.md、設計書) が、この一覧と一致する
//   - log スキーマ (schemas/log.schema.json) の code の既知の値が、この一覧と一致する
//   - コマンドが実際に出すログの行が log スキーマに合い、その code がそのコマンドの一覧にある
//
// 決まり (ADR 0054): ERROR と WARN の行には必ず code を付ける。WARN は「運用で気づくべきもの」(結果が欠ける・少なく出る・設定を直す必要がある)。
// 自動で回復するもの (再試行)・結果に影響しないもの (後片付けの失敗) は INFO にする。
//
// code は開いた語彙。足すのは互換 (読む側は、知らない code を「その他の警告・エラー」として扱う)。
// 消す・名前を変える・意味を変えるのは互換を壊す変更で、Release の本文に書く。
// 標準ライブラリだけに依存する (aratam も import する)。
package codes

import "sort"

// arata (監査エンジン) の code。
const (
	FormatMismatch         = "FORMAT_MISMATCH"
	FormatDrift            = "FORMAT_DRIFT"
	AccessDenied           = "ACCESS_DENIED"
	LogGroupMissing        = "LOG_GROUP_MISSING"
	QueryLimit             = "QUERY_LIMIT"
	QueryInvalid           = "QUERY_INVALID"
	CollectFailed          = "COLLECT_FAILED"
	StoreLocked            = "STORE_LOCKED"
	StoreCorrupt           = "STORE_CORRUPT"
	StoreConflict          = "STORE_CONFLICT"
	AckRefused             = "ACK_REFUSED"
	FindingResolved        = "FINDING_RESOLVED"
	FindingNotFound        = "FINDING_NOT_FOUND"
	StoreUnavailable       = "STORE_UNAVAILABLE"
	Interrupted            = "INTERRUPTED"
	RunMissed              = "RUN_MISSED"
	CheckUnused            = "CHECK_UNUSED"
	CheckIdle              = "CHECK_IDLE"
	CheckNoInput           = "CHECK_NO_INPUT"
	VolumeUnjudged         = "VOLUME_UNJUDGED"
	SourceUnread           = "SOURCE_UNREAD"
	UserIPUnavailable      = "USER_IP_UNAVAILABLE"
	UserIPPurgeDiffers     = "USER_IP_PURGE_DIFFERS"
	UserIPPurgeFailed      = "USER_IP_PURGE_FAILED"
	UserIPBackupOverdue    = "USER_IP_BACKUP_OVERDUE"
	RebuildBackupExpired   = "REBUILD_BACKUP_EXPIRED"
	StoreLarge             = "STORE_LARGE"
	ReportNotFound         = "REPORT_NOT_FOUND"
	SourceCatchup          = "SOURCE_CATCHUP"
	SourceCatchupTruncated = "SOURCE_CATCHUP_TRUNCATED"
	SourceCollectLimited   = "SOURCE_COLLECT_LIMITED"
	// 警告 (結果が欠ける・少なく出る・設定を直す必要がある)
	NoLogLines                  = "NO_LOG_LINES"
	LogGroupUnverified          = "LOG_GROUP_UNVERIFIED"
	TrailFileInvalid            = "TRAIL_FILE_INVALID"
	AggregateTruncated          = "AGGREGATE_TRUNCATED"
	PartsRereadLimited          = "PARTS_REREAD_LIMITED"
	RequestsUntagged            = "REQUESTS_UNTAGGED"
	UserIDMissing               = "USER_ID_MISSING"
	UserIDInvalid               = "USER_ID_INVALID"
	WAFResourcesUnknown         = "WAF_RESOURCES_UNKNOWN"
	WAFLabelsUnknown            = "WAF_LABELS_UNKNOWN"
	MatchRateHistoryUnavailable = "MATCH_RATE_HISTORY_UNAVAILABLE"
	InitIncomplete              = "INIT_INCOMPLETE"
	AllowlistMissing            = "ALLOWLIST_MISSING"
	RebuildWarning              = "REBUILD_WARNING"
	RebuiltFromScratch          = "REBUILT_FROM_SCRATCH"
	RolePolicyLarge             = "ROLE_POLICY_LARGE"
	ListedQueryFailed           = "LISTED_QUERY_FAILED"
	IPOrgsUnreadable            = "IP_ORGS_UNREADABLE"
	WatchlistUnreadable         = "WATCHLIST_UNREADABLE"
	StreamPrefixOutside         = "STREAM_PREFIX_OUTSIDE"
	// arata repo check (監査を回すリポジトリの一式と、GitHub の設定。ADR 0060)
	RepoSetDiffers               = "REPO_SET_DIFFERS"
	RepoNotifyMismatch           = "REPO_NOTIFY_MISMATCH"
	RepoFlashProfile             = "REPO_FLASH_PROFILE"
	RepoEnvironmentMissing       = "REPO_ENVIRONMENT_MISSING"
	RepoEnvironmentOpen          = "REPO_ENVIRONMENT_OPEN"
	RepoEnvironmentProtected     = "REPO_ENVIRONMENT_PROTECTED"
	RepoSecretMissing            = "REPO_SECRET_MISSING"             // #nosec G101 -- ログの code の名前で、秘密の値ではない
	RepoSecretUnused             = "REPO_SECRET_UNUSED"              // #nosec G101 -- ログの code の名前で、秘密の値ではない
	RepoSecretOutsideEnvironment = "REPO_SECRET_OUTSIDE_ENVIRONMENT" // #nosec G101 -- ログの code の名前で、秘密の値ではない
	RepoForkingAllowed           = "REPO_FORKING_ALLOWED"
	GitHubAPIFailed              = "GITHUB_API_FAILED"
)

// arata と aratam の両方が出す code。
const (
	ConfigInvalid = "CONFIG_INVALID"
	// ConfigIgnored は、設定に書いてあるが読み込みが使わない行 (キーが null の行、ソースの kind が読まない項目。ADR 0139)。
	ConfigIgnored = "CONFIG_IGNORED"
)

// aratam (要約と通知) の code。
const (
	SendFailed      = "SEND_FAILED"
	AlreadyNotified = "ALREADY_NOTIFIED"
	NameMismatch    = "NAME_MISMATCH"
	MarkFailed      = "MARK_FAILED"
	LLMRetry        = "LLM_RETRY"
	LLMFailed       = "LLM_FAILED"
	// LLM の呼び出し 1 回の失敗の理由 (失敗した回ごとに 1 行。ADR 0054 の追記)。
	LLMResponseTruncated = "LLM_RESPONSE_TRUNCATED"
	LLMTimeout           = "LLM_TIMEOUT"
	LLMOutputInvalid     = "LLM_OUTPUT_INVALID"
	LLMCallFailed        = "LLM_CALL_FAILED"
	LLMOutputRejected    = "LLM_OUTPUT_REJECTED"
	LLMProposalsFailed   = "LLM_PROPOSALS_FAILED"
	LLMProposalRejected  = "LLM_PROPOSAL_REJECTED"
	LLMUnavailable       = "LLM_UNAVAILABLE"
	DryRunReport         = "DRY_RUN_REPORT"
	ProposalsFileFailed  = "PROPOSALS_FILE_FAILED"
	PlaybooksOmitted     = "PLAYBOOKS_OMITTED"
	ContextUnreadable    = "CONTEXT_UNREADABLE"
	ContextTooLarge      = "CONTEXT_TOO_LARGE"
	InputMissing         = "INPUT_MISSING"
	InputInvalid         = "INPUT_INVALID"
	InputStale           = "INPUT_STALE"
	WebhookUnset         = "WEBHOOK_UNSET"
	UrgentWebhookUnset   = "URGENT_WEBHOOK_UNSET"
	BotTokenUnset        = "BOT_TOKEN_UNSET" // #nosec G101 -- ログの code の名前で、秘密の値ではない
	SlackAuthFailed      = "SLACK_AUTH_FAILED"
	SlackScopeMissing    = "SLACK_SCOPE_MISSING"
	// 非推奨の設定 (動き続ける。設定を直す必要がある)
	SlackWebhookDeprecated = "SLACK_WEBHOOK_DEPRECATED"
)

// コマンドの名前。
const (
	Arata  = "arata"
	Aratam = "aratam"
)

// Code は code 1 つ。Tools は出すコマンド、Meaning は意味 (人向けの 1 行。対処は文書の表に書く)。
type Code struct {
	Name    string
	Tools   []string
	Meaning string
}

// Pattern は code の形。これから足す code もこの形にする (log スキーマに書く)。
const Pattern = "^[A-Z][A-Z0-9_]*$"

var (
	arataOnly  = []string{Arata}
	aratamOnly = []string{Aratam}
	both       = []string{Arata, Aratam}
)

// All は code の一覧。並びは文書の表と log スキーマの順 (足すときは、そのコマンドの並びの最後に足す)。
var All = []Code{
	{AccessDenied, arataOnly, "IAM の権限が足りない (action に不足した action)"},
	{LogGroupMissing, arataOnly, "ロググループが無い・名前が変わった"},
	{FormatMismatch, arataOnly, "解釈率が閾値未満 (そのソースは失敗扱い)"},
	{FormatDrift, arataOnly, "解釈率が直近の平均から急落した (警告)"},
	{QueryLimit, arataOnly, "Logs Insights の同時実行・スキャンの上限、LookupEvents のスロットル"},
	{QueryInvalid, arataOnly, "クエリ・設定の不備 (Insights の構文エラーなど)"},
	{StoreLocked, arataOnly, "同じストアを別のプロセスが使っている"},
	{StoreCorrupt, arataOnly, "SQLite を開けない・S3 のストアに raw があるのに SQLite が無い"},
	{StoreConflict, arataOnly, "s3:// のストアを別の実行が先に書いた (何も上書きしていない)"},
	{AckRefused, arataOnly, "片付けの表が許さない ack を止めた (high・critical と、同じ Key で重大度の上がる余地の無い行。approve / snooze / resolve を使う。ADR 0068)"},
	{FindingResolved, arataOnly, "既に resolved の finding への ack・snooze を止めた (resolve は何もせずに通す。同じ証拠では戻らない。ADR 0103)"},
	{FindingNotFound, arataOnly, "片付け (ack・snooze・resolve・approve) に渡した finding の ID がストアに無い (arata review で ID を確かめる。ADR 0103)"},
	{StoreUnavailable, arataOnly, "s3:// のストアに問い合わせられない (権限・通信)"},
	{Interrupted, arataOnly, "SIGINT / SIGTERM で止まった"},
	{RunMissed, arataOnly, "前回の実行から周期の 2 倍以上空いた"},
	{CollectFailed, arataOnly, "ほかに分類できない収集エラー"},
	{ConfigInvalid, both, "設定ファイル・引数・環境変数の誤り"},
	{CheckUnused, arataOnly, "どのプロファイルにも入っていないチェックがある (警告)"},
	{CheckNoInput, arataOnly, "走ったチェックの材料 (判定に使う行) が、収集した日の 7 日続けて 0 (警告。何も見ていない。ADR 0118 の 2 節)"},
	{UserIPUnavailable, arataOnly, "チェックの読む利用者の ID と IP の組の記録が無い日がある。指摘が出ない・軽く出ることがある (警告。ADR 0131)"},
	{CheckIdle, arataOnly, "プロファイルに入っているが、設定のせいで何も見ないチェックがある (警告。設定が空・要る記録を出すソースが無い)"},
	{VolumeUnjudged, arataOnly, "source_volume_drop の見るソースのうち、日の行の数が残らず、CloudWatch の IncomingLogEvents も読めず、量を判定できないものがある (警告。権限が無ければ action に cloudwatch:GetMetricData。ADR 0135・0136)"},
	{SourceUnread, arataOnly, "設定のソースのうち、どのプロファイルのどのチェックも読まないものがある (警告。config check だけ。ADR 0135)"},
	{ReportNotFound, arataOnly, "arata report で出す報告が無い (そのプロファイルの run がまだ無い)"},
	{SourceCatchup, arataOnly, "前に失敗したソースを、取れていた位置から引き直している (警告)"},
	{SourceCatchupTruncated, arataOnly, "ソースの遅れが max_catchup を超え、古い分を取りこぼした (警告)"},
	{SourceCollectLimited, arataOnly, "ソースの 1 回の収集が max_collect に当たり、そこまで集めて止めた (続きは次の回。警告)"},
	{NoLogLines, arataOnly, "窓の中にログの行が無い (log_group / stream_prefix の誤りの疑い。警告)"},
	{StreamPrefixOutside, arataOnly, "stream_prefix の外のストリームに、そのソースの形式に合う行が出ていて、集めていない (ストリームの名前が変わった疑い。警告。ADR 0097)"},
	{LogGroupUnverified, arataOnly, "ロググループの保存期間などを確かめられないまま問い合わせた (範囲の確認をしていない。警告)"},
	{TrailFileInvalid, arataOnly, "trail の S3 のファイルを読めず (gzip・JSON の誤り、大きさの上限)、飛ばした (その中の記録は数えていない。警告)"},
	{AggregateTruncated, arataOnly, "集計が行の上限で切れ、件数が下限になった (警告)"},
	{PartsRereadLimited, arataOnly, "口の設定を変えた後の、貯めた部品の読み直しを、1 回の量の上限で止めた。残りの時は次の収集まで数えない (警告。ADR 0155)"},
	{RequestsUntagged, arataOnly, "request id の無い最初の行があり、リクエストに数えていない (警告)"},
	{UserIDMissing, arataOnly, "ユーザー ID の付いたリクエストが無く、ユーザー ID の要るチェックを skip した (警告)"},
	{UserIDInvalid, arataOnly, "形に合わないユーザー ID・ログインの結果を捨てた (警告)"},
	{WAFResourcesUnknown, arataOnly, "WebACL に付いた資源の一覧を取れず、不明として扱った (予定どおりの不明は情報、予定外は警告)"},
	{WAFLabelsUnknown, arataOnly, "マネージドのルールグループのラベルの名前空間を読めず、その中の COUNT のルールが目印のルールかを見分けられない (警告)"},
	{MatchRateHistoryUnavailable, arataOnly, "直近の解釈率を読めず、急落 (FORMAT_DRIFT) の判定をしていない (警告)"},
	{InitIncomplete, arataOnly, "init が途中で止まった・前の init が終わっていない (警告)"},
	{AllowlistMissing, arataOnly, "allowlist のファイルが無く、空として扱った (警告)"},
	{RebuildWarning, arataOnly, "rebuild の警告 (読み飛ばした行など)"},
	{RebuiltFromScratch, arataOnly, "raw だけから作り直した。次の run で未解決の指摘がすべて new として再報告される (警告)"},
	{RebuildBackupExpired, arataOnly, "rebuild の残した audit.sqlite.bak が retention.user_ip_days より古いので消した (INFO)。消せなければ警告 (ADR 0131)"},
	{UserIPPurgeDiffers, arataOnly, "purge-user-ip: 消した後の判定が、消す前と違う。何も消していない (--apply なら終了コード 2、数えるだけなら警告。ADR 0131)"},
	{UserIPPurgeFailed, arataOnly, "purge-user-ip: 消す・戻すのを断った (バージョニングが無効・控えが使えない)、または途中で止まった (もう一度流せば続きになる。ADR 0131)"},
	{UserIPBackupOverdue, arataOnly, "purge-user-ip の控えが、消す日を過ぎて残っている・途中で止まった控えがある (警告。利用者の ID と IP の組が残っている。ADR 0131)"},
	{StoreLarge, arataOnly, "S3 のストアの SQLite (展開後) が、開ける上限の半分を超えた。上限を超えると run が止まる (警告。内訳は arata store stats)"},
	{RolePolicyLarge, arataOnly, "config role-params の一覧で、読み取り専用ロールのインラインポリシーが IAM の上限に近い・超える見込み (警告。値は出す)"},
	{RepoSetDiffers, arataOnly, "監査を回すリポジトリの一式が、この版の一式と揃っていない (生成物の違い・残りもの・ワークフローの使う秘密・アカウントの設定が無い。repo check)"},
	{RepoNotifyMismatch, arataOnly, "aratam.yaml が、一式のワークフローの渡す秘密 (bot トークン) で送る設定でない (repo check)"},
	{RepoFlashProfile, arataOnly, "--flash の一式なのに、arata.yaml の profiles.hourly に重大度の下限 (min_severity) が無い (repo check。ADR 0082)"},
	{RepoEnvironmentMissing, arataOnly, "GitHub の environment が無い (repo check --github)"},
	{RepoEnvironmentOpen, arataOnly, "environment のデプロイできるブランチが、既定のブランチだけになっていない (repo check --github)"},
	{RepoEnvironmentProtected, arataOnly, "environment にレビュー担当か待ち時間が付いている (定時の実行が止まる。repo check --github。警告)"},
	{RepoSecretMissing, arataOnly, "一式の使う秘密が environment に登録されていない (repo check --github)"},
	{RepoSecretUnused, arataOnly, "一式の使わない秘密が environment に残っている (repo check --github。警告)"},
	{RepoSecretOutsideEnvironment, arataOnly, "リポジトリの (environment でない) 秘密が残っている (どのブランチのジョブにも渡る。repo check --github)"},
	{RepoForkingAllowed, arataOnly, "リポジトリの allow_forking が false でない (非公開の fork を許している。読めなければ警告。repo check --github。ADR 0111)"},
	{GitHubAPIFailed, arataOnly, "GitHub の API を読めなかった (認証・権限・リポジトリの名前。repo check --github)"},
	{ListedQueryFailed, arataOnly, "一覧の IP に絞った問い合わせ (count_rule_status の listed。ADR 0069) が失敗し、その日の listed を作っていない (次の run で流し直す。警告)"},
	{IPOrgsUnreadable, arataOnly, "組織と国の表 (ip_orgs) を読めず、user_multi_source の high を絞っていない (今までの判定のまま)・user_watch の国外を判定できない (警告。ADR 0129・0144)"},
	{WatchlistUnreadable, arataOnly, "見張りの一覧 (watchlist) を読めない・壊れている。前に読めた内容で、期限まで見ている (警告。指摘は watchlist_unreadable が出す。ADR 0166)"},
	{ConfigIgnored, both, "設定ファイルに、書いてあるが読み込みが使わない行がある (キーが null の行、ソースの kind が読まない項目。config check は行ごと、run は 1 行。警告。ADR 0139)"},

	{InputMissing, aratamOnly, "report.json が無い・読めない (その旨を緊急用に送る)"},
	{InputInvalid, aratamOnly, "report.json を解釈できない・知らない版 (その旨を緊急用に送る)"},
	{InputStale, aratamOnly, "report.json が max_age より古い (その旨を緊急用に送る)"},
	{SendFailed, aratamOnly, "Slack への送信に失敗した"},
	{AlreadyNotified, aratamOnly, "同じ報告を通知済みなので送らなかった (INFO)"},
	{NameMismatch, aratamOnly, "report.json の name が設定の name と違う (警告)"},
	{MarkFailed, aratamOnly, "通知済みの印を書けなかった (次回は再送になる。警告)"},
	{DryRunReport, aratamOnly, "arata の試しの実行の報告なので送らなかった (警告)"},
	{LLMRetry, aratamOnly, "LLM の呼び出しを再試行する (警告)"},
	{LLMResponseTruncated, aratamOnly, "LLM の呼び出し 1 回の失敗の理由: 応答が長さの上限で切れた (警告)"},
	{LLMTimeout, aratamOnly, "LLM の呼び出し 1 回の失敗の理由: 時間切れ (llm.timeout。警告)"},
	{LLMOutputInvalid, aratamOnly, "LLM の呼び出し 1 回の失敗の理由: 出力の形が契約に合わない (警告)"},
	{LLMCallFailed, aratamOnly, "LLM の呼び出し 1 回の失敗の理由: 呼び出しのエラー (認証・権限・接続など、上の 3 つ以外。警告)"},
	{LLMFailed, aratamOnly, "LLM が使えず、規則で組み立てた文か原文 (report.md) を送った"},
	{LLMOutputRejected, aratamOnly, "LLM の出力の項目を検査で捨てた (警告)"},
	{LLMProposalsFailed, aratamOnly, "WAF の提案の書き起こしに失敗し、候補をそのまま載せた (警告)"},
	{LLMProposalRejected, aratamOnly, "WAF の提案の書き起こしの項目を検査で捨てた (警告)"},
	{ProposalsFileFailed, aratamOnly, "waf-proposals.md を書けなかった (通知は続ける。警告)"},
	{PlaybooksOmitted, aratamOnly, "上限に入らず、LLM に渡さなかった playbook がある (警告)"},
	{ContextUnreadable, aratamOnly, "llm.context_file を読めない (前提なしで続ける。警告)"},
	{ContextTooLarge, aratamOnly, "llm.context_file が 16 KiB を超える (前提なしで続ける。警告)"},
	{WebhookUnset, aratamOnly, "slack.webhook_env の環境変数が無い (doctor)"},
	{UrgentWebhookUnset, aratamOnly, "slack.urgent_webhook_env の環境変数が無い (緊急の通知は通常用に送る。警告)"},
	{BotTokenUnset, aratamOnly, "slack.bot_token_env の環境変数が無い (doctor)"},
	{SlackAuthFailed, aratamOnly, "bot トークンを確かめられない (doctor の auth.test)"},
	{SlackScopeMissing, aratamOnly, "bot トークンの scope に chat:write が無い (doctor。警告)"},
	{SlackWebhookDeprecated, aratamOnly, "Slack への送り方が Incoming Webhook (非推奨。動き続ける。config check と doctor の警告。ADR 0061)"},
	{LLMUnavailable, aratamOnly, "LLM に繋がらない (doctor)"},
}

// Names は tool (Arata / Aratam) が出す code の名前。tool が空なら全部。並びは All の順。
func Names(tool string) []string {
	var out []string
	for _, c := range All {
		if tool == "" || contains(c.Tools, tool) {
			out = append(out, c.Name)
		}
	}
	return out
}

// Known は name が tool の code かを返す。
func Known(tool, name string) bool {
	return contains(Names(tool), name)
}

// Sorted は名前の順に並べた全部の code の名前。
func Sorted() []string {
	out := Names("")
	sort.Strings(out)
	return out
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// log スキーマの名前と版 (ADR 0054)。行ごとに schema の項目は出さない (行が長くなるだけで、読む側は行ごとに確かめない)。
const (
	LogSchema        = "log"
	LogSchemaVersion = 1
)

// Line は標準エラーの JSON 行 1 つの、安定な項目 (arata と aratam で共通)。
// ここに無い属性 (error・log_group・dir など) も行には出るが、人が原因を調べるための値で、名前も中身も固定しない。
// ログ由来の値を含み得るので、公開されるログ (GitHub Actions のログ) には出さない。
type Line struct {
	Time       string `json:"time" desc:"出した時刻 (RFC 3339)"`
	Level      string `json:"level" jsonschema:"enum=DEBUG|INFO|WARN|ERROR" desc:"閉じた語彙 (大文字)"`
	Msg        string `json:"msg" desc:"人向けの文。文言は固定しない (機械で読まない)"`
	Code       string `json:"code,omitempty" jsonschema:"open=code" desc:"何が起きたかを表す固定の語。開いた語彙 (知らない値は、その他の警告・エラーとして扱う)。ERROR の行には必ずある。無い行もある"`
	Source     string `json:"source,omitempty" desc:"設定の sources の名前。その行がソースに関するときだけ"`
	RunID      string `json:"run_id,omitempty" desc:"実行の ID。あるときだけ"`
	SlackError string `json:"slack_error,omitempty" desc:"SEND_FAILED のとき、Slack の Web API が返した error コード (not_in_channel など。英小文字・数字・_ の 64 文字まで)。bot トークンの方式で、Slack がコードを返したときだけ"`
}
