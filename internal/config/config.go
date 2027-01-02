// Package config は YAML 設定の読み込み・検証・既定値を担う (設計書 4-1)。
package config

import (
	"fmt"
	"github.com/CircleAround/arata/internal/yamlkeys"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config は arata の設定全体。
type Config struct {
	Name     string `yaml:"name" jsonschema:"required" desc:"監査対象の名前。レポートと通知に出る"`
	Store    Store  `yaml:"-"`
	StoreURL string `yaml:"store" jsonschema:"required" pattern:"@storeURL" desc:"ストア (JSONL 原本 + SQLite) の場所。dir:///<ディレクトリ> か s3://<バケット>/<接頭辞>。毎回消える実行環境 (GitHub Actions など) では s3:// に置く"`
	// StoreProfile / StoreRegion は s3:// のストアのバケットに使う認証とリージョン (監査対象の aws: とは別。ADR 0034)。
	// StoreProfile の省略時は SDK の標準の連鎖、StoreRegion の省略時は aws.region。dir:// では書けない。
	StoreProfile string `yaml:"store_profile" unset:"SDK の標準の認証の連鎖 (実行用のロールなど) を使う。aws.profile は使わない" desc:"s3:// のストアのバケットに使う AWS のプロファイル。dir:// のストアでは書けない"`
	StoreRegion  string `yaml:"store_region" unset:"aws.region と同じ" desc:"s3:// のストアのバケットのリージョン。dir:// のストアでは書けない"`
	Allowlist    string `yaml:"allowlist" default:"allowlist.yaml" desc:"既知リスト (人が承認した主体・送信元) のファイル。相対パスはこの設定ファイルから。ファイルが無ければ空として扱う"`
	// AuditAccount は監査する側のアカウント: 12 桁の ID (別のアカウントのロールが監査対象の読み取り専用ロールを引き受ける) か
	// none (外から監査しない)。`arata config init --audit-account` が書く。空は「選んでいない」(この項目より前の版の設定)。
	// 決定 (ADR 0045): 判定には使わない (承認は allowlist だけが持つ)。config check / doctor が allowlist との食い違いを確かめる材料。
	AuditAccount string             `yaml:"audit_account" unset:"選んでいない扱い。run は止まらず、arata config init --diff が選ぶよう知らせる" pattern:"@auditAccount" desc:"監査する側のアカウント。別のアカウントのロールが読み取り専用ロールを引き受けて監査するなら 12 桁の ID (引用符で囲む)、外から監査しないなら none。判定には使わず、既知リストとの食い違いを config check と doctor が確かめる (ADR 0045)"`
	AWS          AWS                `yaml:"aws" desc:"監査対象の AWS への繋ぎ方"`
	Sources      []Source           `yaml:"sources" jsonschema:"required" desc:"記録の収集元。1 つ以上"`
	Profiles     map[string]Profile `yaml:"profiles" jsonschema:"required" desc:"周期ごとの窓と、実行するチェック。key はプロファイルの名前 (arata run --profile で選ぶ。/ と \\ は使えない)。実行されるのはここに書いたチェックだけ (ADR 0014)"`
	Retention    Retention          `yaml:"retention" desc:"ストアの保持の期間"`
	// IPList は怪しい IP の一覧 (ADR 0069)。nil なら一覧を作らない。
	IPList *IPList `yaml:"ip_list" unset:"怪しい IP の一覧を作らない" desc:"怪しい IP の一覧 (ADR 0069)。日の値から決まった規則で作り、ストアに持つ。報告と通知には IP を出さない"`
	// Watchlist は人が置く見張りの一覧 (ADR 0166)。nil なら読まない。
	Watchlist *Watchlist `yaml:"watchlist" unset:"見張りの一覧を読まない (チェック watchlist・watchlist_unreadable は skip)" desc:"人が置く見張りの一覧 (ADR 0166)。対象・見る操作・期限を書いたファイルを、ストアの隣から回ごとに読む"`
	// watchMatches は、一覧が名前で引ける口 (書き込みに当たる物だけ)。
	watchMatches []PaymentMatch
	// IPRanges はクラウドの事業者の IP の範囲をまとめたファイル (`arata ipranges build` の出力。ADR 0095)。設定のファイルからの相対。
	// 空なら引かない (rate_limited_ip・login_bruteforce の data に cloud を添えない。ADR 0014)。ファイルの形は run の起動時と config check が確かめる。
	IPRanges string `yaml:"ip_ranges" unset:"引かない (data に cloud を添えず、クラウド・中継・Tor の出口を見分けない)" desc:"クラウドの事業者などの IP の範囲のファイル (arata ipranges build の出力。ADR 0095)。相対パスはこの設定ファイルから"`
	// IPOrgs は IP の組織 (AS の会社名) と国の表 (`arata iporgs build` の出力。ADR 0129)。設定のファイルからの相対。書かなければ引かない。
	// 読めなくても run は止めない (user_multi_source を今までの判定に倒す)。config check は ng を出す
	IPOrgs string `yaml:"ip_orgs" unset:"引かない (user_multi_source は high を絞らない。user_watch は国外を判定できない)" desc:"IP の組織 (会社名) と国の表 (arata iporgs build の出力。ADR 0129)。相対パスはこの設定ファイルから"`
	// Endpoints は名前付きの口 (ADR 0153)。アプリの口 (メソッドとパス) を 1 回だけ書き、検査は名前で引く。
	Endpoints map[string][]EndpointDef `yaml:"endpoints" unset:"口を定義しない (口を引く検査は書けない)" desc:"名前付きの口。key は口の名前 (英数字・_・- の 64 文字まで。検査によっては小文字と _ だけ)、値は [{ methods, front_methods, paths, any_extension }] (例 { login: [{ methods: [POST], paths: [/sign_in] }] })。口は、扱いを変えうる一番細かい単位で分ける (Web とアプリの口は分ける)。線・単位・除外・重大度・ソースは書けない (検査の行に書く)。同じメソッドとパスを 2 回定義すると誤り。どの検査からも使われない口も誤り"`
	// EndpointGroups は束 (口の名前の一覧。ADR 0153)。検査の行に束を書くと、束の口をまとめて 1 つとして数える。
	EndpointGroups map[string][]string `yaml:"endpoint_groups" unset:"束を定義しない" desc:"束。key は束の名前、値は口の名前の一覧 (例 { password_reset: [password_reset_web, password_reset_app] })。束の中に束は書けない。口と同じ名前は付けられない。1 つの口を 2 つ以上の束に入れてよい"`
	// endpointUse は、口・束の名前 → 使った検査の行の場所 (どこからも使われない名前を誤りにし、config show endpoints が出す)。
	endpointUse map[string][]string
	// endpointRows は、検査の行を開いた結果 (書いた順。config show endpoints が出す)。
	endpointRows []endpointRowSet
	// Checks はアプリ層チェックのパス・閾値 (省略時は既定値)。
	Checks Checks `yaml:"checks" desc:"チェックの条件と閾値。すべてのプロファイルに効く。ここに書いてもチェックは実行されない (実行するものは profiles に書く)"`
	// checksRaw は既定値を埋める前の checks: (パラメータの由来の判定に使う)。
	checksRaw Checks

	// Path は読み込んだ設定ファイルの絶対パス。
	Path string `yaml:"-"`
	// Ignored は、書いてあるが読み込みが使わない行 (キーが null の行、ソースの kind が読まない項目。ADR 0139)。
	Ignored []yamlkeys.Ignored `yaml:"-"`
}

// Store はストアのバックエンド指定。dir:// は Dir、s3:// は Bucket と Prefix を使う。
type Store struct {
	Scheme string // "dir" / "s3"
	Dir    string
	Bucket string
	Prefix string // 末尾の / は持たない。空ならバケットの直下
}

// String はログと出力に使う表記 (dir:// はディレクトリ、s3:// は URL)。
func (s Store) String() string {
	if s.Scheme != "s3" {
		return s.Dir
	}
	if s.Prefix == "" {
		return "s3://" + s.Bucket
	}
	return "s3://" + s.Bucket + "/" + s.Prefix
}

// AWS は SDK の標準認証チェーンに渡す最小限の指定。
type AWS struct {
	Region  string `yaml:"region" default:"@DefaultRegion" desc:"監査対象のリージョン。regions を書かないソースの既定になる"`
	Profile string `yaml:"profile" unset:"SDK の標準の認証の連鎖 (環境変数・ロールなど) に従う" desc:"監査の読み取りに使う AWS のプロファイル"`
}

// Source は収集元 1 つ。
type Source struct {
	ID   string `yaml:"id" jsonschema:"required" pattern:"@sourceID" desc:"ソースの名前。設定の中で重ならない。checks の sources から指し、ストアのディレクトリの名前にもなる (/ と \\ は使えない)"`
	Kind string `yaml:"kind" jsonschema:"required,enum=@sourceKinds" desc:"収集元の種類。cloudtrail-* は CloudTrail、cloudwatch-logs はアプリと WAF のログ、ほかはアカウント単位の状態"`
	// Regions は引くリージョン。決定: 既定は [aws.region, us-east-1] (IAM / ConsoleLogin / STS の一部は us-east-1 に記録されるため)。
	// `region:` (単数) も後方互換で受け付け、1 要素にする。
	Regions   []string `yaml:"regions" unset:"種類ごとの既定。cloudtrail-lookup は [aws.region, us-east-1]、cloudwatch-logs とアカウント単位の状態は aws.region、cost-anomaly は us-east-1。cloudtrail-s3 では誤り (必須)" desc:"引くリージョン。cloudwatch-logs は 1 つだけ。cloudtrail-unused-regions には書けない。IAM・ConsoleLogin・STS の一部は us-east-1 にしか記録されない"`
	RegionRaw string   `yaml:"region" unset:"regions の書き方に従う" desc:"引くリージョンを 1 つだけ書くときの、regions の別の書き方。regions と一緒には書けない"`
	// 以下は cloudwatch-logs 用 (設計書 2 章、cwlogs.go)。
	LogGroup     string            `yaml:"log_group" kinds:"cloudwatch-logs" unset:"cloudwatch-logs では誤り (必須)" desc:"読むロググループの名前 (例 prod-nginx-access)。cloudwatch-logs 用"`
	StreamPrefix string            `yaml:"stream_prefix" kinds:"cloudwatch-logs" unset:"すべてのストリームを読む" desc:"読むログストリームの名前の接頭辞 (例 web/)。混在したロググループを絞る。cloudwatch-logs 用"`
	Format       string            `yaml:"format" kinds:"cloudwatch-logs" jsonschema:"enum=@formats" unset:"cloudwatch-logs では誤り (必須)" desc:"ログの形式。nginx_access・alb_access・wafv2 は決まった形、json は fields、regex は regex、request_lines は request で読み方を書く。text は行を解釈せず log_hygiene だけが読む。cloudwatch-logs 用"`
	Regex        string            `yaml:"regex" kinds:"cloudwatch-logs" unset:"format: regex では誤り (必須)" desc:"format: regex の、行を読む正規表現 (RE2)。名前付きキャプチャ (?P<ip>...) と (?P<path>...) は必須"`
	Yields       string            `yaml:"yields" kinds:"cloudwatch-logs" jsonschema:"enum=@yields" unset:"形式が出す種類の 1 つ目 (request_lines は http_access)" desc:"ソースが出す記録の種類 (ソースが何を出せるか)。検査の名前は書かない。どの検査が読むかは、検査の sources で決まる。request_lines だけが選べ、http_user ならユーザー ID の集計だけを出す (ADR 0075)。http_user_activity なら、利用者を読まないソースの、番号の無い書き込みの集計 (write_repeat・long_activity の subjects: [ip]) だけを出す (ADR 0154。ほかの検査はこのソースを読まない。解釈率は測らないので、ログの形が変わって読めなくなると 0 件に見える。形は arata doctor で確かめる)"`
	Fields       map[string]string `yaml:"fields" kinds:"cloudwatch-logs" unset:"format: json では誤り (ip と path が必須)" desc:"format: json の、項目の対応表。key は arata の項目 (ip・path・method・status・ua・duration・time・user_id)、値はログの項目の名前"`
	// ExpectedMatchRate は解釈率の閾値 (既定 0.8)。下回ると FORMAT_MISMATCH。
	ExpectedMatchRate    float64  `yaml:"-"`
	ExpectedMatchRateRaw *float64 `yaml:"expected_match_rate" kinds:"cloudwatch-logs" default:"@DefaultExpectedMatchRate" exclusiveMinimum:"0" maximum:"1" desc:"解釈できた行の割合の閾値。下回ると FORMAT_MISMATCH。別の行が混ざるロググループでは下げる。cloudwatch-logs 用"`
	// SampleLines は FORMAT_MISMATCH のエラーに解釈できなかった行の例 (マスク済み) を添えるか (既定 true)。
	SampleLines    bool  `yaml:"-"`
	SampleLinesRaw *bool `yaml:"sample_lines" kinds:"cloudwatch-logs" default:"true" desc:"FORMAT_MISMATCH のログに、解釈できなかった行の例 (伏せたもの) を添えるか。個人情報を含み得るログでは false。cloudwatch-logs 用"`
	// StripPathPrefix は wafv2 のログの httpRequest.uri の前に付く接頭辞 (API Gateway の REST API のステージ名 `/prod` など)。
	// 探索パス・パスの群の判定とパスの正規化の前に外す (ADR 0023)。集計条件。wafv2 のときだけ。
	StripPathPrefix string `yaml:"strip_path_prefix" kinds:"cloudwatch-logs" unset:"何も外さない" pattern:"@stripPathPrefix" desc:"パスの判定の前に外す接頭辞 (例 /prod。API Gateway の REST API のステージの名前)。/ で始まり / で終わらない。集計条件。format: wafv2 用"`
	// MethodView は、このソースのログに出るメソッドの見え方 (ADR 0153)。nginx_access・alb_access・wafv2 は front、request_lines は app と決まっているので書かない。
	// json・regex のソースで、front_methods を書いた口を当てるときだけ要る (書かなければ誤りにして、どちらかを選ばせる)。
	MethodView string `yaml:"method_view" kinds:"cloudwatch-logs" jsonschema:"enum=@methodViews" unset:"形式から決める (nginx_access・alb_access・wafv2 は front、request_lines は app)。json・regex は、front_methods を書いた口を当てる検査があれば誤り" desc:"ログに出るメソッドの見え方。front はアプリの手前のログ (_method 付きのフォームの送信が POST に見える)、app はアプリのログ (PUT・PATCH・DELETE に読み替えた後)。format が json・regex のソース用"`
	// Resources は wafv2 のログのうち集計する資源 (httpSourceId の完全一致か、`*` / `?` の glob)。空なら全部。
	// 1 つの WebACL を本番と staging の資源が共有するときに本番だけを監査する (ADR 0028)。集計条件。スキャン量 (費用) は減らない。
	Resources []string `yaml:"resources" kinds:"cloudwatch-logs" unset:"すべての資源を集計する" pattern:"@resourcePattern" desc:"集計する資源 (ログの httpSourceId。glob 可。例 [\"app/app-alb/*\"])。WebACL を本番と staging で共有するときに絞る。読む量と費用は減らない。集計条件。format: wafv2 用"`
	// MaxScanGB は 1 回の収集でこのソースが Insights でスキャンしてよい量 (GB)。0 なら無制限。超えたら QUERY_LIMIT。
	MaxScanGB float64 `yaml:"max_scan_gb" kinds:"cloudwatch-logs" unset:"上限なし" minimum:"0" desc:"1 回の収集で Logs Insights に読ませてよい量 (GB)。超えたら QUERY_LIMIT。cloudwatch-logs 用"`
	// Request は request_lines 形式のまとめ方 (request.go、ADR 0051)。request_lines のときだけ。
	Request *Request `yaml:"request" kinds:"cloudwatch-logs" unset:"format: request_lines では誤り (必須)" desc:"format: request_lines の、複数行のログを 1 リクエストにまとめる書き方 (ADR 0051)"`
	// PathIDs はパスの中の ID の位置 (pathids.go、ADR 0071・0087)。http_access か http_user を出すソースだけ。
	PathIDs *PathIDs `yaml:"path_ids" kinds:"cloudwatch-logs" unset:"パスの型の要るチェック (user_id_enumeration・user_path_breadth) を skip する" desc:"パスの中の ID の位置 (ADR 0071)。http_access か http_user を出すソース用"`
	// ExpectedCompleteRate は request_lines の「まとめられた割合」(最初の行のあるリクエスト / request_id の数) の閾値 (既定 0.8)。下回ると FORMAT_MISMATCH。
	ExpectedCompleteRate    float64  `yaml:"-"`
	ExpectedCompleteRateRaw *float64 `yaml:"expected_complete_rate" kinds:"cloudwatch-logs" default:"@DefaultExpectedCompleteRate" exclusiveMinimum:"0" maximum:"1" desc:"まとめられた割合 (最初の行のあるリクエスト / request_id の数) の閾値。下回ると FORMAT_MISMATCH。format: request_lines 用"`
	// 以下は cloudtrail-s3 用 (trail の S3 への配信。ADR 0063、trail_s3.go)。
	Bucket         string `yaml:"bucket" kinds:"cloudtrail-s3" unset:"cloudtrail-s3 では誤り (必須)" pattern:"@bucketName" desc:"trail の配信先のバケットの名前 (ARN や s3:// ではない)。cloudtrail-s3 用"`
	Prefix         string `yaml:"prefix" kinds:"cloudtrail-s3" unset:"接頭辞なし" pattern:"@trailPrefix" desc:"trail の S3 キーの接頭辞 (AWSLogs/ の手前まで)。cloudtrail-s3 用"`
	OrganizationID string `yaml:"organization_id" kinds:"cloudtrail-s3" unset:"組織の trail ではないものとして読む" pattern:"@orgID" desc:"組織の trail のキーに入る組織の ID (o- で始まる)。cloudtrail-s3 用"`
	// AccountID は記録を読むアカウント (監査されるアカウント。キーに入る)。
	AccountID string `yaml:"account_id" kinds:"cloudtrail-s3" unset:"cloudtrail-s3 では誤り (必須)" pattern:"@accountID" desc:"記録を読むアカウント (監査されるアカウント) の 12 桁の ID。引用符で囲む。cloudtrail-s3 用"`
	// BucketRegion はバケットのリージョン (既定は aws.region)。
	BucketRegion string `yaml:"bucket_region" kinds:"cloudtrail-s3" unset:"aws.region と同じ" desc:"バケットのリージョン。cloudtrail-s3 用"`
	// Collect は cloudwatch-logs の読み方。"hourly" なら時の単位で続きだけを読み、部分の行から日の値を作る (ADR 0065)。空なら日の頭から読み直す (今まで)。
	Collect string `yaml:"collect" kinds:"cloudwatch-logs" jsonschema:"enum=@collectModes" unset:"run のたびに日の頭から読み直す" desc:"ログの読み方。hourly なら時の単位で続きだけを読む (ADR 0065)。request_lines と text には書けない。cloudwatch-logs 用"`
	// Parts は時の部品の長さ (15m か 1h。書かなければ 1 時間)。cloudwatch-logs だけ (ADR 0101 の 1 節、parts.go)。
	Parts string `yaml:"parts" kinds:"cloudwatch-logs" jsonschema:"enum=@partLengths" default:"@PartsHour" desc:"続きから読む部品の長さ。15m なら 15 分ごとの判定が早まる (ADR 0101)。cloudwatch-logs 用"`
	// MaxCollect は 1 回の収集でこのソースが集める範囲の上限 (0 なら上限なし)。超えたら上限まで集めて位置を進め、run は partial。
	// 決定 (ADR 0064): 資格情報が 1 時間で切れる環境 (GitHub Actions の役割の連鎖) で、止まった後の追いつきが毎回途中で失敗し続けないため。
	// CloudTrail の種類 (cloudtrail-lookup・cloudtrail-s3・cloudtrail-unused-regions) だけ。1h 以上
	MaxCollect    time.Duration `yaml:"-"`
	MaxCollectRaw string        `yaml:"max_collect" unset:"上限なし" pattern:"@duration" desc:"1 回の収集で集める範囲の上限 (1h 以上)。超えたら上限まで集めて run は partial になる (ADR 0064)。CloudTrail の種類と、collect: hourly の cloudwatch-logs 用"`
	// IngestDelay はイベントが起きてから取得できるようになるまでの遅延の見込み。収集は [From - IngestDelay, To) を引き、
	// 前回の窓の末尾に起きて遅れて記録されたイベントを拾う (設計書 3 章、ADR 0013)。既定は kind ごと (DefaultIngestDelay)。0 で再走査しない。
	IngestDelay    time.Duration `yaml:"-"`
	IngestDelayRaw string        `yaml:"ingest_delay" unset:"種類ごとの既定。CloudTrail の種類は 15m、cloudwatch-logs は 5m、ほかは 0" pattern:"@delay" desc:"記録が届くまでの遅れの見込み。run は窓の前をこの分だけ引き直す (0 で引き直さない。ADR 0013)"`
}

// DefaultIngestDelay は kind ごとの ingest_delay の既定。
// 決定: CloudTrail は記録まで通常 5〜15 分かかるので上限の 15m、CloudWatch Logs は取り込みの数分の遅延を見て 5m。
var DefaultIngestDelay = map[string]time.Duration{KindCloudTrailLookup: 15 * time.Minute, KindCloudTrailS3: 15 * time.Minute, KindCloudTrailUnusedRegions: 15 * time.Minute, KindCloudWatchLogs: 5 * time.Minute}

// Profile は周期ごとの窓とチェック集合。
type Profile struct {
	Window    time.Duration `yaml:"-"`
	WindowRaw string        `yaml:"window" jsonschema:"required" pattern:"@duration" desc:"run が評価する窓の長さ (例 1h・24h・7d)"`
	// MaxCatchup は前回 run からの追いつきの上限 (既定 7d)。決定: 設計書 3 章。
	MaxCatchup    time.Duration `yaml:"-"`
	MaxCatchupRaw string        `yaml:"max_catchup" default:"7d" pattern:"@duration" desc:"実行が遅れたとき、前回の窓の終わりから追いつく上限"`
	Checks        []string      `yaml:"checks" jsonschema:"required" desc:"実行するチェックの名前。default-<周期> (default-daily など) はその周期のチェック全部になり、版を上げると増えたチェックも入る"`
	// Trial は「試しの検査」(ADR 0168)。checks に書いた検査のうち、判定はするが、記録も報告もしない物。数と Key は report.json の deferred_items に出る。
	// 決定: 一覧は checks の外に置く (外すだけで本番になり、どの検査が試しかを 1 か所で読める)。暗黙の既定は持たない (ADR 0014)。
	// checks に無い名前・state 型は engine が止める (検査の型はこのパッケージから見えない)。
	Trial []string `yaml:"trial" unset:"試しの検査なし" desc:"試しの検査の名前。checks にも書く。判定はするが、指摘の記録・報告・通知をせず、report.json の deferred_items に trial の印を付けて数えるだけにする。新しい検査の数を見てから知らせ始めるときに使う。event 型の検査だけに書ける (ADR 0168)"`
	// Records は、プロファイルのチェックが必要としなくても、この run で引く記録の種類 (ADR 0075)。今は http_user だけ書ける。
	// 決定: http_user を要るチェックがまだ無い間も、http_user だけを出すソースの日次の集計と coverage を毎日貯めるため。暗黙の既定は持たない (ADR 0014)。
	Records []string `yaml:"records" jsonschema:"enum=@ProfileRecords" unset:"チェックが必要とする種類だけを引く" desc:"チェックが必要としなくても、この run で引く記録の種類 (ADR 0075)"`
	// Silenced は報告に「黙らせているもの」の節 (ack・snooze 中の finding、期日の近い snooze、期限の近い allowlist の項目) を出す (ADR 0068)。
	// 暗黙の既定は持たない (ADR 0014)。雛形では weekly に書く。
	Silenced bool `yaml:"silenced" unset:"節を出さない" desc:"報告に「黙らせているもの」(ack・snooze 中の finding、期日の近い snooze、期限の近い allowlist の項目) の節を出すか (ADR 0068)"`
	// MinSeverity は重大度の下限 (ADR 0082)。この重大度より下の観測は、この run では差分判定に渡さず、記録も報告もしない
	// (次の下限なしのプロファイル、ふつうは daily が新規として報告する)。書かなければ下限なし。暗黙の既定は持たない (ADR 0014)。雛形では hourly に書く。
	// 決定: 入れられるのは event 型のチェックだけ (state 型は観測を捨てると既存の finding を解消してしまう)。チェックの型はこのパッケージから見えないので、
	// engine (run・config check・doctor) が確かめる。
	// 決定: 書いたかどうかを区別するため、YAML の節のまま受け取る (MinSeverityRaw)。空文字・null も誤り (書いたのに下限なし、を受け取らない。
	// repo check --flash と config init --diff が同じに見えるように)。
	MinSeverity    string    `yaml:"-"`
	MinSeverityRaw yaml.Node `yaml:"min_severity" jsonschema:"nonempty,enum=@MinSeverities" unset:"下限なし" desc:"重大度の下限。これより下の観測は、この run では記録も報告もしない (ADR 0082)。event 型のチェックだけのプロファイルに書ける。空の値は誤り"`
}

// DefaultMaxCatchup は max_catchup の既定値。
const DefaultMaxCatchup = 7 * 24 * time.Hour

// GlobalRegion はグローバルサービス (IAM, STS, signin) のイベントが記録されるリージョン。
const GlobalRegion = "us-east-1"

// Retention は保持期間 (設計書 5-3)。
type Retention struct {
	RawJSONL time.Duration `yaml:"-"`
	Events   time.Duration `yaml:"-"`
	Metrics  time.Duration `yaml:"-"`
	Findings time.Duration `yaml:"-"`
	Runs     time.Duration `yaml:"-"`
	// IPList は怪しい IP の一覧 (ip_list_days) の保持の期間 M (ADR 0069)。M より前の日の行は書くときに消す。
	IPList time.Duration `yaml:"-"`
	// UserLastSeen は利用者の最後の活動の日 (user_last_seen) の保持の期間 (ADR 0098 の 4 節)。last_date がこれより古い行は消す。
	UserLastSeen time.Duration `yaml:"-"`
	// IPUserDays は IP ごとの利用者の数 (ip_user_days) の保持の期間 (ADR 0099 の 7 節)。これより前の日の行は書くときに消す。
	IPUserDays time.Duration `yaml:"-"`
	// UserIPDays は利用者の ID と IP の組を持つ日の値 (user_ip_metrics) の保持の期間 (ADR 0131)。これより前の日の行は run のたびに消す。
	UserIPDays time.Duration `yaml:"-"`
	// UserIPExtended は、user_ip_days を書かず、設定が要る日数が既定より長いので延ばしたときの理由 (延ばしていなければ空)。
	UserIPExtended string `yaml:"-"`
	// SuspensionOpen は凍結の状態 (suspension_open) の保持の期間 (ADR 0106 の 2 節)。最後の動きがこれより古い行は書くときに消す
	// (解除されないまま消した凍結の数は日の値 suspension_open_dropped に残す)。
	SuspensionOpen time.Duration `yaml:"-"`
	// UserSources はいつもの送り元の表 (user_sources) の保持の期間 (ADR 0163 の 2 節)。最後に見てからこれを過ぎた行は書くときに消す。
	UserSources time.Duration `yaml:"-"`

	RawJSONLRaw       string `yaml:"raw_jsonl" default:"365d" pattern:"@duration" desc:"取った記録の原本 (JSONL)"`
	EventsRaw         string `yaml:"events" default:"90d" pattern:"@duration" desc:"CloudTrail の注目イベント"`
	MetricsRaw        string `yaml:"metrics" default:"400d" pattern:"@duration" desc:"日ごと・時ごとの集計の値。endpoint_denied_spike・endpoint_error_spike を使うなら 2 × baseline_days + 2 日以上"`
	FindingsRaw       string `yaml:"findings" default:"180d" pattern:"@duration" desc:"解消した finding (resolved になってからの長さ)"`
	RunsRaw           string `yaml:"runs" default:"400d" pattern:"@duration" desc:"run の記録"`
	IPListRaw         string `yaml:"ip_list" default:"30d" pattern:"@duration" desc:"怪しい IP の一覧。これより前の日の行は書くときに消す。ip_list.active より短くできない"`
	UserLastSeenRaw   string `yaml:"user_last_seen" default:"400d" pattern:"@duration" desc:"利用者の最後の活動の日 (user_inactive_access の休眠の材料)。日の単位。dormant_days より短くできない"`
	IPUserDaysRaw     string `yaml:"ip_user_days" default:"15d" pattern:"@duration" desc:"IP ごとの、通った要求をした利用者の数 (user_multi_source の止める案の根拠)。日の単位で 15d 以上"`
	UserIPDaysRaw     string `yaml:"user_ip_days" unset:"15 日。プロファイルの window・max_catchup に最大の ingest_delay を足して日に切り上げ、前の日の 1 日を足した日数 (signup_waf_risk は follow_days − 1 日も足す)のほうが長ければ、その日数" pattern:"@duration" desc:"利用者の ID と IP の組。日の単位。これより前の日の行は run のたびに消す (ADR 0131)"`
	SuspensionOpenRaw string `yaml:"suspension_open" default:"400d" pattern:"@duration" desc:"解除されていない凍結の状態。日の単位。最後の動きがこれより古い行は消す"`
	UserSourcesRaw    string `yaml:"user_sources" default:"90d" pattern:"@duration" desc:"いつもの送り元 (login_followup の、利用者ごとの回線の会社と端末の形)。日の単位。最後に見てからこれを過ぎた行は消す"`
}

// DefaultRetention は保持期間の既定値 (設計書 5-3)。
var DefaultRetention = Retention{RawJSONLRaw: "365d", EventsRaw: "90d", MetricsRaw: "400d", FindingsRaw: "180d", RunsRaw: "400d", IPListRaw: "30d", UserLastSeenRaw: "400d", IPUserDaysRaw: "15d", SuspensionOpenRaw: "400d", UserSourcesRaw: "90d"}

// DefaultRegion は aws.region の既定値。
const DefaultRegion = "ap-northeast-1"

// source.kind。
const (
	KindCloudTrailLookup = "cloudtrail-lookup"
	// KindCloudTrailS3 は trail の S3 への配信 (gzip の JSON) を読む。cloudtrail-lookup と同じレコードを出す (ADR 0063)。
	KindCloudTrailS3   = "cloudtrail-s3"
	KindCloudWatchLogs = "cloudwatch-logs"
	// 以下はアカウント単位の状態 (スナップショット) を取る。窓に依らず、取るたびに丸ごと置き換える (ADR 0015)。
	KindCredentialReport = "iam-credential-report" // #nosec G101 -- 名前に credential を含むだけの種類の識別子で、秘密の値ではない
	KindGuardDuty        = "guardduty"
	KindAccessAnalyzer   = "access-analyzer"
	KindPosture          = "posture"
	// KindWAFConfig は WAFv2 の WebACL の設定。REGIONAL は regions、CLOUDFRONT は us-east-1 を引く (ADR 0023)。
	KindWAFConfig = "waf-config"
	// KindCloudTrailUnusedRegions は、アカウントで有効なリージョン (account:ListRegions) のうち cloudtrail-lookup の regions に無い
	// リージョン (ふだん使わないリージョン) の書き込みを LookupEvents で引く (unused_region_activity。ADR 0032)。regions は書かない (実行時に決める)。
	KindCloudTrailUnusedRegions = "cloudtrail-unused-regions"
	// KindCostAnomaly は AWS Cost Anomaly Detection の異常 (ce:GetAnomalies) のスナップショット。Cost Explorer の API は us-east-1 だけ (ADR 0032)。
	KindCostAnomaly = "cost-anomaly"
)

// SupportedKinds は受け付ける source.kind。
var SupportedKinds = map[string]bool{KindCloudTrailLookup: true, KindCloudTrailS3: true, KindCloudWatchLogs: true,
	KindCredentialReport: true, KindGuardDuty: true, KindAccessAnalyzer: true, KindPosture: true, KindWAFConfig: true,
	KindCloudTrailUnusedRegions: true, KindCostAnomaly: true}

// SnapshotSourceKinds はスナップショットを取る source.kind (regions の既定は aws.region だけ、ingest_delay は使わない)。
var SnapshotSourceKinds = map[string]bool{KindCredentialReport: true, KindGuardDuty: true, KindAccessAnalyzer: true, KindPosture: true, KindWAFConfig: true, KindCostAnomaly: true}

// Load は設定を読み、既定値を埋め、検証する。
func Load(path string) (*Config, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(abs)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	// 前の書き方 (ADR 0153 より前) は、新しい書き方を添えて誤りにする (「知らない鍵」とだけ出さない)
	if err := oldForms(b); err != nil {
		return nil, fmt.Errorf("config: %s: %w", abs, err)
	}
	var cfg Config
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("config: parse %s: %w", abs, err)
	}
	cfg.Path = abs
	// 名前付きの口を、検査の内部の形に開く (ADR 0153)。既定値と検証は、開いた後の形を読む
	if err := cfg.resolveEndpoints(); err != nil {
		return nil, err
	}
	// 読み込みが使わない行 (ADR 0139)。止めずに残し、config check と run が warn にする
	if cfg.Ignored, err = ignoredKeys(b); err != nil {
		return nil, fmt.Errorf("config: parse %s: %w", abs, err)
	}
	if err := cfg.applyDefaults(); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) applyDefaults() error {
	if c.AWS.Region == "" {
		c.AWS.Region = DefaultRegion
	}
	if c.Allowlist == "" {
		c.Allowlist = "allowlist.yaml"
	}
	if !filepath.IsAbs(c.Allowlist) {
		c.Allowlist = filepath.Join(filepath.Dir(c.Path), c.Allowlist)
	}
	if c.IPRanges != "" && !filepath.IsAbs(c.IPRanges) {
		c.IPRanges = filepath.Join(filepath.Dir(c.Path), c.IPRanges)
	}
	if c.IPOrgs != "" && !filepath.IsAbs(c.IPOrgs) {
		c.IPOrgs = filepath.Join(filepath.Dir(c.Path), c.IPOrgs)
	}
	for i := range c.Sources {
		s := &c.Sources[i]
		if s.RegionRaw != "" && len(s.Regions) > 0 {
			return fmt.Errorf("config: source %s: use either region or regions, not both", s.ID)
		}
		if s.RegionRaw != "" {
			s.Regions = []string{s.RegionRaw}
		}
		switch s.Kind {
		case KindCloudTrailUnusedRegions:
			// 決定 (ADR 0032): 対象のリージョンは実行時に「有効なリージョン − cloudtrail-lookup の regions」で決める。書かせない
			if len(s.Regions) > 0 {
				return fmt.Errorf("config: source %s: %s does not take regions (it scans the enabled regions that are not in the cloudtrail-lookup regions)", s.ID, s.Kind)
			}
		case KindCloudTrailS3:
			// 決定 (ADR 0063): 読むリージョンは明示する (trail の記録の範囲は trail の設定に依るので、暗黙の既定を持たない。ADR 0014)
			if len(s.Regions) == 0 {
				return fmt.Errorf("config: source %s: regions is required for kind %s (e.g. [%s, %s])", s.ID, s.Kind, c.AWS.Region, GlobalRegion)
			}
			if s.BucketRegion == "" {
				s.BucketRegion = c.AWS.Region
			}
		case KindCostAnomaly:
			if len(s.Regions) > 0 && (len(s.Regions) != 1 || s.Regions[0] != GlobalRegion) {
				return fmt.Errorf("config: source %s: %s: the Cost Explorer API is only in %s (omit regions)", s.ID, s.Kind, GlobalRegion)
			}
			s.Regions = []string{GlobalRegion}
		}
		if len(s.Regions) == 0 && s.Kind != KindCloudTrailUnusedRegions {
			if s.Kind == KindCloudWatchLogs || SnapshotSourceKinds[s.Kind] {
				// ロググループ・GuardDuty・アナライザーはリージョンに属するので既定は aws.region だけ (IAM と S3 のアカウント設定はグローバル)
				s.Regions = []string{c.AWS.Region}
			} else {
				s.Regions = []string{c.AWS.Region, GlobalRegion}
			}
		}
		s.Regions = dedup(s.Regions)
		if s.Kind == KindCloudWatchLogs {
			s.applyLogsDefaults()
			if err := s.applyRequestDefaults(); err != nil {
				return fmt.Errorf("config: source %s: %w", s.ID, err)
			}
		}
		if s.MaxCollectRaw != "" {
			switch {
			case s.Kind == KindCloudTrailLookup, s.Kind == KindCloudTrailS3, s.Kind == KindCloudTrailUnusedRegions:
			case s.Kind == KindCloudWatchLogs && s.Collect == CollectHourlyMode:
			default:
				return fmt.Errorf("config: source %s: max_collect is only for %s, %s, %s and %s with collect: %s (Logs Insights reads from the start of the day otherwise; see ADR 0065)",
					s.ID, KindCloudTrailLookup, KindCloudTrailS3, KindCloudTrailUnusedRegions, KindCloudWatchLogs, CollectHourlyMode)
			}
			d, err := ParseDuration(s.MaxCollectRaw)
			if err != nil {
				return fmt.Errorf("config: source %s: max_collect %q: %w", s.ID, s.MaxCollectRaw, err)
			}
			if d < time.Hour {
				return fmt.Errorf("config: source %s: max_collect %q must be at least 1h", s.ID, s.MaxCollectRaw)
			}
			s.MaxCollect = d
		}
		s.IngestDelay = DefaultIngestDelay[s.Kind]
		if s.IngestDelayRaw != "" {
			d, err := parseDelay(s.IngestDelayRaw)
			if err != nil {
				return fmt.Errorf("config: source %s: ingest_delay %q: %w", s.ID, s.IngestDelayRaw, err)
			}
			s.IngestDelay = d
		}
	}
	c.checksRaw = c.Checks
	c.Checks.applyDefaults()
	// sources: all は書いたまま checksRaw に残し (config init --diff が雛形と比べる)、効く値だけを一覧に広げる (ADR 0135)
	if err := c.expandVolumeSources(); err != nil {
		return err
	}
	if err := c.expandHourGapSources(); err != nil {
		return err
	}
	defaults := []struct {
		raw *string
		dst *time.Duration
		def string
	}{
		{&c.Retention.RawJSONLRaw, &c.Retention.RawJSONL, DefaultRetention.RawJSONLRaw},
		{&c.Retention.EventsRaw, &c.Retention.Events, DefaultRetention.EventsRaw},
		{&c.Retention.MetricsRaw, &c.Retention.Metrics, DefaultRetention.MetricsRaw},
		{&c.Retention.FindingsRaw, &c.Retention.Findings, DefaultRetention.FindingsRaw},
		{&c.Retention.RunsRaw, &c.Retention.Runs, DefaultRetention.RunsRaw},
		{&c.Retention.IPListRaw, &c.Retention.IPList, DefaultRetention.IPListRaw},
		{&c.Retention.UserLastSeenRaw, &c.Retention.UserLastSeen, DefaultRetention.UserLastSeenRaw},
		{&c.Retention.IPUserDaysRaw, &c.Retention.IPUserDays, DefaultRetention.IPUserDaysRaw},
		{&c.Retention.SuspensionOpenRaw, &c.Retention.SuspensionOpen, DefaultRetention.SuspensionOpenRaw},
		{&c.Retention.UserSourcesRaw, &c.Retention.UserSources, DefaultRetention.UserSourcesRaw},
	}
	for _, d := range defaults {
		if *d.raw == "" {
			*d.raw = d.def
		}
		v, err := ParseDuration(*d.raw)
		if err != nil {
			return fmt.Errorf("config: retention %q: %w", *d.raw, err)
		}
		*d.dst = v
	}
	if c.IPList != nil {
		c.IPList.applyDefaults()
		if err := c.IPList.validate(c.Retention.IPList, c.Retention.IPListRaw); err != nil {
			return err
		}
	}
	for name, p := range c.Profiles {
		if p.WindowRaw == "" {
			return fmt.Errorf("config: profile %s: window is required", name)
		}
		w, err := ParseDuration(p.WindowRaw)
		if err != nil {
			return fmt.Errorf("config: profile %s: window %q: %w", name, p.WindowRaw, err)
		}
		p.Window = w
		if p.MaxCatchupRaw == "" {
			p.MaxCatchup = DefaultMaxCatchup
		} else {
			mc, err := ParseDuration(p.MaxCatchupRaw)
			if err != nil {
				return fmt.Errorf("config: profile %s: max_catchup %q: %w", name, p.MaxCatchupRaw, err)
			}
			p.MaxCatchup = mc
		}
		if p.MinSeverityRaw.Kind != 0 {
			v := p.MinSeverityRaw.Value
			if p.MinSeverityRaw.Kind != yaml.ScalarNode || p.MinSeverityRaw.Tag != "!!str" || !contains(MinSeverities, v) {
				if len(v) > 40 {
					v = v[:40]
				}
				return fmt.Errorf("config: profile %s: min_severity: %q: want %s (an empty value is an error; remove the line for no floor)", name, v, strings.Join(MinSeverities, ", "))
			}
			p.MinSeverity = v
		}
		c.Profiles[name] = p
	}
	return nil
}

// parseDelay は ParseDuration に加えて 0 (再走査しない) を受け付ける。
func parseDelay(s string) (time.Duration, error) {
	if d, err := time.ParseDuration(s); err == nil && d == 0 || s == "0d" {
		return 0, nil
	}
	return ParseDuration(s)
}

// MaxIngestDelay はソースの ingest_delay の最大 (イベント型チェックが遅れて届いたイベントを探す幅)。
func (c *Config) MaxIngestDelay() time.Duration {
	var max time.Duration
	for _, s := range c.Sources {
		if s.IngestDelay > max {
			max = s.IngestDelay
		}
	}
	return max
}

// MaxTrailIngestDelay は CloudTrail の記録を引くソース (cloudtrail-lookup・cloudtrail-s3) の ingest_delay の最大。
// secret_access が、窓の終わりの bulk: exempt の読み取りを発行の記録の到着まで待たせる幅 (ADR 0076 の追記)。
func (c *Config) MaxTrailIngestDelay() time.Duration {
	var max time.Duration
	for _, s := range c.Sources {
		if (s.Kind == KindCloudTrailLookup || s.Kind == KindCloudTrailS3) && s.IngestDelay > max {
			max = s.IngestDelay
		}
	}
	return max
}

// Validate は設定の整合性を検証する。
func (c *Config) Validate() error {
	if c.Name == "" {
		return fmt.Errorf("config: name is required")
	}
	if c.AuditAccount != "" {
		if _, _, err := ParseAuditAccount(c.AuditAccount); err != nil {
			return fmt.Errorf("config: audit_account: %w", err)
		}
	}
	st, err := parseStore(c.StoreURL)
	if err != nil {
		return err
	}
	c.Store = st
	if st.Scheme != "s3" {
		// 効かない設定を黙って無視しない
		if c.StoreProfile != "" {
			return fmt.Errorf("config: store_profile is only for an s3:// store")
		}
		if c.StoreRegion != "" {
			return fmt.Errorf("config: store_region is only for an s3:// store")
		}
	} else if c.StoreRegion == "" {
		c.StoreRegion = c.AWS.Region
	}
	if len(c.Sources) == 0 {
		return fmt.Errorf("config: at least one source is required")
	}
	seen := map[string]bool{}
	for _, s := range c.Sources {
		if s.ID == "" {
			return fmt.Errorf("config: source id is required")
		}
		if !safeName(s.ID) {
			return fmt.Errorf("config: source id %q must not contain a path separator or be . or .. (it becomes a directory of the store)", s.ID)
		}
		if seen[s.ID] {
			return fmt.Errorf("config: duplicate source id %q", s.ID)
		}
		seen[s.ID] = true
		if !SupportedKinds[s.Kind] {
			return fmt.Errorf("config: source %s: unsupported kind %q", s.ID, s.Kind)
		}
		if err := s.validateCollect(); err != nil {
			return fmt.Errorf("config: source %s: %w", s.ID, err)
		}
		if err := s.validateParts(); err != nil {
			return fmt.Errorf("config: source %s: %w", s.ID, err)
		}
		if s.Kind == KindCloudWatchLogs {
			if err := s.validateLogs(); err != nil {
				return fmt.Errorf("config: source %s: %w", s.ID, err)
			}
		}
		if err := s.validateTrailS3(); err != nil {
			return fmt.Errorf("config: source %s: %w", s.ID, err)
		}
	}
	if err := c.validateTrailSources(); err != nil {
		return err
	}
	if err := c.validateUnusedRegions(); err != nil {
		return err
	}
	if err := c.Checks.validate(); err != nil {
		return fmt.Errorf("config: checks: %w", err)
	}
	if err := c.validateUserSources(); err != nil {
		return fmt.Errorf("config: checks: %w", err)
	}
	if err := c.validateRateLimitedSources(); err != nil {
		return fmt.Errorf("config: checks: %w", err)
	}
	if err := c.validateUserLastSeen(); err != nil {
		return err
	}
	if err := c.Watchlist.validate(); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if c.Retention.SuspensionOpen%(24*time.Hour) != 0 {
		return fmt.Errorf("config: retention.suspension_open must be whole days (got %q)", c.Retention.SuspensionOpenRaw)
	}
	if err := c.validateIPUserDays(); err != nil {
		return err
	}
	if err := c.resolveUserIPDays(); err != nil {
		return err
	}
	if err := c.validateSuspectIPReasons(); err != nil {
		return err
	}
	if err := c.validateInactiveSources(); err != nil {
		return err
	}
	if err := c.validateDestSources(); err != nil {
		return err
	}
	if err := c.validateVolumeSources(); err != nil {
		return err
	}
	if err := c.validateHourGapSources(); err != nil {
		return err
	}
	if err := c.validateClientSources(); err != nil {
		return err
	}
	if err := c.validateWAFLabelSources(); err != nil {
		return err
	}
	if err := c.validateWAFLabelSpike(); err != nil {
		return fmt.Errorf("config: checks: %w", err)
	}
	if err := c.validateWAFRuleShift(c.Checks.WAFRuleShift); err != nil {
		return fmt.Errorf("config: checks: %w", err)
	}
	if err := c.validateWAFRuleExpect(c.Checks.WAFRuleExpect); err != nil {
		return fmt.Errorf("config: checks: %w", err)
	}
	if err := c.validateWAFCollateral(c.Checks.WAFCollateral); err != nil {
		return fmt.Errorf("config: checks: %w", err)
	}
	if err := c.validateSignupWAF(); err != nil {
		return fmt.Errorf("config: checks: %w", err)
	}
	if err := c.validateLoginWAFRisk(); err != nil {
		return fmt.Errorf("config: checks: %w", err)
	}
	if err := c.validateLoginSignupStop(); err != nil {
		return fmt.Errorf("config: checks: %w", err)
	}
	if err := c.resolveSignupSurge(); err != nil {
		return fmt.Errorf("config: checks: %w", err)
	}
	if err := c.validateUserWatch(); err != nil {
		return fmt.Errorf("config: checks: %w", err)
	}
	if err := c.validateQueryIDs(); err != nil {
		return fmt.Errorf("config: checks: %w", err)
	}
	if err := c.validateWriteRepeat(); err != nil {
		return fmt.Errorf("config: checks: %w", err)
	}
	if err := c.validateLongActivity(); err != nil {
		return fmt.Errorf("config: checks: %w", err)
	}
	if err := c.validateNewAccount(); err != nil {
		return fmt.Errorf("config: checks: %w", err)
	}
	if err := c.validatePageHarvest(); err != nil {
		return fmt.Errorf("config: checks: %w", err)
	}
	if err := c.validateActionSurge(); err != nil {
		return fmt.Errorf("config: checks: %w", err)
	}
	if err := c.validateBenignWrites(); err != nil {
		return fmt.Errorf("config: checks: %w", err)
	}
	if err := c.validatePaymentProbe(); err != nil {
		return fmt.Errorf("config: checks: %w", err)
	}
	if err := c.validateLoginFollowup(); err != nil {
		if strings.HasPrefix(err.Error(), "config: ") {
			return err
		}
		return fmt.Errorf("config: checks: %w", err)
	}
	if err := c.validateSignupSources(); err != nil {
		return fmt.Errorf("config: checks: %w", err)
	}
	if err := c.validateDeniedSources(); err != nil {
		return fmt.Errorf("config: checks: %w", err)
	}
	if err := c.validateErrorSources(); err != nil {
		return fmt.Errorf("config: checks: %w", err)
	}
	if err := c.validateEndpointSources(); err != nil {
		return fmt.Errorf("config: checks: endpoint_abuse: %w", err)
	}
	if err := c.validateHourlyEndpoints(); err != nil {
		return fmt.Errorf("config: checks: endpoint_abuse: %w", err)
	}
	if err := c.validateLogHygiene(); err != nil {
		return fmt.Errorf("config: checks: log_hygiene: %w", err)
	}
	if len(c.Profiles) == 0 {
		return fmt.Errorf("config: at least one profile is required (profiles:)")
	}
	for name, p := range c.Profiles {
		if !safeName(name) {
			return fmt.Errorf("config: profile %q must not contain a path separator or be . or .. (it becomes a file name of the store)", name)
		}
		if len(p.Checks) == 0 {
			return fmt.Errorf("config: profile %s: checks is required", name)
		}
		if err := c.validateRecords(p.Records); err != nil {
			return fmt.Errorf("config: profile %s: %w", name, err)
		}
	}
	return nil
}

// MinSeverities はプロファイルの min_severity に書ける値 (ADR 0082)。info は書けない (下限より下が info だけになり、意味が無い)。
var MinSeverities = []string{"critical", "high", "medium", "low"}

// ProfileRecords はプロファイルの records に書ける種類 (ADR 0075)。
// 決定: 今は http_user だけ。ほかの種類は、チェック無しで引く理由が出てから足す
// (log_hygiene を daily で引くと weekly のスナップショットを置き換え、http_access を hourly で引くと費用が増える)。
var ProfileRecords = []string{YieldsHTTPUser}

// validateRecords は profiles.<name>.records を確かめる。書いた種類を出すソースが無ければ拒否する (書いても何も起きない設定を黙って受け取らない)。
func (c *Config) validateRecords(records []string) error {
	seen := map[string]bool{}
	for _, r := range records {
		if !contains(ProfileRecords, r) {
			return fmt.Errorf("records: %q: want %s", r, strings.Join(ProfileRecords, ", "))
		}
		if seen[r] {
			return fmt.Errorf("records: duplicate %q", r)
		}
		seen[r] = true
		if !c.yieldsRecord(r) {
			return fmt.Errorf("records: %s: no source yields %s (a request_lines source with request.user_id)", r, r)
		}
	}
	return nil
}

// yieldsRecord は kind を出すソースがあるか (今は http_user だけを見る)。
func (c *Config) yieldsRecord(kind string) bool {
	for _, s := range c.Sources {
		if kind == YieldsHTTPUser && s.Kind == KindCloudWatchLogs && s.UserIDFrom() != UserIDFromNone {
			return true
		}
	}
	return false
}

// safeName は source の id や profile 名をファイルのパスと S3 のキーに使えるか (ストアの外を指さないか)。ADR 0037
func safeName(s string) bool {
	return s != "." && s != ".." && !strings.ContainsAny(s, "/\\\x00")
}

// validateUnusedRegions は cloudtrail-unused-regions のソースに cloudtrail-lookup のソースがあるかを確かめる。
func (c *Config) validateUnusedRegions() error {
	for _, s := range c.Sources {
		if s.Kind == KindCloudTrailUnusedRegions && len(c.ActiveRegions()) == 0 {
			return fmt.Errorf("config: source %s: %s は cloudtrail-lookup (か cloudtrail-s3) の regions を「ふだん使うリージョン」として使う (それ以外の有効なリージョンを引く)。cloudtrail-lookup か cloudtrail-s3 のソースを足す", s.ID, s.Kind)
		}
	}
	return nil
}

// UnusedRegionSources は cloudtrail-unused-regions のソースの ID (設定順)。そのイベントは unused_region_activity だけが見る (ADR 0032)。
func (c *Config) UnusedRegionSources() []string {
	var out []string
	for _, s := range c.Sources {
		if s.Kind == KindCloudTrailUnusedRegions {
			out = append(out, s.ID)
		}
	}
	return out
}

// PathIDSources は path_ids を書いたソースの ID (利用者ごとのチェックが型を読めるソース。ADR 0071)。
func (c *Config) PathIDSources() []string {
	var out []string
	for _, s := range c.Sources {
		if s.PathRules() != nil {
			out = append(out, s.ID)
		}
	}
	return out
}

// HasSourceKind は kind のソースがあるか。
func (c *Config) HasSourceKind(kind string) bool {
	for _, s := range c.Sources {
		if s.Kind == kind {
			return true
		}
	}
	return false
}

// ActiveRegions はふだん使うリージョン (cloudtrail-lookup・cloudtrail-s3 のソースの regions の和。重複除去、設定順)。
// cloudtrail-unused-regions はアカウントで有効なリージョンからこれを除いたリージョンを引く (ADR 0032)。
func (c *Config) ActiveRegions() []string {
	var out []string
	for _, s := range c.Sources {
		if s.Kind == KindCloudTrailLookup || s.Kind == KindCloudTrailS3 {
			out = append(out, s.Regions...)
		}
	}
	return dedup(out)
}

// validateEndpointSources は endpoint_abuse の endpoints[].sources が http_access を出す cloudwatch-logs のソースかを確かめる。
func (c *Config) validateEndpointSources() error {
	byID := map[string]Source{}
	for _, s := range c.Sources {
		byID[s.ID] = s
	}
	for _, ep := range c.Checks.EndpointAbuse.Endpoints {
		for _, id := range ep.Sources {
			s, ok := byID[id]
			if ok && s.Kind == KindCloudWatchLogs && s.Yields == YieldsWAFAction {
				return fmt.Errorf("endpoints: %s: source %q is a wafv2 source, which endpoint_abuse does not support yet (planned; use an http_access source)", ep.Name, id)
			}
			if !ok || s.Kind != KindCloudWatchLogs || s.Yields != YieldsHTTPAccess {
				return fmt.Errorf("endpoints: %s: source %q must be a cloudwatch-logs source that yields http_access", ep.Name, id)
			}
		}
	}
	return nil
}

func parseStore(u string) (Store, error) {
	if u == "" {
		return Store{}, fmt.Errorf("config: store is required (e.g. dir:///var/lib/arata/<name> or s3://<bucket>/<prefix>)")
	}
	if rest, ok := strings.CutPrefix(u, "s3://"); ok {
		return parseS3Store(u, rest)
	}
	const prefix = "dir://"
	if !strings.HasPrefix(u, prefix) {
		return Store{}, fmt.Errorf("config: store %q: only dir:// and s3:// are supported", u)
	}
	dir := strings.TrimPrefix(u, prefix)
	if dir == "" {
		return Store{}, fmt.Errorf("config: store %q: path is empty", u)
	}
	return Store{Scheme: "dir", Dir: dir}, nil
}

func parseS3Store(u, rest string) (Store, error) {
	bucket, prefix, _ := strings.Cut(rest, "/")
	if bucket == "" {
		return Store{}, fmt.Errorf("config: store %q: bucket is empty (want s3://<bucket>/<prefix>)", u)
	}
	// 決定 (ADR 0041。ファズで見つけた): 空の区間は末尾の / を外す前に見る。外した後に見ると s3://b/p// が通り、接頭辞が "p/" になる
	if strings.Contains(prefix, "//") || strings.HasPrefix(prefix, "/") {
		return Store{}, fmt.Errorf("config: store %q: prefix has an empty path segment", u)
	}
	prefix = strings.TrimSuffix(prefix, "/")
	return Store{Scheme: "s3", Bucket: bucket, Prefix: prefix}, nil
}

// ExpandChecks は `default-<cadence>` を展開した有効チェック名の一覧を返す (重複除去、ソート)。
// defaults は cadence 名 → その周期の全チェック名。
func (p Profile) ExpandChecks(defaults map[string][]string) []string {
	set := map[string]bool{}
	for _, name := range p.Checks {
		if cad, ok := strings.CutPrefix(name, "default-"); ok {
			for _, n := range defaults[cad] {
				set[n] = true
			}
			continue
		}
		set[name] = true
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func dedup(l []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(l))
	for _, s := range l {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// MaxDurationDays は `d` (日) で書ける上限 (time.Duration に収まる日数。約 292 年)。
// 決定 (ADR 0041。ファズで見つけた): 超える値は桁あふれで別の長さになる (213504d が 25 分になる) ので、エラーにする。
const MaxDurationDays = int(math.MaxInt64 / (24 * time.Hour))

// ParseDuration は time.ParseDuration に `d` (日) を加えた形式を解釈する。負値は拒否する。
func ParseDuration(s string) (time.Duration, error) {
	if s == "" {
		return 0, fmt.Errorf("empty duration")
	}
	var d time.Duration
	if strings.HasSuffix(s, "d") {
		n, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil || n > MaxDurationDays || n < -MaxDurationDays {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		d = time.Duration(n) * 24 * time.Hour
	} else {
		var err error
		d, err = time.ParseDuration(s)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
	}
	if d <= 0 {
		return 0, fmt.Errorf("duration must be positive: %q", s)
	}
	return d, nil
}

// AuditLogGroups は arata が監査に使うロググループ (cloudwatch-logs のソースの log_group。重複除去、設定順)。
// defense_evasion がこれらのロググループへの削除・保持期間の短縮を critical にする (ADR 0026)。
func (c *Config) AuditLogGroups() []string {
	var out []string
	for _, s := range c.Sources {
		if s.Kind == KindCloudWatchLogs && s.LogGroup != "" {
			out = append(out, s.LogGroup)
		}
	}
	return dedup(out)
}
