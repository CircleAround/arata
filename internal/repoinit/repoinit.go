// Package repoinit は、監査を回すリポジトリ (GitHub Actions で arata と aratam を定時に動かすリポジトリ) の一式を作り (`arata repo init`。ADR 0059)、
// 今ある一式と GitHub の設定を、読むだけで確かめる (`arata repo check`。ADR 0060)。
//
// 一式は、バイナリに埋め込んだ雛形 (templates/) に、形を確かめた引数を決まった印の置換で差し込んで作る。
// 条件や繰り返しを持つテンプレートの言語は使わない (GitHub の式 ${{ }} と区切りがぶつかる)。
// 生成物は引数だけで決まり、時刻・ホスト名・環境変数を読まない (同じ版と同じ引数なら同じバイト列)。
// 例外は既知リストの approved_at だけで、config init と同じく書き出した日になる。
package repoinit

import (
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/aratamscaffold"
	"github.com/CircleAround/arata/internal/checks"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/scaffold"
	"github.com/CircleAround/arata/schemas"
)

//go:embed templates
var templates embed.FS

const (
	// ProviderVersion は Terraform の GitHub の provider (integrations/github) の版。完全な版で固定する。
	// 上げるときは、公開から 7 日以上たった版にし (CI の tools/tfprovidergate が確かめる)、templates/github/terraform.lock.hcl を
	// 4 つの環境 (linux / darwin の amd64・arm64) のハッシュで作り直す (docs/supply-chain.md)。
	ProviderVersion = "6.13.0"

	// Environment は GitHub の environment の名前。ワークフロー・Terraform・runner.yaml の GitHubEnvironment で同じ文字列にする (ADR 0057)。
	Environment = "audit"

	// AuditProfile はワークフローが書く AWS のプロファイルの名前 (監査対象の読み取り専用ロール)。arata.yaml の aws.profile と同じ。
	AuditProfile = "arata-audit"

	maxAccounts = 100
)

// SecretNames は、この一式のワークフローが使う秘密の名前 (ADR 0060)。どの引数でも同じ 3 つ。
// ワークフローの secrets.* と同じであることをテストで固定する。arata repo check --github は、この名前が environment にあることを確かめる。
var SecretNames = []string{
	"ARATAM_SLACK_BOT_TOKEN",
	"ARATA_AUDIT_ROLE_ARNS",
	"ARATA_RUNNER_ROLE_ARN",
}

// FormerSecretNames は、これまでの一式 (手で写す見本、ADR 0059 の秘密の箱) が使っていて、この一式が使わない秘密の名前。
// リポジトリの (environment でない) 秘密に残っていれば、arata repo check --github は ng にする (SecretNames と同じ扱い)。
var FormerSecretNames = []string{
	"ARATAM_SLACK_URGENT_WEBHOOK",
	"ARATAM_SLACK_WEBHOOK",
	"ARATA_ALERT_WEBHOOK",
}

// 引数の「分けない」「知らせない」を表す語 (ADR 0060)。書かないことでは表さない (決めていないことと区別できない)。
const (
	SameChannel = "same" // --urgent-channel: 緊急用を分けない (通常用に、メンション付きで送る)
	NoAlert     = "none" // --alert-channel: 定時の通知が送れなかったことを知らせない
)

// Params は一式を決める引数。既定値は持たない (ADR 0014 と同じく、暗黙の値を一式に埋めない)。
type Params struct {
	Owner        string   // GitHub の組織 (か利用者) の名前
	Repo         string   // リポジトリの名前
	Accounts     []string // 監査対象の名前 (ディレクトリ・matrix・ストアの prefix)
	AuditAccount string   // 監査する側のアカウント (12 桁の ID か none)
	StoreBucket  string   // ストアのバケットの名前
	Region       string   // AWS のリージョン
	Schedule     bool     // 監査のワークフローに定時を入れる
	// CollectEvery は、取得だけ (arata collect --incremental) を回す間隔 (CollectIntervals のどれか)。空なら取得のワークフローを書き出さない (ADR 0078)。
	// Schedule と一緒にだけ使える (導入の流れの arata init より前に、取得がストアへ書かないように)。
	CollectEvery string
	// Flash は、取得の回に hourly のプロファイルを判定し、high 以上 (arata.yaml の min_severity) を aratam で知らせる (ADR 0082)。
	// CollectEvery と一緒にだけ使える。false なら取得のワークフローは今のまま (1 バイトも変わらない)。
	Flash   bool
	Version string // arata の版 (vX.Y.Z)

	// AlertChannel は、定時の通知が送れなかったことを知らせるチャンネル ID か、NoAlert (知らせない)。ワークフローに入る (生成物)。
	AlertChannel string
	// Channels と UrgentChannels は、アカウントの名前 → チャンネル ID (UrgentChannels は SameChannel も)。
	// 新しく作る aws/<アカウント>/aratam.yaml に書く。書き出した後は aratam.yaml だけが持つ (README のコマンドに載せない。ADR 0060)。
	// aratam.yaml が既にあるアカウントの分は、無くてよい。
	Channels       map[string]string
	UrgentChannels map[string]string
}

// 引数の形。値は YAML・HCL・シェル・Markdown の中にそのまま入るので、引用符・空白・改行・$ ・{ などは、形の時点で入らない。
var (
	ownerRE   = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$`)
	repoRE    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	accountRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)
	bucketRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	regionRE  = regexp.MustCompile(`^[a-z]{2}(?:-[a-z]{1,16}){1,3}-[0-9]$`)
	// channelRE は Slack のチャンネル ID の形 (aratam の slack.channel と同じ。テストで固定する)
	channelRE = regexp.MustCompile(`^[CGD][A-Z0-9]{8,20}$`)
	versionRE = regexp.MustCompile(`^v(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})$`)
)

// yamlWords は、引用符なしの YAML で文字列にならない語。アカウントの名前は引用符なしで matrix と name に入るので拒む。
var yamlWords = map[string]bool{"true": true, "false": true, "null": true, "yes": true, "no": true, "on": true, "off": true, "y": true, "n": true, "nan": true, "inf": true}

// CollectIntervals は --collect-every が受け付ける間隔 (24 時間を割り切る時間) と、その時間の数 (ADR 0078)。
// 割り切らない間隔は、cron の */N が 0 時で切り直されるので、日の終わりで間隔がずれ、00:25 の取得を保証できない。
// 1 時間より短い間隔は 15 分だけ (CollectQuarter。ADR 0101 の 6 節)。15 分の部品 (parts: 15m) のソースの続きを読み、--flash なら fast を判定する。
// 1 時間の部品のソースや CloudTrail は、15 分ごとに読んでも新しい部品が無い回は静かに終わる。
var CollectIntervals = map[string]int{CollectQuarter: 0, "1h": 1, "2h": 2, "3h": 3, "4h": 4, "6h": 6, "8h": 8, "12h": 12}

// CollectQuarter は 15 分の取得 (ADR 0101 の 6 節)。cron の分は collectMinute (25) を含む 10・25・40・55 (毎時ちょうどを避ける)。
// 00:40 は daily と重なるが、同じ concurrency の group (queue: max) で順に動く (daily が 1 回分遅れるだけ)。
const CollectQuarter = "15m"

// collectMinute は取得の cron の分 (ADR 0078 の 2 節)。毎時ちょうどを避け、CloudTrail の ingest_delay の既定 (15 分) より後にする。
// */N は 0 時を含むので、どの間隔でも daily (00:40) の 15 分前に 1 回入る。
const collectMinute = 25

// CollectCron は、間隔から取得の cron を作る。間隔が CollectIntervals に無ければ空。
func CollectCron(every string) string {
	n, ok := CollectIntervals[every]
	switch {
	case !ok:
		return ""
	case every == CollectQuarter:
		return fmt.Sprintf("%d,%d,%d,%d * * * *", collectMinute-15, collectMinute, collectMinute+15, collectMinute+30)
	case n == 1:
		return fmt.Sprintf("%d * * * *", collectMinute)
	default:
		return fmt.Sprintf("%d */%d * * *", collectMinute, n)
	}
}

// Validate は引数の形を確かめる。通らなければ、一式は 1 つも作らない。
func (p Params) Validate() error {
	if err := p.ValidateBase(); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, a := range p.Accounts {
		seen[a] = true
	}
	// チャンネル ID はエラーに写さない (チャンネルの欄にトークンを貼った誤りのため。aratam と同じ)
	if p.AlertChannel != NoAlert && !channelRE.MatchString(p.AlertChannel) {
		return errors.New("--alert-channel is required: the Slack channel ID (such as C0123456789; not a channel name) that is told when a scheduled notification could not be sent, or none")
	}
	for _, m := range []struct {
		flag   string
		values map[string]string
		same   bool
	}{{"--channel", p.Channels, false}, {"--urgent-channel", p.UrgentChannels, true}} {
		for a, id := range m.values {
			if !seen[a] {
				return fmt.Errorf("%s: %q is not one of --accounts", m.flag, printableArg(a))
			}
			if !channelRE.MatchString(id) && (!m.same || id != SameChannel) {
				hint := ""
				if m.same {
					hint = ", or same"
				}
				return fmt.Errorf("%s %s=...: must be a Slack channel ID such as C0123456789 (not a channel name such as #general)%s", m.flag, a, hint)
			}
		}
	}
	return nil
}

// ValidateBase は、チャンネル ID のほかの引数の形を確かめる (対話でチャンネル ID を聞く前に、ほかの引数の誤りを先に出す)。
func (p Params) ValidateBase() error {
	if !ownerRE.MatchString(p.Owner) {
		return fmt.Errorf("--owner %q: must be a GitHub organization or user name (letters, digits and hyphens, at most 39 characters)", p.Owner)
	}
	if !repoRE.MatchString(p.Repo) || p.Repo == "." || p.Repo == ".." {
		return fmt.Errorf("--repo %q: must be a repository name (letters, digits, '.', '_' and '-')", p.Repo)
	}
	if len(p.Accounts) == 0 {
		return errors.New("--accounts is required: the names of the audited accounts, separated by commas (for example prod,staging)")
	}
	if len(p.Accounts) > maxAccounts {
		return fmt.Errorf("--accounts: at most %d accounts", maxAccounts)
	}
	seen := map[string]bool{}
	for _, a := range p.Accounts {
		if !accountRE.MatchString(a) || yamlWords[a] {
			return fmt.Errorf("--accounts %q: each name must start with a lowercase letter and use lowercase letters, digits and hyphens (at most 40 characters; not a YAML word such as true or null)", a)
		}
		if seen[a] {
			return fmt.Errorf("--accounts: %q appears twice", a)
		}
		seen[a] = true
	}
	if _, _, err := config.ParseAuditAccount(p.AuditAccount); err != nil {
		return fmt.Errorf("--audit-account %q: must be the 12-digit ID of the AWS account that runs the audit, or none", p.AuditAccount)
	}
	if !bucketRE.MatchString(p.StoreBucket) || strings.Contains(p.StoreBucket, "..") {
		return fmt.Errorf("--store-bucket %q: must be an S3 bucket name (not a URL)", p.StoreBucket)
	}
	if !regionRE.MatchString(p.Region) {
		return fmt.Errorf("--region %q: must be an AWS region name (for example ap-northeast-1)", p.Region)
	}
	if !versionRE.MatchString(p.Version) {
		return fmt.Errorf("arata version %q: must be a release version (vX.Y.Z)", p.Version)
	}
	if p.CollectEvery != "" {
		if _, ok := CollectIntervals[p.CollectEvery]; !ok {
			return fmt.Errorf("--collect-every %q: must be one of 15m, 1h, 2h, 3h, 4h, 6h, 8h, 12h (15m, or hours that divide a day)", printableArg(p.CollectEvery))
		}
		if !p.Schedule {
			return errors.New("--collect-every can be used only with --schedule (the collection is scheduled; enable it after the onboarding, with the schedule)")
		}
	}
	if p.Flash && p.CollectEvery == "" {
		return errors.New("--flash can be used only with --collect-every (the hourly judgement runs in the collection workflow. ADR 0082)")
	}
	return nil
}

// printableArg は、形を通らなかった引数をエラーに出すときに、長さを切り、制御文字を置き換える。
func printableArg(s string) string {
	if len(s) > 40 {
		s = s[:40]
	}
	return printable(s)
}

// ValidChannel は s がチャンネル ID の形か。
func ValidChannel(s string) bool { return channelRE.MatchString(s) }

// Kind はファイルの種類。
type Kind string

const (
	// Generated は生成物。手で直さない。--force で書き直し、--diff で比べる。
	Generated Kind = "generated"
	// Seed は利用者が育てるもの (aws/<アカウント>/)。無いときだけ作り、どの指定でも書き直さない。
	Seed Kind = "seed"
)

// File は一式の 1 つのファイル。Path はリポジトリの根からの相対パス (区切りは /)。
type File struct {
	Path string
	Body []byte
	Mode fs.FileMode
	Kind Kind
	// Missing は、このファイルを新しく作るのに足りない引数 (Seed の aratam.yaml のチャンネル ID)。
	// 空でなければ、Apply はこのファイルを作らずにエラーにする (既にあるなら、書き直さないので要らない)。
	Missing []string
}

// generatedFile は生成物の 1 つ (雛形のパス → 書き出すパス)。
type generatedFile struct {
	template, path string
	mode           fs.FileMode
}

// collectWorkflow は、--collect-every を付けたときだけ書き出す取得のワークフロー (ADR 0078)。
var collectWorkflow = generatedFile{"workflows/arata-collect.yml", ".github/workflows/arata-collect.yml", 0o644}

// IPRangesFile は、arata-ipranges.yml が書くクラウドの事業者の範囲の一覧 (リポジトリの直下。ADR 0095)。
const IPRangesFile = "ip-ranges.tsv"

// IPOrgsFile は、arata-iporgs.yml が書く IP の組織と国の表 (リポジトリの直下。ADR 0129)。
const IPOrgsFile = "ip-orgs.tsv"

// 生成物の一覧 (いつも書き出すもの)。
var generated = []generatedFile{
	{"workflows/arata-audit.yml", ".github/workflows/arata-audit.yml", 0o644},
	{"workflows/arata-triage.yml", ".github/workflows/arata-triage.yml", 0o644},
	{"workflows/arata-notify-test.yml", ".github/workflows/arata-notify-test.yml", 0o644},
	{"workflows/arata-ipranges.yml", ".github/workflows/arata-ipranges.yml", 0o644},
	{"workflows/arata-iporgs.yml", ".github/workflows/arata-iporgs.yml", 0o644},
	{"workflows/arata-check.yml", ".github/workflows/arata-check.yml", 0o644},
	{"github/main.tf", "github/main.tf", 0o644},
	{"github/terraform.lock.hcl", "github/.terraform.lock.hcl", 0o644},
	{"README.md", "README.md", 0o644},
	{"gitignore", ".gitignore", 0o644},
}

// managedDirs は、一式に無いファイルを --diff が「この版の一式に無い」(extra) として出すディレクトリと、その対象の名前。
//   - .github/workflows と .github/scripts: 名前が arata- で始まるファイル (古い版の一式の残り。この版は .github/scripts を書き出さない)
//   - github と github/secrets: .tf のファイル (Terraform は同じ root の .tf を全部当てるので、手で作った宣言が残っていると、
//     書き出した宣言と二重になる・緩い設定が当たる。github/secrets は、これまでの版の「秘密の箱」で、この版は書き出さない。ADR 0060)
var managedDirs = []struct {
	dir   string
	match func(name string) bool
}{
	{".github/workflows", func(n string) bool { return strings.HasPrefix(n, "arata-") }},
	{".github/scripts", func(n string) bool { return strings.HasPrefix(n, "arata-") }},
	{"github", func(n string) bool { return strings.HasSuffix(n, ".tf") }},
	{"github/secrets", func(n string) bool { return strings.HasSuffix(n, ".tf") }},
}

// args は、一式 (生成物) を決める引数を、コマンドの引数の形で返す。チャンネル ID のうち aratam.yaml に入るもの (--channel・--urgent-channel) は入れない
// (書き出した後は aratam.yaml だけが持つ。ADR 0060)。
func (p Params) args() string {
	s := fmt.Sprintf("--owner %s --repo %s --accounts %s --audit-account %s --store-bucket %s --region %s --alert-channel %s",
		p.Owner, p.Repo, strings.Join(p.Accounts, ","), p.AuditAccount, p.StoreBucket, p.Region, p.AlertChannel)
	if p.Schedule {
		s += " --schedule"
	}
	if p.CollectEvery != "" {
		s += " --collect-every " + p.CollectEvery
	}
	if p.Flash {
		s += " --flash"
	}
	return s + " --out ."
}

// Command は、この一式を書き出すコマンド (README に載せる。--out は . にする)。
func (p Params) Command() string { return "arata repo init " + p.args() }

// CheckCommand は、この一式を確かめるコマンド (README と、PR の検査のワークフローに載せる)。
func (p Params) CheckCommand() string { return "arata repo check " + p.args() }

// Files は一式を返す (パスの順)。引数の形が通らなければ、何も返さない。
// today は既知リストの approved_at にだけ使う (UTC の日付)。
func Files(p Params, reg *checks.Registry, today time.Time) ([]File, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	schedule := "workflows/schedule-off.txt"
	if p.Schedule {
		schedule = "workflows/schedule-on.txt"
	}
	sched, err := templates.ReadFile("templates/" + schedule)
	if err != nil {
		return nil, err
	}
	// 知らせ (定時の通知が送れなかったことを、bot で知らせる) の有無で、断片を選ぶ。断片の中の印は、先に埋める
	alert := p.AlertChannel != NoAlert
	fragment := func(name string) (string, error) {
		if !alert {
			return "", nil
		}
		b, err := templates.ReadFile("templates/workflows/" + name)
		if err != nil {
			return "", err
		}
		send, err := templates.ReadFile("templates/workflows/alert-send.txt")
		if err != nil {
			return "", err
		}
		return strings.NewReplacer("@@ALERT_SEND@@", string(send), "@@ALERT_CHANNEL@@", p.AlertChannel).Replace(string(b)), nil
	}
	alertStep, err := fragment("alert-on.txt")
	if err != nil {
		return nil, err
	}
	notifyTestAlert, err := fragment("notify-test-alert-on.txt")
	if err != nil {
		return nil, err
	}
	routes, routesCase, routesText, routeAlertText, routeAlertReadme, alertText := "normal, urgent", "normal | urgent", "normal / urgent", "", "", "この一式は、知らせを使わない設定です"
	if alert {
		routes, routesCase, routesText = "normal, urgent, alert", "normal | urgent | alert", "normal / urgent / alert"
		routeAlertText = " / alert = 知らせのチャンネルに 1 通 (定時の通知が送れなかったときの知らせの確認。アカウントによらない)"
		routeAlertReadme = "・知らせ (`alert`) "
		alertText = "`" + p.AlertChannel + "`。定時の通知が送れなかったときに、ここへ知らせます"
	}
	collectReadme := "この一式は、取得だけのワークフローを入れていません (判定と同じ daily の中で集めます)"
	if p.CollectEvery != "" {
		collectReadme = "この一式は、取得だけを `" + p.CollectEvery + "` ごとに回しています (`.github/workflows/arata-collect.yml`。cron `" + CollectCron(p.CollectEvery) + "`)"
	}
	// --flash (ADR 0082): 取得のワークフローに、hourly の判定と通知を足す。付けなければ、どの印も今の文のまま (出力は 1 バイトも変わらない)
	collectTitle := "# 取得だけ (arata collect --incremental) を短い間隔で回す (アカウントごとに 1 つのジョブ。matrix)。判定・報告・通知はしない (ADR 0078)。"
	collectSlack := "# Slack には何も送らない。取得が失敗しても集めるはずだったものは失われず、daily がソースの位置から続きを自分で集める (説明書「取得だけを短い間隔で回す」)。"
	slackNote := "取得は Slack に送らないので、Slack のトークンは渡さない。"
	flashSteps, collectIf, collectTimeout, flashAlert, flashReadme := "", "", "50", "", ""
	if p.Flash {
		// 判定するプロファイルは取得の間隔で決める (15 分は fast。ADR 0101 の 3 節。ほかは hourly。ADR 0082)
		prof := FlashProfile(p.CollectEvery)
		every, each := "1 時間", "毎時"
		if prof == "fast" {
			every, each = "15 分", "15 分ごと"
		}
		flashFill := strings.NewReplacer("@@FLASH_PROFILE@@", prof, "@@FLASH_EVERY@@", every, "@@FLASH_EACH@@", each)
		collectReadme += "。取得の前に `" + prof + "` のプロファイルを判定し、重大度の下限 (`min_severity`) 以上だけを知らせます (`--flash`)"
		collectTitle = "# 取得 (arata collect --incremental) を短い間隔で回し、その前に " + prof + " のプロファイルを判定して、high 以上だけを知らせる (アカウントごとに 1 つのジョブ。matrix。ADR 0078・0082)。"
		collectSlack = "# Slack に送るのは、" + prof + " の判定で重大度の下限 (min_severity) 以上の指摘があったときと、それが届かなかったときだけ。判定・取得の失敗では送らない (説明書「取得の回に high 以上を知らせる」)。"
		slackNote = "Slack のトークンは、通知と知らせの step にだけ渡す。未登録なら aratam が CONFIG_INVALID で止まる。"
		b, err := templates.ReadFile("templates/workflows/flash-steps.txt")
		if err != nil {
			return nil, err
		}
		flashSteps = flashFill.Replace(string(b))
		collectIf = "        # 判定・通知が失敗しても、取得は止めない (それぞれ自分の分を確定する。ADR 0082 の 6 節)\n        if: always() && steps.aws-config.outcome == 'success'\n"
		collectTimeout = "35"
		flashReadme = "- `--flash` も足すと、取得の前に `" + prof + "` のプロファイルを判定し、`aws/<アカウント>/arata.yaml` の `profiles." + prof + "` の `min_severity` (雛形では `high`) 以上だけを、\n  次の朝を待たずに通知します (ルートの利用・知らない主体の ECS Exec・allowlist に無い呼び出し元の AssumeRole など)。下限より下 (既知の主体の ECS Exec、\n  知らない主体の失敗した ECS Exec など) は、その回では記録せず、これまでどおり daily が新規として知らせます。新規が無い回は何も送りません。\n  `min_severity` が無い `arata.yaml` は、PR の検査 (`arata repo check --flash`) が止めて、足す行を出します\n"
		if flashAlert, err = fragment("flash-alert-on.txt"); err != nil {
			return nil, err
		}
		flashAlert = flashFill.Replace(flashAlert)
		if prof == "fast" {
			flashReadme += "- 15 分の取得 (`--collect-every 15m`。ADR 0101) では、判定するのは `fast` のプロファイルです。15 分ごとに新しくなるのは、ソースに `parts: 15m` を書いた\n  cloudwatch-logs のソースのアプリのチェックと、CloudTrail の続きです。00:40 の回は daily と重なり、同じ group で順に動きます\n"
		}
	}
	quoted := make([]string, len(p.Accounts))
	for i, a := range p.Accounts {
		quoted[i] = "`" + a + "`"
	}
	fill := strings.NewReplacer(
		"@@SCHEDULE@@", string(sched),
		"@@ARATA_VERSION@@", p.Version,
		"@@AWS_REGION@@", p.Region,
		"@@ACCOUNTS@@", strings.Join(p.Accounts, ", "),
		"@@ACCOUNTS_TEXT@@", strings.Join(quoted, "、"),
		"@@STORE_BUCKET@@", p.StoreBucket,
		"@@OWNER@@", p.Owner,
		"@@REPO@@", p.Repo,
		"@@PROVIDER_VERSION@@", ProviderVersion,
		"@@COMMAND@@", p.Command(),
		"@@CHECK_COMMAND@@", p.CheckCommand(),
		"@@ALERT_STEP@@", alertStep,
		"@@NOTIFY_TEST_ALERT@@", notifyTestAlert,
		"@@ROUTES@@", routes,
		"@@ROUTES_CASE@@", routesCase,
		"@@ROUTES_TEXT@@", routesText,
		"@@ROUTE_ALERT_TEXT@@", routeAlertText,
		"@@ROUTE_ALERT_README@@", routeAlertReadme,
		"@@ALERT_TEXT@@", alertText,
		"@@COLLECT_CRON@@", CollectCron(p.CollectEvery),
		"@@COLLECT_EVERY@@", p.CollectEvery,
		"@@COLLECT_README@@", collectReadme,
		"@@COLLECT_TITLE@@", collectTitle,
		"@@COLLECT_SLACK@@", collectSlack,
		"@@SECRETS_NOTE@@", slackNote,
		"@@FLASH_STEPS@@", flashSteps,
		"@@COLLECT_IF@@", collectIf,
		"@@COLLECT_TIMEOUT@@", collectTimeout,
		"@@FLASH_ALERT@@", flashAlert,
		"@@FLASH_README@@", flashReadme,
	)
	gen := generated
	if p.CollectEvery != "" {
		gen = append(append([]generatedFile(nil), generated...), collectWorkflow)
	}
	var files []File
	for _, g := range gen {
		b, err := templates.ReadFile("templates/" + g.template)
		if err != nil {
			return nil, err
		}
		body := fill.Replace(string(b))
		if strings.Contains(body, "@@") {
			return nil, fmt.Errorf("repoinit: template %s has an unknown marker", g.template)
		}
		files = append(files, File{Path: g.path, Body: []byte(body), Mode: g.mode, Kind: Generated})
	}
	// 決定 (ADR 0129 の 7 節): .gitattributes は利用者が自分の行を足すことのあるファイルなので、無いときだけ作る (Seed)。既にあれば触らず、足す行を README で示す
	attrs, err := templates.ReadFile("templates/gitattributes")
	if err != nil {
		return nil, err
	}
	files = append(files, File{Path: ".gitattributes", Body: attrs, Mode: 0o644, Kind: Seed})
	id, none, err := config.ParseAuditAccount(p.AuditAccount)
	if err != nil {
		return nil, err
	}
	for _, a := range p.Accounts {
		dir := "aws/" + a + "/"
		files = append(files,
			File{Path: dir + "arata.yaml", Mode: 0o644, Kind: Seed, Body: scaffold.GenerateWith(reg, scaffold.Options{
				AuditAccount: p.AuditAccount, Name: a, Store: "s3://" + p.StoreBucket + "/" + a, Region: p.Region, Profile: AuditProfile, Version: p.Version,
				IPRangesPath: "../../" + IPRangesFile,
				IPRangesNote: "arata-ipranges.yml が月に 1 度このリポジトリの直下の " + IPRangesFile + " を取り直し、Issue で知らせる。最初の PR をマージした後に、次の行のコメントを外す (手順: arata help ai ip_ranges)。",
				IPOrgsPath:   "../../" + IPOrgsFile,
				IPOrgsNote:   "arata-iporgs.yml が月に 1 度このリポジトリの直下の " + IPOrgsFile + " を取り直し、Issue で知らせる。最初の PR をマージした後に、次の行のコメントを外す (手順: arata help ai ip_orgs)。",
			})},
			aratamSeed(p, a),
		)
		if !none {
			// 監査する側のアカウントを既知リストに書く (config init と同じ。ADR 0045)。none なら書かない
			al, _, err := scaffold.AuditAllowlist(nil, id, "", today, p.Version)
			if err != nil {
				return nil, err
			}
			files = append(files, File{Path: dir + "allowlist.yaml", Mode: 0o644, Kind: Seed, Body: al})
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return files, nil
}

// aratamSeed は、アカウントの aratam.yaml (bot トークンの方式。ADR 0060・0061)。チャンネル ID が足りなければ、Missing に足りない引数を入れる。
func aratamSeed(p Params, account string) File {
	f := File{Path: "aws/" + account + "/aratam.yaml", Mode: 0o644, Kind: Seed}
	channel, urgent := p.Channels[account], p.UrgentChannels[account]
	if channel == "" {
		f.Missing = append(f.Missing, "--channel "+account+"=<channel ID>")
	}
	if urgent == "" {
		f.Missing = append(f.Missing, "--urgent-channel "+account+"=<channel ID>|"+SameChannel)
	}
	if urgent == SameChannel {
		urgent = ""
	}
	f.Body = append([]byte(schemas.EditorLine(p.Version, "aratam-config")), aratamscaffold.Bot(account, channel, urgent)...)
	return f
}

// ParseAssignments は、引数の「<アカウント>=<値>」のカンマ区切り (--channel・--urgent-channel) を読む。空なら nil。
// 形 (アカウントが --accounts にあるか、値がチャンネル ID か) は Validate が確かめる。ここでは、組の形と重複だけを見る。
// エラーに値は写さない (チャンネルの欄にトークンを貼った誤りのため)。
func ParseAssignments(flag, s string) (map[string]string, error) {
	if s == "" {
		return nil, nil
	}
	return ParseAssignmentList(flag, strings.Split(s, ","))
}

// ParseAssignmentList は、「<アカウント>=<値>」の項目の並びを読む。引数を繰り返して渡したとき (--channel a=… --channel b=…) は、
// 全部の項目をつなげたものを渡す。空の項目・組の形でない項目・同じアカウントの 2 度目は、片方を選ばずにエラーにする (黙って捨てない)。
func ParseAssignmentList(flag string, parts []string) (map[string]string, error) {
	if len(parts) == 0 {
		return nil, nil
	}
	if len(parts) > maxAccounts {
		return nil, fmt.Errorf("%s: at most %d accounts", flag, maxAccounts)
	}
	out := make(map[string]string, len(parts))
	for _, part := range parts {
		account, value, ok := strings.Cut(part, "=")
		if !ok || account == "" || value == "" || strings.Contains(value, "=") {
			return nil, fmt.Errorf("%s: each item must be <account>=<value>, separated by commas (for example prod=C0123456789)", flag)
		}
		if !accountRE.MatchString(account) {
			return nil, fmt.Errorf("%s: %q is not an account name", flag, printableArg(account))
		}
		if _, dup := out[account]; dup {
			return nil, fmt.Errorf("%s: %q appears twice", flag, account)
		}
		out[account] = value
	}
	return out, nil
}
