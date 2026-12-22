package notify

import (
	"bytes"
	"errors"
	"fmt"
	"github.com/CircleAround/arata/internal/yamlkeys"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/CircleAround/arata/internal/aratamscaffold"
	"github.com/CircleAround/arata/internal/codes"
)

// Config は aratam.yaml (aratam 設計書 4 章)。arata と同じく暗黙の既定を持たず、`aratam config init` の雛形で全項目を明示する。
type Config struct {
	Name           string `yaml:"name" desc:"通知に出す監査対象の名前 (report.json の name と違えば警告)" jsonschema:"required"`
	MaxAge         string `yaml:"max_age" desc:"report.json がこれより古ければ「実行されていない」と緊急用に通知する" pattern:"@duration" template:"26h" jsonschema:"required"`
	UrgentSeverity string `yaml:"urgent_severity" desc:"この重大度以上 (critical | high | medium | low) の新規・変化・再発は緊急用に送る" template:"high" jsonschema:"required,enum=@severity"`
	OnQuiet        string `yaml:"on_quiet" desc:"新規・変化・再発が無く、取れなかったソースも無いとき。short = 1 行だけ送る | silent = 送らない" template:"short" jsonschema:"required,enum=@onQuiet"`
	// Timezone は通知に出す時刻のタイムゾーン (IANA 名。例 Asia/Tokyo)。空なら UTC (aratam 設計書 4-3 章)。
	Timezone string      `yaml:"timezone" desc:"通知に出す時刻のタイムゾーン (IANA 名。例 Asia/Tokyo)。表示だけを変える。日付だけの値 (日次集計の日、期間レポートの期間) は UTC の日のまま" default:"UTC" pattern:"@timezone"`
	LLM      LLMConfig   `yaml:"llm" desc:"要約に使う LLM" jsonschema:"required"`
	Slack    SlackConfig `yaml:"slack" desc:"通知先の Slack。送り方は bot トークンか、非推奨の Incoming Webhook のどちらか 1 つ" jsonschema:"required"`

	path string // 読んだ設定ファイルのパス (context_file の相対パスの基準)
	// Ignored は、書いてあるが読み込みが使わない行 (キーが null の行。ADR 0139)。
	Ignored []yamlkeys.Ignored `yaml:"-"`
}

// LLMConfig は要約に使う LLM。
type LLMConfig struct {
	Provider string `yaml:"provider" desc:"bedrock | claude-cli | none (後続で openai-api)。none は LLM を呼ばず report.md を整形して送る" template:"none" jsonschema:"required,enum=@provider"`
	Model    string `yaml:"model" desc:"bedrock: 推論プロファイル ID (必須)。claude-cli: 空なら claude の既定のモデル" unset:"bedrock では誤り (必須)。claude-cli では claude の既定のモデル"`
	Region   string `yaml:"region" desc:"bedrock: リージョン (必須。例 us-east-1)" unset:"bedrock では誤り (必須)"`
	Profile  string `yaml:"profile" desc:"bedrock: AWS の名前付きプロファイル。空なら標準の認証チェーン" unset:"標準の認証チェーンを使う"`
	Timeout  string `yaml:"timeout" desc:"LLM 呼び出し 1 回の時間切れ。失敗時の再試行は 1 回まで" unset:"provider が none のほかは誤り (必須)" template:"120s"`
	// Command は claude-cli の実行ファイル (空なら PATH から claude を探す。cron の PATH が狭いときに絶対パスで書く)。
	Command string `yaml:"command" desc:"claude-cli: claude の実行ファイル。空なら PATH から探す (cron の PATH が狭いなら絶対パスで書く)" unset:"PATH の claude を使う"`
	// ContextFile は利用者が書いた「この監査対象の前提」(Markdown) のパス。LLM の system に足す (provider: none では使わない)。
	// 相対パスは設定ファイルのディレクトリ基準。空なら使わない (ADR 0024)。
	ContextFile string `yaml:"context_file" desc:"この監査対象の前提 (Markdown。決済画面はリクエストが多い、など) のパス。LLM に参考として渡す。空なら使わない。相対パスは設定ファイル基準。16 KiB まで" unset:"前提を渡さない"`
}

// SlackConfig は通知先。送り方は Incoming Webhook か bot トークン (chat.postMessage) のどちらか 1 つ (aratam 設計書 4-1 章)。
// Webhook の URL と bot トークンは秘密なので、設定ファイルには環境変数の名前だけを書く。チャンネル ID は秘密ではないので値を書く。
type SlackConfig struct {
	WebhookEnv       string `yaml:"webhook_env" desc:"通常用の Webhook URL を入れる環境変数の名前" unset:"bot の方式を使う (bot_token_env と channel を書く)" pattern:"@envName"`
	UrgentWebhookEnv string `yaml:"urgent_webhook_env" desc:"緊急用の Webhook URL を入れる環境変数の名前" unset:"緊急の通知も webhook_env に送り、冒頭に urgent_mention を付ける" pattern:"@envName"`
	// BotTokenEnv は bot トークン (xoxb-...) を入れる環境変数の名前。
	BotTokenEnv string `yaml:"bot_token_env" desc:"bot トークン (xoxb-...) を入れる環境変数の名前。トークンは設定ファイルに書かない" unset:"Webhook の方式を使う (webhook_env が要る)" template:"ARATAM_SLACK_BOT_TOKEN" pattern:"@envName"`
	// Channel / UrgentChannel は通常用・緊急用のチャンネル ID (名前ではない)。UrgentChannel が空なら Channel に送り、冒頭に UrgentMention を付ける。
	Channel       string `yaml:"channel" desc:"必須。通常用のチャンネル ID (例 C0123456789。名前ではなく ID)" unset:"bot の方式では誤り (必須)" pattern:"@channelID"`
	UrgentChannel string `yaml:"urgent_channel" desc:"緊急用のチャンネル ID。空にすると channel に送り、冒頭に urgent_mention を付ける" unset:"緊急の通知も channel に送り、冒頭に urgent_mention を付ける" pattern:"@channelID"`
	UrgentMention string `yaml:"urgent_mention" desc:"緊急用を通常用に送るときのメンション (空なら付けない)" unset:"メンションを付けない" template:"<!channel>"`
	// Format は通知の書式。blocks = Block Kit / text = mrkdwn の本文だけ (v0.3.0 までの書式)。ADR 0029
	Format string `yaml:"format" desc:"blocks = Block Kit (見出し・件数・まず対応・まとめて確認) | text = mrkdwn の本文だけ (v0.3.0 までの書式)" template:"blocks" jsonschema:"required,enum=@format"`
	// Details は詳細の送り方。inline = 1 通にまとめる / thread = 1 通目のスレッドへの返信に詳細を送る (bot の方式だけ)。空なら inline (ADR 0093)
	Details string `yaml:"details" desc:"thread = 1 通目にまず対応と確認推奨の概要、詳細は 1 通目のスレッドへの返信 (3 通まで。bot の方式だけ) | inline = 1 通にまとめる (書かなければ inline)" default:"inline" template:"thread" jsonschema:"enum=@details"`
}

// 詳細の送り方 (slack.details。ADR 0093)。
const (
	DetailsInline = "inline" // 1 通にまとめる (今までの形。書かなければこれ)
	DetailsThread = "thread" // 1 通目に一番伝えたいことと確認推奨の概要、スレッドへの返信に詳細
)

// DetailsMode は slack.details の値 (空なら inline)。
func (s SlackConfig) DetailsMode() string {
	if s.Details == "" {
		return DetailsInline
	}
	return s.Details
}

// Slack への送り方。
const (
	SlackWebhook = "webhook" // Incoming Webhook (webhook_env / urgent_webhook_env)
	SlackBot     = "bot"     // bot トークンとチャンネル ID (bot_token_env / channel / urgent_channel)
)

// Method は設定に書かれた送り方を返す。bot の項目が 1 つでもあれば bot、無ければ webhook
// (両方が書かれた設定は Validate がエラーにする)。
func (s SlackConfig) Method() string {
	if s.BotTokenEnv != "" || s.Channel != "" || s.UrgentChannel != "" {
		return SlackBot
	}
	return SlackWebhook
}

// プロバイダ名 (呼び方を表す。aratam 設計書 5 章)。
const (
	ProviderBedrock   = "bedrock"
	ProviderClaudeCLI = "claude-cli"
	ProviderOpenAIAPI = "openai-api"
	ProviderNone      = "none"
)

// 重大度の順位 (arata の checks と同じ)。aratam は checks を import しない (ストアや AWS SDK を持ち込まないため)。
var severityRank = map[string]int{"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// slackChannelID はチャンネル ID の形 (internal/slack の ValidChannelID と同じ。notify はネットワークの層を import しない)。
var slackChannelID = regexp.MustCompile(`^[CGD][A-Z0-9]{8,20}$`)

// LoadConfig は設定を読み、検証する。未知のキーは誤記とみなしてエラーにする。
func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	// 読み込みが使わない行 (キーが null の行。ADR 0139)。止めずに残し、config check と run が warn にする
	ig, err := yamlkeys.NullKeys(b)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	c.Ignored = ig
	c.path = path
	return &c, nil
}

// MaxContextBytes は context_file の上限 (16 KiB)。
const MaxContextBytes = 16 << 10

// context_file を使えないときの code (WARN)。
const (
	CodeContextUnreadable = codes.ContextUnreadable
	CodeContextTooLarge   = codes.ContextTooLarge
)

// ContextPath は context_file のパス (相対なら設定ファイルのディレクトリ基準)。空なら空。
func (c *Config) ContextPath() string {
	p := c.LLM.ContextFile
	if p == "" || filepath.IsAbs(p) || c.path == "" {
		return p
	}
	return filepath.Join(filepath.Dir(c.path), p)
}

// LoadContext は context_file を読む。空なら ("", "", nil)。
//
// 決定 (ADR 0024): 無い・読めない・UTF-8 でない・16 KiB を超えるときは設定エラーにせず、code を返す (呼び出し側が WARN を出して前提なしで続ける)。
// 超えたときは切り詰めずに使わない (途中で切った前提は誤解を招くため)。
func (c *Config) LoadContext() (string, string, error) {
	p := c.ContextPath()
	if p == "" {
		return "", "", nil
	}
	f, err := os.Open(p)
	if err != nil {
		return "", CodeContextUnreadable, fmt.Errorf("llm.context_file %s を読めません: %w", p, errors.Unwrap(err))
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxContextBytes+1))
	if err != nil {
		return "", CodeContextUnreadable, fmt.Errorf("llm.context_file %s を読めません: %w", p, err)
	}
	if len(b) > MaxContextBytes {
		return "", CodeContextTooLarge, fmt.Errorf("llm.context_file %s が上限 %d バイトを超えるため使いません", p, MaxContextBytes)
	}
	if !utf8.Valid(b) {
		return "", CodeContextUnreadable, fmt.Errorf("llm.context_file %s が UTF-8 のテキストではありません", p)
	}
	return string(b), "", nil
}

// Validate は設定を検証する。llm の項目は provider に応じて要るものだけを見る (--llm none で上書きした後にも呼ぶ)。
//
// 決定:
//   - 必須: name, max_age, urgent_severity, on_quiet, llm.provider、Slack への送り方 (slack.webhook_env か、slack.bot_token_env と slack.channel)。
//     provider が none 以外なら llm.timeout も必須、bedrock なら llm.model と llm.region も必須 (設計書 3-1 で「設定で明示する」)。
//     claude-cli の model と command は省略可 (claude 側の既定のモデル、PATH の claude を使う)。
//   - slack.urgent_webhook_env と slack.urgent_mention は省略可 (4 章)。
//   - timezone は省略可で、無ければ UTC (これまでの表示のまま。4-3 章)。書くなら IANA 名 (Asia/Tokyo)。雛形には明示する。
//   - *_env は環境変数の名前でなければならない。URL やトークンを貼った誤りを弾き、そのときエラーに値を出さない (秘密を漏らさない)。
//   - 送り方は 1 つだけ。Webhook の項目と bot の項目の両方があれば設定エラー (どちらに送るかを曖昧にしない。4-1 章)。
//     新しい項目 (bot_token_env / channel / urgent_channel) は省略可で、無ければ Webhook の方式 (v0.5 までの設定は変更なしで動く)。
//   - slack.channel / urgent_channel はチャンネル ID の形 (C0123456789) でなければならない。名前 (#general) は受け付けない。エラーに値を出さない (トークンを貼った誤りのため)。
func (c *Config) Validate() error {
	var errs []error
	req := func(name, v string) {
		if strings.TrimSpace(v) == "" {
			errs = append(errs, fmt.Errorf("%s is required", name))
		}
	}
	req("name", c.Name)
	if _, err := ParseDuration(c.MaxAge); err != nil {
		errs = append(errs, fmt.Errorf("max_age: %w", err))
	}
	if r := severityRank[c.UrgentSeverity]; r < severityRank["low"] {
		errs = append(errs, fmt.Errorf("urgent_severity must be one of critical, high, medium, low (got %q)", c.UrgentSeverity))
	}
	if c.OnQuiet != "short" && c.OnQuiet != "silent" {
		errs = append(errs, fmt.Errorf("on_quiet must be short or silent (got %q)", c.OnQuiet))
	}
	if _, err := ParseZone(c.Timezone); err != nil {
		errs = append(errs, err)
	}
	switch c.LLM.Provider {
	case ProviderNone:
	case ProviderBedrock, ProviderClaudeCLI:
		if _, err := ParseDuration(c.LLM.Timeout); err != nil {
			errs = append(errs, fmt.Errorf("llm.timeout: %w", err))
		}
		if c.LLM.Provider == ProviderBedrock {
			req("llm.model", c.LLM.Model)
			req("llm.region", c.LLM.Region)
		}
	case ProviderOpenAIAPI:
		errs = append(errs, fmt.Errorf("llm.provider %q is not supported yet (bedrock, claude-cli, none)", c.LLM.Provider))
	default:
		errs = append(errs, fmt.Errorf("llm.provider must be one of bedrock, claude-cli, none (got %q)", c.LLM.Provider))
	}
	webhookKeys := c.Slack.WebhookEnv != "" || c.Slack.UrgentWebhookEnv != ""
	switch {
	case webhookKeys && c.Slack.Method() == SlackBot:
		errs = append(errs, errors.New("slack: both the webhook keys (webhook_env / urgent_webhook_env) and the bot token keys (bot_token_env / channel / urgent_channel) are set; choose one and leave the other empty"))
	case c.Slack.Method() == SlackBot:
		req("slack.bot_token_env", c.Slack.BotTokenEnv)
		req("slack.channel", c.Slack.Channel)
	case webhookKeys:
		req("slack.webhook_env", c.Slack.WebhookEnv)
	default:
		errs = append(errs, errors.New("slack.webhook_env is required (Incoming Webhook), or slack.bot_token_env and slack.channel (bot token)"))
	}
	// 決定 (ADR 0029): slack.format は必須 (暗黙の既定を持たない。ADR 0014)。v0.3.0 の設定には無いので、更新の手順をエラーに書く
	switch c.Slack.Format {
	case FormatBlocks, FormatText:
	case "":
		errs = append(errs, errors.New("slack.format is required since v0.4.0: write `slack.format: blocks` for Block Kit, or `slack.format: text` to keep the previous mrkdwn body"))
	default:
		errs = append(errs, fmt.Errorf("slack.format must be blocks or text (got %q)", c.Slack.Format))
	}
	// 決定 (ADR 0093): slack.details は書かなければ inline (今の設定は変えずに動く)。thread は返信の ts が返る bot の方式だけで使える。
	// Webhook と thread の組を設定エラーにするのは、返信できないのに詳細を黙って落とさないため
	switch c.Slack.Details {
	case "", DetailsInline:
	case DetailsThread:
		if c.Slack.Method() != SlackBot {
			errs = append(errs, errors.New("slack.details: thread needs the bot token method (slack.bot_token_env and slack.channel); Incoming Webhook cannot reply in a thread. Write `slack.details: inline` to keep one message"))
		}
	default:
		errs = append(errs, fmt.Errorf("slack.details must be inline or thread (got %q)", oneLine(clipRunes(c.Slack.Details, 32))))
	}
	for _, f := range []struct{ name, v, secret string }{
		{"slack.webhook_env", c.Slack.WebhookEnv, "webhook URL"},
		{"slack.urgent_webhook_env", c.Slack.UrgentWebhookEnv, "webhook URL"},
		{"slack.bot_token_env", c.Slack.BotTokenEnv, "bot token"},
	} {
		if f.v != "" && !envName.MatchString(f.v) {
			errs = append(errs, fmt.Errorf("%s must be the name of an environment variable (do not put the %s in the config file)", f.name, f.secret))
		}
	}
	for _, f := range []struct{ name, v string }{{"slack.channel", c.Slack.Channel}, {"slack.urgent_channel", c.Slack.UrgentChannel}} {
		if f.v != "" && !slackChannelID.MatchString(f.v) {
			errs = append(errs, fmt.Errorf("%s must be a channel ID such as C0123456789 (not a channel name such as #general; open the channel details in Slack to copy the ID)", f.name))
		}
	}
	return errors.Join(errs...)
}

// Rules は設定から規則の部分を取り出す。urgentMention は緊急用の送り先 (Webhook かチャンネル) が無く通常用へ送るときだけ付ける (4 章)。
func (c *Config) Rules(urgentSet bool) Rules {
	maxAge, _ := ParseDuration(c.MaxAge)
	zone, _ := ParseZone(c.Timezone) // Validate で確かめてある
	r := Rules{Name: c.Name, MaxAge: maxAge, UrgentSeverity: c.UrgentSeverity, OnQuiet: c.OnQuiet, Zone: zone}
	if !urgentSet {
		r.UrgentMention = c.Slack.UrgentMention
	}
	return r
}

// maxDurationDays は `d` (日) で書ける上限 (time.Duration に収まる日数)。
const maxDurationDays = int(math.MaxInt64 / (24 * time.Hour))

// ParseDuration は time.ParseDuration に `d` (日) を加えた形式を解釈する。正の値だけを受ける (arata の設定と同じ書式)。
func ParseDuration(s string) (time.Duration, error) {
	if s == "" {
		return 0, errors.New("empty duration")
	}
	var d time.Duration
	if n, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.Atoi(n)
		// time.Duration に収まらない日数は桁あふれで別の長さになるので、エラーにする (arata の設定と同じ。ADR 0041)
		if err != nil || days > maxDurationDays || days < -maxDurationDays {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		d = time.Duration(days) * 24 * time.Hour
	} else {
		var err error
		if d, err = time.ParseDuration(s); err != nil {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
	}
	if d <= 0 {
		return 0, fmt.Errorf("duration must be positive: %q", s)
	}
	return d, nil
}

// Scaffold は `aratam config init` が書き出す雛形 (全項目を明示する)。本文は internal/aratamscaffold にある (arata repo init も使う。ADR 0059)。
func Scaffold() []byte { return aratamscaffold.Scaffold() }
