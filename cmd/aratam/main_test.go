package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/codes"
	"github.com/CircleAround/arata/internal/codes/codestest"
	"github.com/CircleAround/arata/internal/llm"
	"github.com/CircleAround/arata/internal/notify"
	"github.com/CircleAround/arata/schemas"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime"
)

// cli はコマンドレベルの e2e の土台。実 Slack には接続せず、httptest の Web API に送る。
type cli struct {
	t              *testing.T
	dir            string
	cfg            string
	env            map[string]string
	stdout, stderr *bytes.Buffer
	// api は Slack の Web API (chat.postMessage / auth.test) の偽物。bot トークンの方式のテストが使う (bot_test.go)。
	api *slackAPI
	// rec は偽の claude が引数・標準入力・環境変数を記録するディレクトリ。claudeOut は偽の claude が返す出力 (--output-format json の形)。
	rec       string
	claudeOut string
	// claudeProposalsOut は提案の書き起こしの呼び出し (標準入力が JSON の配列) に返す出力。空なら claudeOut を返す。
	claudeProposalsOut string
	fakeMode           string // "" = claudeOut を返す / "fail" = 終了コード 1 / "sleep" = 時間切れ
	bedrock            *httptest.Server
}

func newCLI(t *testing.T) *cli {
	t.Helper()
	dir := t.TempDir()
	c := &cli{t: t, dir: dir, cfg: filepath.Join(dir, "aratam.yaml"), stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, api: newSlackAPI(t), rec: filepath.Join(dir, "rec")}
	// 実際の claude を起動しないよう、PATH には偽の claude だけを置く
	bin := filepath.Join(dir, "bin")
	for _, d := range []string{bin, c.rec} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(bin, "claude"), []byte(fakeClaude), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	c.env = map[string]string{"ARATAM_SLACK_BOT_TOKEN": botToken}
	// 既存のテストは mrkdwn の本文 (text) で確かめる。Block Kit は blocks_test.go で確かめる
	body := string(notify.Scaffold())
	for _, r := range [][2]string{
		{"name: example", "name: acme"},
		{`  channel: ""`, "  channel: " + normalChannel},
		{`urgent_channel: ""`, "urgent_channel: " + urgentChannel},
	} {
		if !strings.Contains(body, r[0]) {
			t.Fatalf("scaffold lacks %q", r[0])
		}
		body = strings.Replace(body, r[0], r[1], 1)
	}
	body = strings.Replace(body, "format: blocks", "format: text", 1)
	if err := os.WriteFile(c.cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return c
}

// run は aratam を実行する。bot トークン (秘密) が標準出力・標準エラーに出ていないことを毎回確かめる。
func (c *cli) run(args ...string) int {
	c.t.Helper()
	c.stdout.Reset()
	c.stderr.Reset()
	code := Execute(args, Deps{
		Stdout: c.stdout, Stderr: c.stderr,
		Getenv:     func(k string) string { return c.env[k] },
		Now:        func() time.Time { return time.Date(2026, 10, 21, 10, 0, 0, 0, time.UTC) },
		HTTPClient: c.api.srv.Client(),
		// 実際の slack.com に向かないよう、Web API の場所は必ず偽物にする
		SlackAPIURL: c.api.srv.URL + "/api",
		Environ: func() []string {
			// aratam のプロセスの環境変数のつもり。bot トークンは子プロセスに渡らないことを確かめる
			out, _ := os.Create(filepath.Join(c.rec, "response"))
			_, _ = io.WriteString(out, c.claudeOut)
			out.Close()
			if c.claudeProposalsOut != "" {
				_ = os.WriteFile(filepath.Join(c.rec, "response_proposals"), []byte(c.claudeProposalsOut), 0o600)
			}
			_ = os.WriteFile(filepath.Join(c.rec, "mode"), []byte(c.fakeMode), 0o600)
			return []string{"PATH=/usr/bin:/bin", "HOME=" + c.dir, "AWS_SECRET_ACCESS_KEY=aws-secret-value", "GH_TOKEN=gh-secret-value",
				"ARATAM_SLACK_BOT_TOKEN=" + c.env["ARATAM_SLACK_BOT_TOKEN"]}
		},
		NewBedrock: func(_ context.Context, region, _, model string) (notify.Summarizer, error) {
			if c.bedrock == nil {
				c.t.Fatal("bedrock is not faked")
			}
			return &llm.Bedrock{Model: model, Client: bedrockruntime.New(bedrockruntime.Options{
				Region: region, BaseEndpoint: aws.String(c.bedrock.URL), HTTPClient: c.bedrock.Client(), RetryMaxAttempts: 1,
				Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
					return aws.Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "example"}, nil
				}),
			})}, nil
		},
	})
	// どの実行でも、出したログの行は log スキーマに合い、code は aratam の一覧にあり、ERROR には code がある (ADR 0054)
	codestest.Check(c.t, codes.Aratam, c.stderr.String())
	for _, out := range []string{c.stdout.String(), c.stderr.String()} {
		if strings.Contains(out, "-secret") || strings.Contains(out, botToken) {
			c.t.Fatalf("bot token leaked:\n%s", out)
		}
	}
	return code
}

// codes は標準エラーの JSON ログの code。
func (c *cli) codes() []string {
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(c.stderr.String()), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) == nil {
			if s, ok := m["code"].(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

func (c *cli) setConfig(from, to string) {
	c.t.Helper()
	b, _ := os.ReadFile(c.cfg)
	if err := os.WriteFile(c.cfg, []byte(strings.Replace(string(b), from, to, 1)), 0o600); err != nil {
		c.t.Fatal(err)
	}
}

// goldenReport は arata の report.json のゴールデン (テストが Chdir しても読めるよう絶対パスにしておく)。
var goldenReport, _ = filepath.Abs("../../internal/report/testdata/report.json")

// inputDir は arata のゴールデンの report.json を置いた出力ディレクトリ。
func (c *cli) inputDir() string {
	c.t.Helper()
	b, err := os.ReadFile(goldenReport)
	if err != nil {
		c.t.Fatal(err)
	}
	dir := filepath.Join(c.t.TempDir(), "out")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		c.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "report.json"), b, 0o600); err != nil {
		c.t.Fatal(err)
	}
	return dir
}

func TestNotifyExitCodes(t *testing.T) {
	c := newCLI(t)
	// 入力が無い → 緊急用に送って 4
	if code := c.run("notify", "-c", c.cfg, "--in", filepath.Join(c.dir, "missing")); code != 4 || len(c.api.posts(urgentChannel)) != 1 ||
		!strings.Contains(c.api.posts(urgentChannel)[0], "INPUT_MISSING") {
		t.Fatalf("missing input: exit %d %+v", code, c.api.all())
	}
	// --in は必須 (既定を持たない)
	if code := c.run("notify", "-c", c.cfg); code != 2 || !strings.Contains(c.stderr.String(), `required flag(s) \"in\" not set`) {
		t.Fatalf("--in: exit %d %s", code, c.stderr)
	}
}

// --llm none は設定のプロバイダを上書きし、LLM を呼ばない。
func TestNotifyLLMOverride(t *testing.T) {
	c := newCLI(t)
	c.setConfig("provider: none", "provider: claude-cli")
	if code := c.run("notify", "-c", c.cfg, "--in", c.inputDir(), "--dry-run", "--llm", "none"); code != 0 {
		t.Fatalf("--llm none: exit %d %s", code, c.stderr)
	}
	if _, err := os.Stat(filepath.Join(c.rec, "stdin")); err == nil {
		t.Fatal("--llm none must not call claude")
	}
	if code := c.run("notify", "-c", c.cfg, "--in", c.inputDir(), "--dry-run", "--llm", "gpt"); code != 2 || !strings.Contains(c.stderr.String(), "--llm: llm.provider must be one of") {
		t.Fatalf("--llm gpt: exit %d %s", code, c.stderr)
	}
}

// リリース版は、自分の版のタグのスキーマを指す。
func TestConfigInitPointsToItsOwnSchema(t *testing.T) {
	old := version
	t.Cleanup(func() { version = old })
	version = "v0.68.0"
	c := newCLI(t)
	if code := c.run("config", "init", "--out", "-"); code != 0 || !strings.HasPrefix(c.stdout.String(), schemas.EditorLine("v0.68.0", "aratam-config")) {
		t.Fatalf("exit %d %.200s", code, c.stdout)
	}
}

func TestConfigInit(t *testing.T) {
	c := newCLI(t)
	t.Chdir(t.TempDir())
	if code := c.run("config", "init"); code != 0 || !strings.Contains(c.stdout.String(), "aratam.yaml を書き出しました") {
		t.Fatalf("exit %d %s %s", code, c.stdout, c.stderr)
	}
	b, _ := os.ReadFile("aratam.yaml")
	want := schemas.EditorLine("", "aratam-config") + string(notify.Scaffold()) // 版の無いビルドなので main を指す
	if string(b) != want {
		t.Fatal("config init must write the scaffold")
	}
	if code := c.run("config", "init"); code != 2 || !strings.Contains(c.stderr.String(), "already exists; use --force") {
		t.Fatalf("exit %d %s", code, c.stderr)
	}
	if code := c.run("config", "init", "--force"); code != 0 {
		t.Fatalf("--force: exit %d %s", code, c.stderr)
	}
	if code := c.run("config", "init", "--out", "-"); code != 0 || c.stdout.String() != want {
		t.Fatalf("--out -: exit %d", code)
	}
	if code := c.run("config", "init", "--out", "sub/x.yaml"); code != 0 || !strings.Contains(c.stdout.String(), "aratam notify -c sub/x.yaml --in") {
		t.Fatalf("--out file: exit %d %s", code, c.stdout)
	}
}

// 設定ファイルの解決順: -c > 環境変数 ARATAM_CONFIG > カレントディレクトリの ./aratam.yaml。
func TestConfigPathResolution(t *testing.T) {
	c := newCLI(t)
	base, _ := os.ReadFile(c.cfg)
	write := func(p, name string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(strings.Replace(string(base), "name: acme", "name: "+name, 1)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cwd := filepath.Join(c.dir, "cwd")
	write(filepath.Join(cwd, "aratam.yaml"), "from-cwd")
	envCfg := filepath.Join(c.dir, "env", "env.yaml")
	write(envCfg, "from-env")
	flagCfg := filepath.Join(c.dir, "flag", "flag.yaml")
	write(flagCfg, "from-flag")
	t.Chdir(cwd)
	in := c.inputDir()

	// どの設定を使ったかは name の不一致の警告で分かる
	used := func(args ...string) string {
		t.Helper()
		if code := c.run(append([]string{"notify", "--in", in, "--dry-run"}, args...)...); code != 0 {
			t.Fatalf("%v: exit %d %s", args, code, c.stderr)
		}
		return c.stdout.String()
	}
	if got := used(); !strings.Contains(got, "設定の name (from-cwd)") {
		t.Fatalf("./aratam.yaml must be used: %s", got)
	}
	c.env["ARATAM_CONFIG"] = envCfg
	if got := used(); !strings.Contains(got, "設定の name (from-env)") {
		t.Fatalf("ARATAM_CONFIG must win over ./aratam.yaml: %s", got)
	}
	if got := used("-c", flagCfg); !strings.Contains(got, "設定の name (from-flag)") {
		t.Fatalf("-c must win over ARATAM_CONFIG: %s", got)
	}
	// 指したファイルが無ければ ./aratam.yaml に落ちずに設定エラー
	c.env["ARATAM_CONFIG"] = filepath.Join(c.dir, "nope.yaml")
	if code := c.run("notify", "--in", in); code != 2 || strings.Join(c.codes(), ",") != notify.CodeConfigInvalid || !strings.Contains(c.stderr.String(), "nope.yaml") {
		t.Fatalf("missing ARATAM_CONFIG file: exit %d %s", code, c.stderr)
	}
	delete(c.env, "ARATAM_CONFIG")
	t.Chdir(c.dir)
	if err := os.Remove(c.cfg); err != nil {
		t.Fatal(err)
	}
	if code := c.run("notify", "--in", in); code != 2 || !strings.Contains(c.stderr.String(), "config file not found: tried -c/--config (not given), $ARATAM_CONFIG (not set), ./aratam.yaml (not found)") {
		t.Fatalf("no config: exit %d %s", code, c.stderr)
	}
}

func TestRootHelpAndVersion(t *testing.T) {
	c := newCLI(t)
	if code := c.run(); code != 0 || !strings.Contains(c.stdout.String(), "aratam config init") || !strings.Contains(c.stdout.String(), "Available Commands:\n  config") {
		t.Fatalf("exit %d\n%s", code, c.stdout)
	}
	if code := c.run("--version"); code != 0 || c.stdout.String() != "aratam version dev\n" {
		t.Fatalf("exit %d %q", code, c.stdout)
	}
	if code := c.run("bogus"); code != 2 {
		t.Fatalf("unknown command: exit %d", code)
	}
}
