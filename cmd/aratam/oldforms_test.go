package main

import (
	"strings"
	"testing"
)

// 受けなくなった項目の行があれば (空や null でも)、aratam.yaml を読むどのコマンドも、送らずに終了コード 2 で止まる。黙って既定の動きに落ちない (ADR 0188)。
func TestOldFormsStopEveryCommand(t *testing.T) {
	commands := map[string]func(c *cli) []string{
		"config check":      func(c *cli) []string { return []string{"config", "check", "-c", c.cfg} },
		"config check json": func(c *cli) []string { return []string{"config", "check", "-c", c.cfg, "--format", "json"} },
		"notify":            func(c *cli) []string { return []string{"notify", "-c", c.cfg, "--in", c.inputDir()} },
		"notify --dry-run":  func(c *cli) []string { return []string{"notify", "-c", c.cfg, "--in", c.inputDir(), "--dry-run"} },
		"notify no input":   func(c *cli) []string { return []string{"notify", "-c", c.cfg, "--in", c.t.TempDir()} },
		"test-notify":       func(c *cli) []string { return []string{"test-notify", "-c", c.cfg} },
		"doctor":            func(c *cli) []string { return []string{"doctor", "-c", c.cfg} },
	}
	for line, hint := range map[string]string{
		"webhook_env: ARATAM_SLACK_WEBHOOK":               "channel: <channel ID>",
		`webhook_env: ""`:                                 "remove this line",
		"webhook_env:":                                    "remove this line",
		"urgent_webhook_env: ARATAM_SLACK_URGENT_WEBHOOK": "urgent_channel: <channel ID>",
		`urgent_webhook_env: ""`:                          "remove this line",
		"details: inline":                                 "remove this line",
		"details: thread":                                 "remove this line",
		`details: ""`:                                     "remove this line",
	} {
		for name, args := range commands {
			c := newCLI(t)
			c.editConfig("  format: text", "  "+line+"\n  format: text")
			code := c.run(args(c)...)
			key, _, _ := strings.Cut(line, ":")
			out := c.stdout.String() + c.stderr.String()
			if code != 2 || strings.Join(c.codes(), ",") != "CONFIG_INVALID" || !strings.Contains(out, "slack."+key+" is no longer read") || !strings.Contains(out, hint) {
				t.Errorf("%s / %s: exit %d\n%s", name, line, code, out)
			}
			if n := len(c.api.all()); n != 0 {
				t.Errorf("%s / %s: %d calls to Slack", name, line, n)
			}
		}
	}
}
