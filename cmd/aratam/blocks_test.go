package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type payload struct {
	Text   string `json:"text"`
	Blocks []struct {
		Type string `json:"type"`
		Text *struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"text"`
	} `json:"blocks"`
}

func (c *cli) useBlocks() { c.setConfig("format: text", "format: blocks") }

// slack.format: blocks なら text (通知用) と blocks を送る。
func TestNotifyBlocksSendsBlockKit(t *testing.T) {
	c := newCLI(t)
	c.useBlocks()
	if code := c.run("notify", "-c", c.cfg, "--in", c.inputDir()); code != 0 {
		t.Fatalf("exit %d %s", code, c.stderr)
	}
	raw := c.api.raws(urgentChannel)
	if len(raw) != 2 { // 1 通目と、スレッドへの返信
		t.Fatalf("%+v", c.api.posts(urgentChannel))
	}
	var p payload
	if err := json.Unmarshal(raw[0], &p); err != nil {
		t.Fatal(err)
	}
	if p.Text != "arata daily (acme): 新規 3 件、最大 critical（root_usage 1、login_bruteforce 1、new_principal 1）" || len(p.Blocks) == 0 || p.Blocks[0].Type != "header" {
		t.Fatalf("%s", raw[0])
	}
	if !strings.Contains(string(raw[0]), "まず対応") {
		t.Fatalf("%s", raw[0])
	}
}

// --dry-run は既定で人が読む簡易表示、--format json で送る payload そのものを出す。
func TestNotifyDryRunFormat(t *testing.T) {
	c := newCLI(t)
	c.useBlocks()
	in := c.inputDir()
	if code := c.run("notify", "-c", c.cfg, "--in", in, "--dry-run"); code != 0 {
		t.Fatalf("exit %d %s", code, c.stderr)
	}
	out := c.stdout.String()
	if !strings.HasPrefix(out, "--- route: urgent → urgent channel "+urgentChannel+" ---\n[通知] arata daily (acme)") || !strings.Contains(out, "\n# 🚨 arata daily — acme\n") {
		t.Fatalf("%s", out)
	}
	if code := c.run("notify", "-c", c.cfg, "--in", in, "--dry-run", "--format", "json"); code != 0 {
		t.Fatalf("exit %d %s", code, c.stderr)
	}
	// 全体が 1 つの JSON で、Slack に送る payload は messages[].payload (ADR 0054)
	var doc struct {
		Messages []struct{ Payload payload }
	}
	if err := json.Unmarshal(c.stdout.Bytes(), &doc); err != nil || len(doc.Messages) != 2 || len(doc.Messages[0].Payload.Blocks) == 0 {
		t.Fatalf("%v\n%s", err, c.stdout)
	}
	if code := c.run("notify", "-c", c.cfg, "--in", in, "--dry-run", "--format", "html"); code != 2 {
		t.Fatalf("bad --format: exit %d", code)
	}
	// --format は --dry-run のときだけ意味を持つ
	if code := c.run("notify", "-c", c.cfg, "--in", in, "--format", "json"); code != 2 {
		t.Fatalf("--format without --dry-run: exit %d", code)
	}
	if len(c.api.all()) != 0 {
		t.Fatal("dry-run must not send")
	}
}

// slack.format が無い設定 (v0.3.0) は設定エラーで、直し方を出す。
func TestNotifyRequiresFormat(t *testing.T) {
	c := newCLI(t)
	c.setConfig("  format: text", "")
	if code := c.run("notify", "-c", c.cfg, "--in", c.inputDir()); code != 2 || !strings.Contains(c.stderr.String(), "slack.format is required since v0.4.0") {
		t.Fatalf("exit %d %s", code, c.stderr)
	}
}

// claude-cli + blocks: 偽の claude (PATH には偽物だけ) が blocks の契約で返した要約と「→」を載せる。
func TestNotifyBlocksClaudeCLI(t *testing.T) {
	c := newCLI(t)
	c.useBlocks()
	c.useClaude()
	c.claudeOut = claudeOutput(t, `{"summary": "ルートの利用が続いている。", "next": [{"finding_id": "f-002", "action": "利用した人を確かめる"}]}`)
	if code := c.run("notify", "-c", c.cfg, "--in", c.inputDir()); code != 0 {
		t.Fatalf("exit %d %s", code, c.stderr)
	}
	raw := c.api.raws(urgentChannel)
	if len(raw) != 2 || !strings.Contains(string(raw[0]), "ルートの利用が続いている。") || !strings.Contains(string(raw[0]), "→ 利用した人を確かめる") {
		t.Fatalf("%s", raw)
	}
	args, _ := os.ReadFile(filepath.Join(c.rec, "args"))
	if !strings.Contains(string(args), `"next"`) {
		t.Fatal("the fake claude must have been called with the blocks contract")
	}
}
