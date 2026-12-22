package main

import (
	"os"
	"strings"
	"testing"
)

// キーが null の行 (ADR 0139 の段 A): config check は warn の行 (CONFIG_IGNORED、行と場所)、終了コードは 0 のまま。
func TestConfigCheckIgnored(t *testing.T) {
	c := newCLI(t)
	c.offline()
	c.useBot()
	b, err := os.ReadFile(c.cfg)
	if err != nil {
		t.Fatal(err)
	}
	body := string(b) + "~: 1\n"
	if err := os.WriteFile(c.cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	out := c.checkJSON(0)
	var got []configCheckRow
	for _, r := range out.Rows {
		if r.Code == "CONFIG_IGNORED" {
			got = append(got, r)
		}
	}
	if !out.OK || len(got) != 1 || got[0].Status != "warn" || got[0].Line != strings.Count(body, "\n") || got[0].Key != "~" {
		t.Fatalf("%+v", out.Rows)
	}
}

// 設定を読む他のコマンド (doctor など) は、止めずに WARN を 1 行出す。Slack は偽物 (newCLI の httptest)。
func TestLoadWarnsIgnored(t *testing.T) {
	c := newCLI(t)
	c.useBot()
	b, err := os.ReadFile(c.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.cfg, append(b, "~: 1\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := c.run("doctor", "-c", c.cfg); code != 0 || strings.Join(c.codes(), ",") != "CONFIG_IGNORED" {
		t.Fatalf("exit %d, codes %v\n%s", code, c.codes(), c.stderr)
	}
}
