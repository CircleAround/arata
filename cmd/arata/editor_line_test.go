package main

import (
	"os"
	"strings"
	"testing"

	"github.com/CircleAround/arata/schemas"
)

// リリース版の config init は自分の版のタグを指し、版を上げた後の --diff は、古い行を 1 件で知らせる (ファイルは書き直さない)。
func TestConfigInitPointsToItsOwnSchema(t *testing.T) {
	old := version
	t.Cleanup(func() { version = old })
	c := newCLI(t)
	t.Chdir(t.TempDir())
	version = "v0.68.0"
	if code := c.run("config", "init", "--audit-account", auditAcct); code != 0 {
		t.Fatalf("exit %d: %s", code, c.stderr)
	}
	for file, name := range map[string]string{"arata.yaml": "config", "allowlist.yaml": "allowlist"} {
		b, err := os.ReadFile(file)
		if err != nil || !strings.HasPrefix(string(b), schemas.EditorLine("v0.68.0", name)) {
			t.Errorf("%s: %v %.150s", file, err, b)
		}
	}
	before, _ := os.ReadFile("arata.yaml")
	if code := c.run("config", "init", "--diff", "-c", "arata.yaml", "--format", "json"); code != 0 || strings.TrimSpace(c.stdout.String()) != "[]" {
		t.Fatalf("same version: exit %d %s", code, c.stdout)
	}
	version = "v0.69.0"
	if code := c.run("config", "init", "--diff", "-c", "arata.yaml"); code != 0 || !strings.Contains(c.stdout.String(), "差分: 1 件\n  [schema_url] yaml-language-server: 設定 v0.68.0 / 雛形 v0.69.0") {
		t.Fatalf("new version: exit %d %s", code, c.stdout)
	}
	if after, _ := os.ReadFile("arata.yaml"); string(after) != string(before) {
		t.Error("--diff must not rewrite the config")
	}
}
