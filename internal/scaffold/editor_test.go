package scaffold

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/checks"
	"github.com/CircleAround/arata/schemas"
)

// 雛形の 1 行目は、エディタがスキーマを見つける行。版だけを変えても、ほかの行は変わらない。
func TestTemplatesStartWithTheEditorLine(t *testing.T) {
	reg := checks.NewRegistry()
	day := time.Date(2026, 11, 13, 0, 0, 0, 0, time.UTC)
	dev := Generate(reg, "none")
	rel := GenerateWith(reg, Options{AuditAccount: "none", Version: "v0.68.0"})
	for body, want := range map[string]string{string(dev): schemas.EditorLine("", "config"), string(rel): schemas.EditorLine("v0.68.0", "config")} {
		if !strings.HasPrefix(body, want) || strings.Count(body, "yaml-language-server") != 1 {
			t.Errorf("want %q first:\n%.300s", want, body)
		}
	}
	_, a, _ := bytes.Cut(dev, []byte("\n"))
	_, b, _ := bytes.Cut(rel, []byte("\n"))
	if !bytes.Equal(a, b) {
		t.Error("the version must change only the first line")
	}
	al, _, err := AuditAllowlist(nil, "111122223333", "", day, "v0.68.0")
	if err != nil || !strings.HasPrefix(string(al), schemas.EditorLine("v0.68.0", "allowlist")+"# 既知リスト") {
		t.Errorf("%v\n%.300s", err, al)
	}
	// 既にある既知リストには足さない
	al, _, err = AuditAllowlist([]byte("principals:\n  - arn: arn:aws:iam::123456789012:role/Deploy\n"), "111122223333", "", day, "v0.68.0")
	if err != nil || strings.Contains(string(al), "yaml-language-server") {
		t.Errorf("%v\n%s", err, al)
	}
}

// 別の版を指す行だけを 1 件で知らせる。行が無い・別の場所を指す・版の無いビルドなら、何も出さない。
func TestDiffEditorLine(t *testing.T) {
	old := schemas.EditorLine("v0.68.0", "config") + "name: x\n"
	for _, c := range []struct {
		body, version string
		current, want string
	}{
		{old, "v0.69.0", "v0.68.0", "v0.69.0"},
		{schemas.EditorLine("", "config"), "v0.69.0", "main", "v0.69.0"},
		{old, "v0.68.0", "", ""},
		{old, "dev", "", ""},
		{old, "v0.69.0-3-g31c5376", "", ""},
		{"name: x\n", "v0.69.0", "", ""},
		{"# yaml-language-server: $schema=./config.schema.json\n", "v0.69.0", "", ""},
	} {
		items := DiffEditorLine([]byte(c.body), c.version)
		if c.want == "" {
			if len(items) != 0 {
				t.Errorf("%q %s: %+v", c.body, c.version, items)
			}
			continue
		}
		if len(items) != 1 || items[0].Kind != DiffSchemaURL || items[0].Path != "yaml-language-server" || items[0].Current != c.current || items[0].Template != c.want || !strings.Contains(items[0].Detail, "run には影響しない") {
			t.Errorf("%q %s: %+v", c.body, c.version, items)
		}
	}
}
