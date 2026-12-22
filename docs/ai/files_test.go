package ai

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/CircleAround/arata/schemas"
)

// 1 トピックに収まる 2 つのファイル (既知リストと aratam の設定)。
var smallFiles = []struct {
	name, doc, check string
	min              int // 項目の数の下限
}{
	{"allowlist", "../allowlist.md", "arata config check", 60},
	{"aratam-config", "../aratam-config.md", "aratam config check", 20},
}

// 1 トピック 150 行に収まり、スキーマのどの項目も載る。
func TestFileTopics(t *testing.T) {
	for _, f := range smallFiles {
		tp, err := Lookup(f.name)
		if err != nil {
			t.Fatal(err)
		}
		md := tp.Markdown()
		if l := strings.Count(md, "\n"); tp.Name != "ai "+f.name || l > 150 {
			t.Errorf("%s: topic %q, %d lines (keep it within about 150)", f.name, tp.Name, l)
		}
		for _, want := range []string{"arata schema " + f.name, "`" + f.check + "`", "## 使い方", "## 表の読み方", "## 最上位の項目"} {
			if !strings.Contains(md, want) {
				t.Errorf("%s: no %q", f.name, want)
			}
		}
		if strings.Contains(md, "profiles") {
			t.Errorf("%s: explains the config of arata", f.name)
		}
		b, _ := schemas.Lookup(f.name)
		var root struct {
			Properties map[string]struct{ Description string }
			Defs       map[string]struct {
				Properties map[string]struct{ Description string }
			} `json:"$defs"`
		}
		if err := json.Unmarshal(b, &root); err != nil {
			t.Fatal(err)
		}
		n := 0
		see := func(props map[string]struct{ Description string }) {
			for name, p := range props {
				if n++; !strings.Contains(md, name+"` |") || !strings.Contains(md, cell(p.Description)) {
					t.Errorf("%s: %s is not shown", f.name, name)
				}
			}
		}
		see(root.Properties)
		for _, d := range root.Defs {
			see(d.Properties)
		}
		if n < f.min {
			t.Errorf("%s: only %d properties", f.name, n)
		}
	}
}

func TestFileRows(t *testing.T) {
	allow, _ := Lookup("allowlist")
	aratam, _ := Lookup("aratam-config")
	for _, tc := range []struct{ md, key, want string }{
		{allow.Markdown(), "principals", "| 節の並び |"},
		{allow.Markdown(), "principals[].dynamic_source", "| 真偽値 | 既定 `false` |"},
		{allow.Markdown(), "assume_pairs[].require_mfa", "| 真偽値 | **必須** |"},
		{allow.Markdown(), "assume_pairs[].roles", "の並び | **必須** |"},
		{allow.Markdown(), "secrets_access[].bulk", "| `exempt` | 一括読み出しの数に数える |"},
		{allow.Markdown(), "admin_users", "| 文字列の並び |"},
		{aratam.Markdown(), "max_age", "| 期間 | **必須** |"},
		{aratam.Markdown(), "slack.details", "| `inline` / `thread` | 既定 `inline` |"},
		{aratam.Markdown(), "llm.timeout", configTemplateLabel + "`120s`"},
	} {
		if r := row(t, tc.md, tc.key); !strings.Contains(r, tc.want) {
			t.Errorf("%s: %s\nwant %s", tc.key, r, tc.want)
		}
	}
	// 雛形の値の読み方は、雛形の値がある方だけに書く
	if strings.Contains(allow.Markdown(), "雛形") || !strings.Contains(aratam.Markdown(), "**既定ではない**") {
		t.Error("explain the template values only where they are shown")
	}
}

// docs/ のファイルは同じ元から作る (手で直さない)。
func TestFileDocsAreGenerated(t *testing.T) {
	for _, f := range smallFiles {
		got := []byte(FileDoc(f.name))
		if *update {
			if err := os.WriteFile(f.doc, got, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(f.doc)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s differs from schemas/%s.schema.json: go test ./docs/ai -run TestFileDocsAreGenerated -update", f.doc, f.name)
		}
		for _, l := range strings.Split(string(want), "\n") {
			if strings.HasPrefix(l, "| `") && strings.Count(strings.ReplaceAll(l, `\|`, ""), "|") != 5 {
				t.Errorf("%s: broken row %s", f.doc, l)
			}
		}
	}
}

func TestFileTopicsMentioned(t *testing.T) {
	idx, _ := Lookup("")
	for _, f := range smallFiles {
		if !strings.Contains(idx.Markdown(), "arata help ai "+f.name) {
			t.Errorf("help ai must point to arata help ai %s", f.name)
		}
	}
}
