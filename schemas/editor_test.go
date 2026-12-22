package schemas

import (
	"os"
	"strings"
	"testing"
)

const rawURL = "https://raw.githubusercontent.com/CircleAround/arata/"

// リリースの版ならそのタグ、版の無いビルドや、タグと違う中身のビルドなら main を指す。
func TestEditorLine(t *testing.T) {
	for version, ref := range map[string]string{
		"v0.68.0": "v0.68.0", "v1.0.0": "v1.0.0", "v0.68.0-rc.1": "v0.68.0-rc.1",
		"": "main", "dev": "main", "v0.67.0-4-g31c5376": "main", "v0.67.0-dirty": "main", "31c5376": "main", "31c5376-dirty": "main",
		"v0.67.0-4-g31c5376-dirty": "main", "v1.0.0\nx: 1": "main", "../v1.0.0": "main",
	} {
		if got, want := EditorLine(version, "config"), "# yaml-language-server: $schema="+rawURL+ref+"/schemas/config.schema.json\n"; got != want {
			t.Errorf("%q:\n got %q\nwant %q", version, got, want)
		}
	}
	// URL のファイルは、このリポジトリに同じパスである (名前を変えたら、書き出した行が切れる)
	for _, name := range []string{"config", "allowlist", "aratam-config"} {
		_, p, _ := strings.Cut(EditorLine("", name), "/main/")
		if _, err := os.Stat("../" + strings.TrimSpace(p)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestEditorRef(t *testing.T) {
	for body, want := range map[string]string{
		EditorLine("v0.68.0", "config") + "name: x\n":                         "v0.68.0",
		"# 見出し\r\n" + strings.TrimSpace(EditorLine("dev", "config")) + "\r\n": "main",
		"name: x\n":                        "",
		"":                                 "",
		EditorLine("v0.68.0", "allowlist"): "", // 別のファイルのスキーマ
		"# yaml-language-server: $schema=./config.schema.json\n":                                        "", // 利用者が選んだ置き場所
		"# yaml-language-server: $schema=https://example.com/arata/v0.1.0/schemas/config.schema.json\n": "",
		"x: 1 " + EditorLine("v0.68.0", "config"):                                                       "", // 行の頭でない
	} {
		if got := EditorRef([]byte(body), "config"); got != want {
			t.Errorf("%q: got %q want %q", body, got, want)
		}
	}
}

// 利用者のファイルを読む。返す値は表示に出るので、URL の版の字だけでできていて、短く、書いた行を読み戻せる。
func FuzzEditorRef(f *testing.F) {
	f.Add([]byte(EditorLine("v0.68.0", "config")), "v0.68.0")
	f.Add([]byte("# yaml-language-server: $schema="+rawURL+"\x1b[31m/schemas/config.schema.json\n"), "dev")
	f.Add([]byte("# yaml-language-server: $schema="+rawURL+"a/../b/schemas/config.schema.json\n"), "v1.0.0-dirty")
	f.Add([]byte(""), "v1.0.0-"+strings.Repeat("s", 200)) // 書く側だけ長さの上限が無かった
	f.Fuzz(func(t *testing.T, body []byte, version string) {
		ref := EditorRef(body, "config")
		if len(ref) > 100 || strings.Trim(ref, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") != "" {
			t.Fatalf("ref %q", ref)
		}
		line := EditorLine(version, "config")
		if strings.Count(line, "\n") != 1 || !strings.HasPrefix(line, "# ") {
			t.Fatalf("line %q", line)
		}
		if got := EditorRef(append([]byte(line), body...), "config"); got == "" || !strings.Contains(line, "/"+got+"/schemas/") {
			t.Fatalf("round trip: %q from %q", got, line)
		}
	})
}
