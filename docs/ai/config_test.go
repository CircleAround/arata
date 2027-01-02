package ai

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/CircleAround/arata/schemas"
)

func configMarkdown(t *testing.T, sub string) string {
	t.Helper()
	tp, err := Lookup(strings.TrimSpace("config " + sub))
	if err != nil {
		t.Fatal(err)
	}
	return tp.Markdown()
}

// row は表の、項目 key の行 (無ければ落とす)。
func row(t *testing.T, md, key string) string {
	t.Helper()
	for _, l := range strings.Split(md, "\n") {
		if strings.HasPrefix(l, "| `"+key+"` |") {
			return l
		}
	}
	t.Fatalf("no row for %s in\n%s", key, md)
	return ""
}

// どの節も 150 行に収まり、見出しが同じで、設定の書き方の一覧 (help ai config) に載っている。
func TestConfigSections(t *testing.T) {
	index := configMarkdown(t, "")
	names := ConfigSections()
	if len(names) < 35 || !slices.Contains(names, "sources") || !slices.Contains(names, "user_inactive_access") {
		t.Fatalf("%v", names)
	}
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] {
			t.Errorf("%s: two sections have the same name", n)
		}
		seen[n] = true
		tp, err := Lookup("config " + n)
		if err != nil {
			t.Fatal(err)
		}
		if tp.Name != "ai config "+n {
			t.Errorf("%s: topic %q", n, tp.Name)
		}
		if l := strings.Count(tp.Markdown(), "\n"); l > 150 {
			t.Errorf("%s: %d lines (keep it within about 150)", n, l)
		}
		var got []string
		for _, s := range tp.Parse().Sections {
			got = append(got, s.Title)
		}
		if strings.Join(got, "|") != "書く場所|項目" {
			t.Errorf("%s: sections %v", n, got)
		}
		if !strings.Contains(index, "| `"+n+"` |") {
			t.Errorf("help ai config does not list %s", n)
		}
	}
	if _, err := Lookup("config nope"); err == nil || !strings.Contains(err.Error(), "user_inactive_access") {
		t.Fatalf("an unknown section must list the names: %v", err)
	}
}

// スキーマのどの項目も、一覧か節の表に出る (入れ子は `親.子`、並びの中は `親[].子`)。
func TestConfigCoversTheSchema(t *testing.T) {
	b, _ := schemas.Lookup("config")
	var root struct {
		Properties map[string]json.RawMessage
		Defs       map[string]struct {
			Properties map[string]struct{ Description string }
		} `json:"$defs"`
	}
	if err := json.Unmarshal(b, &root); err != nil {
		t.Fatal(err)
	}
	all := configMarkdown(t, "")
	for _, n := range ConfigSections() {
		all += configMarkdown(t, n)
	}
	for name := range root.Properties {
		if !strings.Contains(all, "| `"+name+"` |") {
			t.Errorf("%s is not listed", name)
		}
	}
	n := 0
	for def, d := range root.Defs {
		for name, p := range d.Properties {
			n++
			if def == "Checks" {
				continue // 節そのもの
			}
			if !strings.Contains(all, cell(p.Description)) {
				t.Errorf("%s.%s: the description is not shown", def, name)
			}
		}
	}
	if n < 350 {
		t.Fatalf("only %d properties", n)
	}
}

func TestConfigRows(t *testing.T) {
	inactive, sources, profiles := configMarkdown(t, "user_inactive_access"), configMarkdown(t, "sources"), configMarkdown(t, "profiles")
	for _, tc := range []struct{ md, key, want string }{
		{inactive, "dormant_days", "| 整数 (1〜365) | 既定 `90` |"},
		{inactive, "reset_window", "| 期間 | 既定 `1h` |"},
		{inactive, "flow.update", "文字列、または節の並び (20 個まで)"}, // 行は、名前だけか { use: … } (ADR 0153)
		{inactive, "flow.update[].use", "| **必須** |"},
		{configMarkdown(t, "endpoints"), "endpoints.<名前>[].methods", "の並び (8 個まで) | メソッドを問わない"},
		{configMarkdown(t, "write_repeat"), "endpoints[].min_count", "write_repeat.min_count"},
		{inactive, "suspect_ip_reasons", "`waf_block` / `probe` / `sign_in_failure` の並び"},
		{sources, "sources[].id", "| **必須** |"},
		{sources, "sources[].expected_match_rate", "| 数 (0 より大きく、1 以下) | 既定 `0.8` |"},
		{sources, "sources[].request.lines[].set", "名前 → 整数 (100〜599)"},
		{sources, "sources[].max_scan_gb", "| 数 (0 以上) | 上限なし |"},
		{profiles, "profiles.<名前>.window", "| 期間 | **必須** |"},
		{configMarkdown(t, "source_volume_drop"), "sources", "`all`、または文字列の並び"},
		{configMarkdown(t, "aws"), "aws.region", "既定 `ap-northeast-1`"},
		{configMarkdown(t, ""), "name", "**必須**"},
	} {
		if r := row(t, tc.md, tc.key); !strings.Contains(r, tc.want) {
			t.Errorf("%s: %s\nwant %s", tc.key, r, tc.want)
		}
	}
	// 周期ごとの上書きは無い (ADR 0153)
	if strings.Contains(profiles, "dormant_days") || strings.Contains(profiles, "overrides") {
		t.Error("the profiles section must not show the overrides")
	}
	if !strings.Contains(inactive, "周期ごとの上書きは無い") {
		t.Error("the place must say that the values are the same in every profile")
	}
}

// 雛形が書く値は、既定と読めない場所と言い方で出す (ADR 0014)。「書かないとき」の列には出さない。
func TestConfigTemplateIsNotADefault(t *testing.T) {
	shown := 0
	for _, n := range ConfigSections() {
		for _, l := range strings.Split(configMarkdown(t, n), "\n") {
			i := strings.Index(l, configTemplateLabel)
			if i < 0 {
				continue
			}
			shown++
			cells := strings.Split(strings.ReplaceAll(l, `\|`, ""), " | ")
			if len(cells) != 4 || strings.Contains(cells[2], "既定 `") || strings.Contains(cells[2], "雛形") || !strings.Contains(cells[3], configTemplateLabel) {
				t.Errorf("%s: %s", n, l)
			}
		}
	}
	if shown < 15 || !strings.Contains(configTemplateLabel, "既定ではない") {
		t.Fatalf("%d template values, label %q", shown, configTemplateLabel)
	}
	if !strings.Contains(configMarkdown(t, ""), "既定ではない") {
		t.Error("help ai config must explain the template values")
	}
}

// 表の 1 行は 4 列のまま崩れない。
func TestConfigTables(t *testing.T) {
	for _, md := range []string{configMarkdown(t, "sources"), ConfigDoc()} {
		for _, l := range strings.Split(md, "\n") {
			if strings.HasPrefix(l, "| `") && strings.Contains(l, "** |") {
				if n := strings.Count(strings.ReplaceAll(l, `\|`, ""), "|"); n != 5 {
					t.Errorf("%d bars: %s", n, l)
				}
			}
		}
	}
}

// docs/config.md は同じ元から作る (手で直さない)。
func TestConfigDocIsGenerated(t *testing.T) {
	const p = "../config.md"
	got := []byte(ConfigDoc())
	if *update {
		if err := os.WriteFile(p, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("docs/config.md differs from schemas/config.schema.json: go test ./docs/ai -run TestConfigDocIsGenerated -update")
	}
	for _, n := range ConfigSections() {
		if !strings.Contains(string(want), "\n## "+n+"\n") {
			t.Errorf("docs/config.md has no section %s", n)
		}
	}
	// GitHub が HTML のタグや強調と読む文字を、そのまま残さない
	for _, bad := range []string{"(?P<", "_<b>"} {
		if strings.Contains(string(want), bad) {
			t.Errorf("docs/config.md has a raw %q", bad)
		}
	}
}

// 逃がすのは飾りになる文字だけ (user_state のような名前は、そのまま検索できる)。
func TestDocCell(t *testing.T) {
	for in, want := range map[string]string{
		"user_state=x":       "user_state=x",
		`<a>_<b>、'*_<b>' だけ`: `&lt;a&gt;\_&lt;b&gt;、'\*\_&lt;b&gt;' だけ`,
		`Mozilla/5\.0 a|b`:   `Mozilla/5\\.0 a\|b`,
		"小文字・数字・_ の":         `小文字・数字・\_ の`,
	} {
		if got := docCell(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestConfigMentioned(t *testing.T) {
	idx, _ := Lookup("")
	if !strings.Contains(idx.Markdown(), "arata help ai config") {
		t.Error("help ai must point to arata help ai config")
	}
}
