package cwlogs

import (
	"flag"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/config"
)

// 名前付きの口 (ADR 0153) に書き直しても、収集が流すクエリの文は 1 文字も変わらない。
//
// testdata/endpoints_form/queries.txt は、書き直す前の書き方の設定 (同じ場所の old-form.yaml.txt。ADR 0153 より前の版でだけ読める) から、
// 前の版のコードで作った文。今の版は、同じ意味を名前付きの口で書いた設定 (同じ場所の new-form.yaml) から同じ文を作る。
// 2 つの設定は、設定のスキーマのコーパス (internal/config/testdata/schema/app.yaml) の新旧を元に、意味がそろうようにした物
// (前の書き方でだけ書けた「endpoint_abuse の口ごとの sources」は、検査の sources にそろえてある)。
// このファイルは -update で作り直さない (今の版の文で上書きすると、何も確かめないテストになる)。口の開き方を変えて文が変わるなら、
// 貯めた日の値とクエリの長さの上限 (ADR 0098) への影響を確かめたうえで、理由を PR に書いて手で直す。
var writeOldFormQueries = flag.String("write-old-form-queries", "", "前の版でだけ使う: 設定のファイルから queries.txt を作る")

func dumpFormQueries(t *testing.T, path string) string {
	t.Helper()
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, src := range cfg.Sources {
		if src.Kind != config.KindCloudWatchLogs {
			continue
		}
		c, err := New(src, cfg.Checks, nil)
		if err != nil {
			t.Fatal(err)
		}
		qs := c.Queries()
		names := make([]string, 0, len(qs))
		for n := range qs {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			b.WriteString("## " + src.ID + " / " + n + "\n" + qs[n] + "\n\n")
		}
	}
	return b.String()
}

func TestEndpointsFormKeepsQueries(t *testing.T) {
	const golden = "testdata/endpoints_form/queries.txt"
	if *writeOldFormQueries != "" {
		if err := os.WriteFile(golden, []byte(dumpFormQueries(t, *writeOldFormQueries)), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	got := dropLagColumns(dumpFormQueries(t, "testdata/endpoints_form/new-form.yaml")) // 遅れの列 (ADR 0189) は、書き方を変えた後に足した
	if got == string(want) {
		return
	}
	g, w := strings.Split(got, "\n"), strings.Split(string(want), "\n")
	for i := range g {
		if i >= len(w) || g[i] != w[i] {
			old := "(無い)"
			if i < len(w) {
				old = w[i]
			}
			t.Fatalf("クエリの文が、前の書き方の設定から作った文と違う (行 %d)\n 今: %s\n 前: %s", i+1, g[i], old)
		}
	}
	t.Fatalf("クエリが減った: 今 %d 行、前 %d 行", len(g), len(w))
}
