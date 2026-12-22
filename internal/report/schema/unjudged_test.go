package schema

import (
	"strings"
	"testing"
)

// 判定できないソース (ADR 0135) は、報告の取れていたかの節に行ごとに出す。無ければ節を出さない。
func TestMarkdownSourcesUnjudged(t *testing.T) {
	r := &Report{Coverage: Coverage{SourcesUnjudged: []SourceUnjudged{{Check: "source_volume_drop", Source: "app", Reason: "no profile reads it"}}}}
	md := r.Markdown()
	for _, want := range []string{"- 判定できないソース (設定のせいで、このソースは見ていない):\n", "  - source_volume_drop: app: no profile reads it\n"} {
		if !strings.Contains(md, want) {
			t.Fatalf("want %q in:\n%s", want, md)
		}
	}
	if md := (&Report{}).Markdown(); strings.Contains(md, "判定できないソース") {
		t.Fatalf("empty: %s", md)
	}
}
