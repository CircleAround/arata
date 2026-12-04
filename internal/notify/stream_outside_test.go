package notify

import (
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/report/schema"
)

// 決定 (ADR 0097): stream_prefix の外の行 (outside_code) は、規則で「形式の解釈率の警告」に 1 行を足す。解釈率の code と同時でも両方を出す。
// 下限を超えていない (outside_code が無い) 数だけでは出さない。
func TestCoverageLinesStreamOutside(t *testing.T) {
	rate := 0.4
	r := &schema.Report{Coverage: schema.Coverage{Formats: []schema.FormatCoverage{
		{Source: "web", Format: "nginx_access", Total: 1000, Matched: 400, MatchRate: &rate, Expected: 0.8, Code: "FORMAT_MISMATCH", OutsideMatched: 1500, OutsideCode: "STREAM_PREFIX_OUTSIDE"},
		{Source: "app", Format: "json", OutsideMatched: 3},
	}}}
	got := strings.Join(runCoverageLines(r, Zone{}), "\n")
	for _, want := range []string{
		"*形式の解釈率の警告*",
		"• web (nginx_access): 解釈率 0.40、閾値 0.80 `FORMAT_MISMATCH`",
		"• web (nginx_access): stream_prefix の外のストリームに形式に合う行 1500 (集めていない) `STREAM_PREFIX_OUTSIDE`",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "app") {
		t.Fatalf("below the floor must not be shown:\n%s", got)
	}
}
