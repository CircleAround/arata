package notify

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/report/schema"
)

// coverage.notes の注記だけの報告 (鍵を読めなかった記録など。ADR 0182) は、静かな報告と同じ扱い。毎時の回で同じ注記が続いても送らない。
func TestRunNotesOnlyIsQuiet(t *testing.T) {
	const note = "defense_evasion: guardduty:UpdateDetector の記録 2 件で、必ず送られる値 (detector_id) を読めませんでした"
	withNote := func(min string) []byte {
		var r schema.Report
		if err := json.Unmarshal(quietReport(t), &r); err != nil {
			t.Fatal(err)
		}
		r.Coverage.Notes, r.MinSeverity = []string{note}, min
		return marshal(t, &r)
	}
	for _, format := range []string{FormatText, FormatBlocks} {
		set := func(quiet string) func(*Options) {
			return func(o *Options) { o.Format, o.Rules.OnQuiet = format, quiet }
		}
		s := &fakeSender{}
		if res, _ := run(t, inputDir(t, withNote("high"), ""), s, set("short")); res.Exit != ExitOK || res.Sent || len(s.got) != 0 {
			t.Errorf("%s: 毎時の回で送った: %+v", format, s.got)
		}
		if res, _ := run(t, inputDir(t, withNote(""), ""), s, set("silent")); res.Exit != ExitOK || res.Sent || len(s.got) != 0 {
			t.Errorf("%s: silent で送った: %+v", format, s.got)
		}
		// on_quiet: short の「新規なし」の 1 行にも、注記は足さない
		if res, _ := run(t, inputDir(t, withNote(""), ""), s, set("short")); !res.Sent || len(s.got) != 1 || strings.Contains(string(marshal(t, s.got[0].msg.Blocks))+s.got[0].text, "detector_id") {
			t.Errorf("%s: short: %+v", format, s.got)
		}
	}
}
