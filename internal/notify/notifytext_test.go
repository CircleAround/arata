package notify

import (
	"fmt"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/report/schema"
)

func runInput(maxSev string, fs ...schema.Finding) *Input {
	r := &schema.Report{Profile: "fast", Name: "acme"}
	r.Summary.New = len(fs)
	r.Summary.MaxSeverity = maxSev
	r.Findings.New = fs
	return &Input{Kind: KindRun, Run: r}
}

func nf(id, check, sev string) schema.Finding {
	return schema.Finding{ID: id, Check: check, Severity: sev, Key: id}
}

// 通知の 1 行目に、新規の指摘をチェックごとの件数で並べる (規則。LLM に任せない)。
// 並べ方: チェックの最も重い重大度 → 件数 → チェック名。上限は maxNotifyChecks 種で、残りは「ほか N 種」。
func TestNotifyTextByCheck(t *testing.T) {
	cases := []struct {
		name string
		in   *Input
		want string
	}{
		{"one", runInput("high", nf("a", "signup_burst", "high")),
			"arata fast (acme): 新規 1 件、最大 high（signup_burst 1）"},
		{"order", runInput("high",
			nf("a", "user_inactive_access", "medium"),
			nf("b", "signup_burst", "high"),
			nf("c", "signup_burst", "medium"),
			nf("d", "client_mismatch", "medium"),
			nf("e", "user_inactive_access", "medium")),
			"arata fast (acme): 新規 5 件、最大 high（signup_burst 2、user_inactive_access 2、client_mismatch 1）"},
		{"rest", runInput("critical",
			nf("a", "d_check", "low"),
			nf("b", "c_check", "medium"),
			nf("c", "b_check", "high"),
			nf("d", "a_check", "critical"),
			nf("e", "e_check", "low")),
			"arata fast (acme): 新規 5 件、最大 critical（a_check 1、b_check 1、c_check 1、ほか 2 種）"},
		{"none", runInput(""), "arata fast (acme): 新規 0 件"},
		// チェック名は report.json の値なので信用しない (識別子に使う文字だけを残し、長さを止める)
		{"untrusted", runInput("high", nf("a", "<!channel> x\n`y`", "high"), nf("b", "", "high"), nf("c", strings.Repeat("z", 100), "high")),
			"arata fast (acme): 新規 3 件、最大 high（? 1、channelxy 1、" + strings.Repeat("z", maxCheckNameRunes) + "… 1）"},
	}
	for _, c := range cases {
		if got := notifyText(c.in); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}

// 変化・再発・情報は内訳に入れない (「新規 N 件」の内訳)。期間レポートは events の新規から数え、info は数えない。
func TestNotifyTextByCheckOnlyNew(t *testing.T) {
	in := runInput("high", nf("a", "signup_burst", "high"))
	in.Run.Findings.Recurred = []schema.Finding{nf("r", "client_mismatch", "high")}
	in.Run.Info = []schema.Finding{nf("i", "user_multi_source", "info")}
	if got, want := notifyText(in), "arata fast (acme): 新規 1 件、最大 high（signup_burst 1）"; got != want {
		t.Errorf("got %q want %q", got, want)
	}
	p := &schema.PeriodReport{Name: "acme"}
	p.Summary.New = 2
	p.Events.New = []schema.EventRow{
		{FindingID: "a", Check: "signup_burst", Severity: "high"},
		{FindingID: "b", Check: "signup_burst", Severity: "medium"},
		{FindingID: "c", Check: "new_principal", Severity: "info"},
	}
	p.Events.Recurred = []schema.EventRow{{FindingID: "d", Check: "client_mismatch", Severity: "high"}}
	got := notifyText(&Input{Kind: KindPeriod, Period: p})
	if !strings.Contains(got, ": 新規 2 件、最大 high（signup_burst 2）") {
		t.Errorf("period: %q", got)
	}
}

// チェック名・重大度は report.json の値 (信用しない)。何が来ても、内訳は 1 行で、チェック名は識別子の文字だけ、
// 件数の合計は新規 (info を除く) の数に一致し (種類が上限以内のとき)、並ぶのは上限の種類まで。
func FuzzNotifyTextByCheck(f *testing.F) {
	f.Add("signup_burst", "high", "user_inactive_access", "medium", "signup_burst", "low")
	f.Add("<!channel>", "critical", "a\nb\u202e", "info", "", "")
	f.Add("x`y`*z*", "bogus", "（ほか 1 種）", "high", "a、b 3", "low")
	f.Fuzz(func(t *testing.T, c1, s1, c2, s2, c3, s3 string) {
		in := runInput("high", nf("1", c1, s1), nf("2", c2, s2), nf("3", c3, s3))
		got := notifyText(in)
		if got != oneLine(got) || strings.ContainsAny(got, "<>`*") {
			t.Fatalf("1 行でない、または書式の文字が残る: %q", got)
		}
		by := newByCheck(in)
		want := 0
		for _, s := range []string{s1, s2, s3} {
			if s != "info" {
				want++
			}
		}
		if want == 0 {
			if by != "" {
				t.Fatalf("新規が無いのに内訳がある: %q", by)
			}
			return
		}
		sum, kinds := 0, 0
		for _, p := range strings.Split(by, "、") {
			kinds++
			name, n, ok := strings.Cut(p, " ")
			if !ok || name == "" {
				t.Fatalf("内訳の形: %q", by)
			}
			if name == "ほか" {
				continue
			}
			for _, r := range strings.TrimSuffix(name, "…") {
				if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_./-?", r)) {
					t.Fatalf("チェック名に識別子でない文字: %q", by)
				}
			}
			var k int
			if _, err := fmt.Sscanf(n, "%d", &k); err != nil {
				t.Fatalf("件数: %q", by)
			}
			sum += k
		}
		if kinds > maxNotifyChecks+1 {
			t.Fatalf("並びすぎ: %q", by)
		}
		if !strings.Contains(by, "ほか") && sum != want {
			t.Fatalf("件数の合計 %d が新規 %d と違う: %q", sum, want, by)
		}
	})
}

// 報告の後に同じ重大度で証拠が増えた still_open (evidence_grown) と、片付け済みのまま黙った観測 (settled_seen) は、
// 通知の数に入れず、件数の 1 行だけを出す (ADR 0103 の 4 節)。
func TestMinorCountsEvidence(t *testing.T) {
	in := runInput("high", nf("a", "root_usage", "critical"))
	r := in.Run
	g := nf("g", "user_multi_source", "high")
	g.EvidenceGrown = true
	r.Findings.StillOpen = []schema.Finding{g, nf("s", "user_multi_source", "high")}
	ar := nf("r", "ecs_exec", "high")
	ar.EvidenceGrown = true
	r.AlreadyReported = []schema.Finding{ar}
	r.Summary.SettledSeen = 3
	got := strings.Join(minorCounts(in), " | ")
	if got != "本日報告済み 1 件 | 報告の後に証拠が増えた 2 件 (通知しない) | 片付け済みのまま 3 件 (同じ証拠)" {
		t.Fatalf("minorCounts: %s", got)
	}
	if strings.Join(minorCounts(runInput("high")), "|") != "" {
		t.Fatal("0 件なら出さない")
	}
}
