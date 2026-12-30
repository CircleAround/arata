package engine

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/codes"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
)

// signup_burst のパスで数える形 (ADR 0098 の 3 節・5 節)。値はすべて架空。実 AWS には接続しない。
// web (nginx) は時の単位で読まないソース。daily が形式の集計と B を、hourly は B だけを読む。

const signupProfiles = `  hourly:
    window: 1h
    min_severity: high
    checks: [root_usage, signup_burst]
  sdaily:
    window: 24h
    checks: [default-daily, signup_burst]
endpoints:
  signup: [{ methods: [POST], paths: [/users] }]
checks:
  signup_burst:
    path_sources: [web]
    endpoints: [signup]
    success_statuses: [201]
`

func signupQueryCount(h *harness) int {
	n := 0
	for _, q := range h.logs.Queries() {
		if strings.Contains(q, "as signup_hits") {
			n++
		}
	}
	return n
}

func TestSignupBurstAcrossProfiles(t *testing.T) {
	h := newHarnessWith(t, nginxSource, signupProfiles)
	ctx := context.Background()
	h.logs.On("as lines_total", linesRows("2026-10-21", 1000, 950))
	h.logs.On("as http_hits", cwlogstest.Response{})
	// 02:10 に 4 件、08:20 に 2 件 (どちらも同じ送り元)。B は時ごとに流れ、その時の行だけが残る
	h.logs.On("as signup_hits", cwlogstest.Response{Rows: []map[string]string{
		cwlogstest.Rows("t", "2026-10-21 02:10:00.000", "ip", "198.51.100.7", "signup_hits", "4"),
		cwlogstest.Rows("t", "2026-10-21 08:20:00.000", "ip", "198.51.100.8", "signup_hits", "3"),
	}})
	e := h.open(t)

	// daily: 形式の集計と、B を窓の始まりの日の頭 (10-20 00:00) から読み終えた時 (09:00 − 5m を切り捨てた 08:00 の前) まで
	r, err := e.Run(ctx, "sdaily")
	if err != nil {
		t.Fatal(err)
	}
	if n := signupQueryCount(h); n != 32 {
		t.Fatalf("daily signup queries = %d, want 32 (10-20 00:00〜10-21 07:00)", n)
	}
	if got := classes(r.Report); got["signup_burst/198.51.100.7|2026-10-21"] != "new" || got["signup_burst/198.51.100.8|2026-10-21"] != "" {
		t.Fatalf("daily findings: %v", got)
	}
	covered, _, err := e.latestPositions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pos := covered["web"]

	// hourly (90 分後): B の 08:00 と 09:00 の時だけを流す。形式の集計は流さず、解釈率も出さない。web の位置は動かさず、追いつきの警告も出さない
	h.now = h.now.Add(90 * time.Minute)
	before, beforeSignup := len(h.logs.Started), signupQueryCount(h)
	r, err = e.Run(ctx, "hourly")
	if err != nil {
		t.Fatal(err)
	}
	if n := signupQueryCount(h) - beforeSignup; n != 2 || len(h.logs.Started)-before != 2 {
		t.Fatalf("hourly queries: signup %d, all %d", n, len(h.logs.Started)-before)
	}
	if len(r.Report.Coverage.Formats) != 0 {
		t.Fatalf("hourly must not report format coverage: %+v", r.Report.Coverage.Formats)
	}
	if got := classes(r.Report); got["signup_burst/198.51.100.8|2026-10-21"] != "new" {
		t.Fatalf("hourly findings: %v", got)
	}
	covered, _, err = e.latestPositions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !covered["web"].Equal(pos) {
		t.Fatalf("hourly moved the position of web: %v -> %v", pos, covered["web"])
	}
	if s := h.stderr.String(); strings.Contains(s, `"code":"`+codes.SourceCatchup+`","source":"web"`) {
		t.Fatalf("hourly must not catch up web:\n%s", s)
	}

	// 次の daily: 形式の集計は前の位置から読み、B は読んでいない時だけを読む
	h.now = h.now.Add(24 * time.Hour)
	beforeSignup = signupQueryCount(h)
	if _, err := e.Run(ctx, "sdaily"); err != nil {
		t.Fatal(err)
	}
	if n := signupQueryCount(h) - beforeSignup; n != 24 {
		t.Fatalf("second daily signup queries = %d, want 24 (09:00〜翌 08:00)", n)
	}
}

// 取得の回 (collect --incremental): 日の頭から読み直すソースは B だけを読み、形式の集計は流さず、位置も動かさない。
// 後の daily は、取得の回が読んだ時を読み直さない。
func TestSignupBurstIncremental(t *testing.T) {
	h := newHarnessWith(t, nginxSource, signupProfiles)
	ctx := context.Background()
	h.logs.On("as lines_total", linesRows("2026-10-21", 1000, 950))
	h.logs.On("as http_hits", cwlogstest.Response{})
	h.logs.On("as signup_hits", cwlogstest.Response{})
	e := h.open(t)

	cr, err := e.CollectIncremental(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cr.SourcesOK, ",") != "trail,web" || len(cr.Formats) != 0 {
		t.Fatalf("incremental: %+v", cr)
	}
	// 位置が無い: 最も長い窓 (24h) の始まりの日の頭 (10-20 00:00) から、読み終えた時 (08:00 の前) まで
	if n := signupQueryCount(h); n != 32 || len(h.logs.Started) != 32 {
		t.Fatalf("incremental queries: signup %d, all %d", n, len(h.logs.Started))
	}
	covered, _, err := e.latestPositions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := covered["web"]; ok {
		t.Fatalf("incremental set the position of web: %v", covered["web"])
	}

	h.now = h.now.Add(5 * time.Minute)
	if _, err := e.Run(ctx, "sdaily"); err != nil {
		t.Fatal(err)
	}
	// 09:05 の daily: 新しく読めるようになった 08:00 の時だけ
	if n := signupQueryCount(h); n != 33 {
		t.Fatalf("daily signup queries = %d, want 33 (08:00 only)", n)
	}
	if len(h.logs.Started) == 33 {
		t.Fatal("daily must still run the format aggregates")
	}
}

// doctor: B を Insights が受理するかを queries の行で確かめ、費用 (時ごとに 1 本、1 日に読むのは 1 日分) を signup_cost の行に出す。
func TestDoctorSignupBurst(t *testing.T) {
	h := newHarnessWith(t, nginxSource, signupProfiles)
	h.logs.LogGroups = []string{"/app/nginx"}
	h.logs.On("ispresent", cwlogstest.Response{Rows: []map[string]string{cwlogstest.Rows("@message", "x", "arata_matched", "1")}})
	res := Doctor(context.Background(), h.cfg, h.deps, time.Hour)
	rows := map[string]DoctorRow{}
	for _, r := range res.Rows {
		rows[r.Source+"/"+r.Item] = r
	}
	if r := rows["web/queries"]; r.Status != DoctorOK || !strings.Contains(r.Detail, "signup_paths") {
		t.Fatalf("web queries: %+v", r)
	}
	r := rows["web/signup_cost"]
	for _, want := range []string{"hourly", "sdaily", "1 時間ずつ", "1 日分", "max_scan_gb が未設定"} {
		if !strings.Contains(r.Detail, want) {
			t.Errorf("signup_cost lacks %q: %+v", want, r)
		}
	}
	if r.Status != DoctorWarn {
		t.Fatalf("signup_cost: %+v", r)
	}
}
