package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/iporgs"
	"github.com/CircleAround/arata/internal/report"
	"github.com/CircleAround/arata/internal/store"
)

// 送り元の組織と国 (ADR 0129) の、収集 → 窓の表 → 判定 → レポートの通し。値はすべて架空。実 AWS には接続しない。

const originProfiles = `  hourly:
    window: 1h
    min_severity: high
    checks: [root_usage, user_multi_source]
  sdaily:
    window: 24h
    checks: [default-daily, user_multi_source]
checks:
  user_multi_source:
    sources: [web]
    high_countries: 3
    high_orgs: 8
`

func originRangesBody() string {
	sha := strings.Repeat("a", 64)
	return "# arata ip_ranges 1\n" +
		"#source\taws\tsyncToken=1\t2026-10-01\tip-ranges.json\t" + sha + "\n" +
		"#source\tazure\tchangeNumber=1\t2026-10-01\tServiceTags_Public_20261001.json\t" + sha + "\n" +
		"#source\tgcp\tsyncToken=1\t2026-10-01\tcloud.json\t" + sha + "\n" +
		"#source\toci\tlast_updated_timestamp=2026-10-01T00:00:00\t2026-10-01\tpublic_ip_ranges.json\t" + sha + "\n" +
		"#source\ttor_exit\tfetched=2026-10-01\t2026-10-01\ttorbulkexitlist\t" + sha + "\n" +
		"aws\t\t198.51.100.0/24\nazure\t\t203.0.113.0/26\ngcp\t\t203.0.113.64/26\noci\t\t203.0.113.128/26\ntor_exit\t\t203.0.113.200/32\n"
}

// writeOrgs は 10.<n>.0.0/16 (n = 0..7) を会社 n とする表を置く。5 = US、6 = FR、ほかは JP。
func writeOrgs(t *testing.T, h *harness, month string) {
	t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n# %s\n", iporgs.Header, iporgs.Attribution)
	for _, d := range []string{iporgs.DatasetASN, iporgs.DatasetCountry} {
		fmt.Fprintf(&b, "#source\t%s\t%s\t%s-%s.csv.gz\t%s\n", d, month, d, month, strings.Repeat("c", 64))
	}
	b.WriteString("#names\n")
	for n := 0; n < 8; n++ {
		fmt.Fprintf(&b, "%d\tExample Org %d\n", 64500+n, n)
	}
	b.WriteString("#ipv4\n")
	for n, cc := range []string{"JP", "JP", "JP", "JP", "JP", "US", "FR", "JP"} {
		fmt.Fprintf(&b, "10.%d.0.0\t%d\t%s\n", n, 64500+n, cc)
	}
	b.WriteString("10.8.0.0\t\t\n#ipv6\n2001:db8::\t64500\tJP\n")
	p := filepath.Join(filepath.Dir(h.cfg.Path), "ip-orgs.tsv")
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	h.cfg.IPOrgs = p
}

// originHits は利用者 user が hour 時に会社 orgs の回線から 1 回ずつ使った行。
func originHits(user string, hour int, orgs ...int) []map[string]string {
	var out []map[string]string
	for i, n := range orgs {
		out = append(out, cwlogstest.Rows("t", fmt.Sprintf("2026-10-21 %02d:00:00.000", hour), "a_t", ms(hour, 5+i), "a_t2", ms(hour, 5+i),
			"ip", fmt.Sprintf("10.%d.0.1", n), "a_n", "2", "a_n_ok", "2", "user_kind", "user", "user_id", user))
	}
	return out
}

func originHarness(t *testing.T, rows ...[]map[string]string) *harness {
	t.Helper()
	h := newHarnessWith(t, activitySource, originProfiles)
	h.logs.On("as lines_total", userRows(userRow("1000", "rl_kind_2", "1", "user_kind", "user", "rl_users", "1", "rl_user_lines", "1", "rl_kind_user", "1000")))
	var all []map[string]string
	for _, r := range rows {
		all = append(all, r...)
	}
	h.logs.On("as a_n,", cwlogstest.Response{Rows: all})
	writeRanges(t, h, originRangesBody())
	return h
}

func findingOf(rep *report.Report, key string) *report.Finding {
	for _, l := range [][]report.Finding{rep.Findings.New, rep.Findings.Changed} {
		for i := range l {
			if l[i].Key == key {
				return &l[i]
			}
		}
	}
	return nil
}

func TestRunOriginNarrowsHigh(t *testing.T) {
	h := originHarness(t, originHits("90", 2, 0, 1, 2, 3, 4), originHits("91", 3, 0, 1, 2, 5, 6))
	writeOrgs(t, h, "2026-10")
	e := h.open(t)
	r, err := e.Run(context.Background(), "sdaily")
	if err != nil {
		t.Fatal(err)
	}
	home, abroad := findingOf(r.Report, "user:90|2026-10-21"), findingOf(r.Report, "user:91|2026-10-21")
	if home == nil || home.Severity != "medium" || abroad == nil || abroad.Severity != "high" {
		t.Fatalf("%+v\n%+v", home, abroad)
	}
	if got := r.Report.Coverage.IPOrgs; len(got) != 2 || got[0].Dataset != iporgs.DatasetASN || got[0].Month != "2026-10" || got[1].SHA256 != strings.Repeat("c", 64) {
		t.Fatalf("coverage.ip_orgs: %+v", got)
	}
	last, err := e.Store().LastRun(t.Context(), "sdaily", nil)
	if err != nil || last.Stats["ip_orgs"] == nil {
		t.Fatalf("stats: %+v (%v)", last, err)
	}
	// 使わない設定にしたら、次の収集で窓の表を空にする
	if rows, _ := e.Store().MultiWindows(t.Context(), "", ""); len(rows) == 0 {
		t.Fatal("窓が残っていない")
	}
	h.cfg.Checks.UserMultiSource.HighCountries, h.cfg.Checks.UserMultiSource.HighOrgs = 0, 0
	h.now = h.now.Add(time.Hour)
	if _, err = e.Run(context.Background(), "hourly"); err != nil {
		t.Fatal(err)
	}
	if rows, _ := e.Store().MultiWindows(t.Context(), "", ""); len(rows) != 0 {
		t.Fatalf("%+v", rows)
	}
}

// 国内だけの medium を daily が出した後、同じ日に複数の国の時が来れば、hourly が high を出す (開いていても、ack していても)。
func TestRunOriginEscalatesInHourly(t *testing.T) {
	for _, ack := range []bool{false, true} {
		h := originHarness(t, originHits("90", 2, 0, 1, 2, 3, 4), originHits("90", 9, 0, 1, 2, 5, 6))
		writeOrgs(t, h, "2026-10")
		e := h.open(t)
		const key = "user:90|2026-10-21"
		r, err := e.Run(context.Background(), "sdaily") // 09:00 まで
		if err != nil {
			t.Fatal(err)
		}
		f := findingOf(r.Report, key)
		if f == nil || f.Severity != "medium" {
			t.Fatalf("daily: %+v", f)
		}
		if ack {
			if _, err := e.SetStatus(t.Context(), f.ID, store.FindingAcked, time.Time{}, StatusOptions{Reason: "確かめた"}); err != nil {
				t.Fatal(err)
			}
		}
		h.now = h.now.Add(90 * time.Minute)
		if r, err = e.Run(context.Background(), "hourly"); err != nil {
			t.Fatal(err)
		}
		if f = findingOf(r.Report, key); f == nil || f.Severity != "high" || classes(r.Report)["user_multi_source/"+key] != "changed" {
			t.Fatalf("ack %v: hourly: %+v %v", ack, f, classes(r.Report))
		}
	}
}

// 表が古い・読めないとき、run は止めず、high のまま理由をレポートに出す (リードの 3 点目)。
func TestRunOriginFallbackShowsReason(t *testing.T) {
	for _, c := range []struct {
		name, month, want string
		breakIt           bool
	}{
		{name: "期限切れ", month: "2026-08", want: "組織と国の表 (ip_orgs) が古い"},
		{name: "先の月", month: "2026-11", want: "組織と国の表 (ip_orgs) が読めない"},
		{name: "壊れた表", month: "2026-10", want: "組織と国の表 (ip_orgs) が読めない", breakIt: true},
	} {
		h := originHarness(t, originHits("90", 2, 0, 1, 2, 3, 4))
		writeOrgs(t, h, c.month)
		if c.breakIt {
			if err := os.WriteFile(h.cfg.IPOrgs, []byte("not a table\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		r, err := h.open(t).Run(context.Background(), "sdaily")
		if err != nil {
			t.Fatalf("%s: run が止まった: %v", c.name, err)
		}
		f := findingOf(r.Report, "user:90|2026-10-21")
		if f == nil || f.Severity != "high" || !strings.Contains(f.Summary, c.want) {
			t.Fatalf("%s: %+v", c.name, f)
		}
		if md := r.Report.Markdown(); !strings.Contains(strings.Join(r.Report.Coverage.Notes, "\n"), c.want) || strings.Count(md, c.want) < 2 {
			t.Errorf("%s: 理由が report に無い: %q", c.name, r.Report.Coverage.Notes)
		}
		if (r.Report.Coverage.IPOrgs == nil) != (c.month == "2026-11" || c.breakIt) {
			t.Errorf("%s: coverage.ip_orgs %+v", c.name, r.Report.Coverage.IPOrgs)
		}
	}
}

func TestDoctorIPOrgs(t *testing.T) {
	row := func(h *harness) *DoctorRow {
		for _, r := range Doctor(context.Background(), h.cfg, h.deps, time.Hour).Rows {
			if r.Item == "ip_orgs" {
				return &r
			}
		}
		return nil
	}
	h := originHarness(t)
	if r := row(h); r == nil || r.Status != DoctorWarn || !strings.Contains(r.Detail, "ip_orgs") {
		t.Fatalf("書いていない: %+v", r)
	}
	for _, c := range []struct{ month, status, want string }{
		{"2026-10", DoctorOK, "2026-10"},
		{"2026-09", DoctorWarn, "あと 12 日"}, // 9/1 から 10/21 まで 50 日
		{"2026-08", DoctorWarn, "過ぎた"},
		{"2026-11", DoctorNG, "future"},
	} {
		writeOrgs(t, h, c.month)
		if r := row(h); r == nil || r.Status != c.status || !strings.Contains(r.Detail, c.want) {
			t.Errorf("%s: %+v", c.month, r)
		}
	}
	if r := row(newHarness(t)); r != nil {
		t.Errorf("使わない設定では行を出さない: %+v", r)
	}
}

// high_hosting を書けば、埋め込んだ一覧がチェックに渡る (渡らなければ hosting_unreadable で high に倒れる。ADR 0130)。
func TestRunOriginHosting(t *testing.T) {
	h := originHarness(t, originHits("90", 2, 0, 1, 2, 3, 4))
	writeOrgs(t, h, "2026-10")
	h.cfg.Checks.UserMultiSource.HighHosting = true
	r, err := h.open(t).Run(context.Background(), "sdaily")
	if err != nil {
		t.Fatal(err)
	}
	f := findingOf(r.Report, "user:90|2026-10-21")
	if f == nil || f.Severity != "medium" {
		t.Fatalf("%+v", f)
	}
	if o, _ := f.Data["origin"].(map[string]any); o["hosting"] != false {
		t.Fatalf("%+v", f.Data["origin"])
	}
}
