package engine

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/allowlist"
)

// クラウドの事業者の範囲 (ADR 0095)。値はすべて架空。実 AWS には接続しない。
const testRangesBody = "# arata ip_ranges 1\n" +
	"#source\taws\tsyncToken=1 createDate=2026-10-01-00-00-00\t2026-10-01\tip-ranges.json\taaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n" +
	"#source\toci\tlast_updated_timestamp=2026-07-01T00:00:00\t2026-07-01\tpublic_ip_ranges.json\tbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n" +
	"aws\tap-northeast-1\t198.51.100.0/24\n" +
	"oci\tap-tokyo-1\t2001:db8:10::/48\n"

func writeRanges(t *testing.T, h *harness, body string) {
	t.Helper()
	p := filepath.Join(filepath.Dir(h.cfg.Path), "ip-ranges.tsv")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	h.cfg.IPRanges = p
}

func TestOpenIPRangesInvalid(t *testing.T) {
	for name, body := range map[string]string{"missing": "", "broken": "not a ranges file\n"} {
		h := newHarness(t)
		writeRanges(t, h, body)
		if name == "missing" {
			_ = os.Remove(h.cfg.IPRanges)
		}
		_, err := Open(h.cfg, h.deps)
		var xe *ExitError
		if !errors.As(err, &xe) || xe.Code != CodeConfigInvalid {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestRunRecordsIPRangesVersions(t *testing.T) {
	h := newHarness(t)
	writeRanges(t, h, testRangesBody)
	e := h.open(t)
	r, err := e.Run(t.Context(), "daily")
	if err != nil {
		t.Fatal(err)
	}
	got := r.Report.Coverage.IPRanges
	if len(got) != 2 || got[0].Provider != "aws" || got[0].Date != "2026-10-01" || got[1].Provider != "oci" || got[1].SHA256 != strings.Repeat("b", 64) ||
		got[0].Version != "syncToken=1 createDate=2026-10-01-00-00-00" || got[0].File != "ip-ranges.json" {
		t.Fatalf("coverage.ip_ranges: %+v", got)
	}
	last, err := e.Store().LastRun(t.Context(), "daily", nil)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := last.Stats["ip_ranges"].([]any)
	if !ok || len(st) != 2 || st[0].(map[string]any)["provider"] != "aws" || st[1].(map[string]any)["date"] != "2026-07-01" {
		t.Fatalf("stats: %#v", last.Stats["ip_ranges"])
	}

	// 書かなければ引かず、版も出さない (「引いていない」と「当たらない」を分ける)
	h2 := newHarness(t)
	e2 := h2.open(t)
	r2, err := e2.Run(t.Context(), "daily")
	if err != nil {
		t.Fatal(err)
	}
	if r2.Report.Coverage.IPRanges != nil {
		t.Fatalf("not configured: %+v", r2.Report.Coverage.IPRanges)
	}
	last2, _ := e2.Store().LastRun(t.Context(), "daily", nil)
	if _, ok := last2.Stats["ip_ranges"]; ok {
		t.Fatal("not configured: stats has ip_ranges")
	}
}

// approve --shared は、足す範囲がクラウドの範囲と重なれば --allow-cloud を求める (ADR 0095 の 5 節)。
func TestApproveSharedCloud(t *testing.T) {
	h := newHarness(t)
	writeRanges(t, h, testRangesBody)
	e := h.open(t)
	sharedFinding(t, e, "f00000000001", "rate_limited_ip", "198.51.100.7", nil)
	sharedFinding(t, e, "f00000000002", "login_bruteforce", "2001:db8:10::5", nil)
	sharedFinding(t, e, "f00000000003", "rate_limited_ip", "192.0.2.7", nil)
	before, _ := os.ReadFile(h.cfg.Allowlist)
	for _, id := range []string{"f00000000001", "f00000000002"} {
		_, err := e.Approve(t.Context(), id, ApproveOptions{Shared: true, Note: "n"})
		if err == nil || !strings.Contains(err.Error(), "cloud provider") || !strings.Contains(err.Error(), "--allow-cloud") {
			t.Fatalf("%s: %v", id, err)
		}
	}
	if after, _ := os.ReadFile(h.cfg.Allowlist); string(after) != string(before) {
		t.Fatal("allowlist changed without --allow-cloud")
	}
	if _, err := e.Approve(t.Context(), "f00000000001", ApproveOptions{Shared: true, Note: "n", AllowCloud: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Approve(t.Context(), "f00000000003", ApproveOptions{Shared: true, Note: "n"}); err != nil {
		t.Fatalf("not cloud: %v", err)
	}
	b, _ := os.ReadFile(h.cfg.Allowlist)
	l, err := allowlist.Parse(b)
	if err != nil || len(l.SharedSources) != 2 {
		t.Fatalf("shared_sources: %v %+v", err, l)
	}
	if !strings.Contains(h.stderr.String(), "cloud provider") {
		t.Fatalf("--allow-cloud must still show that the IP is in a cloud range: %s", h.stderr)
	}
	// --allow-cloud は --shared と一緒にだけ
	if _, err := e.Approve(t.Context(), "f00000000002", ApproveOptions{Note: "n", AllowCloud: true}); err == nil {
		t.Fatal("--allow-cloud without --shared must fail")
	}
}
