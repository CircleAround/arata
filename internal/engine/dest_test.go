package engine

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/ipranges"
	"github.com/CircleAround/arata/internal/record"
)

// dest_fanout の材料のつなぎ (ADR 0117)。値はすべて架空 (中継の範囲は私用の範囲を借りる)。

func TestDestPartKinds(t *testing.T) {
	src := config.Source{ID: "web", Kind: config.KindCloudWatchLogs, Format: config.FormatRequestLines, Yields: config.YieldsHTTPAccess}
	cfg := &config.Config{Sources: []config.Source{src}}
	if has(partKindsOf(cfg, src), record.KindHTTPDest) {
		t.Fatal("dest_fanout に書かないソースは http_dest を出さない")
	}
	cfg.Checks.DestFanout = config.DestFanout{Sources: []string{"web"}, Ops: []string{"reset_request"}}
	if !has(partKindsOf(cfg, src), record.KindHTTPDest) || !has(kindsOf(cfg, src), record.KindHTTPDest) {
		t.Fatal("dest_fanout のソースは D を時の部品で読み、http_dest を出す")
	}
}

func TestDestGroupKey(t *testing.T) {
	al, err := allowlist.Parse([]byte("source_ips:\n  - cidr: 192.0.2.0/25\n    note: office\nshared_sources:\n  - cidr: 198.51.100.0/24\n    note: carrier\n    approved_by: alice\n    approved_at: 2026-10-01\n"))
	if err != nil {
		t.Fatal(err)
	}
	sha := strings.Repeat("a", 64)
	tb, err := ipranges.Parse(strings.NewReader(ipranges.Header + "\n" +
		"#source\ticloud_relay\tfetched=2026-10-01\t2026-10-01\tegress-ip-ranges.csv\t" + sha + "\n" +
		"icloud_relay\tJP\t10.0.0.0/8\n"))
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC)
	f := destGroupKey(al, tb)
	for ip, want := range map[string]string{
		"192.0.2.10":         "",                // source_ips
		"198.51.100.7":       "",                // shared_sources
		"10.1.2.3":           "",                // 中継の出口 (事業者で 1 つにまとめない)
		"203.0.113.5":        "203.0.113.0/24",  // /24
		"::ffff:203.0.113.5": "203.0.113.0/24",  // IPv4 に写した IPv6 は IPv4
		"2001:db8:5::9":      "2001:db8:5::/64", // /64
	} {
		got, ok := f(netip.MustParseAddr(ip), at)
		if ok != (want != "") || got != want {
			t.Errorf("%s: %q %v, want %q", ip, got, ok, want)
		}
	}
	// allowlist も表も無ければ /24・/64 だけ
	if got, ok := destGroupKey(nil, nil)(netip.MustParseAddr("10.1.2.3"), at); !ok || got != "10.1.2.0/24" {
		t.Fatalf("allowlist も表も無い: %q %v", got, ok)
	}
}

// doctor: dest_fanout のソースは D を 1 本読む (dest_cost に読むプロファイルと 1 日分。D を要るチェックが無ければ「読まれない」)。
func TestDoctorDestCost(t *testing.T) {
	src := strings.Replace(requestLinesSource, "          set: { status: 404 }\n",
		"          set: { status: 404 }\n      dest:\n        regex: ' -- : \\[[A-Za-z0-9_@-]{1,255}\\] dest op=(?P<dest_op>[a-z_]{1,32}) h=(?P<dest_h>[0-9a-f]{4})$'\n", 1)
	h := newHarnessWith(t, src, "checks:\n  dest_fanout:\n    sources: [web]\n    ops: [reset_request, confirm_resend, login_failure]\n")
	h.logs.LogGroups = []string{"prod-app"}
	h.logs.On("ispresent", cwlogstest.Response{Rows: []map[string]string{cwlogstest.Rows("@message", "x", "arata_matched", "1")}})
	res := Doctor(context.Background(), h.cfg, h.deps, time.Hour)
	var row *DoctorRow
	for i, r := range res.Rows {
		if r.Source == "web" && r.Item == "dest_cost" {
			row = &res.Rows[i]
		}
	}
	if row == nil {
		t.Fatalf("dest_cost の行が無い: %+v", res.Rows)
	}
	for _, want := range []string{"dest_rows", "読まれない", "max_scan_gb が未設定"} {
		if !strings.Contains(row.Detail, want) {
			t.Errorf("dest_cost lacks %q: %+v", want, row)
		}
	}
}
