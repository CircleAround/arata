package engine

import (
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// endpoint_denied_spike の材料のつなぎ (ADR 0112)。値はすべて架空。

func TestDeniedPartKinds(t *testing.T) {
	src := config.Source{ID: "web", Kind: config.KindCloudWatchLogs, Format: config.FormatNginxAccess, Yields: config.YieldsHTTPAccess}
	cfg := &config.Config{Sources: []config.Source{src}}
	if has(partKindsOf(cfg, src), record.KindHTTPDenied) {
		t.Fatal("束を書かないソースは http_denied を出さない")
	}
	cfg.Checks.EndpointDeniedSpike = config.EndpointDeniedSpike{Sources: []string{"web"}, Statuses: []int{401},
		Groups: []config.DeniedGroup{{Name: "login", Paths: []string{"/users/sign_in"}}}}
	if !has(partKindsOf(cfg, src), record.KindHTTPDenied) || !has(kindsOf(cfg, src), record.KindHTTPDenied) {
		t.Fatal("束を書いたソースは B を時の部品で読み、http_denied を出す")
	}
}

func has(l []record.Kind, k record.Kind) bool {
	for _, x := range l {
		if x == k {
			return true
		}
	}
	return false
}

func TestDeniedSourceKey(t *testing.T) {
	al, err := allowlist.Parse([]byte("source_ips:\n  - cidr: 192.0.2.0/25\n    note: office\nshared_sources:\n  - cidr: 198.51.100.0/24\n    note: carrier\n    approved_by: alice\n    approved_at: 2026-10-01\n"))
	if err != nil {
		t.Fatal(err)
	}
	f := deniedSourceKey(al)
	at := time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC)
	for ip, want := range map[string]string{"192.0.2.10": "", "198.51.100.7": "198.51.100.0/24", "203.0.113.5": "203.0.113.5"} {
		got, ok := f(ip, at)
		if ok != (want != "") || got != want {
			t.Errorf("%s: %q %v", ip, got, ok)
		}
	}
	if deniedSourceKey(nil) != nil {
		t.Fatal("allowlist が無ければ IP そのもの (nil)")
	}
}
