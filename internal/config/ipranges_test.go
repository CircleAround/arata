package config

import (
	"path/filepath"
	"testing"
)

// ip_ranges (ADR 0095) は設定のファイルからの相対。書かなければ空 (引かない。暗黙の既定を持たない)。
func TestIPRangesPath(t *testing.T) {
	cfg, err := Load(write(t, minimal))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IPRanges != "" {
		t.Fatalf("not set must stay empty: %q", cfg.IPRanges)
	}
	path := write(t, minimal+"ip_ranges: ../../ip-ranges.tsv\n")
	cfg, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(filepath.Dir(filepath.Dir(filepath.Dir(cfg.Path))), "ip-ranges.tsv"); cfg.IPRanges != want {
		t.Fatalf("got %q, want %q", cfg.IPRanges, want)
	}
	cfg, err = Load(write(t, minimal+"ip_ranges: /srv/audit/ip-ranges.tsv\n"))
	if err != nil || cfg.IPRanges != "/srv/audit/ip-ranges.tsv" {
		t.Fatalf("absolute: %v %q", err, cfg.IPRanges)
	}
}
