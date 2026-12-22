package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 書いてあるが読み込みが使わない行 (ADR 0139 の段 A) は warn の行 (CONFIG_IGNORED、行と場所)。終了コードは 0 のまま。値は架空。
func TestConfigCheckIgnored(t *testing.T) {
	c := newCLI(t)
	b, err := os.ReadFile(c.cfg)
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Replace(string(b), "    kind: cloudtrail-lookup\n", "    kind: cloudtrail-lookup\n    format: bogus\n", 1)
	c.writeConfig(body)
	if err := os.WriteFile(filepath.Join(c.dir, "allowlist.yaml"), []byte("~: 1\nprincipals: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := c.checkJSON(0)
	var got []string
	for _, r := range out.Rows {
		if r.Code == "CONFIG_IGNORED" {
			if r.Status != "warn" || r.Line == 0 {
				t.Fatalf("row: %+v", r)
			}
			got = append(got, r.Item+" "+r.Key)
		}
	}
	if !out.OK || strings.Join(got, ",") != "config sources[0].format,allowlist ~" {
		t.Fatalf("%v\n%+v", got, out.Rows)
	}
}
