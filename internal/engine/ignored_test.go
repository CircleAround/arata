package engine

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// 読み込みが使わない行 (ADR 0139) は、run が WARN を 1 行 (CONFIG_IGNORED) にまとめる。終了コードと判定は変えない。値は架空。
func TestRunWarnsConfigIgnored(t *testing.T) {
	h := newHarnessWith(t, "    format: nginx_access\n", "")
	// allowlist にもキーが null の行を足す (読み込み直す)
	if err := os.WriteFile(h.cfg.Allowlist, []byte("principals:\n  - arn: arn:aws:iam::"+acct+":role/Deploy\n    tags: [deploy]\n    ~: x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := h.open(t)
	if _, err := e.Run(context.Background(), "daily"); err != nil {
		t.Fatal(err)
	}
	var warns []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(h.stderr.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("stderr is not JSON lines: %q", line)
		}
		if m["code"] == CodeConfigIgnored {
			warns = append(warns, m)
		}
	}
	if len(warns) != 1 || warns[0]["level"] != "WARN" {
		t.Fatalf("CONFIG_IGNORED: %v", warns)
	}
	b, _ := json.Marshal(warns[0]["keys"])
	if string(b) != `["config: sources[0].format","allowlist: principals[0].~"]` {
		t.Fatalf("keys: %s", b)
	}

	// 無ければ出さない
	h = newHarness(t)
	if _, err := h.open(t).Run(context.Background(), "daily"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(h.stderr.String(), CodeConfigIgnored) {
		t.Fatalf("clean config: %s", h.stderr.String())
	}
}
