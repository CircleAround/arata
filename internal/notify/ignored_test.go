package notify

import (
	"strings"
	"testing"
)

// キーが null の行は読み込みが黙って捨てる。止めずに Config.Ignored に残す (ADR 0139)。
func TestLoadConfigKeepsNullKeys(t *testing.T) {
	body := webhookScaffold() + "~: 1\n"
	c, err := LoadConfig(writeConfig(t, body))
	if err != nil {
		t.Fatal(err)
	}
	line := strings.Count(body, "\n")
	if len(c.Ignored) != 1 || c.Ignored[0].Line != line || c.Ignored[0].Path != "~" {
		t.Fatalf("ignored: %+v (want line %d)", c.Ignored, line)
	}
	if c, err := LoadConfig(writeConfig(t, webhookScaffold())); err != nil || len(c.Ignored) != 0 {
		t.Fatalf("scaffold: %v %+v", err, c.Ignored)
	}
}
