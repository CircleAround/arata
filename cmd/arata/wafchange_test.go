package main

import (
	"os"
	"strings"
	"testing"
)

// weakened を書いて changed を書かない設定は、config check が警告する (ADR 0180)。
func TestConfigCheckWAFChangeNotice(t *testing.T) {
	c := newCLI(t)
	b, _ := os.ReadFile(c.cfg)
	for waf, want := range map[string]bool{"{ weakened: high }": true, "{ weakened: high, changed: low }": false} {
		c.writeConfig(string(b) + "checks:\n  defense_evasion:\n    waf: " + waf + "\n")
		code := c.run("config", "check", "--config", c.cfg)
		if got := strings.Contains(c.stdout.String(), "weakened はありますが changed がありません"); code != 0 || got != want {
			t.Errorf("%s: exit %d\n%s", waf, code, c.stdout)
		}
	}
}
