package main

import (
	"os"
	"strings"
	"testing"
)

// 受けなくした書き方の設定のまま新しい版に上げると、どのコマンドも設定の誤りで止まる (ADR 0188)。黙って既定の動きに落ちない。
func TestOldFormsStopEveryCommand(t *testing.T) {
	c := newCLI(t)
	c.offline()
	b, err := os.ReadFile(c.cfg)
	if err != nil {
		t.Fatal(err)
	}
	for name, x := range map[string]struct{ from, to, want string }{
		"audit_account が無い": {"audit_account: none\n", "", "audit_account: none"},
		"audit_account が空":  {"audit_account: none\n", "audit_account: \"\"\n", "audit_account: none"},
		"region":            {"    kind: cloudtrail-lookup\n", "    kind: cloudtrail-lookup\n    region: eu-west-1\n", "regions: [eu-west-1]"},
		"region が空":         {"    kind: cloudtrail-lookup\n", "    kind: cloudtrail-lookup\n    region: \"\"\n", "write `regions:"},
	} {
		c.writeConfig(strings.Replace(string(b), x.from, x.to, 1))
		for _, args := range [][]string{{"config", "check"}, {"run", "--profile", "hourly"}, {"run", "--profile", "hourly", "--dry-run", "--out", t.TempDir()}, {"collect"}, {"init", "--window", "1d"}, {"doctor"}, {"review"}, {"profiles"}} {
			code := c.run(append(args, "-c", c.cfg)...)
			if out := c.stdout.String() + strings.ReplaceAll(c.stderr.String(), `\"`, `"`); code != 2 || strings.Join(c.codes(), ",") != "CONFIG_INVALID" || !strings.Contains(out, x.want) {
				t.Errorf("%s: %v: exit %d %v\n%s", name, args, code, c.codes(), out)
			}
		}
		// 差分は設定を緩く読むので、止まらずに見せる
		if code := c.run("config", "init", "--diff", "-c", c.cfg); code != 0 {
			t.Errorf("%s: config init --diff が止まる: %d", name, code)
		}
	}
	if _, err := os.Stat(c.dir + "/store"); err == nil {
		t.Error("止めたのにストアに書いた")
	}
}
