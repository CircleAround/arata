package main

import (
	"os"
	"strings"
	"testing"
)

// config check: user_watch (ADR 0144) を書いたのに国の表 (ip_orgs) が無ければ warn (止めない)。見張る利用者を書かなければ何も言わない。値はすべて架空。
func TestConfigCheckUserWatchOrgs(t *testing.T) {
	c := newCLI(t)
	c.offline()
	b, err := os.ReadFile(c.cfg)
	if err != nil {
		t.Fatal(err)
	}
	base := strings.Replace(string(b), "sources:\n", `sources:
  - id: app
    kind: cloudwatch-logs
    log_group: prod-app
    format: request_lines
    yields: http_user
    request:
      id: '\[(?P<request_id>[0-9a-f-]+)\]'
      lines:
        - { name: started, regex: 'Started (?P<method>[A-Z]+) "(?P<path>[^"]+)" for (?P<ip>\S+)' }
        - { name: completed, regex: 'Completed (?P<status>\d+)' }
      user_id: { from: app_line, regex: 'actor kind=(?P<user_kind>[a-z_]+) id=(?P<user_id>[0-9]+)(?: state=(?P<user_state>[a-z_]+))?$' }
`, 1) + "checks:\n  user_inactive_access: { sources: [app], states: [withdrawn] }\n"
	const warn = "warn  <dir>/config.yaml: user_watch cannot tell foreign sources without ip_orgs"
	for _, x := range []struct {
		watch string
		want  bool
	}{
		{"", false},
		{"  user_watch: { users: [{ user: 'admin:1001', max_requests: 2000 }], severity: high, countries: [JP], foreign_severity: high }\n", true},
	} {
		c.writeConfig(base + x.watch)
		if code := c.run("config", "check", "-c", c.cfg); code != 0 || strings.Contains(string(c.checkOut()), warn) != x.want {
			t.Fatalf("exit %d, want warn %v\n%s", code, x.want, c.checkOut())
		}
	}
}
