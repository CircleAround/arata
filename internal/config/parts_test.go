package config

import (
	"strings"
	"testing"
	"time"
)

// parts (ADR 0101 の 1 節): 時の部品の長さ。cloudwatch-logs だけで、15m か 1h。書かなければ今と同じ 1 時間。
func TestSourceParts(t *testing.T) {
	c, err := Load(write(t, hourlyLogs))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Sources[1].PartLength(); got != time.Hour {
		t.Errorf("default PartLength = %s", got)
	}
	c, err = Load(write(t, strings.Replace(hourlyLogs, "    collect: hourly\n", "    collect: hourly\n    parts: 15m\n", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Sources[1].PartLength(); got != 15*time.Minute {
		t.Errorf("PartLength = %s", got)
	}
	for name, tc := range map[string]struct{ old, new, want string }{
		"unknown value": {"    collect: hourly\n", "    parts: 30m\n", "parts \"30m\""},
		"not logs":      {"    kind: cloudtrail-lookup\n", "    kind: cloudtrail-lookup\n    parts: 15m\n", "parts is only for kind cloudwatch-logs"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(write(t, strings.Replace(hourlyLogs, tc.old, tc.new, 1))); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}
	// 1h と書いても今と同じ
	c, err = Load(write(t, strings.Replace(hourlyLogs, "    collect: hourly\n", "    parts: 1h\n", 1)))
	if err != nil || c.Sources[1].PartLength() != time.Hour {
		t.Fatalf("parts: 1h: %v", err)
	}
}
