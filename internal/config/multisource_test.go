package config

import (
	"strings"
	"testing"
	"time"
)

// user_multi_source (同じ利用者の 1 時間の多数の広い送り元。ADR 0099) の設定。値はすべて架空。

const multiChecks = "  user_multi_source:\n    sources: [web]\n"

func TestUserMultiSourceDefaults(t *testing.T) {
	c := DefaultChecks().UserMultiSource
	// sources は既定で空 (読まない。ADR 0014)。閾値は ADR 0099 の 4 節の値で、雛形が書き出す
	if len(c.Sources) != 0 || c.HighWide != 5 || c.CriticalWide != 4 || c.NewWithin != "24h" || c.NewWithinDuration() != 24*time.Hour {
		t.Fatalf("%+v", c)
	}
}

func TestUserMultiSourceConfig(t *testing.T) {
	cfg, err := Load(write(t, logsSource(railsRequest+actorStateBlock)+"checks:\n"+multiChecks+"    high_wide: 6\n    critical_wide: 3\n    new_within: 12h\n"))
	if err != nil {
		t.Fatal(err)
	}
	c := cfg.Checks.UserMultiSource
	if !c.Covers("web") || c.Covers("trail") || c.HighWide != 6 || c.CriticalWide != 3 || c.NewWithinDuration() != 12*time.Hour {
		t.Fatalf("%+v", c)
	}
}

func TestUserMultiSourceInvalid(t *testing.T) {
	src := railsRequest + actorStateBlock
	noState := railsRequest + "      user_id:\n        from: app_line\n        regex: '" + ` -- : \[[A-Za-z0-9_@-]{1,255}\] actor kind=(?P<user_kind>[a-z_]{1,32}) id=(?P<user_id>[A-Za-z0-9_-]{1,64})$` + "'\n"
	for _, c := range []struct{ name, src, checks, want string }{
		{"知らないソース", src, strings.Replace(multiChecks, "[web]", "[nope]", 1), `source "nope" is not defined`},
		{"同じソースを 2 回", src, strings.Replace(multiChecks, "[web]", "[web, web]", 1), "twice"},
		{"user_state を取り出さない", noState, multiChecks, "user_state"},
		{"critical_wide が high_wide より大きい", src, multiChecks + "    high_wide: 4\n    critical_wide: 5\n", "critical_wide"},
		{"critical_wide が 3 より小さい", src, multiChecks + "    critical_wide: 2\n", "critical_wide"},
		{"high_wide が大きすぎる", src, multiChecks + "    high_wide: 100\n", "high_wide"},
		{"new_within が時の単位でない", src, multiChecks + "    new_within: 90m\n", "new_within"},
		{"new_within が長すぎる", src, multiChecks + "    new_within: 8d\n", "new_within"},
	} {
		_, err := Load(write(t, logsSource(c.src)+"checks:\n"+c.checks))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want error containing %q", c.name, err, c.want)
		}
	}
}

// 収集の条件 (日の値の形を決める) と判定だけのパラメータ (ADR 0099 の 4 節・8 節)。
func TestUserMultiSourceParams(t *testing.T) {
	for _, k := range []string{"sources", "new_within"} {
		if !CollectionParams[k] {
			t.Errorf("%s は収集の条件", k)
		}
	}
	for _, k := range []string{"high_wide", "critical_wide"} {
		if CollectionParams[k] {
			t.Errorf("%s は判定だけ", k)
		}
	}
}

// retention.ip_user_days (IP ごとの利用者の数。ADR 0099 の 7 節): 既定 15d。止める案の根拠 (評価する日の前の 14 日) に要る長さより短くできない。
func TestIPUserDaysRetention(t *testing.T) {
	if DefaultRetention.IPUserDaysRaw != "15d" {
		t.Fatalf("既定: %q", DefaultRetention.IPUserDaysRaw)
	}
	cfg, err := Load(write(t, logsSource(railsRequest+actorStateBlock)+"retention:\n  ip_user_days: 30d\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Retention.IPUserDays != 30*24*time.Hour || cfg.Retention.IPUserDaysDays() != 30 {
		t.Fatalf("%v", cfg.Retention.IPUserDays)
	}
	for _, c := range []struct{ name, body, want string }{
		{"14 日の根拠より短い", "retention:\n  ip_user_days: 14d\n", "retention.ip_user_days"},
		{"日の単位でない", "retention:\n  ip_user_days: 400h\n", "ip_user_days"},
	} {
		_, err := Load(write(t, logsSource(railsRequest+actorStateBlock)+c.body))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want error containing %q", c.name, err, c.want)
		}
	}
}

// relay_ranges (中継の出口をまとめて数える。ADR 0104): 既定を持たない (false。雛形が true を書く)。判定だけ。
func TestUserMultiSourceRelayRanges(t *testing.T) {
	if DefaultChecks().UserMultiSource.RelayRanges || DefaultChecks().UserInactiveAccess.RelayRanges {
		t.Fatal("relay_ranges has no default")
	}
	cfg, err := Load(write(t, logsSource(railsRequest+actorStateBlock)+"checks:\n"+multiChecks+"    relay_ranges: true\n"+inactiveChecks+"    relay_ranges: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Checks.UserMultiSource.RelayRanges || !cfg.Checks.UserInactiveAccess.RelayRanges {
		t.Fatalf("%+v %+v", cfg.Checks.UserMultiSource, cfg.Checks.UserInactiveAccess)
	}
	if CollectionParams["relay_ranges"] {
		t.Error("relay_ranges は判定だけ")
	}
}
