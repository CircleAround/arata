package config

import (
	"strings"
	"testing"
)

// 凍結の行 (request.suspension。ADR 0106 の 2 節) の設定。値はすべて架空。

const suspensionRegex = ` -- : \[[A-Za-z0-9_@-]{1,255}\] suspension action=(?P<susp_action>[a-z_]{1,32}) id=(?P<susp_id>[A-Za-z0-9_-]{1,64}) by=(?P<susp_by_kind>[a-z_]{1,32}):(?P<susp_by_id>[A-Za-z0-9_-]{1,64})$`

func suspensionBlock(regex string) string {
	return "      suspension:\n        regex: '" + regex + "'\n"
}

func TestRequestSuspension(t *testing.T) {
	cfg, err := Load(write(t, logsSource(railsRequest+actorStateBlock+suspensionBlock(suspensionRegex))))
	if err != nil {
		t.Fatal(err)
	}
	s := cfg.Sources[len(cfg.Sources)-1]
	g, err := s.Request.SuspensionGroups()
	if err != nil || strings.Join(g, ",") != "susp_action,susp_id,susp_by_kind,susp_by_id" {
		t.Fatalf("suspension groups: %v %v", g, err)
	}
	// 書かなければ読まない
	if g, err := (&Request{}).SuspensionGroups(); g != nil || err != nil {
		t.Fatalf("書いていない suspension: %v %v", g, err)
	}
}

func TestRequestSuspensionInvalid(t *testing.T) {
	user := actorStateBlock
	for _, c := range []struct{ name, body, want string }{
		{"susp_action が無い", user + suspensionBlock(`suspension id=(?P<susp_id>\w+) by=(?P<susp_by_kind>\w+):(?P<susp_by_id>\w+)$`), "(?P<susp_action>"},
		{"susp_id が無い", user + suspensionBlock(`suspension action=(?P<susp_action>\w+) by=(?P<susp_by_kind>\w+):(?P<susp_by_id>\w+)$`), "(?P<susp_id>"},
		{"susp_by_kind が無い", user + suspensionBlock(`suspension action=(?P<susp_action>\w+) id=(?P<susp_id>\w+) by=\w+:(?P<susp_by_id>\w+)$`), "(?P<susp_by_kind>"},
		{"susp_by_id が無い", user + suspensionBlock(`suspension action=(?P<susp_action>\w+) id=(?P<susp_id>\w+) by=(?P<susp_by_kind>\w+):\w+$`), "(?P<susp_by_id>"},
		{"知らない名前", user + suspensionBlock(`suspension action=(?P<susp_action>\w+) id=(?P<susp_id>\w+) by=(?P<susp_by_kind>\w+):(?P<susp_by_id>\w+) ip=(?P<ip>\S+)$`), `unknown capture "ip"`},
		{"行末まで固定していない", user + suspensionBlock(`suspension action=(?P<susp_action>\w+) id=(?P<susp_id>\w+) by=(?P<susp_by_kind>\w+):(?P<susp_by_id>\w+)`), "must end with $"},
		{"regex が無い", user + "      suspension: {}\n", "regex is required"},
		// 凍結の数は http_user の日の値なので、ユーザー ID の取り方が要る
		{"user_id が無い", suspensionBlock(suspensionRegex), "request.suspension needs request.user_id"},
	} {
		_, err := Load(write(t, logsSource(railsRequest+c.body)))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want error containing %q", c.name, err, c.want)
		}
	}
}

// retention.suspension_open (ADR 0106 の 2 節) は日の単位。既定は 400 日 (user_last_seen と同じ)。
func TestRetentionSuspensionOpen(t *testing.T) {
	if DefaultRetention.SuspensionOpenRaw != "400d" {
		t.Fatalf("既定: %q", DefaultRetention.SuspensionOpenRaw)
	}
	cfg, err := Load(write(t, logsSource(railsRequest+actorStateBlock)+"retention:\n  suspension_open: 30d\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Retention.SuspensionOpenDays() != 30 {
		t.Fatalf("%v", cfg.Retention.SuspensionOpen)
	}
	if _, err := Load(write(t, logsSource(railsRequest+actorStateBlock)+"retention:\n  suspension_open: 36h\n")); err == nil || !strings.Contains(err.Error(), "retention.suspension_open must be whole days") {
		t.Fatalf("日の単位でない: %v", err)
	}
}

// checks.account_suspension (ADR 0106 の 2 節・7 節)。sources は既定で空 (ADR 0014)。閾値の既定は 7 節の仮の値。
func TestAccountSuspensionConfig(t *testing.T) {
	d := DefaultChecks().AccountSuspension
	if len(d.Sources) != 0 || d.Baseline.BaselineDays != 14 || d.Baseline.MinBaselineDays != 7 || d.Baseline.Factor != 3 || d.Baseline.MinCount != 5 ||
		d.APIKeyMinCount != 20 || d.OpenDays != 30 || d.MaxOpen != (MaxOpen{Admin: 50, APIKey: 50, System: 200, Other: 50}) {
		t.Fatalf("既定: %+v", d)
	}
	cfg, err := Load(write(t, logsSource(railsRequest+actorStateBlock+suspensionBlock(suspensionRegex))+
		"checks:\n  account_suspension:\n    sources: [web]\n    min_count: 8\n    max_open: { system: 10 }\n"))
	if err != nil {
		t.Fatal(err)
	}
	a := cfg.Checks.AccountSuspension
	if !a.Covers("web") || a.Covers("api") || a.Baseline.MinCount != 8 || a.MaxOpen.System != 10 || a.MaxOpen.Admin != 50 || a.MaxOpenFor("system") != 10 || a.MaxOpenFor("robot") != 50 {
		t.Fatalf("%+v", a)
	}
	for _, c := range []struct{ src, checks, want string }{
		{railsRequest + actorStateBlock, "  account_suspension:\n    sources: [web]\n", "has no request.suspension"},
		{railsRequest + actorStateBlock + suspensionBlock(suspensionRegex), "  account_suspension:\n    sources: [nope]\n", "nope"},
		{railsRequest + actorStateBlock + suspensionBlock(suspensionRegex), "  account_suspension:\n    open_days: -1\n", "open_days"},
		{railsRequest + actorStateBlock + suspensionBlock(suspensionRegex), "  account_suspension:\n    max_open: { admin: -1 }\n", "max_open"},
	} {
		if _, err := Load(write(t, logsSource(c.src)+"checks:\n"+c.checks)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v", c.checks, err)
		}
	}
}
