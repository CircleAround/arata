package config

import (
	"strings"
	"testing"
)

// user_multi_source.benign_writes (ADR 0186) の設定。値はすべて架空。

const (
	benignDefs = "  schedule_create: [{ methods: [POST], paths: [/schedules], any_extension: true }]\n" +
		"  schedule_update: [{ methods: [PUT, PATCH], paths: ['/schedules/:id'], any_extension: true }]\n" +
		"  slot_create: [{ methods: [POST], paths: [/slots] }]\n" +
		"  email: [{ methods: [PATCH], paths: [/account/email] }]\n"
	benignInactive = "  user_inactive_access: { sources: [app], states: [withdrawn], after_reset: { email_change: [email] } }\n"
	benignRepeat   = "  write_repeat: { sources: [app] }\n"
	benignMulti    = "  user_multi_source: { sources: [app], high_countries: 3, high_orgs: 8, high_hosting: true, benign_writes: [schedule_create, schedule_update, slot_create] }\n"
)

func TestBenignWrites(t *testing.T) {
	cfg, err := payLoad(t, benignDefs, benignInactive+benignRepeat+benignMulti)
	if err != nil {
		t.Fatal(err)
	}
	for ep, want := range map[string]string{
		"POST /schedules":           "schedule_create",
		"POST /schedules.json":      "schedule_create",
		"POST /schedules.json.exe":  "",
		"POST /schedules/:id":       "",
		"POST /schedules/.json":     "",
		"PATCH /schedules/:id":      "schedule_update",
		"PATCH /schedules/.json":    "schedule_update", // /schedules/123.json は、数字が落ちてこの形になる
		"PATCH /schedules/:x":       "",
		"PATCH /schedules/:id/more": "",
		"DELETE /schedules/:id":     "",
		"POST /slots":               "slot_create",
		"POST /slots.json":          "", // any_extension を書いていない
		"POST /messages":            "",
		"壊れた口":                      "",
		"":                          "",
	} {
		if got := cfg.Checks.UserMultiSource.BenignWriteOf(ep); got != want {
			t.Errorf("%s: %q, want %q", ep, got, want)
		}
	}
	// 空の並び (雛形の値) は、書かないのと同じ。材料の設定も要らない
	cfg, err = payLoad(t, "", "  user_multi_source: { sources: [app], benign_writes: [] }\n")
	if err != nil || len(cfg.Checks.UserMultiSource.BenignWrites) != 0 {
		t.Errorf("空: %v", err)
	}
	// 書かなければ何も足さない
	if u := DefaultChecks().UserMultiSource; u.BenignUse != nil || u.BenignWriteOf("POST /schedules") != "" {
		t.Errorf("%+v", u)
	}
}

func TestBenignWritesErrors(t *testing.T) {
	use := func(name string) string {
		return strings.Replace(benignMulti, "[schedule_create, schedule_update, slot_create]", name, 1)
	}
	all := benignInactive + benignRepeat
	path := func(m, p string) string {
		return "  one: [{ " + m + "paths: ['" + p + "'] }]\n  email: [{ methods: [PATCH], paths: [/account/email] }]\n"
	}
	for _, c := range []struct{ name, defs, checks, want string }{
		{"無い名前", benignDefs, all + use("[nothing]"), "no endpoint or endpoint group"},
		{"ソースが無い", benignDefs, all + strings.Replace(benignMulti, "sources: [app], ", "", 1), "exactly one source"},
		{"ホスティングを見ない", benignDefs, all + strings.Replace(benignMulti, "high_hosting: true, ", "", 1), "high_hosting: true"},
		{"write_repeat が無い", benignDefs, benignInactive + benignMulti, "write_repeat.sources"},
		{"after_reset が無い", strings.Split(benignDefs, "  email:")[0], "  user_inactive_access: { sources: [app], states: [withdrawn] }\n" + benignRepeat + benignMulti, "after_reset"},
		{"after_reset の口", benignDefs, all + use("[schedule_create, schedule_update, slot_create, email]"), "after_reset.email_change"},
		{"after_reset の広い口", strings.Replace(benignDefs, "/account/email", "/schedules/*", 1), all + benignMulti, "after_reset.email_change"},
		{"メソッドが無い", path("", "/schedules"), all + use("[one]"), "methods is required"},
		{"書き込みでない", path("methods: [POST, GET], ", "/schedules"), all + use("[one]"), "GET is not a write"},
		{"*", path("methods: [POST], ", "/schedules/*"), all + use("[one]"), "without * and digits"},
		{"**", path("methods: [POST], ", "/schedules/**"), all + use("[one]"), "without * and digits"},
		{"数字", path("methods: [POST], ", "/v1/schedules"), all + use("[one]"), "without * and digits"},
		{"伏せる語", path("methods: [POST], ", "/Averyveryverylongsegmentname"), all + use("[one]"), "can never match"},
	} {
		if _, err := payLoad(t, c.defs, c.checks); err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "benign_writes") {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// 2 つ目のソースの書き込みは見えないので、ソースは 1 つだけ
	cfg, err := payLoad(t, benignDefs, all+benignMulti)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Checks.UserMultiSource.Sources = []string{"app", "app2"}
	if err := cfg.validateBenignWrites(); err == nil || !strings.Contains(err.Error(), "exactly one source") {
		t.Errorf("ソースが 2 つ: %v", err)
	}
}
