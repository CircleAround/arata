package config

import (
	"fmt"
	"strings"
	"testing"
)

// long_activity (人には続けられない長さの連続した書き込み。ADR 0152)。値はすべて架空。sources が空なら判定しない (ADR 0014)。

func TestLongActivityDefaults(t *testing.T) {
	d := DefaultChecks().LongActivity
	if d.Enabled() || d.ActiveWrites != 20 || d.MinHours != 6 || len(d.ExemptUsers) != 0 || d.Covers("app") {
		t.Fatalf("既定: %+v", d)
	}
	d.Sources = []string{"app"}
	d.ExemptUsers = []UserExempt{{User: "user:42", Reason: "sync", Expires: "2026-10-21"}}
	if !d.Enabled() || !d.Covers("app") || d.Covers("web") || !d.Exempt("user:42", "2026-10-21") || d.Exempt("user:42", "2026-10-22") || d.Exempt("user:43", "2026-10-21") {
		t.Fatalf("%+v", d)
	}
	if err := d.validate(); err != nil {
		t.Fatal(err)
	}
}

func TestLongActivityLoad(t *testing.T) {
	src := loginSources(loginUserRegex)
	body := "  long_activity:\n    sources: [app]\n    active_writes: 30\n    min_hours: 8\n    exempt_users: [{ user: 'user:42', reason: 'sync', expires: '2027-03-31' }]\n"
	cfg, err := Load(write(t, src+watchAfter+body))
	if err != nil {
		t.Fatal(err)
	}
	l := cfg.Checks.LongActivity
	if !l.Enabled() || l.ActiveWrites != 30 || l.MinHours != 8 || fmt.Sprint(cfg.LongActivitySources()) != "[app]" {
		t.Fatalf("%+v %v", l, cfg.LongActivitySources())
	}
	one := "  long_activity: { sources: [app] }\n"
	for _, x := range []struct{ name, checks, want string }{
		{"A を流すソースが無い", one, "after_reset"},
		{"A が書き込みを数えない (after_reset が無い)", watchBase + one, "after_reset"},
		{"定義の無いソース", watchAfter + "  long_activity: { sources: [nope] }\n", "not defined"},
		{"同じソースが 2 つ", watchAfter + "  long_activity: { sources: [app, app] }\n", "twice"},
		{"書き込みの線が 0", watchAfter + "  long_activity: { sources: [app], active_writes: -1 }\n", "active_writes"},
		{"時の数が 1", watchAfter + "  long_activity: { sources: [app], min_hours: 1 }\n", "min_hours"},
		{"時の数が多すぎる", watchAfter + "  long_activity: { sources: [app], min_hours: 73 }\n", "min_hours"},
		{"期限の無い除外", watchAfter + "  long_activity: { sources: [app], exempt_users: [{ user: 'user:42', reason: 'sync' }] }\n", "expires"},
		{"理由の無い除外", watchAfter + "  long_activity: { sources: [app], exempt_users: [{ user: 'user:42', expires: '2027-03-31' }] }\n", "reason"},
		{"利用者の形", watchAfter + "  long_activity: { sources: [app], exempt_users: [{ user: '42', reason: 'sync', expires: '2027-03-31' }] }\n", "user"},
		{"sources が空でも値は確かめる", "  long_activity: { min_hours: 0, active_writes: 0, exempt_users: [{ user: 'x' }] }\n", "exempt_users"},
	} {
		if _, err := Load(write(t, src+x.checks)); err == nil || !strings.Contains(err.Error(), x.want) || !strings.Contains(err.Error(), "long_activity") {
			t.Errorf("%s: got %v, want error containing %q", x.name, err, x.want)
		}
	}
	// 稼働した時の線 (active_writes) と除外は、日の値の形を決めるのでプロファイルの overrides では変えられない。時の数は変えられる
	over := func(s string) string {
		return strings.Replace(src, "checks: [", "overrides: { long_activity: "+s+" }\n    checks: [", 1) + watchAfter + one
	}
	if _, err := Load(write(t, over("{ active_writes: 5 }"))); err == nil || !strings.Contains(err.Error(), "long_activity.active_writes") {
		t.Fatalf("overrides の active_writes: %v", err)
	}
	if _, err := Load(write(t, over("{ min_hours: 4 }"))); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(write(t, over("{ min_hours: 1 }"))); err == nil || !strings.Contains(err.Error(), "min_hours") {
		t.Fatalf("overrides の min_hours: %v", err)
	}
}

// 除外の検査は write_repeat と同じ (理由と期限が必須)。
func FuzzUserExempt(f *testing.F) {
	f.Add("user:42", "sync", "2027-03-31", "2026-10-21")
	f.Add("user:4|2", " ", "2027-13-01", "")
	f.Fuzz(func(t *testing.T, user, reason, expires, date string) {
		l := DefaultChecks().LongActivity
		l.ExemptUsers = []UserExempt{{User: user, Reason: reason, Expires: expires}}
		if l.validate() != nil {
			return
		}
		// 守る規則: 検査を通った除外は、形に合う利用者・空でない理由・日付の期限を持ち、日の値の key の区切りを含まない。期限の後の日には効かない
		if strings.ContainsAny(user, "|\n ") || strings.TrimSpace(reason) == "" || len(expires) != 10 {
			t.Fatalf("通ってはいけない除外: %q %q %q", user, reason, expires)
		}
		if l.Exempt(user, date) && date > expires {
			t.Fatalf("期限の後に効いた: %q > %q", date, expires)
		}
	})
}
