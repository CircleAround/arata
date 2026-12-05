package allowlist

import (
	"strings"
	"testing"
	"time"
)

const clientYAML = `client_fingerprints:
  - ja4: t13d311100_eeeeeeeeeeee_ffffffffffff
    families: [browser]
    note: 表示の監視 (外形監視の事業者)
    approved_by: alice
    approved_at: 2026-12-05
    expires: 2027-06-05
  - ja4: t12d311100_eeeeeeeeeeee_ffffffffffff
    note: 社内の自動化 (全部の系統)
`

// client_fingerprints (ADR 0100 の 4 節): ブラウザ・アプリの UA を名乗る正規の道具。JA4 と系統の組で外す。families を省くと全部の系統。
func TestClientFingerprint(t *testing.T) {
	l, err := Parse([]byte(clientYAML))
	if err != nil {
		t.Fatal(err)
	}
	in := time.Date(2027, 6, 5, 23, 0, 0, 0, time.UTC)
	after := time.Date(2027, 6, 6, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		ja4, family string
		at          time.Time
		want        bool
	}{
		{"t13d311100_eeeeeeeeeeee_ffffffffffff", "browser", in, true},
		{"t13d311100_eeeeeeeeeeee_ffffffffffff", "browser", after, false}, // 期限日の終わりまで
		{"t13d311100_eeeeeeeeeeee_ffffffffffff", "app_ios", in, false},    // 書いた系統だけ
		{"t12d311100_eeeeeeeeeeee_ffffffffffff", "app_ios", after, true},  // families を省くと全部の系統
		{"t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb", "browser", in, false},
	} {
		if got := l.ClientFingerprintAllowed(c.ja4, c.family, c.at); got != c.want {
			t.Errorf("%s %s %s: %v", c.ja4, c.family, c.at, got)
		}
	}
	if e := l.Expiring(); len(e) != 1 || e[0].Section != "client_fingerprints" || e[0].Expires != "2027-06-05" || !strings.Contains(e[0].Subject, "t13d311100") {
		t.Fatalf("%+v", e)
	}
}

func TestClientFingerprintInvalid(t *testing.T) {
	for _, c := range []struct{ name, body, want string }{
		{"JA4 の形", "client_fingerprints:\n  - ja4: t13d\n    note: x\n", "ja4"},
		{"note が無い", "client_fingerprints:\n  - ja4: t13d311100_eeeeeeeeeeee_ffffffffffff\n", "note"},
		{"系統の名前の形", "client_fingerprints:\n  - ja4: t13d311100_eeeeeeeeeeee_ffffffffffff\n    families: [Browser!]\n    note: x\n", "families"},
		{"期限の形", "client_fingerprints:\n  - ja4: t13d311100_eeeeeeeeeeee_ffffffffffff\n    note: x\n    expires: 2027/06/05\n", "expires"},
	} {
		if _, err := Parse([]byte(c.body)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// 期限の切れた項目は config check が warn にする (ほかの節と同じ)。
func TestClientFingerprintCheckExpired(t *testing.T) {
	_, ps := Check([]byte(clientYAML), time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC))
	found := false
	for _, p := range ps {
		if p.Warn && strings.Contains(p.Msg, "client_fingerprints[0]") && strings.Contains(p.Msg, "expired") {
			found = true
		}
	}
	if !found {
		t.Fatalf("%+v", ps)
	}
}

// client_fingerprints も、b 部だけ (`*_<b>`)・a 部と b 部 (`<a>_<b>`) で書ける (ADR 0100 の追記。束で数えるので、外すのも束で)。
func TestClientFingerprintPatterns(t *testing.T) {
	l, err := Parse([]byte("client_fingerprints:\n  - ja4: '*_eeeeeeeeeeee'\n    families: [browser]\n    note: 監視\n  - ja4: t12d311100_dddddddddddd\n    note: 社内\n"))
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		fp, fam string
		want    bool
	}{
		{"t13d311100_eeeeeeeeeeee_ffffffffffff", "browser", true},
		{"t13d1516h2_eeeeeeeeeeee_cccccccccccc", "browser", true},
		{"t13d311100_eeeeeeeeeeee_ffffffffffff", "app_ios", false},
		{"t12d311100_dddddddddddd_cccccccccccc", "app_ios", true},
		{"t12d311101_dddddddddddd_cccccccccccc", "app_ios", false},
	} {
		if got := l.ClientFingerprintAllowed(c.fp, c.fam, at); got != c.want {
			t.Errorf("%s %s: %v", c.fp, c.fam, got)
		}
	}
	if _, err := Parse([]byte("client_fingerprints:\n  - ja4: '*'\n    note: x\n")); err == nil {
		t.Fatal("* must be rejected")
	}
}
