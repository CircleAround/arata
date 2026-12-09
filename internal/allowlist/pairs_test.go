package allowlist

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// 自アカウントの中の、呼び出し元 × 引き受け先のロールの組 (assume_pairs。ADR 0120)。
const pairSample = `
principals:
  - arn: arn:aws:iam::123456789012:user/carol
    note: 主体として承認済み (組とは別)
assume_pairs:
  - caller: arn:aws:iam::123456789012:user/alice
    roles: ["cdk-hnb659fds-deploy-role-123456789012-*", "cdk-hnb659fds-file-publishing-role-123456789012-*"]
    require_mfa: false
    note: cdk deploy のたびに bootstrap のロールを引き受ける
    approved_by: alice
    approved_at: 2026-12-09
  - caller_pattern: arn:aws:iam::123456789012:role/ops-*
    roles: ["ops/ReadOnly"]
    require_mfa: true
    note: 運用のロールから読み取りのロールへ
  - caller: arn:aws:iam::123456789012:user/bob
    roles: ["cdk-hnb659fds-lookup-role-123456789012-*"]
    require_mfa: false
    note: 期限付き
    expires: 2026-12-31
`

func TestAssumePair(t *testing.T) {
	l := load(t, pairSample)
	at := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	const alice = "arn:aws:iam::123456789012:user/alice"
	const deploy = "cdk-hnb659fds-deploy-role-123456789012-ap-northeast-1"
	cases := []struct {
		name         string
		caller, role string
		mfa          bool
		at           time.Time
		want         PairStatus
		subject      string
	}{
		{"組に当たる (MFA は要らない)", alice, deploy, false, at, PairApproved, "assume_pair:" + alice + " roles:cdk-hnb659fds-deploy-role-123456789012-*,cdk-hnb659fds-file-publishing-role-123456789012-*"},
		{"MFA があっても当たる", alice, deploy, true, at, PairApproved, "assume_pair:" + alice + " roles:cdk-hnb659fds-deploy-role-123456789012-*,cdk-hnb659fds-file-publishing-role-123456789012-*"},
		{"ほかのロールは組に無い", alice, "Admin", false, at, PairUnknown, ""},
		{"ロールは先頭から末尾まで一致", alice, "x" + deploy, false, at, PairUnknown, ""},
		{"ほかの呼び出し元は組に無い", "arn:aws:iam::123456789012:user/mallory", deploy, false, at, PairUnknown, ""},
		{"呼び出し元は完全一致 (前方一致では通さない)", alice + "2", deploy, false, at, PairUnknown, ""},
		{"caller_pattern + MFA あり", "arn:aws:iam::123456789012:role/ops-admin", "ops/ReadOnly", true, at, PairApproved, "assume_pair:arn:aws:iam::123456789012:role/ops-* roles:ops/ReadOnly require_mfa"},
		{"require_mfa の組に MFA なし (不明・混在を含む)", "arn:aws:iam::123456789012:role/ops-admin", "ops/ReadOnly", false, at, PairMFARequired, "assume_pair:arn:aws:iam::123456789012:role/ops-* roles:ops/ReadOnly require_mfa"},
		{"期限の日の終わりまで有効", "arn:aws:iam::123456789012:user/bob", "cdk-hnb659fds-lookup-role-123456789012-us-east-1", false, time.Date(2026, 12, 31, 23, 59, 0, 0, time.UTC), PairApproved, "assume_pair:arn:aws:iam::123456789012:user/bob roles:cdk-hnb659fds-lookup-role-123456789012-*"},
		{"期限を過ぎた", "arn:aws:iam::123456789012:user/bob", "cdk-hnb659fds-lookup-role-123456789012-us-east-1", false, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), PairExpired, "assume_pair:arn:aws:iam::123456789012:user/bob roles:cdk-hnb659fds-lookup-role-123456789012-*"},
		// principals で承認した主体でも、組に書いていなければ組には当たらない (別の節)
		{"principals の主体は組にならない", "arn:aws:iam::123456789012:user/carol", deploy, false, at, PairUnknown, ""},
		{"呼び出し元が空", "", deploy, false, at, PairUnknown, ""},
		{"ロールが空", alice, "", false, at, PairUnknown, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, st := l.AssumePair(c.caller, c.role, c.mfa, c.at)
			if st != c.want {
				t.Fatalf("status = %q, want %q", st, c.want)
			}
			if (e == nil) != (c.subject == "") || (e != nil && e.Subject() != c.subject) {
				t.Fatalf("entry = %+v, want %q", e, c.subject)
			}
		})
	}
	// 組は呼び出し元を主体として承認しない (new_principal などは今までどおり)
	if _, st := l.Principal(alice, at); st != StatusUnknown {
		t.Fatalf("組の呼び出し元が principals で %s になった", st)
	}
	if !l.HasAssumePair(alice, at) || l.HasAssumePair("arn:aws:iam::123456789012:user/mallory", at) {
		t.Fatal("HasAssumePair")
	}
	if l.HasAssumePair("arn:aws:iam::123456789012:user/bob", time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatal("期限切れの項目だけなら HasAssumePair は false")
	}
}

func TestAssumePairParseErrors(t *testing.T) {
	const ok = "    roles: [Admin]\n    require_mfa: false\n    note: n\n"
	cases := []struct{ name, body, want string }{
		{"呼び出し元が無い", "assume_pairs:\n  - roles: [Admin]\n    require_mfa: false\n    note: n\n", "exactly one of caller, caller_pattern, caller_account is required"},
		{"両方", "assume_pairs:\n  - caller: arn:aws:iam::123456789012:user/alice\n    caller_pattern: arn:aws:iam::123456789012:user/*\n" + ok, "exactly one of caller, caller_pattern, caller_account is required"},
		{"caller が ARN でない", "assume_pairs:\n  - caller: alice\n" + ok, "caller \"alice\""},
		{"caller に glob", "assume_pairs:\n  - caller: arn:aws:iam::123456789012:user/*\n" + ok, "caller \"arn:aws:iam::123456789012:user/*\""},
		{"caller が root", "assume_pairs:\n  - caller: arn:aws:iam::123456789012:root\n" + ok, "root"},
		{"caller_pattern のアカウントが glob", "assume_pairs:\n  - caller_pattern: arn:aws:iam::*:user/alice\n" + ok, "caller_pattern"},
		{"caller_pattern が全部", "assume_pairs:\n  - caller_pattern: \"arn:aws:iam::123456789012:*\"\n" + ok, "caller_pattern"},
		{"caller_pattern が種類だけ", "assume_pairs:\n  - caller_pattern: arn:aws:iam::123456789012:user/*\n" + ok, "caller_pattern"},
		{"caller_pattern が種類で始まらない (root に当たりうる)", "assume_pairs:\n  - caller_pattern: arn:aws:iam::123456789012:r*\n" + ok, "caller_pattern"},
		{"caller_pattern がサービスの外", "assume_pairs:\n  - caller_pattern: arn:aws:s3:::bucket/*\n" + ok, "caller_pattern"},
		{"roles が無い", "assume_pairs:\n  - caller: arn:aws:iam::123456789012:user/alice\n    require_mfa: false\n    note: n\n", "roles is required"},
		{"roles が空", "assume_pairs:\n  - caller: arn:aws:iam::123456789012:user/alice\n    roles: []\n    require_mfa: false\n    note: n\n", "roles is required"},
		{"roles が * だけ", "assume_pairs:\n  - caller: arn:aws:iam::123456789012:user/alice\n    roles: [\"*\"]\n    require_mfa: false\n    note: n\n", "roles[0]"},
		{"roles に ARN", "assume_pairs:\n  - caller: arn:aws:iam::123456789012:user/alice\n    roles: [\"arn:aws:iam::123456789012:role/Admin\"]\n    require_mfa: false\n    note: n\n", "roles[0]"},
		{"require_mfa が無い", "assume_pairs:\n  - caller: arn:aws:iam::123456789012:user/alice\n    roles: [Admin]\n    note: n\n", "require_mfa is required"},
		{"note が無い", "assume_pairs:\n  - caller: arn:aws:iam::123456789012:user/alice\n    roles: [Admin]\n    require_mfa: true\n", "note is required"},
		{"expires の形", "assume_pairs:\n  - caller: arn:aws:iam::123456789012:user/alice\n" + ok + "    expires: 2026/12/31\n", "expires"},
		{"知らないキー", "assume_pairs:\n  - caller: arn:aws:iam::123456789012:user/alice\n" + ok + "    account: \"123456789012\"\n", "field account not found"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse([]byte(c.body))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want …%s", err, c.want)
			}
			var ee *EntryError
			if !strings.Contains(c.want, "not found") && (!errors.As(err, &ee) || ee.Section != "assume_pairs") {
				t.Fatalf("EntryError の節が assume_pairs でない: %v", err)
			}
		})
	}
}

// config check: 重なる項目・期限切れ・principals で既に承認されていて効かない項目は warn。
func TestCheckAssumePairs(t *testing.T) {
	body := `principals:
  - arn: arn:aws:iam::123456789012:user/carol
assume_pairs:
  - caller: arn:aws:iam::123456789012:user/alice
    roles: [a, b]
    require_mfa: false
    note: n
  - caller: arn:aws:iam::123456789012:user/alice
    roles: [b, a]
    require_mfa: true
    note: n
  - caller: arn:aws:iam::123456789012:user/alice
    roles: [c]
    require_mfa: false
    note: n
    expires: 2026-01-31
  - caller: arn:aws:iam::123456789012:user/carol
    roles: [c]
    require_mfa: false
    note: n
`
	_, ps := Check([]byte(body), time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC))
	want := []Problem{
		{Line: 8, Warn: true, Msg: "assume_pairs[1]: duplicate of assume_pairs[0] (line 4)"},
		{Line: 12, Warn: true, Msg: "assume_pairs[2]: expired on 2026-01-31"},
		{Line: 17, Warn: true, Msg: "assume_pairs[3]: the caller is already approved by principals"},
	}
	if len(ps) != len(want) {
		t.Fatalf("got %+v", ps)
	}
	for i, w := range want {
		if ps[i].Line != w.Line || ps[i].Warn != w.Warn || !strings.Contains(ps[i].Msg, w.Msg) {
			t.Errorf("[%d] got %+v, want %+v", i, ps[i], w)
		}
	}
}

func TestExpiringAssumePairs(t *testing.T) {
	l := load(t, pairSample)
	var got []string
	for _, e := range l.Expiring() {
		if e.Section == "assume_pairs" {
			got = append(got, e.Subject+" "+e.Expires)
		}
	}
	if want := "assume_pair:arn:aws:iam::123456789012:user/bob roles:cdk-hnb659fds-lookup-role-123456789012-* 2026-12-31"; strings.Join(got, "|") != want {
		t.Fatalf("got %q", got)
	}
}

// 内向きの組 (assume_pairs の caller_account。ADR 0121)。外部アカウント × 自アカウントのロール。
const inboundPairSample = `
principals:
  - account: "444455556666"
    note: アカウントごと承認済み (組とは別)
assume_pairs:
  - caller: arn:aws:iam::123456789012:user/alice
    roles: [partner-developers]
    require_mfa: false
    note: 内部の組 (内向きには効かない)
  - caller_account: "111122223333"
    roles: [partner-developers, "partner/*"]
    require_mfa: false
    note: 取引先の社員がコンソールからスイッチロールする
  - caller_account: "111111111111"
    roles: [audit-read]
    require_mfa: true
    note: CLI で MFA を指定して引き受ける
  - caller_account: "999999999999"
    roles: [partner-developers]
    require_mfa: false
    note: 期限付き
    expires: 2026-12-31
`

func TestAssumeInboundPair(t *testing.T) {
	l := load(t, inboundPairSample)
	at := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name          string
		account, role string
		mfa           bool
		at            time.Time
		want          PairStatus
		subject       string
	}{
		{"組に当たる (MFA は要らない)", "111122223333", "partner-developers", false, at, PairApproved, "assume_pair:account:111122223333 roles:partner-developers,partner/*"},
		{"ロールの glob", "111122223333", "partner/read", true, at, PairApproved, "assume_pair:account:111122223333 roles:partner-developers,partner/*"},
		{"ほかのロールは組に無い", "111122223333", "Admin", false, at, PairUnknown, ""},
		{"ほかのアカウントは組に無い", "444455556666", "partner-developers", false, at, PairUnknown, ""},
		{"アカウントは完全一致", "11112222333", "partner-developers", false, at, PairUnknown, ""},
		{"require_mfa の組に MFA あり", "111111111111", "audit-read", true, at, PairApproved, "assume_pair:account:111111111111 roles:audit-read require_mfa"},
		{"require_mfa の組に MFA なし・不明", "111111111111", "audit-read", false, at, PairMFARequired, "assume_pair:account:111111111111 roles:audit-read require_mfa"},
		{"期限の日の終わりまで有効", "999999999999", "partner-developers", false, time.Date(2026, 12, 31, 23, 59, 0, 0, time.UTC), PairApproved, "assume_pair:account:999999999999 roles:partner-developers"},
		{"期限を過ぎた", "999999999999", "partner-developers", false, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), PairExpired, "assume_pair:account:999999999999 roles:partner-developers"},
		// 内部の組 (caller) は、そのアカウントの内向きに効かない
		{"内部の組は内向きに当たらない", "123456789012", "partner-developers", false, at, PairUnknown, ""},
		{"アカウントが空", "", "partner-developers", false, at, PairUnknown, ""},
		{"ロールが空", "111122223333", "", false, at, PairUnknown, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, st := l.AssumeInboundPair(c.account, c.role, c.mfa, c.at)
			if st != c.want {
				t.Fatalf("status = %q, want %q", st, c.want)
			}
			if (e == nil) != (c.subject == "") || (e != nil && e.Subject() != c.subject) {
				t.Fatalf("entry = %+v, want %q", e, c.subject)
			}
		})
	}
	// 内向きの組 (caller_account) は内部の向きの照合 (AssumePair) に効かない。外部アカウントの root でも、その主体でも
	for _, caller := range []string{"arn:aws:iam::111122223333:root", "arn:aws:iam::111122223333:user/bob"} {
		if _, st := l.AssumePair(caller, "partner-developers", true, at); st != PairUnknown {
			t.Fatalf("内向きの組が AssumePair(%s) で %s", caller, st)
		}
		if l.HasAssumePair(caller, at) {
			t.Fatalf("内向きの組が HasAssumePair(%s) で true", caller)
		}
	}
	// 組は外部アカウントを主体として承認しない
	if st := l.Account("111122223333", at); st != StatusUnknown {
		t.Fatalf("組のアカウントが principals の account で %s になった", st)
	}
	if _, st := l.Principal("arn:aws:iam::111122223333:root", at); st != StatusUnknown {
		t.Fatalf("組のアカウントの root が principals で %s になった", st)
	}
	if !l.HasInboundPair("111122223333", at) || l.HasInboundPair("123456789012", at) || l.HasInboundPair("444455556666", at) {
		t.Fatal("HasInboundPair")
	}
	if l.HasInboundPair("999999999999", time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatal("期限切れの項目だけなら HasInboundPair は false")
	}
}

func TestAssumeInboundPairParseErrors(t *testing.T) {
	const ok = "    roles: [partner-developers]\n    require_mfa: false\n    note: n\n"
	cases := []struct{ name, body, want string }{
		{"caller と一緒", "assume_pairs:\n  - caller_account: \"111122223333\"\n    caller: arn:aws:iam::123456789012:user/alice\n" + ok, "exactly one of caller, caller_pattern, caller_account is required"},
		{"caller_pattern と一緒", "assume_pairs:\n  - caller_account: \"111122223333\"\n    caller_pattern: arn:aws:iam::123456789012:role/ops-*\n" + ok, "exactly one of caller, caller_pattern, caller_account is required"},
		{"12 桁でない", "assume_pairs:\n  - caller_account: \"11112222333\"\n" + ok, "caller_account \"11112222333\""},
		{"ARN", "assume_pairs:\n  - caller_account: arn:aws:iam::111122223333:root\n" + ok, "caller_account"},
		{"glob", "assume_pairs:\n  - caller_account: \"1111222233*\"\n" + ok, "caller_account"},
		{"改行つき", "assume_pairs:\n  - caller_account: \"111122223333\\n\"\n" + ok, "caller_account"},
		{"roles が無い", "assume_pairs:\n  - caller_account: \"111122223333\"\n    require_mfa: false\n    note: n\n", "roles is required"},
		{"roles が全部", "assume_pairs:\n  - caller_account: \"111122223333\"\n    roles: [\"*\"]\n    require_mfa: false\n    note: n\n", "roles[0]"},
		{"require_mfa が無い", "assume_pairs:\n  - caller_account: \"111122223333\"\n    roles: [a]\n    note: n\n", "require_mfa is required"},
		{"note が無い", "assume_pairs:\n  - caller_account: \"111122223333\"\n    roles: [a]\n    require_mfa: false\n", "note is required"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse([]byte(c.body))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want …%s", err, c.want)
			}
			var ee *EntryError
			if !errors.As(err, &ee) || ee.Section != "assume_pairs" {
				t.Fatalf("EntryError の節が assume_pairs でない: %v", err)
			}
		})
	}
	// 引用符の無い 12 桁 (YAML の数) も、書いたとおりの文字で読む
	l, err := Parse([]byte("assume_pairs:\n  - caller_account: 111122223333\n" + ok))
	if err != nil || l.AssumePairs[0].CallerAccount != "111122223333" {
		t.Fatalf("引用符なし: %v %+v", err, l)
	}
}

// config check: 内向きの組の重なり・期限切れ・principals の account: で承認済みのアカウント (組が効かない) は warn。
func TestCheckInboundAssumePairs(t *testing.T) {
	body := `principals:
  - account: "444455556666"
assume_pairs:
  - caller_account: "111122223333"
    roles: [a, b]
    require_mfa: false
    note: n
  - caller_account: "111122223333"
    roles: [b, a]
    require_mfa: true
    note: n
  - caller_account: "999999999999"
    roles: [c]
    require_mfa: false
    note: n
    expires: 2026-01-31
  - caller_account: "444455556666"
    roles: [c]
    require_mfa: false
    note: n
  - caller: arn:aws:iam::111122223333:user/alice
    roles: [a, b]
    require_mfa: false
    note: 呼び出し元の書き方が違うので重なりではない
`
	_, ps := Check([]byte(body), time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC))
	want := []Problem{
		{Line: 8, Warn: true, Msg: "assume_pairs[1]: duplicate of assume_pairs[0] (line 4)"},
		{Line: 12, Warn: true, Msg: "assume_pairs[2]: expired on 2026-01-31"},
		{Line: 17, Warn: true, Msg: "assume_pairs[3]: the caller account is already approved by principals (account:)"},
	}
	if len(ps) != len(want) {
		t.Fatalf("got %+v", ps)
	}
	for i, w := range want {
		if ps[i].Line != w.Line || ps[i].Warn != w.Warn || !strings.Contains(ps[i].Msg, w.Msg) {
			t.Errorf("[%d] got %+v, want %+v", i, ps[i], w)
		}
	}
}
