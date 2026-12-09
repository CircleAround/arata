package checks

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/record"
)

// 内向きの「外部アカウント × 自アカウントのロール」の組 (assume_pairs の caller_account。ADR 0121)。
const (
	partnerDev  = "arn:aws:iam::123456789012:role/partner-developers"
	partnerRead = "arn:aws:iam::123456789012:role/partner/read"
	auditRead   = "arn:aws:iam::123456789012:role/audit-read"
	mfaAcct     = "111111111111"
	mfaRoot     = "arn:aws:iam::111111111111:root"
	expAcct     = "444455556666"
	expRoot     = "arn:aws:iam::444455556666:root"
	inboundYAML = `
assume_pairs:
  - caller_account: "111122223333"
    roles: [partner-developers, "partner/*"]
    require_mfa: false
    note: 取引先の社員がコンソールからスイッチロールする
  - caller_account: "111111111111"
    roles: [audit-read]
    require_mfa: true
    note: CLI で MFA を指定して引き受ける
  - caller_account: "444455556666"
    roles: [partner-developers]
    require_mfa: false
    note: 期限切れ
    expires: 2026-01-31
  - caller: arn:aws:iam::123456789012:user/alice
    roles: [partner-developers]
    require_mfa: false
    note: 内部の組 (内向きには効かない)
`
)

func inboundPairs(t testing.TB) *allowlist.List {
	t.Helper()
	al, err := allowlist.Parse([]byte(inboundYAML))
	if err != nil {
		t.Fatal(err)
	}
	return al
}

// 内向きで、外部アカウントとロールが組に当たる引き受けは報告しない (外部アカウントごとに info で 1 行残す)。
// それ以外 (組に無いロール、組に無いアカウント、MFA を求める組に MFA 不明、期限切れ、内部の向き) は今までどおり high。
func TestUnknownAssumeRoleKnownInboundPair(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	w := collect.Window{From: now.Add(-24 * time.Hour), To: now}
	at := now.Add(-time.Hour)
	n := 0
	ev := func(caller string, kind record.PrincipalKind, role string, data map[string]any, errCode string) {
		t.Helper()
		n++
		d := map[string]any{"role_arn": role, "recipient_account": ownAcct}
		for k, v := range data {
			d[k] = v
		}
		e := record.TrailEvent{EventID: "i" + strings.Repeat("x", n), Time: at.Add(time.Duration(n) * time.Minute), Source: "trail", Name: "AssumeRole", EventSource: "sts.amazonaws.com",
			PrincipalARN: caller, PrincipalKind: kind, IP: "198.51.100.9", Data: d, ReadOnly: true, ErrorCode: errCode}
		if err := st.InsertEvent(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	serial := map[string]any{"mfa_serial": true}
	// 報告しない: 取引先のアカウント (呼び出した主体は記録に無い) が partner-developers と partner/read を引き受け (MFA 不明。require_mfa: false)。断られた 1 件も含む
	ev(otherRoot, record.PrincipalUnknown, partnerDev, nil, "")
	ev(otherRoot, record.PrincipalUnknown, partnerDev, nil, "")
	ev(otherRoot, record.PrincipalUnknown, partnerRead, nil, "AccessDenied")
	// 報告しない: 記録が外部の主体の ARN を持つ内向きも、そのアカウントの組に当たる
	ev("arn:aws:iam::111122223333:role/ci", record.PrincipalAssumedRole, partnerDev, nil, "")
	// 報告しない: MFA を求める組に、MFA デバイスを指定した引き受け
	ev(mfaRoot, record.PrincipalUnknown, auditRead, serial, "")
	// high: 取引先のアカウントが組に無いロール
	ev(otherRoot, record.PrincipalUnknown, ownRole, nil, "")
	// high: MFA を求める組に MFA 不明 (コンソールのスイッチロールの形)
	ev(mfaRoot, record.PrincipalUnknown, partnerDev, nil, "")
	ev(mfaRoot, record.PrincipalUnknown, "arn:aws:iam::123456789012:role/audit-read-x", nil, "")
	// high: 期限切れの組
	ev(expRoot, record.PrincipalUnknown, partnerDev, nil, "")
	// high: 内部の向き (内向きの組は効かない。user/alice の内部の組は partner-developers にだけ効く)
	ev(ownUser, record.PrincipalUser, "arn:aws:iam::123456789012:role/partner/read", nil, "")

	obs, err := UnknownAssumeRole{}.Evaluate(ctx, st, w, inboundPairs(t))
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]Observation{}
	for _, o := range obs {
		by[o.Key] = o
	}
	for _, k := range []string{otherRoot + "->" + partnerDev, otherRoot + "->" + partnerRead, "arn:aws:iam::111122223333:role/ci->" + partnerDev, mfaRoot + "->" + auditRead} {
		if o, ok := by[k]; ok {
			t.Fatalf("既知の組を報告した: %+v", o)
		}
	}
	high := map[string][2]string{ // Key → 見出しの括弧の終わり、data.pair_status
		otherRoot + "->" + ownRole:                                {"(内向き、MFA 不明)", ""},
		mfaRoot + "->" + partnerDev:                               {"(内向き、MFA 不明)", ""},
		mfaRoot + "->arn:aws:iam::123456789012:role/audit-read-x": {"(内向き、MFA 不明)", ""},
		expRoot + "->" + partnerDev:                               {"(内向き、MFA 不明。呼び出し元とロールの組の承認は期限切れ)", "expired"},
		ownUser + "->" + partnerRead:                              {"(内部、MFA 不明)", ""},
	}
	for k, want := range high {
		o, ok := by[k]
		if !ok {
			t.Fatalf("報告されない: %s (%s)", k, keys(obs))
		}
		if o.Severity != High || !strings.HasSuffix(o.Summary, want[0]) {
			t.Fatalf("%s: %s %s, want high …%s", k, o.Severity, o.Summary, want[0])
		}
		if got, _ := o.Data["pair_status"].(string); got != want[1] {
			t.Fatalf("%s: pair_status = %q, want %q", k, got, want[1])
		}
	}
	// 報告しなかった分は、外部アカウントごとに info で 1 行残す
	info, ok := by["known-inbound-pair:"+otherAcct]
	if !ok {
		t.Fatalf("info の行が無い: %s", keys(obs))
	}
	if want := "既知の組 (assume_pairs) に当たる、外部アカウント 111122223333 からの引き受け 4 回は報告していない (ロール 2)"; info.Severity != Info || info.Summary != want {
		t.Fatalf("info: %s %s\nwant: %s", info.Severity, info.Summary, want)
	}
	for k, want := range map[string]any{"known_pair": true, "caller_account": otherAcct, "direction": "inbound", "mfa": "unknown", "count": 4,
		"callers": "arn:aws:iam::111122223333:role/ci," + otherRoot, "callers_total": 2,
		"roles": partnerDev + "," + partnerRead, "roles_total": 2, "ips": "198.51.100.9", "has_errors": true,
		"allowlist_subjects": "assume_pair:account:111122223333 roles:partner-developers,partner/*"} {
		got := info.Data[k]
		if l, ok := got.([]string); ok {
			got = strings.Join(l, ",")
		}
		if got != want {
			t.Fatalf("info: data.%s = %v, want %v", k, info.Data[k], want)
		}
	}
	// approve が主体として読む項目は info の行に持たせない (外部アカウントを主体として承認しない)
	for _, k := range []string{"caller", "caller_kind", "role_arn", "allowlist_status", "pair_caller"} {
		if _, has := info.Data[k]; has {
			t.Fatalf("info: data.%s は出さない", k)
		}
	}
	if info.Fingerprint != "info||known-inbound-pair" {
		t.Fatalf("info: fingerprint %q", info.Fingerprint)
	}
	if o, ok := by["known-inbound-pair:"+mfaAcct]; !ok || o.Data["count"] != 1 || o.Data["mfa"] != "true" {
		t.Fatalf("MFA を求める組の info: %+v", o)
	}
	if acct, ok := IsKnownInboundPairLine("known-inbound-pair:"+otherAcct, info.Data); !ok || acct != otherAcct {
		t.Fatalf("IsKnownInboundPairLine: %q %v", acct, ok)
	}
	if _, ok := IsKnownPairLine("known-inbound-pair:"+otherAcct, info.Data); ok {
		t.Fatal("内向きの行を内部の行と読んだ")
	}
	if len(by) != len(high)+2 {
		t.Fatalf("keys: %s", keys(obs))
	}
}

// finding の data (ストアから読み戻した値) で、内向きの組に当たるかを決める (既知リストを直した後の解消が使う)。
func TestKnownInboundPairOf(t *testing.T) {
	al := inboundPairs(t)
	base := func(over map[string]any) map[string]any {
		d := map[string]any{"direction": "inbound", "mfa": "unknown", "caller": otherRoot, "caller_account": otherAcct, "role_arn": partnerDev, "role_account": ownAcct}
		for k, v := range over {
			if v == nil {
				delete(d, k)
			} else {
				d[k] = v
			}
		}
		return d
	}
	partner := "assume_pair:account:111122223333 roles:partner-developers,partner/*"
	cases := []struct {
		name string
		data map[string]any
		want string
	}{
		{"内向き + 組 (MFA 不明でよい)", base(nil), partner},
		{"呼び出し元が外部の主体の ARN", base(map[string]any{"caller": "arn:aws:iam::111122223333:role/ci"}), partner},
		{"組に無いロール", base(map[string]any{"role_arn": ownRole}), ""},
		{"内部", base(map[string]any{"direction": "internal"}), ""},
		{"外向き", base(map[string]any{"direction": "outbound"}), ""},
		{"向きが無い", base(map[string]any{"direction": nil}), ""},
		{"caller_account が食い違う", base(map[string]any{"caller_account": mfaAcct}), ""},
		{"role_account が食い違う", base(map[string]any{"role_account": otherAcct}), ""},
		{"呼び出し元とロールが同じアカウント", base(map[string]any{"role_arn": "arn:aws:iam::111122223333:role/partner-developers", "role_account": otherAcct}), ""},
		{"caller が無い", base(map[string]any{"caller": nil}), ""},
		{"caller に改行", base(map[string]any{"caller": otherRoot + "\n"}), ""},
		{"MFA を求める組に MFA 不明", base(map[string]any{"caller": mfaRoot, "caller_account": mfaAcct, "role_arn": auditRead}), ""},
		{"MFA を求める組に MFA あり", base(map[string]any{"caller": mfaRoot, "caller_account": mfaAcct, "role_arn": auditRead, "mfa": "true"}), "assume_pair:account:111111111111 roles:audit-read require_mfa"},
		{"期限切れ", base(map[string]any{"caller": expRoot, "caller_account": expAcct}), ""},
		{"data が無い", nil, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, ok := KnownPairOf(al, c.data, now)
			if ok != (c.want != "") || (ok && e.Subject() != c.want) {
				t.Fatalf("got %v %+v, want %q", ok, e, c.want)
			}
		})
	}
}

// 内向きの組に当たるかは、ログ由来の値 (呼び出し元・ロールの ARN・受け取ったアカウント・MFA の項目) で決まる (ADR 0041・0121)。守る規則:
//   - caller_account の項目に当たるのは、向きが内向き (呼び出し元とロールが別の 12 桁のアカウント) で、
//     呼び出し元のアカウントとロールの名前が期限内の項目に一致するときだけ。ロールのアカウントが監査対象かは向きの規則
//     (受け取ったアカウント、無ければロール側の記録の形。newAssumeParties) が決める (以前の版の記録では arata は監査対象のアカウントを知らない)
//   - caller / caller_pattern の項目は内向きに当たらず、caller_account の項目は内部の向きに当たらない
//   - require_mfa の項目は、MFA が文字どおり true のときだけ当たる
//   - finding の data から決める側 (KnownPairOf) は、チェックと同じ答えを出し、data の caller_account・role_account が ARN と食い違えば当たらない
func FuzzKnownInboundPair(f *testing.F) {
	kinds := []record.PrincipalKind{record.PrincipalUser, record.PrincipalRole, record.PrincipalAssumedRole, record.PrincipalRoot, record.PrincipalService, record.PrincipalUnknown}
	for _, s := range [][4]string{
		{otherRoot, partnerDev, ownAcct, "unknown"}, {otherRoot, partnerRead, "", "true"}, {mfaRoot, auditRead, ownAcct, "true"}, {mfaRoot, auditRead, ownAcct, "unknown"},
		{"arn:aws:iam::111122223333:role/ci", partnerDev, ownAcct, "mixed"}, {expRoot, partnerDev, ownAcct, "true"}, {ownUser, partnerDev, ownAcct, "true"},
		{otherRoot, partnerDev + "\n", ownAcct, "true"}, {otherRoot + "\n", partnerDev, ownAcct, "true"}, {otherRoot, "arn:aws:iam::111122223333:role/partner-developers", otherAcct, "true"},
		{"arn:aws:iam::123456789012:user/x", "arn:aws:iam::111122223333:role/partner-developers", ownAcct, "true"}, {"", "", "", ""},
	} {
		for i := range kinds {
			f.Add(s[0], uint8(i), s[1], s[2], s[3])
		}
	}
	al := inboundPairs(f)
	f.Fuzz(func(t *testing.T, caller string, k uint8, role, recipient, mfa string) {
		p := newAssumeParties(caller, kinds[int(k)%len(kinds)], role, recipient)
		e, st := pairOf(al, p, caller, mfa == mfaYes, now)
		if (e == nil) != (st == allowlist.PairUnknown) {
			t.Fatalf("状態と項目が合わない: %s %+v", st, e)
		}
		if e != nil {
			switch {
			case e.Inbound() && (p.direction != dirInbound || p.callerAccount == p.roleAccount || p.callerAccount != e.CallerAccount):
				t.Fatalf("内向きでない・書いていないアカウントの引き受けが内向きの組に %s: caller %q role %q recipient %q → %+v", st, caller, role, recipient, p)
			case !e.Inbound() && p.direction != dirInternal:
				t.Fatalf("内部の組が %q の向きに %s", p.direction, st)
			}
			if p.roleLabel != "partner-developers" && !strings.HasPrefix(p.roleLabel, "partner/") && p.roleLabel != "audit-read" {
				t.Fatalf("書いていないロールが組に %s: %q", st, p.roleLabel)
			}
		}
		if st == allowlist.PairApproved && *e.RequireMFA && mfa != mfaYes {
			t.Fatalf("MFA を求める組に MFA %q で当たった", mfa)
		}
		data := map[string]any{"direction": p.direction, "mfa": mfa, "caller": caller, "caller_account": p.callerAccount, "role_arn": role, "role_account": p.roleAccount}
		de, ok := KnownPairOf(al, data, now)
		if ok != (st == allowlist.PairApproved) || (ok && de != e) {
			t.Fatalf("data からの判定が合わない: ok %v (組 %s、mfa %q、%+v)", ok, st, mfa, p)
		}
		// 食い違う値は、入力のアカウントと必ず違うものにする
		other := func(a string) string {
			if a == "999999999999" {
				return "444455556666"
			}
			return "999999999999"
		}
		data["role_account"] = other(p.roleAccount)
		if _, ok := KnownPairOf(al, data, now); ok {
			t.Fatal("role_account が role_arn と食い違うのに当たった")
		}
		data["role_account"], data["caller_account"] = p.roleAccount, other(p.callerAccount)
		if _, ok := KnownPairOf(al, data, now); ok {
			t.Fatal("caller_account が caller と食い違うのに当たった")
		}
		data["caller_account"], data["direction"] = p.callerAccount, dirOutbound
		if _, ok := KnownPairOf(al, data, now); ok {
			t.Fatal("外向きなのに当たった")
		}
	})
}
