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

// 自アカウントの中の「呼び出し元 × ロール」の組 (assume_pairs。ADR 0120)。例のロールは CDK の bootstrap の既定の名前。
const (
	pairDeploy  = "arn:aws:iam::123456789012:role/cdk-hnb659fds-deploy-role-123456789012-ap-northeast-1"
	pairPublish = "arn:aws:iam::123456789012:role/cdk-hnb659fds-file-publishing-role-123456789012-ap-northeast-1"
	opsRole     = "arn:aws:iam::123456789012:role/ops-admin"
	opsRead     = "arn:aws:iam::123456789012:role/ops/ReadOnly"
	pairsYAML   = `
assume_pairs:
  - caller: arn:aws:iam::123456789012:user/alice
    roles: ["cdk-hnb659fds-deploy-role-123456789012-*", "cdk-hnb659fds-file-publishing-role-123456789012-*"]
    require_mfa: false
    note: cdk deploy のたびに bootstrap のロールを引き受ける
  - caller_pattern: arn:aws:iam::123456789012:role/ops-*
    roles: ["ops/ReadOnly"]
    require_mfa: true
    note: 運用のロールから読み取りのロールへ
  - caller: arn:aws:iam::123456789012:user/bob
    roles: ["cdk-hnb659fds-deploy-role-123456789012-*"]
    require_mfa: false
    note: 期限切れ
    expires: 2026-01-31
`
)

func knownPairs(t *testing.T) *allowlist.List {
	t.Helper()
	al, err := allowlist.Parse([]byte(pairsYAML))
	if err != nil {
		t.Fatal(err)
	}
	return al
}

// 内部の向きで、呼び出し元とロールが組に当たる引き受けは報告しない (呼び出し元ごとに info で 1 行残す)。
// それ以外 (組に無いロール、MFA を求める組に MFA なし・不明、期限切れ、外向き・内向き・向きが決まらない) は今までどおり high。
func TestUnknownAssumeRoleKnownPair(t *testing.T) {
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
			if v == nil {
				delete(d, k)
			} else {
				d[k] = v
			}
		}
		e := record.TrailEvent{EventID: "p" + strings.Repeat("x", n), Time: at.Add(time.Duration(n) * time.Minute), Source: "trail", Name: "AssumeRole", EventSource: "sts.amazonaws.com",
			PrincipalARN: caller, PrincipalKind: kind, IP: "198.51.100.8", Data: d, ReadOnly: true, ErrorCode: errCode}
		if err := st.InsertEvent(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	mfa := map[string]any{"session_mfa": "true"}
	// 報告しない: alice の cdk deploy (MFA は不明・あり・混在のどれでも。require_mfa: false)。断られた 1 件も含む
	ev(ownUser, record.PrincipalUser, pairDeploy, nil, "")
	ev(ownUser, record.PrincipalUser, pairDeploy, mfa, "")
	ev(ownUser, record.PrincipalUser, pairPublish, nil, "AccessDenied")
	// 報告しない: 運用のロール (caller_pattern) から読み取りのロールへ、MFA あり
	ev(opsRole, record.PrincipalAssumedRole, opsRead, mfa, "")
	// high: alice が組に無いロール
	ev(ownUser, record.PrincipalUser, ownRole, nil, "")
	// high: MFA を求める組に MFA 不明
	ev("arn:aws:iam::123456789012:role/ops-deploy", record.PrincipalAssumedRole, opsRead, nil, "")
	// high: 期限切れの組
	ev(ownUser2, record.PrincipalUser, pairDeploy, nil, "")
	// high: 外向き (行き先のアカウントのロールの名前が組の glob に当たっても、組は内部の向きにだけ効く)
	ev(ownUser, record.PrincipalUser, "arn:aws:iam::111122223333:role/cdk-hnb659fds-deploy-role-123456789012-x", nil, "")
	// high: 向きが決まらない (受け取ったアカウントが呼び出し元・ロールのどちらでもない)
	ev(ownUser, record.PrincipalUser, "arn:aws:iam::123456789012:role/cdk-hnb659fds-deploy-role-123456789012-y", map[string]any{"recipient_account": "999999999999"}, "")

	obs, err := UnknownAssumeRole{}.Evaluate(ctx, st, w, knownPairs(t))
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]Observation{}
	for _, o := range obs {
		by[o.Key] = o
	}
	for _, k := range []string{ownUser + "->" + pairDeploy, ownUser + "->" + pairPublish, opsRole + "->" + opsRead} {
		if o, ok := by[k]; ok {
			t.Fatalf("既知の組を報告した: %+v", o)
		}
	}
	high := map[string][2]string{ // Key → 見出しの括弧の終わり、data.pair_status
		ownUser + "->" + ownRole:                                {"(内部、MFA 不明)", ""},
		"arn:aws:iam::123456789012:role/ops-deploy->" + opsRead: {"(内部、MFA 不明。呼び出し元とロールの組は既知だが、MFA ありと確かめられないので報告)", "mfa_required"},
		ownUser2 + "->" + pairDeploy:                            {"(内部、MFA 不明。呼び出し元とロールの組の承認は期限切れ)", "expired"},
		ownUser + "->arn:aws:iam::111122223333:role/cdk-hnb659fds-deploy-role-123456789012-x": {"(外向き、MFA 不明)", ""},
		ownUser + "->arn:aws:iam::123456789012:role/cdk-hnb659fds-deploy-role-123456789012-y": {"(MFA 不明)", ""},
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
		if o.Fingerprint != "high|198.51.100.8|unknown" {
			t.Fatalf("%s: fingerprint %q", k, o.Fingerprint)
		}
	}
	// 報告しなかった分は、呼び出し元ごとに info で 1 行残す
	info, ok := by["known-pair:"+ownUser]
	if !ok {
		t.Fatalf("info の行が無い: %s", keys(obs))
	}
	if want := "既知の組 (assume_pairs) に当たる、自アカウントの user/alice の引き受け 3 回は報告していない (ロール 2)"; info.Severity != Info || info.Summary != want {
		t.Fatalf("info: %s %s\nwant: %s", info.Severity, info.Summary, want)
	}
	for k, want := range map[string]any{"known_pair": true, "pair_caller": ownUser, "caller_account": ownAcct, "direction": "internal", "mfa": "mixed", "count": 3,
		"roles": pairDeploy + "," + pairPublish, "roles_total": 2, "ips": "198.51.100.8", "has_errors": true,
		"allowlist_subjects": "assume_pair:arn:aws:iam::123456789012:user/alice roles:cdk-hnb659fds-deploy-role-123456789012-*,cdk-hnb659fds-file-publishing-role-123456789012-*"} {
		got := info.Data[k]
		if l, ok := got.([]string); ok {
			got = strings.Join(l, ",")
		}
		if got != want {
			t.Fatalf("info: data.%s = %v, want %v", k, info.Data[k], want)
		}
	}
	// approve が主体として読む項目は info の行に持たせない (組の行を主体の承認にしない)
	for _, k := range []string{"caller", "caller_kind", "role_arn", "allowlist_status"} {
		if _, has := info.Data[k]; has {
			t.Fatalf("info: data.%s は出さない", k)
		}
	}
	if info.Fingerprint != "info||known-pair" {
		t.Fatalf("info: fingerprint %q", info.Fingerprint)
	}
	if o, ok := by["known-pair:"+opsRole]; !ok || o.Data["count"] != 1 || o.Data["mfa"] != "true" {
		t.Fatalf("caller_pattern の組の info: %+v", o)
	}
	if callerOf, ok := IsKnownPairLine("known-pair:"+ownUser, info.Data); !ok || callerOf != ownUser {
		t.Fatalf("IsKnownPairLine: %q %v", callerOf, ok)
	}
	if len(by) != len(high)+2 {
		t.Fatalf("keys: %s", keys(obs))
	}
}

// 組が無ければ、内部の引き受けは今までどおり (pair_status も info の行も無い)。
func TestUnknownAssumeRoleWithoutPairs(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	if err := st.InsertEvent(ctx, record.TrailEvent{EventID: "q1", Time: now.Add(-time.Hour), Source: "trail", Name: "AssumeRole", EventSource: "sts.amazonaws.com",
		PrincipalARN: ownUser, PrincipalKind: record.PrincipalUser, Data: map[string]any{"role_arn": pairDeploy, "recipient_account": ownAcct}, ReadOnly: true}); err != nil {
		t.Fatal(err)
	}
	obs, err := UnknownAssumeRole{}.Evaluate(ctx, st, collect.Window{From: now.Add(-24 * time.Hour), To: now}, &allowlist.List{})
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 1 || obs[0].Severity != High || !strings.HasSuffix(obs[0].Summary, "(内部、MFA 不明)") {
		t.Fatalf("%+v", obs)
	}
	if _, has := obs[0].Data["pair_status"]; has {
		t.Fatalf("pair_status は組が既知リストにあるときだけ: %+v", obs[0].Data)
	}
}

// finding の data (ストアから読み戻した値) で、組に当たるかを決める (既知リストを直した後の解消が使う)。
func TestKnownPairOf(t *testing.T) {
	al := knownPairs(t)
	base := func(over map[string]any) map[string]any {
		d := map[string]any{"direction": "internal", "mfa": "unknown", "caller": ownUser, "caller_account": ownAcct, "role_arn": pairDeploy, "role_account": ownAcct}
		for k, v := range over {
			if v == nil {
				delete(d, k)
			} else {
				d[k] = v
			}
		}
		return d
	}
	alice := "assume_pair:arn:aws:iam::123456789012:user/alice roles:cdk-hnb659fds-deploy-role-123456789012-*,cdk-hnb659fds-file-publishing-role-123456789012-*"
	cases := []struct {
		name string
		data map[string]any
		want string
	}{
		{"内部 + 組 (MFA 不明でよい)", base(nil), alice},
		{"MFA の項目が無くても require_mfa: false なら当たる", base(map[string]any{"mfa": nil}), alice},
		{"組に無いロール", base(map[string]any{"role_arn": ownRole}), ""},
		{"外向き", base(map[string]any{"direction": "outbound"}), ""},
		{"向きが無い (以前の版の finding)", base(map[string]any{"direction": nil}), ""},
		{"role_account が食い違う", base(map[string]any{"role_account": otherAcct}), ""},
		{"caller_account が食い違う", base(map[string]any{"caller_account": otherAcct}), ""},
		{"role_arn のアカウントが呼び出し元と違う", base(map[string]any{"role_arn": "arn:aws:iam::111122223333:role/cdk-hnb659fds-deploy-role-123456789012-x", "role_account": otherAcct, "caller_account": otherAcct}), ""},
		{"caller が無い", base(map[string]any{"caller": nil}), ""},
		{"MFA を求める組に MFA 不明", base(map[string]any{"caller": opsRole, "role_arn": opsRead}), ""},
		{"MFA を求める組に MFA 混在", base(map[string]any{"caller": opsRole, "role_arn": opsRead, "mfa": "mixed"}), ""},
		{"MFA を求める組に MFA あり", base(map[string]any{"caller": opsRole, "role_arn": opsRead, "mfa": "true"}), "assume_pair:arn:aws:iam::123456789012:role/ops-* roles:ops/ReadOnly require_mfa"},
		{"期限切れ", base(map[string]any{"caller": ownUser2}), ""},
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

// 組に当たるかは、ログ由来の値 (呼び出し元・ロールの ARN・受け取ったアカウント・MFA の項目) で決まる (ADR 0041・0120)。守る規則:
//   - 当たるのは、向きが内部 (呼び出し元とロールが同じ 12 桁のアカウント) で、呼び出し元とロールの名前が既知リストの期限内の項目に一致するときだけ。
//     外向き・内向き・向きが決まらない引き受け、root の呼び出し元は、どんな値でも当たらない
//   - require_mfa の項目は、MFA が文字どおり true のときだけ当たる
//   - finding の data から決める側 (KnownPairOf) は、data の caller_account・role_account が ARN と食い違えば当たらない
func FuzzKnownPair(f *testing.F) {
	kinds := []record.PrincipalKind{record.PrincipalUser, record.PrincipalRole, record.PrincipalAssumedRole, record.PrincipalRoot, record.PrincipalService, record.PrincipalUnknown}
	for _, s := range [][4]string{
		{ownUser, pairDeploy, ownAcct, "unknown"}, {ownUser, pairDeploy, "", "true"}, {opsRole, opsRead, ownAcct, "true"}, {opsRole, opsRead, ownAcct, "mixed"},
		{ownUser, "arn:aws:iam::111122223333:role/cdk-hnb659fds-deploy-role-123456789012-x", ownAcct, "true"}, {"arn:aws:iam::123456789012:root", pairDeploy, ownAcct, "true"},
		{"arn:aws:iam::123456789012:role/ops-x:root", opsRead, "", "true"}, {ownUser, pairDeploy + "\n", ownAcct, "true"}, {ownUser + "\n", pairDeploy, ownAcct, "true"},
		{"arn:aws:iam::111122223333:user/alice", "arn:aws:iam::111122223333:role/cdk-hnb659fds-deploy-role-123456789012-x", "", "true"}, {"", "", "", ""},
	} {
		for i := range kinds {
			f.Add(s[0], uint8(i), s[1], s[2], s[3])
		}
	}
	al, err := allowlist.Parse([]byte(pairsYAML))
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, caller string, k uint8, role, recipient, mfa string) {
		p := newAssumeParties(caller, kinds[int(k)%len(kinds)], role, recipient)
		e, st := pairOf(al, p, caller, mfa == mfaYes, now)
		if (e == nil) != (st == allowlist.PairUnknown) {
			t.Fatalf("状態と項目が合わない: %s %+v", st, e)
		}
		if st != allowlist.PairUnknown {
			if p.direction != dirInternal || p.callerAccount != p.roleAccount || p.callerAccount != ownAcct || p.callerLabel == "root" {
				t.Fatalf("内部でない・自アカウントでない・root の引き受けが組に %s: caller %q role %q recipient %q → %+v", st, caller, role, recipient, p)
			}
			if !strings.HasPrefix(p.roleLabel, "cdk-hnb659fds-") && p.roleLabel != "ops/ReadOnly" {
				t.Fatalf("書いていないロールが組に %s: %q", st, p.roleLabel)
			}
		}
		if st == allowlist.PairApproved && *e.RequireMFA && mfa != mfaYes {
			t.Fatalf("MFA を求める組に MFA %q で当たった", mfa)
		}
		data := map[string]any{"direction": p.direction, "mfa": mfa, "caller": caller, "caller_account": p.callerAccount, "role_arn": role, "role_account": p.roleAccount}
		de, ok := KnownPairOf(al, data, now)
		if ok != (st == allowlist.PairApproved) || (ok && de != e) {
			t.Fatalf("data からの判定が合わない: ok %v (組 %s、mfa %q)", ok, st, mfa)
		}
		data["role_account"] = "999999999999"
		if _, ok := KnownPairOf(al, data, now); ok {
			t.Fatal("role_account が role_arn と食い違うのに当たった")
		}
		data["role_account"], data["caller_account"] = p.roleAccount, "999999999999"
		if _, ok := KnownPairOf(al, data, now); ok {
			t.Fatal("caller_account が caller と食い違うのに当たった")
		}
		data["caller_account"], data["direction"] = p.callerAccount, dirOutbound
		if _, ok := KnownPairOf(al, data, now); ok {
			t.Fatal("外向きなのに当たった")
		}
	})
}
