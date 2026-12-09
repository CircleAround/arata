package checks

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// UnknownAssumeRole は呼び出し元 ARN が allowlist に無い AssumeRole を報告する (high)。
// 決定 (ADR 0047): 外向きで、行き先のアカウントが既知リストの assume_destinations に期限内で載っていて、MFA ありの引き受けは報告しない。
// 報告しなかった分は、行き先のアカウントごとに info で 1 行残す (Key は known-destination:<アカウント>)。
// 決定 (ADR 0120): 内部の向きで、呼び出し元とロールが既知リストの assume_pairs の期限内の項目に当たる引き受けは報告しない
// (require_mfa の項目は MFA ありだけ)。報告しなかった分は、呼び出し元ごとに info で 1 行残す (Key は known-pair:<呼び出し元>)。
// 決定 (ADR 0121): 内向きで、外部アカウントとロールが assume_pairs の caller_account の期限内の項目に当たる引き受けも報告しない
// (require_mfa の項目は MFA ありだけ)。報告しなかった分は、外部アカウントごとに info で 1 行残す (Key は known-inbound-pair:<外部アカウント>)。
// 決定: AWS サービス主体 (EC2 / Lambda などがインスタンスロールを引き受けるもの) は対象外。
// 決定 (ADR 0055): OIDC での引き受け (AssumeRoleWithWebIdentity) も対象外 (oidc_assume_role が扱う)。
// 決定 (設計書 6 章): 引き受けの向き (外向き / 内向き / 内部) と MFA の有無を規則で決め、見出しと data に出す。
// 決められないときは書かない (向き)・「不明」と書く (MFA)。Key と Fingerprint は変えない。
type UnknownAssumeRole struct{}

func (UnknownAssumeRole) Name() string         { return "unknown_assume_role" }
func (UnknownAssumeRole) Cadence() Cadence     { return Hourly }
func (UnknownAssumeRole) Mode() Mode           { return ModeEvent }
func (UnknownAssumeRole) Needs() []record.Kind { return []record.Kind{record.KindTrailEvent} }

// 引き受けの向き (data.direction)。
const (
	dirOutbound = "outbound" // 呼び出し元が監査対象のアカウント、ロールが別のアカウント
	dirInbound  = "inbound"  // 呼び出し元が別のアカウント、ロールが監査対象のアカウント
	dirInternal = "internal" // どちらも監査対象のアカウント
)

// MFA の判定 (data.mfa)。mixed は 1 つの finding のイベントで判定が揃わないとき。
const (
	mfaYes     = "true"
	mfaNo      = "false"
	mfaUnknown = "unknown"
	mfaMixed   = "mixed"
)

// maxAssumeLabel は見出しに出す呼び出し元・ロールの表記の長さの上限 (IAM のパス 512 + 名前 64 より短く切る。超えたら向きを書かない)。
const maxAssumeLabel = 128

// ARN はログ由来の値なので、向きを書くのは決まった形のときだけにする (ADR 0037・0041)。
// 名前の文字は IAM が許すもの (英数字と `+=,.@_-`、パスの `/`)。`$` は末尾の改行にも合うので \z。
var (
	assumeCallerRe = regexp.MustCompile(`^arn:aws[a-z-]*:(?:iam|sts)::([0-9]{12}):([A-Za-z0-9+=,.@_/-]+)\z`)
	assumeRoleRe   = regexp.MustCompile(`^arn:aws[a-z-]*:iam::([0-9]{12}):role/([A-Za-z0-9+=,.@_/-]+)\z`)
	accountIDRe    = regexp.MustCompile(`^[0-9]{12}\z`)
)

// assumeParties は 1 つの引き受け (呼び出し元 → ロール) の向きと、見出しに出す表記。向きが決まらなければ全部空。
type assumeParties struct {
	direction     string
	callerAccount string
	roleAccount   string
	callerLabel   string // ARN のアカウントより後ろ (user/alice、role/Deploy、root)
	roleLabel     string // role/ より後ろ (パスを含む)
}

// newAssumeParties は向きを規則で決める。recipient は記録を受け取ったアカウント (CloudTrail の recipientAccountId。無ければ空)。
//
// 決定 (設計書 6 章): 監査対象のアカウントは recipientAccountId (証跡のアカウント)。無い記録 (以前の版で集めたもの) は、
// AWS の文書にある記録の形から決まるときだけ決める:
//   - 呼び出し元とロールが同じアカウント → 内部 (同じアカウントどうしの呼び出しは、そのアカウントにしか記録されない)
//   - 呼び出し元が「外部アカウントそのもの」(userIdentity.type=AWSAccount。ロール側の記録の形) → 内向き
//   - 呼び出し元が IAM ユーザーの ARN (呼び出し側の記録の形。ロール側にはアカウント ID と principalId しか載らない) → 外向き
//   - それ以外 (ロールからのクロスアカウント) は recipientAccountId が無ければ決めない
//
// recipientAccountId が上の形と食い違うとき・呼び出し元とロールのどちらのアカウントでもないときは決めない (推測しない)。
func newAssumeParties(callerARN string, kind record.PrincipalKind, roleARN, recipient string) assumeParties {
	c := assumeCallerRe.FindStringSubmatch(callerARN)
	r := assumeRoleRe.FindStringSubmatch(roleARN)
	if c == nil || r == nil || len(c[2]) > maxAssumeLabel || len(r[2]) > maxAssumeLabel {
		return assumeParties{}
	}
	if recipient != "" && (!accountIDRe.MatchString(recipient) || (recipient != c[1] && recipient != r[1])) {
		return assumeParties{}
	}
	p := assumeParties{callerAccount: c[1], roleAccount: r[1], callerLabel: c[2], roleLabel: r[2]}
	_, external := record.ExternalAccount(callerARN, kind)
	switch {
	case p.callerAccount == p.roleAccount:
		p.direction = dirInternal
	case external:
		if recipient == p.callerAccount {
			return assumeParties{}
		}
		p.direction = dirInbound
	case kind == record.PrincipalUser:
		if recipient == p.roleAccount {
			return assumeParties{}
		}
		p.direction = dirOutbound
	case recipient == p.callerAccount:
		p.direction = dirOutbound
	case recipient == p.roleAccount:
		p.direction = dirInbound
	default:
		return assumeParties{}
	}
	return p
}

// assumeMFA は 1 件の AssumeRole が MFA を伴ったかを、イベントの data から決める。
// 決定 (設計書 6 章): 「あり」は呼び出しに MFA デバイスを指定した (requestParameters.serialNumber。collector が有無だけ mfa_serial に残す) か、
// 呼び出し元のセッションが MFA で認証済み (userIdentity.sessionContext.attributes.mfaAuthenticated=true。session_mfa)。
// 「なし」は mfaAuthenticated=false が記録にあり、serialNumber が無いときだけ。どちらの項目も無い記録
// (長期のアクセスキーでの呼び出し、ロール側の記録など) は「不明」で、「なし」と書かない。
func assumeMFA(data map[string]any) string {
	if v, ok := data["mfa_serial"].(bool); ok && v {
		return mfaYes
	}
	switch v, _ := data["session_mfa"].(string); v {
	case "true":
		return mfaYes
	case "false":
		return mfaNo
	}
	return mfaUnknown
}

var (
	dirLabels = map[string]string{dirOutbound: "外向き", dirInbound: "内向き", dirInternal: "内部"}
	mfaLabels = map[string]string{mfaYes: "MFA あり", mfaNo: "MFA なし", mfaUnknown: "MFA 不明", mfaMixed: "MFA の有無が混在"}
)

// KnownDestinationKeyPrefix は、報告しなかった引き受けをまとめた info の行の Key の先頭 (後ろに行き先のアカウント)。
const KnownDestinationKeyPrefix = "known-destination:"

// maxKnownDestinationList は info の行の data.callers / data.roles に出す数の上限 (総数は callers_total / roles_total)。
const maxKnownDestinationList = 20

// destinationOf は、引き受け p の行き先 (ロールのアカウントとロール名) が既知リストの assume_destinations に載っているかを返す。
// 外向きでなければ unknown (内向き・内部・向きが決まらない引き受けに、行き先の既知は効かない)。
func destinationOf(al *allowlist.List, p assumeParties, at time.Time) (*allowlist.DestinationEntry, allowlist.Status) {
	if al == nil || p.direction != dirOutbound {
		return nil, allowlist.StatusUnknown
	}
	return al.AssumeDestination(p.roleAccount, p.roleLabel, at)
}

// OutboundTargetOf は、unknown_assume_role の finding の data から、外向きの引き受けの行き先 (ロールのアカウントと、ARN の role/ より後ろ) を返す。
// 外向きでない・role_arn がロールの ARN として読めない・role_account と食い違うときは ok が false。
// data はストアから読み戻した値 (元はログ由来) なので、決まった形のときだけ返す (approve が既知リストに書く値になる)。
func OutboundTargetOf(data map[string]any) (account, role string, ok bool) {
	if dataStr(data, "direction") != dirOutbound {
		return "", "", false
	}
	r := assumeRoleRe.FindStringSubmatch(dataStr(data, "role_arn"))
	if r == nil || len(r[2]) > maxAssumeLabel || r[1] != dataStr(data, "role_account") {
		return "", "", false
	}
	return r[1], r[2], true
}

// AssumedWithMFA は、finding の data の mfa が「あり」(全イベントで) か。
func AssumedWithMFA(data map[string]any) bool { return dataStr(data, "mfa") == mfaYes }

// KnownDestinationOf は、unknown_assume_role の finding の data が「報告しない条件」(ADR 0047) を at 時点で満たすかを返す。
// 満たすのは、direction が outbound・mfa が true・role_arn のアカウントとロール名が assume_destinations の期限内の項目に一致、の全部。
// approve の後と、人が既知リストを直した後の解消 (engine) が使う。
func KnownDestinationOf(al *allowlist.List, data map[string]any, at time.Time) (*allowlist.DestinationEntry, bool) {
	account, role, ok := OutboundTargetOf(data)
	if !ok || !AssumedWithMFA(data) {
		return nil, false
	}
	e, st := destinationOf(al, assumeParties{direction: dirOutbound, roleAccount: account, roleLabel: role}, at)
	return e, st == allowlist.StatusApproved
}

// IsKnownDestinationLine は、finding が「報告しなかった引き受けをまとめた info の行」か。行き先のアカウントも返す。
func IsKnownDestinationLine(key string, data map[string]any) (account string, ok bool) {
	if v, _ := data["known_destination"].(bool); !v || !strings.HasPrefix(key, KnownDestinationKeyPrefix) {
		return "", false
	}
	return strings.TrimPrefix(key, KnownDestinationKeyPrefix), true
}

// KnownPairKeyPrefix は、組に当たって報告しなかった引き受けをまとめた info の行の Key の先頭 (後ろに呼び出し元の ARN)。
const KnownPairKeyPrefix = "known-pair:"

// KnownInboundPairKeyPrefix は、内向きの組に当たって報告しなかった引き受けをまとめた info の行の Key の先頭 (後ろに外部アカウント。ADR 0121)。
const KnownInboundPairKeyPrefix = "known-inbound-pair:"

// pairOf は、引き受け p (呼び出し元 caller) が既知リストの assume_pairs の組に当たるかを返す。mfa は MFA ありと確かめられたか。
// 決定 (ADR 0120): caller / caller_pattern の組は内部の向き (呼び出し元とロールが同じアカウント) にだけ効く。root の呼び出し元 (アカウントしか分からない記録を含む) は当てない。
// 決定 (ADR 0121): caller_account の組は内向き (呼び出し元が別のアカウント、ロールが監査対象のアカウント) にだけ効き、呼び出し元のアカウントで当てる
// (ロール側の記録に呼び出した主体は残らない)。外向きは assume_destinations が扱い、向きが決まらない引き受けにはどちらも効かせない。
func pairOf(al *allowlist.List, p assumeParties, caller string, mfa bool, at time.Time) (*allowlist.PairEntry, allowlist.PairStatus) {
	switch {
	case al == nil:
	case p.direction == dirInternal && p.callerAccount == p.roleAccount && p.callerLabel != "root":
		return al.AssumePair(caller, p.roleLabel, mfa, at)
	case p.direction == dirInbound && p.callerAccount != p.roleAccount && p.callerAccount != "":
		return al.AssumeInboundPair(p.callerAccount, p.roleLabel, mfa, at)
	}
	return nil, allowlist.PairUnknown
}

// KnownPairOf は、unknown_assume_role の finding の data が、組に当たる条件 (ADR 0120) を at 時点で満たすかを返す。
// 満たすのは、direction が internal・caller と role_arn が同じアカウントの ARN として読め、caller_account・role_account と一致し、
// 期限内の項目に当たる (require_mfa の項目なら mfa が true) とき。人が既知リストを直した後の解消 (engine) が使う。
// 決定 (ADR 0121): direction が inbound なら、caller と role_arn が別のアカウントの ARN として読め、caller_account・role_account と一致し、
// caller_account の期限内の項目に当たるとき。
// data はストアから読み戻した値 (元はログ由来) なので、決まった形のときだけ当てる。
func KnownPairOf(al *allowlist.List, data map[string]any, at time.Time) (*allowlist.PairEntry, bool) {
	dir := dataStr(data, "direction")
	if dir != dirInternal && dir != dirInbound {
		return nil, false
	}
	caller := dataStr(data, "caller")
	c := assumeCallerRe.FindStringSubmatch(caller)
	r := assumeRoleRe.FindStringSubmatch(dataStr(data, "role_arn"))
	if c == nil || r == nil || len(c[2]) > maxAssumeLabel || len(r[2]) > maxAssumeLabel || (c[1] == r[1]) != (dir == dirInternal) ||
		c[1] != dataStr(data, "caller_account") || r[1] != dataStr(data, "role_account") {
		return nil, false
	}
	p := assumeParties{direction: dir, callerAccount: c[1], roleAccount: r[1], callerLabel: c[2], roleLabel: r[2]}
	e, st := pairOf(al, p, caller, AssumedWithMFA(data), at)
	return e, st == allowlist.PairApproved
}

// IsKnownPairLine は、finding が「組に当たって報告しなかった引き受けをまとめた info の行」か。呼び出し元の ARN も返す。
func IsKnownPairLine(key string, data map[string]any) (caller string, ok bool) {
	if v, _ := data["known_pair"].(bool); !v || !strings.HasPrefix(key, KnownPairKeyPrefix) {
		return "", false
	}
	return strings.TrimPrefix(key, KnownPairKeyPrefix), true
}

// IsKnownInboundPairLine は、finding が「内向きの組に当たって報告しなかった引き受けをまとめた info の行」(ADR 0121) か。外部アカウントも返す。
func IsKnownInboundPairLine(key string, data map[string]any) (account string, ok bool) {
	if v, _ := data["known_pair"].(bool); !v || dataStr(data, "direction") != dirInbound || !strings.HasPrefix(key, KnownInboundPairKeyPrefix) {
		return "", false
	}
	return strings.TrimPrefix(key, KnownInboundPairKeyPrefix), true
}

// pairNotes は、組が既知リストにあるのに報告するときに、見出しの括弧の中へ足す理由。
var pairNotes = map[allowlist.PairStatus]string{
	allowlist.PairMFARequired: "。呼び出し元とロールの組は既知だが、MFA ありと確かめられないので報告",
	allowlist.PairExpired:     "。呼び出し元とロールの組の承認は期限切れ",
}

// knownPairAgg は、組に当たって報告しなかった引き受けの、呼び出し元ごとの集計。
type knownPairAgg struct {
	*eventAgg
	label, account               string
	callers, roles, subjects, mf map[string]bool
}

// destinationNotes は、行き先が既知リストにあるのに報告するときに、見出しの括弧の中へ足す理由。
var destinationNotes = map[allowlist.Status]string{
	allowlist.StatusApproved: "。行き先は既知だが、MFA ありと確かめられないので報告",
	allowlist.StatusExpired:  "。行き先の承認は期限切れ",
}

// knownDestAgg は、報告しなかった引き受けの、行き先のアカウントごとの集計。
type knownDestAgg struct {
	*eventAgg
	callers, roles, subjects map[string]bool
}

// assumeSummary は見出し。向きが決まれば「自アカウントの … / 外部アカウント NNN の …」と向きを書き、決まらなければ従来の形 (ARN のまま) にする。
// 決定 (設計書 6 章): accountOnly (呼び出し元がアカウントしか分からない) なら、呼び出し元を record.AccountOnlyLabel の文で書く。
// ARN の末尾の `root` を表記に使わない (ルートユーザーと読める)。向きが決まらないときの caller も、呼ぶ側が同じ文にして渡す。
//
// 決定 (ADR 0047): dest (行き先の既知リストでの状態。外向きのときだけ unknown 以外になる) が approved / expired なら、括弧の中に報告する理由を足す。
// 既知にした行き先なのに報告が続く理由 (MFA が無い・不明、期限切れ) を、読む人が見出しだけで分かるようにする。
//
// 決定 (設計書 6 章): note は、引き受け先を記録の roleArn・resources 以外から取ったときの説明 (targetNotes)。括弧の最後に足す。
func assumeSummary(p assumeParties, accountOnly bool, caller, role string, count int, mfa string, dest allowlist.Status, note string) string {
	if p.direction == "" {
		return fmt.Sprintf("既知リストに無い %s が %s を %d 回引き受け (%s%s)", caller, role, count, mfaLabels[mfa], note)
	}
	who := "自アカウントの " + p.callerLabel
	switch {
	case accountOnly && p.direction == dirInternal:
		who = "自アカウント (呼び出した主体は記録に無い)" // 自アカウントの ID しか無い記録。「外部」とも root とも書かない
	case accountOnly:
		who = record.AccountOnlyLabel(p.callerAccount)
	case p.direction == dirInbound:
		who = "外部アカウント " + p.callerAccount + " の " + p.callerLabel
	}
	target := "自アカウントのロール " + p.roleLabel
	if p.direction == dirOutbound {
		target = "外部アカウント " + p.roleAccount + " のロール " + p.roleLabel
	}
	return fmt.Sprintf("既知リストに無い%s が%s を %d 回引き受け (%s、%s%s%s)", who, target, count, dirLabels[p.direction], mfaLabels[mfa], destinationNotes[dest], note)
}

// 引き受け先の出どころ (data.role_identity)。requestParameters.roleArn か記録の resources から取れたときは書かない。
// 決定 (設計書 6 章): 断られた AssumeRole の記録には、どちらも無い。caller_identity (account_only) と同じく、読む人と LLM が取り違えないよう data で区別する。
const (
	roleFromErrorMessage = "error_message" // collector が errorMessage の決まった形から取った (data.denied_role_arn)
	roleNotRecorded      = "not_recorded"  // 記録に無い。Key のロールの部分と role_arn は空のまま (既存の ack との一致と、data の互換を保つ)
)

// assumeTarget は 1 件の AssumeRole の引き受け先と、その出どころ (role_identity。roleArn・resources から取れたときは空)。
// denied_role_arn はストアから読み戻した値 (元はログ由来) なので、ロールの ARN の形のときだけ使う。
func assumeTarget(e record.TrailEvent) (role, identity string) {
	if role, _ = e.Data["role_arn"].(string); role != "" {
		return role, ""
	}
	if e.Resource != "" {
		return e.Resource, ""
	}
	if r := assumeRoleRe.FindStringSubmatch(dataStr(e.Data, "denied_role_arn")); r != nil && len(r[2]) <= maxAssumeLabel {
		return r[0], roleFromErrorMessage
	}
	return "", roleNotRecorded
}

// targetNotes は、引き受け先が記録の roleArn・resources から取れなかったときに、見出しの括弧の中へ足す説明。
// エラーの文から取れるのは断られた記録だけ (collector が errorCode のある記録でだけ取る)。
var targetNotes = map[string]string{roleFromErrorMessage: "、断られた引き受け。引き受け先はエラーの文から"}

// noTargetSummary は、引き受け先が記録に無いときの見出し。ロールの位置を空にした文 (「X が  を引き受け」) にせず、呼び出し元と混ざらない形にする。
// 向きは書かない (ロールのアカウントが分からない)。denied は断られた引き受けの数。
func noTargetSummary(caller string, count, denied int, mfa string) string {
	note := ""
	switch {
	case denied == count:
		note = "。断られた引き受け"
	case denied > 0:
		note = "。断られた引き受けを含む"
	}
	return fmt.Sprintf("既知リストに無い %s の引き受け %d 回 (引き受け先は記録に無い%s、%s)", caller, count, note, mfaLabels[mfa])
}

// assumeAgg は Key ごとの集計に、向きと MFA の判定に要る値を足したもの。
type assumeAgg struct {
	*eventAgg
	caller, role string
	identity     string // 引き受け先の出どころ (role_identity)
	denied       int    // 断られた (errorCode のある) 引き受けの数
	kind         record.PrincipalKind
	recipients   map[string]bool
	mfa          map[string]bool
	services     map[string]bool
}

func (c UnknownAssumeRole) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	evs, err := windowEvents(ctx, q, w, store.EventFilter{NamePrefixes: []string{"AssumeRole"}})
	if err != nil {
		return nil, err
	}
	aggs := map[string]*assumeAgg{}
	tr := &originTracer{}
	for _, e := range evs {
		// 決定 (ADR 0055): OIDC での引き受け (AssumeRoleWithWebIdentity) は名前で対象から外す。oidc_assume_role が (プロバイダ, sub, ロール) の組で見る。
		// この記録は呼び出し元の ARN が無く、主体が空なので今までも対象外だったが、形の結果ではなく決定として固定する (同じ出来事を二重に出さない)
		if e.Name == OIDCAssumeEvent || e.PrincipalKind == record.PrincipalService || e.PrincipalARN == "" {
			continue
		}
		_, status := al.Principal(e.PrincipalARN, w.To)
		if status == allowlist.StatusApproved {
			continue
		}
		role, identity := assumeTarget(e)
		k := e.PrincipalARN + "->" + role
		a, ok := aggs[k]
		if !ok {
			a = &assumeAgg{eventAgg: newEventAgg(), caller: e.PrincipalARN, role: role, identity: identity, kind: e.PrincipalKind,
				recipients: map[string]bool{}, mfa: map[string]bool{}, services: map[string]bool{}}
			a.extra["caller"] = e.PrincipalARN
			a.extra["caller_kind"] = string(e.PrincipalKind)
			// 引き受け先が記録に無いときも role_arn は空文字で残す (data の項目を消すのは互換を壊す変更。ADR 0054)。無いことは role_identity で示す
			a.extra["role_arn"] = role
			a.extra["allowlist_status"] = string(status)
			// 決定 (設計書 6 章): 呼び出し元がアカウントしか分からないとき (ロール側の記録) は caller_identity: account_only を足す。
			// caller と Key は ARN (`...:root`) のまま。caller_kind は主体の種類の語彙のまま (approve が種類として読む)
			markAccountOnly(a.extra, "caller_identity", e.PrincipalARN, e.PrincipalKind)
			aggs[k] = a
		}
		// 同じ Key でも、roleArn から取れた記録とエラーの文から取れた記録が混ざりうる。1 件でも roleArn・resources から取れたら、出どころは書かない
		if identity == "" {
			a.identity = ""
		}
		a.add(e.Time, e.Name, e.IP)
		a.uses = append(a.uses, tr.note(e))
		a.recipients[dataStr(e.Data, "recipient_account")] = true
		a.mfa[assumeMFA(e.Data)] = true
		if name, ok := record.ServiceName(dataStr(e.Data, "invoked_by")); ok {
			a.services[name] = true
		}
		if e.ErrorCode != "" {
			a.extra["has_errors"] = true
			a.denied++
		}
	}
	// 決定 (ADR 0081): OIDC で入ったセッションから先の引き受けに、1 段目の手がかりを付ける (判定には使わない)
	if err := tr.load(ctx, q); err != nil {
		return nil, err
	}
	obs := map[string]Observation{}
	known := map[string]*knownDestAgg{}
	pairs := map[string]*knownPairAgg{}
	for k, a := range aggs {
		// 受け取ったアカウントがイベントによって違うなら向きを決めない (1 つの証跡なら同じ値になる)
		if a.identity != "" {
			a.extra["role_identity"] = a.identity
		}
		var p assumeParties
		if len(a.recipients) == 1 {
			for recipient := range a.recipients {
				p = newAssumeParties(a.caller, a.kind, a.role, recipient)
			}
		}
		if p.direction != "" {
			a.extra["direction"] = p.direction
			a.extra["caller_account"] = p.callerAccount
			a.extra["role_account"] = p.roleAccount
		}
		// 決定: MFA は全イベントの判定が揃ったときだけ「あり / なし / 不明」。揃わなければ mixed
		// (1 件の「あり」で全体を「あり」と書かない。「不明」を「なし」に寄せない)
		mfa := mfaMixed
		if len(a.mfa) == 1 {
			for v := range a.mfa {
				mfa = v
			}
		}
		a.extra["mfa"] = mfa
		// 決定 (ADR 0047): 外向き・行き先が既知 (期限内)・MFA あり (全イベントで) の全部を満たすときだけ報告しない。
		// 1 件でも MFA なし・不明が混ざれば (mixed) 全体を今までどおり報告する
		dest, destStatus := destinationOf(al, p, w.To)
		if destStatus == allowlist.StatusApproved && mfa == mfaYes {
			kd, ok := known[p.roleAccount]
			if !ok {
				kd = &knownDestAgg{eventAgg: newEventAgg(), callers: map[string]bool{}, roles: map[string]bool{}, subjects: map[string]bool{}}
				known[p.roleAccount] = kd
			}
			kd.merge(a.eventAgg)
			kd.callers[a.caller], kd.roles[a.role], kd.subjects[dest.Subject()] = true, true, true
			if a.extra["has_errors"] == true {
				kd.extra["has_errors"] = true
			}
			continue
		}
		if destStatus != allowlist.StatusUnknown {
			a.extra["destination_status"] = string(destStatus)
		}
		// 決定 (ADR 0120): 内部の向きで組に当たる引き受けは報告しない。MFA の判定は上と同じ (不明・混在は「MFA ありと確かめられない」)
		// 決定 (ADR 0121): 内向きは caller_account の組に当て、外部アカウントごとにまとめる (Key は known-inbound-pair:<アカウント>)
		pair, pairStatus := pairOf(al, p, a.caller, mfa == mfaYes, w.To)
		if pairStatus == allowlist.PairApproved {
			k := KnownPairKeyPrefix + a.caller
			if pair.Inbound() {
				k = KnownInboundPairKeyPrefix + p.callerAccount
			}
			kp, ok := pairs[k]
			if !ok {
				kp = &knownPairAgg{eventAgg: newEventAgg(), label: p.callerLabel, account: p.callerAccount,
					callers: map[string]bool{}, roles: map[string]bool{}, subjects: map[string]bool{}, mf: map[string]bool{}}
				pairs[k] = kp
			}
			kp.merge(a.eventAgg)
			kp.callers[a.caller], kp.roles[a.role], kp.subjects[pair.Subject()], kp.mf[mfa] = true, true, true, true
			if a.extra["has_errors"] == true {
				kp.extra["has_errors"] = true
			}
			continue
		}
		if pairStatus != allowlist.PairUnknown {
			a.extra["pair_status"] = string(pairStatus)
		}
		// 決定: 送信元の IP が無いとき (コンソールのスイッチロールなど、送信元が AWS のサービス名の記録) は、どのサービス経由かを出す (root_usage と同じ)
		if len(a.ips) == 0 && len(a.services) > 0 {
			a.extra["invoked_by"] = capList(sortedKeys(a.services), maxInvokedBy)
		}
		tr.attach(a.extra, a.uses)
		caller := a.caller
		acct, accountOnly := record.ExternalAccount(a.caller, a.kind)
		if accountOnly {
			caller = record.AccountOnlyLabel(acct)
		}
		summary := assumeSummary(p, accountOnly, caller, a.role, a.count, mfa, destStatus, pairNotes[pairStatus]+targetNotes[a.identity])
		if a.identity == roleNotRecorded {
			summary = noTargetSummary(caller, a.count, a.denied, mfa)
		}
		// 決定 (Issue #161): 全部が断られた引き受けは 1 段下げて medium (oidc_assume_role・ecs_exec・unused_region_activity の失敗の試行と同じ)。
		// 1 件でも成功していれば high のまま。同じ組の成功が後で加われば high に上がる (片付けの表の「上がる余地あり」)
		sev := High
		if a.denied == a.count {
			sev = Medium
		}
		obs[k] = Observation{
			Check:    c.Name(),
			Key:      k,
			Severity: sev,
			Summary:  summary,
			// 決定: Fingerprint の形は変えない (向きは Key から決まる。MFA を足すと既存の finding が一斉に changed になる)
			Fingerprint: fingerprint(sev, a.ips, a.extra["allowlist_status"]),
			Data:        a.data(),
		}
	}
	// 決定 (ADR 0047): 報告しなかった分を黙って消さない。行き先のアカウントごとに info で 1 行出す (件数・通知には数えない)。
	// Fingerprint は固定する: 呼び出し元やロールの顔ぶれは毎時の窓で変わるので、入れると毎回 changed になる。
	// caller / role_arn は持たせない (approve が主体として読む項目。この行を主体の承認の対象にしない)
	for acct, kd := range known {
		kd.extra["known_destination"] = true
		kd.extra["role_account"] = acct
		kd.extra["direction"] = dirOutbound
		kd.extra["mfa"] = mfaYes
		kd.extra["callers"] = capList(sortedKeys(kd.callers), maxKnownDestinationList)
		kd.extra["callers_total"] = len(kd.callers)
		kd.extra["roles"] = capList(sortedKeys(kd.roles), maxKnownDestinationList)
		kd.extra["roles_total"] = len(kd.roles)
		kd.extra["allowlist_subjects"] = sortedKeys(kd.subjects)
		k := KnownDestinationKeyPrefix + acct
		obs[k] = Observation{
			Check:       c.Name(),
			Key:         k,
			Severity:    Info,
			Summary:     fmt.Sprintf("既知の行き先 (外部アカウント %s) への MFA ありの引き受け %d 回は報告していない (呼び出し元 %d、ロール %d)", acct, kd.count, len(kd.callers), len(kd.roles)),
			Fingerprint: fingerprint(Info, nil, "known-destination"),
			Data:        kd.data(),
		}
	}
	// 決定 (ADR 0120): 組に当たって報告しなかった分も黙って消さない。呼び出し元ごとに info で 1 行出す (Fingerprint は固定。理由は上と同じ)。
	// caller / role_arn は持たせない (approve が主体として読む項目。この行を主体の承認の対象にしない)。呼び出し元は pair_caller
	// 決定 (ADR 0121): 内向きの行は外部アカウントごと。呼び出し元は主体ではないので pair_caller を持たせず、記録の呼び出し元の ARN を callers に出す
	for k, kp := range pairs {
		mfa := mfaMixed
		if len(kp.mf) == 1 {
			for v := range kp.mf {
				mfa = v
			}
		}
		kp.extra["known_pair"] = true
		kp.extra["caller_account"] = kp.account
		kp.extra["mfa"] = mfa
		kp.extra["roles"] = capList(sortedKeys(kp.roles), maxKnownDestinationList)
		kp.extra["roles_total"] = len(kp.roles)
		kp.extra["allowlist_subjects"] = sortedKeys(kp.subjects)
		summary := fmt.Sprintf("既知の組 (assume_pairs) に当たる、自アカウントの %s の引き受け %d 回は報告していない (ロール %d)", kp.label, kp.count, len(kp.roles))
		fp := "known-pair"
		if strings.HasPrefix(k, KnownInboundPairKeyPrefix) {
			kp.extra["direction"] = dirInbound
			kp.extra["callers"] = capList(sortedKeys(kp.callers), maxKnownDestinationList)
			kp.extra["callers_total"] = len(kp.callers)
			summary = fmt.Sprintf("既知の組 (assume_pairs) に当たる、外部アカウント %s からの引き受け %d 回は報告していない (ロール %d)", kp.account, kp.count, len(kp.roles))
			fp = "known-inbound-pair"
		} else {
			kp.extra["direction"] = dirInternal
			kp.extra["pair_caller"] = strings.TrimPrefix(k, KnownPairKeyPrefix)
		}
		obs[k] = Observation{
			Check:       c.Name(),
			Key:         k,
			Severity:    Info,
			Summary:     summary,
			Fingerprint: fingerprint(Info, nil, fp),
			Data:        kp.data(),
		}
	}
	return sortedObs(obs), nil
}
