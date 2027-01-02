package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/checks"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// 人の判断による finding の操作 (設計書 6-2): review / approve / ack / snooze / resolve。

// ApproveTarget は approve が allowlist に追記する対象。
type ApproveTarget struct {
	ARN        string `json:"arn,omitempty"`
	Account    string `json:"account,omitempty"`
	ARNPattern string `json:"arn_pattern,omitempty"`
	// Label はレポートと同じ表示 (外部アカウントの root は「外部アカウント NNN」)。
	Label string `json:"label"`
}

// Subject は allowlist のエントリと同じ形の表示。
func (t ApproveTarget) Subject() string {
	return allowlist.NewEntry{ARN: t.ARN, Account: t.Account, ARNPattern: t.ARNPattern}.Subject()
}

// ReviewItem は review の 1 行。
// review --format json のスキーマの名前と版 (ADR 0054)。名前は `arata schema <名前>` の名前。
//
// 決定 (ADR 0054): 出力の最上位は ReviewItem の配列のまま、版 1 として固定する。配列には schema / schema_version の項目を足せないが、
// オブジェクトで包むのは互換を壊す変更で、この出力は playbook が LLM に読ませている。包むのは、ほかの理由で版を上げるときに一緒に行う。
const (
	ReviewSchema        = "review"
	ReviewSchemaVersion = 1
)

type ReviewItem struct {
	ID          string         `json:"id"`
	Check       string         `json:"check"`
	Key         string         `json:"key"`
	Severity    string         `json:"severity" jsonschema:"enum=critical|high|medium|low|info"`
	Status      string         `json:"status"`
	Summary     string         `json:"summary"`
	FirstSeen   string         `json:"first_seen"`
	LastSeen    string         `json:"last_seen"`
	SnoozeUntil string         `json:"snooze_until,omitempty"`
	Data        map[string]any `json:"data"`
	// Approve は approve できる finding (主体に関するもの) の追記対象。それ以外は ack / snooze / resolve で扱う。
	Approve *ApproveTarget `json:"approve,omitempty"`
	// ApproveDestination は、`approve --destination` で行き先として既知にできる finding (unknown_assume_role の外向き・MFA あり) の、
	// 行き先のアカウント ID (ADR 0047)。それ以外は空。
	ApproveDestination string `json:"approve_destination,omitempty"`
	// ApproveShared は、`approve --shared` で人の多い送信元にできる finding (rate_limited_ip・login_bruteforce で、まだ shared_sources に無い IP) の、
	// 既定で書く範囲 (IP の /32、IPv6 は /128。ADR 0094 の 1 節)。それ以外は空。
	ApproveShared string `json:"approve_shared,omitempty"`
	// Triage は許す操作と根拠の文書 (ADR 0068 の 4 節)。AI が片付けの案を出すときは、ここに無い操作を提案しない。
	Triage TriageInfo `json:"triage"`
	// LastAction は最後の人の片付けの操作 (ADR 0068)。記録が無ければ省く (acked / snoozed で無いのは、ストアの schema 8 より前の操作)。
	LastAction *LastAction `json:"last_action,omitempty"`
}

// LastAction は片付けの操作 1 件 (finding_actions の最後の行)。
type LastAction struct {
	Action string `json:"action" jsonschema:"enum=ack|snooze|resolve|approve"`
	// By は操作した人 (ハンドル。メールアドレスや氏名は受け付けていない)。
	By string `json:"by"`
	// Reason は利用者が書いた理由 (空なら無し)。信用できない入力として扱う。
	Reason string `json:"reason"`
	// Forced は --force で守りを越えた操作。
	Forced bool `json:"forced"`
	// Severity は操作したときの重大度。
	Severity string `json:"severity" jsonschema:"enum=critical|high|medium|low|info"`
	// Summary は操作したときの見出し。今の見出し (最上位の summary) と比べると、片付けた後に増えたことが分かる。記録が無ければ省く (ストアの schema 20 より前の操作)。
	Summary string `json:"summary,omitempty"`
	// At は操作した時刻 (RFC3339、UTC)。
	At string `json:"at"`
	// SnoozeUntil は snooze の期日 (RFC3339、UTC)。
	SnoozeUntil string `json:"snooze_until,omitempty"`
}

func lastActionOf(a store.FindingAction) *LastAction {
	out := &LastAction{Action: a.Action, By: a.By, Reason: a.Reason, Forced: a.Forced, Severity: a.Severity, Summary: a.Summary, At: a.At.UTC().Format(time.RFC3339)}
	if !a.SnoozeUntil.IsZero() {
		out.SnoozeUntil = a.SnoozeUntil.UTC().Format(time.RFC3339)
	}
	return out
}

// DefaultReviewStatuses は review の既定 (未対応の一覧)。
var DefaultReviewStatuses = []string{store.FindingOpen, store.FindingAcked}

// Review は指定した状態の finding を重大度の高い順 → 初出の古い順に返す。対話はしない (組み込み側の LLM が人に聞く材料)。
func (e *Engine) Review(ctx context.Context, statuses []string) ([]ReviewItem, error) {
	if len(statuses) == 0 {
		statuses = DefaultReviewStatuses
	}
	for _, s := range statuses {
		switch s {
		case store.FindingOpen, store.FindingAcked, store.FindingSnoozed, store.FindingResolved:
		default:
			return nil, e.configErr(fmt.Errorf("unknown status %q (open|acked|snoozed|resolved)", s))
		}
	}
	fs, err := e.st.Findings(ctx, "", statuses)
	if err != nil {
		return nil, err
	}
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := checks.Severity(fs[i].Severity).Rank(), checks.Severity(fs[j].Severity).Rank()
		if ri != rj {
			return ri > rj
		}
		if !fs[i].FirstSeen.Equal(fs[j].FirstSeen) {
			return fs[i].FirstSeen.Before(fs[j].FirstSeen)
		}
		return fs[i].ID < fs[j].ID
	})
	last, err := e.st.LastFindingActions(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ReviewItem, 0, len(fs))
	for _, f := range fs {
		it := ReviewItem{ID: f.ID, Check: f.Check, Key: f.Key, Severity: f.Severity, Status: f.Status, Summary: f.Summary,
			FirstSeen: f.FirstSeen.UTC().Format(time.RFC3339), LastSeen: f.LastSeen.UTC().Format(time.RFC3339), Data: f.Data}
		if it.Data == nil {
			// 必須の項目を null で出さない (ADR 0054)
			it.Data = map[string]any{}
		}
		if !f.SnoozeUntil.IsZero() {
			it.SnoozeUntil = f.SnoozeUntil.UTC().Format(time.RFC3339)
		}
		if it.Data == nil {
			it.Data = map[string]any{}
		}
		if a, ok := last[f.ID]; ok {
			it.LastAction = lastActionOf(a)
		}
		it.Triage = triageOf(f)
		if t, err := ApproveTargetOf(f); err == nil {
			it.Approve = t
		}
		if acct, _, err := destinationTargetOf(f); err == nil {
			it.ApproveDestination = acct
		}
		if cidr, err := sharedTargetOf(f); err == nil {
			it.ApproveShared = cidr
		}
		out = append(out, it)
	}
	return out, nil
}

// errNotApprovable は主体に関しない finding を approve しようとしたとき。
var errNotApprovable = errors.New("not approvable")

// ApproveTargetOf は finding から allowlist に追記する主体を決める。
//
// 決定:
//   - new_principal: Key の主体。unknown_assume_role: 呼び出し元 (caller)。iam_changes: 変更した主体 (`--tag deploy` で既知デプロイ主体にする用途)
//   - 主体が外部アカウントの root (SaaS 連携のクロスアカウント AssumeRole) なら `account:` で承認する
//   - それ以外のチェック (root_usage、アプリ層など) は主体の承認ではないので approve できない (ack / snooze / resolve を使う)
func ApproveTargetOf(f store.Finding) (*ApproveTarget, error) {
	arn, k, err := subjectPrincipal(f)
	if err != nil {
		return nil, err
	}
	if acct, ok := record.ExternalAccount(arn, k); ok {
		return &ApproveTarget{Account: acct, Label: record.PrincipalLabel(arn, k)}, nil
	}
	return &ApproveTarget{ARN: arn, Label: arn}, nil
}

// subjectPrincipal は finding の対象主体 (approve で承認する主体) の ARN と種類。
func subjectPrincipal(f store.Finding) (string, record.PrincipalKind, error) {
	var arn, kind string
	switch f.Check {
	case "new_principal":
		arn, kind = f.Key, str(f.Data["kind"])
	case "unknown_assume_role":
		if _, ok := checks.IsKnownDestinationLine(f.Key, f.Data); ok {
			return "", "", fmt.Errorf("%w: this line only records assumptions that were not reported (known destination with MFA); there is nothing to approve", errNotApprovable)
		}
		if _, ok := checks.IsKnownPairLine(f.Key, f.Data); ok {
			return "", "", fmt.Errorf("%w: this line only records assumptions that were not reported (known caller and role pair in assume_pairs); there is nothing to approve", errNotApprovable)
		}
		if _, ok := checks.IsKnownInboundPairLine(f.Key, f.Data); ok {
			return "", "", fmt.Errorf("%w: this line only records assumptions that were not reported (known external account and role pair in assume_pairs); there is nothing to approve", errNotApprovable)
		}
		arn, kind = str(f.Data["caller"]), str(f.Data["caller_kind"])
	case "iam_changes":
		arn, kind = str(f.Data["principal"]), str(f.Data["principal_kind"])
		if kind == string(record.PrincipalRoot) {
			return "", "", fmt.Errorf("%w: the root user cannot be approved", errNotApprovable)
		}
	case "oidc_assume_role":
		return "", "", fmt.Errorf("%w: approve does not write oidc_subjects; add the entry point (provider, role, repo and refs / environments) to oidc_subjects in allowlist.yaml by hand "+
			"(see `arata help ai playbook oidc_assume_role`), or use snooze / resolve", errNotApprovable)
	case "ecs_exec":
		// 決定 (ADR 0072 の 8 節): 主体を既知にするのは new_principal の approve (既知でも medium で毎回報告する)。片付けは snooze か resolve
		return "", "", fmt.Errorf("%w: ecs_exec findings are not about a principal to approve; make the principal known by approving its new_principal finding, and use snooze or resolve here", errNotApprovable)
	default:
		return "", "", fmt.Errorf("%w: %s findings are not about a principal; use ack, snooze or resolve", errNotApprovable, f.Check)
	}
	if arn == "" {
		return "", "", fmt.Errorf("%w: finding has no principal ARN", errNotApprovable)
	}
	return arn, record.PrincipalKind(kind), nil
}

// allowlistResolvable は、主体が allowlist で承認されたら解消してよいチェック。どちらも「allowlist に無いこと」自体を報告している。
//
// 決定: iam_changes は含めない。承認済み (deploy タグ無し) の主体による IAM 変更も medium で報告するチェックなので、
// 承認を理由に解消すると次の観測で new に戻り、毎回 resolved → new を繰り返す。iam_changes は approve した 1 件だけを resolved にする。
//
// 決定 (ADR 0055): oidc_assume_role も含める。こちらは主体の承認 (principals) では解消せず、入り口が oidc_subjects で既知になったときだけ解消する。
var allowlistResolvable = map[string]bool{"new_principal": true, "unknown_assume_role": true, "oidc_assume_role": true}

// 既知リストによって解消した finding の Data["resolved_reason"]。
const (
	// ReasonAllowlisted は、対象主体が principals で承認された。
	ReasonAllowlisted = "allowlisted"
	// ReasonKnownDestination は、外向き・MFA ありの引き受けの行き先が assume_destinations で既知になった (ADR 0047)。
	ReasonKnownDestination = "known_destination"
	// ReasonDestinationRemoved は、報告しなかった引き受けをまとめた info の行の行き先が、既知リストから外れた (期限切れを含む)。
	ReasonDestinationRemoved = "destination_removed"
	// ReasonKnownPair は、内部の引き受けの呼び出し元とロールの組が assume_pairs で既知になった (ADR 0120)。
	ReasonKnownPair = "known_pair"
	// ReasonPairRemoved は、組に当たって報告しなかった引き受けをまとめた info の行の呼び出し元が、assume_pairs の期限内の項目から無くなった。
	ReasonPairRemoved = "pair_removed"
	// ReasonKnownOIDCSubject は、OIDC の引き受けの入り口が oidc_subjects で既知になった (ADR 0055)。
	ReasonKnownOIDCSubject = "known_oidc_subject"
	// ReasonOIDCSubjectRemoved は、報告しなかった OIDC の引き受けをまとめた info の行のロールが、oidc_subjects の期限内の項目から無くなった。
	ReasonOIDCSubjectRemoved = "oidc_subject_removed"
)

// allowlistResolution は、finding が al によって at 時点で解消されるか (理由と、根拠になった既知リストの項目の表示) を返す。解消しないなら空。
//
// 決定 (ADR 0047): unknown_assume_role は、主体の承認に加えて、行き先の既知でも解消する。満たす条件はチェックが報告しない条件と同じ
// (外向き・行き先が期限内で既知・finding の mfa が true)。ack 済みの finding も同じ条件で解消する (MFA が無い・不明のものは残る)。
// 報告しなかった分の info の行は、行き先の期限内の項目が無くなったら解消する (「報告していない」という行を残さない)。
//
// 決定 (ADR 0055): oidc_assume_role は、知らない組として報告した finding の組が oidc_subjects で既知になったら解消する (人が既知リストに入り口を書いた後)。
// 時間帯・送信元の外の finding と、平常帯の行は解消しない (入り口は既に既知)。info の行は、ロールが期限内の項目から無くなったら解消する。
// principals での承認 (ロールを主体として承認) では解消しない。
//
// 決定 (ADR 0120): unknown_assume_role は、内部の引き受けの組が assume_pairs で既知になったときも解消する (条件はチェックが報告しない条件と同じ。
// require_mfa の項目なら finding の mfa が true)。組に当たって報告しなかった分の info の行は、呼び出し元の期限内の項目が無くなったら解消する。
// 決定 (ADR 0121): 内向きの組 (caller_account) も同じ。理由の名前も同じ (known_pair・pair_removed)。info の行は外部アカウントの期限内の項目が無くなったら解消する。
func allowlistResolution(al *allowlist.List, f store.Finding, at time.Time) (reason, subject string) {
	if f.Check == "oidc_assume_role" {
		if role, ok := checks.IsKnownOIDCLine(f.Key, f.Data); ok {
			if al.OIDCRoleKnown(role, at) {
				return "", ""
			}
			return ReasonOIDCSubjectRemoved, ""
		}
		if entry, ok := checks.KnownOIDCSubjectOf(al, f.Key, f.Data, at); ok {
			return ReasonKnownOIDCSubject, entry.Subject()
		}
		return "", ""
	}
	if f.Check == "unknown_assume_role" {
		if acct, ok := checks.IsKnownDestinationLine(f.Key, f.Data); ok {
			if al.HasAssumeDestination(acct, at) {
				return "", ""
			}
			return ReasonDestinationRemoved, ""
		}
		if caller, ok := checks.IsKnownPairLine(f.Key, f.Data); ok {
			if al.HasAssumePair(caller, at) {
				return "", ""
			}
			return ReasonPairRemoved, ""
		}
		if account, ok := checks.IsKnownInboundPairLine(f.Key, f.Data); ok {
			if al.HasInboundPair(account, at) {
				return "", ""
			}
			return ReasonPairRemoved, ""
		}
	}
	if arn, _, err := subjectPrincipal(f); err == nil {
		if entry, st := al.Principal(arn, at); st == allowlist.StatusApproved {
			return ReasonAllowlisted, entry.Subject()
		}
	}
	if f.Check == "unknown_assume_role" {
		if entry, ok := checks.KnownDestinationOf(al, f.Data, at); ok {
			return ReasonKnownDestination, entry.Subject()
		}
		if entry, ok := checks.KnownPairOf(al, f.Data, at); ok {
			return ReasonKnownPair, entry.Subject()
		}
	}
	return "", ""
}

// destinationTargetOf は、`approve --destination` で行き先として既知にする対象 (行き先のアカウントと、引き受けたロールの名前) を finding から決める。
//
// 決定 (ADR 0047): 対象は unknown_assume_role の外向きで、MFA ありの finding だけ。MFA が無い・不明の finding は、行き先を既知にしても
// 報告が続く (approve したのに消えない、を作らない)。アカウントは finding の role_arn (ログ由来) から取るので、12 桁のロールの ARN として
// 読め、role_account と一致するときだけ使う。
func destinationTargetOf(f store.Finding) (account, role string, err error) {
	if f.Check != "unknown_assume_role" {
		return "", "", fmt.Errorf("%w: --destination is only for unknown_assume_role findings (this is %s)", errNotApprovable, f.Check)
	}
	if _, ok := checks.IsKnownDestinationLine(f.Key, f.Data); ok {
		return "", "", fmt.Errorf("%w: this line only records assumptions that were not reported; its destination is already known", errNotApprovable)
	}
	account, role, ok := checks.OutboundTargetOf(f.Data)
	if !ok {
		return "", "", fmt.Errorf("%w: --destination is only for outbound assumptions (a principal of the audited account assuming a role in another account); this finding has direction %q",
			errNotApprovable, str(f.Data["direction"]))
	}
	if !checks.AssumedWithMFA(f.Data) {
		return "", "", fmt.Errorf("%w: this finding is not confirmed to use MFA (mfa: %s). A known destination only silences assumptions with MFA, so it would still be reported; "+
			"require MFA for the caller, or use ack / snooze", errNotApprovable, str(f.Data["mfa"]))
	}
	return account, role, nil
}

// resolveAllowlisted は open / acked / snoozed の finding のうち、対象主体が al で承認済み (at 時点で有効) のものを resolved にして返す。
// approve の直後と evaluate の冒頭 (人が allowlist.yaml を直接編集した場合の経路) で呼ぶ。
func (e *Engine) resolveAllowlisted(ctx context.Context, al *allowlist.List, at, now time.Time, skipID string) ([]store.Finding, error) {
	fs, err := e.st.Findings(ctx, "", []string{store.FindingOpen, store.FindingAcked, store.FindingSnoozed})
	if err != nil {
		return nil, err
	}
	var out []store.Finding
	for _, f := range fs {
		if f.ID == skipID || !allowlistResolvable[f.Check] {
			continue
		}
		reason, subject := allowlistResolution(al, f, at)
		if reason == "" {
			continue
		}
		data := map[string]any{}
		for k, v := range f.Data {
			data[k] = v
		}
		data["resolved_reason"] = reason
		if subject != "" {
			data["allowlist_subject"] = subject
		}
		f.Data, f.Status, f.LastChanged, f.SnoozeUntil = data, store.FindingResolved, now, time.Time{}
		f.SettledEvidence, f.SettledAt = f.Evidence, now // 片付け済みの証拠 (ADR 0103 の 2 節)
		if err := e.st.UpsertFinding(ctx, f); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	evs := make([]store.FindingEvent, 0, len(out))
	for _, f := range out {
		evs = append(evs, findingEvent(f, string(checks.ClassResolved), now, e.runID, e.runProfile))
	}
	return out, e.st.AddFindingEvents(ctx, evs)
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

// ApproveOptions は approve の指定。
type ApproveOptions struct {
	Note    string
	Expires string // YYYY-MM-DD
	Tags    []string
	By      string // 空なら OS のユーザー名
	Commit  bool   // allowlist.yaml を git commit する
	// Account は主体のアカウント全体を承認する (`account:`)。ARNPattern は glob で承認する。どちらも空なら主体そのもの。
	Account    bool
	ARNPattern string
	// ExpectedDenied は access_denied の finding の主体に、想定済みの拒否 (「サービス:操作」の glob) を付けて追記する (ADR 0022)。
	ExpectedDenied []string
	// Destination は、主体ではなく、外向きの引き受けの行き先のアカウントを assume_destinations に追記する (ADR 0047)。
	// DestinationRoles を付けると、そのロール (名前の glob) だけに絞る (付ければ Destination も指定したものとして扱う)。
	Destination      bool
	DestinationRoles []string
	// Shared は、主体ではなく、finding の IP を人の多い送信元として shared_sources に追記する (ADR 0094 の 1 節)。
	// SharedCIDR を付けると、その範囲 (finding の IP を含むネットワーク) で書く (付ければ Shared も指定したものとして扱う)。
	Shared     bool
	SharedCIDR string
	// AllowCloud は、--shared で足す範囲がクラウドの事業者の範囲 (設定の ip_ranges) と重なっても足す (ADR 0095 の 5 節)。
	// VPN・プロキシの出口がクラウドにあることがあるので禁止はしないが、付けなければ止める。--shared と一緒にだけ使える。
	AllowCloud bool
}

// ApproveResult は approve の結果。
type ApproveResult struct {
	Finding store.Finding
	Entry   allowlist.NewEntry
	// Destination は --destination で assume_destinations に追記した行き先 (このとき Entry は空)。
	Destination *allowlist.NewDestination
	// Shared は --shared で shared_sources に追記した送信元 (このとき Entry は空)。
	Shared    *allowlist.NewSharedSource
	Added     string // allowlist.yaml に追記したテキスト
	Committed bool
	// AlsoResolved は、追記後の allowlist で対象主体が承認済みになったため一緒に resolved にした他の finding。
	AlsoResolved []store.Finding
	// KeptOpen は finding を resolved にしなかったこと (--expected-denied。次の run で除いて数え直す)。
	KeptOpen bool
}

// Subject は追記した項目の表示 (主体なら arn / account:NNN / arn_pattern、行き先なら assume_destination:NNN)。
func (r *ApproveResult) Subject() string {
	if r.Destination != nil {
		return r.Destination.Subject()
	}
	if r.Shared != nil {
		return r.Shared.Subject()
	}
	return r.Entry.Subject()
}

// deniedTargetOf は access_denied の finding の主体 (expected_denied を付ける対象)。
func deniedTargetOf(f store.Finding) (*ApproveTarget, error) {
	arn, kind := str(f.Data["principal"]), record.PrincipalKind(str(f.Data["principal_kind"]))
	if arn == "" {
		return nil, fmt.Errorf("%w: finding has no principal ARN", errNotApprovable)
	}
	if acct, ok := record.ExternalAccount(arn, kind); ok {
		return &ApproveTarget{Account: acct, Label: record.PrincipalLabel(arn, kind)}, nil
	}
	return &ApproveTarget{ARN: arn, Label: arn}, nil
}

// Approve は finding の主体を allowlist.yaml に追記し、finding を resolved にする (設計書 6-2)。
// 人 (または人の承認を得た LLM) が実行する前提。git への commit は既定では人が行い、Commit で代行する。
func (e *Engine) Approve(ctx context.Context, id string, o ApproveOptions) (*ApproveResult, error) {
	f, err := e.findingForUpdate(ctx, id)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(o.Note) == "" {
		return nil, e.configErr(errors.New("--note is required (why this principal is legitimate)"))
	}
	// --note と承認者は片付けの記録にも残すので、ack などの --reason / --by と同じ形に絞る (ADR 0068)
	if _, err := e.triageAction(store.ActionApprove, e.approvedBy(o), o.Note); err != nil {
		return nil, err
	}
	if (o.Destination || len(o.DestinationRoles) > 0) && (o.Shared || o.SharedCIDR != "") {
		return nil, e.configErr(errors.New("--destination and --shared cannot be combined"))
	}
	if o.Destination || len(o.DestinationRoles) > 0 {
		return e.approveDestination(ctx, f, o)
	}
	if o.Shared || o.SharedCIDR != "" {
		return e.approveShared(ctx, f, o)
	}
	if o.AllowCloud {
		return nil, e.configErr(errors.New("--allow-cloud is only for --shared"))
	}
	var target *ApproveTarget
	switch {
	case len(o.ExpectedDenied) > 0 && f.Check != "access_denied":
		return nil, e.configErr(fmt.Errorf("finding %s: --expected-denied is only for access_denied findings (this is %s)", id, f.Check))
	case len(o.ExpectedDenied) > 0:
		target, err = deniedTargetOf(*f)
	case f.Check == "access_denied":
		// 決定 (ADR 0021・0022): 主体の承認は「居ること」を認めるもので、権限を探ってよいではない。access_denied は主体ごと承認しない
		err = fmt.Errorf("%w: approve access_denied with --expected-denied <service:Action> for expected denials, or use ack / snooze", errNotApprovable)
	default:
		target, err = ApproveTargetOf(*f)
	}
	if err != nil {
		return nil, e.configErr(fmt.Errorf("finding %s: %w", id, err))
	}
	for _, g := range o.ExpectedDenied {
		if err := allowlist.CheckDeniedGlob(g); err != nil {
			return nil, e.configErr(fmt.Errorf("--expected-denied %w", err))
		}
	}
	now := e.deps.Now()
	entry := allowlist.NewEntry{Note: o.Note, ApprovedAt: now.UTC().Format(record.DateLayout), Tags: o.Tags, ExpectedDenied: o.ExpectedDenied}
	switch {
	case o.ARNPattern != "":
		entry.ARNPattern = o.ARNPattern
		if err := checkPatternTarget(o.ARNPattern, target.ARN, target.Account); err != nil {
			return nil, e.configErr(err)
		}
	case o.Account || target.Account != "":
		entry.Account = target.Account
		if entry.Account == "" {
			entry.Account = allowlist.AccountOf(target.ARN)
		}
	default:
		entry.ARN = target.ARN
	}
	if entry.Expires, err = e.approveExpires(o.Expires, now); err != nil {
		return nil, err
	}
	entry.ApprovedBy = e.approvedBy(o)
	if err := e.checkCommit(ctx, o); err != nil {
		return nil, err
	}
	added, err := allowlist.Append(e.cfg.Allowlist, entry)
	if errors.Is(err, allowlist.ErrAlreadyListed) && len(o.ExpectedDenied) > 0 {
		// 既存の項目は書き換えない (ADR 0010)。足す行を示して人に任せる
		return nil, e.configErr(fmt.Errorf("%s is already in %s; add (or merge into) this line of that entry by hand:\n    expected_denied: %s",
			entry.Subject(), e.cfg.Allowlist, allowlist.FormatExpectedDenied(o.ExpectedDenied)))
	}
	if err != nil {
		return nil, e.configErr(err)
	}
	res := &ApproveResult{Finding: *f, Entry: entry, Added: added}
	if len(o.ExpectedDenied) > 0 {
		// 決定: access_denied は resolved にしない。次の run で想定済みの拒否を除いて数え直し、閾値を下回れば報告されなくなる
		res.KeptOpen = true
	} else if err := e.st.SetFindingStatus(ctx, f.ID, store.FindingResolved, time.Time{}, now, store.Action{Name: store.ActionApprove, By: entry.ApprovedBy, Reason: o.Note}); err != nil {
		return nil, err
	}
	msg := fmt.Sprintf("allowlist: approve %s\n\nfinding: %s (%s)\nnote: %s\napproved_by: %s\n", entry.Subject(), f.ID, f.Check, o.Note, entry.ApprovedBy)
	if len(o.ExpectedDenied) > 0 {
		msg = fmt.Sprintf("allowlist: expected_denied for %s\n\nfinding: %s (%s)\nexpected_denied: %s\nnote: %s\napproved_by: %s\n",
			entry.Subject(), f.ID, f.Check, allowlist.FormatExpectedDenied(o.ExpectedDenied), o.Note, entry.ApprovedBy)
	}
	return res, e.finishApprove(ctx, res, entry.ApprovedBy, msg, o.Commit, now)
}

// approveExpires は --expires を確かめる (空なら空)。
func (e *Engine) approveExpires(expires string, now time.Time) (string, error) {
	if expires == "" {
		return "", nil
	}
	t, err := time.Parse(record.DateLayout, expires)
	if err != nil {
		return "", e.configErr(fmt.Errorf("--expires %q: want YYYY-MM-DD", expires))
	}
	if !t.Add(24 * time.Hour).After(now) {
		return "", e.configErr(fmt.Errorf("--expires %s is already past", expires))
	}
	return expires, nil
}

// approvedBy は approved_by (--by。空なら OS のユーザー名)。
func (e *Engine) approvedBy(o ApproveOptions) string {
	if o.By != "" {
		return o.By
	}
	return e.deps.User()
}

// checkCommit は --commit ができること (既知リストが git の作業ツリーにある) を、書く前に確かめる。
func (e *Engine) checkCommit(ctx context.Context, o ApproveOptions) error {
	if !o.Commit {
		return nil
	}
	if _, err := e.deps.Git(ctx, filepath.Dir(e.cfg.Allowlist), "rev-parse", "--is-inside-work-tree"); err != nil {
		return e.configErr(fmt.Errorf("--commit: %s is not in a git work tree: %w", filepath.Dir(e.cfg.Allowlist), err))
	}
	return nil
}

// finishApprove は、既知リストに追記した後の共通の後始末: 追記後の既知リストで解消する他の finding を resolved にし、--commit なら commit する。
func (e *Engine) finishApprove(ctx context.Context, res *ApproveResult, by, msg string, commit bool, now time.Time) error {
	f := res.Finding
	// 同じ主体 (account / arn_pattern なら一致する全主体)・同じ行き先の他の finding も解消する。evaluate を待つと event 型の finding は open のまま残るため
	al, err := allowlist.Load(e.cfg.Allowlist)
	if err != nil {
		return err
	}
	e.al = al
	if res.AlsoResolved, err = e.resolveAllowlisted(ctx, al, now, now, f.ID); err != nil {
		return err
	}
	e.log.Info("approved", "finding", f.ID, "check", f.Check, "subject", res.Subject(), "by", by, "allowlist", e.cfg.Allowlist, "also_resolved", len(res.AlsoResolved))
	if commit {
		dir, name := filepath.Dir(e.cfg.Allowlist), filepath.Base(e.cfg.Allowlist)
		if _, err := e.deps.Git(ctx, dir, "add", "--", name); err != nil {
			return fmt.Errorf("git add: %w", err)
		}
		// パスを指定して commit し、他に stage されている変更を巻き込まない
		if _, err := e.deps.Git(ctx, dir, "commit", "-m", msg, "--", name); err != nil {
			return fmt.Errorf("git commit: %w", err)
		}
		res.Committed = true
	}
	return nil
}

// approveDestination は `approve <id> --destination`: finding (unknown_assume_role の外向き・MFA あり) の行き先のアカウントを、
// allowlist.yaml の assume_destinations に追記し、finding を resolved にする (ADR 0047)。
//
// 決定:
//   - 主体 (呼び出し元) は承認しない。同じ人の、知らないアカウントへの引き受けは報告され続ける
//   - 既定はアカウント全体。--destination-role <glob> (複数可) でロールに絞る。絞るときは、finding のロールがどれかに一致することを求める
//     (approve したのに、その finding が消えない、を作らない)
//   - 主体の承認の指定 (--account / --arn-pattern / --tag / --expected-denied) とは一緒に使えない
//   - 追記後は、同じ行き先への外向き・MFA ありの他の finding (ack 済みを含む) も resolved にする
func (e *Engine) approveDestination(ctx context.Context, f *store.Finding, o ApproveOptions) (*ApproveResult, error) {
	if o.Account || o.ARNPattern != "" || len(o.Tags) > 0 || len(o.ExpectedDenied) > 0 {
		return nil, e.configErr(errors.New("--destination adds a destination account to assume_destinations, not a principal: it cannot be combined with --account, --arn-pattern, --tag or --expected-denied"))
	}
	account, role, err := destinationTargetOf(*f)
	if err != nil {
		return nil, e.configErr(fmt.Errorf("finding %s: %w", f.ID, err))
	}
	covered := len(o.DestinationRoles) == 0
	for _, g := range o.DestinationRoles {
		if err := allowlist.CheckDestinationRole(g); err != nil {
			return nil, e.configErr(fmt.Errorf("--destination-role %w", err))
		}
		if ok, err := allowlist.MatchPattern(g, role); err == nil && ok {
			covered = true
		}
	}
	if !covered {
		return nil, e.configErr(fmt.Errorf("--destination-role %s does not match the role of the finding (%s)", strings.Join(o.DestinationRoles, ", "), role))
	}
	now := e.deps.Now()
	d := allowlist.NewDestination{Account: account, Roles: o.DestinationRoles, Note: o.Note, ApprovedAt: now.UTC().Format(record.DateLayout), ApprovedBy: e.approvedBy(o)}
	if d.Expires, err = e.approveExpires(o.Expires, now); err != nil {
		return nil, err
	}
	if err := e.checkCommit(ctx, o); err != nil {
		return nil, err
	}
	added, err := allowlist.AppendDestination(e.cfg.Allowlist, d)
	if err != nil {
		return nil, e.configErr(err)
	}
	res := &ApproveResult{Finding: *f, Destination: &d, Added: added}
	if err := e.st.SetFindingStatus(ctx, f.ID, store.FindingResolved, time.Time{}, now, store.Action{Name: store.ActionApprove, By: d.ApprovedBy, Reason: o.Note}); err != nil {
		return nil, err
	}
	msg := fmt.Sprintf("allowlist: known assume destination %s\n\nfinding: %s (%s)\nnote: %s\napproved_by: %s\n", d.Subject(), f.ID, f.Check, o.Note, d.ApprovedBy)
	return res, e.finishApprove(ctx, res, d.ApprovedBy, msg, o.Commit, now)
}

// checkPatternTarget は --arn-pattern が finding の対象を指すかを確かめる。
// 決定 (ADR 0037): 外部アカウントの finding (ARN が無く account だけ) では、パターンのアカウントの欄が一致することを求める。
func checkPatternTarget(pattern, arn, account string) error {
	if arn != "" {
		if ok, err := allowlist.MatchPattern(pattern, arn); err != nil || !ok {
			return fmt.Errorf("--arn-pattern %q does not match %s", pattern, arn)
		}
		return nil
	}
	if parts := strings.SplitN(pattern, ":", 6); len(parts) < 6 || parts[4] != account {
		return fmt.Errorf("--arn-pattern %q is not in the account %s of the finding", pattern, account)
	}
	return nil
}

// SetStatus は ack / snooze / resolve。snooze は until (その日の 0 時 UTC まで沈黙し、以後の再観測で new として再報告) が必要。
// StatusOptions は ack / snooze / resolve の記録 (ADR 0068 の 1 節)。By が空なら OS のユーザー名 (approve と同じ)。
type StatusOptions struct {
	By     string
	Reason string
	// Force は片付けの表が許さない ack の守りを越える (ack だけ。--reason が必須。ADR 0068 の 2 節・6 節)。
	Force bool
	// DryRun は検査 (形・finding の有無・片付けの表・期日) を本番と同じに行い、ストアを書かない (ADR 0068 の 8 節)。
	DryRun bool
}

// StatusChange は SetStatus の結果。Before は操作の前の状態、Forced は守りを越えたか。
type StatusChange struct {
	Finding store.Finding
	Before  string
	Forced  bool
	DryRun  bool
	// Unchanged は既に resolved の finding への resolve (何もしない。冪等。ADR 0103 の 3 節)。ストアにも記録にも書かない。
	Unchanged bool
}

// statusActions は状態 → 片付けの記録の操作の名前。
var statusActions = map[string]string{store.FindingAcked: store.ActionAck, store.FindingSnoozed: store.ActionSnooze, store.FindingResolved: store.ActionResolve}

func (e *Engine) SetStatus(ctx context.Context, id, status string, until time.Time, o StatusOptions) (*store.Finding, error) {
	c, err := e.ChangeStatus(ctx, id, status, until, o)
	if err != nil {
		return nil, err
	}
	return &c.Finding, nil
}

// ChangeStatus は SetStatus の本体 (1 件の ChangeStatuses)。o.DryRun なら何も書かずに、変えるはずの結果を返す。
func (e *Engine) ChangeStatus(ctx context.Context, id, status string, until time.Time, o StatusOptions) (*StatusChange, error) {
	b, err := e.ChangeStatuses(ctx, []string{id}, status, until, o)
	if err != nil {
		if b != nil && len(b.Items) == 1 && b.Items[0].Err != nil {
			return nil, b.Items[0].Err
		}
		return nil, err
	}
	return b.Items[0].Change, nil
}

// StatusBatch は ChangeStatuses の結果。Items は渡した ID の順。
type StatusBatch struct {
	Status string
	Until  time.Time
	DryRun bool
	Items  []StatusItem
	// Stopped は検査で止めた ID の数。1 以上なら何も書いていない。
	Stopped int
}

// StatusItem は 1 つの ID の結果。検査を通れば Change (止めた ID があれば書いていない)、止めたら Err と Code。
type StatusItem struct {
	ID     string
	Change *StatusChange
	// Found は止めた ID でも、ストアで引けた finding (見つからなければ nil)。
	Found *store.Finding
	Err   error
	Code  string
	// Refused は片付けの表が止めた ack (Code が ACK_REFUSED のとき)。
	Refused *AckRefusedError
}

// ChangeStatuses は複数の finding を同じ status・理由・期日・force・操作した人で変える (ADR 0080)。
// 検査 (ID の形と重複・finding の有無・片付けの表・期日) を書く前に全部済ませ、1 件でも通らなければ何も書かずに、
// 止めた ID を全部 Items に載せて返す (err は ExitError。code は全部が ACK_REFUSED なら ACK_REFUSED、ほかは CONFIG_INVALID)。
// 止めた ID ごとに ERROR のログを 1 行出す。通れば 1 つのトランザクションで書く。ストアの確定 (Commit) は呼び出し側が 1 回行う。
// ID の並び全体の誤り・理由と操作した人・期日の誤りは、Items を作らずに (nil で) 返す。
func (e *Engine) ChangeStatuses(ctx context.Context, ids []string, status string, until time.Time, o StatusOptions) (*StatusBatch, error) {
	if _, err := ParseFindingIDs(ids); err != nil {
		return nil, e.configErr(err)
	}
	act, err := e.triageAction(statusActions[status], o.By, o.Reason)
	if err != nil {
		return nil, err
	}
	now := e.deps.Now()
	if status == store.FindingSnoozed && !until.After(now) {
		return nil, e.configErr(fmt.Errorf("--until must be in the future"))
	}
	b := &StatusBatch{Status: status, Until: until, DryRun: o.DryRun}
	for _, id := range ids {
		it, err := e.checkStatusChange(ctx, id, status, o)
		if err != nil {
			return nil, err
		}
		if it.Err != nil {
			b.Stopped++
		}
		b.Items = append(b.Items, it)
	}
	if b.Stopped > 0 {
		code := stoppedCode(b.Items)
		e.log.Info("finding status not changed (some ids were stopped; nothing written)", "stopped", b.Stopped, "ids", len(ids))
		return b, &ExitError{Code: code, Exit: ExitConfig, Err: fmt.Errorf("%d of %d finding ids were stopped; nothing was written", b.Stopped, len(ids))}
	}
	if !o.DryRun {
		ups := make([]store.StatusUpdate, 0, len(b.Items))
		for _, it := range b.Items {
			if it.Change.Unchanged {
				continue
			}
			a := act
			a.Forced = it.Change.Forced
			ups = append(ups, store.StatusUpdate{ID: it.ID, Status: status, SnoozeUntil: until, At: now, Action: a})
		}
		if len(ups) > 0 {
			if err := e.st.SetFindingStatuses(ctx, ups); err != nil {
				return nil, err
			}
		}
	}
	for i := range b.Items {
		c := b.Items[i].Change
		f := &c.Finding
		if c.Unchanged {
			e.log.Info("finding already resolved (nothing to do)", "finding", f.ID, "check", f.Check, "status", f.Status)
			continue
		}
		f.Status, f.LastChanged = status, now
		if status == store.FindingSnoozed {
			f.SnoozeUntil = until
		}
		if o.DryRun {
			e.log.Info("finding status dry run (nothing written)", "finding", f.ID, "check", f.Check, "status", status)
		} else {
			e.log.Info("finding status changed", "finding", f.ID, "check", f.Check, "status", status)
		}
	}
	return b, nil
}

// checkStatusChange は 1 つの ID の検査 (書かない)。止めた理由は StatusItem に載せ、ストアの読み取りの失敗だけを err で返す。
func (e *Engine) checkStatusChange(ctx context.Context, id, status string, o StatusOptions) (StatusItem, error) {
	it := StatusItem{ID: id}
	stop := func(err error) (StatusItem, error) {
		it.Err = err
		var xe *ExitError
		if errors.As(err, &xe) {
			it.Code = xe.Code
		}
		errors.As(err, &it.Refused)
		return it, nil
	}
	f, err := e.st.Finding(ctx, id)
	if err != nil {
		return it, err
	}
	if f == nil {
		return stop(e.findingNotFound(id))
	}
	it.Found = f
	if f.Status == store.FindingResolved {
		// 決定 (ADR 0103 の 3 節): resolve は何もせずに通す (冪等)。ack・snooze は理由の分かる code で止める
		if status == store.FindingResolved {
			it.Change = &StatusChange{Finding: *f, Before: f.Status, DryRun: o.DryRun, Unchanged: true}
			return it, nil
		}
		return stop(e.findingResolved(f))
	}
	forced := false
	if status == store.FindingAcked {
		// 止める場所はここ 1 か所 (CLI もワークフローも通る)。ストアを書く前に止める
		if o.Force && strings.TrimSpace(o.Reason) == "" {
			return stop(e.ackRefused(f, true))
		}
		if ackGuarded(*f) {
			if !o.Force {
				return stop(e.ackRefused(f, false))
			}
			forced = true
		}
	}
	it.Change = &StatusChange{Finding: *f, Before: f.Status, Forced: forced, DryRun: o.DryRun}
	return it, nil
}

func (e *Engine) ackRefused(f *store.Finding, noReason bool) error {
	err := &AckRefusedError{ID: f.ID, Check: f.Check, Severity: f.Severity, Approvable: approvable(*f), NoReason: noReason}
	e.log.Error("ack refused", "code", CodeAckRefused, "finding", f.ID, "check", f.Check, "severity", f.Severity, "error", err.Error())
	return &ExitError{Code: CodeAckRefused, Exit: ExitConfig, Err: err}
}

// triageAction は片付けの記録を作る。by が空なら OS のユーザー名。形の誤りは CONFIG_INVALID (ストアを開いた後でも何も書かない)。
func (e *Engine) triageAction(name, by, reason string) (store.Action, error) {
	if by == "" {
		by = e.deps.User()
	}
	if err := ValidateBy(by); err != nil {
		return store.Action{}, e.configErr(err)
	}
	if err := ValidateReason(reason); err != nil {
		return store.Action{}, e.configErr(err)
	}
	return store.Action{Name: name, By: by, Reason: reason}, nil
}

func (e *Engine) findingForUpdate(ctx context.Context, id string) (*store.Finding, error) {
	f, err := e.st.Finding(ctx, id)
	if err != nil {
		return nil, err
	}
	if f == nil {
		return nil, e.findingNotFound(id)
	}
	if f.Status == store.FindingResolved {
		return nil, e.findingResolved(f)
	}
	return f, nil
}

// findingNotFound は片付けに渡した ID がストアに無いときのエラー (FINDING_NOT_FOUND。ADR 0103 の 3 節)。
func (e *Engine) findingNotFound(id string) error {
	err := fmt.Errorf("finding %q not found (see `arata review`)", id)
	e.log.Error("finding not found", "code", CodeFindingNotFound, "finding", id, "error", err.Error())
	return &ExitError{Code: CodeFindingNotFound, Exit: ExitConfig, Err: err}
}

// findingResolved は既に resolved の finding への ack・snooze・approve を止めたときのエラー (FINDING_RESOLVED。ADR 0103 の 3 節)。
// resolved_at は resolved にした時刻 (last_changed)。
func (e *Engine) findingResolved(f *store.Finding) error {
	err := fmt.Errorf("finding %s is already resolved (it does not come back with the same evidence; new evidence reopens it as new)", f.ID)
	e.log.Error("finding already resolved", "code", CodeFindingResolved, "finding", f.ID, "check", f.Check, "status", f.Status,
		"resolved_at", f.LastChanged.UTC().Format(time.RFC3339), "error", err.Error())
	return &ExitError{Code: CodeFindingResolved, Exit: ExitConfig, Err: err}
}

// stoppedCode は止めた ID の code が全部同じならそれ、混ざれば CONFIG_INVALID (ADR 0080)。
func stoppedCode(items []StatusItem) string {
	code := ""
	for _, it := range items {
		if it.Err == nil {
			continue
		}
		if code != "" && code != it.Code {
			return CodeConfigInvalid
		}
		code = it.Code
	}
	if code == "" {
		return CodeConfigInvalid
	}
	return code
}

// OSUser は approved_by の既定 (OS のユーザー名)。
func OSUser() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	return "unknown"
}

// RunGit は dir で git を実行する。
func RunGit(ctx context.Context, dir string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...) // #nosec G204 -- シェルを通さない。git の固定の引数と、人が渡した承認の文 (-m の値) だけ
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return out, nil
}
