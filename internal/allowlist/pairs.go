package allowlist

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// PairEntry は assume_pairs の 1 件。自アカウントの中の引き受け (内部の向き) で、既知の「呼び出し元 × 引き受け先のロール」の組。
//
// 決定 (ADR 0120):
//   - principals とは別の節にする。principals は主体を丸ごと承認する (その主体の全部の AssumeRole と new_principal・iam_changes などが止まる)。
//     組は unknown_assume_role の内部の向きにだけ効き、呼び出し元を主体として承認しない
//   - 呼び出し元は caller (完全一致) か caller_pattern (glob) のどちらか 1 つ。どちらも自アカウントの形 (12 桁のアカウントを固定し、
//     user/・role/・assumed-role/・federated-user/ で始まる) で、root は書けない。caller_pattern は種類の後ろに固定の文字が要る (user/* は書けない)
//   - roles は必須 (呼び出し元の全ロールを既知にすると、呼び出し元の承認と同じになる)。書き方は assume_destinations の roles と同じで、
//     加えて `*` `?` `/` だけの glob (全部のロール) は書けない
//   - require_mfa は必須 (true / false)。MFA の要否は組ごとの判断で、書き忘れを既定で埋めない。true なら MFA ありと確かめられた引き受けだけに当たる
//   - note は必須。expires は期限日の終わりまで有効 (assume_destinations と同じ)
//
// 決定 (ADR 0121): 呼び出し元を外部アカウントで書く caller_account (12 桁) も書ける。caller_account の項目は内向き
// (外部アカウントが自アカウントのロールを引き受ける) にだけ効き、caller / caller_pattern の項目は内部の向きにだけ効く。
// ロール側の記録には呼び出した主体が残らないので、内向きはアカウントで当てる。外部アカウントを主体として承認しない
type PairEntry struct {
	Caller        string   `yaml:"caller" desc:"呼び出し元の ARN (完全一致。自アカウントの主体。root は書けない)。caller・caller_pattern・caller_account のどれか 1 つだけを書く" unset:"caller_pattern か caller_account に書く (どれか 1 つが必須)" pattern:"@caller"`
	CallerPattern string   `yaml:"caller_pattern" desc:"呼び出し元の ARN の glob。アカウントと種類は固定する (例 arn:aws:iam::123456789012:role/ops-*)" unset:"caller か caller_account に書く (どれか 1 つが必須)" pattern:"@callerPattern"`
	CallerAccount string   `yaml:"caller_account" desc:"内向きの引き受けの、呼び出し元の外部アカウント ID (12 桁。引用符で囲む。ADR 0121)" unset:"caller か caller_pattern に書く (どれか 1 つが必須)" pattern:"@account"`
	Roles         []string `yaml:"roles" desc:"引き受けるロールの名前の glob (ARN の role/ より後ろ)。* だけは書けない" pattern:"@roleGlob" jsonschema:"required"`
	RequireMFA    *bool    `yaml:"require_mfa" desc:"true なら、MFA ありと確かめられた引き受けだけを既知とする。false なら、MFA なし・不明も既知とする" jsonschema:"required"`
	Note          string   `yaml:"note" desc:"この引き受けが通常の業務である理由" jsonschema:"required"`
	ApprovedBy    string   `yaml:"approved_by" desc:"承認した人 (短い名前。メールアドレスや氏名は書かない)" unset:"記録しない"`
	ApprovedAt    string   `yaml:"approved_at" desc:"承認した日 (YYYY-MM-DD)。記録だけで、判定には使わない" unset:"記録しない"`
	Expires       string   `yaml:"expires" desc:"承認の期限 (YYYY-MM-DD。UTC のその日の終わりまで有効)。過ぎたらまた報告される" unset:"期限なし" pattern:"@date"`

	expires time.Time
	pattern *regexp.Regexp
	roles   []*regexp.Regexp
}

// PairStatus は組の照合の結果。
type PairStatus string

const (
	// PairUnknown は、呼び出し元とロールに一致する項目が無い。
	PairUnknown PairStatus = ""
	// PairApproved は、期限内の項目に一致した (require_mfa の項目なら MFA あり)。
	PairApproved PairStatus = "approved"
	// PairMFARequired は、期限内の項目に一致したが、項目が MFA を求め、引き受けは MFA ありと確かめられない。
	PairMFARequired PairStatus = "mfa_required"
	// PairExpired は、一致した項目が全部期限切れ。
	PairExpired PairStatus = "expired"
)

var (
	// pairCallerRe は caller の形。自アカウントの IAM の主体の ARN (名前の文字は IAM が許すもの)。
	pairCallerRe = regexp.MustCompile(`^arn:aws[a-z-]*:(?:iam|sts)::[0-9]{12}:(?:user|role|assumed-role|federated-user)/[A-Za-z0-9+=,.@_/-]+\z`)
	// pairCallerPatternRe は caller_pattern の形。アカウントと種類は固定し、種類の後ろに glob を書ける。
	pairCallerPatternRe = regexp.MustCompile(`^arn:aws[a-z-]*:(?:iam|sts)::[0-9]{12}:(?:user|role|assumed-role|federated-user)/([A-Za-z0-9+=,.@_/*?-]+)\z`)
	// pairAccountRe は caller_account の形 (12 桁の数字だけ。`$` は末尾の改行にも合うので \z)。
	pairAccountRe = regexp.MustCompile(`^[0-9]{12}\z`)
)

// onlyWildcards は glob が `*` `?` `/` だけでできているか (固定の名前の文字が無い)。
func onlyWildcards(g string) bool { return strings.Trim(g, "*?/") == "" }

// CheckPairRole は assume_pairs の roles の 1 件の書式を確かめる (assume_destinations の roles と同じ形で、全部のロールの glob は書けない)。
func CheckPairRole(g string) error {
	if err := CheckDestinationRole(g); err != nil {
		return err
	}
	if onlyWildcards(g) {
		return fmt.Errorf("%q: a glob of only wildcards covers every role; name the roles (e.g. cdk-hnb659fds-deploy-role-*)", g)
	}
	return nil
}

// callerSpec は呼び出し元の指定 (caller か caller_pattern の書いた値。caller_account は account:<アカウント>)。
func (e *PairEntry) callerSpec() string {
	switch {
	case e.Caller != "":
		return e.Caller
	case e.CallerAccount != "":
		return "account:" + e.CallerAccount
	}
	return e.CallerPattern
}

// Inbound は、内向きの項目 (caller_account。ADR 0121) か。
func (e *PairEntry) Inbound() bool { return e.CallerAccount != "" }

// Subject は項目の表示 (assume_pair:<呼び出し元> roles:<ロール>。MFA を求める項目は require_mfa を添える)。
func (e *PairEntry) Subject() string {
	s := "assume_pair:" + e.callerSpec() + " roles:" + strings.Join(e.Roles, ",")
	if e.RequireMFA != nil && *e.RequireMFA {
		s += " require_mfa"
	}
	return s
}

func (e *PairEntry) active(at time.Time) bool {
	return e.expires.IsZero() || at.Before(e.expires)
}

// matchesCaller は内部の向きの項目 (caller / caller_pattern) が呼び出し元に当たるか。caller_account の項目は当たらない。
func (e *PairEntry) matchesCaller(caller string) bool {
	if caller == "" || strings.HasSuffix(caller, ":root") || e.Inbound() {
		return false
	}
	if e.Caller != "" {
		return e.Caller == caller
	}
	return e.pattern != nil && e.pattern.MatchString(caller)
}

func (e *PairEntry) matchesRole(role string) bool {
	if role == "" {
		return false
	}
	for _, re := range e.roles {
		if re.MatchString(role) {
			return true
		}
	}
	return false
}

// validate は 1 件を検証し、照合に使う値を作る。
func (e *PairEntry) validate() error {
	n := 0
	for _, s := range []string{e.Caller, e.CallerPattern, e.CallerAccount} {
		if s != "" {
			n++
		}
	}
	if n != 1 {
		return fmt.Errorf("exactly one of caller, caller_pattern, caller_account is required")
	}
	if e.CallerAccount != "" && !pairAccountRe.MatchString(e.CallerAccount) {
		return fmt.Errorf("caller_account %q: want the 12-digit ID of the external account whose principals assume your roles (quote it, e.g. \"111122223333\")", e.CallerAccount)
	}
	e.pattern = nil
	if e.Caller != "" && !pairCallerRe.MatchString(e.Caller) {
		return fmt.Errorf("caller %q: want the ARN of a principal of the audited account without globs and not root (e.g. arn:aws:iam::123456789012:user/alice)", e.Caller)
	}
	if e.CallerPattern != "" {
		m := pairCallerPatternRe.FindStringSubmatch(e.CallerPattern)
		if m == nil || onlyWildcards(m[1]) {
			return fmt.Errorf("caller_pattern %q: want an ARN glob with a fixed 12-digit account, a principal type and a fixed name part (e.g. arn:aws:iam::123456789012:role/ops-*)", e.CallerPattern)
		}
		re, err := globToRegexp(e.CallerPattern)
		if err != nil {
			return fmt.Errorf("caller_pattern: %w", err)
		}
		e.pattern = re
	}
	if len(e.Roles) == 0 {
		return fmt.Errorf("roles is required (the role names or globs this caller assumes; a pair without roles would approve the caller for every role)")
	}
	e.roles = nil
	for j, g := range e.Roles {
		if err := CheckPairRole(g); err != nil {
			return fmt.Errorf("roles[%d] %w", j, err)
		}
		re, err := globToRegexp(g)
		if err != nil {
			return fmt.Errorf("roles[%d]: %w", j, err)
		}
		e.roles = append(e.roles, re)
	}
	if e.RequireMFA == nil {
		return fmt.Errorf("require_mfa is required (true: only assumptions confirmed to use MFA; false: also without MFA or when MFA is not recorded)")
	}
	if strings.TrimSpace(e.Note) == "" {
		return fmt.Errorf("note is required (why this caller assuming these roles is normal work)")
	}
	e.expires = time.Time{}
	if e.Expires != "" {
		t, err := time.Parse("2006-01-02", e.Expires)
		if err != nil {
			return fmt.Errorf("expires %q: want YYYY-MM-DD", e.Expires)
		}
		e.expires = t.Add(24 * time.Hour) // 期限日の終わりまで有効
	}
	return nil
}

// AssumePair は、呼び出し元 caller (記録の主体の ARN) がロール role (ARN の role/ より後ろ) を引き受けたことが、at 時点で既知の組かを返す。
// mfa は引き受けが MFA ありと確かめられたか (不明・混在は false で渡す)。
//
// 一致する項目のうち、期限内で MFA の条件も満たすものがあれば approved、期限内だが MFA を求める項目しか無ければ mfa_required、
// 一致するものが全部期限切れなら expired、無ければ unknown (entry は nil)。向き (内部か) は呼ぶ側が決める。principals は見ない。
func (l *List) AssumePair(caller, role string, mfa bool, at time.Time) (*PairEntry, PairStatus) {
	return l.assumePair(func(e *PairEntry) bool { return e.matchesCaller(caller) }, role, mfa, at)
}

// AssumeInboundPair は、外部アカウント account (呼び出し元のアカウント) が自アカウントのロール role を引き受けたことが、at 時点で既知の組 (caller_account の項目) かを返す。
// 状態の決め方は AssumePair と同じ。向き (内向きか) は呼ぶ側が決める (ADR 0121)。
func (l *List) AssumeInboundPair(account, role string, mfa bool, at time.Time) (*PairEntry, PairStatus) {
	return l.assumePair(func(e *PairEntry) bool { return account != "" && e.Inbound() && e.CallerAccount == account }, role, mfa, at)
}

func (l *List) assumePair(caller func(*PairEntry) bool, role string, mfa bool, at time.Time) (*PairEntry, PairStatus) {
	var needMFA, expired *PairEntry
	for i := range l.AssumePairs {
		e := &l.AssumePairs[i]
		if !caller(e) || !e.matchesRole(role) {
			continue
		}
		switch {
		case !e.active(at):
			if expired == nil {
				expired = e
			}
		case *e.RequireMFA && !mfa:
			if needMFA == nil {
				needMFA = e
			}
		default:
			return e, PairApproved
		}
	}
	if needMFA != nil {
		return needMFA, PairMFARequired
	}
	if expired != nil {
		return expired, PairExpired
	}
	return nil, PairUnknown
}

// HasAssumePair は、呼び出し元 caller の期限内の項目が 1 つでもあるか (ロールと MFA は見ない)。
func (l *List) HasAssumePair(caller string, at time.Time) bool {
	for i := range l.AssumePairs {
		if e := &l.AssumePairs[i]; e.matchesCaller(caller) && e.active(at) {
			return true
		}
	}
	return false
}

// HasInboundPair は、外部アカウント account の期限内の内向きの項目が 1 つでもあるか (ロールと MFA は見ない)。
func (l *List) HasInboundPair(account string, at time.Time) bool {
	for i := range l.AssumePairs {
		if e := &l.AssumePairs[i]; account != "" && e.Inbound() && e.CallerAccount == account && e.active(at) {
			return true
		}
	}
	return false
}

// samePair は 2 つの項目が同じ組を書いているか (呼び出し元の指定が同じで、ロールの集合が同じ)。Check の重複の警告が使う。
func samePair(a, b *PairEntry) bool {
	if a.Caller != b.Caller || a.CallerPattern != b.CallerPattern || a.CallerAccount != b.CallerAccount {
		return false
	}
	x, y := append([]string(nil), a.Roles...), append([]string(nil), b.Roles...)
	sort.Strings(x)
	sort.Strings(y)
	return strings.Join(x, "\x00") == strings.Join(y, "\x00")
}
