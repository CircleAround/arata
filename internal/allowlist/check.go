package allowlist

import (
	"errors"
	"fmt"
	"time"

	"gopkg.in/yaml.v3"
)

// EntryError は Parse が 1 つの項目 (principals[2] など) で見つけた検証エラー。
// 文言は従来どおり「principals[2]: …」。Check が項目の行番号を引くために、節と番号を持つ。
type EntryError struct {
	Section string // principals / source_ips / secrets_access / assume_destinations / assume_pairs / oidc_subjects / shared_sources
	Index   int
	Err     error
}

func (e *EntryError) Error() string { return fmt.Sprintf("%s[%d]: %v", e.Section, e.Index, e.Err) }
func (e *EntryError) Unwrap() error { return e.Err }

func entryErr(section string, i int, format string, args ...any) error {
	return &EntryError{Section: section, Index: i, Err: fmt.Errorf(format, args...)}
}

// Problem は Check が見つけた問題 1 件。
type Problem struct {
	// Line は問題のある項目の行 (1 始まり)。分からなければ 0 (YAML の構文や型の誤りは Msg の中に行がある)。
	Line int
	// Warn は警告 (run は止まらない)。false ならエラーで、run / doctor も同じ理由で止まる。
	Warn bool
	Msg  string
}

// Check は allowlist.yaml をオフラインで検査する (`arata config check`)。
//
// 決定:
//
//   - エラーの規則は Parse そのもの (run / doctor が起動時にする検証)。ここでは規則を足さず、項目の行番号を添えるだけにする。
//     Parse は最初のエラーで止まるので、エラーは多くても 1 件
//
//   - 同じ主体 (arn / account / arn_pattern が同じ) の項目の重複は警告にする。run は重複を受け付ける (expected_denied は項目ごとに
//     書いてよく、和で判定する) のでエラーにはできないが、expires・tags・dynamic_source は 1 つの項目のものしか使われないので、
//     片方だけ直したつもりの誤りになりやすい
//
//   - assume_destinations (ADR 0047) の重なる項目 (同じアカウントで、片方がアカウント全体か、絞ったロールの集合が同じ) も警告にする。
//     アカウント全体の項目があるのにロールを絞った項目を足しても絞れていない
//
//   - assume_destinations の、at の時点で期限の切れた項目は警告にする。run は止まらないが、その行き先への引き受けは次の run から high で
//     報告される (契約が続くなら期限を延ばし、終わったなら項目を消す)。principals の期限切れは見ない (従来どおり。期限切れは finding で知らせる)
//
//   - assume_pairs (ADR 0120) の、同じ組を書いた項目 (呼び出し元の指定とロールの集合が同じ) と、期限の切れた項目を警告にする。
//     caller (完全一致) の主体が principals で承認済みなら、組は効かない (unknown_assume_role は承認済みの主体を見ない) ので、それも警告にする。
//     caller_account (ADR 0121) のアカウントが principals の account: で承認済みのときも同じ
//
//   - oidc_subjects (ADR 0055) の、同じ入り口を書いた項目 (プロバイダ・ロール・リポジトリ・refs / environments の集合・pull_request が同じ) と、
//     期限の切れた項目も警告にする (期限が切れると、その入り口からの引き受けは次の run から報告される)
//
//   - shared_sources (ADR 0094 の 1 節) の、source_ips と重なる項目 (重なる IP は source_ips が優先して丸ごと外れる)、
//     広すぎる項目 (IPv4 は /24、IPv6 は /48 より広い。総当たりのしきい値を広く上げる穴になる)、期限の切れた項目を警告にする
//
// エラーがあれば List は nil。
func Check(b []byte, at time.Time) (*List, []Problem) {
	l, err := Parse(b)
	if err != nil {
		p := Problem{Msg: err.Error()}
		var ee *EntryError
		if errors.As(err, &ee) {
			p.Line = entryLines(b, ee.Section)[ee.Index]
		}
		return nil, []Problem{p}
	}
	var out []Problem
	lines := entryLines(b, "principals")
	first := map[string]int{}
	for i := range l.Principals {
		s := l.Principals[i].Subject()
		j, dup := first[s]
		if !dup {
			first[s] = i
			continue
		}
		out = append(out, Problem{Line: lines[i], Warn: true, Msg: fmt.Sprintf(
			"principals[%d]: duplicate of principals[%d] (line %d): %s (expires, tags and dynamic_source are taken from only one of them; merge the entries)", i, j, lines[j], s)})
	}
	lines = entryLines(b, "assume_destinations")
	for i := range l.AssumeDestinations {
		e := &l.AssumeDestinations[i]
		for j := 0; j < i; j++ {
			if x := &l.AssumeDestinations[j]; sameDestination(x.Account, x.Roles, e.Account, e.Roles) {
				out = append(out, Problem{Line: lines[i], Warn: true, Msg: fmt.Sprintf(
					"assume_destinations[%d]: duplicate of assume_destinations[%d] (line %d): account %s (an entry without roles covers the whole account; merge the entries)", i, j, lines[j], e.Account)})
				break
			}
		}
		if !e.active(at) {
			out = append(out, Problem{Line: lines[i], Warn: true, Msg: fmt.Sprintf(
				"assume_destinations[%d]: expired on %s: account %s (assuming roles there is reported as high again; extend expires if the work continues, or remove the entry)", i, e.Expires, e.Account)})
		}
	}
	lines = entryLines(b, "assume_pairs")
	for i := range l.AssumePairs {
		e := &l.AssumePairs[i]
		for j := 0; j < i; j++ {
			if samePair(&l.AssumePairs[j], e) {
				out = append(out, Problem{Line: lines[i], Warn: true, Msg: fmt.Sprintf(
					"assume_pairs[%d]: duplicate of assume_pairs[%d] (line %d): %s (merge the entries)", i, j, lines[j], e.Subject())})
				break
			}
		}
		if !e.active(at) {
			out = append(out, Problem{Line: lines[i], Warn: true, Msg: fmt.Sprintf(
				"assume_pairs[%d]: expired on %s: %s (these assumptions are reported as high again; extend expires if the work continues, or remove the entry)", i, e.Expires, e.Subject())})
		}
		if e.Caller != "" {
			if _, st := l.Principal(e.Caller, at); st == StatusApproved {
				out = append(out, Problem{Line: lines[i], Warn: true, Msg: fmt.Sprintf(
					"assume_pairs[%d]: the caller is already approved by principals, so unknown_assume_role does not report it and this pair has no effect: %s (remove one of them)", i, e.Caller)})
			}
		}
		// 決定 (ADR 0121): 外部アカウントが principals の account: で承認済みなら、内向きの組は効かない
		if e.Inbound() && l.Account(e.CallerAccount, at) == StatusApproved {
			out = append(out, Problem{Line: lines[i], Warn: true, Msg: fmt.Sprintf(
				"assume_pairs[%d]: the caller account is already approved by principals (account:), so unknown_assume_role does not report it and this pair has no effect: %s (remove the account: entry to narrow it to these roles, or remove this entry)", i, e.CallerAccount)})
		}
	}
	lines = entryLines(b, "oidc_subjects")
	for i := range l.OIDCSubjects {
		e := &l.OIDCSubjects[i]
		for j := 0; j < i; j++ {
			if sameOIDCSubject(&l.OIDCSubjects[j], e) {
				out = append(out, Problem{Line: lines[i], Warn: true, Msg: fmt.Sprintf(
					"oidc_subjects[%d]: duplicate of oidc_subjects[%d] (line %d): %s (merge the entries)", i, j, lines[j], e.Subject())})
				break
			}
		}
		if !e.active(at) {
			out = append(out, Problem{Line: lines[i], Warn: true, Msg: fmt.Sprintf(
				"oidc_subjects[%d]: expired on %s: %s (assuming the role from there is reported again; extend expires if it is still in use, or remove the entry)", i, e.Expires, e.Subject())})
		}
	}
	lines = entryLines(b, "shared_sources")
	for i := range l.SharedSources {
		e := &l.SharedSources[i]
		for j := range l.SourceIPs {
			if netsOverlap(e.net, l.SourceIPs[j].net) {
				out = append(out, Problem{Line: lines[i], Warn: true, Msg: fmt.Sprintf(
					"shared_sources[%d]: overlaps source_ips[%d] (%s): %s (source_ips wins: the overlapping IPs are not checked at all; remove one of them)", i, j, l.SourceIPs[j].CIDR, e.CIDR)})
				break
			}
		}
		if SharedCIDRTooBroad(e.CIDR) {
			out = append(out, Problem{Line: lines[i], Warn: true, Msg: fmt.Sprintf(
				"shared_sources[%d]: %s is broader than /%d (IPv4) or /%d (IPv6): it raises the brute-force thresholds for too many addresses; narrow it to the network of the school or venue", i, e.CIDR, SharedMinPrefixV4, SharedMinPrefixV6)})
		}
		if !e.active(at) {
			out = append(out, Problem{Line: lines[i], Warn: true, Msg: fmt.Sprintf(
				"shared_sources[%d]: expired on %s: %s (the source is checked with the normal thresholds again; extend expires if it is still shared, or remove the entry)", i, e.Expires, e.CIDR)})
		}
	}
	lines = entryLines(b, "client_fingerprints")
	for i := range l.ClientFingerprints {
		if e := &l.ClientFingerprints[i]; !e.active(at) {
			out = append(out, Problem{Line: lines[i], Warn: true, Msg: fmt.Sprintf(
				"client_fingerprints[%d]: expired on %s: %s (client_mismatch reports this fingerprint again; extend expires if the tool is still in use, or remove the entry)", i, e.Expires, e.JA4)})
		}
	}
	return l, out
}

// SharedSourceLines は shared_sources の項目の番号 → 行 (config check がクラウドの範囲との重なりの行を示すのに使う。ADR 0095)。
func SharedSourceLines(b []byte) map[int]int { return entryLines(b, "shared_sources") }

// entryLines は節 (principals など) の項目の番号 → 行。取れなければ空 (引くと 0)。
func entryLines(b []byte, section string) map[int]int {
	out := map[int]int{}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return out
	}
	root := doc.Content[0]
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != section || root.Content[i+1].Kind != yaml.SequenceNode {
			continue
		}
		for j, n := range root.Content[i+1].Content {
			out[j] = n.Line
		}
	}
	return out
}
