package config

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// user_multi_source.benign_writes: 正規の一括の作業の書き込みの口 (ADR 0186)。
//
// 決定 (ADR 0186):
//   - 当て方は「確かに書いた口だ」と言える形だけにする。下げる側の判定なので、広い glob や、伏せた区間 (:x・…) を含む口には当てない
//   - 材料 (write_repeat の口の軸、after_reset の書き込みの列、ホスティングの一覧) の無い設定は誤り。書いたのに 1 度も下がらない設定を黙って残さない

// BenignWrite は benign_writes の名前 1 つの、メソッドとパスの組 1 つ。
type BenignWrite struct {
	Name         string
	Methods      []string
	Path         string
	AnyExtension bool
}

// benignPath は benign_writes の口に書けるパス: ふつうの語と :id の区間だけ。
var benignPath = regexp.MustCompile(`^(?:/(?::id|[A-Za-z._~-]+))+$`)

// benignExtension は最後の区間の拡張子 1 つ。
var benignExtension = regexp.MustCompile(`\.[A-Za-z]+$`)

// BenignWriteOf は、形を整えた書き込みの口 endpoint ("<メソッド> <パス>") が当たる benign_writes の名前 (無ければ空)。
func (u UserMultiSource) BenignWriteOf(endpoint string) string {
	method, path, ok := strings.Cut(endpoint, " ")
	if !ok {
		return ""
	}
	base := ""
	if i := strings.LastIndex(path, "/"); i >= 0 {
		if last := path[i+1:]; benignExtension.MatchString(last) {
			last = benignExtension.ReplaceAllString(last, "")
			if last == "" {
				last = WriteRepeatID // /orders/123.json は、数字が落ちて /orders/.json になる
			}
			base = path[:i+1] + last
		}
	}
	for _, b := range u.BenignWrites {
		if slices.Contains(b.Methods, method) && (b.Path == path || b.AnyExtension && b.Path == base) {
			return b.Name
		}
	}
	return ""
}

// resolveBenignWrites は benign_writes の名前を、当てる口に開く。
func (c *Config) resolveBenignWrites() error {
	u := &c.Checks.UserMultiSource
	u.BenignWrites = nil
	if len(u.BenignUse) == 0 {
		return nil
	}
	const where = "checks.user_multi_source.benign_writes"
	if len(u.BenignUse) > MaxSimpleRows {
		return fmt.Errorf("%s: at most %d rows (got %d)", where, MaxSimpleRows, len(u.BenignUse))
	}
	targets, err := c.resolveRows(where, useRows(u.BenignUse))
	if err != nil {
		return err
	}
	for _, t := range targets {
		for _, d := range t.Defs {
			if len(d.Methods) == 0 {
				return fmt.Errorf("%s: %q: methods is required here (a request by any other method must keep the finding critical)", where, t.Name)
			}
			for _, m := range d.Methods {
				if !slices.Contains(WriteRepeatMethods, m) {
					return fmt.Errorf("%s: %q: method %s is not a write (use only %s here)", where, t.Name, m, strings.Join(WriteRepeatMethods, ", "))
				}
			}
			for _, p := range d.Paths {
				if !benignPath.MatchString(p) {
					return fmt.Errorf("%s: %q: path %q cannot be used here: write plain words and :id only, without * and digits (the query drops digits, so /v1/x and /v2/x look the same)", where, t.Name, p)
				}
				for _, seg := range strings.Split(p[1:], "/") {
					if seg != WriteRepeatID && WriteRepeatSegment(seg) != seg {
						return fmt.Errorf("%s: %q: path %q can never match: the segment %q is masked in the collected endpoints", where, t.Name, p, seg)
					}
				}
				u.BenignWrites = append(u.BenignWrites, BenignWrite{Name: t.Name, Methods: d.Methods, Path: p, AnyExtension: d.AnyExtension})
			}
		}
	}
	return nil
}

// validateBenignWrites は、benign_writes の判定に要る材料がそろう設定かを確かめる。
func (c *Config) validateBenignWrites() error {
	u := c.Checks.UserMultiSource
	if len(u.BenignWrites) == 0 {
		return nil // 書かないのと、空の並び (雛形の値) は同じ
	}
	const where = "user_multi_source: benign_writes"
	if len(u.Sources) != 1 {
		return fmt.Errorf("%s needs exactly one source in user_multi_source.sources (got %d): a write in another source would be missed", where, len(u.Sources))
	}
	id, ia := u.Sources[0], c.Checks.UserInactiveAccess
	switch {
	case !u.HighHosting:
		return fmt.Errorf("%s needs high_countries, high_orgs and high_hosting: true (a hosting address must keep the finding critical)", where)
	case !c.Checks.WriteRepeat.Covers(id):
		return fmt.Errorf("%s: source %q must also be in write_repeat.sources (the writes per endpoint are collected there; nothing is added to the query)", where, id)
	case !ia.Covers(id) || ia.AfterReset.IsZero():
		return fmt.Errorf("%s: source %q must also be in user_inactive_access.sources, with after_reset (the total number of writes is collected there, and it is compared with the writes per endpoint)", where, id)
	}
	for _, kind := range AfterResetKinds {
		for _, e := range ia.AfterReset.Endpoints(kind) {
			for _, b := range u.BenignWrites {
				same := slices.ContainsFunc(e.MethodList(), func(m string) bool { return slices.Contains(b.Methods, m) })
				if same && matchWriteGlob(e.Path, b.Path) {
					return fmt.Errorf("%s: %q includes an endpoint of user_inactive_access.after_reset.%s (%s): such a write must keep the finding critical", where, b.Name, kind, e.Path)
				}
			}
		}
	}
	return nil
}
