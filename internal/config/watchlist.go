package config

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/CircleAround/arata/internal/watchlist"
)

// Watchlist は、人が置く見張りの一覧 (ADR 0166) の場所。
//
// 決定 (ADR 0166 の 1 節): ストアの場所の直下からの相対だけを受ける。読む権限を足さずに済み、ほかのバケットを読ませる書き方ができない。
type Watchlist struct {
	Path string `yaml:"path" jsonschema:"required" desc:"一覧のファイルの場所。ストア (store) の直下からの相対 (例 watchlist.yaml)。.. と先頭の /、ストアが使う名前 (audit.*・raw/・reports/) は誤り。arata は読むだけで書かない"`
}

func (w *Watchlist) validate() error {
	if w == nil {
		return nil
	}
	p := w.Path
	first, _, nested := strings.Cut(strings.ToLower(p), "/")
	switch {
	case p == "":
		return fmt.Errorf("watchlist: path is required (relative to the store, for example watchlist.yaml)")
	case strings.Contains(p, "://"):
		return fmt.Errorf("watchlist: path %q must be relative to the store (arata reads it with the store's own permissions, never from another bucket)", p)
	case strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\\\x00") || path.Clean(p) != p || p == "." || p == ".." || strings.HasPrefix(p, "../"):
		return fmt.Errorf("watchlist: path %q must be a clean relative path inside the store (no leading /, no .., no backslash)", p)
	case !nested && strings.HasPrefix(first, "audit."), first == "raw", first == "reports", strings.HasPrefix(first, "."):
		return fmt.Errorf("watchlist: path %q is a name the store uses (audit.*, raw/, reports/) or a hidden name", p)
	}
	return nil
}

// WatchlistOn は見張りの一覧を読む設定か。
func (c *Config) WatchlistOn() bool { return c.Watchlist != nil }

// resolveWatchlist は、一覧が名前で引ける口を開く。一覧は設定の外にあるので、どの検査も使わない口も誤りにしない。
// 書き込みの口に 1 度も当たらない名前 (GET だけの口など) は、見張りの語に入れない。
func (c *Config) resolveWatchlist() error {
	c.watchMatches, c.Checks.WatchlistSet = nil, c.Watchlist != nil
	if c.Watchlist == nil {
		return nil
	}
	const where = "watchlist"
	add := func(name string, members []string) {
		c.markEndpointUse(name, members, where)
		t := RowTarget{Name: name, Members: members}
		for _, m := range members {
			t.Defs = append(t.Defs, c.Endpoints[m]...)
		}
		if at, err := writeMatches(where, t); err == nil && len(at) > 0 {
			c.watchMatches = append(c.watchMatches, PaymentMatch{name, at})
		}
	}
	for _, name := range sortedKeys(c.Endpoints) {
		add(name, []string{name})
	}
	for _, name := range sortedKeys(c.EndpointGroups) {
		add(name, c.EndpointGroups[name])
	}
	return nil
}

// WatchVocabulary は、一覧の any_of に書ける語。同じ名前なら after_reset の種類・印が先 (名前付きの口を隠す)。
func (c *Config) WatchVocabulary() watchlist.Vocabulary {
	v := watchlist.Vocabulary{Operations: slices.Clone(AfterResetKinds), Marks: slices.Clone(LoginFollowupMarks), Use: c.exceptUse}
	for _, m := range c.watchMatches {
		if m.Name != watchlist.OperationWrite && !slices.Contains(v.Operations, m.Name) && !slices.Contains(v.Marks, m.Name) {
			v.Endpoints = append(v.Endpoints, m.Name)
		}
	}
	return v
}

// WatchEndpointOf は、口 endpoint ("<メソッド> <形を整えたパス>") が当たる、words の最初の名前付きの口 (無ければ空)。
func (c *Config) WatchEndpointOf(words []string, endpoint string) string {
	for _, w := range words {
		for _, m := range c.watchMatches {
			if m.Name == w && m.hit(endpoint) {
				return w
			}
		}
	}
	return ""
}

// WatchSources は、見張りの材料 (クエリ A の部品の行) を出すソース (設定の順)。
func (c *Config) WatchSources() []string { return c.UserWatchSources() }

// WatchMaterial は、語 word の材料を、ソース id が出すか (設定だけで決まる。まだ集めていないかは見ない)。
func (c *Config) WatchMaterial(id, word string) bool {
	if !contains(c.WatchSources(), id) {
		return false
	}
	ch := c.Checks
	after := ch.UserInactiveAccess.Covers(id)
	switch {
	case word == watchlist.OperationWrite:
		return after && !ch.UserInactiveAccess.AfterReset.IsZero() || ch.WriteRepeat.Covers(id)
	case contains(AfterResetKinds, word):
		return after && len(ch.UserInactiveAccess.AfterReset.Endpoints(word)) > 0
	case contains(LoginFollowupMarks, word):
		return ch.LoginFollowup.Covers(id) && ch.LoginFollowup.Has(word)
	}
	return ch.WriteRepeat.Covers(id) && slices.ContainsFunc(c.watchMatches, func(m PaymentMatch) bool { return m.Name == word })
}

// WatchAnonymous は、利用者の番号の無い書き込みを、ソース id が送り元の単位で集めるか (対象が IP の行に要る)。
func (c *Config) WatchAnonymous(id string) bool {
	w, l := c.Checks.WriteRepeat, c.Checks.LongActivity
	return contains(c.WatchSources(), id) && (w.Covers(id) && w.Uses(WriteSubjectIP) || l.Covers(id) && l.Uses(WriteSubjectIP))
}

// watchMatch は、書き込みの口に当たる名前 (endpoints: か endpoint_groups:) の当て方。
func (c *Config) watchMatch(name string) (PaymentMatch, bool) {
	i := slices.IndexFunc(c.watchMatches, func(m PaymentMatch) bool { return m.Name == name })
	if i < 0 {
		return PaymentMatch{}, false
	}
	return c.watchMatches[i], true
}

// exceptUse は、例外の検査 check と名前 use が、対象の種類 (送り元か) に当たりうるか (watchlist.Vocabulary.Use)。当たりようの無い組は誤りの種類を返す。
func (c *Config) exceptUse(check, use string, ip bool) string {
	ch := c.Checks
	subject := WriteSubjectUser
	if ip {
		subject = WriteSubjectIP
	}
	// name は使える名前か、target はその名前が対象の種類を数えるか
	var name, target bool
	switch check {
	case "write_repeat":
		_, name = c.watchMatch(use)
		name, target = name && len(ch.WriteRepeat.Sources) > 0, ch.WriteRepeat.Uses(subject)
	case "long_activity":
		// 口の内訳は、write_repeat も書いたソースにしか無い (無ければ 1 つも引けない)
		_, name = c.watchMatch(use)
		name, target = name && slices.ContainsFunc(ch.LongActivity.Sources, ch.WriteRepeat.Covers), ch.LongActivity.Uses(subject)
	case "login_followup":
		name = len(ch.LoginFollowup.Sources) > 0 && (contains(ch.LoginFollowup.Heavy, use) || slices.ContainsFunc(ch.LoginFollowup.Light, func(l LoginFollowupLight) bool { return l.Name == use }))
		target = !ip
	case "payment_probe":
		p := ch.PaymentProbe
		user := slices.ContainsFunc(p.Flows, func(f PaymentFlow) bool { return f.Register == use }) || slices.ContainsFunc(p.RepeatRows, func(r PaymentRepeatRow) bool { return r.Name == use })
		direct := p.DirectSeverity(use) != ""
		name, target = len(p.Sources) > 0 && (user || direct), ip && direct || !ip && user
	}
	switch {
	case !name:
		return watchlist.ReasonUnknownUse
	case !target:
		return watchlist.ReasonTargetMismatch
	}
	return ""
}

// ExceptHit は、口 endpoint ("<メソッド> <形を整えたパス>") が名前 use に当たるか。sole は、use に当たる口が 1 つの形だけか (当たった 1 つで全部)。
func (c *Config) ExceptHit(use, endpoint string) (hit, sole bool) {
	m, ok := c.watchMatch(use)
	if !ok || !m.hit(endpoint) {
		return false, false
	}
	return true, len(m.At) == 1 && len(m.At[0].Methods) == 1 && !strings.Contains(m.At[0].Path, "*")
}

// ExceptOverlaps は、例外 (検査 check の名前 use) と、見張りの語 word が、同じ操作を見うるか。
// 決定 (ADR 0166 の 4 節): 見張りを優先するので、迷えば重なるとする。印だけの語は操作を見ていないので、重ならない。
func (c *Config) ExceptOverlaps(check, use, word string) bool {
	switch {
	case contains(LoginFollowupMarks, word):
		return false
	case word == watchlist.OperationWrite || word == use:
		return true
	}
	kinds := check == "login_followup" && contains(c.Checks.LoginFollowup.Heavy, use)
	for _, a := range c.exceptEndpoints(use, kinds) {
		for _, b := range c.exceptEndpoints(word, contains(AfterResetKinds, word)) {
			if methodsOverlap(a.Methods, b.Methods) && GlobsOverlap(a.Path, b.Path) {
				return true
			}
		}
	}
	return false
}

// exceptEndpoints は、after_reset の種類か、名前付きの口の、メソッドとパス。拡張子を落とす口は、落とした形と付いた形の両方。
func (c *Config) exceptEndpoints(name string, kind bool) []WriteRepeatOverride {
	if !kind {
		m, _ := c.watchMatch(name)
		return m.At
	}
	var out []WriteRepeatOverride
	for _, e := range c.Checks.UserInactiveAccess.AfterReset.Endpoints(name) {
		out = append(out, WriteRepeatOverride{Path: e.Path, Methods: e.MethodList()})
		if e.AnyExtension {
			out = append(out, WriteRepeatOverride{Path: e.Path + ".*", Methods: e.MethodList()})
		}
	}
	return out
}

func methodsOverlap(a, b []string) bool {
	return len(a) == 0 || len(b) == 0 || slices.ContainsFunc(a, func(m string) bool { return slices.Contains(b, m) })
}
