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
	v := watchlist.Vocabulary{Operations: slices.Clone(AfterResetKinds), Marks: slices.Clone(LoginFollowupMarks)}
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
