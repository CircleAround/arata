package config

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/CircleAround/arata/internal/record"
)

// IntendedBlockPath は intended_block_paths の 1 件: あるルールがあるパスを止めるのは意図、と書く (ADR 0084 の追記)。
//
// 決定 (ADR 0084 の追記):
//   - rule は intended_block_rules と同じ形 (WebACL のルール名か `<グループのルール名>/<グループの中のルール名>`。グループの名前だけなら中のルールすべて)
//   - path は完全一致 (glob・接頭辞にしない。同じルールに後から足されたパスが黙って外れないようにする)。
//     比べる相手は候補に出るパス (proposals の path。strip_path_prefix を外し、クエリを落とし、数字だけ・UUID の区間を `:id` にした形) なので、
//     設定にもその形で書く。通知や report に出たパスを写せば当たる。その形でないパス (数字の区間など) は 1 度も当たらないので、読み込みで誤りにする
//   - method は任意 (無ければ全メソッド)。書くなら 1 つ
//   - 理由の欄は持たない (理由は YAML のコメントに書く)
type IntendedBlockPath struct {
	Rule   string `yaml:"rule" jsonschema:"required" pattern:"@wafRuleRef" desc:"ルールの名前。グループの中は <グループ>/<中のルール>、グループの名前だけなら中のルールすべて"`
	Path   string `yaml:"path" jsonschema:"required" pattern:"@intendedPath" desc:"止めるのが意図のパス。完全一致で、候補 (proposals) に出た形のまま書く (数字・UUID の区間は :id)"`
	Method string `yaml:"method,omitempty" unset:"すべてのメソッド" pattern:"@httpMethod" desc:"HTTP メソッド (大文字。例 GET)"`
}

const (
	// MaxIntendedBlockPaths は intended_block_paths の件数の上限 (1 件ずつ人が確かめて書く一覧。多すぎる設定は書き間違いとみなす)。
	MaxIntendedBlockPaths = 100
	// MaxIntendedBlockPathLen は path の長さ (バイト) の上限。
	MaxIntendedBlockPathLen = 512
)

var (
	// intendedPath は path に書ける文字。空白・制御文字・引用符・`|`・`\`・glob の `*`・クエリの `?` と `#` は書けない。
	// `<` と `>` は、候補のパスの伏せた部分 (`<email>`) を写せるように通す。
	intendedPath = regexp.MustCompile(`^/[A-Za-z0-9._~!$&'()+,;=:@%/<>-]*$`)
	idNumber     = regexp.MustCompile(`^[0-9]+$`)
	idUUID       = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// Validate は 1 件の形を確かめる。通ったパスは候補のパスと同じ形 (cwlogs.NormalizePath で変わらない。internal/checks のファズが確かめる)。
func (e IntendedBlockPath) Validate() error {
	if !validWAFRuleRef(e.Rule) {
		return fmt.Errorf("rule %q must be a rule name or <rule group>/<rule in the group> (letters, digits, _ and -)", e.Rule)
	}
	p := e.Path
	const form = "write the path as proposals show it (exact match)"
	switch {
	case p == "" || p[0] != '/':
		return fmt.Errorf("path %q must start with /", p)
	case len(p) > MaxIntendedBlockPathLen:
		return fmt.Errorf("path: at most %d bytes (got %d)", MaxIntendedBlockPathLen, len(p))
	case strings.Contains(p, "*"):
		return fmt.Errorf("path %q is an exact match, not a glob or a prefix (no *): write one entry per path", p)
	case strings.ContainsAny(p, "?#"):
		return fmt.Errorf("path %q must not contain a query (?…) or #: %s", p, form)
	case !intendedPath.MatchString(p):
		return fmt.Errorf("path %q has a character that cannot be written here (spaces, quotes, |, \\ and non-ASCII): %s", p, form)
	case record.MaskEmail(p) != p:
		return fmt.Errorf("path %q looks like it has an e-mail address, which proposals show as <email>: %s", p, form)
	}
	for _, s := range strings.Split(p, "/") {
		if idNumber.MatchString(s) || idUUID.MatchString(s) {
			return fmt.Errorf("path %q: write the number / UUID segment %q as :id (%s; an entry with :id matches every id)", p, s, form)
		}
	}
	if e.Method != "" && !exemptMethod.MatchString(e.Method) {
		return fmt.Errorf("method %q must be an upper-case HTTP method (e.g. GET), or omit it for all methods", e.Method)
	}
	return nil
}

// ruleRefCovers は、ルールの書き方 a が b を含むか (同じか、a がグループの名前で b がその中のルール)。
func ruleRefCovers(a, b string) bool {
	return a == b || strings.HasPrefix(b, a+"/")
}

// validateIntendedBlockPaths は intended_block_paths の全体を確かめる。
//
// 決定 (ADR 0084 の追記): ほかの項目や intended_block_rules に含まれて意味を失う項目は、警告でなく誤りにする。
// 「このパスだけ」と書いたつもりでルール全体が外れている、という食い違いを、読み込みで止める (設定の読み込みに警告の仕組みは無い)。
func validateIntendedBlockPaths(items []IntendedBlockPath, rules []string) error {
	if len(items) > MaxIntendedBlockPaths {
		return fmt.Errorf("intended_block_paths: at most %d entries (got %d)", MaxIntendedBlockPaths, len(items))
	}
	for i, e := range items {
		if err := e.Validate(); err != nil {
			return fmt.Errorf("intended_block_paths[%d]: %w", i, err)
		}
		for _, r := range rules {
			if ruleRefCovers(r, e.Rule) {
				return fmt.Errorf("intended_block_paths[%d]: rule %q is already in intended_block_rules (%q), which excludes every path of the rule: keep only one (remove it from intended_block_rules to exclude just this path)", i, e.Rule, r)
			}
		}
		for j, o := range items {
			if i == j || o.Path != e.Path {
				continue
			}
			if o == e {
				if j < i {
					return fmt.Errorf("intended_block_paths[%d]: %s %s is listed twice", i, e.Rule, e.Path)
				}
				continue
			}
			if ruleRefCovers(o.Rule, e.Rule) && (o.Method == "" || o.Method == e.Method) {
				return fmt.Errorf("intended_block_paths[%d]: %s %s is already covered by intended_block_paths[%d] (same path, a wider rule or all methods): keep only one", i, e.Rule, e.Path, j)
			}
		}
	}
	return nil
}
