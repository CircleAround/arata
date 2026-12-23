package config

import (
	"fmt"
	"slices"
	"strings"
)

// Endpoint は入口 1 行 (メソッドとパスの glob。passed_exempt と同じ書き方。ADR 0105)。
//
// 決定 (ADR 0124): methods と any_extension を書けるのは、当たると重くなる側 (after_reset の 4 種類と flow.update) だけ。
// flow.request・flow.link は、広げると本人の形が増えて見逃す向きなので、メソッド 1 つと全体一致のまま (passed_exempt は別の型で、どちらの項目も無い)。
type Endpoint struct {
	Method string `yaml:"method,omitempty" unset:"methods に書く (どちらかが必須)" pattern:"@httpMethod" desc:"HTTP メソッド 1 つ (大文字。例 POST)"`
	// Methods は複数のメソッド (method とどちらか 1 つ)。並び順は意味を持たない。使う側は MethodList を読む。
	Methods []string `yaml:"methods,omitempty" unset:"method に書く (どちらかが必須)" pattern:"@httpMethod" maxItems:"@MaxEndpointMethods" desc:"複数の HTTP メソッド (例 [PUT, PATCH])。method と一緒には書けない。after_reset・flow.update・login_waf_risk.waf_paths・user_watch.waf_actions だけ (ADR 0124)"`
	Path    string   `yaml:"path" jsonschema:"required" pattern:"@exemptPath" desc:"入口のパスの glob (全体一致。* は 1 区間、** は 0 区間以上、:id は数字か UUID の区間)。クエリは見ない"`
	// AnyExtension は、最後の区間の後ろの拡張子 1 つ (/account.json の .json) を落としても比べるか。
	// 決定 (ADR 0124): 書いた行だけ。いつも効かせるとクエリ A が伸び、長さの上限に近い設定が、版を上げただけで通らなくなる。
	AnyExtension bool `yaml:"any_extension,omitempty" unset:"書いたパスだけに当てる" desc:"最後の区間の拡張子 1 つを落としても比べるか (/account が /account.json にも当たる)。after_reset・flow.update・login_waf_risk.waf_paths・user_watch.waf_actions だけ (ADR 0124)"`
}

// MaxEndpointMethods は 1 行に書けるメソッドの数。
const MaxEndpointMethods = 5

// MethodList は当てるメソッド (名前の順。method だけの行は 1 つ)。書いた順でクエリや印を変えないために並べる。
func (e Endpoint) MethodList() []string {
	if len(e.Methods) == 0 {
		return []string{e.Method}
	}
	l := slices.Clone(e.Methods)
	slices.Sort(l)
	return l
}

// MatchKeys は当たり方を表す値 (メソッドごとに 1 つ)。当たり方が同じ行の組は、書き方によらず同じ値の組になる。
// 拡張子を落とさない行の値は「<メソッド> <パス>」(ADR 0123 の印と同じ)。パスに空白は書けないので、後ろの印と混ざらない。
func (e Endpoint) MatchKeys() []string {
	l := e.MethodList()
	for i, m := range l {
		l[i] = m + " " + e.Path
		if e.AnyExtension {
			l[i] += " any_extension"
		}
	}
	return l
}

// String は誤りの文に出す形 (例 "PATCH|PUT /account")。
func (e Endpoint) String() string { return strings.Join(e.MethodList(), "|") + " " + e.Path }

// validate は入口の形を確かめる (passed_exempt の method・path と同じ規則)。
func (e Endpoint) validate() error {
	if e.Methods != nil {
		return fmt.Errorf("methods can be written only in after_reset and flow.update (write one entry per method here)")
	}
	if e.AnyExtension {
		return fmt.Errorf("any_extension can be written only in after_reset and flow.update (matching more here would hide a takeover)")
	}
	if e.Method == "" {
		return fmt.Errorf("method is required (write one entry per method)")
	}
	return e.validateMatch()
}

// ValidateWatched は見張る側の入口の形を確かめる (methods と any_extension も書ける。ADR 0124)。
func (e Endpoint) ValidateWatched() error {
	switch {
	case e.Method != "" && e.Methods != nil:
		return fmt.Errorf("write either method or methods, not both")
	case e.Method == "" && len(e.Methods) == 0:
		return fmt.Errorf("method is required (or methods for more than one, e.g. methods: [PUT, PATCH])")
	case len(e.Methods) > MaxEndpointMethods:
		return fmt.Errorf("methods: at most %d (got %d)", MaxEndpointMethods, len(e.Methods))
	}
	for i, m := range e.Methods {
		if slices.Contains(e.Methods[:i], m) {
			return fmt.Errorf("methods: %q is listed twice", m)
		}
	}
	if err := e.validateMatch(); err != nil {
		return err
	}
	if e.AnyExtension && (strings.HasSuffix(e.Path, "*") || strings.HasSuffix(e.Path, "/")) {
		return fmt.Errorf("any_extension: path %q must not end with * (it already matches any extension) or /", e.Path)
	}
	return nil
}

func (e Endpoint) validateMatch() error {
	for _, m := range e.MethodList() {
		if !exemptMethod.MatchString(m) {
			return fmt.Errorf("method %q must be an upper-case HTTP method (e.g. GET)", m)
		}
	}
	return validateGlobPath(e.Path)
}

// Overlaps は、弾いたパス rejected (ValidateRejectedPaths を通った glob。最後の区間は決まった文字) と、この入口の両方に当たるパスがありうるか。
func (e Endpoint) Overlaps(rejected string) bool {
	if GlobsOverlap(rejected, e.Path) {
		return true
	}
	base, ok := cutExtension(rejected)
	return e.AnyExtension && ok && GlobsOverlap(base, e.Path)
}

// cutExtension は p の最後の区間から拡張子 1 つ (最後の "." と、その後ろの 1 文字以上) を落とす。無ければ ok = false。
// 拡張子だけの区間 ("/a/.json") は、落とすと別のパス ("/a/") になるので落とさない。
func cutExtension(p string) (base string, ok bool) {
	i := strings.LastIndexByte(p, '.')
	if i < 1 || i == len(p)-1 || p[i-1] == '/' || strings.Contains(p[i:], "/") {
		return p, false
	}
	return p[:i], true
}

// endpointIn は、入口と、それを書いた段・種類。
type endpointIn struct {
	Endpoint
	group string
}

// conflict は、前に書いた p と e が同じ入口なら誤りを返す。同じメソッドがあり、パスの書き方が同じか、拡張子を落とす側から見て同じとき。
// 決定 (ADR 0124): glob どうしの重なり (/items/:id と /items/** など) は、今までどおり止めない。
func (p endpointIn) conflict(e endpointIn) error {
	for _, m := range e.MethodList() {
		if !slices.Contains(p.MethodList(), m) {
			continue
		}
		if p.Path == e.Path {
			if p.group == e.group {
				return fmt.Errorf("%s %s is listed twice", m, e.Path)
			}
			return fmt.Errorf("%s %s is in both %s and %s", m, e.Path, p.group, e.group)
		}
		for _, x := range [][2]endpointIn{{p, e}, {e, p}} {
			if base, ok := cutExtension(x[1].Path); ok && x[0].AnyExtension && base == x[0].Path {
				return fmt.Errorf("%s %s (%s) is already matched by %s (%s) with any_extension", m, x[1].Path, x[1].group, x[0].Path, x[0].group)
			}
		}
	}
	return nil
}

// validateEndpoints は入口の並び eps を確かめ、前に書いた入口 seen に足して返す (同じ入口を 2 つに書けない)。watched は見張る側か。
func validateEndpoints(name string, eps []Endpoint, seen []endpointIn, group string, watched bool) ([]endpointIn, error) {
	if len(eps) == 0 && strings.HasPrefix(name, "flow: ") {
		return nil, fmt.Errorf("%s is required (write the method and path of each entry, including the API ones)", name)
	}
	if len(eps) > MaxResetEndpoints {
		return nil, fmt.Errorf("%s: at most %d entries (got %d)", name, MaxResetEndpoints, len(eps))
	}
	for i, e := range eps {
		check := e.validate
		if watched {
			check = e.ValidateWatched
		}
		if err := check(); err != nil {
			return nil, fmt.Errorf("%s[%d]: %w", name, i, err)
		}
		in := endpointIn{e, group}
		for _, p := range seen {
			if err := p.conflict(in); err != nil {
				return nil, fmt.Errorf("%s[%d]: %w", name, i, err)
			}
		}
		seen = append(seen, in)
	}
	return seen, nil
}
