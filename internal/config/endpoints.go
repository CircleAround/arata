package config

import (
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// 名前付きの口 (ADR 0153)。
//
// アプリの口 (メソッドとパス) は、一番上の endpoints: に 1 回だけ、名前を付けて書く。束 (endpoint_groups:) は口の名前の一覧。
// 検査は、口か束の名前を自分の endpoints: の行に書く。線・重大度・除外などの上書きは、検査の行にだけ書ける。
//
// 決定: 読み込みの段 (Load) で、名前を今までの内部の形 (AbuseEndpoint・DeniedGroup・Endpoint など) に開く。数え方とクエリを作る側は、開いた後の形だけを読む。
// 決定: 値を継ぐ層は「検査の既定 → その検査の行」の 2 つだけ。口の定義には、線も単位も除外も重大度もソースも書けない。

// EndpointDef は口の定義の 1 行 (メソッドの組と、パスの一覧)。1 つの口に、メソッドの違う行を 2 つ以上書ける。
type EndpointDef struct {
	// Methods はアプリから見たメソッド (アプリのログに出るメソッド)。空ならメソッドを問わない。
	Methods []string `yaml:"methods" json:"methods,omitempty" unset:"メソッドを問わない" pattern:"@httpMethod" maxItems:"@MaxEndpointDefMethods" desc:"アプリのログに出る HTTP メソッド (大文字。例 [PUT, PATCH])。Rails のフォームの更新・削除は、アプリのログでは PUT・PATCH・DELETE、手前のログ (nginx・ALB・WAF) では POST に見える。手前で見えるメソッドは front_methods に書く"`
	// FrontMethods はアプリの手前のログ (nginx・ALB・WAF) で見えるメソッド。手前のソースを読む検査が、methods に足して当てる。
	// 決定 (ADR 0153): 自動では足さない (同じパスの POST が、別の操作のことがある)。同じパスの別の口の methods とぶつかるときは誤り。
	FrontMethods []string `yaml:"front_methods" json:"front_methods,omitempty" unset:"手前のログでも methods だけに当てる" pattern:"@httpMethod" maxItems:"@MaxEndpointDefMethods" desc:"アプリの手前のログ (nginx・ALB・WAF) で見えるメソッド (例 [POST]。_method 付きのフォームの送信)。手前のソースを読む検査が methods に足して当てる。アプリのログを読む検査は使わない。同じパスの別の口の methods と重なると誤り"`
	// Paths はパスの glob (全体一致)。
	Paths []string `yaml:"paths" json:"paths,omitempty" jsonschema:"required" pattern:"@exemptPath" maxItems:"@MaxEndpointDefPaths" desc:"パスの glob (全体一致。* は 1 区間か区間の一部、** は 0 区間以上、:id は数字か UUID の区間)。クエリは見ない"`
	// AnyExtension は、最後の区間の後ろの拡張子 1 つを落としても比べるか (ADR 0124)。
	AnyExtension bool `yaml:"any_extension" json:"any_extension,omitempty" unset:"書いたパスだけに当てる" desc:"最後の区間の拡張子 1 つを落としても比べるか (/account が /account.json にも当たる)。広げると見逃す側 (flow.request・flow.link・passed_exempt) と、パスだけを読む検査では使えない"`
}

// 口の定義の上限 (クエリの文の長さと、誤りの文の読みやすさ)。
const (
	MaxEndpointNames      = 200
	MaxEndpointDefs       = 10
	MaxEndpointDefPaths   = 20
	MaxEndpointDefMethods = 8
	MaxEndpointGroupNames = 50
	maxEndpointPathLength = 200
)

// endpointDefName は口と束の名前の形。日の値の鍵と finding の Key になる。検査ごとに、もっと狭い形を求めることがある (クエリの列の名前になる検査)。
var endpointDefName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// Names は行の use (口か束の名前 1 つか、その並び)。
type Names []string

// UnmarshalYAML は、名前 1 つ (文字列) か、名前の並びを読む。
func (n *Names) UnmarshalYAML(v *yaml.Node) error {
	switch v.Kind {
	case yaml.ScalarNode:
		if v.Tag == "!!null" || v.Value == "" {
			return fmt.Errorf("line %d: use: a name of endpoints: or endpoint_groups: is required", v.Line)
		}
		*n = Names{v.Value}
		return nil
	case yaml.SequenceNode:
		out := Names{}
		for _, c := range v.Content {
			if c.Kind != yaml.ScalarNode || c.Tag == "!!null" || c.Value == "" {
				return fmt.Errorf("line %d: use: each item must be a name under endpoints or endpoint_groups", c.Line)
			}
			out = append(out, c.Value)
		}
		*n = out
		return nil
	}
	return fmt.Errorf("line %d: use: must be a name or a list of names", v.Line)
}

// oldRowKeys は、前の書き方の行にあった鍵 (行に書かれていたら、新しい書き方を誤りの文に出す)。
var oldRowKeys = map[string]bool{"name": true, "path": true, "paths": true, "method": true, "methods": true, "entries": true, "any_extension": true, "group": true, "sources": true}

// newFormHint は、前の書き方を見つけたときに出す、新しい書き方の短い案内。
const newFormHint = "since ADR 0153 an endpoint is defined once under the top-level `endpoints:` (e.g. `endpoints: {login: [{methods: [POST], paths: [/sign_in]}]}`) " +
	"and a check lists its name (e.g. `endpoints: [login, {use: card_register, min_count: 40}]`)"

// unmarshalRow は検査の行 1 つを読む: 名前だけ (文字列) か、{use: 名前か名前の並び, 上書き…}。out は Use Names を持つ struct へのポインター。
// 決定: 独自の読み方をすると、読み込み全体の「知らない鍵は誤り」が効かなくなるので、ここで自分で確かめる。
func unmarshalRow(v *yaml.Node, out any) error {
	rv := reflect.ValueOf(out).Elem()
	use := rv.FieldByName("Use").Addr().Interface().(*Names)
	switch v.Kind {
	case yaml.ScalarNode:
		return use.UnmarshalYAML(v)
	case yaml.MappingNode:
	default:
		return fmt.Errorf("line %d: an endpoints row must be a name or {use: <name or names>, ...}", v.Line)
	}
	fields := map[string]reflect.Value{}
	var known []string
	for i := 0; i < rv.NumField(); i++ {
		name := yamlName(rv.Type().Field(i))
		if name == "" || name == "-" {
			continue
		}
		fields[name] = rv.Field(i)
		known = append(known, name)
	}
	seen := map[string]bool{}
	for i := 0; i+1 < len(v.Content); i += 2 {
		k, val := v.Content[i], v.Content[i+1]
		f, ok := fields[k.Value]
		switch {
		case !ok && oldRowKeys[k.Value]:
			return fmt.Errorf("line %d: %q cannot be written in a check's row: %s", k.Line, k.Value, newFormHint)
		case !ok:
			return fmt.Errorf("line %d: %q cannot be written in this check's row (it accepts %s)", k.Line, k.Value, strings.Join(known, ", "))
		case seen[k.Value]:
			return fmt.Errorf("line %d: %q is written twice", k.Line, k.Value)
		}
		seen[k.Value] = true
		if err := val.Decode(f.Addr().Interface()); err != nil {
			return fmt.Errorf("line %d: %s: %w", k.Line, k.Value, err)
		}
	}
	if !seen["use"] {
		return fmt.Errorf("line %d: use is required (the name of an endpoint or an endpoint group)", v.Line)
	}
	return nil
}

// MarshalYAML は、名前 1 つなら文字列、2 つ以上なら並びで書く。
func (n Names) MarshalYAML() (any, error) {
	if len(n) == 1 {
		return n[0], nil
	}
	return []string(n), nil
}

// marshalRow は行を、書いたときと同じ形で書き出す: 上書きが無く名前が 1 つなら名前だけ、ほかは {use: …, 書いた上書き}。
func marshalRow(row any) (any, error) {
	rv := reflect.ValueOf(row)
	n := &yaml.Node{Kind: yaml.MappingNode, Style: yaml.FlowStyle}
	extra := false
	for i := 0; i < rv.NumField(); i++ {
		name := yamlName(rv.Type().Field(i))
		if name == "" || name == "-" || name != "use" && rv.Field(i).IsZero() {
			continue
		}
		extra = extra || name != "use"
		var v yaml.Node
		if err := v.Encode(rv.Field(i).Interface()); err != nil {
			return nil, err
		}
		if v.Kind == yaml.SequenceNode {
			v.Style = yaml.FlowStyle
		}
		n.Content = append(n.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: name}, &v)
	}
	if use := rv.FieldByName("Use").Interface().(Names); !extra && len(use) == 1 {
		return use[0], nil
	}
	return n, nil
}

// MarshalYAML は行を書き出す。
func (r UseRow) MarshalYAML() (any, error) { return marshalRow(r) }

// UseRow は上書きの無い行 (名前だけか {use: …})。
type UseRow struct {
	Use Names `yaml:"use" json:"use" jsonschema:"required" desc:"口 (endpoints:) か束 (endpoint_groups:) の名前。並びで書くと、同じ扱いの行を名前ごとに 1 つずつ書いたのと同じ"`
}

// UnmarshalYAML は行を読む。
func (r *UseRow) UnmarshalYAML(v *yaml.Node) error { return unmarshalRow(v, r) }

// useRows は []UseRow の use を並べる。
func useRows(rows []UseRow) []Names {
	out := make([]Names, len(rows))
	for i, r := range rows {
		out[i] = r.Use
	}
	return out
}

// RowTarget は、行が指す名前 1 つ (口か束) と、当てる口の定義。
type RowTarget struct {
	// Name は行に書いた名前 (口か束)。日の値の鍵と表示に使う。
	Name string
	// Group は束の名前か。
	Group bool
	// Row は行の番号 (0 始まり)。
	Row int
	// Members は当てる口の名前 (束なら、上の行で使った口を除いた残り)。
	Members []string
	// Defs は Members の定義を、書いた順に並べたもの。
	Defs []EndpointDef
}

// validateEndpointDefs は endpoints: と endpoint_groups: の形を確かめる (検査が使うかどうかは見ない)。
func (c *Config) validateEndpointDefs() error {
	if len(c.Endpoints) > MaxEndpointNames {
		return fmt.Errorf("endpoints: at most %d names (got %d)", MaxEndpointNames, len(c.Endpoints))
	}
	type placed struct {
		name string
		def  EndpointDef
		path string
		ext  bool
	}
	var all []placed
	for _, name := range sortedKeys(c.Endpoints) {
		defs := c.Endpoints[name]
		if !endpointDefName.MatchString(name) {
			return fmt.Errorf("endpoints: name %q must be 1-64 of letters, digits, _ and - (starting with a letter or digit)", name)
		}
		if len(defs) == 0 {
			return fmt.Errorf("endpoints: %s: at least one entry is required (e.g. [{methods: [POST], paths: [/sign_in]}])", name)
		}
		if len(defs) > MaxEndpointDefs {
			return fmt.Errorf("endpoints: %s: at most %d entries (got %d)", name, MaxEndpointDefs, len(defs))
		}
		for i, d := range defs {
			if err := d.validate(); err != nil {
				return fmt.Errorf("endpoints: %s[%d]: %w", name, i, err)
			}
			for _, p := range d.Paths {
				all = append(all, placed{name, d, p, d.AnyExtension})
			}
		}
	}
	// 同じ「メソッド + パス」を 2 回定義しない (any_extension で同じになる物も)。glob どうしの重なりは止めない (検査の行の順で、最初の 1 行に当てる)。
	// 決定: メソッドを書かない口と、同じパスのメソッド付きの口は、重なりとして許す (同じ書き方ではない。検査の行の順で決まる)。
	same := func(a, b placed) bool {
		if a.path == b.path {
			return true
		}
		for _, x := range [][2]placed{{a, b}, {b, a}} {
			if base, ok := cutExtension(x[1].path); ok && x[0].ext && base == x[0].path {
				return true
			}
		}
		return false
	}
	for i, a := range all {
		for _, b := range all[:i] {
			if !same(a, b) {
				continue
			}
			if len(a.def.Methods) == 0 && len(b.def.Methods) == 0 {
				return fmt.Errorf("endpoints: %s and %s both define %s for any method (define a method and path once, and list the name in each check)", b.name, a.name, a.path)
			}
			for _, m := range a.def.Methods {
				if slices.Contains(b.def.Methods, m) {
					return fmt.Errorf("endpoints: %s and %s both define %s %s (define a method and path once, and list the name in each check)", b.name, a.name, m, a.path)
				}
			}
			// 手前で見えるメソッドが、同じパスの別の口のメソッドとぶつかる: 手前のログでは 2 つの口を見分けられない
			for _, x := range [][2]placed{{a, b}, {b, a}} {
				for _, m := range x[0].def.FrontMethods {
					if slices.Contains(x[1].def.Methods, m) || slices.Contains(x[1].def.FrontMethods, m) {
						return fmt.Errorf("endpoints: %s: front_methods %s on %s collides with %s, which matches %s on the same path (logs in front of the app cannot tell them apart; drop front_methods or split the path)", x[0].name, m, x[0].path, x[1].name, m)
					}
				}
			}
		}
	}
	if len(c.EndpointGroups) > MaxEndpointNames {
		return fmt.Errorf("endpoint_groups: at most %d names (got %d)", MaxEndpointNames, len(c.EndpointGroups))
	}
	for _, name := range sortedKeys(c.EndpointGroups) {
		members := c.EndpointGroups[name]
		if !endpointDefName.MatchString(name) {
			return fmt.Errorf("endpoint_groups: name %q must be 1-64 of letters, digits, _ and - (starting with a letter or digit)", name)
		}
		if _, dup := c.Endpoints[name]; dup {
			return fmt.Errorf("endpoint_groups: %q is also the name of an endpoint (a name means one thing)", name)
		}
		if len(members) == 0 {
			return fmt.Errorf("endpoint_groups: %s: at least one endpoint name is required", name)
		}
		if len(members) > MaxEndpointGroupNames {
			return fmt.Errorf("endpoint_groups: %s: at most %d names (got %d)", name, MaxEndpointGroupNames, len(members))
		}
		for i, m := range members {
			if _, nested := c.EndpointGroups[m]; nested {
				return fmt.Errorf("endpoint_groups: %s: %q is a group (a group lists endpoints only, not groups)", name, m)
			}
			if _, ok := c.Endpoints[m]; !ok {
				return fmt.Errorf("endpoint_groups: %s: no endpoint is named %q", name, m)
			}
			if slices.Contains(members[:i], m) {
				return fmt.Errorf("endpoint_groups: %s: %q is listed twice", name, m)
			}
		}
	}
	return nil
}

func (d EndpointDef) validate() error {
	if len(d.Paths) == 0 {
		return fmt.Errorf("paths is required")
	}
	if len(d.Paths) > MaxEndpointDefPaths {
		return fmt.Errorf("paths: at most %d (got %d)", MaxEndpointDefPaths, len(d.Paths))
	}
	for i, p := range d.Paths {
		if err := validateGlobPath(p); err != nil {
			return err
		}
		if len(p) > maxEndpointPathLength {
			return fmt.Errorf("path %q is longer than %d characters", p, maxEndpointPathLength)
		}
		if slices.Contains(d.Paths[:i], p) {
			return fmt.Errorf("paths: %q is listed twice", p)
		}
		if d.AnyExtension && (strings.HasSuffix(p, "*") || strings.HasSuffix(p, "/")) {
			return fmt.Errorf("any_extension: path %q must not end with * (it already matches any extension) or /", p)
		}
	}
	for name, l := range map[string][]string{"methods": d.Methods, "front_methods": d.FrontMethods} {
		if len(l) > MaxEndpointDefMethods {
			return fmt.Errorf("%s: at most %d (got %d)", name, MaxEndpointDefMethods, len(l))
		}
		for i, m := range l {
			if !httpMethod.MatchString(m) {
				return fmt.Errorf("%s: %q must be an upper-case HTTP method (e.g. POST)", name, m)
			}
			if slices.Contains(l[:i], m) {
				return fmt.Errorf("%s: %q is listed twice", name, m)
			}
		}
	}
	if len(d.FrontMethods) > 0 && len(d.Methods) == 0 {
		return fmt.Errorf("front_methods needs methods (an entry without methods already matches every method)")
	}
	for _, m := range d.FrontMethods {
		if slices.Contains(d.Methods, m) {
			return fmt.Errorf("front_methods: %q is already in methods (write only the methods that differ in front of the app)", m)
		}
	}
	return nil
}

// MethodsSeen は、ログの源から見えるメソッド。front (アプリの手前のログ) なら methods に front_methods を足す。空ならメソッドを問わない。
func (d EndpointDef) MethodsSeen(front bool) []string {
	if !front || len(d.FrontMethods) == 0 {
		return slices.Clone(d.Methods)
	}
	return append(slices.Clone(d.Methods), d.FrontMethods...)
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// resolveRows は、検査の行 (use の並び) を、行ごとの RowTarget に開く。where は誤りの文に出す場所 (例 checks.write_repeat.endpoints)。
//
// 決まり (ADR 0153):
//   - 1 つの要求は、上から最初に当たった 1 行だけ。上の行で使った口は、下の束から除いて渡す
//   - 無い名前、前の行に全部隠れた行 (同じ名前、口が 1 つも残らない束、前の行のパスに丸ごと含まれる行) は誤り
//
// 使った名前は c.endpointUse に残す (どこからも使われない口・束を誤りにするため)。
func (c *Config) resolveRows(where string, rows []Names) ([]RowTarget, error) {
	var out []RowTarget
	taken := map[string]int{} // 口の名前 → 使った行
	named := map[string]int{} // 行に書いた名前 → 行
	for i, use := range rows {
		if len(use) == 0 {
			return nil, fmt.Errorf("%s[%d]: use is required (the name of an endpoint or an endpoint group)", where, i)
		}
		for _, name := range use {
			if j, dup := named[name]; dup {
				return nil, fmt.Errorf("%s[%d]: %q is already listed in row %d (a request counts in the first row it matches)", where, i, name, j)
			}
			named[name] = i
			t := RowTarget{Name: name, Row: i}
			if members, ok := c.EndpointGroups[name]; ok {
				t.Group = true
				for _, m := range members {
					if _, used := taken[m]; !used {
						t.Members = append(t.Members, m)
					}
				}
				if len(t.Members) == 0 {
					return nil, fmt.Errorf("%s[%d]: every endpoint of the group %q is already used by the rows above (the row would never match)", where, i, name)
				}
			} else if _, ok := c.Endpoints[name]; ok {
				if j, used := taken[name]; used {
					return nil, fmt.Errorf("%s[%d]: endpoint %q is already used by row %d (the row would never match)", where, i, name, j)
				}
				t.Members = []string{name}
			} else {
				return nil, fmt.Errorf("%s[%d]: no endpoint or endpoint group is named %q (define it under the top-level endpoints: or endpoint_groups:)", where, i, name)
			}
			for _, m := range t.Members {
				t.Defs = append(t.Defs, c.Endpoints[m]...)
			}
			if by, ok := hiddenBy(out, t); ok {
				return nil, fmt.Errorf("%s[%d]: %q is hidden by %q in row %d, which matches every request this row matches (a request counts in the first row it matches; put the narrower row first)", where, i, name, by.Name, by.Row)
			}
			for _, m := range t.Members {
				taken[m] = i
			}
			c.markEndpointUse(name, t.Members, where)
			out = append(out, t)
		}
	}
	c.endpointRows = append(c.endpointRows, endpointRowSet{where: where, targets: out})
	return out, nil
}

// markEndpointUse は、名前と、その口を使った場所を残す。
func (c *Config) markEndpointUse(name string, members []string, where string) {
	if c.endpointUse == nil {
		c.endpointUse = map[string][]string{}
	}
	for _, n := range append([]string{name}, members...) {
		if !slices.Contains(c.endpointUse[n], where) {
			c.endpointUse[n] = append(c.endpointUse[n], where)
		}
	}
}

// hiddenBy は、行 t の全部のパスとメソッドが、前の行のどれか 1 つに丸ごと含まれるか (t は 1 度も当たらない)。
// 見落とさない向きの近似: 「含まれる」と言い切れる形 (同じ書き方、<決まった文字>/** の下) だけを見る。分からない重なりは誤りにしない。
func hiddenBy(above []RowTarget, t RowTarget) (RowTarget, bool) {
	for _, a := range above {
		all := true
		for _, d := range t.Defs {
			for _, p := range d.Paths {
				if !defsCover(a.Defs, d, p) {
					all = false
				}
			}
		}
		if all {
			return a, true
		}
	}
	return RowTarget{}, false
}

// defsCover は、定義の並び defs のどれかが、定義 d のパス p に当たる要求を全部含むか。
func defsCover(defs []EndpointDef, d EndpointDef, p string) bool {
	for _, a := range defs {
		// メソッド: a が問わないか、d のメソッド (手前で見える分も) を全部持つ
		if len(a.Methods) > 0 {
			if len(d.Methods) == 0 {
				continue
			}
			ok := true
			for _, m := range d.MethodsSeen(true) {
				ok = ok && slices.Contains(a.MethodsSeen(true), m)
			}
			if !ok {
				continue
			}
		}
		if d.AnyExtension && !a.AnyExtension {
			// d だけが拡張子を落とす: a が ** で終わるときだけ含む
			if !slices.ContainsFunc(a.Paths, func(g string) bool { return strings.HasSuffix(g, "/**") && globCovers(g, p) }) {
				continue
			}
			return true
		}
		if slices.ContainsFunc(a.Paths, func(g string) bool { return globCovers(g, p) }) {
			return true
		}
	}
	return false
}

// globCovers は、glob a が、glob b に当たるパスを全部含むと言い切れるか (同じ書き方か、a が <記号の無い接頭辞>/** で b がその下)。
func globCovers(a, b string) bool {
	if a == b {
		return true
	}
	prefix, ok := strings.CutSuffix(a, "/**")
	if !ok || strings.ContainsAny(prefix, "*:") {
		return false
	}
	return b == prefix || strings.HasPrefix(b, prefix+"/")
}

// unusedEndpoints は、どの検査からも使われていない口と束の誤りを返す (書いたのに見ていない口を、黙って残さない)。
func (c *Config) unusedEndpoints() error {
	for _, name := range sortedKeys(c.EndpointGroups) {
		if len(c.endpointUse[name]) == 0 {
			return fmt.Errorf("endpoint_groups: %q is not used by any check (list it in a check's endpoints:, or remove it)", name)
		}
	}
	for _, name := range sortedKeys(c.Endpoints) {
		if len(c.endpointUse[name]) == 0 {
			return fmt.Errorf("endpoints: %q is not used by any check (list it in a check's endpoints:, or remove it)", name)
		}
	}
	return nil
}

// sameMethodSet は 2 つのメソッドの組が同じか (並び順は見ない)。
func sameMethodSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for _, m := range a {
		if !slices.Contains(b, m) {
			return false
		}
	}
	return true
}

// PathPart は、行の部分 1 つ (同じメソッドの組・同じ拡張子の扱いの、パスの一覧。ADR 0153 の 5 節)。
// 1 行にメソッドの組の違う口を入れられる検査 (endpoint_abuse・endpoint_denied_spike) が、行を部分の並びで持つ。
type PathPart struct {
	// Paths は部分のパス (glob の全体一致)。
	Paths []string
	// Methods は部分のメソッド。空ならメソッドを問わない。
	Methods []string
	// AnyExtension は、パスの最後の区間の後ろの拡張子 1 つも当てるか (ADR 0124)。
	AnyExtension bool
}

// pathParts は、内部の形の「パスとメソッド 1 組」と「部分の並び」のどちらで持っていても、部分の並びで返す。
func pathParts(paths, methods []string, parts []PathPart) []PathPart {
	if len(parts) > 0 {
		return parts
	}
	return []PathPart{{Paths: paths, Methods: methods}}
}

// parts は、行の定義を部分の並びにまとめる。メソッドの組と any_extension が同じ定義のパスは、1 つの部分に入れる (定義の順)。
func (t RowTarget) parts(front bool) []PathPart {
	var out []PathPart
	for _, d := range t.Defs {
		m := d.MethodsSeen(front)
		i := slices.IndexFunc(out, func(p PathPart) bool { return p.AnyExtension == d.AnyExtension && sameMethodSet(p.Methods, m) })
		if i < 0 {
			out = append(out, PathPart{Methods: m, AnyExtension: d.AnyExtension})
			i = len(out) - 1
		}
		for _, p := range d.Paths {
			if !slices.Contains(out[i].Paths, p) {
				out[i].Paths = append(out[i].Paths, p)
			}
		}
	}
	return out
}

// single は、部分の並びが「パスとメソッド 1 組」で書けるときに、その組を返す (内部の形とクエリの文を、部分が 1 つのときは前と同じにする)。
func single(parts []PathPart) (paths, methods []string, more []PathPart) {
	if len(parts) == 1 && !parts[0].AnyExtension {
		return parts[0].Paths, parts[0].Methods, nil
	}
	return nil, nil, parts
}

// flatten は、行の定義を「メソッドの組 1 つ + パスの一覧」にまとめる (内部の形が 1 つの組しか持てない検査用)。
// メソッドの組が行の中でそろっていなければ誤り (別の口に分けて、別の行に書く)。any_extension は使えない。
func (t RowTarget) flatten(front bool) (methods, paths []string, err error) {
	for i, d := range t.Defs {
		if d.AnyExtension {
			return nil, nil, fmt.Errorf("%q: any_extension cannot be used by this check", t.Name)
		}
		m := d.MethodsSeen(front)
		if i == 0 {
			methods = m
		} else if !sameMethodSet(methods, m) {
			return nil, nil, fmt.Errorf("%q: this check needs one set of methods per row (got %v and %v); split it into endpoints with one set each and list them as separate rows", t.Name, methods, m)
		}
		for _, p := range d.Paths {
			if slices.Contains(paths, p) {
				continue // 束の中で、同じパスをメソッド違いで持つ口 (メソッドの組は上でそろえてある)
			}
			paths = append(paths, p)
		}
	}
	return methods, paths, nil
}

// entries は、行の定義を、入口の並び (Endpoint。パスごとに 1 つ) に開く。single なら、メソッドごとにも 1 つずつに分ける (method 1 つの形)。
func (t RowTarget) entries(front, single bool) ([]Endpoint, error) {
	var out []Endpoint
	for _, d := range t.Defs {
		m := d.MethodsSeen(front)
		if len(m) == 0 {
			return nil, fmt.Errorf("%q: methods is required for this check (an entry without methods cannot be used here)", t.Name)
		}
		for _, p := range d.Paths {
			switch {
			case single:
				for _, one := range m {
					out = append(out, Endpoint{Method: one, Path: p, AnyExtension: d.AnyExtension})
				}
			case len(m) == 1:
				out = append(out, Endpoint{Method: m[0], Path: p, AnyExtension: d.AnyExtension})
			default:
				out = append(out, Endpoint{Methods: m, Path: p, AnyExtension: d.AnyExtension})
			}
		}
	}
	return out, nil
}
