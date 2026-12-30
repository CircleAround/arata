package ai

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/CircleAround/arata/schemas"
)

// 設定ファイル (arata.yaml) の項目の一覧。`arata help ai config [<節>]` と docs/config.md の両方を、埋め込んだスキーマ
// (schemas/config.schema.json。説明の元は設定の型のタグ。ADR 0137) から作る。手書きの一覧は持たない。
//
// 決定:
//   - 節ごとに分ける (項目は 400 を超え、1 トピック 150 行の目安に収まらない。LLM は直したい節だけを読めばよい)。docs/config.md は人が検索して読むので 1 ファイル
//   - 雛形が書く値 (x-arata-template) は「書かないとき」の列に出さず、説明の後ろに「既定ではない」と添えて出す (既定と取り違えさせない。ADR 0014)

// configTemplateLabel は雛形が書く値の前に付ける言葉。
const configTemplateLabel = "雛形 (config init) が書く値 (既定ではない。書かなければ効かない): "

// configNode はスキーマのうち、一覧に要るところ。
type configNode struct {
	Description string                 `json:"description"`
	Default     json.RawMessage        `json:"default"`
	Unset       string                 `json:"x-arata-unset"`
	Template    json.RawMessage        `json:"x-arata-template"`
	Ref         string                 `json:"$ref"`
	Type        json.RawMessage        `json:"type"`
	Enum        []any                  `json:"enum"`
	AnyOf       []*configNode          `json:"anyOf"`
	Pattern     string                 `json:"pattern"`
	Minimum     *float64               `json:"minimum"`
	ExMinimum   *float64               `json:"exclusiveMinimum"`
	Maximum     *float64               `json:"maximum"`
	ExMaximum   *float64               `json:"exclusiveMaximum"`
	MaxItems    int                    `json:"maxItems"`
	Items       *configNode            `json:"items"`
	Values      json.RawMessage        `json:"additionalProperties"` // 対応表の値のスキーマか false
	Properties  configProperties       `json:"properties"`
	Required    []string               `json:"required"`
	Defs        map[string]*configNode `json:"$defs"`

	target *configNode // $ref の指す先
	value  *configNode // 対応表の値 (対応表でなければ nil)
}

// configProperties は項目を、スキーマに書いてある順 (設定の型の順) で持つ。
type configProperties []configProperty

type configProperty struct {
	name string
	node *configNode
}

func (p *configProperties) UnmarshalJSON(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	if _, err := dec.Token(); err != nil {
		return err
	}
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return err
		}
		n := &configNode{}
		if err := dec.Decode(n); err != nil {
			return err
		}
		*p = append(*p, configProperty{fmt.Sprint(k), n})
	}
	return nil
}

var configRoot = sync.OnceValue(func() *configNode { return schemaRoot("config") })

// schemaRoot は、埋め込んだスキーマ name を読む。
func schemaRoot(name string) *configNode {
	b, _ := schemas.Lookup(name)
	n := &configNode{}
	if err := json.Unmarshal(b, n); err != nil {
		panic(err) // 埋め込んだスキーマなので起きない (テストが読む)
	}
	n.link(n.Defs)
	for _, d := range n.Defs {
		d.link(n.Defs)
	}
	return n
}

// link は、中の $ref の指す先と、対応表の値を引けるようにする ($ref の先へは降りない)。
func (n *configNode) link(defs map[string]*configNode) {
	n.target = defs[strings.TrimPrefix(n.Ref, "#/$defs/")]
	if len(n.Values) > 0 && string(n.Values) != "false" {
		n.value = &configNode{}
		if err := json.Unmarshal(n.Values, n.value); err != nil {
			panic(err)
		}
		n.value.link(defs)
	}
	for _, p := range n.Properties {
		p.node.link(defs)
	}
	for _, a := range n.AnyOf {
		a.link(defs)
	}
	if n.Items != nil {
		n.Items.link(defs)
	}
}

// def は n が構造体の節 ($defs の Go の型) を指すとき、その名前と中身。
func (n *configNode) def() (string, *configNode) {
	if n.target != nil && len(n.target.Properties) > 0 {
		return strings.TrimPrefix(n.Ref, "#/$defs/"), n.target
	}
	return "", nil
}

// inner は、節そのもの・節の並び・名前ごとの節のときの、中の節とキーの続き。
func (n *configNode) inner() (suffix, name string, d *configNode) {
	if name, d = n.def(); d != nil {
		return "", name, d
	}
	if n.Items != nil {
		if name, d = n.Items.rowDef(); d != nil {
			return "[]", name, d
		}
	}
	if v := n.value; v != nil {
		if name, d = v.def(); d != nil {
			return ".<名前>", name, d
		}
		// 名前ごとの、節の並び (endpoints: の口の定義。ADR 0153)
		if v.Items != nil {
			if name, d = v.Items.rowDef(); d != nil {
				return ".<名前>[]", name, d
			}
		}
	}
	return "", "", nil
}

// rowDef は、並びの中身が節のとき、その名前と中身。「名前だけか、節」の行 (ADR 0153 の検査の行) は、節の側を返す。
func (n *configNode) rowDef() (string, *configNode) {
	if name, d := n.def(); d != nil {
		return name, d
	}
	for _, a := range n.AnyOf {
		if name, d := a.def(); d != nil {
			return name, d
		}
	}
	return "", nil
}

// configSection は節 1 つ (`arata help ai config <name>`)。
type configSection struct {
	name, desc, where string
	key               string // 表のキーの頭 (チェックの節は空)
	node              *configNode
}

const checksDef = "Checks"

// configSections は節の一覧: 最上位の節、続けて checks の中の節 (どちらもスキーマの順)。
func configSections() []configSection { return sectionsOf(configRoot()) }

func sectionsOf(root *configNode) []configSection {
	var top, checks []configSection
	for _, p := range root.Properties {
		_, name, d := p.node.inner()
		switch {
		case name == checksDef:
			for _, c := range d.Properties {
				checks = append(checks, configSection{name: c.name, desc: c.node.Description, where: "checks." + c.name, node: c.node})
			}
		case d != nil:
			top = append(top, configSection{name: p.name, desc: p.node.Description, where: p.name, key: p.name, node: p.node})
		}
	}
	return append(top, checks...)
}

// ConfigSections は節の名前の一覧。
func ConfigSections() []string {
	var out []string
	for _, s := range configSections() {
		out = append(out, s.name)
	}
	return out
}

func configTopic(name string) (Topic, bool) {
	for _, s := range configSections() {
		if s.name == name {
			return Topic{Name: "ai config " + name, gen: func() string {
				return "# " + s.title() + "\n\n## 書く場所\n\n" + s.place() +
					"\n表の読み方は `arata help ai config`。書いた後は `arata config check` で確かめる。\n\n## 項目\n\n" + s.table(cell)
			}}, true
		}
	}
	return Topic{}, false
}

// title は見出しの文 (チェックの説明は名前で始まるので、名前を重ねない)。
func (s configSection) title() string {
	if strings.HasPrefix(s.desc, s.name+" ") {
		return s.desc
	}
	return s.name + ": " + s.desc
}

func (s configSection) place() string {
	if s.key != "" {
		return "設定ファイルの最上位の `" + s.where + ":`。\n"
	}
	return "`" + s.where + ":` の下。値はどのプロファイルでも同じ (周期ごとの上書きは無い。周期で絞るのは `profiles.<名前>.min_severity`。ADR 0153)。\n"
}

const configTableHead = "| 項目 | 型と範囲 | 書かないとき | 説明 |\n|---|---|---|---|\n"

func (s configSection) table(esc func(string) string) string {
	var b strings.Builder
	b.WriteString(configTableHead)
	suffix, _, d := s.node.inner()
	key := s.key + suffix
	if key != "" {
		key += "."
	}
	d.rows(&b, key, esc)
	return b.String()
}

func (n *configNode) rows(b *strings.Builder, prefix string, esc func(string) string) {
	for _, p := range n.Properties {
		p.row(b, prefix, slices.Contains(n.Required, p.name), esc)
		if suffix, name, d := p.node.inner(); d != nil && name != checksDef {
			d.rows(b, prefix+p.name+suffix+".", esc)
		}
	}
}

func (p configProperty) row(b *strings.Builder, prefix string, required bool, esc func(string) string) {
	unset := "中の項目による"
	switch {
	case required:
		unset = "**必須**"
	case p.node.Default != nil:
		unset = "既定 " + values(p.node.Default)
	case p.node.Unset != "":
		unset = esc(p.node.Unset)
	}
	desc := esc(p.node.Description)
	if p.node.Template != nil {
		desc += "。" + configTemplateLabel + values(p.node.Template)
	}
	kind := p.node.kind()
	if prefix+p.name == "checks" {
		kind = "節 (チェックごと)" // 最上位の checks そのもの
	}
	fmt.Fprintf(b, "| `%s` | %s | %s | %s |\n", prefix+p.name, kind, unset, desc)
}

// kind は型と範囲を人の言葉にする。書かないのと同じ値 (null・0・空) を受け取ることは、読み方の節に 1 度だけ書く。
func (n *configNode) kind() string {
	if name, d := n.def(); d != nil {
		if name == checksDef {
			return "節 (`checks` と同じ形)"
		}
		return "節"
	}
	switch n.Ref {
	case "#/$defs/text":
		return "文字列"
	case "#/$defs/flag":
		return "真偽値"
	}
	if len(n.AnyOf) > 0 {
		var l []string
		for _, a := range n.AnyOf {
			if !strings.HasPrefix(a.Ref, "#/$defs/unset_") {
				l = append(l, a.kind())
			}
		}
		return strings.Join(l, "、または")
	}
	if n.Items != nil {
		s := n.Items.kind()
		if strings.HasSuffix(s, "`") || strings.HasSuffix(s, ")") {
			s += " "
		}
		s += "の並び"
		if n.MaxItems > 0 {
			s += fmt.Sprintf(" (%d 個まで)", n.MaxItems)
		}
		return s
	}
	if v := n.value; v != nil {
		return "対応表 (名前 → " + v.kind() + ")"
	}
	if n.Enum != nil {
		var l []string
		for _, e := range n.Enum {
			l = append(l, code(fmt.Sprint(e)))
		}
		return strings.Join(l, " / ")
	}
	switch {
	case strings.Contains(n.Pattern, "(ns|us|"): // 期間の形 (Go の書き方と日の d)
		return "期間"
	case n.Pattern != "":
		return "文字列 (形 " + code(n.Pattern) + ")"
	case bytes.Contains(n.Type, []byte(`"integer"`)):
		return "整数" + n.limits()
	case bytes.Contains(n.Type, []byte(`"string"`)):
		return "文字列"
	}
	return "数" + n.limits()
}

func (n *configNode) limits() string {
	if n.Minimum != nil && n.Maximum != nil {
		return fmt.Sprintf(" (%v〜%v)", *n.Minimum, *n.Maximum)
	}
	low, high := "", ""
	if n.Minimum != nil {
		low = fmt.Sprintf("%v 以上", *n.Minimum)
	} else if n.ExMinimum != nil {
		low = fmt.Sprintf("%v より大きい", *n.ExMinimum)
	}
	if n.Maximum != nil {
		high = fmt.Sprintf("%v 以下", *n.Maximum)
	} else if n.ExMaximum != nil {
		high = fmt.Sprintf("%v より小さい", *n.ExMaximum)
	}
	if low != "" && high != "" {
		low = strings.Replace(low, "大きい", "大きく", 1) + "、"
	}
	if low+high == "" {
		return ""
	}
	return " (" + low + high + ")"
}

// values は値 1 つか並びを `…` で書く。
func values(raw json.RawMessage) string {
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		panic(err)
	}
	if l, ok := v.([]any); ok {
		s := make([]string, len(l))
		for i, e := range l {
			s[i] = fmt.Sprint(e)
		}
		v = "[" + strings.Join(s, ", ") + "]"
	}
	return code(fmt.Sprint(v))
}

// code は `…` の中に入れる (表の区切りの | だけを逃がす。`…` の中では、ほかの記号は飾りにならない)。
func code(s string) string { return "`" + cell(s) + "`" }

// cell は表の 1 マスに入れる文 (そのまま読む端末・LLM 向け)。
func cell(s string) string { return strings.ReplaceAll(s, "|", `\|`) }

// docEscaper は、GitHub が HTML のタグや強調と読む文字も逃がす (docs/config.md 向け)。
var docEscaper = strings.NewReplacer(`\`, `\\`, "|", `\|`, "<", "&lt;", ">", "&gt;", "*", `\*`)

func docCell(s string) string {
	s = docEscaper.Replace(s)
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		// 名前の中の _ は飾りにならないので逃がさない (そのまま検索できるように)
		if s[i] == '_' && (i == 0 || i == len(s)-1 || !alnum(s[i-1]) || !alnum(s[i+1])) {
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func alnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// configReading は表の読み方。tail は後ろに足す箇条。雛形の値の読み方は、雛形の値を持つスキーマだけに書く。
func configReading(check string, template bool, tail string) string {
	desc := "何を決める項目か"
	if template {
		desc += "。「雛形 (config init) が書く値」とあるのは勧める値で、**既定ではない** (書かなければ効かない)"
	}
	return `| 列 | 意味 |
|---|---|
| 項目 | ` + "`親.子`" + ` は入れ子、` + "`親[].子`" + ` は並びの 1 つずつ、` + "`親.<名前>.子`" + ` は自分で付ける名前ごと |
| 型と範囲 | 受け取る値。期間は ` + "`7d`" + `・` + "`24h`" + `・` + "`1h30m`" + ` の形 (取れる幅と、項目どうしの決まりは ` + "`" + check + "`" + ` が確かめる) |
| 書かないとき | **必須**: 書かなければ誤り (入れ子の中なら、親を書いたとき)。既定: 書かなくても効く値。ほかの文: 既定の値は無く、書かないときの動き (見ない・skip する・ほかの項目から決まる、など) |
| 説明 | ` + desc + ` |

- 0・空文字・null を書くのは、多くの項目で「書かない」のと同じ
` + tail
}

const configProfilesNote = "- チェックは profiles に書いたものだけが動く。checks に条件を書いても、それだけでは動かない\n"

func configTop(root *configNode, esc func(string) string) string {
	var b strings.Builder
	b.WriteString(configTableHead)
	for _, p := range root.Properties {
		p.row(&b, "", slices.Contains(root.Required, p.name), esc)
	}
	return b.String()
}

func configList(esc func(string) string, name func(string) string) string {
	var b strings.Builder
	b.WriteString("| 節 | 書く場所 | 内容 |\n|---|---|---|\n")
	for _, s := range configSections() {
		fmt.Fprintf(&b, "| %s | `%s` | %s |\n", name(s.name), s.where, esc(s.desc))
	}
	return b.String()
}

// configIndex は `arata help ai config` の本文。
func configIndex() string {
	return `# 設定ファイル (arata.yaml) の項目

## 使い方

- 節ごとの項目の表は ` + "`arata help ai config <節>`" + ` (例 ` + "`arata help ai config sources`" + `。` + "`--format json`" + ` で見出しごと)。直したい節だけを読めばよい
- 表は、この版の arata の設定のスキーマ (` + "`arata schema config`" + `) から作っている。エディタの補完にはスキーマを使う
- 書いた後は ` + "`arata config check`" + `、効いている中身は ` + "`arata profiles`" + `、新しい版の雛形との差は ` + "`arata config init --diff`" + ` で確かめる
- 値の決め方 (実データとアプリのコードで決める) は ` + "`arata help ai onboarding`" + `、ログのソースの書き方は ` + "`arata help ai logs`" + `

## 表の読み方

` + configReading("arata config check", true, configProfilesNote) + `
## 最上位の項目

` + configTop(configRoot(), cell) + `
## 節の一覧

条件を持たないチェックには、節が無い。

` + configList(cell, func(n string) string { return "`" + n + "`" })
}

// ConfigDoc は docs/config.md の本文 (全部の節を 1 ファイルに並べる)。
func ConfigDoc() string {
	var b strings.Builder
	b.WriteString(`# 設定ファイル (arata.yaml) の項目の一覧

<!-- 手で直さない。設定の型 (internal/config) のタグ → schemas/config.schema.json から作る。
     作り直し: go test ./internal/config -run TestConfigSchema -update の後に go test ./docs/ai -run TestConfigDocIsGenerated -update -->

同じ内容を、使っている版の arata から節ごとに引ける (` + "`arata help ai config <節>`" + `)。エディタの補完には JSON Schema (` + "`arata schema config`" + `) を使う。
書いた後は ` + "`arata config check`" + ` で確かめる。

## 表の読み方

` + configReading("arata config check", true, configProfilesNote) + `
## 最上位の項目

` + configTop(configRoot(), docCell) + `
## 節の一覧

条件を持たないチェックには、節が無い。

` + configList(docCell, func(n string) string { return "[" + docCell(n) + "](#" + n + ")" }))
	for _, s := range configSections() {
		b.WriteString("\n## " + s.name + "\n\n" + docCell(s.desc) + "。\n\n" + s.place() + "\n" + s.table(docCell))
	}
	return b.String()
}
