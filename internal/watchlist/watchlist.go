// Package watchlist は、人が置く見張りの一覧 (watchlist.yaml。ADR 0166) を読む。AWS にもストアにも触らない。
//
// 決定 (ADR 0166 の 5 節):
//   - 誤りは、行の番号と決まった種類 (Reason…) だけで表す。ファイルの中身 (対象・ref) を、誤りの文に写さない (YAML の読み手の文も使わない)
//   - 全体が壊れていれば 1 行も使わない。一部の行だけが誤りなら、正しい行は使う
package watchlist

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	// Version は読める形の版。
	Version = "1"
	// MaxBytes はファイルの大きさの上限。MaxRows は watch と except を合わせた行の上限。
	MaxBytes = 1 << 20
	MaxRows  = 1000
	// MaxWatch は見張りの行の長さの上限 (from から expires まで)。
	MaxWatch = 31 * 24 * time.Hour
	// MaxExcept は例外の行の長さの上限。長く要る物は設定に書く。
	MaxExcept = 14 * 24 * time.Hour
	// OperationWrite は any_of の「全部の書き込み」。ほかの語に当たった書き込みは数えない。
	OperationWrite = "write"

	maxOperations = 64
)

// 誤りの種類。全体の誤り (File.Reason) と、行の誤り (Problem.Reason)。
const (
	ReasonMissing        = "missing"    // ファイルが無い (読む側が付ける)
	ReasonUnreadable     = "unreadable" // 読めない (読む側が付ける)
	ReasonTooLarge       = "too_large"
	ReasonInvalidYAML    = "invalid_yaml"
	ReasonInvalidShape   = "invalid_shape"
	ReasonUnknownVersion = "unknown_version"
	ReasonTooManyRows    = "too_many_rows"

	ReasonInvalidRow       = "invalid_row"
	ReasonMissingField     = "missing_field"
	ReasonUnknownField     = "unknown_field"
	ReasonInvalidID        = "invalid_id"
	ReasonDuplicateID      = "duplicate_id"
	ReasonInvalidTarget    = "invalid_target"
	ReasonUnknownType      = "unknown_type"
	ReasonInvalidType      = "invalid_type"
	ReasonUnknownOperation = "unknown_operation"
	ReasonInvalidTime      = "invalid_time"
	ReasonInvalidPeriod    = "invalid_period"
	ReasonInvalidRef       = "invalid_ref"
	ReasonInvalidCheck     = "invalid_check"   // 例外を受けない検査
	ReasonUnknownUse       = "unknown_use"     // その検査が数えない名前
	ReasonTargetMismatch   = "target_mismatch" // その検査では当たりようの無い対象の種類
	ReasonCheckNotRun      = "check_not_run"   // 検査がどのプロファイルにも無い (engine が付ける)
	ReasonNoMaterial       = "no_material"     // 書いた操作のどれにも、材料を出すソースが設定に無い (engine が付ける)
)

// Reasons は誤りの種類の全部。
var Reasons = []string{ReasonMissing, ReasonUnreadable, ReasonTooLarge, ReasonInvalidYAML, ReasonInvalidShape, ReasonUnknownVersion, ReasonTooManyRows,
	ReasonInvalidRow, ReasonMissingField, ReasonUnknownField, ReasonInvalidID, ReasonDuplicateID, ReasonInvalidTarget, ReasonUnknownType, ReasonInvalidType,
	ReasonUnknownOperation, ReasonInvalidTime, ReasonInvalidPeriod, ReasonInvalidRef, ReasonNoMaterial,
	ReasonInvalidCheck, ReasonUnknownUse, ReasonTargetMismatch, ReasonCheckNotRun}

// ExceptChecks は例外を受ける検査 (操作ごとに数える物だけ。ADR 0166 の 4 節)。
var ExceptChecks = []string{"write_repeat", "long_activity", "login_followup", "payment_probe"}

// Severities は型の severity に書ける値。
var Severities = []string{"critical", "high", "medium", "low"}

var (
	idPattern   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	refPattern  = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	wordPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	// userPattern は <種類>:<ID> (config の userWatchUser と同じ)。日の値の key の区切り (|) を含まない。
	userPattern = regexp.MustCompile(`^[a-z_]{1,32}:[A-Za-z0-9_-]{1,64}$`)
)

// Vocabulary は any_of に書ける語 (write のほか)。設定から作る (config.Config.WatchVocabulary)。
type Vocabulary struct {
	Operations []string // after_reset の種類
	Marks      []string // login_followup の印
	Endpoints  []string // 名前付きの口と束
	// Open なら、知らない語を誤りにせず File.Unchecked に返す (設定なしで形だけを確かめる時)。
	Open bool
	// Use は、例外の検査 check と名前 use が、対象の種類 (送り元か) に当たりうるか。誤りの種類を返す (空なら良い)。nil か Open なら確かめない。
	Use func(check, use string, ip bool) string
}

func (v Vocabulary) has(w string) bool {
	return w == OperationWrite || slices.Contains(v.Operations, w) || slices.Contains(v.Marks, w) || slices.Contains(v.Endpoints, w)
}

// Row は見張りの 1 行 (型を開いた形)。
type Row struct {
	ID string `json:"id"`
	// Target は user:<ID> などの <種類>:<ID> か、ip:<正規の形の IP>。
	Target     string    `json:"target"`
	Type       string    `json:"type"`
	Operations []string  `json:"operations"` // 書いた順
	Severity   string    `json:"severity"`
	From       time.Time `json:"from"`
	Expires    time.Time `json:"expires"` // この時刻は含まない
	Ref        string    `json:"ref,omitempty"`
	// Line はファイルの行の番号 (ストアには残さない)。
	Line int `json:"-"`
}

// User は対象の利用者 (<種類>:<ID>)。対象が IP なら空。
func (r Row) User() string {
	if strings.HasPrefix(r.Target, "ip:") {
		return ""
	}
	return r.Target
}

// IP は対象の送り元。対象が利用者なら無効な値。
func (r Row) IP() netip.Addr {
	s, ok := strings.CutPrefix(r.Target, "ip:")
	if !ok {
		return netip.Addr{}
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}
	}
	return ip
}

// MaterialKey は、この行のために作る日の値の名札。対象か操作が変われば変わり、期間・重大度・ref では変わらない。
func (r Row) MaterialKey() string {
	ops := slices.Clone(r.Operations)
	slices.Sort(ops)
	h := sha256.Sum256([]byte(r.ID + "|" + r.Target + "|" + strings.Join(ops, ",")))
	return hex.EncodeToString(h[:8])
}

// Encode はストアに残す形 (JSON)。
func (r Row) Encode() string {
	b, err := json.Marshal(r)
	if err != nil {
		return ""
	}
	return string(b)
}

// RestoreRow は Encode の形を読む。規則を満たさない行は false。
func RestoreRow(s string) (Row, bool) {
	var r Row
	if err := json.Unmarshal([]byte(s), &r); err != nil {
		return Row{}, false
	}
	target, ok := canonicalTarget(r.Target)
	if !ok || target != r.Target || !idPattern.MatchString(r.ID) || r.Ref != "" && !refPattern.MatchString(r.Ref) || !validPeriod(r.From, r.Expires) ||
		len(r.Operations) == 0 || len(r.Operations) > maxOperations || !slices.Contains(Severities, r.Severity) {
		return Row{}, false
	}
	for _, o := range r.Operations {
		if !wordPattern.MatchString(o) {
			return Row{}, false
		}
	}
	return r, true
}

// Except は例外の 1 行: 対象 Target の、検査 Check が数える操作 Use だけを、期間の中で数えない。
// 決定 (ADR 0166 の 4 節): ストアに残す形を持たない。ファイルを読めない回に、効かせる例外が手元に無いようにする。
type Except struct {
	ID, Target, Check, Use string
	From, Expires          time.Time
	Ref                    string
	Line                   int
}

// Problem は誤りの 1 行 (行の番号と種類だけ。中身は持たない)。
type Problem struct {
	Line   int
	Reason string
}

// File は読んだ結果。Reason が空でなければ全体の誤りで、Rows は空。
type File struct {
	Reason   string
	Rows     []Row
	Excepts  []Except
	Problems []Problem // 行の順
	// BadWatch は、誤りの見張りの行に書いてあった対象 (読めた物だけ)。同じ対象の例外を効かせないために使う。どこにも出さない。
	BadWatch  []string
	Unchecked []string // Vocabulary.Open の時の、確かめていない語
}

// Parse はファイルの中身を読む。
func Parse(b []byte, v Vocabulary) File {
	if len(b) > MaxBytes {
		return File{Reason: ReasonTooLarge}
	}
	root, reason := document(b)
	if reason != "" {
		return File{Reason: reason}
	}
	top, ok := fields(root)
	if !ok {
		return File{Reason: ReasonInvalidShape}
	}
	for k := range top {
		if !slices.Contains([]string{"version", "types", "watch", "except"}, k) {
			return File{Reason: ReasonInvalidShape}
		}
	}
	if s, ok := scalar(top["version"]); !ok || s != Version {
		return File{Reason: ReasonUnknownVersion}
	}
	watch, ok1 := list(top["watch"])
	except, ok2 := list(top["except"])
	types, ok3 := optionalFields(top["types"])
	if !ok1 || !ok2 || !ok3 {
		return File{Reason: ReasonInvalidShape}
	}
	if len(watch)+len(except) > MaxRows {
		return File{Reason: ReasonTooManyRows}
	}
	var out File
	bad := func(line int, reason string) { out.Problems = append(out.Problems, Problem{line, reason}) }
	known := map[string]*typeDef{}
	for name, n := range types {
		d, reason := parseType(name, n, v)
		if reason != "" {
			bad(n.Line, reason)
		}
		known[name] = d
		if d != nil {
			for _, o := range d.ops {
				if !v.has(o) && !slices.Contains(out.Unchecked, o) {
					out.Unchecked = append(out.Unchecked, o)
				}
			}
		}
	}
	slices.Sort(out.Unchecked)
	seen := map[string]bool{}
	for _, n := range watch {
		r, reason := parseWatch(n, known)
		if reason == "" && seen[r.ID] {
			reason = ReasonDuplicateID
		}
		if reason != "" {
			bad(n.Line, reason)
			out.BadWatch = append(out.BadWatch, targetsIn(n)...)
			continue
		}
		seen[r.ID] = true
		out.Rows = append(out.Rows, r)
	}
	for _, n := range except {
		x, reason := parseExcept(n, v)
		if reason == "" && seen[x.ID] {
			reason = ReasonDuplicateID
		}
		if reason != "" {
			bad(n.Line, reason)
			continue
		}
		seen[x.ID] = true
		out.Excepts = append(out.Excepts, x)
	}
	slices.SortStableFunc(out.Problems, func(a, b Problem) int {
		if a.Line != b.Line {
			return a.Line - b.Line
		}
		return strings.Compare(a.Reason, b.Reason)
	})
	return out
}

func document(b []byte) (*yaml.Node, string) {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	var n, more yaml.Node
	if err := dec.Decode(&n); err != nil || len(n.Content) != 1 {
		return nil, ReasonInvalidYAML
	}
	if err := dec.Decode(&more); err == nil {
		return nil, ReasonInvalidShape
	} else if !errors.Is(err, io.EOF) {
		return nil, ReasonInvalidYAML
	}
	return n.Content[0], ""
}

// fields は表の項目。別名 (*a) と取り込み (<<) は受けない。同じ項目が 2 回あれば false。
func fields(n *yaml.Node) (map[string]*yaml.Node, bool) {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil, false
	}
	out := map[string]*yaml.Node{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i]
		if k.Kind != yaml.ScalarNode || k.Tag == "!!merge" || out[k.Value] != nil {
			return nil, false
		}
		out[k.Value] = n.Content[i+1]
	}
	return out, true
}

func empty(n *yaml.Node) bool { return n == nil || n.Kind == yaml.ScalarNode && n.Tag == "!!null" }

func optionalFields(n *yaml.Node) (map[string]*yaml.Node, bool) {
	if empty(n) {
		return nil, true
	}
	return fields(n)
}

func list(n *yaml.Node) ([]*yaml.Node, bool) {
	if empty(n) {
		return nil, true
	}
	if n.Kind != yaml.SequenceNode {
		return nil, false
	}
	return n.Content, true
}

func scalar(n *yaml.Node) (string, bool) {
	if empty(n) || n.Kind != yaml.ScalarNode {
		return "", false
	}
	return n.Value, true
}

type typeDef struct {
	ops      []string
	severity string
}

func parseType(name string, n *yaml.Node, v Vocabulary) (*typeDef, string) {
	m, ok := fields(n)
	if !ok || !idPattern.MatchString(name) {
		return nil, ReasonInvalidType
	}
	for k := range m {
		if k != "any_of" && k != "severity" {
			return nil, ReasonInvalidType
		}
	}
	sev, _ := scalar(m["severity"])
	ops, ok := list(m["any_of"])
	if !ok || len(ops) == 0 || len(ops) > maxOperations || !slices.Contains(Severities, sev) {
		return nil, ReasonInvalidType
	}
	d := &typeDef{severity: sev}
	for _, o := range ops {
		w, ok := scalar(o)
		if !ok || !wordPattern.MatchString(w) || slices.Contains(d.ops, w) {
			return nil, ReasonInvalidType
		}
		if !v.Open && !v.has(w) {
			return nil, ReasonUnknownOperation
		}
		d.ops = append(d.ops, w)
	}
	return d, ""
}

// targetsIn は、誤りの行に書いてある対象のうち、形の正しい物 (同じ項目が 2 回在れば両方)。
func targetsIn(n *yaml.Node) []string {
	var out []string
	if n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Kind != yaml.ScalarNode || n.Content[i].Value != "target" {
			continue
		}
		if s, ok := scalar(n.Content[i+1]); ok {
			if t, ok := canonicalTarget(s); ok {
				out = append(out, t)
			}
		}
	}
	return out
}

// rowValues は行の項目。required のほかに書けるのは ref だけ。
func rowValues(n *yaml.Node, required ...string) (map[string]string, string) {
	m, ok := fields(n)
	if !ok {
		return nil, ReasonInvalidRow
	}
	v := map[string]string{}
	for k, x := range m {
		if k != "ref" && !slices.Contains(required, k) {
			return nil, ReasonUnknownField
		}
		if empty(x) {
			continue
		}
		s, ok := scalar(x)
		if !ok {
			return nil, ReasonInvalidRow
		}
		v[k] = s
	}
	for _, k := range required {
		if v[k] == "" {
			return nil, ReasonMissingField
		}
	}
	return v, ""
}

func rowPeriod(v map[string]string, limit time.Duration) (from, to time.Time, reason string) {
	from, err1 := time.Parse(time.RFC3339, v["from"])
	to, err2 := time.Parse(time.RFC3339, v["expires"])
	if err1 != nil || err2 != nil {
		return from, to, ReasonInvalidTime
	}
	from, to = from.UTC(), to.UTC()
	if !validPeriod(from, to) || to.Sub(from) > limit {
		return from, to, ReasonInvalidPeriod
	}
	if v["ref"] != "" && !refPattern.MatchString(v["ref"]) {
		return from, to, ReasonInvalidRef
	}
	return from, to, ""
}

func parseWatch(n *yaml.Node, types map[string]*typeDef) (Row, string) {
	v, reason := rowValues(n, "id", "target", "type", "from", "expires")
	if reason != "" {
		return Row{}, reason
	}
	if !idPattern.MatchString(v["id"]) {
		return Row{}, ReasonInvalidID
	}
	target, ok := canonicalTarget(v["target"])
	if !ok {
		return Row{}, ReasonInvalidTarget
	}
	d, ok := types[v["type"]]
	switch {
	case !ok:
		return Row{}, ReasonUnknownType
	case d == nil:
		return Row{}, ReasonInvalidType
	}
	from, to, reason := rowPeriod(v, MaxWatch)
	if reason != "" {
		return Row{}, reason
	}
	return Row{ID: v["id"], Target: target, Type: v["type"], Operations: slices.Clone(d.ops), Severity: d.severity, From: from, Expires: to, Ref: v["ref"], Line: n.Line}, ""
}

func parseExcept(n *yaml.Node, voc Vocabulary) (Except, string) {
	v, reason := rowValues(n, "id", "target", "check", "use", "from", "expires")
	if reason != "" {
		return Except{}, reason
	}
	if !idPattern.MatchString(v["id"]) {
		return Except{}, ReasonInvalidID
	}
	target, ok := canonicalTarget(v["target"])
	if !ok {
		return Except{}, ReasonInvalidTarget
	}
	if !slices.Contains(ExceptChecks, v["check"]) {
		return Except{}, ReasonInvalidCheck
	}
	if !wordPattern.MatchString(v["use"]) {
		return Except{}, ReasonUnknownUse
	}
	if voc.Use != nil && !voc.Open {
		if reason := voc.Use(v["check"], v["use"], strings.HasPrefix(target, "ip:")); reason != "" {
			return Except{}, reason
		}
	}
	// まとめた単位 (/64) で数えるので、IPv6 の 1 つのアドレスには当たらない
	if ip, ok := strings.CutPrefix(target, "ip:"); ok && (strings.Contains(ip, ":") || v["check"] == "login_followup") {
		return Except{}, ReasonTargetMismatch
	}
	from, to, reason := rowPeriod(v, MaxExcept)
	if reason != "" {
		return Except{}, reason
	}
	return Except{ID: v["id"], Target: target, Check: v["check"], Use: v["use"], From: from, Expires: to, Ref: v["ref"], Line: n.Line}, ""
}

// validPeriod は期間の規則。年は 4 桁に限る (JSON と日の値に書ける範囲)。
func validPeriod(from, to time.Time) bool {
	return from.Year() >= 1970 && to.Year() <= 9998 && to.After(from) && to.Sub(from) <= MaxWatch
}

func canonicalTarget(s string) (string, bool) {
	if a, ok := strings.CutPrefix(s, "ip:"); ok {
		ip, err := netip.ParseAddr(a)
		if err != nil || ip.Zone() != "" {
			return "", false
		}
		return "ip:" + ip.Unmap().String(), true
	}
	return s, userPattern.MatchString(s)
}

// Change は変わった行 (変わった項目の名前だけ。値は持たない)。
type Change struct {
	ID     string
	Fields []string
}

// Diff は 2 つのファイルの行の違い。id だけを持つ。
type Diff struct {
	Added []string
	// Removed は期限を過ぎた行の消え、RemovedActive は期限の前の行の消え。
	Removed, RemovedActive []string
	Changed                []Change
	// 例外の行の違い。足すと知らせが減るので、見張りと分けて出す。
	ExceptsAdded, ExceptsRemoved []string
	ExceptsChanged               []Change
}

// Compare は、今のファイル old と新しいファイル next の、正しい行の違い。
func Compare(old, next File, now time.Time) Diff {
	var d Diff
	byID := map[string]Row{}
	for _, r := range next.Rows {
		byID[r.ID] = r
	}
	was := map[string]bool{}
	for _, o := range old.Rows {
		was[o.ID] = true
		n, ok := byID[o.ID]
		if !ok {
			if o.Expires.After(now) {
				d.RemovedActive = append(d.RemovedActive, o.ID)
			} else {
				d.Removed = append(d.Removed, o.ID)
			}
			continue
		}
		f := changed([]fieldDiff{{"target", o.Target != n.Target}, {"type", o.Type != n.Type}, {"operations", !slices.Equal(o.Operations, n.Operations)}, {"severity", o.Severity != n.Severity},
			{"from", !o.From.Equal(n.From)}, {"expires", !o.Expires.Equal(n.Expires)}, {"ref", o.Ref != n.Ref}})
		if len(f) > 0 {
			d.Changed = append(d.Changed, Change{o.ID, f})
		}
	}
	for _, r := range next.Rows {
		if !was[r.ID] {
			d.Added = append(d.Added, r.ID)
		}
	}
	compareExcepts(&d, old.Excepts, next.Excepts)
	return d
}

func compareExcepts(d *Diff, old, next []Except) {
	at := func(l []Except, id string) int { return slices.IndexFunc(l, func(x Except) bool { return x.ID == id }) }
	for _, o := range old {
		i := at(next, o.ID)
		if i < 0 {
			d.ExceptsRemoved = append(d.ExceptsRemoved, o.ID)
			continue
		}
		n := next[i]
		if f := changed([]fieldDiff{{"target", o.Target != n.Target}, {"check", o.Check != n.Check}, {"use", o.Use != n.Use},
			{"from", !o.From.Equal(n.From)}, {"expires", !o.Expires.Equal(n.Expires)}, {"ref", o.Ref != n.Ref}}); len(f) > 0 {
			d.ExceptsChanged = append(d.ExceptsChanged, Change{o.ID, f})
		}
	}
	for _, n := range next {
		if at(old, n.ID) < 0 {
			d.ExceptsAdded = append(d.ExceptsAdded, n.ID)
		}
	}
}

type fieldDiff struct {
	name string
	diff bool
}

func changed(l []fieldDiff) []string {
	var out []string
	for _, x := range l {
		if x.diff {
			out = append(out, x.name)
		}
	}
	return out
}
