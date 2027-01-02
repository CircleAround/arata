package watchlist

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// 値はすべて架空。目印 (secretTarget・secretRef) は、誤りの文に写っていないことを確かめるための値。

const (
	markTarget = "user:9137"
	markRef    = "case-7719"
)

var vocab = Vocabulary{Operations: []string{"email_change", "payout_change"}, Marks: []string{"new_source", "foreign"}, Endpoints: []string{"bulk_cancel"}}

const head = `version: 1
types:
  after_leak: {any_of: [email_change, new_source], severity: high}
  any_write: {any_of: [write], severity: medium}
`

func rowLine(id, target, typ, from, expires, rest string) string {
	return fmt.Sprintf("  - {id: %s, target: %q, type: %s, from: %s, expires: %s%s}\n", id, target, typ, from, expires, rest)
}

const (
	okFrom = "2026-10-20T00:00:00Z"
	okTo   = "2026-10-23T00:00:00Z"
)

func problems(ps []Problem) string {
	var out []string
	for _, p := range ps {
		out = append(out, fmt.Sprintf("%d:%s", p.Line, p.Reason))
	}
	return strings.Join(out, ",")
}

func TestParse(t *testing.T) {
	f := Parse([]byte(head+"watch:\n"+
		rowLine("w-001", "user:1001", "after_leak", okFrom, okTo, ", ref: case-12")+
		rowLine("w-002", "ip:2001:DB8:0::7", "any_write", "2026-10-20T09:00:00+09:00", okTo, "")), vocab)
	if f.Reason != "" || len(f.Problems) != 0 || len(f.Rows) != 2 {
		t.Fatalf("%+v", f)
	}
	a, b := f.Rows[0], f.Rows[1]
	if a.ID != "w-001" || a.User() != "user:1001" || a.IP().IsValid() || a.Ref != "case-12" || a.Severity != "high" || strings.Join(a.Operations, ",") != "email_change,new_source" {
		t.Fatalf("%+v", a)
	}
	if b.User() != "" || b.IP().String() != "2001:db8::7" || b.Target != "ip:2001:db8::7" || !b.From.Equal(time.Date(2026, 10, 20, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("%+v", b)
	}
}

// 空の一覧は正しい状態。
func TestParseEmptyListIsValid(t *testing.T) {
	for _, s := range []string{"version: 1\nwatch: []\n", "version: 1\n", "version: 1\nwatch:\n", "version: 1\nwatch: []\nexcept: []\n"} {
		if f := Parse([]byte(s), vocab); f.Reason != "" || len(f.Problems) != 0 || len(f.Rows) != 0 {
			t.Errorf("%q: %+v", s, f)
		}
	}
}

// 全体が壊れたファイルは、行を 1 つも使わない。
func TestParseBrokenFile(t *testing.T) {
	good := rowLine("w-001", markTarget, "any_write", okFrom, okTo, ", ref: "+markRef)
	many := strings.Builder{}
	many.WriteString(head + "watch:\n")
	for i := 0; i <= MaxRows; i++ {
		many.WriteString(rowLine(fmt.Sprintf("w-%d", i), "user:1", "any_write", okFrom, okTo, ""))
	}
	for name, c := range map[string]struct{ text, want string }{
		"YAML でない":     {head + "watch:\n" + good + "  - {id: [" + markTarget, ReasonInvalidYAML},
		"空のファイル":       {"", ReasonInvalidYAML},
		"表でない":         {"- " + markTarget + "\n", ReasonInvalidShape},
		"知らない項目":       {head + "watches:\n" + good, ReasonInvalidShape},
		"watch が一覧でない": {head + "watch: {a: " + markTarget + "}\n", ReasonInvalidShape},
		"同じ項目が 2 回":    {head + "watch: []\nwatch:\n" + good, ReasonInvalidShape},
		"版が無い":         {"watch:\n" + good, ReasonUnknownVersion},
		"知らない版":        {strings.Replace(head, "version: 1", "version: 2", 1) + "watch:\n" + good, ReasonUnknownVersion},
		"文書が 2 つ":      {head + "watch:\n" + good + "---\nversion: 1\n", ReasonInvalidShape},
		"大きすぎる":        {head + "watch:\n" + good + "#" + strings.Repeat("x", MaxBytes), ReasonTooLarge},
		"行が多すぎる":       {many.String(), ReasonTooManyRows},
	} {
		f := Parse([]byte(c.text), vocab)
		if f.Reason != c.want || len(f.Rows) != 0 {
			t.Errorf("%s: %q (行 %d)、期待 %q", name, f.Reason, len(f.Rows), c.want)
		}
	}
}

// 一部の行だけが誤りなら、正しい行は使い、誤りは行の番号と種類だけを出す。
func TestParseBadRows(t *testing.T) {
	good := rowLine("w-001", "user:1001", "any_write", okFrom, okTo, "")
	for name, c := range map[string]struct{ line, want string }{
		"id が無い":        {"  - {target: 'user:1', type: any_write, from: " + okFrom + ", expires: " + okTo + "}\n", "7:" + ReasonMissingField},
		"期限が無い":         {"  - {id: w-2, target: 'user:1', type: any_write, from: " + okFrom + "}\n", "7:" + ReasonMissingField},
		"始まりが無い":        {"  - {id: w-2, target: 'user:1', type: any_write, expires: " + okTo + "}\n", "7:" + ReasonMissingField},
		"同じ id":         {rowLine("w-001", "user:2", "any_write", okFrom, okTo, ""), "7:" + ReasonDuplicateID},
		"id の形":         {rowLine("'w 2'", "user:2", "any_write", okFrom, okTo, ""), "7:" + ReasonInvalidID},
		"対象の種類":         {rowLine("w-2", "9137", "any_write", okFrom, okTo, ""), "7:" + ReasonInvalidTarget},
		"glob":          {rowLine("w-2", "user:*", "any_write", okFrom, okTo, ""), "7:" + ReasonInvalidTarget},
		"IP の範囲":        {rowLine("w-2", "ip:203.0.113.0/24", "any_write", okFrom, okTo, ""), "7:" + ReasonInvalidTarget},
		"ゾーンつき":         {rowLine("w-2", "ip:fe80::1%eth0", "any_write", okFrom, okTo, ""), "7:" + ReasonInvalidTarget},
		"知らない型":         {rowLine("w-2", "user:2", "nothing", okFrom, okTo, ""), "7:" + ReasonUnknownType},
		"時刻の形":          {rowLine("w-2", "user:2", "any_write", "2026-10-20", okTo, ""), "7:" + ReasonInvalidTime},
		"期限が先":          {rowLine("w-2", "user:2", "any_write", okTo, okFrom, ""), "7:" + ReasonInvalidPeriod},
		"長すぎる":          {rowLine("w-2", "user:2", "any_write", okFrom, "2026-11-20T00:00:01Z", ""), "7:" + ReasonInvalidPeriod},
		"ref の形":        {rowLine("w-2", "user:2", "any_write", okFrom, okTo, ", ref: 'a b'"), "7:" + ReasonInvalidRef},
		"理由の自由文の欄":      {rowLine("w-2", "user:2", "any_write", okFrom, okTo, ", reason: x"), "7:" + ReasonUnknownField},
		"行が表でない":        {"  - " + markRef + "\n", "7:" + ReasonInvalidRow},
		"値が一覧":          {"  - {id: w-2, target: [a], type: any_write, from: " + okFrom + ", expires: " + okTo + "}\n", "7:" + ReasonInvalidRow},
		"同じ項目が 2 回":     {"  - {id: w-2, id: w-3, target: 'user:1', type: any_write, from: " + okFrom + ", expires: " + okTo + "}\n", "7:" + ReasonInvalidRow},
		"ちょうど 31 日は正しい": {rowLine("w-2", "user:2", "any_write", okFrom, "2026-11-20T00:00:00Z", ""), ""},
		"31 日 (時差つき) も": {rowLine("w-2", "user:2", "any_write", okFrom, "2026-11-20T09:00:00+09:00", ""), ""},
	} {
		f := Parse([]byte(head+"watch:\n"+good+c.line), vocab)
		want := 1
		if c.want == "" {
			want = 2
		}
		if got := problems(f.Problems); got != c.want || f.Reason != "" || len(f.Rows) != want || f.Rows[0].ID != "w-001" {
			t.Errorf("%s: 誤り %q、期待 %q (全体 %q、行 %d)", name, got, c.want, f.Reason, len(f.Rows))
		}
	}
}

// 型の誤りは型の行に出し、その型を使う行も使わない。
func TestParseBadTypes(t *testing.T) {
	for name, c := range map[string]struct{ def, want string }{
		"知らない操作":    {"{any_of: [email_change, login], severity: high}", "3:" + ReasonUnknownOperation + ",5:" + ReasonInvalidType},
		"操作が空":      {"{any_of: [], severity: high}", "3:" + ReasonInvalidType + ",5:" + ReasonInvalidType},
		"重大度が無い":    {"{any_of: [write]}", "3:" + ReasonInvalidType + ",5:" + ReasonInvalidType},
		"知らない重大度":   {"{any_of: [write], severity: info}", "3:" + ReasonInvalidType + ",5:" + ReasonInvalidType},
		"同じ操作が 2 回": {"{any_of: [write, write], severity: high}", "3:" + ReasonInvalidType + ",5:" + ReasonInvalidType},
		"知らない項目":    {"{any_of: [write], severity: high, note: x}", "3:" + ReasonInvalidType + ",5:" + ReasonInvalidType},
	} {
		f := Parse([]byte("version: 1\ntypes:\n  bad: "+c.def+"\nwatch:\n"+rowLine("w-1", "user:1", "bad", okFrom, okTo, "")), vocab)
		if got := problems(f.Problems); got != c.want || len(f.Rows) != 0 || f.Reason != "" {
			t.Errorf("%s: %q、期待 %q", name, got, c.want)
		}
	}
}

func exceptLine(id, target, check, use, from, expires string) string {
	return fmt.Sprintf("  - {id: %s, target: %q, check: %s, use: %s, from: %s, expires: %s}\n", id, target, check, use, from, expires)
}

func useVocab() Vocabulary {
	v := vocab
	v.Use = func(check, use string, ip bool) string {
		if use != "bulk_cancel" {
			return ReasonUnknownUse
		}
		return ""
	}
	return v
}

// 例外: 1 つの対象・1 つの検査・1 つの名前・14 日まで。見張りと id を共有する。当たりようの無い組は誤り。
func TestParseExcept(t *testing.T) {
	const w = "write_repeat"
	for name, c := range map[string]struct{ line, want string }{
		"正しい":             {exceptLine("e-1", "user:2", w, "bulk_cancel", okFrom, okTo), ""},
		"送り元":             {exceptLine("e-1", "ip:203.0.113.7", "payment_probe", "bulk_cancel", okFrom, okTo), ""},
		"ちょうど 14 日":       {exceptLine("e-1", "user:2", w, "bulk_cancel", okFrom, "2026-11-03T00:00:00Z"), ""},
		"14 日を超える":        {exceptLine("e-1", "user:2", w, "bulk_cancel", okFrom, "2026-11-03T00:00:01Z"), ReasonInvalidPeriod},
		"見張りと同じ id":       {exceptLine("w-1", "user:2", w, "bulk_cancel", okFrom, okTo), ReasonDuplicateID},
		"受けない検査":          {exceptLine("e-1", "user:2", "user_denied", "bulk_cancel", okFrom, okTo), ReasonInvalidCheck},
		"知らない名前":          {exceptLine("e-1", "user:2", w, "other", okFrom, okTo), ReasonUnknownUse},
		"全部の書き込みは書けない":    {exceptLine("e-1", "user:2", w, "write", okFrom, okTo), ReasonUnknownUse},
		"範囲は書けない":         {exceptLine("e-1", "user:*", w, "bulk_cancel", okFrom, okTo), ReasonInvalidTarget},
		"操作の記録に送り元が無い":    {exceptLine("e-1", "ip:203.0.113.7", "login_followup", "bulk_cancel", okFrom, okTo), ReasonTargetMismatch},
		"IPv6 の 1 つのアドレス": {exceptLine("e-1", "ip:2001:db8::7", w, "bulk_cancel", okFrom, okTo), ReasonTargetMismatch},
		"名前が無い":           {"  - {id: e-1, target: 'user:2', check: write_repeat, from: " + okFrom + ", expires: " + okTo + "}\n", ReasonMissingField},
		"見張りの項目":          {"  - {id: e-1, target: 'user:2', type: any_write, from: " + okFrom + ", expires: " + okTo + "}\n", ReasonUnknownField},
	} {
		f := Parse([]byte(head+"watch:\n"+rowLine("w-1", "user:1", "any_write", okFrom, okTo, "")+"except:\n"+c.line), useVocab())
		want, n := "", 1
		if c.want != "" {
			want, n = "8:"+c.want, 0
		}
		if problems(f.Problems) != want || len(f.Excepts) != n || len(f.Rows) != 1 || len(f.BadWatch) != 0 {
			t.Errorf("%s: %+v", name, f)
		}
	}
}

// 誤りの見張りの行は、対象が読めれば覚える (同じ対象の例外を止めるため)。型の誤りで使えない行も同じ。
func TestParseBadWatchTargets(t *testing.T) {
	f := Parse([]byte("version: 1\ntypes:\n  bad: {any_of: [nothing], severity: high}\nwatch:\n"+rowLine("w-1", "user:1", "bad", okFrom, okTo, "")+
		rowLine("w-2", "user:2", "none", okFrom, okTo, "")+rowLine("w-3", "user:*", "bad", okFrom, okTo, "")+"  - {id: w-4, id: w-5, target: 'ip:203.0.113.7'}\n  - word\n"), vocab)
	if strings.Join(f.BadWatch, ",") != "user:1,user:2,ip:203.0.113.7" || len(f.Rows) != 0 {
		t.Fatalf("%+v", f)
	}
}

// 設定を知らない検査 (watchlist check を -c なしで使う時) は、語を確かめない代わりに、知らない語を返す。
func TestParseWithoutVocabulary(t *testing.T) {
	f := Parse([]byte("version: 1\ntypes:\n  a: {any_of: [email_change, something_else], severity: high}\nwatch:\n"+rowLine("w-1", "user:1", "a", okFrom, okTo, "")), Vocabulary{Open: true, Operations: []string{"email_change"}})
	if len(f.Problems) != 0 || len(f.Rows) != 1 || strings.Join(f.Unchecked, ",") != "something_else" {
		t.Fatalf("%+v", f)
	}
}

func TestMaterialKey(t *testing.T) {
	a := Row{ID: "w-1", Target: "user:1", Operations: []string{"write", "foreign"}}
	same := a
	same.Operations, same.Severity, same.Ref = []string{"foreign", "write"}, "high", "case-1"
	other := a
	other.Target = "user:2"
	words := a
	words.Operations = []string{"write"}
	if a.MaterialKey() != same.MaterialKey() {
		t.Error("重大度・ref・書いた順では変わらない")
	}
	if a.MaterialKey() == other.MaterialKey() || a.MaterialKey() == words.MaterialKey() {
		t.Error("対象か操作が変われば、材料を作り直す")
	}
}

func TestCompare(t *testing.T) {
	now := time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC)
	old := Parse([]byte(head+"watch:\n"+rowLine("gone", "user:1", "any_write", okFrom, okTo, "")+rowLine("done", "user:2", "any_write", okFrom, "2026-10-20T12:00:00Z", "")+
		rowLine("kept", "user:3", "any_write", okFrom, okTo, "")+rowLine("moved", markTarget, "any_write", okFrom, okTo, ", ref: "+markRef)), vocab)
	next := Parse([]byte(strings.Replace(head, "severity: high", "severity: medium", 1)+"watch:\n"+rowLine("kept", "user:3", "any_write", okFrom, okTo, "")+
		rowLine("moved", "user:9138", "after_leak", okFrom, "2026-10-24T00:00:00Z", ", ref: case-7720")+rowLine("new", "user:5", "any_write", okFrom, okTo, "")), vocab)
	d := Compare(old, next, now)
	got := fmt.Sprintf("%v|%v|%v|%v", d.Added, d.Removed, d.RemovedActive, d.Changed)
	if got != "[new]|[done]|[gone]|[{moved [target type operations expires ref]}]" {
		t.Errorf("%s", got)
	}
	old.Excepts = Parse([]byte("version: 1\nexcept:\n"+exceptLine("gone", "user:1", "write_repeat", "a", okFrom, okTo)+exceptLine("moved", "user:1", "write_repeat", "a", okFrom, okTo)), vocab).Excepts
	next.Excepts = Parse([]byte("version: 1\nexcept:\n"+exceptLine("moved", markTarget, "long_activity", "b", okFrom, "2026-10-24T00:00:00Z")+exceptLine("new", "user:1", "write_repeat", "a", okFrom, okTo)), vocab).Excepts
	d = Compare(old, next, now)
	if x := fmt.Sprintf("%v|%v|%v", d.ExceptsAdded, d.ExceptsRemoved, d.ExceptsChanged); x != "[new]|[gone]|[{moved [target check use expires]}]" {
		t.Errorf("例外: %s", x)
	}
	if strings.Contains(got, "913") || strings.Contains(got, "77") {
		t.Errorf("対象か ref の値が出た: %s", got)
	}
}

// 守る規則: パニックしない・通った行は必ず規則を満たす・誤りは行の番号と決まった種類だけ・全体が誤りなら行を使わない・同じ中身は同じ答え。
func FuzzParse(f *testing.F) {
	f.Add([]byte(head + "watch:\n" + rowLine("w-001", "user:1001", "after_leak", okFrom, okTo, ", ref: case-12")))
	f.Add([]byte(head + "watch:\n" + rowLine("w-1", "ip:203.0.113.7", "any_write", okFrom, okTo, "")))
	f.Add([]byte("version: 1\nx: &a [*a]\n"))
	f.Add([]byte("version: 1\nwatch: &a\n  - *a\n"))
	f.Add([]byte("version: 1\nwatch:\n  - {<<: {id: a}}\n"))
	f.Add([]byte(head + "watch:\n" + rowLine("w-1", "user:1", "none", okFrom, okTo, "") + "except:\n" + exceptLine("e-1", "user:1", "write_repeat", "bulk_cancel", okFrom, okTo)))
	known := map[string]bool{}
	for _, r := range Reasons {
		known[r] = true
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		got := Parse(b, useVocab())
		if got.Reason != "" && (!known[got.Reason] || len(got.Rows)+len(got.Excepts) != 0) {
			t.Fatalf("全体の誤り %q、行 %d", got.Reason, len(got.Rows))
		}
		for _, p := range got.Problems {
			if !known[p.Reason] || p.Line < 1 {
				t.Fatalf("誤り %+v", p)
			}
		}
		if len(got.Rows)+len(got.Excepts) > MaxRows {
			t.Fatal("行が多すぎる")
		}
		ids := map[string]bool{}
		for _, r := range got.Rows {
			if ids[r.ID] || !idPattern.MatchString(r.ID) || r.Ref != "" && !refPattern.MatchString(r.Ref) {
				t.Fatalf("id・ref: %+v", r)
			}
			ids[r.ID] = true
			if (r.User() == "") == !r.IP().IsValid() || strings.ContainsAny(r.Target, "|*/%\n") {
				t.Fatalf("対象: %+v", r)
			}
			if !r.Expires.After(r.From) || r.Expires.Sub(r.From) > MaxWatch || len(r.Operations) == 0 || r.Severity == "" {
				t.Fatalf("期間・型: %+v", r)
			}
			back, ok := RestoreRow(r.Encode())
			if !ok || back.Encode() != r.Encode() || back.MaterialKey() != r.MaterialKey() {
				t.Fatalf("ストアから戻らない: %+v", r)
			}
		}
		for _, x := range got.Excepts {
			target, ok := canonicalTarget(x.Target)
			if ids[x.ID] || !idPattern.MatchString(x.ID) || !ok || target != x.Target || !x.Expires.After(x.From) || x.Expires.Sub(x.From) > MaxExcept || x.Use != "bulk_cancel" {
				t.Fatalf("例外: %+v", x)
			}
			ids[x.ID] = true
		}
		for _, s := range got.BadWatch {
			if target, ok := canonicalTarget(s); !ok || target != s {
				t.Fatalf("誤りの行の対象: %q", s)
			}
		}
		if again := Parse(b, useVocab()); fmt.Sprint(again) != fmt.Sprint(got) {
			t.Fatal("同じ中身で答えが変わった")
		}
	})
}
