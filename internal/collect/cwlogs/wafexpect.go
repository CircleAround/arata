package cwlogs

import (
	"context"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// waf_rule_expect (ADR 0178) の材料。条件 (may_stop・match) に当たった要求の数の列を、全行を読む waf_lines に足す。
//
//	| parse @message /"name":"(?<xl_<h>><ラベル>|…)"/                      (labels を書いたとき。並びごとに 1 つ)
//	| parse @message /"name":"[Uu]…[Tt]","value":"(?<xu>[^"]{0,512})/     (clients を書いたとき)
//	| parse xu /^(?<xu_<h>>(?:<claim>)|…)/
//	| fields concat(coalesce(httpRequest.country, ""), '"', …, coalesce(method, ""), " ", coalesce(path, "")) as xc0
//	| parse xc0 /^(?<xm_<印>><国>"<JA4>"…"<メソッド> <パス>)/               (条件ごとに 1 つ)
//	| stats …, count(xm_<印>) as xe_<印> by …
//
// 決定 (ADR 0178):
//   - クエリの本数・読む範囲・行の軸は変えない。条件を書かなければ文は 1 バイトも変わらない
//   - 値は結果に出さない (数えるだけ)。区切りは " (WAF のログの国・JA4・ラベルと、" の手前まで取った UA に入らない)。パスは入りうるので最後に置く
//   - 印は、条件の意味 (並びの順に依らない) の要約。条件を変えると別の印になり、前の条件で読んだ時と混ざらない
//   - count() が 0 の組には列が出ない (「0 件」と「列を足していない」を見分けられない) ので、読んだ印の一覧を部品の印の行 (x_marks) に残す。
//     印の無い部品 (条件を書く前・変える前に読んだ時) は値を作らず、判定は「分からない」。読み直さない (読む量を増やさない)
const (
	// MetricWAFExpectRuleHour は、rules の行のルールが止めた (BLOCK・CAPTCHA・CHALLENGE) 要求の数。key = <ルール>|<印>|<action>|<in か out>|<時 00〜23>
	MetricWAFExpectRuleHour = "waf_expect_rule_hour"
	// MetricWAFExpectPassHour は、must_stop の形の要求の数。key = <印>|<pass か stop>|<時>
	MetricWAFExpectPassHour = "waf_expect_pass_hour"
	// MetricWAFExpectHoursRead は、その印の列で読み終えた時の印。key = <印>|<時>。行数の上限で切れた時は書かない (数が下限なので)
	MetricWAFExpectHoursRead = "waf_expect_hours_read"

	WAFExpectIn   = "in"   // may_stop に当たった
	WAFExpectOut  = "out"  // 当たらなかった
	WAFExpectPass = "pass" // ALLOW で通った
	WAFExpectStop = "stop" // 止めた・CAPTCHA や Challenge を出した

	expectMarksRow = "x_marks" // 部品の印の行だけが持つ
	maxConcatArgs  = 10        // 1 つの関数に渡せる引数の数 (Insights の上限)
)

// WAFExpectActions は「止めた」と数える action (CAPTCHA・Challenge は出した数で、後で解いた人も入る)。
var WAFExpectActions = labelRuleActions

// expectMark は条件 1 つと、その印。
type expectMark struct {
	mark string
	m    config.WAFExpectIf
	// labels・clients は、その条件の並びの要約 (クエリの項目の名前に使う)。並びが無ければ空。
	labels, clients string
	claims          []string
}

func sortedCopy(s []string) []string {
	out := slices.Clone(s)
	sort.Strings(out)
	return out
}

// shortDef は要約の頭 12 桁。
func shortDef(parts []string) string { return defOf(parts)[:12] }

// expectPath は口 e の「<メソッド> <パス>」の正規表現 (末尾の問い合わせまで)。メソッドは大小文字を区別し、パスは問わない。
func expectPath(prefix string, e config.Endpoint) string {
	ext := ""
	if e.AnyExtension {
		ext = extensionRegex
	}
	return methodRegex(e) + " (?i:" + regexLiteral(prefix) + uncaptureGroups(strings.Join(globParts(e.Path), "")) + ext + globTrailing(e.Path) + `)(?:[?#]|$)`
}

// newExpectMark は条件 m の印を作る。families は client_mismatch.families。strip_path_prefix はソースごとなので、印ではなく部品の印の行に入れる (stampName)。
func newExpectMark(m config.WAFExpectIf, families []config.ClientFamily) expectMark {
	out := expectMark{m: m}
	for _, f := range families {
		if slices.Contains(m.Clients, f.Name) {
			out.claims = append(out.claims, f.Claim)
		}
	}
	sort.Strings(out.claims)
	if len(m.Labels) > 0 {
		out.labels = shortDef(sortedCopy(m.Labels))
	}
	if len(m.Clients) > 0 {
		out.clients = shortDef(out.claims)
	}
	paths := make([]string, len(m.Entries))
	for i, e := range m.Entries {
		paths[i] = expectPath("", e)
	}
	sort.Strings(paths)
	out.mark = shortDef([]string{joinComma(sortedCopy(m.Methods)), joinComma(sortedCopy(m.Countries)), joinComma(sortedCopy(m.CountriesNot)),
		strings.Join(paths, "\n"), joinComma(sortedCopy(m.JA4)), out.labels, out.clients})
	return out
}

// WAFExpectMark は条件 m の印 (チェックが、日の値の key を引く)。
func WAFExpectMark(m config.WAFExpectIf, families []config.ClientFamily) string {
	return newExpectMark(m, families).mark
}

// stampName は、部品の印の行に残す名前。strip_path_prefix を変えた時も、前の部品を「分からない」にする。
func (x expectMark) stampName(prefix string) string {
	if prefix == "" {
		return x.mark
	}
	return x.mark + ":" + shortDef([]string{prefix})
}

// expectMarks は、このソースで数える条件の印 (名前順。同じ意味の条件は 1 つ)。数えないソースでは空。
func (c *Collector) expectMarks() []expectMark {
	w := c.checks.WAFRuleExpect
	if c.prof.Yields != record.KindWAFAction || !c.src.CollectHourly() || !w.Enabled() {
		return nil
	}
	seen := map[string]bool{}
	var out []expectMark
	add := func(m config.WAFExpectIf) {
		if x := newExpectMark(m, c.checks.ClientMismatch.Families); !seen[x.mark] {
			seen[x.mark] = true
			out = append(out, x)
		}
	}
	for _, r := range w.Rules {
		add(r.MayStop)
	}
	for _, r := range w.MustStop {
		add(r.Match)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].mark < out[j].mark })
	return out
}

// letterClass は skip に無い大文字 1 つの文字の組。
func letterClass(skip string) string {
	out := ""
	for a := byte('A'); a <= 'Z'; a++ {
		if strings.IndexByte(skip, a) >= 0 {
			continue
		}
		b := a
		for b < 'Z' && strings.IndexByte(skip, b+1) < 0 {
			b++
		}
		if out += string(a); b > a {
			out += "-" + string(b)
		}
		a = b
	}
	return "[" + out + "]"
}

// countriesNot は、codes のどれでもない 2 文字の国の正規表現 (先読みは使わない)。国の分からない要求 (空・"-") には当たらない。
func countriesNot(codes []string) string {
	second := map[string]string{}
	first := ""
	for _, c := range sortedCopy(codes) {
		if second[c[:1]] == "" {
			first += c[:1]
		}
		second[c[:1]] += c[1:]
	}
	alts := []string{letterClass(first) + "[A-Z]"}
	for _, f := range strings.Split(first, "") {
		alts = append(alts, f+letterClass(second[f]))
	}
	return "(?:" + strings.Join(alts, "|") + ")"
}

// ja4Alt は JA4 の書き方 (全体・a 部と b 部・b 部だけ) の正規表現。
func ja4Alt(patterns []string) string {
	alts := make([]string, 0, len(patterns))
	for _, p := range sortedCopy(patterns) {
		switch rest, b := strings.CutPrefix(p, "*"); {
		case b:
			alts = append(alts, "[0-9a-z]{10}"+rest+"_[0-9a-f]{12}")
		case strings.Count(p, "_") == 1:
			alts = append(alts, p+"_[0-9a-f]{12}")
		default:
			alts = append(alts, p)
		}
	}
	return "(?:" + strings.Join(alts, "|") + ")"
}

// expectDim は、比べる文字列の 1 区間 (区切り " の間)。
type expectDim struct {
	exprs []string
	re    func(expectMark) string // 条件の無い印では ""
	open  bool                    // 正規表現が区間の終わりまでを見ない (最後の区間だけ)
}

// expectMethods は mp の区間 (最後の区間) の正規表現。
func expectMethods(prefix string, x expectMark) string {
	if len(x.m.Entries) > 0 {
		alts := make([]string, len(x.m.Entries))
		for i, e := range x.m.Entries {
			alts[i] = expectPath(prefix, e)
		}
		return "(?:" + strings.Join(alts, "|") + ")"
	}
	if len(x.m.Methods) > 0 {
		return "(?:" + strings.Join(sortedCopy(x.m.Methods), "|") + ") "
	}
	return ""
}

// expectLines は、印の項目 (xm_<印>) を作るクエリの行。
func expectLines(prefix string, marks []expectMark) []string {
	var out []string
	var dims []expectDim
	add := func(re func(expectMark) string, exprs ...string) {
		if slices.ContainsFunc(marks, func(x expectMark) bool { return re(x) != "" }) {
			dims = append(dims, expectDim{exprs: exprs, re: re})
		}
	}
	add(func(x expectMark) string {
		switch {
		case len(x.m.Countries) > 0:
			return "(?:" + strings.Join(sortedCopy(x.m.Countries), "|") + ")"
		case len(x.m.CountriesNot) > 0:
			return countriesNot(x.m.CountriesNot)
		}
		return ""
	}, `coalesce(httpRequest.country, "")`)
	add(func(x expectMark) string {
		if len(x.m.JA4) == 0 {
			return ""
		}
		return ja4Alt(x.m.JA4)
	}, `coalesce(ja4Fingerprint, "")`)
	// ラベルと UA は、並びごとに 1 つの項目で取る (どれかに当たれば値がある)
	seen := map[string]bool{}
	for _, x := range marks {
		if x.labels == "" || seen[x.labels] {
			continue
		}
		id := x.labels
		seen[id] = true
		out = append(out, `| parse @message /"name":"(?<xl_`+id+`>`+strings.Join(sortedCopy(x.m.Labels), "|")+`)"/`)
		add(func(x expectMark) string {
			if x.labels != id {
				return ""
			}
			return `[^"]+`
		}, "coalesce(xl_"+id+`, "")`)
	}
	seen = map[string]bool{}
	for _, x := range marks {
		if x.clients == "" || seen[x.clients] {
			continue
		}
		if len(seen) == 0 {
			out = append(out, `| parse @message /"name":"[Uu][Ss][Ee][Rr]-[Aa][Gg][Ee][Nn][Tt]","value":"(?<xu>[^"]{0,512})/`)
		}
		id := x.clients
		seen[id] = true
		alts := make([]string, len(x.claims))
		for i, re := range x.claims {
			alts[i] = "(?:" + strings.ReplaceAll(re, "/", `\/`) + ")"
		}
		out = append(out, "| parse xu /^(?<xu_"+id+">"+strings.Join(alts, "|")+")/")
		add(func(x expectMark) string {
			if x.clients != id {
				return ""
			}
			return `[^"]+`
		}, "coalesce(xu_"+id+`, "")`)
	}
	n := len(dims)
	add(func(x expectMark) string { return expectMethods(prefix, x) }, `coalesce(method, "")`, `" "`, `coalesce(path, "")`)
	if len(dims) > n {
		dims[n].open = true
	}

	// 1 つの関数の引数は 10 個まで (Insights の上限) なので、前の分を 1 つ目に置いて継ぎ足す
	var args []string
	for i, d := range dims {
		if i > 0 {
			args = append(args, `'"'`)
		}
		args = append(args, d.exprs...)
	}
	name := "xc0"
	n = min(len(args), maxConcatArgs)
	out = append(out, "| fields concat("+strings.Join(args[:n], ", ")+") as "+name)
	for i := 1; n < len(args); i++ {
		rest := args[n:]
		k := min(len(rest), maxConcatArgs-1)
		next := "xc" + strconv.Itoa(i)
		out = append(out, "| fields concat("+name+", "+strings.Join(rest[:k], ", ")+") as "+next)
		name, n = next, n+k
	}
	for _, x := range marks {
		re, last := "", 0
		for i, d := range dims {
			if d.re(x) != "" {
				last = i
			}
		}
		for i, d := range dims[:last+1] {
			if i > 0 {
				re += `"`
			}
			if s := d.re(x); s != "" {
				re += s
			} else {
				re += `[^"]*`
			}
		}
		switch {
		case last < len(dims)-1:
			re += `"`
		case !dims[last].open:
			re += "$"
		}
		out = append(out, "| parse "+name+" /^(?<xm_"+x.mark+">"+re+")/")
	}
	return out
}

// withWAFExpect は waf_lines (最初の stats が lines_total を数える形) に、条件ごとの数の列と、部品の印を足す。
func withWAFExpect(prefix string, q MergedQuery, marks []expectMark) MergedQuery {
	i := strings.Index(q.Query, "\n| stats ")
	if i < 0 {
		return q
	}
	j := strings.Index(q.Query[i:], " by ")
	if j < 0 {
		return q
	}
	j += i
	names, sums := make([]string, len(marks)), make([]string, len(marks))
	for k, x := range marks {
		names[k], sums[k] = x.stampName(prefix), "count(xm_"+x.mark+") as "+expectColumn(x.mark)
	}
	q.Query = q.Query[:i] + "\n" + strings.Join(expectLines(prefix, marks), "\n") + q.Query[i:j] + ", " + strings.Join(sums, ", ") + q.Query[j:]
	q.Stamp = map[string]string{expectMarksRow: strings.Join(names, ",")}
	return q
}

// expectColumn は印の数の列の名前 (stats の結果)。
func expectColumn(mark string) string { return "xe_" + mark }

// emitWAFExpect は waf_lines の行 rows (解釈率を通った、[from の日の頭, to) の部品の行) から、条件の時の値と、読み終えた時の印を出す。
func (c *Collector) emitWAFExpect(ctx context.Context, name string, rows []map[string]string, from, to time.Time, sink collect.RecordSink) error {
	if len(c.expectMarks()) == 0 || !c.hourly() {
		return nil
	}
	spans, err := c.Parts.PartSpans(ctx, c.src.ID, name, DayStart(from), to)
	if err != nil {
		return err
	}
	return c.emitWAFExpectSpans(ctx, spans, rows, sink)
}

// emitWAFExpectSpans は、部品 spans の印を見て、行 rows から時の値を出す。
func (c *Collector) emitWAFExpectSpans(ctx context.Context, spans []store.PartSpan, rows []map[string]string, sink collect.RecordSink) error {
	marks := c.expectMarks()
	if len(marks) == 0 {
		return nil
	}
	// 印の列を足して読んだ時 (日 → <印>|<時>)
	with, read := map[string]map[string]bool{}, dayCounts{}
	for _, s := range spans {
		if s.Length != time.Hour {
			continue // waf_lines の部品は 1 時間に 1 つ
		}
		at := s.Start.UTC()
		day, h := at.Format(record.DateLayout), at.Format("15")
		cut := partTruncatedMinutes(s.Rows, s.Length) > 0
		for _, r := range s.Rows {
			stamped := strings.Split(r[expectMarksRow], ",")
			for _, x := range marks {
				if !slices.Contains(stamped, x.stampName(c.prof.StripPrefix)) {
					continue
				}
				m := x.mark
				if with[day] == nil {
					with[day] = map[string]bool{}
				}
				with[day][m+"|"+h] = true
				if !cut {
					read.add(day, m+"|"+h, 0)
				}
			}
		}
	}
	w, families := c.checks.WAFRuleExpect, c.checks.ClientMismatch.Families
	ofRule, must := map[string]string{}, map[string]bool{} // ルール → 印、must_stop の印
	for _, e := range w.Rules {
		ofRule[e.Rule] = WAFExpectMark(e.MayStop, families)
	}
	for _, e := range w.MustStop {
		must[WAFExpectMark(e.Match, families)] = true
	}
	rules, pass := dayCounts{}, dayCounts{}
	for _, r := range rows {
		day, ok := parseDay(r["day"])
		if !ok {
			continue
		}
		h, ok := parseHour(r["day"])
		if !ok {
			continue
		}
		total := num(r[MetricLinesTotal])
		for _, x := range marks {
			k := x.mark + "|" + h
			if !with[day][k] {
				continue
			}
			if _, done := read[day][k]; done {
				read.add(day, k, total)
			}
			n := num(r[expectColumn(x.mark)])
			if n <= 0 || !must[x.mark] {
				continue
			}
			if r["action"] == "ALLOW" {
				pass.add(day, x.mark+"|"+WAFExpectPass+"|"+h, n)
			} else if slices.Contains(WAFExpectActions, r["action"]) {
				pass.add(day, x.mark+"|"+WAFExpectStop+"|"+h, n)
			}
		}
		mark, watched := ofRule[r["rule"]]
		if !watched || !slices.Contains(WAFExpectActions, r["action"]) || !with[day][mark+"|"+h] {
			continue
		}
		in := min(num(r[expectColumn(mark)]), total)
		key := r["rule"] + "|" + mark + "|" + r["action"] + "|"
		if in > 0 {
			rules.add(day, key+WAFExpectIn+"|"+h, in)
		}
		if total > in {
			rules.add(day, key+WAFExpectOut+"|"+h, total-in)
		}
	}
	for _, out := range []struct {
		name string
		m    dayCounts
	}{{MetricWAFExpectRuleHour, rules}, {MetricWAFExpectPassHour, pass}, {MetricWAFExpectHoursRead, read}} {
		for _, day := range sortedDays(out.m) {
			for _, k := range sortedNames(out.m[day]) {
				if err := sink.Emit(ctx, c.metric(day, out.name, k, out.m[day][k])); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
