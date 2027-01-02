package cwlogstest

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
)

// Event はログの 1 行 (平坦化したフィールド名 → 値)。N は同じ行の繰り返し数 (0 なら 1)。
type Event struct {
	Time   time.Time
	Fields map[string]string
	N      int
	// Lag は行が届くまでの遅れ (@ingestionTime − @timestamp)。Insights の中の値は、読んだ時にもう届いている行だけが持つ (届いていない行は、テストが Events に入れない)
	Lag time.Duration
}

// Sim はログの行の集まりから、Insights の集計クエリの結果を作るフェイク。クエリを上から順に解釈する。
//
//   - `fields <a> as <b>` (別名)、`fields bin(<N><d|h|m>) as <name>` (行の時刻の区切り)、
//     `fields <式> as <name>, …` (式は文字列・項目・concat・coalesce・ispresent と、分岐が定数の if。expr.go)、
//     `fields coalesce(<g>, if(<f> > 0, "<値>", "")) as <name>` (stats の後の補い。collector が作る形だけ)。
//     `fields if(<条件>, "<値>", <項目>)` は受け付けない: 本物は else に項目を置くと null を返し、取れていた値が消える (実データで確認)
//   - `parse <field> /<re>/` (名前付きキャプチャをフィールドにする。同じ名前を 2 度定義するクエリは、本物と同じく受け付けない。
//     同じ項目に、名前付きキャプチャの名前だけが違う同じ正規表現の parse を 2 度当てるクエリも受け付けない。本物は MalformedQueryException
//     「Query cannot be compiled」で断る (sandbox で確かめた。片方だけ・正規表現の中身が違う 2 本なら通る))
//   - `filter ispresent(<f>)`、`filter <f> in ["<値>", ...]` (完全な文字列の一致。本物と同じ)。それ以外の `filter` はクエリから読まず、テストが Go で渡す (Response に渡す関数)。
//     評価する位置は、最初の stats より後ろに filter があればその位置 (リクエスト単位の filter)、無ければ最初の stats の直前
//   - `stats <集計>, ... [by <軸>, ...]` を何段でも (ADR 0051。2 段目以降は前の段の結果の行を集計する)。
//     集計は count(*) / count(<f>) / sum(<f>) / min(<f>) / max(<f>) / earliest(<f>) / latest(<f>)。
//     earliest / latest は、その項目の無い行を飛ばす。軸は `bin(<N><d|h|m>) as <name>` かフィールド (`<f> as <name>` も)。
//     earliest / latest は最初の stats だけで受け付ける (本物は 2 段目以降で「Unknown symbols found in or after stats: @timestamp」の
//     MalformedQueryException。行の時刻を暗に使うため。2026-11-28 に確かめた。max は 2 段目以降でも通り、値のある行が 1 つでもあれば値あり、無ければ値なしだった。
//     ただし 2 段目以降の max に数でない値 ("GET 404") を渡すと値なしになったので、2 段目以降の min / max は数でない値で止める)
//     count(<f>) が 0 の組と、値のある行が 1 つも無い組の sum は、"0" でなく値なし (結果の行に列が無く、次の段にも渡らない)。sum は数の 0 のある行があれば "0"。
//     前の段の count が 0 だった行だけを次の段で sum・max・count した組も値なしだった (2026-12-10 に確かめた)。列の有無で「読んでいない」と「0 件」を見分けないこと
//   - `max(@ingestionTime - @timestamp)` (最初の stats だけ。行が届くまでの遅れのミリ秒)
//   - `limit`
//
// 問い合わせの範囲 [StartTime, EndTime] (両端を含む) の行だけを数える。group by のフィールドが無い行は null の組にまとめ、結果の行にそのフィールドを出さない。
// 後ろに stats が続く段の min(@timestamp) / max(@timestamp) は、エポックからのミリ秒の数として渡す (時刻の型では渡らない。ADR 0051 の確かめた事実)。
// 数なのは次の段へ渡る間だけで、2 段目以降の min / max でも、結果の行では `2006-01-02 15:04:05.000` の形で返る (2027-01-02 に 2 段と 3 段で確かめた)。
// 時刻に式を足した min (maskedArg) の結果の行の形は確かめていないので、数のまま返す (読む側は parseTime で両方を読む)。
type Sim struct {
	Events []Event
}

// Response は filter を通った行を集計する応答。filter が nil なら全行。
func (s *Sim) Response(filter func(map[string]string) bool) Response {
	return Response{RowsFor: func(in *cwl.StartQueryInput) []map[string]string {
		return s.Rows(aws.ToString(in.QueryString), time.Unix(aws.ToInt64(in.StartTime), 0), time.Unix(aws.ToInt64(in.EndTime), 0), filter)
	}}
}

var (
	parseLine   = regexp.MustCompile(`^parse (\S+) /(.*)/$`)
	captureName = regexp.MustCompile(`\(\?<[A-Za-z_][A-Za-z0-9_]*>`)
	statsLine   = regexp.MustCompile(`^stats (.*?)(?: by (.*))?$`)
	binExpr     = regexp.MustCompile(`^bin\((\d+)([dhm])\) as (\S+)$`)
	aggExpr     = regexp.MustCompile(`^(count_distinct|count|sum|min|max|earliest|latest)\(([^()]*|\(toMillis\(@timestamp\) % 3600000\) < \d+|\w+\+0\*coalesce\(\w+,\w+\))\) as (\S+)$`)
	// maskedArg は、どちらかの項目のある行だけの時刻 (min の中だけ)。本物は、数の形の文字列に 0 を掛けて時刻に足せ、どちらも無い行は min が飛ばし、
	// 全部の行で無ければ列を返さない (2027-01-01 に確かめた。ADR 0160)
	maskedArg = regexp.MustCompile(`^(\w+)\+0\*coalesce\((\w+),(\w+)\)$`)
	// hourPart は、時の頭からの経過がこの数 (ミリ秒) 未満の行だけを数える条件 (sum の中だけ)。本物の WAF のログで、この形の sum が bin(5m) の件数と一致した (ADR 0183)
	hourPart    = regexp.MustCompile(`^\(toMillis\(@timestamp\) % 3600000\) < (\d+)$`)
	ifExpr      = regexp.MustCompile(`^fields if\((.+), "([^"]*)", ([A-Za-z_]\w*)\) as (\S+)$`)
	coalesceIf  = regexp.MustCompile(`^fields coalesce\((\S+), if\((\S+) > 0, "([^"]*)", ""\)\) as (\S+)$`)
	presentExpr = regexp.MustCompile(`^filter ispresent\((\S+)\)$`)
	absentExpr  = regexp.MustCompile(`^filter not ispresent\((\S+)\)$`)
	// sortLine は降順の並べ替え。鍵は 2 つまで (2027-01-02 に本物で 2 つの鍵が通り、値の無い行が後ろに並ぶのを確かめた)
	sortLine = regexp.MustCompile(`^sort (\S+) desc(?:, (\S+) desc)?$`)
	inExpr   = regexp.MustCompile(`^filter (\S+) in \[("[^"\\]*"(?:, ?"[^"\\]*")*)\]$`)
	// presentOrIn は「値がある、または、別の項目が並びのどれか」(クエリ A の、番号の無い書き込みも残す filter。ADR 0154)。
	presentOrIn = regexp.MustCompile(`^filter ispresent\((\S+)\) or (\S+) in \[("[^"\\]*"(?:, ?"[^"\\]*")*)\]$`)
	inItem      = regexp.MustCompile(`^"([^"\\]*)"$`)
	// laterTimeAgg は 2 段目以降の stats で使えない集計 (行の時刻を暗に使う)。
	laterTimeAgg = regexp.MustCompile(`(?:^|[ ,])(?:earliest|latest)\(`)
)

const simTime = "2006-01-02 15:04:05.000"

type agg struct{ fn, arg, name string }

// simRow は処理の途中の 1 行。t は行の時刻 (stats の後は組の最初の時刻)、n は重み (行の繰り返し数。stats の後は 1)。
type simRow struct {
	f map[string]string
	t time.Time
	n float64
	// lag は行が届くまでの遅れ (最初の stats の前だけ)
	lag time.Duration
}

type simOp func(rows []simRow) []simRow

func binDur(n, unit string) time.Duration {
	v, _ := strconv.Atoi(n)
	return time.Duration(v) * map[string]time.Duration{"d": 24 * time.Hour, "h": time.Hour, "m": time.Minute}[unit]
}

func each(fn func(r simRow)) simOp {
	return func(rows []simRow) []simRow {
		for _, r := range rows {
			fn(r)
		}
		return rows
	}
}

func keep(fn func(f map[string]string) bool) simOp {
	return func(rows []simRow) []simRow {
		out := rows[:0:0]
		for _, r := range rows {
			if fn(r.f) {
				out = append(out, r)
			}
		}
		return out
	}
}

// Rows はクエリを [from, to] の行に流した結果。
func (s *Sim) Rows(query string, from, to time.Time, filter func(map[string]string) bool) []map[string]string {
	lines := strings.Split(query, "\n")
	for i := range lines {
		lines[i] = strings.TrimPrefix(strings.TrimSpace(lines[i]), "| ")
	}
	nStats := 0
	for _, l := range lines {
		if strings.HasPrefix(l, "stats ") {
			nStats++
		}
	}
	var ops []simOp
	defined, parsed := map[string]bool{}, map[string]bool{}
	define := func(name string) {
		if defined[name] {
			panic("sim: ephemeral field is already defined: " + name)
		}
		defined[name] = true
	}
	firstStats, userFilter := -1, -1
	limit := -1
	sortBy, sortField, sortThen := "", "", ""
	seenStats := 0
	times := map[string]bool{} // 今の段の列のうち、時刻から作ったもの
	for _, line := range lines {
		switch {
		case coalesceIf.MatchString(line):
			m := coalesceIf.FindStringSubmatch(line)
			define(m[4])
			ops = append(ops, each(func(r simRow) {
				switch {
				case r.f[m[1]] != "":
					r.f[m[4]] = r.f[m[1]]
				case num(r.f[m[2]]) > 0:
					r.f[m[4]] = m[3]
				}
			}))
		case ifExpr.MatchString(line):
			// 本物の癖 (実データで確認): stats の後の if() は、else に項目を置くと null を返す。
			// この形のクエリは取れていた値を消すので、Sim は受け付けない (同じ誤りをテストで止める)
			panic("sim: if() with a field in the else branch returns null after stats; use coalesce(<field>, if(<cond>, \"<value>\", \"\")): " + line)
		case strings.HasPrefix(line, "fields "):
			for _, part := range splitTop(strings.TrimPrefix(line, "fields ")) {
				if bm := binExpr.FindStringSubmatch(part); bm != nil {
					d, name := binDur(bm[1], bm[2]), bm[3]
					define(name)
					ops = append(ops, each(func(r simRow) { r.f[name] = r.t.UTC().Truncate(d).Format(simTime) }))
					continue
				}
				a, b, ok := cutLast(part, " as ")
				if !ok {
					continue
				}
				if !strings.Contains(a, "(") && !strings.Contains(a, " + ") && !strings.Contains(a, " * ") {
					a, b := a, b
					define(b)
					ops = append(ops, each(func(r simRow) {
						if v, ok := r.f[a]; ok {
							r.f[b] = v
						}
					}))
					continue
				}
				e := parseExpr(a)
				name := b
				define(name)
				ops = append(ops, each(func(r simRow) {
					if v, ok := e.eval(r.f); ok {
						r.f[name] = v
					}
				}))
			}
		case parseLine.MatchString(line):
			m := parseLine.FindStringSubmatch(line)
			field, re := m[1], regexp.MustCompile(m[2])
			key := field + " " + captureName.ReplaceAllString(m[2], "(?<>")
			if parsed[key] {
				panic("sim: the same regex (but for the capture names) is parsed twice from " + field + " (Insights: Query cannot be compiled): " + line)
			}
			parsed[key] = true
			for _, n := range re.SubexpNames() {
				if n != "" {
					define(n)
				}
			}
			ops = append(ops, each(func(r simRow) {
				v, ok := r.f[field]
				if !ok {
					return
				}
				sm := re.FindStringSubmatch(v)
				if sm == nil {
					return
				}
				for i, n := range re.SubexpNames() {
					if n != "" && i < len(sm) && sm[i] != "" {
						r.f[n] = sm[i]
					}
				}
			}))
		case presentExpr.MatchString(line):
			name := presentExpr.FindStringSubmatch(line)[1]
			ops = append(ops, keep(func(f map[string]string) bool { return f[name] != "" }))
		case absentExpr.MatchString(line):
			name := absentExpr.FindStringSubmatch(line)[1]
			ops = append(ops, keep(func(f map[string]string) bool { return f[name] == "" }))
		case sortLine.MatchString(line) && seenStats == nStats && seenStats > 0:
			// 最後の stats の後の sort は、その項目の降順 (書かなければ最後の stats の最初の集計の降順)
			m := sortLine.FindStringSubmatch(line)
			sortField, sortThen = m[1], m[2]
		case presentOrIn.MatchString(line):
			m := presentOrIn.FindStringSubmatch(line)
			present, name, set := m[1], m[2], inSet(m[3])
			ops = append(ops, keep(func(f map[string]string) bool { v, ok := f[name]; return f[present] != "" || ok && set[v] }))
		case inExpr.MatchString(line):
			m := inExpr.FindStringSubmatch(line)
			name, set := m[1], inSet(m[2])
			ops = append(ops, keep(func(f map[string]string) bool { v, ok := f[name]; return ok && set[v] }))
		case strings.HasPrefix(line, "filter "):
			if firstStats >= 0 {
				userFilter = len(ops)
				ops = append(ops, nil) // 後で filter に差し替える
			}
		case strings.HasPrefix(line, "stats "):
			m := statsLine.FindStringSubmatch(line)
			if m == nil {
				panic("sim: unsupported stats " + line)
			}
			seenStats++
			if seenStats > 1 && laterTimeAgg.MatchString(m[1]) {
				panic("sim: earliest() / latest() use @timestamp, which is gone after the first stats (Insights: Unknown symbols found in or after stats: @timestamp); use min() / max(): " + line)
			}
			if firstStats < 0 {
				firstStats = len(ops)
				ops = append(ops, nil) // 最初の stats の直前の filter の場所
			}
			op, first := statsOp(m[1], m[2], seenStats == nStats, seenStats > 1, times, define)
			sortBy = first
			ops = append(ops, op)
		case strings.HasPrefix(line, "limit "):
			limit, _ = strconv.Atoi(strings.TrimPrefix(line, "limit "))
		}
	}
	pass := func(rows []simRow) []simRow { return rows }
	for i, op := range ops {
		if op != nil {
			continue
		}
		ops[i] = pass
		at := firstStats
		if userFilter >= 0 {
			at = userFilter
		}
		if i == at && filter != nil {
			ops[i] = keep(filter)
		}
	}
	var rows []simRow
	for _, e := range s.Events {
		if e.Time.Before(from) || e.Time.Unix() > to.Unix() {
			continue
		}
		f := map[string]string{}
		for k, v := range e.Fields {
			f[k] = v
		}
		n := e.N
		if n == 0 {
			n = 1
		}
		rows = append(rows, simRow{f: f, t: e.Time, n: float64(n), lag: e.Lag})
	}
	if firstStats < 0 && filter != nil {
		ops = append(ops, keep(filter))
	}
	for _, op := range ops {
		rows = op(rows)
	}
	out := make([]map[string]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.f)
	}
	if sortField != "" {
		sortBy = sortField
	}
	if sortBy != "" {
		sort.SliceStable(out, func(i, j int) bool {
			if a, b := num(out[i][sortBy]), num(out[j][sortBy]); a != b || sortThen == "" {
				return a > b
			}
			return num(out[i][sortThen]) > num(out[j][sortThen])
		})
	}
	if limit >= 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// inSet は `in [...]` の中身 ("a", "b" か "a","b") の集合。
func inSet(list string) map[string]bool {
	set := map[string]bool{}
	for _, it := range strings.Split(list, ",") {
		im := inItem.FindStringSubmatch(strings.TrimSpace(it))
		if im == nil {
			panic("sim: unsupported item in `in [...]`: " + it)
		}
		set[im[1]] = true
	}
	return set
}

// statsOp は stats の 1 段。last は最後の段か (時刻の出し方が変わる)。返す名前は最初の集計の名前 (結果の並び順に使う)。
// times は前の段が時刻から作った列 (min / max(@timestamp) とその min / max)。この段の列に入れ替える。
func statsOp(aggList, byList string, last, later bool, times map[string]bool, define func(string)) (simOp, string) {
	var aggs []agg
	for _, a := range strings.Split(aggList, ", ") {
		am := aggExpr.FindStringSubmatch(a)
		if am == nil {
			panic("sim: unsupported aggregate " + a)
		}
		define(am[3])
		aggs = append(aggs, agg{am[1], am[2], am[3]})
	}
	isTime := make([]bool, len(aggs)) // 集計 i が、前の段の時刻の列の min / max か
	for i, ag := range aggs {
		isTime[i] = (ag.fn == "min" || ag.fn == "max") && times[ag.arg]
	}
	clear(times)
	for i, ag := range aggs {
		if isTime[i] || (ag.fn == "min" || ag.fn == "max") && ag.arg == "@timestamp" {
			times[ag.name] = true
		}
	}
	var groups, names []string // 軸の項目と、結果の列の名前 (`<項目> as <名前>`。書かなければ同じ)
	var bin time.Duration
	binName := ""
	if byList != "" {
		for _, g := range strings.Split(byList, ", ") {
			if bm := binExpr.FindStringSubmatch(g); bm != nil {
				bin, binName = binDur(bm[1], bm[2]), bm[3]
				define(binName)
				continue
			}
			field, name, ok := strings.Cut(g, " as ")
			if !ok {
				name = field
			} else {
				define(name)
			}
			groups, names = append(groups, field), append(names, name)
		}
	}
	type state struct {
		sum      float64
		val      string
		at       time.Time
		min, max time.Time
		has      bool
		set      map[string]bool // count_distinct の値
	}
	type acc struct {
		row simRow
		st  []state
	}
	return func(rows []simRow) []simRow {
		accs := map[string]*acc{}
		var order []string
		for _, r := range rows {
			row := map[string]string{}
			var key strings.Builder
			if binName != "" {
				row[binName] = r.t.UTC().Truncate(bin).Format(simTime)
				key.WriteString(row[binName])
			}
			for i, g := range groups {
				key.WriteString("\x00")
				if v, ok := r.f[g]; ok && v != "" {
					row[names[i]] = v
					key.WriteString(v)
				}
			}
			a := accs[key.String()]
			if a == nil {
				a = &acc{row: simRow{f: row, t: r.t, n: 1}, st: make([]state, len(aggs))}
				accs[key.String()] = a
				order = append(order, key.String())
			}
			if r.t.Before(a.row.t) {
				a.row.t = r.t
			}
			for i, ag := range aggs {
				st := &a.st[i]
				v, present := r.f[ag.arg]
				if m := maskedArg.FindStringSubmatch(ag.arg); m != nil {
					if ag.fn != "min" || !later {
						panic("sim: " + ag.fn + "(" + ag.arg + ") is not confirmed on Insights; only min() after the first stats is")
					}
					if v = r.f[m[1]]; r.f[m[2]] == "" && r.f[m[3]] == "" {
						v = ""
					}
					present = true
				}
				if m := hourPart.FindStringSubmatch(ag.arg); m != nil {
					if ag.fn != "sum" || later {
						panic("sim: " + ag.fn + "(" + ag.arg + ") is not confirmed on Insights; only sum() in the first stats is")
					}
					v, present = "0", true
					if limit, _ := strconv.ParseInt(m[1], 10, 64); r.t.UnixMilli()%3600000 < limit {
						v = "1"
					}
				}
				if ag.arg == "@ingestionTime - @timestamp" {
					if ag.fn != "max" || later {
						panic("sim: " + ag.fn + "(" + ag.arg + ") is not confirmed on Insights; only max() in the first stats is")
					}
					v, present = strconv.FormatInt(r.lag.Milliseconds(), 10), true
				}
				present = present && v != ""
				switch {
				case ag.fn == "count" && ag.arg == "*":
					st.sum += r.n
					st.has = true
				case ag.fn == "count_distinct":
					// 異なる値の数 (本物は数が多いと概数。ここでは正確に数える)。値の無い行は数えない
					if present {
						if st.set == nil {
							st.set = map[string]bool{}
						}
						st.set[v] = true
						st.has = true
					}
				case ag.fn == "count":
					if present {
						st.sum += r.n
						st.has = true
					}
				case ag.fn == "sum":
					if present && isNumber(v) {
						st.sum += num(v) * r.n
						st.has = true
					}
				case ag.arg == "@timestamp":
					if !st.has || r.t.Before(st.min) {
						st.min = r.t
					}
					if !st.has || r.t.After(st.max) {
						st.max = r.t
					}
					st.has = true
				case !present:
					// earliest / latest / min / max は値の無い行を飛ばす
				case ag.fn == "earliest":
					if !st.has || r.t.Before(st.at) {
						st.val, st.at = v, r.t
					}
					st.has = true
				case ag.fn == "latest":
					if !st.has || !r.t.Before(st.at) {
						st.val, st.at = v, r.t
					}
					st.has = true
				case later && (ag.fn == "min" || ag.fn == "max") && !isNumber(v):
					panic("sim: " + ag.fn + "() of a non-number after the first stats is null in Insights; parse the digits out first: " + ag.fn + "(" + ag.arg + ") = " + strconv.Quote(v))
				case ag.fn == "min":
					if !st.has || less(v, st.val) {
						st.val = v
					}
					st.has = true
				case ag.fn == "max":
					if !st.has || less(st.val, v) {
						st.val = v
					}
					st.has = true
				}
			}
		}
		out := make([]simRow, 0, len(order))
		for _, k := range order {
			a := accs[k]
			for i, ag := range aggs {
				st := a.st[i]
				switch {
				case !st.has:
				case ag.fn == "count_distinct":
					a.row.f[ag.name] = strconv.Itoa(len(st.set))
				case ag.fn == "count" || ag.fn == "sum":
					a.row.f[ag.name] = strconv.FormatFloat(st.sum, 'f', -1, 64)
				case ag.arg == "@timestamp":
					t := st.min
					if ag.fn == "max" {
						t = st.max
					}
					if last {
						a.row.f[ag.name] = t.UTC().Format(simTime)
					} else {
						a.row.f[ag.name] = strconv.FormatInt(t.UnixMilli(), 10)
					}
				case last && isTime[i]:
					a.row.f[ag.name] = time.UnixMilli(int64(num(st.val))).UTC().Format(simTime)
				default:
					a.row.f[ag.name] = st.val
				}
			}
			out = append(out, a.row)
		}
		return out
	}, aggs[0].name
}

// less は数として読める値は数で、それ以外は文字列として比べる。
// isNumber は数として読める値か (2 段目以降の min / max に渡してよい値)。
func isNumber(s string) bool {
	_, err := strconv.ParseFloat(s, 64)
	return err == nil
}

func less(a, b string) bool {
	x, errA := strconv.ParseFloat(a, 64)
	y, errB := strconv.ParseFloat(b, 64)
	if errA == nil && errB == nil {
		return x < y
	}
	return a < b
}

func num(s string) float64 {
	f, _ := strconv.ParseFloat(s, 64)
	return f
}
