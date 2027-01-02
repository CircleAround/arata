package cwlogs

import (
	"strconv"
	"strings"

	"github.com/CircleAround/arata/internal/config"
	"time"
)

// 集計の metric 名 (metrics.metric)。チェックはこの名前で metrics を引く。
const (
	MetricLinesTotal     = "lines_total"      // 総行数 (key なし)
	MetricLinesMatched   = "lines_matched"    // 形式プロファイルで解釈できた行数 (key なし)
	MetricLinesHours     = "lines_hours"      // その日のうち、読み終えた時の数 (key なし。0〜24。行が 0 の時も数える。ADR 0109 の 2 節)
	MetricSignInFailures = "sign_in_failures" // http_access: sign-in 失敗 (key = ip)
	MetricProbeHits      = "probe_hits"       // http_access: 機密パスへの 403/404 (key = ip)
	MetricProbePaths     = "probe_paths"      // http_access: 機密パスへの 403/404 (key = path)
	MetricRateLimited    = "rate_limited"     // http_access: rate_limited_ip.statuses (既定 429) の件数 (key = ip。ADR 0094)
	MetricWAFBlock       = "waf_block"        // waf_action: BLOCK (key = rule)。waf_rule_action から作る (waf.go)
	MetricWAFBlockIP     = "waf_block_ip"     // waf_action: BLOCK (key = ip)
)

// MaxRows は 1 クエリで受け取る行数の上限 (GetQueryResults の 1 回の上限)。
const MaxRows = 10000

// MergedQuery は 1 本の Insights クエリ。1 本の細かい group by の結果から、Go で複数の metric を作る (ADR 0031)。
// UTC の 1 日ずつ流し、行数の上限に当たればその範囲を半分に分けて引き直す (splitQuery)。分けても当たれば Metrics を truncated に残す。
type MergedQuery struct {
	Name    string
	Query   string
	Metrics []string // この結果から作る metric の名前 (truncated に残す名前)
	// Bin は結果の行の「最初の行の時刻の区切り」の列 (request_lines だけ。空なら無い)。
	// 区切りが範囲の終わり以降の行は、余白の中で始まったリクエストなので捨てる (request.go)。
	Bin string
	// Count は結果の行の件数の列 (空なら、当たった行の数と受け取った件数の和を比べない。ADR 0132)。
	Count string
	// SubHour は、時の単位で読むとき、時の中を分けて読む (行の多いクエリ。wafhours.go)。
	SubHour bool
	// Stamp は、時の部品に置くとき、部品ごとに 1 行だけ足す印 (行の無い部品にも残る。部品の始まりを t に入れる)。空なら足さない (errors.go)。
	Stamp map[string]string
	// Def は結果の列が設定の並びの番号の印 (ed0・ep0_0) のとき、印の指す物の要約。定義の違う部品は数えず、読み直す (partdef.go。ADR 0155)。
	Def string
	// misread は、前の定義の部品の行を今の番号で数えたときに書いた、値で決まる key の一覧 (読み直した後に 0 を書く。nil なら無い)。
	misread func(rows []map[string]string) []string
	// fold は、読んだ部品の行を部分の行に置く前に作り替える (nil なら何もしない。annotate の後)。値を数にして捨てる query の番号だけが使う (queryids.go。ADR 0169)。
	fold func(start time.Time, rows []map[string]string, truncated bool) []map[string]string
}

// http_access のまとめた集計の名前 (保存しない。クエリの列名)。
const (
	httpLines = "http_lines" // 解釈率 + probe_paths
	httpHits  = "http_hits"  // sign_in_failures + probe_hits + rate_limited
)

// 決定 (ADR 0031): 集計を 1 本ずつ流すと、Insights は 1 本ごとに範囲のログ全体を読む (費用は本数に比例する)。
// そこで同じソースの集計を細かい group by の 1 本にまとめ、振り分けを Go で行う。行が爆発する組み合わせ (ip × path) はまとめない。
//   - lines + probe_paths: 全行を (日, status, 探索パスのときだけ値を持つ probe_path) で数える。行は日 × status × (1 + 探索パスの数) 程度
//   - sign_in_failures + probe_hits + rate_limited: どれも IP 別。filter でそれらの行に絞り、(日, ip, method, status, パスの印) で数える
//     (パスの印は parse の名前付き捕獲。sign-in は完全一致、探索と rate_limited は接頭辞)
//
// 決定 (ADR 0094 の 2 節): rate_limited は新しいクエリを足さず、この filter の 3 つ目の選択肢にする (ADR 0031。読む量は変わらず、行が 429 の組の分だけ増える)。
// rate_limited_ip.statuses が空 (既定の無い設定。テストだけ) なら選択肢を足さない。paths が空なら全パスで、パスの印も付けない。
//
// HTTPLinesQuery は解釈率と probe_paths のクエリ。結果の列は day / status / probe_path / lines_total / lines_matched。
func HTTPLinesQuery(p Profile, c config.Checks) string {
	var b strings.Builder
	var marks []mark
	group := ""
	if pp := c.ProbePaths; len(pp.Paths) > 0 {
		alts := make([]string, len(pp.Paths))
		for i, s := range pp.Paths {
			alts[i] = regexLiteral(s) + ".*"
		}
		marks = append(marks, mark{"probe_path", func(name string) string { return "^(?<" + name + ">" + strings.Join(alts, "|") + ")" }})
		group = ", status, probe_path"
	}
	b.WriteString(p.head("1d", "day", "", marks, true, false, true, noPaths))
	if p.req != nil {
		// request_lines: 1 段目の結果 (request_id ごとの 1 行) を、日・status・探索パス・最初の行の数で数える。
		// 行数は 1 段目で数えた行数の和。行の種類ごとの当たった数も返す (doctor 用)
		aggs := []string{"sum(" + rlLines + ") as " + MetricLinesTotal, "sum(" + rlTagged + ") as " + MetricLinesMatched, "count(*) as " + rlRequests}
		for i := range p.req.kinds {
			aggs = append(aggs, "sum("+kindCount(i)+") as "+kindTotal(i))
		}
		if group == "" && p.Has("status") {
			group = ", status"
		}
		// ユーザー ID と auth の割合は、専用のクエリを足さずにこの 2 段目の軸で数える (user.go。ADR 0052)
		ua, ug := p.req.userLines()
		aggs = append(aggs, ua...)
		for _, g := range ug {
			group += ", " + g
		}
		b.WriteString("\n| stats " + strings.Join(aggs, ", ") + " by day" + group + ", " + rlStarts + p.streamGroup())
	} else {
		b.WriteString("\n| stats count(*) as " + MetricLinesTotal + ", count(" + p.MatchField + ") as " + MetricLinesMatched + " by bin(1d) as day" + group + p.streamGroup())
	}
	b.WriteString("\n| sort " + MetricLinesTotal + " desc")
	b.WriteString("\n| limit " + strconv.Itoa(MaxRows))
	return b.String()
}

// HTTPHitsQuery は sign_in_failures・probe_hits・rate_limited のクエリ。結果の列は day / ip / method / status / sign_in / probe / probe_ex / rate_path / http_hits。
func HTTPHitsQuery(p Profile, c config.Checks) string {
	lb, pp, rl := c.LoginBruteforce, c.ProbePaths, c.RateLimitedIP
	signIn := and(
		inList("method", quoteAll(lb.Methods)),
		inList("path", quoteAll(lb.Paths)),
		inList("status", intsToStrings(lb.FailureStatuses)),
	)
	if len(lb.Paths) == 0 {
		signIn = "" // sign-in の口を書いていない設定 (ADR 0153): 数えない。パスの条件が無いまま、全部のパスの失敗を数えない
	}
	probe := and(
		inList("status", intsToStrings(pp.Statuses)),
		"path like /^("+prefixAlternation(pp.Paths)+")/",
	)
	if len(pp.ExcludePaths) > 0 {
		probe = and(probe, "path not like /^("+prefixAlternation(pp.ExcludePaths)+")/")
	}
	var b strings.Builder
	cond := ""
	if signIn != "" && probe != "" {
		cond = "(" + signIn + ") or (" + probe + ")"
		if rate := rateCond(rl); rate != "" {
			cond += " or (" + rate + ")"
		}
	} else if len(lb.Paths) == 0 && probe != "" {
		// sign-in を数えない設定: 探索と 429 の行だけに絞る
		cond = "(" + probe + ")"
		if rate := rateCond(rl); rate != "" {
			cond += " or (" + rate + ")"
		}
	}
	var marks []mark
	group := ", ip, method, status"
	if len(lb.Paths) > 0 {
		marks = append(marks, mark{"sign_in", func(name string) string { return "^(?<" + name + ">" + prefixAlternation(lb.Paths) + ")$" }})
		group += ", sign_in"
	}
	if len(pp.Paths) > 0 {
		marks = append(marks, mark{"probe", func(name string) string { return "^(?<" + name + ">" + prefixAlternation(pp.Paths) + ")" }})
		group += ", probe"
	}
	if len(pp.ExcludePaths) > 0 {
		marks = append(marks, mark{"probe_ex", func(name string) string { return "^(?<" + name + ">" + prefixAlternation(pp.ExcludePaths) + ")" }})
		group += ", probe_ex"
	}
	if len(rl.Statuses) > 0 && len(rl.Paths) > 0 {
		marks = append(marks, mark{rateMark, func(name string) string { return "^(?<" + name + ">" + prefixAlternation(rl.Paths) + ")" }})
		group += ", " + rateMark
	}
	b.WriteString(p.head("1d", "day", cond, marks, false, false, false, noPaths))
	b.WriteString("\n| stats " + p.count() + " as " + httpHits + " by " + p.binBy("1d", "day") + group)
	b.WriteString("\n| sort " + httpHits + " desc")
	b.WriteString("\n| limit " + strconv.Itoa(MaxRows))
	return b.String()
}

// rateMark は rate_limited_ip.paths に当たったパスの印の列。
const rateMark = "rate_path"

// rateCond は rate_limited の filter の条件 (statuses が空なら空)。
func rateCond(rl config.RateLimitedIP) string {
	if len(rl.Statuses) == 0 {
		return ""
	}
	cond := inList("status", intsToStrings(rl.Statuses))
	if len(rl.Paths) > 0 {
		cond = and(cond, "path like /^("+prefixAlternation(rl.Paths)+")/")
	}
	return cond
}

// rateLimitedRow は http_hits の結果の行が rate_limited に入るか (rateCond と同じ意味)。
func rateLimitedRow(rl config.RateLimitedIP, r map[string]string) bool {
	return len(rl.Statuses) > 0 && statusIn(r["status"], rl.Statuses) && (len(rl.Paths) == 0 || r[rateMark] != "")
}

// LinesQuery は解釈率だけの計測クエリ。日ごとの総行数と解釈できた行数を返す (設計書 2-2)。
// Collect は解釈率を集計とまとめたクエリ (HTTPLinesQuery / WAFLinesQuery) で測る。これは doctor の費用の実測に使う。
func LinesQuery(p Profile) string {
	return p.Prelude + "\n| stats count(*) as " + MetricLinesTotal + ", count(" + p.MatchField + ") as " + MetricLinesMatched + " by bin(1d) as day" + p.streamGroup()
}

// SampleQuery は解釈できなかった行の例を最大 n 行返すクエリ (FORMAT_MISMATCH の原因特定用)。
func SampleQuery(p Profile, n int) string {
	return p.Prelude + "\n| filter not ispresent(" + p.MatchField + ")\n| fields @message\n| limit " + strconv.Itoa(n)
}

// DoctorMatchedField は DoctorQuery が解釈できたかを返す列の名前。
const DoctorMatchedField = "arata_matched"

// DoctorQuery は直近 n 行と解釈結果を返すクエリ (doctor の解釈率。生ログを引くのはここだけ)。
//
// 決定: 前処理 (parse / fields ... as) で定義したフィールドを後段の `fields` で列挙し直すと、Insights は
// `Ephemeral field is already defined` で拒否する (本番の doctor で確認)。判定フィールドそのものは列挙せず、
// `ispresent(<判定フィールド>)` を新しい名前の列にして返す。
func DoctorQuery(p Profile, n int) string {
	return p.Prelude + "\n| fields @timestamp, @message, ispresent(" + p.MatchField + ") as " + DoctorMatchedField + "\n| sort @timestamp desc\n| limit " + strconv.Itoa(n)
}

// Matched は DoctorQuery の結果行が解釈できた行か。
func Matched(p Profile, row map[string]string) bool {
	switch row[DoctorMatchedField] {
	case "1", "true":
		return true
	case "0", "false":
		return false
	}
	return row[p.MatchField] != ""
}

func and(conds ...string) string {
	var parts []string
	for _, c := range conds {
		if c != "" {
			parts = append(parts, c)
		}
	}
	return strings.Join(parts, " and ")
}

func inList(field string, values []string) string {
	if len(values) == 0 {
		return ""
	}
	return field + " in [" + strings.Join(values, ", ") + "]"
}

func quoteAll(l []string) []string {
	out := make([]string, len(l))
	for i, s := range l {
		out[i] = stringLiteral(s)
	}
	return out
}

func intsToStrings(l []int) []string {
	out := make([]string, len(l))
	for i, n := range l {
		out[i] = strconv.Itoa(n)
	}
	return out
}

func prefixAlternation(prefixes []string) string {
	parts := make([]string, len(prefixes))
	for i, p := range prefixes {
		parts[i] = regexLiteral(p)
	}
	return strings.Join(parts, "|")
}
