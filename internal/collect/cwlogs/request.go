package cwlogs

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/pathids"
)

// request_lines 形式 (ADR 0051): 1 リクエストが複数行に分かれるログを、Insights の中で request_id ごとにまとめてから集計する。
//
// クエリの形 (1 行 = 1 リクエストの形式との違いは、集計の stats の前に 1 段目を挟むことだけ):
//
//	parse @message /<鍵>/                         … rl_request_id
//	| parse @message /(?<rl_k0><行の種類 0>)/ …   … rl_ip, rl_method, rl_path, rl_status … と、行の種類の印 rl_k<i>
//	| fields bin(1d) as rl_bin                    … 行の時刻の区切り (1 段目で作った時刻は 2 段目の bin() に渡せないので、先に作る)
//	| parse rl_path /<印>/                        … 集計が使うパスの印 (探索パス・画面の glob)。最初の行のパスから作る
//	| filter ispresent(rl_request_id)             … 解釈率のクエリ以外
//	| stats count(rl_path) as rl_starts, min(rl_bin) as day, earliest(rl_ip) as ip, … latest(rl_status) as status … by rl_request_id
//	| fields coalesce(rl_status_0, if(rl_n2 > 0, "404", "")) as status   … set の補い (status が取れなかったリクエストだけ)
//	| filter <リクエスト単位の条件>
//	| stats sum(rl_starts) as <件数> by day, <軸>  … 1 行 = 1 リクエストの形式と同じ集計。件数だけ最初の行の数の和にする
//
// 決定:
//   - 件数は「まとめた件数」ではなく最初の行 (ip と path を取り出す行) の数で数える。同じ request_id を使い回されても数が減らない。
//     1 つの request_id に最初の行が 2 つ以上あるものは項目が混ざる (どの値になるかは下の規則) ので、その数を request_id_reused に残す
//   - 行をまたいで値を拾う規則: status と duration は最後の値 (latest)、それ以外は最初の値 (earliest)。どちらも項目の無い行を飛ばす
//   - リクエストは最初の行の時刻の日 (endpoint_abuse は時間幅) に数える。問い合わせの範囲は後ろに request.max_duration だけ広げ、
//     区切りが範囲の終わり以降の行 (余白の中で始まったリクエスト) は捨てる (次の範囲が数える)。
//     前には広げない: 最初の行が範囲に無いリクエストは最初の行の数が 0 で、どの件数にも入らない (前の日の分)。
//     前に広げると、前の日の集計を一部だけの値で置き換えてしまう
//   - 範囲を分けるのは、区切りに揃う境目だけ (日次の集計は日、endpoint_abuse は時間幅)。境目が区切りの途中だと、
//     余白の中で始まったリクエストを両方の範囲が数える。そのため日次の集計は、行数の上限に当たっても 1 日より細かくは分けない
//   - 解釈率のクエリだけは request_id の無い行も 1 段目に通す (全行を数えるため)。無い行は 1 つの組 (null) にまとまり、
//     その組の区切りは範囲の最初の区切りになる。行数が最初の日に寄らないよう、解釈率のクエリは 1 日ずつ流す (スキャン量は変わらない)。
//     行数 (lines_total / lines_matched) は、日の境目の余白の分だけ概数になる
//   - 一時フィールドは rl_ で始める (Insights は同じ名前を 2 度定義できない。設定の正規表現のキャプチャも rl_<項目> に付け替える)
const (
	rlPrefix   = "rl_"
	rlID       = rlPrefix + config.RequestIDCapture
	rlBin      = "rl_bin"
	rlLines    = "rl_lines"
	rlTagged   = "rl_tagged"
	rlStarts   = "rl_starts"
	rlFirst    = "rl_first"
	rlRequests = "rl_requests"
	rlMark     = "rl_m_"
)

// request_lines のソースが出す日次の metric (key なし)。
const (
	MetricRequestsTotal    = "requests_total"    // request_id の異なりの数 (その日に最初の行があるもの + 最初の行が無いもの)
	MetricRequestsComplete = "requests_complete" // 最初の行 (ip と path) のある request_id の数
	MetricRequestIDReused  = "request_id_reused" // 最初の行が 2 つ以上ある request_id の数
)

// FORMAT_MISMATCH の details.reason (request_lines)。
const (
	// RequestProblemComplete はまとめられた割合が expected_complete_rate 未満。
	RequestProblemComplete = "complete_rate"
	// RequestProblemID は request_id の異なりの数が最初の行の数の半分未満 (鍵の取り違えか、大量の使い回し)。
	RequestProblemID = "request_id"
)

// maxRequestCount は結果の 1 行から読む件数の上限 (積が int64 に収まる大きさ)。
const maxRequestCount = 1e9

// requestStage は request_lines の 1 段目の材料。
type requestStage struct {
	margin time.Duration
	kinds  []string // 行の種類の名前 (設定順)
	fields []string // 取り出す項目 (config.RequestLineFields の順)
	sets   []requestSet
	// ユーザー ID と auth の行 (user.go。ADR 0052)。userFrom は request.user_id.from (取らないなら空)、userFields / authFields は設定の名前付きキャプチャ、
	// userPrelude は行の parse と値の突き合わせ (解釈率のクエリなど、この項目を使うクエリの 1 段目の前にだけ置く)。
	userFrom   string
	userFields []string
	authFields []string
	// signupFields は request.signup の名前付きキャプチャ (ADR 0098 の 1 節)。
	signupFields []string
	// trapFields は request.trap の名前付きキャプチャ (ADR 0106 の 1 節)。
	trapFields []string
	// suspFields は request.suspension の名前付きキャプチャ (ADR 0106 の 2 節)。
	suspFields  []string
	userPrelude string
	// rejected は request.rejected_paths (アプリが弾いた要求のパス。クエリ A の「通った」から 3xx を外す。ADR 0122)。
	rejected []string
}

// requestSet は「行の種類 kind があり、status が取れなかったリクエスト」に補う値。
type requestSet struct {
	kind   int
	status int
}

// RequestLines は request_lines 形式か (集計の前にリクエスト単位にまとめる)。
func (p Profile) RequestLines() bool { return p.req != nil }

// requestProfile は設定から前処理 (行ごとの parse) と 1 段目の材料を作る。
func requestProfile(p *Profile, r *config.Request) (string, error) {
	groups, err := r.Groups()
	if err != nil {
		return "", err
	}
	st := &requestStage{margin: r.MaxDuration, rejected: r.RejectedPaths}
	parts := []string{"parse @message /" + escapeSlashes(prefixCaptures(r.ID, rlPrefix)) + "/"}
	has := map[string]bool{}
	for i, l := range r.Lines {
		st.kinds = append(st.kinds, l.Name)
		// 行の種類ごとに全体を名前付きのキャプチャで包む (何も取り出さない行にも印が付き、種類ごとの当たった数を数えられる)
		parts = append(parts, "parse @message /(?<"+kindFlag(i)+">"+escapeSlashes(prefixCaptures(l.Regex, rlPrefix))+")/")
		for _, g := range groups[i] {
			has[g] = true
		}
		if v, ok := l.Set["status"]; ok {
			st.sets = append(st.sets, requestSet{kind: i, status: v})
		}
	}
	for _, f := range config.RequestLineFields {
		if has[f] {
			st.fields = append(st.fields, f)
			p.setFields(f)
		}
	}
	if err := userProfile(st, r); err != nil {
		return "", err
	}
	p.req = st
	return strings.Join(parts, "\n| "), nil
}

func kindFlag(i int) string  { return "rl_k" + strconv.Itoa(i) }
func kindCount(i int) string { return "rl_n" + strconv.Itoa(i) }
func kindTotal(i int) string { return "rl_kind_" + strconv.Itoa(i) }

// prefixCaptures は正規表現の名前付きキャプチャ (?P<name>…) / (?<name>…) を (?<prefix+name>…) に付け替える。
// エスケープ (\( と \Q…\E) と文字クラスの中の `(` は触らない。RE2 で読める正規表現 (config が検証済み) を前提とする。
func prefixCaptures(expr, prefix string) string {
	var b strings.Builder
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		switch {
		case c == '\\' && strings.HasPrefix(expr[i:], `\Q`):
			end := strings.Index(expr[i:], `\E`)
			if end < 0 {
				b.WriteString(expr[i:])
				return b.String()
			}
			b.WriteString(expr[i : i+end+2])
			i += end + 1
		case c == '\\' && i+1 < len(expr):
			b.WriteString(expr[i : i+2])
			i++
		case c == '[':
			j := classEnd(expr, i)
			b.WriteString(expr[i:j])
			i = j - 1
		case strings.HasPrefix(expr[i:], "(?P<"):
			b.WriteString("(?<" + prefix)
			i += 3
		case strings.HasPrefix(expr[i:], "(?<"):
			b.WriteString("(?<" + prefix)
			i += 2
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// classEnd は i から始まる文字クラス `[...]` の終わりの次の位置を返す (閉じていなければ末尾)。
func classEnd(expr string, i int) int {
	j := i + 1
	if j < len(expr) && expr[j] == '^' {
		j++
	}
	if j < len(expr) && expr[j] == ']' { // 先頭の ] は文字どおり
		j++
	}
	for j < len(expr) {
		switch {
		case expr[j] == '\\' && j+1 < len(expr):
			j += 2
		case strings.HasPrefix(expr[j:], "[:"):
			if end := strings.Index(expr[j+2:], ":]"); end >= 0 {
				j += end + 4
			} else {
				j++
			}
		case expr[j] == ']':
			return j + 1
		default:
			j++
		}
	}
	return len(expr)
}

// pathCols は head が作るパスの型の列。
type pathCols int

const (
	noPaths           pathCols = iota
	withTemplate               // 型だけ
	withTemplateAndID          // 型と対象 ID
)

// mark は集計が使うパスの印 (parse の名前付きキャプチャ)。re は印の名前から正規表現を作る。
type mark struct {
	name string
	re   func(name string) string
}

// 短い形 (Profile.compact) の、問い合わせと # の後ろを落としたパスの列・印の接頭辞・落とせる末尾。
const (
	compactPath   = "a_p"
	compactMark   = "m"
	compactSuffix = `(?:[?#].*)?$`
)

// markKeyName は印の正規表現を比べるときに入れる名前 (名前付きグループの名前の違いを消す)。
const markKeyName = "mk"

// shareMarks は、同じ正規表現 (名前付きグループの名前だけが違う) になる印を 1 つにまとめる。parse を当てる印 (最初の 1 つ) と、
// 印の名前 → parse を当てた印の名前を返す。
//
// 決定: Insights は、同じ項目に名前だけ違う同じ正規表現の parse を 2 度当てる文を MalformedQueryException「Query cannot be compiled」で断る
// (sandbox で確かめた)。同じパスの glob を複数の役 (再設定の段・after_reset の種類・passed_exempt・罠の入口など) に書くと起きるので、
// parse は 1 本にし、ほかの印はその結果を共有する
func shareMarks(marks []mark) ([]mark, map[string]string) {
	var uniq []mark
	of := make(map[string]string, len(marks))
	byKey := map[string]string{}
	for _, m := range marks {
		k := m.re(markKeyName)
		if first, ok := byKey[k]; ok {
			of[m.name] = first
			continue
		}
		byKey[k] = m.name
		of[m.name] = m.name
		uniq = append(uniq, m)
	}
	return uniq, of
}

// head は集計の stats の手前までを組み立てる。cond はリクエスト単位の条件 (空なら絞らない)。
// 1 行 = 1 リクエストの形式では、前処理 → filter → 印。request_lines では 1 段目を挟む (bin は最初の行の時刻の区切り。lines は解釈率のクエリか)。
// users なら、1 段目の結果にユーザー ID と auth の列 (user_kind・user_id・by_kind・by_id・auth_result … 形に合った最後の値) を足す (user.go)。
// pc が noPaths でなければ、パスの型 (path_ids。paths.go) を作る。1 行 = 1 リクエストの形式では pathids.TemplateField、request_lines では 1 段目の列 tpl (最初の行のパスの型)。
// withTemplateAndID なら、request_lines の 1 段目に対象 ID の列 tid も足す (Insights の中で数えるだけに使い、結果には出さない。userprobe.go)。
// extra は 1 段目に足す集計 (クエリ A の signup の組。activity.go)。
func (p Profile) head(bin, binName, cond string, marks []mark, lines, first, users bool, pc pathCols, extra ...string) string {
	var b strings.Builder
	b.WriteString(p.Prelude)
	uniq, of := shareMarks(marks)
	if p.req == nil {
		if cond != "" {
			b.WriteString("\n| filter " + cond)
		}
		for _, m := range uniq {
			b.WriteString("\n| parse path /" + m.re(m.name) + "/")
		}
		var alias []string
		for _, m := range marks {
			if of[m.name] != m.name {
				alias = append(alias, of[m.name]+" as "+m.name)
			}
		}
		if len(alias) > 0 {
			b.WriteString("\n| fields " + strings.Join(alias, ", "))
		}
		if pc != noPaths && p.paths != nil {
			b.WriteString("\n| " + p.paths.Query("path"))
		}
		return b.String()
	}
	users = users && p.req.userPrelude != ""
	if users {
		b.WriteString("\n| " + p.req.userPrelude)
		// 緩い形の数は解釈率のクエリだけ (doctor の「行の種類」。ADR 0098 の 1 節)
		if lines {
			for _, l := range p.req.loosePrelude() {
				b.WriteString("\n| " + l)
			}
		}
	}
	b.WriteString("\n| fields bin(" + bin + ") as " + rlBin)
	markPrefix := rlMark
	if p.compact && len(uniq) > 0 {
		markPrefix = compactMark
		b.WriteString("\n| parse " + rlPrefix + "path /^(?<" + compactPath + ">[^?#]*)/")
	}
	for _, m := range uniq {
		if p.compact {
			b.WriteString("\n| parse " + compactPath + " /" + strings.TrimSuffix(m.re(markPrefix+m.name), compactSuffix) + "$/")
			continue
		}
		b.WriteString("\n| parse " + rlPrefix + "path /" + m.re(rlMark+m.name) + "/")
	}
	paths := pc != noPaths && p.paths != nil
	if paths {
		b.WriteString("\n| " + p.paths.Query(rlPrefix+"path"))
	}
	var aggs []string
	if lines {
		aggs = append(aggs, "count(*) as "+rlLines, "count("+rlID+") as "+rlTagged)
	} else {
		b.WriteString("\n| filter ispresent(" + rlID + ")")
	}
	aggs = append(aggs, "count("+rlPrefix+"path) as "+rlStarts, "min("+rlBin+") as "+binName)
	if first {
		aggs = append(aggs, "min(@timestamp) as "+rlFirst)
	}
	for _, f := range p.req.fields {
		fn, name := "earliest", f
		if f == "status" || f == "duration" {
			fn = "latest"
		}
		if f == "status" && len(p.req.sets) > 0 {
			name = "rl_status_0"
		}
		aggs = append(aggs, fn+"("+rlPrefix+f+") as "+name)
	}
	isSet := map[int]bool{}
	for _, s := range p.req.sets {
		isSet[s.kind] = true
	}
	for i := range p.req.kinds {
		if lines || isSet[i] {
			aggs = append(aggs, "count("+kindFlag(i)+") as "+kindCount(i))
		}
	}
	for _, m := range marks {
		aggs = append(aggs, "earliest("+markPrefix+of[m.name]+") as "+m.name)
	}
	if paths {
		aggs = append(aggs, "earliest("+pathids.TemplateField+") as "+rlTemplate)
		if pc == withTemplateAndID {
			aggs = append(aggs, "earliest("+pathids.IDField+") as "+rlTargetID)
		}
	}
	if users {
		aggs = append(aggs, p.req.userAggs(lines)...)
	}
	aggs = append(aggs, extra...)
	b.WriteString("\n| stats " + strings.Join(aggs, ", ") + " by " + rlID + p.streamGroup())
	if users {
		for _, l := range p.req.userSplit() {
			b.WriteString("\n| " + l)
		}
	}
	// 決定 (実データで確認): stats の後の if() は、else に stats 由来の項目を置くと null を返す
	// (`if(<条件>, "404", rl_status_0)` は 404 と null だけになり、取れていたステータスが消える)。
	// そこで coalesce で「取れた値が先、無ければ補い」と書き、if の else は空の文字列にする (空は Go の側でステータスなしとして扱う)。
	// set を書ける行の種類は 1 つだけ (config が検証する。補いを重ねる形は確かめていない)
	for _, s := range p.req.sets {
		b.WriteString("\n| fields coalesce(rl_status_0, if(" + kindCount(s.kind) + ` > 0, "` + strconv.Itoa(s.status) + `", "")) as status`)
	}
	if cond != "" {
		b.WriteString("\n| filter " + cond)
	}
	return b.String()
}

// count は集計の件数の式。request_lines では最初の行の数の和 (同じ request_id の使い回しで減らない)。
func (p Profile) count() string {
	if p.req != nil {
		return "sum(" + rlStarts + ")"
	}
	return "count(*)"
}

// binBy は集計の軸の時刻の区切り。request_lines では 1 段目が作った列をそのまま使う。
func (p Profile) binBy(bin, name string) string {
	if p.req != nil {
		return name
	}
	return "bin(" + bin + ") as " + name
}

// binName は結果の行の、最初の行の時刻の区切りの列 (request_lines だけ。それ以外は空)。
func (p Profile) binName(name string) string {
	if p.req != nil {
		return name
	}
	return ""
}

// requestRow は解釈率のクエリの結果の 1 行 (日 × status × 探索パス × 最初の行の数) を読んだもの。
type requestRow struct {
	Requests float64 // この行にまとまった request_id の数 (request_id の無い行の組は除く)
	Starts   float64 // 1 つの request_id あたりの最初の行の数
	Untagged bool    // request_id の無い行の組を含む (Starts はその組の最初の行の数でもある)
	Status   bool    // ステータスが取れている
	// ユーザー ID と auth (user.go の readUserRow。形に合った値だけ)
	User        bool   // 形に合った種類と ID がある
	UserKind    string // その種類 (User のときだけ)
	UserInvalid bool   // actor の行はあるが、値が形に合わない
	By          bool   // by (代わりにログインした操作) がある
	Auth        string // auth の結果 (success / failure / impersonate。無ければ空)
	AuthVia     string // 成功の手段 (成功のときだけ)
	AuthReason  string // 失敗の理由 (失敗のときだけ)
	AuthInvalid bool   // auth の行はあるが、結果が形に合わない
	// ADR 0098 の 1 節
	UserState     string // state (active でない、形に合った値。User のときだけ)
	AuthViaKnown  bool   // 手段が 9 つのどれか (AuthVia が other でも、アプリが other を出したなら true)
	Signup        bool   // 登録の成功 (作った種類と ID が形に合う)
	SignupVia     string // その経路 (Signup のときだけ)
	SignupBy      bool   // 担当が作った (by の付いた登録)
	SignupInvalid bool   // signup の行はあるが、値が形に合わない
	// ADR 0106 の 1 節
	Trap        *Trap // 罠の当たり (形に合った値。ID は読まない)
	TrapInvalid bool  // 罠の行はあるが、値が形に合わない
	// ADR 0106 の 2 節
	Susp        *Suspension // 凍結の行 (形に合った値)
	SuspLegacy  bool        // 対象と操作者の ID の列の無い行 (段 3 の前半の版の部品)。数だけを数える
	SuspT0      time.Time   // 凍結の行のある要求の最初の時刻のうち最も早いもの (ゼロは読めない)
	SuspT1      time.Time   // 同じく最も遅いもの
	SuspInvalid bool        // 凍結の行はあるが、値が形に合わない
	LockNoSusp  bool        // 罠の lock なのに、system の lock の凍結の行が無い (凍結の行が形に合わないときは数えない)
}

// readRequestRow は Insights の結果の 1 行を読む。読めない値・負の値・NaN は 0、大きすぎる値は上限に丸める。
//
// 決定: request_id の無い行の組 (null) は 1 段目の結果に 1 行として混ざる。その組だけ「行数 > request_id の付いた行数」になるので、
// そうなっている行からリクエストを 1 つ引く (リクエストではない)。その組の最初の行の数は「タグの無い最初の行」として別に残す。
func readRequestRow(r map[string]string) requestRow {
	clamp := func(s string) float64 { return math.Min(math.Floor(num(s)), maxRequestCount) }
	rr := requestRow{Requests: clamp(r[rlRequests]), Starts: clamp(r[rlStarts]), Status: strings.TrimSpace(r["status"]) != ""}
	if num(r[MetricLinesTotal]) > num(r[MetricLinesMatched]) {
		rr.Untagged = true
		if rr.Requests >= 1 {
			rr.Requests--
		}
	}
	readUserRow(r, &rr)
	return rr
}

// Hits はこの行のリクエストの数 (最初の行の数の和)。最初の行のあるリクエストの数より小さくならない。
func (rr requestRow) Hits() float64 { return rr.Requests * rr.Starts }

// add は rr を集計に足す。
func addRequestRow(st *collect.RequestStats, rr requestRow) {
	n := int64(rr.Requests)
	st.Total += n
	if rr.Starts >= 1 {
		st.Complete += n
		st.Starts += int64(rr.Hits())
		addUserRow(st, rr, int64(rr.Hits()))
	}
	if rr.Starts >= 2 {
		st.Reused += n
	}
	if rr.Status {
		st.WithStatus += n
	}
	if rr.Untagged {
		st.StartsUntagged += int64(rr.Starts)
	}
}

// requestStats は解釈率のクエリの結果から、リクエスト単位の集計を作る (req はこのソースの 1 段目の材料。ユーザー ID・auth を数えるかを決める)。
func requestStats(rows []map[string]string, expected float64, req *requestStage) collect.RequestStats {
	st := req.newStats(expected)
	for _, r := range rows {
		addRequestRow(&st, readRequestRow(r))
	}
	return st
}

// RequestProblem はリクエスト単位の集計が使えない理由 (RequestProblem*)。使えるなら空。
//
// 決定 (ADR 0051): request_id の異なりの数が最初の行の数の半分未満なら、鍵を取り違えている (時刻やホスト名の角括弧を鍵にして、
// 全部の行が少数の鍵にまとまった) とみなす。行の解釈率もまとめられた割合も高く出て、黙って数が壊れる形なので、ここで止める。
// 送る側が request_id を大量に使い回してもこの検査に当たるが、そのときも黙って数えずに失敗として報告に出す。
// 閾値 (半分) は実データで見直す。
func RequestProblem(st collect.RequestStats) string {
	if st.Total <= 0 {
		return ""
	}
	if st.Total*2 < st.Starts {
		return RequestProblemID
	}
	if rate, ok := st.CompleteRate(); ok && rate < st.Expected {
		return RequestProblemComplete
	}
	return ""
}

func (c *Collector) requestMismatch(reason string) error {
	rs := *c.stats.Requests
	rate, _ := rs.CompleteRate()
	details := map[string]any{
		"log_group": c.src.LogGroup, "format": c.src.Format, "reason": reason,
		"requests_total": rs.Total, "requests_complete": rs.Complete, "complete_rate": round(rate), "expected_complete_rate": rs.Expected,
		"request_starts": rs.Starts, "request_id_reused": rs.Reused,
	}
	err := fmt.Errorf("complete rate %.2f is below expected_complete_rate %.2f (format %s, %d/%d requests have the first line)", rate, rs.Expected, c.src.Format, rs.Complete, rs.Total)
	if reason == RequestProblemID {
		err = fmt.Errorf("%d distinct request ids for %d first lines (format %s): request.id seems to capture something else (e.g. the first bracket), or ids are heavily reused",
			rs.Total, rs.Starts, c.src.Format)
	}
	return &collect.Error{Code: collect.CodeFormatMismatch, Source: c.src.ID, Details: details, Err: err}
}

// queryEnd は範囲の終わり to の問い合わせの終わり。request_lines では max_duration だけ後ろに広げる (今より先には広げない)。
func (c *Collector) queryEnd(to time.Time) time.Time {
	if c.prof.req == nil || c.prof.req.margin <= 0 {
		return to
	}
	limit := c.Now()
	if limit.Before(to) {
		limit = to
	}
	if end := to.Add(c.prof.req.margin); end.Before(limit) {
		return end
	}
	return limit
}

// inRange は、最初の行の時刻の区切りが範囲の終わり以降の行 (余白の中で始まったリクエスト) を捨てる。
func inRange(rows []map[string]string, bin string, to time.Time) []map[string]string {
	if bin == "" {
		return rows
	}
	out := rows[:0:0]
	for _, r := range rows {
		if t, ok := parseBin(r[bin]); ok && !t.Before(to) {
			continue
		}
		out = append(out, r)
	}
	return out
}

func parseBin(s string) (time.Time, bool) {
	if t, ok := parseTime(s); ok {
		return t, true
	}
	if d, ok := parseDay(s); ok {
		t, err := time.Parse("2006-01-02", d)
		return t, err == nil
	}
	return time.Time{}, false
}

// epochMillis は 12〜14 桁の数字だけの値をエポックからのミリ秒として読む (2001 年〜5138 年)。
// 1 段目で作った時刻 (min(@timestamp) など) は、2 段目では時刻の型ではなく数として渡る。
func epochMillis(s string) (time.Time, bool) {
	if len(s) < 12 || len(s) > 14 {
		return time.Time{}, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return time.Time{}, false
		}
	}
	ms, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return time.Time{}, false
	}
	return time.UnixMilli(ms).UTC(), true
}

// RequestSummary.Kinds に出す、アプリが足す行の名前 (設定の項目の名前)。
const (
	KindNameUserID = "user_id"
	KindNameAuth   = "auth"
	KindNameSignup = "signup"
	KindNameTrap   = "trap"
	// KindNameSuspension は凍結の行 (request.suspension。ADR 0106 の 2 節)。
	KindNameSuspension = "suspension"
)

// KindCount は行の種類ごとの当たった行の数。
type KindCount struct {
	Name  string
	Lines int64
	// Loose はアプリが足す行 (user_id・auth・signup) の緩い形の数 (決まった書き出しを含む行。ADR 0098 の 1 節)。ほかの種類は -1。
	Loose int64
}

// RequestSummary は request_lines のソースの、ある範囲のまとめの結果 (doctor 用)。
type RequestSummary struct {
	Stats  collect.RequestStats
	Lines  int64 // 全行
	Tagged int64 // request_id の付いた行
	Kinds  []KindCount
}

// RequestSummary は [from, to) の行をリクエスト単位にまとめた結果を返す (解釈率のクエリを 1 本流す)。request_lines でなければ nil。
func (c *Collector) RequestSummary(ctx context.Context, from, to time.Time) (*RequestSummary, error) {
	if c.prof.req == nil {
		return nil, nil
	}
	rows, err := c.Query(ctx, HTTPLinesQuery(c.prof, c.checks), from, c.queryEnd(to))
	if err != nil {
		return nil, err
	}
	s := &RequestSummary{Stats: requestStats(rows, c.src.ExpectedCompleteRate, c.prof.req)}
	sum := func(col string) (n int64) {
		for _, r := range rows {
			n += int64(math.Min(num(r[col]), maxRequestCount))
		}
		return n
	}
	for i, name := range c.prof.req.kinds {
		s.Kinds = append(s.Kinds, KindCount{Name: name, Lines: sum(kindTotal(i)), Loose: -1})
	}
	// アプリが足す行 (ADR 0052・0098) も行の種類として数える。名前は設定の項目 (request.user_id / request.auth / request.signup)。緩い形の数を並べる
	app := func(name, col string, l looseLine) {
		s.Kinds = append(s.Kinds, KindCount{Name: name, Lines: sum(col), Loose: sum(l.total)})
	}
	if len(c.prof.req.userFields) > 0 {
		app(KindNameUserID, rlKindUser, looseUserLine)
	}
	if len(c.prof.req.authFields) > 0 {
		app(KindNameAuth, rlKindAuth, looseAuthLine)
	}
	if len(c.prof.req.signupFields) > 0 {
		app(KindNameSignup, rlKindSignup, looseSignupLine)
	}
	if len(c.prof.req.trapFields) > 0 {
		app(KindNameTrap, rlKindTrap, looseTrapLine)
	}
	if len(c.prof.req.suspFields) > 0 {
		app(KindNameSuspension, rlKindSusp, looseSuspLine)
	}
	for _, r := range rows {
		s.Lines += int64(math.Min(num(r[MetricLinesTotal]), maxRequestCount))
		s.Tagged += int64(math.Min(num(r[MetricLinesMatched]), maxRequestCount))
	}
	return s, nil
}

// Fields は前処理が取り出す項目 (ip / path を含む。request_lines だけ。doctor が「取れている項目」として出す)。
func (p Profile) Fields() []string {
	if p.req == nil {
		return nil
	}
	return append([]string{}, p.req.fields...)
}
