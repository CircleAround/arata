package cwlogs

import (
	"context"
	"fmt"
	"hash/fnv"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// write_repeat (ログインした利用者が同じ書き込みの口をくり返す動き。ADR 0151) の材料。クエリ A の結果に口の軸と列を足すだけで、クエリの本数も読む範囲も増やさない。
//
// 決定 (ADR 0151):
//   - 口 = POST・PUT・PATCH・DELETE のメソッド + 形を整えたパス。数字はクエリの中で落とし (Insights に正規表現の置き換えが無いので、文字どおりの replace を 10 個重ねる)、
//     UUID・長い 16 進などの残りは Go で :id に畳む。Go で畳む分は、クエリの結果の行を減らさない (対象ごとに行が割れたまま届く)
//   - 書き込みでない要求では口の列が無く、行は割れない。write_repeat を書かなければ A の文は 1 文字も変わらない
//   - 口ごとに割れた行は、今までの読み手 (user_inactive_access・user_multi_source・signup_burst・login_waf_risk・user_watch・trap_hit) に渡す前に足し戻す (mergeWriteSpans)。
//     口以外の軸が同じ行の、件数は和、最初と最後の時刻は最小と最大。足し戻した行は、口を足さない A の行と同じ
//   - 口は、部品の行に置く前に形を整える (normalizeWriteRows)。伏せるのは形で決まる区間だけ (UUID・長い 16 進・長い値・パスに使わない文字)。ふつうの語は残す
//   - 日の値に IP を残さない。口ごとの「1 利用者・1 時間の件数の最大」と「足切り以上の利用者の数の最大」は利用者の値も持たない (平常帯はこの 2 つで作る)。
//     線に届きうる (利用者, 口, 時) の組だけ、利用者の ID 付きで残す
//   - 異なる実パスの数は、送り元や部品をまたいで足せない (同じパスを 2 度数える)。同じ「数字を落とした形」の行の間では最大を取り、形の違う行の間で足す。
//     下限になるので、「対象が散っている」と見て重大度を下げる向きには倒れない
const (
	// MetricWriteRepeatPeak は key = 口。その日の、1 利用者・1 時間の件数の最大 (store_min 以上の口だけ。多い順に writeRepeatStoreTop まで)。
	MetricWriteRepeatPeak = "write_repeat_peak"
	// MetricWriteRepeatSubjects は key = 口。その日の、同じ時に subject_min 以上くり返した利用者の数の最大 (1 以上の口だけ)。
	MetricWriteRepeatSubjects = "write_repeat_subjects"
	// MetricWriteRepeatFloor は key = peak か subjects。その日の値に無い口をみなす値。peak は store_min (上位の数で切った日は、残した口の最小の値)。
	// subjects は 0 (切った日は、残した口の最小の値)。口を読んだ日には必ず出す (無い日は、口を読んでいない日)。
	MetricWriteRepeatFloor = "write_repeat_floor"
	// MetricWriteRepeatHour は key = <kind>:<id>|<時 00〜23>|<n か paths か s4 か s5>|<口>。件数が候補の下限 (config.WriteRepeat.CandidateMin) 以上の組だけ。
	// n は件数、paths は異なる実パスの数 (下限)、s4・s5 は 4xx・5xx の件数 (0 は出さない)。
	MetricWriteRepeatHour = "write_repeat_hour"
	// MetricWriteRepeatHoursRead は key = <時>。口の列のある A の部品を読んだ時の印。値は、行の上限で切れた時が 1、ほかは 0。
	MetricWriteRepeatHoursRead = "write_repeat_hours_read"
	// MetricWriteRepeatDropped は key = peak か subjects か hour。上限を超えて残さなかった数 (0 は出さない)。
	MetricWriteRepeatDropped = "write_repeat_dropped"
)

// write_repeat の日の値の key の部分。
const (
	WriteRepeatN      = "n"
	WriteRepeatPaths  = "paths"
	WriteRepeat4xx    = "s4"
	WriteRepeat5xx    = "s5"
	WriteRepeatPeakOf = "peak"
	WriteRepeatSubjOf = "subjects"
	WriteRepeatHourOf = "hour"
)

// 日ごとに残す数の上限。
const (
	writeRepeatStoreTop = 500  // 口
	writeRepeatHourTop  = 2000 // (利用者, 口, 時) の組
)

// A の、口の列。
const (
	activityWriteKey  = "a_wk" // 口 (クエリの結果では数字を落としただけの「<メソッド> <パス>」。部品の行では形を整えた口)
	activityWriteRaw  = "a_wr" // 数字を落とす前の「<メソッド> <パス>」(クエリの中だけ。writeKeyByQuery が false のときは軸)
	activityWritePath = "a_nd" // 異なる実パスの数
	activityWrite4xx  = "a_n4"
	activityWrite5xx  = "a_n5"
	// activityWriteHash は、形を整える前の口の短いハッシュ (部品の行だけ。異なる実パスの数を二重に数えないために、同じ形の行を見分ける)。
	activityWriteHash = "a_wh"
	// activityWriteRead は、口の列のある A で読んだ部品の印の行の列。
	activityWriteRead = "a_wr_read"
)

// writeKeyByQuery は、数字をクエリの中で落とすか (ADR 0151。本物の Insights で入れ子の replace が通ることを確かめた形)。
// false にすると、生の「<メソッド> <パス>」を軸にして持ち帰り、Go だけで畳む (文は短くなるが、結果の行は実パスの数だけ増える)。
// 読む側 (normalizeWriteRows) はどちらの形の行も読めるので、替えるのはここだけ。
var writeKeyByQuery = true

// writeKeyLines は A に足す行、集計の列、軸。
func writeKeyLines() (lines string, aggs []string, axis string) {
	lines = "\n| fields concat(method, \" \", path) as a_mp" +
		"\n| parse a_mp /^(?<" + activityWriteRaw + ">(?:" + strings.Join(config.WriteRepeatMethods, "|") + ") [^?#]*)/"
	axis = activityWriteRaw
	if writeKeyByQuery {
		expr := activityWriteRaw
		for d := '0'; d <= '9'; d++ {
			expr = "replace(" + expr + ",\"" + string(d) + "\",\"\")"
		}
		lines += "\n| fields " + expr + " as " + activityWriteKey
		aggs, axis = append(aggs, "count_distinct("+activityWriteRaw+") as "+activityWritePath), activityWriteKey
	}
	lines += "\n| parse status /^(?:(?<a_4>4)|(?<a_5>5))/"
	return lines, append(aggs, "count(a_4) as "+activityWrite4xx, "count(a_5) as "+activityWrite5xx), axis
}

// 口の形。
const (
	writeMaxSegments = config.WriteRepeatMaxSegments // これより深い区間は … にまとめる
	writeMaxRaw      = 2048                          // これより長い値は読まない
	writeID          = config.WriteRepeatID
	writeX           = config.WriteRepeatX
	writeMore        = "…"
)

// writeMaxEndpoint は口の長さの上限 (12 区間がどれも 64 文字の名前でも収まる)。
const writeMaxEndpoint = 1024

// ValidWriteEndpoint は s が形を整えた口か (部品の行と日の値の key も、ログ由来の値として読み直す)。数字・空白・日の値の区切り (|) を含まない。
// WriteEndpoint が ok で返した口は、必ずこれを通る (ファズで確かめる)。区間の形は WriteEndpoint と同じ関数で確かめる。
func ValidWriteEndpoint(s string) bool {
	if len(s) > writeMaxEndpoint {
		return false
	}
	method, path, ok := strings.Cut(s, " ")
	if !ok || !containsStr(config.WriteRepeatMethods, method) || !strings.HasPrefix(path, "/") {
		return false
	}
	if path == "/" {
		return true
	}
	segs := strings.Split(path[1:], "/")
	if n := len(segs); n == writeMaxSegments+1 && segs[n-1] == writeMore {
		segs = segs[:n-1]
	}
	if len(segs) > writeMaxSegments {
		return false
	}
	for _, seg := range segs {
		if seg != writeID && seg != writeX && (seg == "" || writeSegment(seg) != seg) {
			return false
		}
	}
	return true
}

// WriteEndpoint は「<メソッド> <パス>」(数字を落とす前でも後でもよい) を口にする。口にならない値 (メソッドが違う、/ で始まらない、長すぎる) は ok = false。
//
// 区間ごとの規則 (上から):
//  1. 空・数字だけ・UUID・数字を含む 16 文字以上の 16 進 → :id
//  2. 数字を落とした残りが、16 進の英字と - だけで - が 4 つ (数字を落とした UUID)、または 16 進の英字だけで 8 文字以上 → :id
//  3. パスに使わない文字 (英字と . _ ~ - の外。@・%・: など) を含む → :x
//  4. config.WriteRepeatMaxLiteral (24 文字) より長い → :x。ただし、英小文字の語を _ でつないだ名前 (各語 20 文字以下、全体 64 文字以下) は残す
//     (画面や操作の名前。伏せると、同じ階層の別々の口が 1 つに混ざり、行のパスも当たらない)
//  5. ほかは、数字を落とした文字のまま (ふつうの語は残す)
//
// 決定: 伏せるのは形で決まる区間だけ。短い英字だけのトークンや名前の区間は語と見分けられないので残る (playbook に書く)。
// 末尾が / のパス (/orders/) と、末尾が数字の ID のパス (/orders/123) は、クエリが数字を落とすと同じ文字になるので、どちらも /orders/:id にする。
func WriteEndpoint(raw string) (string, bool) {
	if len(raw) > writeMaxRaw {
		return "", false
	}
	method, path, ok := strings.Cut(raw, " ")
	if !ok || !containsStr(config.WriteRepeatMethods, method) || !strings.HasPrefix(path, "/") {
		return "", false
	}
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	if path == "/" {
		return method + " /", true
	}
	segs := strings.Split(path[1:], "/")
	var b strings.Builder
	b.WriteString(method + " ")
	for i, s := range segs {
		if i == writeMaxSegments {
			b.WriteString("/" + writeMore)
			break
		}
		b.WriteString("/" + writeSegment(s))
	}
	return b.String(), true
}

// writeSegment は 1 つの区間の形 (規則は config.WriteRepeatSegment。設定の行のパスの検査と同じ関数)。
func writeSegment(s string) string { return config.WriteRepeatSegment(s) }

// writeHash は、形を整える前の口の短いハッシュ (秘密を守るものではない。同じ形の行を見分ける印)。
func writeHash(raw string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(raw))
	return fmt.Sprintf("%08x", h.Sum32())
}

// normalizeWriteRows は、読んだ A の行の口を、部品に置く前に形を整える。口にならない値の行は、口の列を落とす (書き込みでない要求の行と同じ扱いになる)。
func normalizeWriteRows(rows []map[string]string) {
	for _, r := range rows {
		raw, has := r[activityWriteKey]
		if v, ok := r[activityWriteRaw]; ok {
			raw, has = v, true // 生のパスを持ち帰る形 (writeKeyByQuery が false)
			delete(r, activityWriteRaw)
		}
		if !has {
			continue
		}
		delete(r, activityWriteKey)
		if ep, ok := WriteEndpoint(raw); ok {
			r[activityWriteKey], r[activityWriteHash] = ep, writeHash(raw)
		}
	}
}

// writeCols は、口を足した A にだけある列 (足し戻した行からは落とす)。
var writeCols = []string{activityWriteKey, activityWriteRaw, activityWritePath, activityWrite4xx, activityWrite5xx, activityWriteHash, activityWriteRead, activityIPRead}

// mergeWriteSpans は、部品の行のうち口ごとに割れた行を足し戻す (口の列の無い部品は、そのまま返す)。
func mergeWriteSpans(spans []store.PartSpan) []store.PartSpan {
	out := make([]store.PartSpan, len(spans))
	for i, p := range spans {
		out[i] = store.PartSpan{Start: p.Start, Length: p.Length, Rows: mergeWriteRows(p.Rows)}
	}
	return out
}

// summedCol は、足し戻すときに和を取る列か (件数の列)。
func summedCol(k string) bool {
	return k == activityHits || k == "a_mark" || k == "a_rk" || k == activitySuspLines || strings.HasPrefix(k, "a_n_")
}

// mergeWriteRows は、口の列を除いた軸が同じ行を 1 つにする: 件数の列は和、a_t・a_tp は最小、a_t2 は最大。口の列は落とす。
// 口の列がどの行にも無ければ rows をそのまま返す (write_repeat を書かない設定では何も変えない)。
//
// 決定: 足し戻した行の順は、A の並べ替えと同じ「印の多い順」にし、同じ順位の中は最初の要求の早い順にする。
// 本物の Insights は同じ順位の中の順を決めていない。読み手のうち 2 つ (登録の ID の送り元、再設定の送り元) は、同じ分の中に同じ順位の行が 2 つ以上あると
// 「最初に来た行」を採るので、その答えは今も Insights の返す順に依っている。足し戻した後は、そこが「最初の要求の早い行」に決まる。
func mergeWriteRows(rows []map[string]string) []map[string]string {
	split := false
	for _, r := range rows {
		for _, k := range writeCols {
			if _, ok := r[k]; ok {
				split = true
			}
		}
	}
	if !split {
		return rows
	}
	type acc struct {
		row  map[string]string
		sums map[string]float64
		// noFirst は、通った数があるのに a_tp の読めない行が混ざったか (混ざれば a_tp を落とし、行の最初で決める側に戻す。ADR 0160)
		noFirst bool
	}
	byKey := map[string]*acc{}
	var order []*acc
	var keys []string
	for _, r := range rows {
		keys = keys[:0]
		for k := range r {
			if !summedCol(k) && k != "a_t" && k != "a_t2" && k != activityFirstPassed && !containsStr(writeCols, k) {
				keys = append(keys, k)
			}
		}
		if len(keys) == 1 && keys[0] == "t" && r[activityHits] == "" {
			continue // 口を読んだ印だけの行
		}
		sort.Strings(keys)
		var kb strings.Builder
		for _, k := range keys {
			kb.WriteString(k + "\x00" + r[k] + "\x00")
		}
		a := byKey[kb.String()]
		if a == nil {
			a = &acc{row: map[string]string{}, sums: map[string]float64{}}
			for _, k := range keys {
				a.row[k] = r[k]
			}
			byKey[kb.String()] = a
			order = append(order, a)
		}
		if _, ok := parseTime(r[activityFirstPassed]); !ok && num(r["a_n_ok"])+num(r["a_n_pr"]) > 0 {
			a.noFirst = true
		}
		for k, v := range r {
			switch {
			case summedCol(k):
				if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil && f >= 0 && !math.IsInf(f, 0) {
					a.sums[k] += f
				} else if _, ok := a.sums[k]; !ok && err != nil {
					a.row[k] = v // 数として読めない値は、そのまま渡す (読む側が捨てる)
				}
			case k == "a_t", k == activityFirstPassed:
				if cur, ok := a.row[k]; !ok || timeLess(v, cur) {
					a.row[k] = v
				}
			case k == "a_t2":
				if cur, ok := a.row[k]; !ok || timeLess(cur, v) {
					a.row[k] = v
				}
			}
		}
	}
	out := make([]map[string]string, len(order))
	rank := make([]float64, len(order))
	for i, a := range order {
		for k, v := range a.sums {
			a.row[k] = strconv.FormatFloat(v, 'f', -1, 64)
		}
		if a.noFirst {
			delete(a.row, activityFirstPassed)
		}
		out[i] = a.row
		if v, ok := a.sums["a_rk"]; ok {
			rank[i] = v
		} else {
			rank[i] = a.sums["a_mark"]
		}
	}
	idx := make([]int, len(out))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(x, y int) bool {
		i, j := idx[x], idx[y]
		if rank[i] != rank[j] {
			return rank[i] > rank[j]
		}
		return timeLess(out[i]["a_t"], out[j]["a_t"])
	})
	sorted := make([]map[string]string, len(out))
	for x, i := range idx {
		sorted[x] = out[i]
	}
	return sorted
}

// timeLess は時刻の文字列 a が b より前か。読めない値は、読める値より後ろに置く (読めない値どうしは文字の順)。
func timeLess(a, b string) bool {
	ta, okA := parseTime(a)
	tb, okB := parseTime(b)
	switch {
	case okA && okB:
		return ta.Before(tb)
	case okA != okB:
		return okA
	}
	return a < b
}

// writeCovered はこのソースの A に口の軸と列を足すか (config.Config.WriteRepeatSources と同じ条件)。
func (c *Collector) writeCovered() bool {
	return c.checks.WriteRepeat.Covers(c.src.ID) && c.checks.ActivitySource(c.src.ID) && c.prof.req != nil && c.prof.req.hasUserField("user_state") &&
		c.prof.Has("method") && c.prof.Has("path") && c.prof.Has("status")
}

func (c *Collector) activityWrite() bool {
	return c.selected[record.KindHTTPUserActivity] && c.writeCovered()
}

// writeRow は A の部品の 1 行から読んだ、口のある要求の数。
type writeRow struct {
	user, endpoint, hash string
	hour                 time.Time
	n, paths, s4, s5     float64
}

// readWriteRow は部品の行 raw を読む。利用者か口の読めない行、形の違う口の行は ok = false。数は件数を超えない (部品の行もログ由来の値として読む)。
func readWriteRow(raw map[string]string) (writeRow, bool) {
	ep := raw[activityWriteKey]
	if ep == "" || !ValidWriteEndpoint(ep) {
		return writeRow{}, false
	}
	r, ok := readActivityRow(raw)
	if !ok || r.user == "" {
		return writeRow{}, false
	}
	out := writeRow{user: r.user, endpoint: ep, hash: raw[activityWriteHash], hour: r.t.Truncate(time.Hour), n: r.n, paths: 1}
	if v := math.Floor(num(raw[activityWritePath])); v >= 1 {
		out.paths = math.Min(v, r.n)
	}
	if v := math.Floor(num(raw[activityWrite4xx])); v >= 1 {
		out.s4 = math.Min(v, r.n)
	}
	if v := math.Floor(num(raw[activityWrite5xx])); v >= 1 {
		out.s5 = math.Min(v, r.n-out.s4)
	}
	return out, true
}

type writeSlot struct {
	hour           time.Time
	user, endpoint string
}

type writeCount struct {
	n, s4, s5 float64
	paths     map[string]float64 // 形を整える前の口の印 → 異なる実パスの数 (行の間の最大)
}

func (v *writeCount) distinct() float64 {
	var d float64
	for _, p := range v.paths {
		d += p
	}
	return math.Max(1, math.Min(d, v.n))
}

// emitWriteRepeat は [from, to) の A の部品 spans (足し戻す前の行) から、口を読んだ時のある日の値を作る。
func (c *Collector) emitWriteRepeat(ctx context.Context, from, to time.Time, spans []store.PartSpan, sink collect.RecordSink) error {
	cfg := c.checks.WriteRepeat
	first := DayStart(from)
	read := map[time.Time]bool{} // 口を読んだ時 → 切れたか
	minutes := hourMinutes{}
	cells := map[writeSlot]*writeCount{}
	for _, p := range spans {
		h := p.Start.UTC().Truncate(time.Hour)
		if h.Before(first) || !h.Before(to) {
			continue
		}
		stamped, cut := false, false
		for _, raw := range p.Rows {
			stamped = stamped || raw[activityWriteRead] == "1"
			cut = cut || raw[activityTrunc] == "1"
		}
		if !stamped {
			continue // 口の列の無い旧い部品 (write_repeat を書く前に読んだ時)
		}
		read[h] = read[h] || cut
		minutes.add(p)
		for _, raw := range p.Rows {
			r, ok := readWriteRow(raw)
			if !ok || !r.hour.Equal(h) || cfg.Exempt(r.user, h.Format(record.DateLayout)) {
				continue
			}
			k := writeSlot{h, r.user, r.endpoint}
			v := cells[k]
			if v == nil {
				if len(cells) >= maxActivityUsers {
					continue
				}
				v = &writeCount{paths: map[string]float64{}}
				cells[k] = v
			}
			v.n, v.s4, v.s5 = math.Min(v.n+r.n, maxRequestCount), math.Min(v.s4+r.s4, maxRequestCount), math.Min(v.s5+r.s5, maxRequestCount)
			v.paths[r.hash] = math.Max(v.paths[r.hash], r.paths)
		}
	}
	return c.emitWriteCells(ctx, sink, writeUserNames, writeLines{cfg.SubjectMin, cfg.StoreMin, cfg.CandidateMin()}, first, to, read, minutes, cells)
}

// writeNames は、1 つの単位 (利用者・送り元) の日の値の名前。平常帯は単位ごとに別の名前で持つ (ADR 0154)。
type writeNames struct{ peak, subjects, floor, hour, read, dropped, minutes string }

var (
	writeUserNames = writeNames{MetricWriteRepeatPeak, MetricWriteRepeatSubjects, MetricWriteRepeatFloor, MetricWriteRepeatHour, MetricWriteRepeatHoursRead, MetricWriteRepeatDropped, MinutesWrite}
	writeIPNames   = writeNames{MetricWriteRepeatIPPeak, MetricWriteRepeatIPSubjects, MetricWriteRepeatIPFloor, MetricWriteRepeatIPHour, MetricWriteRepeatIPHoursRead, MetricWriteRepeatIPDropped, MinutesWriteIP}
)

// writeLines は日の値に残す線 (単位に依らず同じ意味)。
type writeLines struct {
	subjectMin, storeMin int
	candidateMin         float64
}

// emitWriteCells は、読んだ時 read と (単位の値, 口, 時) の件数 cells から、[first, to) の日の値を names の名前で出す。
func (c *Collector) emitWriteCells(ctx context.Context, sink collect.RecordSink, names writeNames, ln writeLines, first, to time.Time, read map[time.Time]bool, minutes hourMinutes, cells map[writeSlot]*writeCount) error {
	for d := first; d.Before(to); d = d.AddDate(0, 0, 1) {
		day := d.Format(record.DateLayout)
		emit := func(name, key string, v float64) error {
			return sink.Emit(ctx, record.Metric{Date: day, Source: c.src.ID, From: record.KindHTTPUserActivity, Metric: name, Key: key, Value: v})
		}
		readAny := false
		for h := d; h.Before(d.AddDate(0, 0, 1)); h = h.Add(time.Hour) {
			cut, ok := read[h]
			if !ok {
				continue
			}
			readAny = true
			mark := 0.0
			if cut {
				mark = 1
			}
			if err := emit(names.read, fmt.Sprintf("%02d", h.Hour()), mark); err != nil {
				return err
			}
		}
		if !readAny {
			continue
		}
		if err := minutes.emitDay(d, names.minutes, emit); err != nil {
			return err
		}
		peak := map[string]float64{}
		subjHour := map[string]map[time.Time]float64{}
		var cands []writeSlot
		for k, v := range cells {
			if !DayStart(k.hour).Equal(d) {
				continue
			}
			peak[k.endpoint] = math.Max(peak[k.endpoint], v.n)
			if v.n >= float64(ln.subjectMin) {
				if subjHour[k.endpoint] == nil {
					subjHour[k.endpoint] = map[time.Time]float64{}
				}
				subjHour[k.endpoint][k.hour]++
			}
			if v.n >= ln.candidateMin {
				cands = append(cands, k)
			}
		}
		for ep, v := range peak {
			if v < float64(ln.storeMin) {
				delete(peak, ep)
			}
		}
		subjects := map[string]float64{}
		for ep, hours := range subjHour {
			for _, n := range hours {
				subjects[ep] = math.Max(subjects[ep], n)
			}
		}
		for _, x := range []struct {
			metric, of string
			vals       map[string]float64
			floor      float64
		}{{names.peak, WriteRepeatPeakOf, peak, float64(ln.storeMin)}, {names.subjects, WriteRepeatSubjOf, subjects, 0}} {
			keys := topWriteKeys(x.vals, writeRepeatStoreTop)
			floor := x.floor
			for _, ep := range keys {
				if err := emit(x.metric, ep, x.vals[ep]); err != nil {
					return err
				}
			}
			if dropped := len(x.vals) - len(keys); dropped > 0 {
				// 切った日は、残した口の最小の値を「無い口」の値にする (下限とみなすと、落ちた口がふだんより低く見えて誤って鳴る)
				floor = x.vals[keys[len(keys)-1]]
				if err := emit(names.dropped, x.of, float64(dropped)); err != nil {
					return err
				}
			}
			if err := emit(names.floor, x.of, floor); err != nil {
				return err
			}
		}
		// 候補は件数の多い順 (同じなら時・利用者・口の順) に残す
		sort.Slice(cands, func(i, j int) bool {
			a, b := cands[i], cands[j]
			if x, y := cells[a].n, cells[b].n; x != y {
				return x > y
			}
			if !a.hour.Equal(b.hour) {
				return a.hour.Before(b.hour)
			}
			if a.user != b.user {
				return a.user < b.user
			}
			return a.endpoint < b.endpoint
		})
		if len(cands) > writeRepeatHourTop {
			if err := emit(names.dropped, WriteRepeatHourOf, float64(len(cands)-writeRepeatHourTop)); err != nil {
				return err
			}
			cands = cands[:writeRepeatHourTop]
		}
		for _, k := range cands {
			v := cells[k]
			key := func(part string) string {
				return k.user + "|" + fmt.Sprintf("%02d", k.hour.Hour()) + "|" + part + "|" + k.endpoint
			}
			if err := emit(names.hour, key(WriteRepeatN), v.n); err != nil {
				return err
			}
			if err := emit(names.hour, key(WriteRepeatPaths), v.distinct()); err != nil {
				return err
			}
			for _, x := range []struct {
				part string
				n    float64
			}{{WriteRepeat4xx, v.s4}, {WriteRepeat5xx, v.s5}} {
				if x.n > 0 {
					if err := emit(names.hour, key(x.part), x.n); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

// topWriteKeys は値の大きい順 (同じなら名前順) の、上から n 個の key。
func topWriteKeys(m map[string]float64, n int) []string {
	keys := sortedKeys(m)
	sort.SliceStable(keys, func(i, j int) bool { return m[keys[i]] > m[keys[j]] })
	if len(keys) > n {
		keys = keys[:n]
	}
	return keys
}
