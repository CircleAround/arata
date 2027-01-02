package cwlogs

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// query の番号 (user_id_enumeration.query_ids。ADR 0169) の材料。signup_waf に列を足して、送り元ごとの異なる値の数を部品ごとに作る。
//
// 決定:
//   - httpRequest.args を読むのは、この設定を書いた時の signup_waf だけ。口ごとに、書いた名前が在る印と、形 (queryIDValue) の合う値だけを取り出す
//   - 値が在るのは、Insights の応答から foldQueryIDs までのメモリーだけ。部分の行に置く前に、(送り元, 口) ごとの数にして列ごと捨てる。
//     値はログ・誤りの文・日の値・報告に出さない (テストで固定)
//   - 同時に、値で割れた行を足し戻し、query の番号のためだけに残した行を外す。残る行は、query_ids を書かない文の行と同じになる。
//     今までの読み手 (登録・罠・ログイン・見張り) は、書いたことに気付かない
//   - 部分の行に足す行は数の列 n を持たない (今までの読み手は readSignupWAFRow で読み飛ばす)
//   - 線と比べるのは、WAF が通した (ALLOW) 要求の値だけ。止めた分は件数だけを残す
//   - 部品には口ごとに、読んだ物 (入口と名前) の要約の印を残す。要約の違う・無い部品は「分からない」(読み直さない。読む量を増やさない)。
//     線 (min_distinct) は要約に入れない
const (
	// MetricQueryIDsPart は key = <送り元>|<部品の始まり HH:MM>|<部品の長さ (分)>|<項目>|<口>。項目は queryIDFields。
	MetricQueryIDsPart = "query_ids_part"
	// MetricQueryIDsPartRead は key = <HH:MM>|<分>|<口>。値は QueryIDs* のどれか。行が無ければ読んでいない。
	MetricQueryIDsPartRead = "query_ids_part_read"
	// MetricQueryIDsPartCut は key = <HH:MM>|<分>|<口>。store_top を超えて残さなかった送り元の、異なる値の数の最大。
	MetricQueryIDsPartCut = "query_ids_part_cut"
	// MetricQueryIDRequests は key = <口>|all か <口>|malformed。その日の、書いた名前の在る要求の数と、そのうち値の形の合わない数 (止めた要求も入る)。
	MetricQueryIDRequests = "query_id_requests"

	QueryIDsRead      = 0 // 読んだ
	QueryIDsCut       = 1 // 行の上限で query の番号の行が落ちた
	QueryIDsUndefined = 2 // 今の設定の口・名前で読んでいない

	QueryIDsAll       = "all"
	QueryIDsMalformed = "malformed"

	queryIDPost       = "sw_cpost" // 作成のパスへの POST (今までも残していた行の印に使う)
	queryIDLoginCount = "sl"       // ログインの POST の数の列 (上限で、query の番号の行より先に残す)

	// 部分の行の列
	qiEndpoint = "qi_ep"
	qiDef      = "qi_def" // 印の行だけが持つ
	qiCut      = "qi_cut"
	qiDistinct = "qi_n"
	qiRequests = "qi_rq"
	qiBad      = "qi_bad"
	qiStopped  = "qi_stop"
	qiFirst    = "qi_first" // 最初の要求の分 (UNIX 秒)
	qiLast     = "qi_last"
)

// queryIDValue は番号として数える値の形。クエリの捕獲と、Go の側の確かめの両方に使う。
const queryIDValue = `[0-9A-Za-z_-]{1,64}`

var queryIDValuePattern = regexp.MustCompile(`^` + queryIDValue + `$`)

func queryIDFlag(name string) string   { return "q_" + name }
func queryIDColumn(name string) string { return "qv_" + name }

// queryIDBody は口 e の入口の選択 (「<メソッド> <パス>」)。並びの順に依らない。
func queryIDBody(e config.QueryIDEndpoint) string {
	alts := make([]string, 0, len(e.Entries))
	for _, x := range e.Entries {
		alts = append(alts, entryBody(x, ""))
	}
	sort.Strings(alts)
	return strings.Join(alts, "|")
}

// queryIDDef は、口 e で読む物の要約 (線は入れない)。
func queryIDDef(e config.QueryIDEndpoint) string { return defOf([]string{queryIDBody(e), e.Param}) }

// queryIDParts は query_ids の列。書かない設定では空 (クエリは 1 文字も変わらない)。mp は sw_mp を前の部品が作ったか。
//
// 大小文字を問わないのは入口だけで、名前は区別する (別の名前の値を読まない)。同じ名前が 2 つ以上あれば、後ろの、形の合う値を取る。
func queryIDParts(eps []config.QueryIDEndpoint, mp bool) loginWAFParts {
	var out loginWAFParts
	if len(eps) == 0 {
		return out
	}
	if !mp {
		out.parse = append(out.parse, `| fields concat(method, " ", path) as sw_mp`)
	}
	out.parse = append(out.parse, `| fields concat(method, " ", path, "?", coalesce(httpRequest.args, "")) as sw_mq`)
	for _, e := range eps {
		body, flag, value := queryIDBody(e), "sw_"+queryIDFlag(e.Name), "sw_"+queryIDColumn(e.Name)
		out.parse = append(out.parse,
			`| parse sw_mq /^(?<`+flag+`>(?i:`+body+`))\?(?:.*&)?`+e.Param+`=/`,
			`| parse sw_mq /^(?i:`+body+`)\?(?:.*&)?`+e.Param+`=(?<`+value+`>`+queryIDValue+`)(?:&|$)/`)
		out.filter = append(out.filter, "ispresent("+flag+")")
		out.fields = append(out.fields, "ispresent("+flag+") as "+queryIDFlag(e.Name), value+" as "+queryIDColumn(e.Name))
		out.group = append(out.group, queryIDFlag(e.Name), queryIDColumn(e.Name))
	}
	return out
}

// queryIDSource は部品の中の (口, 送り元) の値。
type queryIDSource struct {
	values                      map[string]bool // この関数の中だけに在る
	requests, malformed, blocks float64
	first, last                 time.Time
}

// foldQueryIDs は、読んだ部品の行を部分の行に置く前に、番号を数に直して捨てる。返す行は、
//   - 今までの行 (query_ids を書かない文の結果と同じ行)
//   - 口ごとの印の行 (qi_def。切れた時は qi_cut も)
//   - (口, 送り元) ごとの数の行
//
// 行は「今までの行 → 足したログインの行 → query の番号だけの行」の順に並んで返る。番号だけの行が 1 つでも残っていれば、
// 上限で落ちたのは番号だけの行なので、今までの読み手には「切れた」と伝えない。
func foldQueryIDs(c config.Checks, start time.Time, rows []map[string]string, truncated bool) []map[string]string {
	eps := c.UserIDEnumeration.QueryEndpoints
	device, added := followupDevice(c), followupAdded(c)
	type key struct{ endpoint, ip string }
	found := map[key]*queryIDSource{}
	var out []map[string]string
	byKey := map[string]int{}
	onlyIDs := false // 番号だけの行が残っているか
	for _, r := range rows {
		onlyIDs = onlyIDs || !(num(r[followupOldCount]) >= 1) && !(num(r[queryIDLoginCount]) >= 1)
		mine := false
		for _, e := range eps {
			if !flagOn(r[queryIDFlag(e.Name)]) {
				continue
			}
			mine = true
			base, ok := readSignupWAFRow(r)
			if !ok || base.ip == "" {
				continue
			}
			k := key{e.Name, base.ip}
			s := found[k]
			if s == nil {
				s = &queryIDSource{values: map[string]bool{}}
				found[k] = s
			}
			if r["action"] != wafAllow {
				s.blocks = math.Min(s.blocks+base.n, maxRequestCount)
				continue
			}
			s.requests = math.Min(s.requests+base.n, maxRequestCount)
			if v := r[queryIDColumn(e.Name)]; queryIDValuePattern.MatchString(v) {
				s.values[v] = true
			} else {
				s.malformed = math.Min(s.malformed+base.n, maxRequestCount)
			}
			if s.first.IsZero() || base.t.Before(s.first) {
				s.first = base.t
			}
			if base.t.After(s.last) {
				s.last = base.t
			}
		}
		if mine && !keptWithoutQueryIDs(c, r, device) {
			continue
		}
		// 番号と印の列は、どの行からも落とす
		x := make(map[string]string, len(r))
		for k, v := range r {
			if !strings.HasPrefix(k, "q_") && !strings.HasPrefix(k, "qv_") && k != queryIDLoginCount && (added || k != followupOldCount) {
				x[k] = v
			}
		}
		id := axisKey(x)
		i, seen := byKey[id]
		if !seen {
			byKey[id] = len(out)
			out = append(out, x)
			continue
		}
		addCounts(out[i], x)
	}
	if truncated && !onlyIDs {
		// 今までの行 (か、足したログインの行) も落ちた
		name := wafSignupTrunc
		if added && anyWithoutOld(rows) {
			name = wafLoginCut
		}
		for _, r := range out {
			r[name] = "1"
			if added {
				r[wafLoginCut] = "1"
			}
		}
	}
	at := start.UTC().Format(partTimeLayout)
	for _, e := range eps {
		mark := map[string]string{"t": at, qiEndpoint: e.Name, qiDef: queryIDDef(e)}
		if truncated {
			mark[qiCut] = "1"
		}
		out = append(out, mark)
	}
	keys := make([]key, 0, len(found))
	for k := range found {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].endpoint != keys[j].endpoint {
			return keys[i].endpoint < keys[j].endpoint
		}
		return keys[i].ip < keys[j].ip
	})
	for _, k := range keys {
		s := found[k]
		r := map[string]string{"t": at, qiEndpoint: k.endpoint, "ip": k.ip, qiDistinct: strconv.Itoa(len(s.values)), qiRequests: formatCount(s.requests),
			qiBad: formatCount(s.malformed), qiStopped: formatCount(s.blocks)}
		if !s.first.IsZero() {
			r[qiFirst], r[qiLast] = strconv.FormatInt(s.first.Unix(), 10), strconv.FormatInt(s.last.Unix(), 10)
		}
		out = append(out, r)
	}
	return out
}

func formatCount(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }

func anyWithoutOld(rows []map[string]string) bool {
	for _, r := range rows {
		if !(num(r[followupOldCount]) >= 1) {
			return true
		}
	}
	return false
}

// keptWithoutQueryIDs は、番号の印の付いた行 r が、query_ids を書かない文でも残る行か (signupWAFQueryText の filter と同じ条件)。
func keptWithoutQueryIDs(c config.Checks, r map[string]string, device bool) bool {
	if flagOn(r["cp"]) && strings.EqualFold(r["method"], "POST") || flagOn(r["tp"]) {
		return true
	}
	if followupProxy(c) && len(followupProxyOf(r)) > 0 {
		return true
	}
	if c.LoginWAFRisk.Enabled() {
		if flagOn(r[loginPostColumn]) {
			if device {
				return true
			}
			for _, l := range c.LoginWAFRisk.Labels {
				if num(r[signupWAFColumn(l)]) >= 1 {
					return true
				}
			}
		}
		for _, kind := range config.LoginWAFKinds {
			if flagOn(r[loginWAFColumns[kind]]) {
				return true
			}
		}
	}
	if c.UserWatch.CountsWAF() {
		for _, a := range c.UserWatch.WAFActions {
			if flagOn(r[watchWAFColumn(a.Name)]) {
				return true
			}
		}
	}
	return false
}

// countColumn は、行を足し戻す時に足す列 (要求の数・ラベルの数・今までの行の数・踏み台の回線の印の数)。ほかの列は行の軸。
func countColumn(name string) bool {
	return name == "n" || name == followupOldCount || name == followupProxyCount || strings.HasPrefix(name, "rl_")
}

// axisKey は行の軸の値 (足す列を除いた全部)。
func axisKey(r map[string]string) string {
	var b strings.Builder
	for _, k := range sortedKeys(r) {
		if !countColumn(k) {
			b.WriteString(k + "\x00" + r[k] + "\x01")
		}
	}
	return b.String()
}

// addCounts は r の数を dst に足す。どちらにも無い列は作らない (Insights は 0 件の列を返さない)。
func addCounts(dst, r map[string]string) {
	for k, v := range r {
		if countColumn(k) {
			if old, ok := dst[k]; ok {
				v = formatCount(math.Min(num(old)+num(v), maxRequestCount))
			}
			dst[k] = v
		}
	}
}

// QueryIDPart は部品 1 つの、(送り元, 口) の値。IDs は WAF が通した要求の、異なる値の数。
type QueryIDPart struct {
	UserIDPart
	Malformed float64 // 値の形の合わない要求の数 (通した分)
	Stopped   float64 // WAF が止めた要求の数
}

// queryIDTime は分の単位の UNIX 秒。last は、その分の終わりに倒す (窓に掛かる側)。
func queryIDTime(s string, last bool) time.Time {
	v := num(s)
	if !(v > 0) || v > 1e11 {
		return time.Time{}
	}
	t := time.Unix(int64(v), 0).UTC()
	if last {
		t = t.Add(59 * time.Second)
	}
	return t
}

// readQueryIDSpan は部品の、口 e の行を読む (送り元 → 値)。mark は QueryIDs* のどれか。置いた行も信用せず、形を確かめ直す (ADR 0037)。
func readQueryIDSpan(s store.PartSpan, e config.QueryIDEndpoint) (rows map[string]QueryIDPart, mark int) {
	mark, def := QueryIDsUndefined, queryIDDef(e)
	for _, r := range s.Rows {
		if r[qiEndpoint] == e.Name && r[qiDef] == def {
			mark = QueryIDsRead
			if r[qiCut] == "1" {
				mark = QueryIDsCut
			}
		}
	}
	if mark == QueryIDsUndefined {
		return nil, mark
	}
	rows = map[string]QueryIDPart{}
	for _, r := range s.Rows {
		if r[qiEndpoint] != e.Name || r[qiDef] != "" {
			continue
		}
		a, err := netip.ParseAddr(r["ip"])
		if err != nil || a.Zone() != "" {
			continue
		}
		p := QueryIDPart{UserIDPart: UserIDPart{Start: s.Start.UTC(), Minutes: int(s.Length / time.Minute), Requests: nonNeg(r, qiRequests),
			First: queryIDTime(r[qiFirst], false), Last: queryIDTime(r[qiLast], true)}, Stopped: nonNeg(r, qiStopped)}
		p.IDs, p.Malformed = math.Min(nonNeg(r, qiDistinct), p.Requests), math.Min(nonNeg(r, qiBad), p.Requests)
		p.First, p.Last = p.bounds()
		rows[a.Unmap().String()] = p
	}
	return rows, mark
}

// emitQueryIDs は [from, to) の部品から、query の番号の日の値を作る。
func (c *Collector) emitQueryIDs(ctx context.Context, from, to time.Time, sink collect.RecordSink) error {
	ue := c.checks.UserIDEnumeration
	if !ue.CountsQueryIDs() {
		return nil
	}
	spans, err := c.Parts.PartSpans(ctx, c.src.ID, WAFSignupPartsQuery, from, to)
	if err != nil {
		return err
	}
	emit := func(day, name, key string, v float64) error {
		return sink.Emit(ctx, record.Metric{Date: day, Source: c.src.ID, From: record.KindWAFSignup, Metric: name, Key: key, Value: v})
	}
	for _, e := range ue.QueryEndpoints {
		if err := emitQueryIDEndpoint(spans, e, ue.StoreTop, emit); err != nil {
			return err
		}
	}
	return nil
}

func emitQueryIDEndpoint(spans []store.PartSpan, e config.QueryIDEndpoint, top int, emit func(day, name, key string, v float64) error) error {
	type part struct {
		day, at string
		rows    map[string]QueryIDPart
	}
	var parts []part
	byIP := map[string][]UserIDPart{}
	all, bad := map[string]float64{}, map[string]float64{}
	for _, s := range spans {
		if s.Length != time.Hour && s.Length != store.PartQuarter {
			continue
		}
		start := s.Start.UTC()
		p := part{day: start.Format(record.DateLayout), at: fmt.Sprintf("%s|%d", start.Format("15:04"), int(s.Length/time.Minute))}
		rows, mark := readQueryIDSpan(s, e)
		if err := emit(p.day, MetricQueryIDsPartRead, p.at+"|"+e.Name, float64(mark)); err != nil {
			return err
		}
		if mark == QueryIDsUndefined {
			continue
		}
		p.rows = rows
		parts = append(parts, p)
		all[p.day] += 0
		for ip, x := range rows {
			all[p.day] += x.Requests + x.Stopped
			bad[p.day] += x.Malformed
			if x.IDs >= 1 {
				byIP[ip] = append(byIP[ip], x.UserIDPart)
			}
		}
	}
	for _, day := range sortedKeys(all) {
		for _, x := range []struct {
			key string
			v   float64
		}{{QueryIDsAll, all[day]}, {QueryIDsMalformed, bad[day]}} {
			if err := emit(day, MetricQueryIDRequests, e.Name+"|"+x.key, x.v); err != nil {
				return err
			}
		}
	}
	near := map[string]bool{} // どれかの窓の上限が線に届く送り元だけを残す
	for ip, ps := range byIP {
		for _, w := range UserIDWindows(ps) {
			if w.Upper >= e.MinDistinct {
				near[ip] = true
				break
			}
		}
	}
	for _, p := range parts {
		ids := map[string]float64{}
		for ip, x := range p.rows {
			if near[ip] && x.IDs >= 1 {
				ids[ip] = x.IDs
			}
		}
		kept := topKeysMin(ids, 1, len(ids))
		if len(kept) > top {
			if err := emit(p.day, MetricQueryIDsPartCut, p.at+"|"+e.Name, ids[kept[top]]); err != nil {
				return err
			}
			kept = kept[:top]
		}
		for _, ip := range kept {
			x := p.rows[ip]
			for _, f := range []struct {
				name string
				v    float64
			}{{userIDPartN, x.IDs}, {userIDPartRequests, x.Requests}, {queryIDPartBad, x.Malformed}, {queryIDPartStopped, x.Stopped},
				{userIDPartFirst, float64(x.First.Unix())}, {userIDPartLast, float64(x.Last.Unix())}} {
				if err := emit(p.day, MetricQueryIDsPart, strings.Join([]string{ip, p.at, f.name, e.Name}, "|"), f.v); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// query_ids_part の、user_ids_part に無い項目。
const (
	queryIDPartBad     = "bad"
	queryIDPartStopped = "stop"
)

// QueryIDPartKey は query_ids_part の key を分けたもの。
type QueryIDPartKey struct {
	IP, At   string // 送り元、<HH:MM>|<分>
	field    string
	Endpoint string
}

// ParseQueryIDPartKey は query_ids_part の key を読む。形の違う key は ok = false (ストアの値は信用しない)。At の中身は読む側が確かめる。
func ParseQueryIDPartKey(key string) (QueryIDPartKey, bool) {
	f := strings.Split(key, "|")
	if len(f) != 5 || f[4] == "" {
		return QueryIDPartKey{}, false
	}
	if a, err := netip.ParseAddr(f[0]); err != nil || a.Zone() != "" || a.Unmap().String() != f[0] {
		return QueryIDPartKey{}, false
	}
	switch f[3] {
	case userIDPartN, userIDPartRequests, queryIDPartBad, queryIDPartStopped, userIDPartFirst, userIDPartLast:
	default:
		return QueryIDPartKey{}, false
	}
	return QueryIDPartKey{IP: f[0], At: f[1] + "|" + f[2], field: f[3], Endpoint: f[4]}, true
}

// Set は key の項目の値を p に入れる。数でない・負の値は 0 にする。
func (k QueryIDPartKey) Set(p *QueryIDPart, v float64) {
	if !(v > 0) {
		v = 0
	}
	switch k.field {
	case queryIDPartBad:
		p.Malformed = math.Min(v, maxRequestCount)
	case queryIDPartStopped:
		p.Stopped = math.Min(v, maxRequestCount)
	default:
		UserIDPartKey{field: k.field}.Set(&p.UserIDPart, v)
	}
}
