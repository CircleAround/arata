package cwlogs

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/ipranges"
	"github.com/CircleAround/arata/internal/record"
)

// 送り元ごとの宛先の数 (dest_fanout の材料。ADR 0117 の 2 節・4 節・9 節)。クエリ D。
//
// アプリが足す dest の行 (`dest op=<入口> h=<鍵付きのハッシュの先頭 16 ビット (16 進 4 桁)>`) を、request_lines の 1 段目で要求にまとめ、
// (1 分, 送り元, 入口, 宛先の値) ごとに数える。arata はメールアドレスも鍵も持たない。
//
// 決定:
//   - D は利用者を読まない (actor・auth の行を parse しない)。dest の行の parse は D の前処理にだけ置き、ほかのクエリ (解釈率・A など) を変えない
//   - クエリ A に混ぜない (列挙の時に宛先の数だけ行が増え、A の行の上限を user_inactive_access・user_multi_source と取り合うため。ADR 0117 の 4 節)
//   - B・C と同じく、時の単位で続きから読み、時ごとの結果を metric_parts に (source, dest_rows, 部品) で置く (宛先の値はここにだけ残る。
//     retention.metric_parts で消える。raw にも日の値にも書かない)
//   - 1 つの要求に dest の行が 2 つ以上あれば宛先を数えず dest_multi に数える (形の崩れ・入力で作った行)。値の形 (入口は小文字と _ の 32 文字まで、
//     宛先は 16 進 4 桁) に合わない行は dest_invalid、数えない入口 (dest_fanout.ops に無い) は dest_other_op に数える
//   - 窓は 60 分で、部品の長さの格子の上を滑らせる (ADR 0101 の 2 節・0112 の 4 節と同じ)。窓の中の宛先の値の和集合の大きさを数える (正確。
//     部品をまたいで足せる)。入口はまたいで 1 つに数える (同じ宛先への申し込みと再送は 1)。日をまたぐ窓は始まりの日に数える
//   - 送り元は netip の正規の形。まとまり (IPv4 の /24・IPv6 の /64) は 2 つ目の系列で、窓の中の IP が 2 つ以上の窓だけを見る。
//     まとまりに入れない送り元 (allowlist の source_ips・shared_sources・中継の出口) は engine が DestGroup で外す (ADR 0117 の 5 節)
//   - 日の値に残す送り元は、窓の最大の宛先の数が destStoreMin 以上のものだけ (ふだんの送り元は残らない。ADR 0117 の 9 節)。宛先の値は日の値に入れない
const (
	// DestPartsQuery は D の名前 (部分の行のクエリの名前)。
	DestPartsQuery = "dest_rows"
	// destWindow は宛先の数を数える窓の長さ (ADR 0117 の 4 節)。
	destWindow = time.Hour
	// destStoreMin は日の値に残す窓の最大の宛先の数の下限。destStoreTop は日ごとに残す送り元・まとまりの数 (多い順)。
	destStoreMin = 2
	destStoreTop = 200
	// destCount は D の件数の列。destTrunc は行の上限に当たった部品の行に書き添える印。
	destCount = "d_n"
	destTrunc = "d_trunc"
	// 1 段目の列。rlDestLines は 1 つの request_id の dest の行の数、rlDests はそのうち 2 つの値が形に合った行の数、rlDest は形に合った最後の組
	rlDestFlag  = "rl_kd"
	rlDestLines = "rl_dest_lines"
	rlDests     = "rl_dests"
	rlDest      = "rl_dest"
	rlDestRaw   = rlPrefix + "dp"
	// 値の形 (Insights の中と Go の両方で当てる。FuzzDestRows)
	destOpPattern   = `[a-z_]{1,32}`
	destHashPattern = `[0-9a-f]{4}`
)

// dest_fanout の日の値 (From は http_dest)。key の <ip> は送り元 (netip の正規の形)、<group> はまとまり (/24・/64)。宛先の値は入れない。
const (
	MetricDestHours            = "dest_hours"              // key なし。その日のうち、D の部品を読んだ時の数
	MetricDestTruncated        = "dest_truncated"          // key なし。その日の、行の上限に当たった部品の数 (宛先の数は少なめ)
	MetricDestRequests         = "dest_requests"           // key = <入口>。その日の、数えた dest の行のある要求の数 (ops の全部。0 も出す)
	MetricDestOtherOp          = "dest_other_op"           // key なし。数えない入口 (ops に無い) の要求の数
	MetricDestInvalid          = "dest_invalid"            // key なし。値の形の合わない dest の行の要求の数
	MetricDestMulti            = "dest_multi"              // key なし。1 つの要求に dest の行が 2 つ以上あった要求の数
	MetricDestDropped          = "dest_dropped"            // key なし。destStoreTop を超えて残さなかった送り元とまとまりの数
	MetricDestWindowMax        = "dest_window_max"         // key = <ip>。その日に始まる窓の最大の宛先の数 (destStoreMin 以上だけ)
	MetricDestWindowAt         = "dest_window_at"          // key = <ip>。最大になった窓の始まり (UNIX 秒。同じ最大なら早い方)
	MetricDestWindowRequests   = "dest_window_requests"    // key = <ip>。その窓の要求の数
	MetricDestWindowOp         = "dest_window_op"          // key = <ip>|<入口>。その窓の入口ごとの宛先の数
	MetricDestWindowOpRequests = "dest_window_op_requests" // key = <ip>|<入口>。その窓の入口ごとの要求の数
	MetricDestGroupWindowMax   = "dest_group_window_max"   // #nosec G101 -- 日の値の名前で、秘密の値は含まない。key = <group>。その日に始まる、IP が 2 つ以上の窓の最大の宛先の数 (destStoreMin 以上だけ)
	MetricDestGroupWindowAt    = "dest_group_window_at"    // #nosec G101 -- 日の値の名前で、秘密の値は含まない。key = <group>。最大になった窓の始まり (UNIX 秒)
	MetricDestGroupWindowIPs   = "dest_group_window_ips"   // #nosec G101 -- 日の値の名前で、秘密の値は含まない。key = <group>。その窓の送り元の IP の数
)

// DestQuery は D。request_lines でない・送り元を取り出さない・request.dest の無い形式なら誤り (config check が先に止める)。
func DestQuery(p Profile, r *config.Request) (MergedQuery, error) {
	if p.req == nil || r == nil {
		return MergedQuery{}, errors.New("dest_rows: the source is not request_lines")
	}
	if !p.Has("ip") {
		return MergedQuery{}, errors.New("dest_rows: the source does not extract ip")
	}
	g, err := r.DestGroups()
	if err != nil {
		return MergedQuery{}, err
	}
	if len(g) == 0 {
		return MergedQuery{}, errors.New("dest_rows: the source has no request.dest")
	}
	// dest の行の印と、2 つの値を同じ行の組として取る (どちらかが形に合わなければ組にならない。罠の行と同じ形)。
	// 行末の $ は括弧の外に置く (actor・auth と同じ。config が「$ で終わる」ことを確かめている)
	pd := p
	pd.Prelude += "\n| parse @message /(?<" + rlDestFlag + ">" + escapeSlashes(prefixCaptures(strings.TrimSuffix(r.Dest.Regex, "$"), rlPrefix)) + ")$/" +
		"\n| fields concat(coalesce(" + rlPrefix + "dest_op, \"\"), \" \", coalesce(" + rlPrefix + "dest_h, \"\")) as " + rlDestRaw +
		"\n| parse " + rlDestRaw + " /^(?<" + rlValid + "dest>" + destOpPattern + " " + destHashPattern + ")$/"
	var b strings.Builder
	b.WriteString(pd.head("1m", "t", "", nil, false, false, false, noPaths,
		"count("+rlDestFlag+") as "+rlDestLines, "count("+rlValid+"dest) as "+rlDests, "latest("+rlValid+"dest) as "+rlDest))
	b.WriteString("\n| filter " + rlDestLines + " > 0")
	b.WriteString("\n| parse " + rlDest + " /^(?<dest_op>" + destOpPattern + ") (?<dest_h>" + destHashPattern + ")$/")
	b.WriteString("\n| stats " + p.count() + " as " + destCount + " by t, ip, dest_op, dest_h, " + rlDestLines + ", " + rlDests)
	b.WriteString("\n| sort " + destCount + " desc")
	b.WriteString("\n| limit " + fmt.Sprint(MaxRows))
	return MergedQuery{Name: DestPartsQuery, Query: b.String(), Metrics: []string{MetricDestWindowMax}, Bin: p.binName("t")}, nil
}

// destCovered はこのソースで dest の行を数える設定か。
func (c *Collector) destCovered() bool {
	return c.prof.req != nil && c.src.Request != nil && c.src.Request.Dest != nil && c.checks.DestFanout.Covers(c.src.ID)
}

// destSelected は D を流すか (プロファイルが http_dest を求めたときだけ。collect・init は流さない)。
func (c *Collector) destSelected() bool {
	return c.selected[record.KindHTTPDest] && c.destCovered()
}

// DestTruncated は直近の Collect で、D が行数の上限に当たった時があったか。
func (c *Collector) DestTruncated() bool { return c.destTruncated }

// annotateDest は、行の上限に当たった部品の行に印を書き添える (部分の行に置く前)。
func annotateDest(_ context.Context, _ time.Time, rows []map[string]string, truncated bool) error {
	if truncated {
		for _, r := range rows {
			r[destTrunc] = "1"
		}
	}
	return nil
}

// defaultDestGroup は送り元のまとまり (IPv4 の /24・IPv6 の /64。中継の出口を引かない)。DestGroup が nil のときに使う。
func defaultDestGroup(ip netip.Addr, _ time.Time) (string, bool) {
	g := (*ipranges.Table)(nil).SourceGroup(ip)
	return g, g != ""
}

// destGroupOf はまとまりの数え方 (engine が渡した DestGroup、無ければ /24・/64)。
func (c *Collector) destGroupOf() func(netip.Addr, time.Time) (string, bool) {
	if c.DestGroup != nil {
		return c.DestGroup
	}
	return defaultDestGroup
}

// collectDest は D の読んでいない時を部品ずつ読んで部分の行に残し、読んだ日 (とその前の日) の日の値を作り直す。
func (c *Collector) collectDest(ctx context.Context, w collect.Window, sink collect.RecordSink) error {
	c.destTruncated = false
	if c.Parts == nil {
		return &collect.Error{Code: collect.CodeCollectFailed, Source: c.src.ID, Err: errors.New("dest_rows: no store for the hourly parts")}
	}
	q, err := DestQuery(c.prof, c.src.Request)
	if err != nil {
		return &collect.Error{Code: collect.CodeCollectFailed, Source: c.src.ID, Err: err}
	}
	first, to, err := c.readPartHours(ctx, w, q, &c.destTruncated, annotateDest)
	if err != nil || first.IsZero() {
		return err
	}
	from := DayStart(first).AddDate(0, 0, -1)
	rows, _, err := c.Parts.Parts(ctx, c.src.ID, DestPartsQuery, from, to)
	if err != nil {
		return err
	}
	ops := c.checks.DestFanout.Ops
	grid := c.src.PartLength()
	days := destDays(readDestRows(rows, ops), grid, c.destGroupOf())
	truncated := map[string]map[time.Time]bool{}
	for _, r := range rows {
		if r[destTrunc] == "" {
			continue
		}
		if t, ok := parseTime(r["t"]); ok {
			day := t.Format(record.DateLayout)
			if truncated[day] == nil {
				truncated[day] = map[time.Time]bool{}
			}
			truncated[day][t.Truncate(grid)] = true
		}
	}
	emit := func(day, name, key string, v float64) error {
		return sink.Emit(ctx, record.Metric{Date: day, Source: c.src.ID, From: record.KindHTTPDest, Metric: name, Key: key, Value: v})
	}
	for d := DayStart(from); d.Before(to); d = d.AddDate(0, 0, 1) {
		_, hours, err := c.Parts.Parts(ctx, c.src.ID, DestPartsQuery, d, d.AddDate(0, 0, 1))
		if err != nil {
			return err
		}
		if hours == 0 {
			continue // 読んでいない日は値を出さない (0 と取り違えない)
		}
		day := d.Format(record.DateLayout)
		v := days[day]
		if v == nil {
			v = newDestDayVal()
		}
		for _, m := range []struct {
			name string
			v    float64
		}{{MetricDestHours, float64(hours)}, {MetricDestTruncated, float64(len(truncated[day]))}, {MetricDestOtherOp, v.other}, {MetricDestInvalid, v.invalid}, {MetricDestMulti, v.multi}} {
			if err := emit(day, m.name, "", m.v); err != nil {
				return err
			}
		}
		for _, op := range ops {
			if err := emit(day, MetricDestRequests, op, v.requests[op]); err != nil {
				return err
			}
		}
		ips, dropIPs := topDestKeys(v.ips)
		groups, dropGroups := topDestKeys(v.groups)
		if dropped := dropIPs + dropGroups; dropped > 0 {
			if err := emit(day, MetricDestDropped, "", float64(dropped)); err != nil {
				return err
			}
		}
		for _, ip := range ips {
			win := v.ips[ip]
			for _, m := range []struct {
				name string
				v    float64
			}{{MetricDestWindowMax, win.max}, {MetricDestWindowAt, float64(win.at.Unix())}, {MetricDestWindowRequests, win.requests}} {
				if err := emit(day, m.name, ip, m.v); err != nil {
					return err
				}
			}
			for _, op := range sortedKeys(win.opDests) {
				if err := emit(day, MetricDestWindowOp, ip+"|"+op, win.opDests[op]); err != nil {
					return err
				}
				if err := emit(day, MetricDestWindowOpRequests, ip+"|"+op, win.opRequests[op]); err != nil {
					return err
				}
			}
		}
		for _, g := range groups {
			win := v.groups[g]
			for _, m := range []struct {
				name string
				v    float64
			}{{MetricDestGroupWindowMax, win.max}, {MetricDestGroupWindowAt, float64(win.at.Unix())}, {MetricDestGroupWindowIPs, float64(win.ips)}} {
				if err := emit(day, m.name, g, m.v); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// destState は D の行の分け方。
type destState int

const (
	destValid   destState = iota + 1 // 数える入口と形に合った宛先の値
	destOtherOp                      // 形に合うが、数えない入口
	destInvalid                      // 値の形が合わない (1 つの要求に 1 行)
	destMulti                        // 1 つの要求に dest の行が 2 つ以上
)

// destRow は D の 1 行 (分, 送り元, 入口, 宛先の値, 要求の数)。destValid と destOtherOp のときだけ op と h がある。
type destRow struct {
	t     time.Time
	ip    netip.Addr
	op, h string
	n     float64
	state destState
}

// validDestHash は宛先の値の形 (16 進の小文字 4 桁) か。
func validDestHash(s string) bool {
	if len(s) != 4 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// readDestRows は D の結果の行を読む。Insights の結果は信用しない入力 (ADR 0037): 時刻・送り元・数の読めない行、dest の行の無い行は捨てる。
// 数は上限で丸める。IPv4 に写した IPv6 は IPv4 にする。ゾーン付きの送り元は読まない。
func readDestRows(rows []map[string]string, ops []string) []destRow {
	var out []destRow
	for _, r := range rows {
		t, ok := parseTime(r["t"])
		if !ok {
			continue
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(r["ip"]))
		if err != nil || ip.Zone() != "" {
			continue
		}
		n := math.Min(math.Floor(num(r[destCount])), maxRequestCount)
		lines := math.Floor(num(r[rlDestLines]))
		if !(n >= 1) || !(lines >= 1) {
			continue
		}
		d := destRow{t: t.UTC().Truncate(time.Minute), ip: ip.Unmap(), n: n}
		op, h := r["dest_op"], r["dest_h"]
		switch {
		case lines >= 2:
			d.state = destMulti
		case num(r[rlDests]) == 1 && config.ValidDestOp(op) && validDestHash(h):
			d.op, d.h, d.state = op, h, destOtherOp
			if containsStr(ops, op) {
				d.state = destValid
			}
		default:
			d.state = destInvalid
		}
		out = append(out, d)
	}
	return out
}

// destWin は送り元 1 つの、最大の窓の値。
type destWin struct {
	max, requests       float64
	at                  time.Time
	opDests, opRequests map[string]float64
}

// destGroupWin はまとまり 1 つの、最大の窓の値 (窓の中の IP が 2 つ以上の窓だけ)。
type destGroupWin struct {
	max float64
	at  time.Time
	ips int
}

// destDayVal はある日の値。
type destDayVal struct {
	requests              map[string]float64 // 入口 → 数えた要求の数
	other, invalid, multi float64
	ips                   map[string]*destWin
	groups                map[string]*destGroupWin
}

func newDestDayVal() *destDayVal {
	return &destDayVal{requests: map[string]float64{}, ips: map[string]*destWin{}, groups: map[string]*destGroupWin{}}
}

// destDays は D の行から、日 → その日の値を作る。窓は 60 分で、始まりは grid (部品の長さ) の格子。日をまたぐ窓は始まりの日に数える。
// group は送り元のまとまり (ok = false ならまとまりに入れない。nil なら入れない)。
func destDays(rows []destRow, grid time.Duration, group func(netip.Addr, time.Time) (string, bool)) map[string]*destDayVal {
	out := map[string]*destDayVal{}
	get := func(day string) *destDayVal {
		v := out[day]
		if v == nil {
			v = newDestDayVal()
			out[day] = v
		}
		return v
	}
	type ipKey struct {
		ip    string
		start time.Time
	}
	type ipAcc struct {
		dests      map[string]bool
		requests   float64
		opDests    map[string]map[string]bool
		opRequests map[string]float64
	}
	type groupAcc struct {
		dests map[string]bool
		ips   map[string]bool
	}
	ipWins := map[ipKey]*ipAcc{}
	groupWins := map[ipKey]*groupAcc{}
	for _, d := range rows {
		v := get(d.t.Format(record.DateLayout))
		switch d.state {
		case destOtherOp:
			v.other = math.Min(v.other+d.n, maxRequestCount)
			continue
		case destInvalid:
			v.invalid = math.Min(v.invalid+d.n, maxRequestCount)
			continue
		case destMulti:
			v.multi = math.Min(v.multi+d.n, maxRequestCount)
			continue
		case destValid:
		default:
			continue
		}
		v.requests[d.op] = math.Min(v.requests[d.op]+d.n, maxRequestCount)
		ip := d.ip.String()
		g, inGroup := "", false
		if group != nil {
			g, inGroup = group(d.ip, d.t)
		}
		for s := d.t.Truncate(grid); s.After(d.t.Add(-destWindow)); s = s.Add(-grid) {
			k := ipKey{ip, s}
			a := ipWins[k]
			if a == nil {
				a = &ipAcc{dests: map[string]bool{}, opDests: map[string]map[string]bool{}, opRequests: map[string]float64{}}
				ipWins[k] = a
			}
			a.dests[d.h] = true
			a.requests = math.Min(a.requests+d.n, maxRequestCount)
			if a.opDests[d.op] == nil {
				a.opDests[d.op] = map[string]bool{}
			}
			a.opDests[d.op][d.h] = true
			a.opRequests[d.op] = math.Min(a.opRequests[d.op]+d.n, maxRequestCount)
			if inGroup {
				gk := ipKey{g, s}
				ga := groupWins[gk]
				if ga == nil {
					ga = &groupAcc{dests: map[string]bool{}, ips: map[string]bool{}}
					groupWins[gk] = ga
				}
				ga.dests[d.h] = true
				ga.ips[ip] = true
			}
		}
	}
	better := func(n float64, at time.Time, max float64, maxAt time.Time) bool {
		return n > max || n == max && at.Before(maxAt)
	}
	for k, a := range ipWins {
		n := float64(len(a.dests))
		if n < destStoreMin {
			continue
		}
		v := get(k.start.Format(record.DateLayout))
		w := v.ips[k.ip]
		if w != nil && !better(n, k.start, w.max, w.at) {
			continue
		}
		w = &destWin{max: n, at: k.start, requests: a.requests, opDests: map[string]float64{}, opRequests: map[string]float64{}}
		for op, hs := range a.opDests {
			w.opDests[op] = float64(len(hs))
			w.opRequests[op] = a.opRequests[op]
		}
		v.ips[k.ip] = w
	}
	for k, a := range groupWins {
		n := float64(len(a.dests))
		if n < destStoreMin || len(a.ips) < 2 {
			continue
		}
		v := get(k.start.Format(record.DateLayout))
		w := v.groups[k.ip]
		if w != nil && !better(n, k.start, w.max, w.at) {
			continue
		}
		v.groups[k.ip] = &destGroupWin{max: n, at: k.start, ips: len(a.ips)}
	}
	return out
}

// topDestKeys は窓の最大の多い順 (同じなら key の順) に destStoreTop までの key と、残さなかった数を返す。
func topDestKeys[W interface{ *destWin | *destGroupWin }](m map[string]W) ([]string, int) {
	maxOf := func(w W) float64 {
		switch x := any(w).(type) {
		case *destWin:
			return x.max
		case *destGroupWin:
			return x.max
		}
		return 0
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := maxOf(m[keys[i]]), maxOf(m[keys[j]])
		if a != b {
			return a > b
		}
		return keys[i] < keys[j]
	})
	if len(keys) > destStoreTop {
		return keys[:destStoreTop], len(keys) - destStoreTop
	}
	return keys, 0
}
