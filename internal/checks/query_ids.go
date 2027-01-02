package checks

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// user_id_enumeration の query の番号の判定 (query_ids。ADR 0169)。材料は signup_waf の時の部品の値 (cwlogs の queryids.go) で、Insights は流さない。
//
// 決定:
//   - 主体は送り元 (WAF のログに利用者は無い)。60 分の窓に掛かる部品の最大 (下限) か和 (上限) が線に届けば medium。
//     当たりを引いたかは WAF のログから分からないので、high にしない
//   - 数えるのは WAF が通した要求の値だけ。止めた数は data に添える
//   - 利用者の番号は出さない。その日にその送り元を使った利用者の数 (ip_user_days) があれば、人数だけを添える
//   - allowlist の source_ips は数えない。shared_sources は印を添えるだけ (線は変えない)
//   - 読んでいない・切れた・今の設定の口と名前で読んでいない部品は「分からない」として注記に出す (0 件と言わない)

// queryHourPart は data の by_part の 1 つ。
type queryHourPart struct {
	Hour      string  `json:"hour"` // 部品の始まり (RFC 3339、UTC)
	Minutes   int     `json:"minutes"`
	IDs       float64 `json:"ids"`
	Requests  float64 `json:"requests"`
	Malformed float64 `json:"malformed"`
	Stopped   float64 `json:"stopped"`
	First     string  `json:"first_time"` // 分の単位
	Last      string  `json:"last_time"`
}

// queryIDKey は判定の単位。
type queryIDKey struct{ source, ip, day string }

// evaluateQueryIDs は query_ids の観測 (Key の順) と注記を返す。書いていなければ何も返さない。
func (c UserIDEnumeration) evaluateQueryIDs(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []string, error) {
	ue := c.All.UserIDEnumeration
	// いつも前の日も評価する (ADR 0147)。注記は窓の日だけ
	dates, own := hourlyDates(w), sortedKeys(ownDates(w))
	if !ue.CountsQueryIDs() || len(dates) == 0 {
		return nil, nil, nil
	}
	first, last := dates[0], dates[len(dates)-1]
	sources := c.All.SignupWAF.Sources
	users, err := usersByIPDay(ctx, q, first, last)
	if err != nil {
		return nil, nil, err
	}
	load := func(metric string) ([]record.Metric, error) {
		return q.Metrics(ctx, store.MetricFilter{Metric: metric, From: first, To: last, Sources: sources})
	}
	read, err := load(cwlogs.MetricQueryIDsPartRead)
	if err != nil {
		return nil, nil, err
	}
	values, err := load(cwlogs.MetricQueryIDsPart)
	if err != nil {
		return nil, nil, err
	}
	cuts, err := load(cwlogs.MetricQueryIDsPartCut)
	if err != nil {
		return nil, nil, err
	}
	seen, err := load(cwlogs.MetricQueryIDRequests)
	if err != nil {
		return nil, nil, err
	}
	out := map[string]Observation{}
	var notes []string
	for _, e := range ue.QueryEndpoints {
		marks := queryIDMarks(read, e.Name)
		parts := loadQueryIDParts(values, e.Name, marks)
		wins := map[queryIDKey][]cwlogs.UserIDWin{}
		for k, ps := range parts {
			if writeIPAllowed(al, k.ip) {
				continue
			}
			list := make([]cwlogs.UserIDPart, 0, len(ps))
			for _, p := range ps {
				list = append(list, p.UserIDPart)
			}
			for _, win := range cwlogs.UserIDWindows(list) {
				if win.Upper < e.MinDistinct {
					continue
				}
				day := k
				day.day = win.Parts[0].Start.Format(record.DateLayout)
				wins[day] = append(wins[day], win)
			}
		}
		for k, ws := range wins {
			shared, _ := writeIPShared(al, k.ip, k.day)
			o := c.observeQueryIDs(e, k, ws, parts[queryIDKey{source: k.source, ip: k.ip}], users[k.ip+"|"+k.day], shared)
			out[o.Key] = o
		}
		if len(own) > 0 {
			for _, src := range sources {
				notes = append(notes, c.queryIDNotes(e, src, own, marks, cuts, seen)...)
			}
		}
	}
	return sortedObs(out), notes, nil
}

// usersByIPDay は <送り元>|<日> → その日にその送り元を使った、ログインした利用者の数 (ソースごとの数の最大)。貯めていなければ空。
func usersByIPDay(ctx context.Context, q store.Query, from, to string) (map[string]int, error) {
	rows, err := q.IPUserDays(ctx, from, to)
	if err != nil {
		return nil, err
	}
	out := map[string]int{}
	for _, r := range rows {
		k := r.IP + "|" + r.Date
		out[k] = max(out[k], r.Users)
	}
	return out, nil
}

// queryIDMark は部品 1 つの読んだ印。
type queryIDMark struct {
	source, day string
	start       time.Time
	minutes     int
	value       int
}

// queryIDMarks は口 name の、<ソース>|<部品の始まり (UNIX 秒)> → 印。形の違う key は読まない (ストアの値は信用しない)。
func queryIDMarks(ms []record.Metric, name string) map[string]queryIDMark {
	out := map[string]queryIDMark{}
	for _, m := range ms {
		i := strings.LastIndexByte(m.Key, '|')
		if i < 0 || m.Key[i+1:] != name {
			continue
		}
		day, err := time.Parse(record.DateLayout, m.Date)
		offset, minutes, ok := gapPartKey(m.Key[:i])
		if err != nil || !ok {
			continue
		}
		start := day.Add(offset)
		out[queryIDMarkKey(m.Source, start)] = queryIDMark{source: m.Source, day: m.Date, start: start, minutes: minutes, value: int(m.Value)}
	}
	return out
}

func queryIDMarkKey(source string, start time.Time) string {
	return fmt.Sprintf("%s|%d", source, start.Unix())
}

// loadQueryIDParts は口 name の部品の値を (ソース, 送り元) → 始まり → 値 にする。今の設定の口と名前で読んだ部品だけを使う
// (名前を変えた後に、前の名前で数えた値を読まない)。
func loadQueryIDParts(ms []record.Metric, name string, marks map[string]queryIDMark) map[queryIDKey]map[time.Time]*cwlogs.QueryIDPart {
	out := map[queryIDKey]map[time.Time]*cwlogs.QueryIDPart{}
	for _, m := range ms {
		k, ok := cwlogs.ParseQueryIDPartKey(m.Key)
		if !ok || k.Endpoint != name {
			continue
		}
		day, err := time.Parse(record.DateLayout, m.Date)
		offset, minutes, okAt := gapPartKey(k.At)
		if err != nil || !okAt {
			continue
		}
		start := day.Add(offset)
		if mark, ok := marks[queryIDMarkKey(m.Source, start)]; !ok || mark.value != cwlogs.QueryIDsRead && mark.value != cwlogs.QueryIDsCut {
			continue
		}
		key := queryIDKey{source: m.Source, ip: k.IP}
		if out[key] == nil {
			out[key] = map[time.Time]*cwlogs.QueryIDPart{}
		}
		p := out[key][start]
		if p == nil {
			p = &cwlogs.QueryIDPart{UserIDPart: cwlogs.UserIDPart{Start: start, Minutes: minutes}}
			out[key][start] = p
		}
		k.Set(p, m.Value)
	}
	return out
}

// observeQueryIDs は (ソース, 送り元, 日, 口) の、線に届いた窓を 1 つの観測にまとめる。
func (c UserIDEnumeration) observeQueryIDs(e config.QueryIDEndpoint, k queryIDKey, ws []cwlogs.UserIDWin, parts map[time.Time]*cwlogs.QueryIDPart, users int, shared *allowlist.SharedSourceEntry) Observation {
	top := ws[0]
	starts := map[time.Time]bool{}
	for _, w := range ws {
		if w.Lower > top.Lower || w.Lower == top.Lower && (w.Upper > top.Upper || w.Upper == top.Upper && w.Parts[0].Start.Before(top.Parts[0].Start)) {
			top = w
		}
		for _, p := range w.Parts {
			starts[p.Start] = true
		}
	}
	list := make([]time.Time, 0, len(starts))
	for t := range starts {
		list = append(list, t)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Before(list[j]) })
	rfc := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	minute := func(t time.Time) string { return rfc(t.Truncate(time.Minute)) }
	var hours []string
	var byPart []queryHourPart
	for _, t := range list {
		p := parts[t]
		hours = append(hours, rfc(t))
		byPart = append(byPart, queryHourPart{Hour: rfc(t), Minutes: p.Minutes, IDs: p.IDs, Requests: p.Requests, Malformed: p.Malformed, Stopped: p.Stopped, First: minute(p.First), Last: minute(p.Last)})
	}
	first, last := top.Parts[0], top.Parts[len(top.Parts)-1]
	requests := 0.0
	for _, p := range top.Parts {
		requests += p.Requests
	}
	window := map[string]any{"first_time": minute(first.First), "last_time": minute(last.Last), "parts": len(top.Parts), "ids_min": top.Lower, "ids_max": top.Upper,
		"requests": requests, "approx": top.Lower != top.Upper, "min_distinct": e.MinDistinct}
	data := map[string]any{"subject": "ip", "ip": k.ip, "source": k.source, "date": k.day, "endpoint": e.Name, "param": e.Param, "hours": hours, "by_part": byPart, "window": window,
		"reasons": []string{reasonAboveHourlyLine}}
	count := fmt.Sprintf("%.0f", top.Lower)
	if top.Lower != top.Upper {
		count = fmt.Sprintf("%.0f〜%.0f", top.Lower, top.Upper)
	}
	summary := fmt.Sprintf("送り元 %s が %s の query の %s を替えて、60 分の窓に %s の異なる番号を開いた (線 %.0f。要求 %.0f。%s から %s UTC)。WAF のログなので、開けたかは分からない",
		k.ip, e.Name, e.Param, count, e.MinDistinct, requests, first.First.UTC().Format("2006-01-02 15:04"), last.Last.UTC().Format("15:04"))
	if users > 0 {
		data["ip_users"] = users
		summary += fmt.Sprintf("。この日にこの送り元を使った利用者は %d 人", users)
	}
	if shared != nil {
		summary += "。人の多い送信元 (shared_sources)"
		addShared(data, shared)
	}
	return Observation{Check: c.Name(), Key: strings.Join([]string{"hourly", k.source, k.ip, k.day, e.Name}, "|"), Severity: Medium, Summary: summary,
		Fingerprint: fingerprint(Medium, nil, reasonAboveHourlyLine), Data: data, grow: replaceSameDay("date")}
}

// queryIDNotes は、own の日の、口 e をソース src で数えられていない事の注記。
func (c UserIDEnumeration) queryIDNotes(e config.QueryIDEndpoint, src string, own []string, marks map[string]queryIDMark, cuts, seen []record.Metric) []string {
	var notes []string
	note := func(format string, a ...any) {
		notes = append(notes, fmt.Sprintf("%s: query_ids の %s (%s): ", userIDEnumerationName, e.Name, src)+fmt.Sprintf(format, a...))
	}
	from, to := own[0], own[len(own)-1]
	base, err := time.Parse(record.DateLayout, from)
	if err != nil {
		return nil
	}
	covered, undefined, truncated, dropped := 0, 0, 0, 0
	byDay := map[string]int{}
	var end time.Time
	for _, m := range marks {
		if m.source != src || m.day < from || m.day > to {
			continue
		}
		covered += m.minutes
		switch m.value {
		case cwlogs.QueryIDsRead:
			byDay[m.day] += m.minutes
		case cwlogs.QueryIDsCut:
			truncated++
		default:
			undefined += m.minutes
		}
		if x := m.start.Add(time.Duration(m.minutes) * time.Minute); x.After(end) {
			end = x
		}
	}
	if covered == 0 {
		note("%s からの部品をまだ読んでいないので、判定していない", from)
		return notes
	}
	if miss := int(end.Sub(base)/time.Minute) - covered; miss > 0 {
		note("読んでいない部品が %d 分あり、その時間は分からない", miss)
	}
	if undefined > 0 {
		note("今の口と名前で読んでいない部品が %d 分あり、その時間は分からない (書く前・変える前に読んだ部品は読み直さない)", undefined)
	}
	if truncated > 0 {
		note("行の上限 (%d) で query の番号の行が落ちた部品が %d あり、落ちた送り元は分からない", cwlogs.MaxRows, truncated)
	}
	for _, m := range cuts {
		i := strings.LastIndexByte(m.Key, '|')
		if m.Source != src || m.Date < from || m.Date > to || i < 0 || m.Key[i+1:] != e.Name {
			continue
		}
		// 落とした値が、窓に掛かる部品の数だけ足しても線に届かないなら、判定は変わらない
		if _, minutes, ok := gapPartKey(m.Key[:i]); ok && m.Value*math.Ceil(60/float64(minutes)+1) >= e.MinDistinct {
			dropped++
		}
	}
	if dropped > 0 {
		note("store_top (%d) を超えて残さなかった送り元のある部品が %d あり、残さなかった分は分からない", c.All.UserIDEnumeration.StoreTop, dropped)
	}
	count := func(day, kind string) float64 {
		for _, m := range seen {
			if m.Source == src && m.Date == day && m.Key == e.Name+"|"+kind {
				return m.Value
			}
		}
		return 0
	}
	for _, d := range own {
		all, bad := count(d, cwlogs.QueryIDsAll), count(d, cwlogs.QueryIDsMalformed)
		switch {
		case all == 0 && byDay[d] >= 24*60:
			note("%s は %s の付いた要求が 1 つも無い (口か名前の書き間違い、WAF のログで query を伏せていることがある)。0 件とはみなさない", d, e.Param)
		case all > 0 && bad >= all:
			note("%s は %s の値がどれも番号の形 (英数字と _ - の 64 字まで) でなく、異なりを数えられない", d, e.Param)
		}
	}
	return notes
}
