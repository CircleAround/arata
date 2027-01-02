package cwlogs

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/pathids"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// 時の部品で読む U2 (user_id_enumeration.hourly。ADR 0164 の 1 節・2 節)。
//
// 決定:
//   - 文は日次の U2 と同じ作り方で、時の軸を部品 (1 時間か 15 分) にし、行に最初と最後の要求の時刻を足す。日次の U2 は流さない
//   - 部品を 1 回だけ読み、行を metric_parts に (source, user_id_hours, 部品) で置く。対象 ID は行に無い (Insights の中で数える)。
//     型は置く前に Sanitize に通し、利用者か型の形の合わない行と、使わない列は置かない
//   - 異なりの数は部品をまたいで足せない。60 分の窓に掛かる部品の最大を下限、和を上限とする (UserIDWindows)
//   - 日の値 (user_ids など) は部品の和で作る。From は http_user_ids (日次の U2 の値と取り違えない)
//   - 部品ごとの値 (user_ids_part) は、どれかの窓の上限が線 (min_distinct か、小さいほうの new_user_min_distinct) に届く (利用者, 型) だけを残す。
//     ふだんの利用者の部品の値は残さない。部品ごとに store_top まで (異なる ID の多い順)
//   - 読んだ部品には印 (user_ids_part_read) を残す。切れた・読んでいない部品を 0 件と取り違えない
const (
	// UserIDHoursQueryName は部品のクエリの名前。
	UserIDHoursQueryName = "user_id_hours"
	// UserProbeIDsHourly は部品で作った日の印 (user_probe_days の key。値は読んだ分 ÷ 60)。UserProbeIDsHourlyFull は 24 時間の全部を読み、行のあった日の印。
	UserProbeIDsHourly     = "user_ids_hourly"
	UserProbeIDsHourlyFull = "user_ids_hourly_full"

	// MetricUserIDsPart は key = <kind>:<id>|<部品の始まり HH:MM>|<部品の長さ (分)>|<項目>|<型>。項目は userIDPartFields。
	MetricUserIDsPart = "user_ids_part"
	// MetricUserIDsPartRead は key = <HH:MM>|<分>。0 = 読んだ、1 = 行の上限で切れた。行が無ければ読んでいない。
	MetricUserIDsPartRead = "user_ids_part_read"
	// MetricUserIDsPartCut は key = <HH:MM>|<分>。store_top を超えて残さなかった (利用者, 型) の、異なる ID の数の最大。
	MetricUserIDsPartCut = "user_ids_part_cut"

	// UserIDWindow は毎時の判定の窓。
	UserIDWindow = time.Hour

	userIDFirst = "u_first" // 行の最初の要求の時刻 (エポックのミリ秒)
	userIDLast  = "u_last"
	userIDTpl   = "u_tpl"   // 部品の行に置く、Sanitize に通した型
	userIDTrunc = "u_trunc" // 行の上限に当たった部品の行の印
)

// 部品の値の項目 (user_ids_part の key)。
const (
	userIDPartN         = "n"     // 異なる ID の数
	userIDPartOK        = "ok"    // 成功のあった ID の数
	userIDPartDenied    = "dn"    // 拒否のあった ID の数
	userIDPartRedirects = "rd"    // 3xx で拒否に数えた ID の数 (denied_statuses に 3xx を書いたときだけ)
	userIDPartRequests  = "rq"    // 要求の数
	userIDPartFirst     = "first" // 最初の要求 (UNIX 秒)
	userIDPartLast      = "last"  // 最後の要求 (UNIX 秒)
)

// UserIDPart は部品 1 つの、(利用者, 型) の値。
type UserIDPart struct {
	Start        time.Time
	Minutes      int
	IDs          float64
	OK, Denied   float64
	Redirects    float64
	HasRedirects bool
	Requests     float64
	First, Last  time.Time
}

// End は部品の終わり。
func (p UserIDPart) End() time.Time { return p.Start.Add(time.Duration(p.Minutes) * time.Minute) }

// bounds は部品の最初と最後の要求の時刻。無い・部品の外の値は部品の端とみなす (窓に掛かる側に倒し、見落とさない)。
func (p UserIDPart) bounds() (time.Time, time.Time) {
	first, last := p.First, p.Last
	if first.Before(p.Start) || !first.Before(p.End()) {
		first = p.Start
	}
	if last.Before(first) || !last.Before(p.End()) {
		last = p.End().Add(-time.Second)
	}
	return first, last
}

// UserIDWin は 60 分の窓に掛かる部品 1 組の値。異なる ID の数は部品をまたいで足せないので、下限 (部品の最大) と上限 (和) で持つ。
type UserIDWin struct {
	Parts           []UserIDPart
	Lower, Upper    float64
	LowerDenied, OK float64 // 拒否のあった ID の下限と、成功のあった ID の下限
	UpperDenied     float64
}

// UserIDWindows は、(利用者, 型) の部品から、部品ごとにそれを始まりとする窓を作る (部品の始まりの順)。
// 窓に掛かる部品は、始まりの部品の最後の要求から 60 分たたないうちに最初の要求のある部品まで (どちらも入る 60 分の窓がある)。
func UserIDWindows(parts []UserIDPart) []UserIDWin {
	ps := append([]UserIDPart(nil), parts...)
	sort.Slice(ps, func(i, j int) bool { return ps[i].Start.Before(ps[j].Start) })
	out := make([]UserIDWin, 0, len(ps))
	for i := range ps {
		_, last := ps[i].bounds()
		w := UserIDWin{}
		for j := i; j < len(ps); j++ {
			if first, _ := ps[j].bounds(); j > i && first.Sub(last) >= UserIDWindow {
				break
			}
			w.Parts = append(w.Parts, ps[j])
			w.Lower, w.Upper = math.Max(w.Lower, ps[j].IDs), w.Upper+ps[j].IDs
			w.LowerDenied, w.UpperDenied = math.Max(w.LowerDenied, ps[j].Denied), w.UpperDenied+ps[j].Denied
			w.OK = math.Max(w.OK, ps[j].OK)
		}
		out = append(out, w)
	}
	return out
}

// UserIDHoursQuery は部品で読む U2。
func UserIDHoursQuery(p Profile, ch config.Checks) MergedQuery {
	return MergedQuery{Name: UserIDHoursQueryName, Query: userIDsQueryBy(p, ch, p.partAxis(), "t", true), Metrics: []string{MetricUserIDs}, Bin: p.binName("t")}
}

// userIDHoursCovered はこのソースで U2 を部品で読む設定か。
func (c *Collector) userIDHoursCovered() bool {
	return c.userConfigured() && c.prof.paths != nil && c.checks.UserSources(c.src.ID).IDs && c.checks.UserIDEnumeration.Hourly.Enabled()
}

// userIDHoursSelected は部品の U2 を流すか (プロファイルが http_user_ids を求めたときだけ。collect・init は流さない)。
func (c *Collector) userIDHoursSelected() bool {
	return c.selected[record.KindHTTPUserIDs] && c.userIDHoursCovered()
}

// annotateUserIDs は、読んだ部品の行を部分の行に置く前に、要る列だけにする (型は Sanitize に通す)。行の上限に当たった部品には印を付ける。
func (c *Collector) annotateUserIDs(_ context.Context, _ time.Time, rows []map[string]string, truncated bool) error {
	keep := map[string]bool{"t": true, "user_kind": true, "user_id": true, MetricUserIDs: true, MetricUserIDsOK: true, MetricUserIDsDenied: true,
		MetricUserDeniedRedirects: true, "u_rq": true, userIDFirst: true, userIDLast: true}
	for i := range userMethods {
		keep["u_s"+strconv.Itoa(i)] = true
	}
	for _, r := range rows {
		tpl := c.prof.paths.Sanitize(r[rlTemplate])
		_, ok := userKey(r)
		ok = ok && pathids.ValidTemplate(tpl)
		for k := range r {
			if !ok || !keep[k] {
				delete(r, k)
			}
		}
		if ok {
			r[userIDTpl] = tpl
		}
		if truncated {
			r[userIDTrunc] = "1"
		}
	}
	return nil
}

// userIDKey は部品の行の (利用者|型)。置いた行も信用せず、形を確かめ直す (ADR 0037)。
func userIDKey(r map[string]string) (string, bool) {
	user, ok := userKey(r)
	if !ok || !pathids.ValidTemplate(r[userIDTpl]) {
		return "", false
	}
	return user + "|" + r[userIDTpl], true
}

// userIDSpan は部品 1 つの値。
type userIDSpan struct {
	start     time.Time
	minutes   int
	truncated bool
	rows      map[string]UserIDPart // <kind>:<id>|<型> → 値
}

// readUserIDSpan は部品の行を読む。部品の外の時刻の行・形の合わない行は捨て、同じ組の行は足す。
func readUserIDSpan(s store.PartSpan, redirects bool) userIDSpan {
	out := userIDSpan{start: s.Start.UTC(), minutes: int(s.Length / time.Minute), rows: map[string]UserIDPart{}}
	for _, r := range s.Rows {
		out.truncated = out.truncated || r[userIDTrunc] == "1"
		t, ok := parseTime(r["t"])
		key, okKey := userIDKey(r)
		ids := nonNeg(r, MetricUserIDs)
		if !ok || !okKey || ids < 1 || t.Before(out.start) || !t.Before(out.start.Add(s.Length)) {
			continue
		}
		p := UserIDPart{Start: out.start, Minutes: out.minutes, IDs: ids, OK: math.Min(nonNeg(r, MetricUserIDsOK), ids), Denied: math.Min(nonNeg(r, MetricUserIDsDenied), ids),
			Requests: nonNeg(r, "u_rq"), HasRedirects: redirects}
		if redirects {
			p.Redirects = math.Min(nonNeg(r, MetricUserDeniedRedirects), ids)
		}
		p.First, p.Last = userIDTime(r[userIDFirst]), userIDTime(r[userIDLast])
		p.First, p.Last = p.bounds()
		if q, seen := out.rows[key]; seen {
			p.IDs, p.OK, p.Denied, p.Redirects, p.Requests = p.IDs+q.IDs, p.OK+q.OK, p.Denied+q.Denied, p.Redirects+q.Redirects, p.Requests+q.Requests
			if q.First.Before(p.First) {
				p.First = q.First
			}
			if q.Last.After(p.Last) {
				p.Last = q.Last
			}
		}
		out.rows[key] = p
	}
	return out
}

// userIDTime は最後の段の min / max(時刻) の列を時刻にする。読めなければゼロ (bounds が部品の端に倒す)。
// 結果の行では日時の文字列 (2006-01-02 15:04:05.000) で返る。ミリ秒の数なのは次の段へ渡る間だけ (2027-01-02 に本物の Insights で確かめた)。
// parseTime はどちらの形も読む。
func userIDTime(s string) time.Time {
	t, _ := parseTime(s)
	return t
}

// collectUserIDHours は読んでいない部品を読んで部分の行に残し、読んだ日 (とその前の日) の日の値を作り直す。
func (c *Collector) collectUserIDHours(ctx context.Context, w collect.Window, sink collect.RecordSink) error {
	if c.Parts == nil {
		return &collect.Error{Code: collect.CodeCollectFailed, Source: c.src.ID, Err: errors.New("user_id_hours: no store for the hourly parts")}
	}
	if long := c.LongQueries(); len(long) > 0 {
		return errors.New(strings.Join(long, "; "))
	}
	truncated := false // 切れた部品は、行の印から日の値 (user_ids_part_read) に出す
	first, to, err := c.readPartHours(ctx, w, UserIDHoursQuery(c.prof, c.checks), &truncated, c.annotateUserIDs)
	if err != nil || first.IsZero() {
		return err
	}
	from := DayStart(first).AddDate(0, 0, -1)
	spans, err := c.Parts.PartSpans(ctx, c.src.ID, UserIDHoursQueryName, from, to)
	if err != nil {
		return err
	}
	return c.emitUserIDHours(ctx, spans, sink)
}

// emitUserIDHours は部品から日の値を作る。部品の無い日は何も出さない (0 と取り違えない)。
func (c *Collector) emitUserIDHours(ctx context.Context, spans []store.PartSpan, sink collect.RecordSink) error {
	ue := c.checks.UserIDEnumeration
	emit := func(day, metric, key string, v float64) error {
		return c.emitUserFrom(ctx, sink, record.KindHTTPUserIDs, day, metric, key, v)
	}
	var parts []userIDSpan
	byKey := map[string][]UserIDPart{}
	var rows []map[string]string
	minutes, hasRows, cutDays := map[string]float64{}, map[string]bool{}, map[string]bool{}
	for _, s := range spans {
		if s.Length != time.Hour && s.Length != store.PartQuarter {
			continue
		}
		p := readUserIDSpan(s, ue.CountsRedirects())
		parts = append(parts, p)
		day := p.start.Format(record.DateLayout)
		minutes[day] += float64(p.minutes)
		hasRows[day] = hasRows[day] || len(p.rows) > 0
		cutDays[day] = cutDays[day] || p.truncated
		for k, v := range p.rows {
			byKey[k] = append(byKey[k], v)
		}
		// 日の値は、今の U2 の行と同じ作り方 (同じ組は足す) で作る
		for _, r := range s.Rows {
			if _, ok := userIDKey(r); !ok {
				continue
			}
			x := make(map[string]string, len(r)+1)
			for k, v := range r {
				x[k] = v
			}
			x["day"] = day
			rows = append(rows, x)
		}
	}
	if err := c.emitUserIDsBy(ctx, rows, record.KindHTTPUserIDs, func(r map[string]string) string { return r[userIDTpl] },
		func(day string) bool { return cutDays[day] }, sink); err != nil {
		return err
	}
	for _, day := range sortedKeys(minutes) {
		if err := emit(day, MetricUserProbeDays, UserProbeIDsHourly, minutes[day]/60); err != nil {
			return err
		}
		if minutes[day] >= 24*60 && hasRows[day] {
			if err := emit(day, MetricUserProbeDays, UserProbeIDsHourlyFull, 1); err != nil {
				return err
			}
		}
	}
	// 線に届きうる (利用者, 型)
	line := ue.Hourly.Line()
	near := map[string]bool{}
	for k, ps := range byKey {
		for _, w := range UserIDWindows(ps) {
			if w.Upper >= line {
				near[k] = true
				break
			}
		}
	}
	for _, p := range parts {
		day, at := p.start.Format(record.DateLayout), fmt.Sprintf("%s|%d", p.start.Format("15:04"), p.minutes)
		v := 0.0
		if p.truncated {
			v = 1
		}
		if err := emit(day, MetricUserIDsPartRead, at, v); err != nil {
			return err
		}
		ids := map[string]float64{}
		for k, x := range p.rows {
			if near[k] {
				ids[k] = x.IDs
			}
		}
		kept := topKeysMin(ids, 1, len(ids))
		if len(kept) > ue.StoreTop {
			if err := emit(day, MetricUserIDsPartCut, at, ids[kept[ue.StoreTop]]); err != nil {
				return err
			}
			kept = kept[:ue.StoreTop]
		}
		for _, k := range kept {
			if err := emitUserIDPart(emit, day, at, k, p.rows[k]); err != nil {
				return err
			}
		}
	}
	return nil
}

func emitUserIDPart(emit func(day, metric, key string, v float64) error, day, at, key string, p UserIDPart) error {
	user, tpl, _ := strings.Cut(key, "|")
	type field struct {
		name string
		v    float64
	}
	fs := []field{{userIDPartN, p.IDs}, {userIDPartOK, p.OK}, {userIDPartDenied, p.Denied}, {userIDPartRequests, p.Requests},
		{userIDPartFirst, float64(p.First.Unix())}, {userIDPartLast, float64(p.Last.Unix())}}
	if p.HasRedirects {
		fs = append(fs, field{userIDPartRedirects, p.Redirects})
	}
	for _, f := range fs {
		if err := emit(day, MetricUserIDsPart, user+"|"+at+"|"+f.name+"|"+tpl, f.v); err != nil {
			return err
		}
	}
	return nil
}

// UserIDPartKey は user_ids_part の key を分けたもの。
type UserIDPartKey struct {
	User, At string // <kind>:<id>、<HH:MM>|<分>
	field    string
	Template string
}

// ParseUserIDPartKey は user_ids_part の key を読む。形の違う key は ok = false (ストアの値は信用しない)。At の中身は読む側が確かめる。
func ParseUserIDPartKey(key string) (UserIDPartKey, bool) {
	f := strings.SplitN(key, "|", 5)
	if len(f) != 5 {
		return UserIDPartKey{}, false
	}
	kind, id, ok := strings.Cut(f[0], ":")
	if !ok || !ValidUserKind(kind) || !ValidUserID(id) || !pathids.ValidTemplate(f[4]) {
		return UserIDPartKey{}, false
	}
	switch f[3] {
	case userIDPartN, userIDPartOK, userIDPartDenied, userIDPartRedirects, userIDPartRequests, userIDPartFirst, userIDPartLast:
	default:
		return UserIDPartKey{}, false
	}
	return UserIDPartKey{User: f[0], At: f[1] + "|" + f[2], field: f[3], Template: f[4]}, true
}

// Set は key の項目の値を p に入れる。数でない・負の値は 0 にする。
func (k UserIDPartKey) Set(p *UserIDPart, v float64) {
	if !(v > 0) {
		v = 0
	}
	v = math.Min(v, maxRequestCount*10)
	switch k.field {
	case userIDPartN:
		p.IDs = v
	case userIDPartOK:
		p.OK = v
	case userIDPartDenied:
		p.Denied = v
	case userIDPartRedirects:
		p.Redirects, p.HasRedirects = v, true
	case userIDPartRequests:
		p.Requests = v
	case userIDPartFirst:
		p.First = time.Unix(int64(v), 0).UTC()
	case userIDPartLast:
		p.Last = time.Unix(int64(v), 0).UTC()
	}
}
