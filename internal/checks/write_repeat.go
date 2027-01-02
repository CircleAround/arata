package checks

import (
	"context"
	"fmt"
	"math"
	"slices"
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

// WriteRepeat は、ログインした利用者が同じ書き込みの口 (メソッド + 形を整えたパス) をくり返す動きを、時ごとに見る (ADR 0151)。
// 材料は cwlogs の write_repeat_* の日の値 (クエリ A の行に足した口の軸と列から作る。Insights は流さない)。口を先に設定に書かなくてよい。
//
// 決定 (ADR 0151):
//   - one_subject: 1 利用者・1 時間・1 つの口の件数 n が min_count 以上かつ、口ごとの平常帯の factor 倍を超えたら medium。
//     n が high_count 以上、または平常帯の high_factor 倍以上なら high。件数 ÷ 異なる実パスの数が scatter_ratio 未満 (対象の散った一括作業) なら low
//   - many_subjects: 同じ時・同じ口で subject_min 以上くり返した利用者が min_subjects 以上かつ、その口のふだんの数の factor 倍を超えたら high。
//     対象が散っていても下げない (ID を替えながら多くのアカウントで叩く相手を、一括作業と見分けられないため)
//   - 平常帯は、直近 baseline_days のうち口を読んだ日の、その口の値 (件数は 1 利用者・1 時間の最大、利用者の数は時ごとの最大) の最大。
//     日の値に無い口は 0 でなく、その日の「無い口の値」(store_min。上位の数で切った日は残した口の最小) とみなす
//   - 線を超えた日は平常帯から外す (攻撃が帯を上げない)。ただし外す日が平常帯の日の半分以上なら入れる (新しいふだん。毎日大量に使う正規の口が鳴り続けない)。
//     印は finding・片付けに依らず、日の値から日の順に作り直す (baseline_days の 2 倍の日を読む。ADR 0112 の追記と同じ)
//   - 読んだ日が min_baseline_days に満たない間: one_subject は件数の線だけで判定し、根拠に平常帯なしと出す。many_subjects は、平常帯が無いと正規の口でも
//     成り立つので、endpoints の行に min_subjects を書いた口だけ判定し、残りの日数を coverage.notes に出す
//   - Key は one_subject|<ソース>|<利用者>|<日>|<口> と many_subjects|<ソース>|<日>|<口>。同じ日の時は 1 つにまとめる。IP は読まない・書かない (日の値に無い)
type WriteRepeat struct {
	except *exceptRun // 見張りの一覧の例外 (ApplyExceptions。ADR 0166)
	Config config.WriteRepeat
	// Subjects は見る単位 (空なら Config の subjects と行から。それも無ければ利用者だけ。ADR 0154)。
	Subjects []string
	// Rules は、口 endpoint を単位 subject で見るときの線 (nil なら Config の値と行から)。
	Rules func(subject, endpoint string) WriteRule
}

// subjects は見る単位 (書かなければ利用者だけ)。
func (c WriteRepeat) subjects() []string {
	if len(c.Subjects) > 0 {
		return c.Subjects
	}
	if u := c.Config.SubjectUnits(); len(u) > 0 {
		return u
	}
	return []string{WriteSubjectUser}
}

// rule は、口 endpoint を単位 subject で見るときの線。
func (c WriteRepeat) rule(subject, endpoint string) WriteRule {
	if c.Rules != nil {
		return c.Rules(subject, endpoint)
	}
	o, _ := c.Config.Override(endpoint)
	// 口を数える単位は、行の subjects、無ければ検査の subjects、それも無ければ利用者 (設定を通さずに作った検査)
	units := c.Config.SubjectsOf(o)
	if len(units) == 0 {
		units = config.DefaultWriteSubjects
	}
	if !slices.Contains(units, subject) {
		return WriteRule{Skip: true}
	}
	return WriteRule{Skip: o.Exclude, MinCount: c.Config.MinCountOf(o), HighCount: c.Config.HighCountOf(o), MinSubjects: c.Config.MinSubjectsOf(o), MinSubjectsSet: o.MinSubjects != nil}
}

// writeUnit は、1 つの単位の日の値の名前。
type writeUnit struct {
	subject                                             string
	peak, subjects, floor, hour, read, dropped, minutes string
}

var writeUnits = map[string]writeUnit{
	WriteSubjectUser: {WriteSubjectUser, cwlogs.MetricWriteRepeatPeak, cwlogs.MetricWriteRepeatSubjects, cwlogs.MetricWriteRepeatFloor, cwlogs.MetricWriteRepeatHour, cwlogs.MetricWriteRepeatHoursRead, cwlogs.MetricWriteRepeatDropped, cwlogs.MinutesWrite},
	WriteSubjectIP:   {WriteSubjectIP, cwlogs.MetricWriteRepeatIPPeak, cwlogs.MetricWriteRepeatIPSubjects, cwlogs.MetricWriteRepeatIPFloor, cwlogs.MetricWriteRepeatIPHour, cwlogs.MetricWriteRepeatIPHoursRead, cwlogs.MetricWriteRepeatIPDropped, cwlogs.MinutesWriteIP},
}

// UserIPNeeds は読む、期限のある日の値 (送り元の単位の、線に届きうる組。ADR 0154)。利用者の単位だけなら読まない。
func (c WriteRepeat) UserIPNeeds(w collect.Window) []UserIPNeed {
	if !slices.Contains(c.subjects(), WriteSubjectIP) || c.Disabled() != "" {
		return nil
	}
	dates := hourlyDates(w)
	if len(dates) == 0 {
		return nil
	}
	return []UserIPNeed{{From: record.KindHTTPUserActivity, Read: cwlogs.MetricWriteRepeatIPHoursRead, Covers: c.Config.Covers, First: dates[0], Last: dates[len(dates)-1],
		Effect: "送り元の単位の write_repeat が判定できない (0 件を「無かった」と読まない)"}}
}

const writeRepeatName = "write_repeat"

// 理由 (data の reason と Key の頭)。
const (
	writeReasonOne  = "one_subject"
	writeReasonMany = "many_subjects"
)

// maxWriteUsers は many_subjects の data に並べる利用者の数。
const maxWriteUsers = 20

func (WriteRepeat) Name() string         { return writeRepeatName }
func (WriteRepeat) Cadence() Cadence     { return Hourly }
func (WriteRepeat) Mode() Mode           { return ModeEvent }
func (WriteRepeat) Needs() []record.Kind { return []record.Kind{record.KindHTTPUserActivity} }

// Disabled は、数えるソースが無いとき (既定) に理由を返す (ADR 0014)。
func (c WriteRepeat) Disabled() string {
	if !c.Config.Enabled() {
		return "checks." + writeRepeatName + ".sources is empty (nothing to count; see `arata help ai playbook " + writeRepeatName + "`)"
	}
	return ""
}

func (c WriteRepeat) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	obs, _, err := c.EvaluateWithNotes(ctx, q, w, al)
	return obs, err
}

// writeCell は (利用者, 口, 時) の値。
type writeCell struct {
	n, paths, s4, s5 float64
}

type writeCellKey struct{ date, hour, user, endpoint string }

// writeSource は 1 つのソースの日の値。
type writeSource struct {
	peaks, subjects map[string]map[string]float64 // 口 → 日 → 値
	floorPeak       map[string]float64            // 日 → 無い口の値 (ある日が、口を読んだ日)
	floorSubjects   map[string]float64
	cells           map[writeCellKey]*writeCell
	cut             map[string]map[string]bool // 日 → 時 → 行の上限で切れたか (ある時が、口を読んだ時)
	dropped         map[string]bool            // 候補を上限で落とした日
	minutes         minutesRead                // 15 分の部品で読んだ分 (ADR 0187)
}

// part は (日, 時) の途中の印。
func (s *writeSource) part(date, hour string) hourPart {
	m, out := s.minutes[date+"|"+hour], hourPart{}
	for _, v := range m { // ソースは 1 つ
		out = out.shorter(partOf(v))
	}
	return out
}

// maxWriteCount は日の値の上限 (ストアの値は信用しない。JSON に書ける範囲に収める)。
const maxWriteCount = 1e15

func (c WriteRepeat) load(ctx context.Context, q store.Query, u writeUnit, from, to string) (map[string]*writeSource, error) {
	out := map[string]*writeSource{}
	src := func(id string) *writeSource {
		if out[id] == nil {
			out[id] = &writeSource{peaks: map[string]map[string]float64{}, subjects: map[string]map[string]float64{}, floorPeak: map[string]float64{}, floorSubjects: map[string]float64{},
				cells: map[writeCellKey]*writeCell{}, cut: map[string]map[string]bool{}, dropped: map[string]bool{}, minutes: minutesRead{}}
		}
		return out[id]
	}
	get := func(metric string, fn func(s *writeSource, m record.Metric)) error {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: metric, From: from, To: to, Sources: c.Config.Sources})
		if err != nil {
			return err
		}
		for _, m := range ms {
			if c.Config.Covers(m.Source) && m.Value >= 0 && !math.IsInf(m.Value, 1) {
				m.Value = min(m.Value, maxWriteCount)
				fn(src(m.Source), m)
			}
		}
		return nil
	}
	series := func(pick func(*writeSource) map[string]map[string]float64) func(*writeSource, record.Metric) {
		return func(s *writeSource, m record.Metric) {
			if !cwlogs.ValidWriteEndpoint(m.Key) {
				return
			}
			if pick(s)[m.Key] == nil {
				pick(s)[m.Key] = map[string]float64{}
			}
			pick(s)[m.Key][m.Date] = m.Value
		}
	}
	if err := get(u.peak, series(func(s *writeSource) map[string]map[string]float64 { return s.peaks })); err != nil {
		return nil, err
	}
	if err := get(u.subjects, series(func(s *writeSource) map[string]map[string]float64 { return s.subjects })); err != nil {
		return nil, err
	}
	if err := get(u.floor, func(s *writeSource, m record.Metric) {
		switch m.Key {
		case cwlogs.WriteRepeatPeakOf:
			s.floorPeak[m.Date] = m.Value
		case cwlogs.WriteRepeatSubjOf:
			s.floorSubjects[m.Date] = m.Value
		}
	}); err != nil {
		return nil, err
	}
	if err := get(u.read, func(s *writeSource, m record.Metric) {
		if !validHour(m.Key) {
			return
		}
		if s.cut[m.Date] == nil {
			s.cut[m.Date] = map[string]bool{}
		}
		s.cut[m.Date][m.Key] = s.cut[m.Date][m.Key] || m.Value > 0
	}); err != nil {
		return nil, err
	}
	if err := get(u.dropped, func(s *writeSource, m record.Metric) {
		if m.Key == cwlogs.WriteRepeatHourOf && m.Value > 0 {
			s.dropped[m.Date] = true
		}
	}); err != nil {
		return nil, err
	}
	if err := get(cwlogs.MetricHourMinutes, func(s *writeSource, m record.Metric) { s.minutes.add(m, u.minutes) }); err != nil {
		return nil, err
	}
	err := get(u.hour, func(s *writeSource, m record.Metric) {
		p := strings.SplitN(m.Key, "|", 4)
		if len(p) != 4 || !validWriteSubject(u.subject, p[0]) || !validHour(p[1]) || !cwlogs.ValidWriteEndpoint(p[3]) {
			return
		}
		k := writeCellKey{m.Date, p[1], p[0], p[3]}
		v := s.cells[k]
		if v == nil {
			v = &writeCell{}
			s.cells[k] = v
		}
		switch p[2] {
		case cwlogs.WriteRepeatN:
			v.n = m.Value
		case cwlogs.WriteRepeatPaths:
			v.paths = m.Value
		case cwlogs.WriteRepeat4xx:
			v.s4 = m.Value
		case cwlogs.WriteRepeat5xx:
			v.s5 = m.Value
		}
	})
	return out, err
}

// writeBand は口の平常帯。
type writeBand struct {
	max  float64
	days int // 平常帯の窓のうち、口を読んた日
	over int // そのうち、線を超えた印のある日 (半分に満たなければ外している)
}

// data は根拠に出す形 (平常帯を使っていなければ none)。
func (b writeBand) data(used bool) map[string]any {
	if !used {
		return map[string]any{"days": b.days, "none": true}
	}
	return map[string]any{"days": b.days, "max": b.max, "over_days": b.over}
}

// band は、日 date の前の baseline_days の平常帯。vals は口の日ごとの値、floors は日ごとの「無い口の値」(ある日が読んだ日)、line は線を超えた印の下限。
// 印は 2 × baseline_days 前から日の順に作り直す (それより前の日は印が無いものとして扱う)。
func (c WriteRepeat) band(vals, floors map[string]float64, date string, line float64) writeBand {
	n := c.Config.BaselineDays
	value := func(d string) float64 { return math.Max(vals[d], floors[d]) }
	marks := map[string]bool{}
	at := func(d string) writeBand {
		var b writeBand
		var all, kept float64
		for _, bd := range baseDates(d, n) {
			if _, read := floors[bd]; !read {
				continue
			}
			b.days++
			all = math.Max(all, value(bd))
			if marks[bd] {
				b.over++
			} else {
				kept = math.Max(kept, value(bd))
			}
		}
		b.max = kept
		if b.over*2 >= b.days {
			b.max = all // 半分以上の日が超えた: 新しいふだん
		}
		return b
	}
	for i := 2 * n; i >= 1; i-- {
		d := addDays(date, -i)
		if _, read := floors[d]; !read {
			continue
		}
		if b, v := at(d), value(d); v >= line && (b.days == 0 || v > c.Config.Factor*b.max) {
			marks[d] = true
		}
	}
	return at(date)
}

// writeHour は finding の by_hour の 1 つ (one_subject)。
type writeHour struct {
	Count       float64 `json:"count"`
	Paths       float64 `json:"distinct_paths"`
	PerPath     float64 `json:"per_path"`
	Status4xx   float64 `json:"status_4xx"`
	Status5xx   float64 `json:"status_5xx"`
	StatusOther float64 `json:"status_other"`
	Severity    string  `json:"severity"`
	LowerBound  bool    `json:"lower_bound,omitempty"` // A が行の上限で切れた時 (数は下限)
	Scattered   bool    `json:"scattered,omitempty"`   // 対象が散っている (重大度を low にした)
	hourPart
}

// keepFrom は、途中だった old を h で書き換えるときに、その時の重大度を下げない (知らせた重大度と食い違わないように)。
func (h writeHour) keepFrom(old writeHour) writeHour {
	if Severity(old.Severity).Rank() > Severity(h.Severity).Rank() {
		h.Severity = old.Severity
	}
	return h
}

// writeManyHour は finding の by_hour の 1 つ (many_subjects)。
type writeManyHour struct {
	Subjects   int      `json:"subjects"`
	Count      float64  `json:"count"`
	Paths      float64  `json:"distinct_paths"`
	Status4xx  float64  `json:"status_4xx"`
	Status5xx  float64  `json:"status_5xx"`
	Users      []string `json:"users,omitempty"` // 件数の多い順に maxWriteUsers まで (利用者の単位)
	IPs        []string `json:"ips,omitempty"`   // 同じく、送り元の単位
	LowerBound bool     `json:"lower_bound,omitempty"`
	hourPart
}

func newWriteHour(v *writeCell) writeHour {
	n := v.n
	paths := math.Max(1, math.Min(v.paths, n))
	s4 := math.Min(v.s4, n)
	s5 := math.Min(v.s5, n-s4)
	return writeHour{Count: n, Paths: paths, PerPath: math.Round(n/paths*100) / 100, Status4xx: s4, Status5xx: s5, StatusOther: n - s4 - s5}
}

// EvaluateWithNotes は Evaluate と同じ観測に、coverage.notes の注記 (平常帯の蓄積待ち、切れた時、落とした候補) を添えて返す (Noter)。
func (c WriteRepeat) EvaluateWithNotes(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []string, error) {
	// hourly はいつも前の日も評価する (ADR 0147)。注記は窓の日だけ (own)
	dates, own := hourlyDates(w), ownDates(w)
	if len(dates) == 0 || c.Disabled() != "" {
		return nil, nil, nil
	}
	var obs []Observation
	var notes []string
	// 単位ごとに、別の日の値と平常帯で、同じ規則を当てる (ADR 0154)
	for _, subject := range c.subjects() {
		u, ok := writeUnits[subject]
		if !ok {
			continue
		}
		o, n, err := c.evaluateUnit(ctx, q, u, dates, own, al)
		if err != nil {
			return nil, nil, err
		}
		obs = append(obs, o...)
		for _, s := range n {
			if !slices.Contains(notes, s) {
				notes = append(notes, s)
			}
		}
	}
	return obs, notes, nil
}

func (c WriteRepeat) evaluateUnit(ctx context.Context, q store.Query, u writeUnit, dates []string, own map[string]bool, al *allowlist.List) ([]Observation, []string, error) {
	in, err := c.load(ctx, q, u, addDays(dates[0], -c.Config.RebuildDays()-c.Config.BaselineDays), dates[len(dates)-1])
	if err != nil {
		return nil, nil, err
	}
	ip := u.subject == WriteSubjectIP
	word, lead := writeSubjectWord(u.subject), ""
	if ip {
		lead = "送り元の単位: "
	}
	if c.except != nil {
		for _, s := range in {
			for k, v := range s.cells {
				day, err := time.Parse(record.DateLayout, k.date)
				if err != nil {
					continue
				}
				first, last := hourMillis(day.Add(time.Duration(int(k.hour[0]-'0')*10+int(k.hour[1]-'0')) * time.Hour))
				if c.except.drop(writeSubjectKey(u.subject, k.user), c.except.endpoint(k.endpoint), first, last, v.n) {
					delete(s.cells, k)
				}
			}
		}
	}
	var obs []Observation
	var notes []string
	note := func(format string, a ...any) {
		if s := writeRepeatName + ": " + lead + fmt.Sprintf(format, a...); !slices.Contains(notes, s) {
			notes = append(notes, s)
		}
	}
	cfg := c.Config
	for _, src := range cfg.Sources {
		s := in[src]
		if s == nil {
			continue
		}
		for _, date := range dates {
			if len(s.cut[date]) == 0 {
				continue // その日の口をまだ読んでいない
			}
			if own[date] {
				for _, hh := range hoursOfDay {
					if s.cut[date][hh] {
						note("%s の %s の %s 時はクエリ A が行の上限で切れた (件数は下限。線を超えていれば知らせ、超えていなければ分からない)", date, src, hh)
					}
				}
				if s.dropped[date] {
					note("%s の %s は、線に届きうる (%s, 口, 時) の組が多く、件数の少ない組を残していない (many_subjects の%sの数は下限)", date, src, word, word)
				}
			}
			// 読んだ日の数は、口に依らない (口を読んだ日)
			days := c.band(nil, s.floorPeak, date, math.Inf(1)).days
			ready := days >= cfg.MinBaselineDays
			if !ready && own[date] {
				note("%s の %s は平常帯の蓄積待ち (読んだ日 %d / %d。あと %d 日)。one_subject は件数の線だけで判定し、many_subjects は endpoints の行に min_subjects を書いた口だけ判定している",
					date, src, days, cfg.MinBaselineDays, cfg.MinBaselineDays-days)
			}
			type oneKey struct{ user, endpoint string }
			ones := map[oneKey]map[string]writeHour{}
			sharedOf := map[oneKey]*allowlist.SharedSourceEntry{}
			type manyKey struct{ endpoint, hour string }
			subjects := map[manyKey][]writeCellKey{}
			bands := map[string]writeBand{}
			for k, v := range s.cells {
				if k.date != date || v.n < 1 {
					continue
				}
				o := c.rule(u.subject, k.endpoint)
				if o.Skip || ip && writeIPAllowed(al, k.user) {
					continue
				}
				if v.n >= float64(cfg.SubjectMin) {
					mk := manyKey{k.endpoint, k.hour}
					subjects[mk] = append(subjects[mk], k)
				}
				lo, hi := o.MinCount, o.HighCount
				var shared *allowlist.SharedSourceEntry
				if ip {
					// 人の多い送信元は、下限を high_count に上げ、medium より上げない (dest_fanout と同じ扱い)
					if e, ok := writeIPShared(al, k.user, date); ok {
						shared, lo = e, hi
					}
				}
				if v.n < lo {
					continue
				}
				b, ok := bands[k.endpoint]
				if !ok {
					b = c.band(s.peaks[k.endpoint], s.floorPeak, date, lo)
					bands[k.endpoint] = b
				}
				if ready && !(v.n > cfg.Factor*b.max) {
					continue
				}
				h := newWriteHour(v)
				sev := Medium
				if hf := cfg.HighBandFactor(); shared == nil && (v.n >= hi || ready && hf > 0 && v.n >= hf*b.max) {
					sev = High
				}
				if sc := cfg.Scatter(); sc > 0 && h.Count/h.Paths < sc {
					sev, h.Scattered = Low, true
				}
				h.Severity, h.LowerBound, h.hourPart = string(sev), s.cut[date][k.hour], s.part(date, k.hour)
				if shared != nil {
					sharedOf[oneKey{k.user, k.endpoint}] = shared
				}
				ok1 := oneKey{k.user, k.endpoint}
				if ones[ok1] == nil {
					ones[ok1] = map[string]writeHour{}
				}
				ones[ok1][k.hour] = h
			}
			oneKeys := make([]oneKey, 0, len(ones))
			for k := range ones {
				oneKeys = append(oneKeys, k)
			}
			sort.Slice(oneKeys, func(i, j int) bool {
				if oneKeys[i].endpoint != oneKeys[j].endpoint {
					return oneKeys[i].endpoint < oneKeys[j].endpoint
				}
				return oneKeys[i].user < oneKeys[j].user
			})
			for _, k := range oneKeys {
				obs = append(obs, c.observeOne(u.subject, src, date, k.user, k.endpoint, ones[k], bands[k.endpoint], ready, c.rule(u.subject, k.endpoint), sharedOf[k]))
			}
			// many_subjects
			manyHours := map[string]map[string]writeManyHour{}
			manyBand := map[string]writeBand{}
			for mk, cells := range subjects {
				o := c.rule(u.subject, mk.endpoint)
				need := o.MinSubjects
				if len(cells) < need || !ready && !o.MinSubjectsSet {
					continue
				}
				b, ok := manyBand[mk.endpoint]
				if !ok {
					b = c.band(s.subjects[mk.endpoint], s.floorSubjects, date, float64(need))
					manyBand[mk.endpoint] = b
				}
				if ready && !(float64(len(cells)) > cfg.Factor*b.max) {
					continue
				}
				sort.Slice(cells, func(i, j int) bool {
					if x, y := s.cells[cells[i]].n, s.cells[cells[j]].n; x != y {
						return x > y
					}
					return cells[i].user < cells[j].user
				})
				h := writeManyHour{Subjects: len(cells), LowerBound: s.cut[date][mk.hour] || s.dropped[date], hourPart: s.part(date, mk.hour)}
				for i, ck := range cells {
					x := newWriteHour(s.cells[ck])
					h.Count, h.Paths, h.Status4xx, h.Status5xx = h.Count+x.Count, h.Paths+x.Paths, h.Status4xx+x.Status4xx, h.Status5xx+x.Status5xx
					if i < maxWriteUsers && ip {
						h.IPs = append(h.IPs, ck.user)
					} else if i < maxWriteUsers {
						h.Users = append(h.Users, ck.user)
					}
				}
				if manyHours[mk.endpoint] == nil {
					manyHours[mk.endpoint] = map[string]writeManyHour{}
				}
				manyHours[mk.endpoint][mk.hour] = h
			}
			eps := make([]string, 0, len(manyHours))
			for ep := range manyHours {
				eps = append(eps, ep)
			}
			sort.Strings(eps)
			for _, ep := range eps {
				obs = append(obs, c.observeMany(u.subject, src, date, ep, manyHours[ep], manyBand[ep], ready, c.rule(u.subject, ep)))
			}
		}
	}
	return obs, notes, nil
}

func (c WriteRepeat) observeOne(subject, src, date, user, ep string, by map[string]writeHour, b writeBand, ready bool, o WriteRule, shared *allowlist.SharedSourceEntry) Observation {
	hours := make([]string, 0, len(by))
	sev, most := Low, writeHour{}
	for hh, h := range by {
		hours = append(hours, hh)
		if s := Severity(h.Severity); s.Rank() > sev.Rank() {
			sev = s
		}
		if h.Count > most.Count {
			most = h
		}
	}
	sort.Strings(hours)
	cfg := c.Config
	data := map[string]any{"reason": writeReasonOne, "source": src, "date": date, "user": user, "endpoint": ep, "hours": hours, "by_hour": by, "baseline": b.data(ready),
		"min_count": o.MinCount, "high_count": o.HighCount, "factor": cfg.Factor, "high_factor": cfg.HighBandFactor()}
	who := "1 人の利用者が同じ書き込みの口をくり返した"
	if subject == WriteSubjectIP {
		// 送り元の単位: IP をそのまま出す (利用者の番号は出さない。組を作らない)
		delete(data, "user")
		data["subject"], data["ip"] = WriteSubjectIP, user
		who = "1 つの送り元が、番号の無い書き込みで同じ口をくり返した"
	}
	band := "平常帯なし"
	if ready {
		band = fmt.Sprintf("ふだんの最大 %.0f 件", b.max)
	}
	shape := ""
	if sev == Low {
		shape = "。対象が散っている (一括作業の形)"
	}
	summary := fmt.Sprintf("%s: %s の %s が %s (%s。時 %s。最も多い時 %.0f 件、異なる実パス %.0f、4xx %.0f・5xx %.0f。%s%s)",
		who, date, user, ep, src, strings.Join(hours, "・"), most.Count, most.Paths, most.Status4xx, most.Status5xx, band, shape)
	if shared != nil {
		summary += "。人の多い送信元 (shared_sources) の下限を超えた"
		addShared(data, shared)
	}
	summary += partialText(by)
	return Observation{Check: writeRepeatName, Key: writeReasonOne + "|" + src + "|" + writeSubjectKey(subject, user) + "|" + date + "|" + ep, Severity: sev, Summary: summary, Fingerprint: fingerprint(sev, nil), Data: data,
		grow: growHours(by, func(h writeHour) bool { return Severity(h.Severity).Rank() > 0 },
			func(all map[string]writeHour) Observation {
				return c.observeOne(subject, src, date, user, ep, all, b, ready, o, shared)
			})}
}

func (c WriteRepeat) observeMany(subject, src, date, ep string, by map[string]writeManyHour, b writeBand, ready bool, o WriteRule) Observation {
	hours := make([]string, 0, len(by))
	most := writeManyHour{}
	for hh, h := range by {
		hours = append(hours, hh)
		if h.Subjects > most.Subjects {
			most = h
		}
	}
	sort.Strings(hours)
	cfg := c.Config
	data := map[string]any{"reason": writeReasonMany, "source": src, "date": date, "endpoint": ep, "hours": hours, "by_hour": by, "baseline": b.data(ready),
		"subject_min": cfg.SubjectMin, "min_subjects": o.MinSubjects, "factor": cfg.Factor}
	who, unit, key := "同じ書き込みの口を、多くの利用者がそれぞれくり返した", "人", writeReasonMany+"|"+src
	if subject == WriteSubjectIP {
		data["subject"] = WriteSubjectIP
		who, unit, key = "同じ書き込みの口を、多くの送り元がそれぞれ番号の無い書き込みでくり返した", "個", key+"|ip"
	}
	band := "平常帯なし"
	if ready {
		band = fmt.Sprintf("ふだんの最大 %.0f %s", b.max, unit)
	}
	summary := fmt.Sprintf("%s: %s の %s (%s。時 %s。最も多い時 %d %sが %d 回以上、合わせて %.0f 件、4xx %.0f・5xx %.0f。%s)",
		who, date, ep, src, strings.Join(hours, "・"), most.Subjects, unit, cfg.SubjectMin, most.Count, most.Status4xx, most.Status5xx, band) + partialText(by)
	return Observation{Check: writeRepeatName, Key: key + "|" + date + "|" + ep, Severity: High, Summary: summary, Fingerprint: fingerprint(High, nil), Data: data,
		grow: growHours(by, nil, func(all map[string]writeManyHour) Observation {
			return c.observeMany(subject, src, date, ep, all, b, ready, o)
		})}
}
