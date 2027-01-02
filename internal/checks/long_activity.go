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

// LongActivity は、1 人の利用者の書き込みが、人には続けられない長さで続く動きを見る (ADR 0152)。
// 材料は cwlogs の long_activity_* の日の値 (クエリ A が今も数えている通った書き込みから作る。Insights は流さず、A の文も変えない)。
//
// 決定 (ADR 0152):
//   - 稼働した時 = 1 利用者が UTC の 1 時間に active_writes 回以上書き込んだ時。それが min_hours 以上続いたら high。medium の段も、1 日の合計の線も無い
//   - 連続は日をまたいで 1 つに数える。Key は <ソース>|<利用者>|<連続の始まりの時>。続きが伸びても Key は変わらず、同じ連続が毎時に新しい finding にならない
//   - 始まりは、評価する日の初めから LongActivityLookbackDays (31 日) までさかのぼって探す (連続が読んだ範囲の初めに届いたときだけ、範囲を広げて読む)。
//     それより長い連続は、始まりをその日の頭で切り (start_truncated)、Key は日ごとに変わる (1 日に 1 つの新しい finding。31 日休まないアカウントは exempt_users に書く)
//   - 評価する日 (hourly は前の日も。ADR 0147) にかかる連続だけを出す。その前に終わった連続は、その日の run が出した
//   - 読んでいない時と、行の上限で切れて線に届かなかった時は「分からない」。連続はそこで切り (分からない時を稼働とみなして high にしない)、
//     挟めば min_hours に届く利用者の数を coverage.notes に出す (黙って途切れにしない)。切れた時でも、残った数が線以上なら稼働した時 (下限でも超えている)
//   - 日の値に IP は無い。finding にも出さない
type LongActivity struct {
	except *exceptRun // 見張りの一覧の例外 (ApplyExceptions。ADR 0166)
	Config config.LongActivity
	// Subjects は見る単位 (空なら Config の subjects。それも無ければ利用者だけ。ADR 0154)。送り元の単位は、番号の無い書き込みだけを数えた日の値を読む。
	Subjects []string
}

// longIPLookbackDays は、送り元の単位で連続の始まりをさかのぼる日数の上限。IP を key に持つ日の値は期限 (retention.user_ip_days) で消えるので、
// 利用者の単位 (config.LongActivityLookbackDays) より短くする。これより長い連続は始まりを切り、Key は日ごとに変わる (外す口に書くか、allowlist に書く)。
const longIPLookbackDays = 7

// longUnit は、1 つの単位の日の値の名前と、さかのぼる日数。
type longUnit struct {
	subject             string
	hour, read, dropped string
	top                 string
	lookback            int
}

var longUnits = map[string]longUnit{
	WriteSubjectUser: {WriteSubjectUser, cwlogs.MetricLongActivityHour, cwlogs.MetricLongActivityHoursRead, cwlogs.MetricLongActivityDropped, cwlogs.MetricLongActivityTop, config.LongActivityLookbackDays},
	WriteSubjectIP:   {WriteSubjectIP, cwlogs.MetricLongActivityIPHour, cwlogs.MetricLongActivityIPHoursRead, cwlogs.MetricLongActivityIPDropped, cwlogs.MetricLongActivityIPTop, longIPLookbackDays},
}

func (c LongActivity) subjects() []string {
	if len(c.Subjects) > 0 {
		return c.Subjects
	}
	if len(c.Config.Subjects) > 0 {
		return c.Config.Subjects
	}
	return []string{WriteSubjectUser}
}

// UserIPNeeds は読む、期限のある日の値 (送り元の単位の、稼働した時。ADR 0154)。利用者の単位だけなら読まない。
func (c LongActivity) UserIPNeeds(w collect.Window) []UserIPNeed {
	if !slices.Contains(c.subjects(), WriteSubjectIP) || c.Disabled() != "" {
		return nil
	}
	dates := hourlyDates(w)
	if len(dates) == 0 {
		return nil
	}
	return []UserIPNeed{{From: record.KindHTTPUserActivity, Read: cwlogs.MetricLongActivityIPHoursRead, Covers: c.Config.Covers, First: dates[0], Last: dates[len(dates)-1],
		Effect: "送り元の単位の long_activity が判定できない (0 件を「無かった」と読まない)"}}
}

const longActivityName = "long_activity"

// maxLongHours は finding の by_hour に並べる時の数 (連続の最後から)。
const maxLongHours = 48

// maxLongEndpoints は finding に並べる口の数 (連続の間の書き込みの多い順)。
const maxLongEndpoints = 3

func (LongActivity) Name() string         { return longActivityName }
func (LongActivity) Cadence() Cadence     { return Hourly }
func (LongActivity) Mode() Mode           { return ModeEvent }
func (LongActivity) Needs() []record.Kind { return []record.Kind{record.KindHTTPUserActivity} }

// Disabled は、数えるソースが無いとき (既定) に理由を返す (ADR 0014)。
func (c LongActivity) Disabled() string {
	if !c.Config.Enabled() {
		return "checks." + longActivityName + ".sources is empty (nothing to count; see `arata help ai playbook " + longActivityName + "`)"
	}
	return ""
}

func (c LongActivity) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	obs, _, err := c.EvaluateWithNotes(ctx, q, w, al)
	return obs, err
}

// longSource は 1 つのソースの日の値。
type longSource struct {
	active  map[string]map[time.Time]float64            // 利用者 → 稼働した時 → 書き込みの数
	read    map[time.Time]bool                          // 読んだ時 → 行の上限で切れたか
	dropped map[string]bool                             // 組を上限で落とした日
	ops     map[string]map[time.Time]map[string]float64 // 利用者 → 時 → 口 → 書き込みの数 (時ごとの多い口だけ。判定には使わない)
}

// longEndpoint は finding の top_endpoints の 1 つ。時ごとに多い口だけを残した値の和なので、数は下限。
type longEndpoint struct {
	Endpoint string  `json:"endpoint"`
	Writes   float64 `json:"writes"`
}

// longHour は finding の by_hour の 1 つ。
type longHour struct {
	Hour       string  `json:"hour"` // 2006-01-02T15 (UTC)
	Writes     float64 `json:"writes"`
	LowerBound bool    `json:"lower_bound,omitempty"` // A が行の上限で切れた時 (数は下限)
}

const longHourLayout = "2006-01-02T15"

func (c LongActivity) load(ctx context.Context, q store.Query, u longUnit, from, to string) (map[string]*longSource, error) {
	out := map[string]*longSource{}
	get := func(metric string, fn func(s *longSource, m record.Metric, day time.Time)) error {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: metric, From: from, To: to, Sources: c.Config.Sources})
		if err != nil {
			return err
		}
		for _, m := range ms {
			day, perr := time.Parse(record.DateLayout, m.Date)
			if perr != nil || !c.Config.Covers(m.Source) || !(m.Value >= 0) || math.IsInf(m.Value, 1) {
				continue
			}
			if out[m.Source] == nil {
				out[m.Source] = &longSource{active: map[string]map[time.Time]float64{}, read: map[time.Time]bool{}, dropped: map[string]bool{}, ops: map[string]map[time.Time]map[string]float64{}}
			}
			m.Value = math.Min(m.Value, maxWriteCount)
			fn(out[m.Source], m, day)
		}
		return nil
	}
	hourOf := func(day time.Time, hh string) time.Time {
		return day.Add(time.Duration(int(hh[0]-'0')*10+int(hh[1]-'0')) * time.Hour)
	}
	if err := get(u.read, func(s *longSource, m record.Metric, day time.Time) {
		if validHour(m.Key) {
			h := hourOf(day, m.Key)
			s.read[h] = s.read[h] || m.Value > 0
		}
	}); err != nil {
		return nil, err
	}
	if err := get(u.dropped, func(s *longSource, m record.Metric, _ time.Time) {
		if m.Key == cwlogs.LongActivityHourOf && m.Value > 0 {
			s.dropped[m.Date] = true
		}
	}); err != nil {
		return nil, err
	}
	err := get(u.hour, func(s *longSource, m record.Metric, day time.Time) {
		// 送り元は : を含むので、最後の | で切る
		i := strings.LastIndex(m.Key, "|")
		ok := i >= 0
		user, hh := "", ""
		if ok {
			user, hh = m.Key[:i], m.Key[i+1:]
		}
		// 線に届かない値は稼働した時に数えない (収集は残さないが、ストアの値は信用しない)
		if !ok || !validWriteSubject(u.subject, user) || !validHour(hh) || m.Value < float64(c.Config.ActiveWrites) {
			return
		}
		if s.active[user] == nil {
			s.active[user] = map[time.Time]float64{}
		}
		s.active[user][hourOf(day, hh)] = m.Value
	})
	if err != nil {
		return nil, err
	}
	err = get(u.top, func(s *longSource, m record.Metric, day time.Time) {
		// <利用者か送り元>|<時>|<口>。口は | を含まない (ValidWriteEndpoint) ので、後ろから切る
		i := strings.LastIndex(m.Key, "|")
		if i < 0 {
			return
		}
		rest, ep := m.Key[:i], m.Key[i+1:]
		j := strings.LastIndex(rest, "|")
		if j < 0 || !validHour(rest[j+1:]) || !cwlogs.ValidWriteEndpoint(ep) || !(m.Value >= 1) {
			return
		}
		user, h := rest[:j], hourOf(day, rest[j+1:])
		if _, ok := s.active[user][h]; !ok {
			return // 稼働した時の内訳だけを使う
		}
		if s.ops[user] == nil {
			s.ops[user] = map[time.Time]map[string]float64{}
		}
		if s.ops[user][h] == nil {
			s.ops[user][h] = map[string]float64{}
		}
		s.ops[user][h][ep] = m.Value
	})
	return out, err
}

// topEndpoints は [start, end] の時の内訳を足した、書き込みの多い口。内訳の無い連続 (口を読んでいないソース・この値を残す前の版で読んだ時) では空。
func topEndpoints(ops map[time.Time]map[string]float64, start, end time.Time) []longEndpoint {
	sum := map[string]float64{}
	for h := start; !h.After(end); h = h.Add(time.Hour) {
		for ep, n := range ops[h] {
			sum[ep] = math.Min(sum[ep]+n, maxWriteCount)
		}
	}
	out := make([]longEndpoint, 0, len(sum))
	for ep, n := range sum {
		out = append(out, longEndpoint{ep, n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Writes != out[j].Writes {
			return out[i].Writes > out[j].Writes
		}
		return out[i].Endpoint < out[j].Endpoint
	})
	return out[:min(len(out), maxLongEndpoints)]
}

// EvaluateWithNotes は Evaluate と同じ観測に、coverage.notes の注記 (読んでいない時、切れた時、落とした組) を添えて返す (Noter)。
func (c LongActivity) EvaluateWithNotes(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []string, error) {
	dates, own := hourlyDates(w), ownDates(w)
	if len(dates) == 0 || c.Disabled() != "" {
		return nil, nil, nil
	}
	first, err := time.Parse(record.DateLayout, dates[0])
	if err != nil {
		return nil, nil, nil
	}
	var obs []Observation
	var notes []string
	// 単位ごとに、別の日の値で、同じ規則を当てる (ADR 0154)
	for _, subject := range c.subjects() {
		u, ok := longUnits[subject]
		if !ok {
			continue
		}
		o, n, err := c.evaluateUnit(ctx, q, u, dates, own, first, al)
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

func (c LongActivity) evaluateUnit(ctx context.Context, q store.Query, u longUnit, dates []string, own map[string]bool, first time.Time, al *allowlist.List) ([]Observation, []string, error) {
	var err error
	ip := u.subject == WriteSubjectIP
	word, lead := writeSubjectWord(u.subject), ""
	if ip {
		lead = "送り元の単位: "
	}
	limit := first.AddDate(0, 0, -u.lookback)
	// はじめは 2 日前から読み、連続が読んだ範囲の初めに届いたときだけ広げる (ふだんの run で 31 日ぶんを読まない)
	from := first.AddDate(0, 0, -2)
	var in map[string]*longSource
	for {
		in, err = c.load(ctx, q, u, from.Format(record.DateLayout), dates[len(dates)-1])
		if err != nil {
			return nil, nil, err
		}
		reached := false
		for _, s := range in {
			for _, hours := range s.active {
				if _, ok := hours[from]; ok {
					reached = true
				}
			}
		}
		if !reached || !from.After(limit) {
			break
		}
		if from = from.AddDate(0, 0, -7); from.Before(limit) {
			from = limit
		}
	}
	var obs []Observation
	var notes []string
	note := func(format string, a ...any) {
		if s := longActivityName + ": " + lead + fmt.Sprintf(format, a...); !slices.Contains(notes, s) {
			notes = append(notes, s)
		}
	}
	cfg := c.Config
	for _, src := range cfg.Sources {
		s := in[src]
		if s == nil {
			continue
		}
		// 読んだ範囲 (最初に読んだ時から、最後に読んだ時まで) の中の、読んでいない時と切れた時
		var lo, hi time.Time
		for h := range s.read {
			if lo.IsZero() || h.Before(lo) {
				lo = h
			}
			if h.After(hi) {
				hi = h
			}
		}
		unread, cut := map[string][]string{}, map[string][]string{}
		if !lo.IsZero() {
			for h := lo; !h.After(hi); h = h.Add(time.Hour) {
				day := h.Format(record.DateLayout)
				if !own[day] {
					continue
				}
				switch isCut, ok := s.read[h]; {
				case !ok:
					unread[day] = append(unread[day], h.Format("15"))
				case isCut:
					cut[day] = append(cut[day], h.Format("15"))
				}
			}
		}
		for _, day := range dates {
			if hs := unread[day]; len(hs) > 0 {
				note("%s の %s の %s 時を読んでいない (連続はそこで途切れたとみなす。その時を読めば、次の run が判定する)", day, src, strings.Join(hs, "・"))
			}
			if hs := cut[day]; len(hs) > 0 {
				note("%s の %s の %s 時はクエリ A が行の上限で切れた (書き込みの数は下限。線に届かなかった%sの連続は、そこで途切れたとみなす)", day, src, strings.Join(hs, "・"), word)
			}
			if own[day] && s.dropped[day] {
				note("%s の %s は、稼働した (%s, 時) の組が多く、書き込みの少ない組を残していない (その%sの連続は途切れて見えうる)", day, src, word, word)
			}
		}
		// maybe は「分からない」時 (読んだ範囲の中の、読んでいない時か切れた時)
		maybe := func(h time.Time) bool {
			if lo.IsZero() || h.Before(lo) || h.After(hi) {
				return false
			}
			isCut, ok := s.read[h]
			return !ok || isCut
		}
		users := make([]string, 0, len(s.active))
		for u := range s.active {
			users = append(users, u)
		}
		sort.Strings(users)
		bridged, sharedRuns := 0, 0
		for _, user := range users {
			hours := s.active[user]
			if ip && writeIPAllowed(al, user) {
				continue // allowlist の source_ips (収集の後に足した項目も当てる)
			}
			starts := make([]time.Time, 0, len(hours))
			for h := range hours {
				if _, prev := hours[h.Add(-time.Hour)]; !prev {
					starts = append(starts, h)
				}
			}
			sort.Slice(starts, func(i, j int) bool { return starts[i].Before(starts[j]) })
			kept := c.except.exceptHours(writeSubjectKey(u.subject, user), hours, s.ops[user], float64(cfg.ActiveWrites))
			reported := map[time.Time]bool{} // 知らせた連続の始まり
			ends := map[time.Time]time.Time{}
			for _, start := range starts {
				end := start // 最後の稼働した時
				for {
					if _, ok := hours[end.Add(time.Hour)]; !ok {
						break
					}
					end = end.Add(time.Hour)
				}
				ends[start] = end
				n := int(end.Sub(start)/time.Hour) + 1
				if n < cfg.MinHours || end.Before(first) {
					continue
				}
				reported[start] = true
				if ip {
					// 人の多い送信元は知らせず、数を注記する (login_bruteforce の new_top_ip と同じ扱い)
					if _, ok := writeIPShared(al, user, end.Format(record.DateLayout)); ok {
						sharedRuns++
						continue
					}
				}
				// 例外を除いた残り: 元の連続 1 つに 1 件のまま、Key も元の始まりのまま (割れた時は一番長い残りを見出しにする)
				a, b, left := longestRun(kept, start, end)
				if left < cfg.MinHours {
					continue
				}
				obs = append(obs, c.observe(u, src, user, longRun{start, end}, a, b, kept, s.read, topEndpoints(s.ops[user], a, b), start.Equal(from) && !from.After(limit)))
			}
			// 分からない時を挟めば線に届く連続 (どれも知らせていないもの) があるか
			for i := 0; i < len(starts); i++ {
				j, any := i, reported[starts[i]]
				for j+1 < len(starts) {
					gap := true
					for h := ends[starts[j]].Add(time.Hour); h.Before(starts[j+1]); h = h.Add(time.Hour) {
						gap = gap && maybe(h)
					}
					if !gap {
						break
					}
					j++
					any = any || reported[starts[j]]
				}
				if end := ends[starts[j]]; j > i && !any && !end.Before(first) && own[end.Format(record.DateLayout)] && int(end.Sub(starts[i])/time.Hour)+1 >= cfg.MinHours {
					bridged++
					break
				}
				i = j
			}
		}
		if bridged > 0 && ip {
			note("%s は、読んでいない時・切れた時を挟むと %d 時間以上続く送り元が %d 個ある (判定していない。0 件を「無かった」と読まない)", src, cfg.MinHours, bridged)
		} else if bridged > 0 {
			note("%s は、読んでいない時・切れた時を挟むと %d 時間以上続く利用者が %d 人いる (判定していない。0 件を「無かった」と読まない)", src, cfg.MinHours, bridged)
		}
		if sharedRuns > 0 {
			note("%s は、人の多い送信元 (shared_sources) の %d 時間以上の連続が %d 個ある (知らせていない)", src, cfg.MinHours, sharedRuns)
		}
	}
	return obs, notes, nil
}

// longRun は元の連続 (例外を除く前) の、最初と最後の稼働した時。
type longRun struct{ start, end time.Time }

// observe は 1 つの連続 [start, end] の指摘。run は例外を除く前の連続で、Key はその始まり。
func (c LongActivity) observe(u longUnit, src, user string, run longRun, start, end time.Time, hours map[time.Time]float64, read map[time.Time]bool, top []longEndpoint, truncated bool) Observation {
	n := int(end.Sub(start)/time.Hour) + 1
	var by []longHour
	total := 0.0
	for h := start; !h.After(end); h = h.Add(time.Hour) {
		total = math.Min(total+hours[h], maxWriteCount)
		if int(end.Sub(h)/time.Hour) < maxLongHours {
			by = append(by, longHour{Hour: h.Format(longHourLayout), Writes: hours[h], LowerBound: read[h]})
		}
	}
	data := map[string]any{"source": src, "user": user, "first_time": start.Format(time.RFC3339), "last_time": end.Add(time.Hour - time.Second).Format(time.RFC3339),
		"hours": n, "total_writes": total, "by_hour": by, "active_writes": c.Config.ActiveWrites, "min_hours": c.Config.MinHours}
	cutNote := ""
	if truncated {
		data["start_truncated"] = true
		cutNote = fmt.Sprintf("。始まりは %d 日より前 (さかのぼる上限で切った)", u.lookback)
	}
	if whole := int(run.end.Sub(run.start)/time.Hour) + 1; whole != n {
		data["run_start"], data["run_end"], data["excepted_hours"] = run.start.Format(time.RFC3339), run.end.Add(time.Hour-time.Second).Format(time.RFC3339), whole-n
		cutNote += exceptNote(run.start, run.end, whole-n)
	}
	topNote := ""
	if len(top) > 0 {
		data["top_endpoints"] = top
		parts := make([]string, len(top))
		for i, e := range top {
			parts[i] = fmt.Sprintf("%s %.0f 回", e.Endpoint, e.Writes)
		}
		topNote = "。多い口: " + strings.Join(parts, "、")
	}
	who := "1 人の利用者の書き込みが"
	if u.subject == WriteSubjectIP {
		// 送り元の単位: IP をそのまま出す (利用者の番号は出さない。組を作らない)
		delete(data, "user")
		data["subject"], data["ip"] = WriteSubjectIP, user
		who = "1 つの送り元の、番号の無い書き込みが"
	}
	summary := fmt.Sprintf("%s、休みなく %d 時間続いた: %s の %s が %s から (UTC。1 時間に %d 回以上の書き込みが続いた。合わせて %.0f 回%s%s)",
		who, n, src, user, start.Format(longHourLayout), c.Config.ActiveWrites, total, topNote, cutNote)
	return Observation{Check: longActivityName, Key: src + "|" + writeSubjectKey(u.subject, user) + "|" + run.start.Format(longHourLayout), Severity: High, Summary: summary, Fingerprint: fingerprint(High, nil), Data: data, grow: replaceLonger}
}
