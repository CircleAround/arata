package checks

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/iporgs"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// UserWatch は、設定に書いた利用者 (運営の人など) の要求を時ごとに見て、国外の送り元・要求の数・通った書き込みの数で知らせる (ADR 0144)。
// 材料は cwlogs の user_watch_hour・user_watch_country・user_watch_hours_read (クエリ A の部品の行から作る。Insights は流さない)。
//
// 決定 (ADR 0144 の 1 節):
//   - 国外 (foreign): countries に無い国の送り元が 1 つでもあれば foreign_severity。国を引けない送り元 (unknown) は国外にせず、数を data と coverage に、送り元の全体の数と並べて出す
//   - 要求の数 (requests) は max_requests、通った書き込み (writes) は max_writes を書いたときだけ、超えた時に severity。重大度は設定に書いた値のまま
//   - Key は `<利用者>|<日>|<requests か writes か foreign>`。同じ日の時は 1 つにまとめる。送り元の値は持たない
//
// 決定 (実装): A が行の上限で切れた時の数は下限なので、超えていれば知らせ (lower_bound)、超えていなければ「分からない」として coverage.notes に出す (waf_rule_shift の増えと同じ)。
type UserWatch struct {
	Config config.UserWatch
	// Activity はソース id が材料を出すか (config.Checks.ActivitySource)。
	Activity func(id string) bool
	// Orgs は国の表 (Registry.SetOrgs)。国を引くのは収集で、ここでは表が無い・古いことを知らせるためだけに見る。
	Orgs           *iporgs.Table
	OrgsUnreadable bool
	// WAF はソース id が signup_waf を流すか (config.SignupWAF.Enabled。waf_actions の材料。ADR 0146)。
	WAF func(id string) bool
}

const (
	userWatchName = "user_watch"
	watchForeign  = "foreign"
)

func (UserWatch) Name() string         { return userWatchName }
func (UserWatch) Cadence() Cadence     { return Hourly }
func (UserWatch) Mode() Mode           { return ModeEvent }
func (UserWatch) Needs() []record.Kind { return []record.Kind{record.KindHTTPUserActivity} }

// Disabled は、見張る利用者が無いとき (既定) に理由を返す (ADR 0014)。
func (c UserWatch) Disabled() string {
	if !c.Config.Enabled() {
		return "checks." + userWatchName + ".users is empty (nothing to judge; see `arata help ai playbook " + userWatchName + "`)"
	}
	return ""
}

func (c UserWatch) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	obs, _, err := c.EvaluateWithNotes(ctx, q, w, al)
	return obs, err
}

// watchHour は見張る利用者 1 人の、時 1 つの数。
type watchHour struct {
	Requests float64 `json:"requests"`
	// Writes は通った書き込みの数。A が書き込みを数えない設定 (after_reset が無い) では無い (0 件と分ける)。
	Writes *float64 `json:"writes,omitempty"`
	// Sources は異なる送り元の数 (国を引けないものを含む)。UnknownSources はそのうち国を引けない数、Countries は国ごとの数 (引けないものを含まない)。
	Sources        float64            `json:"sources"`
	UnknownSources float64            `json:"unknown_sources"`
	Countries      map[string]float64 `json:"countries,omitempty"`
	LowerBound     bool               `json:"lower_bound,omitempty"` // A が行の上限で切れた時 (数は下限)
	hourPart
}

// watchKey は利用者 1 人の (日, 時)。
type watchKey struct{ user, date, hour string }

// maxWatchCount は時の数の上限 (ストアの値は信用しない。足しても JSON に書ける範囲に収める)。
const maxWatchCount = 1e15

type watchData struct {
	hours map[watchKey]*watchHour
	read  map[string]map[string]bool // 日 → 読んだ時 → 切れたか
	parts watchParts
}

// watchParts は、時ごとの途中の印の材料 (ADR 0187)。
type watchParts struct {
	minutes minutesRead
	sources map[string]bool // 読んだことのあるソース
	marks   map[string]bool // <ソース>|<日>|<時> (読んだ時の印)
}

func newWatchParts() watchParts {
	return watchParts{minutes: minutesRead{}, sources: map[string]bool{}, marks: map[string]bool{}}
}

func (p watchParts) mark(m record.Metric, hour string) {
	p.sources[m.Source], p.marks[m.Source+"|"+m.Date+"|"+hour] = true, true
}

func (p watchParts) of(date, hour string) hourPart {
	return p.minutes.of(date, hour, p.sources, func(src string) bool { return p.marks[src+"|"+date+"|"+hour] })
}

func (c UserWatch) load(ctx context.Context, q store.Query, dates []string) (*watchData, error) {
	d := &watchData{hours: map[watchKey]*watchHour{}, read: map[string]map[string]bool{}, parts: newWatchParts()}
	watched := map[string]bool{}
	for _, u := range c.Config.Users {
		watched[u.User] = true
	}
	get := func(metric string, fn func(m record.Metric, p []string)) error {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: metric, From: dates[0], To: dates[len(dates)-1]})
		if err != nil {
			return err
		}
		for _, m := range ms {
			if slices.Contains(dates, m.Date) && (c.Activity == nil || c.Activity(m.Source)) && m.Value >= 0 && !math.IsInf(m.Value, 1) {
				m.Value = min(m.Value, maxWatchCount)
				fn(m, strings.Split(m.Key, "|"))
			}
		}
		return nil
	}
	hour := func(m record.Metric, p []string) *watchHour {
		if len(p) != 3 || !watched[p[0]] || !validHour(p[1]) {
			return nil
		}
		k := watchKey{p[0], m.Date, p[1]}
		if d.hours[k] == nil {
			d.hours[k] = &watchHour{}
		}
		return d.hours[k]
	}
	if err := get(cwlogs.MetricUserWatchHoursRead, func(m record.Metric, p []string) {
		if len(p) != 1 || !validHour(p[0]) {
			return
		}
		if d.read[m.Date] == nil {
			d.read[m.Date] = map[string]bool{}
		}
		d.read[m.Date][p[0]] = d.read[m.Date][p[0]] || m.Value > 0
		d.parts.mark(m, p[0])
	}); err != nil {
		return nil, err
	}
	if err := get(cwlogs.MetricHourMinutes, func(m record.Metric, _ []string) { d.parts.minutes.add(m, cwlogs.MinutesWatch) }); err != nil {
		return nil, err
	}
	if err := get(cwlogs.MetricUserWatchHour, func(m record.Metric, p []string) {
		h := hour(m, p)
		switch {
		case h == nil:
		case p[2] == cwlogs.UserWatchRequests:
			h.Requests += m.Value
		case p[2] == cwlogs.UserWatchWrites:
			if h.Writes == nil {
				h.Writes = new(float64)
			}
			*h.Writes += m.Value
		}
	}); err != nil {
		return nil, err
	}
	// 2 つ以上のソースの数は足す (同じ送り元が両方に出れば 2 に数える。送り元の値を残さないので、重なりは除けない)
	if err := get(cwlogs.MetricUserWatchCountry, func(m record.Metric, p []string) {
		h := hour(m, p)
		if h == nil || m.Value == 0 {
			return
		}
		h.Sources += m.Value
		if !cwlogs.ValidCountry(p[2]) { // unknown と、形の違う値
			h.UnknownSources += m.Value
			return
		}
		if h.Countries == nil {
			h.Countries = map[string]float64{}
		}
		h.Countries[p[2]] += m.Value
	}); err != nil {
		return nil, err
	}
	for k, h := range d.hours {
		h.LowerBound, h.hourPart = d.read[k.date][k.hour], d.parts.of(k.date, k.hour)
	}
	return d, nil
}

// foreign は h の国のうち、countries に無いもの (名前順)。
func (c UserWatch) foreign(h *watchHour) []string {
	var out []string
	for cc := range h.Countries {
		if !slices.Contains(c.Config.Countries, cc) {
			out = append(out, cc)
		}
	}
	sort.Strings(out)
	return out
}

// EvaluateWithNotes は Evaluate と同じ観測に、coverage.notes の注記 (弱い所、切れた時、国を引けない送り元の数、国の表の有無と古さ) を添えて返す (Noter)。
func (c UserWatch) EvaluateWithNotes(ctx context.Context, q store.Query, w collect.Window, _ *allowlist.List) ([]Observation, []string, error) {
	// hourly はいつも前の日も評価する (ADR 0147)。注記は窓の日だけ (own)
	dates, own := hourlyDates(w), ownDates(w)
	if len(dates) == 0 || !c.Config.Enabled() {
		return nil, nil, nil
	}
	d, err := c.load(ctx, q, dates)
	if err != nil {
		return nil, nil, err
	}
	wd, err := c.loadWAF(ctx, q, dates)
	if err != nil {
		return nil, nil, err
	}
	if len(d.read) == 0 && len(wd.wafRead) == 0 {
		return nil, nil, nil // 記録がまだ 1 時も無い (設定を書いた直後)
	}
	var obs []Observation
	for _, u := range c.Config.Users {
		for _, date := range dates {
			over := map[string]map[string]watchHour{cwlogs.UserWatchRequests: {}, cwlogs.UserWatchWrites: {}, watchForeign: {}}
			for _, hh := range hoursOfDay {
				h := d.hours[watchKey{u.User, date, hh}]
				if h == nil {
					continue
				}
				if h.Requests > float64(u.MaxRequests) {
					over[cwlogs.UserWatchRequests][hh] = *h
				}
				if u.MaxWrites != nil && h.Writes != nil && *h.Writes > float64(*u.MaxWrites) {
					over[cwlogs.UserWatchWrites][hh] = *h
				}
				if len(c.foreign(h)) > 0 {
					over[watchForeign][hh] = *h
				}
			}
			for _, kind := range []string{watchForeign, cwlogs.UserWatchRequests, cwlogs.UserWatchWrites} {
				if len(over[kind]) > 0 {
					obs = append(obs, c.observe(u, date, kind, over[kind]))
				}
			}
		}
	}
	actions, actionNotes := c.evaluateActions(d, wd, dates, own)
	return append(obs, actions...), append(c.notes(d, own, w), actionNotes...), nil
}

// watchCountryShape は国の印の形 (ISO 3166-1 の 2 文字)。
var watchCountryShape = regexp.MustCompile(`^[A-Z]{2}$`)

// validWatchHour は、ストアから読み戻した時の値が種類 kind の見出しを作れる形か。
func validWatchHour(kind string, h watchHour) bool {
	for cc := range h.Countries {
		if !watchCountryShape.MatchString(cc) {
			return false
		}
	}
	return kind != cwlogs.UserWatchWrites || h.Writes != nil
}

func (c UserWatch) observe(u config.UserWatchUser, date, kind string, over map[string]watchHour) Observation {
	hours := make([]string, 0, len(over))
	for h := range over {
		hours = append(hours, h)
	}
	sort.Strings(hours)
	data := map[string]any{"user": u.User, "date": date, "kind": kind, "hours": hours, "by_hour": over}
	sev, at := Severity(c.Config.Severity), date+" の "+u.User+" (時 "+strings.Join(hours, "・")
	summary := ""
	switch kind {
	case watchForeign:
		var found []string
		for _, h := range over {
			for _, cc := range c.foreign(&h) {
				if !slices.Contains(found, cc) {
					found = append(found, cc)
				}
			}
		}
		sort.Strings(found)
		sev = Severity(c.Config.ForeignSeverity)
		data["foreign_countries"], data["countries"] = found, c.Config.Countries
		data["attribution"] = iporgs.Attribution // 国の表の出典 (user_multi_source の origin と同じ)
		shown := found
		if len(shown) > 5 {
			shown = append(slices.Clone(shown[:5]), fmt.Sprintf("ほか %d か国", len(found)-5))
		}
		summary = fmt.Sprintf("見張る利用者に国外の送り元からの要求: %s。国 %s)", at, strings.Join(shown, "・"))
	case cwlogs.UserWatchWrites:
		var most float64
		for _, h := range over {
			most = max(most, *h.Writes)
		}
		data["max_writes"] = *u.MaxWrites
		summary = fmt.Sprintf("見張る利用者の通った書き込みが閾値を超えた: %s。最も多い時 %.0f 件、閾値 %d)", at, most, *u.MaxWrites)
	default:
		var most float64
		for _, h := range over {
			most = max(most, h.Requests)
		}
		data["max_requests"] = u.MaxRequests
		summary = fmt.Sprintf("見張る利用者の要求の数が閾値を超えた: %s。最も多い時 %.0f 件、閾値 %d)", at, most, u.MaxRequests)
	}
	summary += partialText(over)
	return Observation{Check: userWatchName, Key: u.User + "|" + date + "|" + kind, Severity: sev, Summary: summary, Fingerprint: fingerprint(sev, nil), Data: data,
		grow: growHours(over, func(h watchHour) bool { return validWatchHour(kind, h) }, func(all map[string]watchHour) Observation { return c.observe(u, date, kind, all) })}
}

// notes は coverage.notes の注記 (ADR 0144 の 4 節)。
// 注記は own の日だけ (hourly が足した前の日の注記は、その日の run が出した。ADR 0147)。
func (c UserWatch) notes(d *watchData, own map[string]bool, w collect.Window) []string {
	var out []string
	note := func(format string, a ...any) { out = append(out, userWatchName+": "+fmt.Sprintf(format, a...)) }
	if c.Config.CountsWAF() {
		note("操作の種類 (waf_actions) は WAF が通した要求の数で、アプリが成功したかは分からない。同じパスで別の操作をする入口は見分けられない。同じ送り元のほかの利用者の要求も数えうる。単位は 1 時間で、user_activity と signup_waf の両方の時を読み終えてから判定する")
	} else {
		note("退会・削除をほかの書き込みと、書き出し (CSV など) を一覧の取得と分けられない。単位は 1 時間で、時を読み終えてから判定する")
	}
	switch {
	case c.Orgs == nil && c.OrgsUnreadable:
		note("組織と国の表 (ip_orgs) が読めないので、国外を判定できない (送り元はどれも「分からない」。arata help ai ip_orgs)")
	case c.Orgs == nil:
		note("組織と国の表 (ip_orgs) が無いので、国外を判定できない (送り元はどれも「分からない」。arata help ai ip_orgs)")
	default:
		if age := OriginAgeDays(c.Orgs.Month(), w.To); age > OriginWarnDays {
			note("組織と国の表 (ip_orgs) は %s の版で %d 日たっている。割り当ての変わった送り元の国を誤りうるので、新しい版を取り込む (arata help ai ip_orgs)", c.Orgs.Month().Format("2006-01"), age)
		}
	}
	var sources, unknown float64
	for k, h := range d.hours {
		if !own[k.date] {
			continue
		}
		sources += h.Sources
		unknown += h.UnknownSources
	}
	if sources > 0 {
		note("国を引けない送り元 %.0f / 送り元の全体 %.0f (時ごとの延べ。国を引けない送り元は国外にしていない。割合が多いと国外を見落とす)", unknown, sources)
	}
	for _, date := range sortedMapKeys(own) {
		var cut []string
		for _, h := range hoursOfDay {
			if d.read[date][h] {
				cut = append(cut, h)
			}
		}
		if len(cut) > 0 {
			note("%s の %s 時は user_activity が行の上限に当たって切れ、数は下限 (知らせていない利用者は「分からない」)", date, strings.Join(cut, "・"))
		}
	}
	return out
}
