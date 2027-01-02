package checks

import (
	"context"
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/report/schema"
	"github.com/CircleAround/arata/internal/store"
	"github.com/CircleAround/arata/internal/watchlist"
)

// WatchSource は、見張りの材料 (クエリ A の部品) を出すソース。
type WatchSource struct {
	ID string
	// Until は、この回までに読み終えているはずの時 (部品の境)。これより前に読んでいない所があれば「見えていない」。
	Until time.Time
}

// WatchInput は、この回に使う見張りの一覧と、材料の在り方 (Registry.SetWatchlist。engine が回の初めに 1 度だけ読む)。
type WatchInput struct {
	// State は schema.WatchlistOK・WatchlistPrevious・WatchlistNone。
	State, Version string
	Rows           []watchlist.Row
	// Excepts は効かせる例外 (ここでは、期限の近い行を出すためだけに使う)。
	Excepts []watchlist.Except
	// Reason はファイル全体の誤り、Problems は行の誤り (どちらも種類だけ。中身は持たない)。
	Reason   string
	Problems []watchlist.Problem
	Sources  []WatchSource
	// Material は、語の材料をソースが出すか。Anonymous は、番号の無い書き込みをソースが集めるか (どちらも設定だけで決まる)。
	Material  func(source, word string) bool
	Anonymous func(source string) bool
}

const (
	watchlistName           = "watchlist"
	watchlistUnreadableName = "watchlist_unreadable"
	watchlistNotSet         = "watchlist: is not set in the config (no list to watch; see `arata help ai playbook " + watchlistName + "`)"

	// watchExpiringWithin は、期限の近い行を報告に出す長さ。
	watchExpiringWithin = 24 * time.Hour
	// maxWatchSubjects は data に並べる相手 (送り元か利用者) の上限。
	maxWatchSubjects = 10
	// maxWatchProblems は data に並べる誤りの行の上限。
	maxWatchProblems = 50
)

// watchMarkOrder は、1 つのログインに複数の印が付いた時に、どの語で知らせるか (先の語)。その回に決まる印を、後の材料を待つ印 (shared_login・leaked・new_device・proxy_label) より先に置く。
var watchMarkOrder = []string{config.MarkForeign, config.MarkNewSource, config.MarkDormant, config.MarkAfterFailures, config.MarkHosting,
	config.MarkSharedLogin, config.MarkLeaked, config.MarkNewDevice, config.MarkProxyLabel}

// Watchlist は、人が置いた一覧の対象の操作とログインを知らせる (ADR 0166 の 3 節)。
//
// 決定:
//   - Key は <id>|<日>|<語>。語ごとに 1 件なので、指摘が開いている間に別の語が来ても知らせる。同じ語が増えた時は data に足すだけ
//   - 1 つの操作は 1 つの語だけに出る (収集が、細かい語に当たった要求を write から引く)
//   - 事象の時刻だけで決める。行の幅 (最初と最後の要求) が期間の境をまたぐ時は、見逃さない側で知らせ、boundary を付ける
//   - 名指しした対象なので、allowlist の source_ips では外さない。login_followup などとの二重も消さない
//   - 見えていない所は、報告の watchlist.unseen に出す。0 件を「何も無かった」と言わない
type Watchlist struct {
	On       bool
	Input    *WatchInput
	Followup LoginFollowup
}

func (Watchlist) Name() string         { return watchlistName }
func (Watchlist) Cadence() Cadence     { return Hourly }
func (Watchlist) Mode() Mode           { return ModeEvent }
func (Watchlist) Needs() []record.Kind { return []record.Kind{record.KindHTTPUserActivity} }

// Disabled は、設定に watchlist: が無いとき (既定) に理由を返す (ADR 0014)。
func (c Watchlist) Disabled() string {
	if !c.On {
		return watchlistNotSet
	}
	return ""
}

func (c Watchlist) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	obs, _, _, err := c.EvaluateWatch(ctx, q, w, al)
	return obs, err
}

// Watcher は、見張りの一覧の状態 (報告の watchlist) も返すチェックが満たす (ADR 0166)。engine は EvaluateWithNotes の代わりに呼ぶ。
type Watcher interface {
	EvaluateWatch(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []string, *schema.Watchlist, error)
}

// SetWatchlist は watchlist・watchlist_unreadable に、この回の一覧を渡す。ほかの Set* の後に呼ぶ (ログインの印は login_followup の、その時の値で判定する)。
func (r *Registry) SetWatchlist(in *WatchInput) {
	if c, ok := r.byName[watchlistName].(Watchlist); ok {
		c.Input = in
		c.Followup, _ = r.byName[loginFollowupName].(LoginFollowup)
		r.byName[c.Name()] = c
	}
	if c, ok := r.byName[watchlistUnreadableName].(WatchlistUnreadable); ok {
		c.Input = in
		r.byName[c.Name()] = c
	}
}

func watchIsMark(word string) bool { return slices.Contains(config.LoginFollowupMarks, word) }

// watchHit は 1 つの行・日・語の集まり。
type watchHit struct {
	row         watchlist.Row
	date, word  string
	count       float64
	first, last int64
	boundary    bool
	sources     map[string]bool
	subjects    map[string]bool // 対象が利用者なら送り元、送り元なら利用者
	marks       map[string]bool
}

// watchSpanIn は、秒の幅 [first, last] が期間に掛かるかと、境をまたぐか。期限の時刻は含まない。
func watchSpanIn(r watchlist.Row, first, last int64) (hit, boundary bool) {
	from, to := r.From.Unix(), r.Expires.Unix()
	if r.Expires.Nanosecond() > 0 {
		to++
	}
	if last < from || first >= to {
		return false, false
	}
	return true, first < from || last >= to || first == from && r.From.Nanosecond() > 0 || last == to-1 && r.Expires.Nanosecond() > 0
}

// watchFacts は日の値を読んだ物。ソースごと。
type watchFacts struct {
	parts map[string][]followSpan
	gaps  map[string]map[string][]followSpan // ソース → 理由 →
	built map[string]map[string]float64      // ソース → <日>|<行の名札> → 分
	ops   []watchOpAt
	logs  []watchLoginAt
}

type watchOpAt struct {
	cwlogs.WatchOp
	source, date string
	n            float64
}

type watchLoginAt struct {
	cwlogs.WatchLogin
	source, date string
	last         int64
}

func (c Watchlist) load(ctx context.Context, q store.Query, from, to string) (*watchFacts, error) {
	d := &watchFacts{parts: map[string][]followSpan{}, gaps: map[string]map[string][]followSpan{}, built: map[string]map[string]float64{}}
	var ids []string
	for _, s := range c.Input.Sources {
		ids = append(ids, s.ID)
	}
	if len(ids) == 0 {
		return d, nil
	}
	span := func(key string, m record.Metric) (followSpan, bool) {
		s, ok := keySecond(key, m.Date)
		return followSpan{s, s + int64(m.Value)*60}, ok && m.Value >= 1 && m.Value <= 24*60
	}
	for _, x := range []struct {
		metric string
		add    func(record.Metric)
	}{
		{cwlogs.MetricWatchlistParts, func(m record.Metric) {
			if p, ok := span(m.Key, m); ok {
				d.parts[m.Source] = append(d.parts[m.Source], p)
			}
		}},
		{cwlogs.MetricWatchlistGap, func(m record.Metric) {
			at, reason, _ := strings.Cut(m.Key, "|")
			if p, ok := span(at, m); ok && slices.Contains([]string{cwlogs.WatchGapTruncated, cwlogs.WatchGapNoEndpoints, cwlogs.WatchGapNoAnonymous}, reason) {
				if d.gaps[m.Source] == nil {
					d.gaps[m.Source] = map[string][]followSpan{}
				}
				d.gaps[m.Source][reason] = append(d.gaps[m.Source][reason], p)
			}
		}},
		{cwlogs.MetricWatchlistBuilt, func(m record.Metric) {
			if d.built[m.Source] == nil {
				d.built[m.Source] = map[string]float64{}
			}
			d.built[m.Source][m.Date+"|"+m.Key] = m.Value
		}},
		{cwlogs.MetricWatchlistOp, func(m record.Metric) {
			if o, ok := cwlogs.ParseWatchOp(m.Key); ok && countOK(m.Value) {
				if _, in := keySecond(strconv.FormatInt(o.First, 10), m.Date); in {
					d.ops = append(d.ops, watchOpAt{o, m.Source, m.Date, m.Value})
				}
			}
		}},
		{cwlogs.MetricWatchlistLogin, func(m record.Metric) {
			l, ok := cwlogs.ParseWatchLogin(m.Key)
			if !ok || !(m.Value >= float64(l.First)) || m.Value > math.MaxInt32*4 {
				return
			}
			if _, in := keySecond(strconv.FormatInt(l.First, 10), m.Date); in {
				d.logs = append(d.logs, watchLoginAt{l, m.Source, m.Date, int64(m.Value)})
			}
		}},
	} {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: x.metric, From: from, To: to, Sources: ids})
		if err != nil {
			return nil, err
		}
		for _, m := range ms {
			if slices.Contains(ids, m.Source) {
				x.add(m)
			}
		}
	}
	for _, l := range d.parts {
		sort.Slice(l, func(i, j int) bool { return l[i].from < l[j].from })
	}
	return d, nil
}

// EvaluateWatch は指摘と注記と、一覧の状態を返す。
func (c Watchlist) EvaluateWatch(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []string, *schema.Watchlist, error) {
	dates := hourlyDates(w)
	if c.Disabled() != "" || c.Input == nil || len(dates) == 0 {
		return nil, nil, nil, nil
	}
	rep := &schema.Watchlist{State: c.Input.State, Version: c.Input.Version, Rows: len(c.Input.Rows)}
	if c.Input.State == schema.WatchlistNone {
		return nil, []string{watchlistName + ": 一覧を読めず、前に読めた内容も無いので、何も見ていない"}, rep, nil
	}
	first, last := dates[0], dates[len(dates)-1]
	day0, _ := time.Parse(record.DateLayout, first)
	var active []watchlist.Row // この回の日に掛かる行
	expiring := func(id string, at time.Time) {
		if at.After(w.To) && !at.After(w.To.Add(watchExpiringWithin)) {
			rep.Expiring = append(rep.Expiring, schema.WatchExpiring{ID: id, Expires: at.UTC().Format(time.RFC3339)})
		}
	}
	for _, x := range c.Input.Excepts {
		expiring(x.ID, x.Expires)
	}
	for _, r := range c.Input.Rows {
		expiring(r.ID, r.Expires)
		if r.Expires.After(day0) && r.From.Before(w.To) {
			active = append(active, r)
		}
	}
	sort.Slice(rep.Expiring, func(i, j int) bool {
		a, b := rep.Expiring[i], rep.Expiring[j]
		return a.Expires < b.Expires || a.Expires == b.Expires && a.ID < b.ID
	})
	if len(active) == 0 {
		return nil, nil, rep, nil
	}
	d, err := c.load(ctx, q, first, last)
	if err != nil {
		return nil, nil, nil, err
	}
	un := watchUnseen{}
	for _, r := range active {
		c.unseen(un, r, d, day0, w.To)
	}
	byKey := map[string]watchlist.Row{}
	for _, r := range active {
		byKey[r.MaterialKey()] = r
	}
	hits := map[string]*watchHit{}
	add := func(r watchlist.Row, date, word, source, subject string, n float64, from, to int64, boundary bool) *watchHit {
		key := r.ID + "|" + date + "|" + word
		h := hits[key]
		if h == nil {
			h = &watchHit{row: r, date: date, word: word, first: from, last: to, sources: map[string]bool{}, subjects: map[string]bool{}, marks: map[string]bool{}}
			hits[key] = h
		}
		h.count += n
		h.first, h.last, h.boundary = min(h.first, from), max(h.last, to), h.boundary || boundary
		h.sources[source] = true
		h.subjects[subject] = true
		return h
	}
	other := func(r watchlist.Row, user, ip string) string {
		if r.User() != "" {
			return ip
		}
		return user
	}
	for _, o := range d.ops {
		r, ok := byKey[o.Row]
		if !ok || !slices.Contains(r.Operations, o.Operation) || watchIsMark(o.Operation) {
			continue
		}
		if in, boundary := watchSpanIn(r, o.First, o.Last); in {
			add(r, o.date, o.Operation, o.source, other(r, o.User, o.IP), o.n, o.First, o.Last, boundary)
		}
	}
	if err := c.logins(ctx, q, d.logs, byKey, first, last, al, un, func(r watchlist.Row, l watchLoginAt, word string, marks map[string]bool, boundary bool) {
		h := add(r, l.date, word, l.source, other(r, l.User, l.IP), 1, l.First, l.last, boundary)
		for m := range marks {
			h.marks[m] = true
		}
	}); err != nil {
		return nil, nil, nil, err
	}
	rep.Unseen, rep.UnseenDropped = un.list()
	var obs []Observation
	for _, key := range sortedMapKeys(hits) {
		obs = append(obs, hits[key].observe(key))
	}
	return obs, nil, rep, nil
}

// logins は、対象のログインに付いた印を login_followup と同じ規則で決める (表は読むだけで、育てない)。1 つのログインは 1 つの語だけで知らせる。
func (c Watchlist) logins(ctx context.Context, q store.Query, ls []watchLoginAt, byKey map[string]watchlist.Row, first, last string, al *allowlist.List, un watchUnseen,
	hit func(r watchlist.Row, l watchLoginAt, word string, marks map[string]bool, boundary bool)) error {
	type target struct {
		r        watchlist.Row
		l        watchLoginAt
		boundary bool
	}
	var in []target
	users := map[string]map[string]bool{}
	for _, l := range ls {
		r, ok := byKey[l.Row]
		if !ok || !c.Followup.Config.Covers(l.source) {
			continue
		}
		hit, boundary := watchSpanIn(r, l.First, l.last)
		if !hit {
			continue
		}
		in = append(in, target{r, l, boundary})
		if users[l.source] == nil {
			users[l.source] = map[string]bool{}
		}
		users[l.source][l.User] = true
	}
	if len(in) == 0 {
		return nil
	}
	d, _, err := c.Followup.load(ctx, q, first, last, nil)
	if err != nil {
		return err
	}
	tables, err := loadFollowTables(ctx, q, users)
	if err != nil {
		return err
	}
	for _, x := range in {
		j := c.Followup.judge(followLogin{followSpan{x.l.First, x.l.last}, x.l.User, x.l.IP, x.l.source, x.l.date, false}, d, tables[x.l.source], al)
		marks, word := map[string]bool{}, ""
		var unknown []string
		for _, m := range watchMarkOrder {
			if !slices.Contains(x.r.Operations, m) {
				continue
			}
			if j.unknown[m] {
				unknown = append(unknown, m)
			}
			if j.marks[m] {
				marks[m] = true
				if word == "" {
					word = m
				}
			}
		}
		if word != "" {
			hit(x.r, x.l, word, marks, x.boundary)
		} else if len(unknown) > 0 {
			un.add(x.r.ID, x.l.source, "mark_unknown", unknown, []followSpan{{x.l.First, x.l.last + 1}})
		}
	}
	return nil
}

func (h *watchHit) observe(key string) Observation {
	at := func(s int64) string { return time.Unix(s, 0).UTC().Format(time.RFC3339) }
	subjects := sortedKeys(h.subjects)
	data := map[string]any{"id": h.row.ID, "type": h.row.Type, "operation": h.word, "date": h.date, "count": h.count, "first_time": at(h.first), "last_time": at(h.last),
		"sources": sortedKeys(h.sources), "expires": h.row.Expires.UTC().Format(time.RFC3339)}
	label, what := "送り元", h.row.User()
	if what != "" {
		data["user"] = what
		data["ips"] = subjects[:min(len(subjects), maxWatchSubjects)]
	} else {
		what, label = h.row.IP().String(), "利用者"
		data["ip"] = what
		data["users"] = subjects[:min(len(subjects), maxWatchSubjects)]
	}
	data["subjects"] = len(subjects)
	kind := "操作"
	if watchIsMark(h.word) {
		kind, data["marks"] = "ログインの印", sortedKeys(h.marks)
	}
	summary := fmt.Sprintf("見張りの対象の動き: %s (%s) の%s %s が %.0f 件 (%s %d)", what, h.row.ID, kind, h.word, h.count, label, len(subjects))
	if h.boundary {
		data["boundary"] = true
		summary += "。期間の境をまたぐ行を含む (期間の外の分が混ざりうる)"
	}
	sev := Severity(h.row.Severity)
	return Observation{Check: watchlistName, Key: key, Severity: sev, Summary: summary, Fingerprint: fingerprint(sev, nil, h.word), Data: data, grow: replaceSameDay("date")}
}

// watchUnseen は見えていない所 → 行の id。
type watchUnseen map[watchUnseenKey]map[string]bool

type watchUnseenKey struct {
	source, reason, ops string
	from, to            int64 // 0 なら時間に依らない
}

// add は、重なる・続く幅をまとめて足す。
func (u watchUnseen) add(id, source, reason string, ops []string, spans []followSpan) {
	sort.Slice(spans, func(i, j int) bool { return spans[i].from < spans[j].from })
	var merged []followSpan
	for _, s := range spans {
		if n := len(merged); n > 0 && s.from <= merged[n-1].to {
			merged[n-1].to = max(merged[n-1].to, s.to)
			continue
		}
		merged = append(merged, s)
	}
	for _, s := range merged {
		k := watchUnseenKey{source, reason, strings.Join(ops, ","), s.from, s.to}
		if u[k] == nil {
			u[k] = map[string]bool{}
		}
		u[k][id] = true
	}
}

func (u watchUnseen) list() (out []schema.WatchUnseen, dropped int) {
	keys := make([]watchUnseenKey, 0, len(u))
	for k := range u {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.from != b.from {
			return a.from < b.from
		}
		if a.to != b.to {
			return a.to < b.to
		}
		return a.source+"|"+a.reason+"|"+a.ops < b.source+"|"+b.reason+"|"+b.ops
	})
	for _, k := range keys {
		if len(out) == schema.MaxWatchUnseen {
			dropped++
			continue
		}
		x := schema.WatchUnseen{IDs: sortedKeys(u[k]), Source: k.source, Reason: k.reason}
		if k.ops != "" {
			x.Operations = strings.Split(k.ops, ",")
		}
		if k.to > 0 {
			x.From, x.To = time.Unix(k.from, 0).UTC().Format(time.RFC3339), time.Unix(k.to, 0).UTC().Format(time.RFC3339)
		}
		out = append(out, x)
	}
	return out, dropped
}

// clipSpans は幅を [lo, hi) で切る。
func clipSpans(l []followSpan, lo, hi int64) []followSpan {
	var out []followSpan
	for _, s := range l {
		if s.from, s.to = max(s.from, lo), min(s.to, hi); s.from < s.to {
			out = append(out, s)
		}
	}
	return out
}

// unseen は行 r の期間のうち、day0 から to までの、見えていない所を u に足す。
func (c Watchlist) unseen(u watchUnseen, r watchlist.Row, d *watchFacts, day0, to time.Time) {
	lo, hi := max(r.From.Unix(), day0.Unix()), min(r.Expires.Unix(), to.Unix())
	if lo >= hi {
		return
	}
	always := []followSpan{{}}
	var none []string
	for _, w := range r.Operations {
		if !slices.ContainsFunc(c.Input.Sources, func(s WatchSource) bool { return c.Input.Material(s.ID, w) }) {
			none = append(none, w)
		}
	}
	if len(none) > 0 {
		u.add(r.ID, "", "no_material", none, always)
	}
	for _, s := range c.Input.Sources {
		var words, writes, names []string // 材料のある語・書き込みの語・口で決まる語
		for _, w := range r.Operations {
			if !c.Input.Material(s.ID, w) {
				continue
			}
			words = append(words, w)
			if !watchIsMark(w) {
				writes = append(writes, w)
				if !slices.Contains(config.AfterResetKinds, w) {
					names = append(names, w)
				}
			}
		}
		if len(words) == 0 {
			continue
		}
		byIP := r.User() == ""
		if byIP && len(writes) > 0 && !c.Input.Anonymous(s.ID) {
			u.add(r.ID, s.ID, cwlogs.WatchGapNoAnonymous, writes, always)
		}
		end := min(hi, s.Until.Unix())
		if lo >= end {
			continue
		}
		parts := d.parts[s.ID]
		var unread []followSpan
		at := lo
		for _, p := range parts {
			if p.from > at {
				unread = append(unread, followSpan{at, min(p.from, end)})
			}
			if at = max(at, p.to); at >= end {
				break
			}
		}
		if at < end {
			unread = append(unread, followSpan{at, end})
		}
		u.add(r.ID, s.ID, "not_read", nil, clipSpans(unread, lo, end))
		minutes := map[string]float64{}
		for _, p := range parts {
			minutes[time.Unix(p.from, 0).UTC().Format(record.DateLayout)] += float64(p.to-p.from) / 60
		}
		var unbuilt []followSpan
		for _, p := range parts {
			if day := time.Unix(p.from, 0).UTC().Format(record.DateLayout); d.built[s.ID][day+"|"+r.MaterialKey()] != minutes[day] {
				unbuilt = append(unbuilt, p)
			}
		}
		u.add(r.ID, s.ID, "not_built", nil, clipSpans(unbuilt, lo, hi))
		for reason, spans := range d.gaps[s.ID] {
			ops := []string(nil)
			switch reason {
			case cwlogs.WatchGapNoEndpoints:
				ops = names
			case cwlogs.WatchGapNoAnonymous:
				ops = writes
				if !byIP {
					ops = nil
				}
			}
			if reason == cwlogs.WatchGapTruncated || len(ops) > 0 {
				u.add(r.ID, s.ID, reason, ops, clipSpans(spans, lo, hi))
			}
		}
	}
}

// WatchlistUnreadable は、見張りの一覧の誤り (読めない・壊れている・行の誤り) を 1 つの high で知らせ、直るまで開いておく (ADR 0166 の 5 節)。
//
// 決定:
//   - state 型。watchlist は event 型で、観測が消えても解消にならない。直ったら閉じるために分ける
//   - 一度だけ読めなかった時でも出す (次の回に読めれば閉じる)。読み直しは AWS SDK の再試行に任せる
//   - 出すのは、行の番号と、誤りの種類だけ。対象と ref は写さない
type WatchlistUnreadable struct {
	On    bool
	Input *WatchInput
}

func (WatchlistUnreadable) Name() string         { return watchlistUnreadableName }
func (WatchlistUnreadable) Cadence() Cadence     { return Hourly }
func (WatchlistUnreadable) Mode() Mode           { return ModeState }
func (WatchlistUnreadable) Needs() []record.Kind { return nil }

// FixedSeverity は、いつも同じ重大度で出す検査であること (min_severity のあるプロファイルに入れてよいか。FloorAllows)。
func (WatchlistUnreadable) FixedSeverity() Severity { return High }

// Disabled は、設定に watchlist: が無いとき (既定) に理由を返す。
func (c WatchlistUnreadable) Disabled() string {
	if !c.On {
		return watchlistNotSet
	}
	return ""
}

func (c WatchlistUnreadable) Evaluate(context.Context, store.Query, collect.Window, *allowlist.List) ([]Observation, error) {
	in := c.Input
	if c.Disabled() != "" || in == nil || in.Reason == "" && len(in.Problems) == 0 {
		return nil, nil
	}
	kinds := map[string]bool{}
	lines := []map[string]any{}
	for _, p := range in.Problems {
		kinds[p.Reason] = true
		if len(lines) < maxWatchProblems {
			lines = append(lines, map[string]any{"line": p.Line, "reason": p.Reason})
		}
	}
	data := map[string]any{"state": in.State, "bad_rows": len(in.Problems), "lines": lines}
	summary := fmt.Sprintf("見張りの一覧に誤りの行が %d ある (正しい行は使っている)", len(in.Problems))
	if in.Reason != "" {
		kinds[in.Reason] = true
		data["reason"] = in.Reason
		summary = "見張りの一覧を使えない (" + in.Reason + ")。前に読めた内容で、期限まで見ている"
		if in.State == schema.WatchlistNone {
			summary = "見張りの一覧を使えない (" + in.Reason + ")。前に読めた内容も無く、何も見ていない"
		}
	} else {
		summary += ": " + strings.Join(sortedKeys(kinds), ", ")
	}
	data["reasons"] = sortedKeys(kinds)
	return []Observation{{Check: watchlistUnreadableName, Key: watchlistName, Severity: High, Summary: summary, Fingerprint: fingerprint(High, kinds), Data: data}}, nil
}

// FloorAllows は、重大度の下限 floor を書いたプロファイルに検査 c を入れてよいか (ADR 0082)。
//
// 決定 (ADR 0166): state 型は、観測を捨てると既存の指摘を解消してしまうので入れない。ただし、いつも同じ重大度で出す検査は、それが下限以上なら捨てられる観測が無いので入れてよい。
func FloorAllows(c Check, floor string) bool {
	if floor == "" || c.Mode() == ModeEvent {
		return true
	}
	f, ok := c.(interface{ FixedSeverity() Severity })
	return ok && f.FixedSeverity().Rank() >= Severity(floor).Rank()
}
