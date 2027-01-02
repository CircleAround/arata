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
	"github.com/CircleAround/arata/internal/ipranges"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// NewAccountActivity は、登録したての利用者が、設定に書いた操作 (出金・送信・カードの登録など) を早すぎる時期にした事を見る (ADR 0174)。
// 材料は cwlogs の new_account_* の日の値 (クエリ A の部品の行から作る。Insights は流さず、A の文も変えない)。
//
// 決定 (ADR 0174):
//   - 登録から within の中の、通った要求を数える。確かな数 (下限) が min_count に届いた時だけ知らせ、在りうる数だけなら coverage.notes に「分からない」と出す
//   - Key は <利用者>|<登録の日>|<操作の名前>。1 つの Key は 1 度しか届かないので、片付けた後に出直さない
//   - 1 日 (届いた日) に開く数には上限を置く。重大度ごとに別に数え、届いた時刻の早い順に残すので、先に出した人は入れ替わらず、軽い物で重い物を押し出せない
//   - 上限を超えた分は黙って落とさない。high は <ソース>|<届いた日>|more の指摘 1 件にまとめて出し (51 人目からを隠せないように)、medium は coverage.notes に数を出す
//   - allowlist の source_ips からの登録は見ない (社内の試し)。外した人数は coverage.notes に出す
//   - hourly はいつも前の日も評価する (ADR 0147)
type NewAccountActivity struct {
	Config config.NewAccountActivity
	// WAFRisk は、signup_waf_risk が動く設定か (同じ人の指摘をつなげて読めるように、data に相手の Key を出す)。
	WAFRisk bool
	// Ranges は中継の出口の範囲 (Registry.SetCloudRanges)。中継の出口からの登録には、集まりの線を使わない (ADR 0175)。
	Ranges *ipranges.Table
}

const (
	newAccountName = "new_account_activity"
	newAccountMore = "more"
)

func (NewAccountActivity) Name() string         { return newAccountName }
func (NewAccountActivity) Cadence() Cadence     { return Hourly }
func (NewAccountActivity) Mode() Mode           { return ModeEvent }
func (NewAccountActivity) Needs() []record.Kind { return []record.Kind{record.KindHTTPUserActivity} }

// Disabled は、見るソースが無いとき (既定) に理由を返す (ADR 0014)。
func (c NewAccountActivity) Disabled() string {
	if !c.Config.Enabled() {
		return "checks." + newAccountName + ".sources is empty (nothing to watch; see `arata help ai playbook " + newAccountName + "`)"
	}
	return ""
}

// UserIPNeeds は読む、期限のある日の値。前の日に届いた件の順を決めるのに、そのさらに前の日の登録まで読む。
func (c NewAccountActivity) UserIPNeeds(w collect.Window) []UserIPNeed {
	dates := hourlyDates(w)
	if len(dates) == 0 || c.Disabled() != "" {
		return nil
	}
	return []UserIPNeed{{From: record.KindHTTPUserActivity, Read: cwlogs.MetricNewAccountRows, Covers: c.Config.Covers, First: addDays(dates[0], -1), Last: dates[len(dates)-1],
		Effect: newAccountName + " はその日に登録した人の操作を見ていない"}}
}

func (c NewAccountActivity) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	obs, _, err := c.EvaluateWithNotes(ctx, q, w, al)
	return obs, err
}

// newAccountItem は、線に確かに届いた 1 件。
type newAccountItem struct {
	cwlogs.NewAccountHit
	user    string
	line    config.NewAccountLine
	day     string // 登録の日
	at      int64  // 線に届いた時刻
	cluster bool   // 集まりのために下げた線で届いた
}

func (i newAccountItem) key() string { return strings.Join([]string{i.user, i.day, i.line.Name}, "|") }

// newAccountSlot は、上限を数える単位 (届いた日と重大度)。
type newAccountSlot struct{ day, severity string }

// newAccountData は、1 つのソースの日の値を読んだ物。
type newAccountData struct {
	parts   []paymentPart
	rows    map[string]map[string]bool // 登録の日 → 今の線で数えた行の名前
	hits    map[newAccountSlot][]newAccountItem
	maybe   map[string]map[string]bool // 登録の日 → 確かには言えない人
	allowed map[string]map[string]bool // 登録の日 → 外した人
	crowded map[string]map[string]bool // 登録の日 → 人の多い送り元なので、下げた線を使わなかった人
	cut     map[newAccountSlot]map[string]int
	cutDays map[string]int // 登録の日 → 残さなかった、確かには言えない人の数
}

func addMember(m map[string]map[string]bool, k, v string) {
	if m[k] == nil {
		m[k] = map[string]bool{}
	}
	m[k][v] = true
}

// load は [from, to] に登録した人の日の値を読む。今の設定に無い線・形の違う key は読まない。
func (c NewAccountActivity) load(ctx context.Context, q store.Query, al *allowlist.List, from, to string) (map[string]*newAccountData, error) {
	out := map[string]*newAccountData{}
	for _, s := range c.Config.Sources {
		out[s] = &newAccountData{rows: map[string]map[string]bool{}, hits: map[newAccountSlot][]newAccountItem{}, maybe: map[string]map[string]bool{},
			allowed: map[string]map[string]bool{}, crowded: map[string]map[string]bool{}, cut: map[newAccountSlot]map[string]int{}, cutDays: map[string]int{}}
	}
	lines := map[string]config.NewAccountLine{}
	for _, r := range c.Config.Rows {
		lines[r.Name+"|"+r.Sig] = r
	}
	get := func(metric string, fn func(d *newAccountData, m record.Metric, day time.Time)) error {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: metric, From: from, To: to, Sources: c.Config.Sources})
		if err != nil {
			return err
		}
		for _, m := range ms {
			if day, err := time.Parse(record.DateLayout, m.Date); err == nil && out[m.Source] != nil && m.Value >= 0 && !math.IsInf(m.Value, 1) {
				fn(out[m.Source], m, day)
			}
		}
		return nil
	}
	if err := get(cwlogs.MetricNewAccountRead, func(d *newAccountData, m record.Metric, day time.Time) {
		if p, ok := paymentPartOf(day, m.Key); ok {
			p.cut = m.Value > 0
			d.parts = append(d.parts, p)
		}
	}); err != nil {
		return nil, err
	}
	for _, d := range out {
		d.parts, _ = disjointParts(d.parts)
	}
	if err := get(cwlogs.MetricNewAccountRows, func(d *newAccountData, m record.Metric, _ time.Time) {
		if r, ok := lines[m.Key]; ok {
			addMember(d.rows, m.Date, r.Name)
		}
	}); err != nil {
		return nil, err
	}
	if err := get(cwlogs.MetricNewAccountCut, func(d *newAccountData, m record.Metric, _ time.Time) {
		key, when, _ := cutLastSep(m.Key, "|")
		r, ok := lines[key]
		if !ok || m.Value < 1 {
			return
		}
		n := int(min(m.Value, maxWriteCount))
		if when == "" {
			d.cutDays[m.Date] += n
			return
		}
		if when != m.Date && when != addDays(m.Date, 1) {
			return
		}
		k := newAccountSlot{when, r.Severity}
		if d.cut[k] == nil {
			d.cut[k] = map[string]int{}
		}
		d.cut[k][r.Name] += n
	}); err != nil {
		return nil, err
	}
	type place struct {
		d   *newAccountData
		day string
	}
	stored := map[place]map[string]float64{}
	err := get(cwlogs.MetricNewAccountHit, func(d *newAccountData, m record.Metric, _ time.Time) {
		p := place{d, m.Date}
		if stored[p] == nil {
			stored[p] = map[string]float64{}
		}
		stored[p][m.Key] = m.Value
	})
	for p, ms := range stored {
		day, _ := time.Parse(record.DateLayout, p.day) // get が確かめた日
		for k, h := range cwlogs.NewAccountHits(day, ms) {
			r, known := lines[k.Name+"|"+k.Sig]
			switch {
			case !known || !newAccountSane(c.Config, r, h):
			case h.IP != "" && al != nil && al.SourceIPAllowed(h.IP):
				addMember(p.d.allowed, p.day, k.User)
			default:
				if r.ClusterMin == 0 {
					h.Low, h.Group, h.GroupN = 0, 0, 0
				}
				at, cluster := h.Effective()
				if h.Group > 0 && c.crowded(al, h.IP, day) {
					if cluster {
						addMember(p.d.crowded, p.day, k.User)
					}
					at, cluster, h.Group, h.GroupN = h.Reached, false, 0, 0
				}
				switch {
				case at > 0:
					slot := newAccountSlot{time.UnixMilli(at).UTC().Format(record.DateLayout), r.Severity}
					p.d.hits[slot] = append(p.d.hits[slot], newAccountItem{h, k.User, r, p.day, at, cluster})
				case h.Max >= float64(r.MinCount) || h.Group > 0 && h.Low == 0:
					addMember(p.d.maybe, p.day, k.User)
				}
			}
		}
	}
	for _, d := range out {
		for _, l := range d.hits {
			sort.Slice(l, func(i, j int) bool {
				return l[i].at < l[j].at || l[i].at == l[j].at && l[i].key() < l[j].key()
			})
		}
	}
	return out, err
}

// newAccountSane は、日の値 h が行 r の線で在りうる値か (ストアの値は信用しない)。
func newAccountSane(cfg config.NewAccountActivity, r config.NewAccountLine, h cwlogs.NewAccountHit) bool {
	least := r.MinCount
	if r.ClusterMin == 0 {
		h.Low, h.Group = 0, 0 // 下げない行では使わない
	} else if h.Group > 0 {
		least = r.ClusterMin
	}
	within := h.Signup + r.Within.Milliseconds()
	return h.Max >= float64(least) && (h.Reached == 0 || h.N >= float64(r.MinCount) && h.Reached < within) &&
		(h.Low == 0 || h.N >= float64(r.ClusterMin) && h.Low < within) && (h.Group == 0 || h.Group < h.Signup+cfg.ClusterWindow().Milliseconds())
}

// crowded は、正規の人が続けて登録する送り元 (中継の出口・shared_sources) か、社内の送り元 (source_ips) を一部でも含む範囲か。
// 集まりの人数は収集の側で数えるので、社内の番地の混ざる /64 は、社内の登録を除いた人数が分からない。集まりとは見ない。
func (c NewAccountActivity) crowded(al *allowlist.List, ip string, day time.Time) bool {
	p, ok := cwlogs.NewAccountSource(ip)
	if !ok {
		return true
	}
	_, relay := c.Ranges.LookupRelayString(ip)
	return relay || al != nil && al.TouchesSource(p, day)
}

// EvaluateWithNotes は Evaluate と同じ観測に、coverage.notes の注記を添えて返す (Noter)。
func (c NewAccountActivity) EvaluateWithNotes(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []string, error) {
	dates, own := hourlyDates(w), ownDates(w)
	if len(dates) == 0 || c.Disabled() != "" {
		return nil, nil, nil
	}
	in, err := c.load(ctx, q, al, addDays(dates[0], -1), dates[len(dates)-1])
	if err != nil {
		return nil, nil, err
	}
	var notes []string
	out := map[string]Observation{}
	put := func(o Observation) {
		// 2 つのソースで同じ Key になったら、先に届いたほうを残す (同じ利用者・同じ操作なので、重大度は同じ)
		if old, ok := out[o.Key]; !ok || evStr(o.Data, "reached_at") < evStr(old.Data, "reached_at") {
			out[o.Key] = o
		}
	}
	for _, src := range c.Config.Sources {
		note := func(format string, a ...any) {
			notes = append(notes, newAccountName+": "+src+": "+fmt.Sprintf(format, a...))
		}
		d := in[src]
		if len(d.parts) == 0 {
			note("登録と口ごとの行を読んだ部品が無い (判定していない。0 件を「無かった」と読まない)")
			continue
		}
		noBy := containsStr(c.Config.NoSignupBy, src)
		for _, day := range dates {
			if own[day] {
				c.dayNotes(d, day, note)
			}
			for _, sev := range config.UserWatchSeverities {
				k := newAccountSlot{day, sev}
				l := d.hits[k]
				show := min(len(l), c.Config.MaxFindingsPerDay)
				for _, it := range l[:show] {
					put(c.observe(src, it, noBy))
				}
				m := moreOf(l[show:], d.cut[k])
				if m.findings == 0 {
					continue
				}
				if Severity(sev) == High {
					put(c.observeMore(src, day, m))
				}
				if own[day] {
					note("%s に %s で届いた件は 1 日の上限 (%d 件) を超えた。ほかに %s", day, sev, c.Config.MaxFindingsPerDay, m)
				}
			}
		}
		if c.Config.Clusters() && !c.Ranges.HasRelay() {
			note("中継の出口の一覧 (ip_ranges の icloud_relay) が無いので、中継の出口からの登録の集まりを見分けていない (正規の人が集まって見えることがある)")
		}
		if noBy {
			note("signup の行に「だれが作ったか」(signup_by_id) が無いので、担当が作った登録と本人の登録を見分けていない")
		}
	}
	return sortedObs(out), notes, nil
}

// dayNotes は、day に登録した人について、見ていない・言い切れない所を出す。
func (c NewAccountActivity) dayNotes(d *newAccountData, day string, note func(string, ...any)) {
	holes, cuts := partGaps(d.parts, day)
	if len(holes) > 0 {
		note("%s の %s を読んでいない (その間に登録した人は見ていない。その間の操作も数えていない)", day, strings.Join(holes, "・"))
	}
	if len(cuts) > 0 {
		note("%s の %s からの部品は行の上限で切れた (その間に登録した人を見落としうる。回数は下限)", day, strings.Join(cuts, "・"))
	}
	read := false
	for _, p := range d.parts {
		read = read || time.UnixMilli(p.from).UTC().Format(record.DateLayout) == day
	}
	for _, r := range c.Config.Rows {
		if read && !d.rows[day][r.Name] {
			note("%s に登録した人の %s は、今の設定 (口・within・min_count) で数えていない (設定を変える前に読んだ日)", day, r.Name)
		}
	}
	if n := len(d.maybe[day]); n > 0 {
		note("%s に登録した %d 人は、回数が線に届いたかもしれないが、確かには言えない (行には最初と最後の時刻しか無い。知らせていない)", day, n)
	}
	if n := d.cutDays[day]; n > 0 {
		note("%s に登録した人のうち、線に届いたかもしれない %d 件は、多すぎて残していない", day, n)
	}
	if n := len(d.crowded[day]); n > 0 {
		note("%s に登録した %d 人は、中継の出口か、allowlist の shared_sources・source_ips にかかる送り元なので、登録の集まりの線を使っていない (ふだんの線では見ている)", day, n)
	}
	if n := len(d.allowed[day]); n > 0 {
		note("%s に登録した %d 人は、allowlist の source_ips からの登録なので見ていない", day, n)
	}
}

// newAccountRest は、1 日の上限を超えて 1 件ずつは出さなかった分。
type newAccountRest struct {
	findings, users int
	atLeast         bool // 利用者を残していない件がある (人数は下限)
	actions         map[string]int
}

func moreOf(l []newAccountItem, cut map[string]int) newAccountRest {
	m := newAccountRest{findings: len(l), actions: map[string]int{}}
	users := map[string]bool{}
	for _, it := range l {
		users[it.user] = true
		m.actions[it.line.Name]++
	}
	m.users = len(users)
	for name, n := range cut {
		m.atLeast = true
		m.findings += n
		m.actions[name] += n
	}
	return m
}

func (m newAccountRest) String() string {
	if m.atLeast {
		return fmt.Sprintf("%d 件 (%d 人以上)", m.findings, max(m.users, 1))
	}
	return fmt.Sprintf("%d 件 (%d 人)", m.findings, m.users)
}

// observe は、1 人の 1 つの操作の観測。
func (c NewAccountActivity) observe(src string, it newAccountItem, noBy bool) Observation {
	rfc := func(ms int64) string { return time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05.000Z07:00") }
	within := fmt.Sprintf("%dm", int(it.line.Within/time.Minute))
	after, line := (it.at-it.Signup)/60_000, it.line.MinCount
	if it.cluster {
		line = it.line.ClusterMin
	}
	data := map[string]any{"source": src, "user": it.user, "action": it.line.Name, "date": it.day, "signup_at": rfc(it.Signup), "ip": it.IP, "within": within, "min_count": it.line.MinCount,
		"line": line, "reached_at": rfc(it.at), "minutes_after_signup": after, "count_min": it.N, "count_max": it.Max}
	if noBy {
		data["signup_by_unknown"] = true
	}
	why := ""
	if it.cluster {
		from, _ := cwlogs.NewAccountSource(it.IP)
		src := from.String()
		if from.IsSingleIP() {
			src = from.Addr().String()
		}
		w := c.Config.SignupCluster.Window
		data["by_cluster"], data["cluster_source"], data["cluster_signups"], data["cluster_at"], data["cluster_window"] = true, src, it.GroupN, rfc(it.Group), w
		if it.Reached > 0 {
			data["min_count_reached_at"] = rfc(it.Reached) // 後で、ふだんの線にも届いた
		}
		why = fmt.Sprintf("。同じ送り元 %s から %s に %d 人が登録した集まりなので、線を %d 回から %d 回に下げた", src, w, it.GroupN, it.line.MinCount, line)
	}
	if c.WAFRisk {
		data["related"] = map[string]any{"check": wafSignupRiskName, "key": it.user + "|" + it.day}
	}
	count := fmt.Sprintf("%.0f", it.N)
	if it.Max != it.N {
		count = fmt.Sprintf("%.0f〜%.0f", it.N, it.Max)
	}
	sev := Severity(it.line.Severity)
	return Observation{Check: newAccountName, Key: it.key(), Severity: sev, Data: data, Fingerprint: fingerprint(sev, nil), grow: replaceSameDay("date"),
		Summary: fmt.Sprintf("%s の登録したての利用者 %s が、登録から %s のうちに %s を %s 回した (線 %d 回。登録は %s、%d 分後に線へ届いた)%s", src, it.user, within, it.line.Name, count, line, rfc(it.Signup), after, why)}
}

// observeMore は、high の枠を超えた分のまとめ。利用者の ID は並べない。
func (c NewAccountActivity) observeMore(src, day string, m newAccountRest) Observation {
	data := map[string]any{"source": src, "date": day, "more_findings": m.findings, "more_users": m.users, "more_actions": m.actions, "max_findings_per_day": c.Config.MaxFindingsPerDay,
		"more_step": m.findings / c.Config.MaxFindingsPerDay}
	if m.atLeast {
		data["lower_bound"] = true
	}
	return Observation{Check: newAccountName, Key: strings.Join([]string{src, day, newAccountMore}, "|"), Severity: High, Data: data, Fingerprint: fingerprint(High, nil), grow: replaceSameDay("date"),
		Summary: fmt.Sprintf("%s で %s に、登録したての利用者の早すぎる操作 (high) が 1 日の上限 %d 件を超えた。ほかに %s", src, day, c.Config.MaxFindingsPerDay, m)}
}
