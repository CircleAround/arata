package checks

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/ja4"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// PageHarvest は、1 つの送り元が公開の画面を短い間に大量に読んだことを報告する (ADR 0183)。
// 材料は cwlogs の page_harvest_* (線に届きうる時間だけを WAF のログから引き直して作る日の値)。
//
// 決定 (ADR 0183):
//   - 線は、max(min_count, その送り元自身の過去 baseline_days の日の最大 × factor)。過去に値の無い送り元は min_count だけ。
//     過去の値は「少なくとも」(引いた時間にだけ居た分) なので、線は本当より低くなりうる (多めに知らせる向き)
//   - 重大度は medium まで。全部の時を読めた過去の日が baseline_days の半分に満たない間は low (平常を知らずに出している)
//   - 知らせる材料は確かな数だけ。隣の時間を引いていないために言い切れない送り元は、数を coverage.notes に出す
//   - 1 日・1 ソースに開くのは 20 件まで。線に届いた時 (窓の終わる時) の早い順に残す。多い順にすると、後の時間を読むたびに顔ぶれが変わり、回し方で指摘が変わる
type PageHarvest struct {
	Config config.PageHarvest
	// Trusted は waf_review.trusted_cidrs (数え方の要約に入る)。
	Trusted []string
}

const (
	pageHarvestName = "page_harvest"
	// pageHarvestTop は 1 日・1 ソースに開く指摘の数の上限。
	pageHarvestTop = 20
)

func (PageHarvest) Name() string         { return pageHarvestName }
func (PageHarvest) Cadence() Cadence     { return Hourly }
func (PageHarvest) Mode() Mode           { return ModeEvent }
func (PageHarvest) Needs() []record.Kind { return []record.Kind{record.KindWAFAction} }

// Disabled は、見るソースが無いとき (既定) に理由を返す (Insights も流さない。ADR 0014)。
func (c PageHarvest) Disabled() string {
	if !c.Config.Enabled() {
		return "checks." + pageHarvestName + ".sources is empty (nothing to watch; see `arata help ai playbook " + pageHarvestName + "`)"
	}
	return ""
}

func (c PageHarvest) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	obs, _, err := c.EvaluateWithNotes(ctx, q, w, al)
	return obs, err
}

// harvestAt は、ある日の (送り元, 窓の終わる時) の値。
type harvestAt struct {
	end             int
	n, at, after    float64
	upper, ja4Kinds float64
	ja4             string
}

// harvestDay は 1 つのソースの 1 日の値。
type harvestDay struct {
	hours     map[int]float64 // 時 → 扱い
	cut, bots map[int]float64
	ips       map[string]map[int]*harvestAt
}

func (d *harvestDay) cell(ip string, end int) *harvestAt {
	if d.ips[ip] == nil {
		d.ips[ip] = map[int]*harvestAt{}
	}
	if d.ips[ip][end] == nil {
		d.ips[ip][end] = &harvestAt{end: end}
	}
	return d.ips[ip][end]
}

func (d *harvestDay) count(state float64) int {
	n := 0
	for _, s := range d.hours {
		if s == state {
			n++
		}
	}
	return n
}

// known は、平常の日に数えてよいか (24 時間の全部を、静かだと分かったか引いた)。
func (d *harvestDay) known() bool {
	return d != nil && d.count(cwlogs.HarvestQuiet)+d.count(cwlogs.HarvestLooked) == 24
}

// best は送り元の、その日の確かな数の最大。
func (d *harvestDay) best(ip string) float64 {
	v := 0.0
	if d != nil {
		for _, c := range d.ips[ip] {
			v = max(v, c.n)
		}
	}
	return v
}

func harvestEnd(s string, last int) (int, bool) {
	n, err := strconv.Atoi(s)
	return n, err == nil && len(s) == 2 && n >= 0 && n <= last
}

// load は [from, to] の値を ソース → 日 → 値 で読む。今の数え方と違う要約・形の違う key は読まない。
func (c PageHarvest) load(ctx context.Context, q store.Query, from, to string) (map[string]map[string]*harvestDay, error) {
	out := map[string]map[string]*harvestDay{}
	sig := c.Config.Sig(c.Trusted)
	day := func(m record.Metric) *harvestDay {
		if out[m.Source] == nil {
			out[m.Source] = map[string]*harvestDay{}
		}
		d := out[m.Source][m.Date]
		if d == nil {
			d = &harvestDay{hours: map[int]float64{}, cut: map[int]float64{}, bots: map[int]float64{}, ips: map[string]map[int]*harvestAt{}}
			out[m.Source][m.Date] = d
		}
		return d
	}
	for _, name := range []string{cwlogs.MetricHarvestHour, cwlogs.MetricHarvestCut, cwlogs.MetricHarvestBots, cwlogs.MetricHarvestWindow, cwlogs.MetricHarvestAt,
		cwlogs.MetricHarvestAfter, cwlogs.MetricHarvestUpper, cwlogs.MetricHarvestJA4} {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: name, From: from, To: to, Sources: c.Config.Sources})
		if err != nil {
			return nil, err
		}
		for _, m := range ms {
			p := strings.Split(m.Key, "|")
			if !c.Config.Covers(m.Source) || !(m.Value >= 0) || math.IsInf(m.Value, 1) {
				continue
			}
			if len(p) == 2 { // 時間の値
				h, ok := harvestEnd(p[0], 23)
				if !ok || p[1] != sig {
					continue
				}
				switch name {
				case cwlogs.MetricHarvestHour:
					day(m).hours[h] = m.Value
				case cwlogs.MetricHarvestCut:
					day(m).cut[h] = m.Value
				case cwlogs.MetricHarvestBots:
					day(m).bots[h] = m.Value
				}
				continue
			}
			if len(p) < 3 || p[2] != sig {
				continue
			}
			end, ok := harvestEnd(p[1], 24)
			if a, err := netip.ParseAddr(p[0]); err != nil || a.String() != p[0] || !ok {
				continue
			}
			switch {
			case name == cwlogs.MetricHarvestWindow && len(p) == 3:
				day(m).cell(p[0], end).n = m.Value
			case name == cwlogs.MetricHarvestAt && len(p) == 3:
				day(m).cell(p[0], end).at = m.Value
			case name == cwlogs.MetricHarvestAfter && len(p) == 3:
				day(m).cell(p[0], end).after = m.Value
			case name == cwlogs.MetricHarvestUpper && len(p) == 3:
				day(m).cell(p[0], end).upper = m.Value
			case name == cwlogs.MetricHarvestJA4 && len(p) == 4 && ja4.Valid(p[3]):
				x := day(m).cell(p[0], end)
				x.ja4, x.ja4Kinds = p[3], m.Value
			}
		}
	}
	return out, nil
}

// harvestHit は、線に届いた送り元 1 つ。
type harvestHit struct {
	ip     string
	first  int        // 初めて線に届いた窓の終わる時
	firstN float64    // その時の数
	peak   *harvestAt // その日の最大
	line   float64
	usual  float64
	shared *allowlist.SharedSourceEntry
}

// EvaluateWithNotes は Evaluate と同じ観測に、coverage.notes の注記を添えて返す (Noter)。
func (c PageHarvest) EvaluateWithNotes(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []string, error) {
	// いつも前の日も評価する (ADR 0147)。夜中をまたぐ窓は、前の日の指摘になる。注記は窓の日だけ
	dates, own := hourlyDates(w), ownDates(w)
	if len(dates) == 0 || c.Disabled() != "" {
		return nil, nil, nil
	}
	in, err := c.load(ctx, q, addDays(dates[0], -c.Config.BaselineDays), dates[len(dates)-1])
	if err != nil {
		return nil, nil, err
	}
	var obs []Observation
	var notes []string
	for _, src := range c.Config.Sources {
		for _, date := range dates {
			note := func(format string, a ...any) {
				if own[date] {
					notes = append(notes, pageHarvestName+": "+src+" の "+date+": "+fmt.Sprintf(format, a...))
				}
			}
			d := in[src][date]
			if d == nil || len(d.hours) == 0 {
				note("読んだ時間が無い (判定していない。0 件を「無かった」と読まない)")
				continue
			}
			known := 0
			base := baseDates(date, c.Config.BaselineDays)
			for _, b := range base {
				if in[src][b].known() {
					known++
				}
			}
			c.dayNotes(d, known, note)
			var hits []harvestHit
			maybe := 0
			for _, ip := range sortedMapKeys(d.ips) {
				if al != nil && al.SourceIPAllowed(ip) {
					continue
				}
				h := harvestHit{ip: ip, first: -1, line: float64(c.Config.MinCount)}
				if e, ok := sharedSourceOn(al, ip, date); ok {
					h.shared, h.line = e, c.Config.SharedLine()
				}
				for _, b := range base {
					h.usual = max(h.usual, in[src][b].best(ip))
				}
				h.line = max(h.line, h.usual*float64(c.Config.Factor))
				upper := 0.0
				for end := 0; end <= 24; end++ {
					x := d.ips[ip][end]
					if x == nil {
						continue
					}
					upper = max(upper, x.upper)
					// 次の日に入った分だけで線に届く窓は、次の日の指摘になる (同じ要求を 2 日で知らせない)
					if x.n < h.line || end == 24 && x.after >= h.line {
						continue
					}
					if h.first < 0 {
						h.first, h.firstN = end, x.n
					}
					if h.peak == nil || x.n > h.peak.n {
						h.peak = x
					}
				}
				switch {
				case h.peak != nil:
					hits = append(hits, h)
				case upper >= h.line:
					maybe++
				}
			}
			if maybe > 0 {
				note("%d 個の送り元は、線に届いたかもしれないが、確かには言えない (窓の一部が、引いていない隣の時間か、残していない送り元の行に入る。知らせていない)", maybe)
			}
			sort.SliceStable(hits, func(i, j int) bool {
				a, b := hits[i], hits[j]
				if a.first != b.first {
					return a.first < b.first
				}
				return a.firstN > b.firstN // 同じ数なら送り元の順 (sortedMapKeys)
			})
			if n := len(hits) - pageHarvestTop; n > 0 {
				note("線に届いた送り元が %d 個あり、先に届いた %d 個だけを知らせている (ほかに %d 個)", len(hits), pageHarvestTop, n)
				hits = hits[:pageHarvestTop]
			}
			for _, h := range hits {
				obs = append(obs, c.observe(src, date, h, d, known))
			}
		}
	}
	return obs, notes, nil
}

// enough は、平常を見るのに足りる日数か。
func (c PageHarvest) enough(known int) bool { return known*2 >= c.Config.BaselineDays }

func (c PageHarvest) dayNotes(d *harvestDay, known int, note func(string, ...any)) {
	if n := d.count(cwlogs.HarvestOver); n > 0 {
		note("線に届く送り元が居たかもしれない時間が、ほかに %d つある。1 日に引き直す上限 (max_lookups %d) を超えたので見ていない (WAF が止めた要求の多い時間でも上限を使う)", n, c.Config.MaxLookups)
	}
	if n := d.count(cwlogs.HarvestUnread); n > 0 {
		note("%d 時間は、ふるいの材料が無いか足りない・設定を変える前に読んだので、線に届く送り元が居たか分からない", n)
	}
	wide := 0
	for _, v := range d.cut {
		if 2*v >= float64(c.Config.MinCount) {
			wide++
		}
	}
	if wide > 0 {
		note("%d 時間は送り元が多く、件数の多い物だけを残した。残していない送り元が、隣の時間と合わせて線に届いたかは分からない", wide)
	}
	bots := 0.0
	for _, v := range d.bots {
		bots += v
	}
	if bots > 0 {
		note("引き直した時間の、exclude_waf_labels のラベルの付いた要求 %.0f 件を外している", bots)
	}
	if !c.enough(known) {
		note("過去 %d 日のうち全部の時を読めた日が %d 日で、平常が分からないので low で知らせる (半分で medium)", c.Config.BaselineDays, known)
	}
}

func (c PageHarvest) observe(src, date string, h harvestHit, d *harvestDay, known int) Observation {
	sev := Medium
	if !c.enough(known) {
		sev = Low
	}
	span, _ := config.ParseDuration(c.Config.Window)
	start := time.Unix(int64(min(h.peak.at, 1e11)), 0).UTC()
	data := map[string]any{"source": src, "ip": h.ip, "date": date, "window_from": start.Format(time.RFC3339), "window_to": start.Add(span).Format(time.RFC3339), "window": c.Config.Window,
		"count": h.peak.n, "line": h.line, "min_count": c.Config.MinCount, "usual_max": h.usual, "baseline_days": c.Config.BaselineDays, "baseline_days_read": known}
	if h.peak.ja4 != "" {
		data["last_ja4"], data["ja4_kinds"] = h.peak.ja4, h.peak.ja4Kinds
	}
	bots := 0.0
	for _, v := range d.bots {
		bots += v
	}
	data["excluded_requests_in_source"] = bots
	usual := "過去にこの多さの記録は無い"
	if h.usual > 0 {
		usual = fmt.Sprintf("過去の日の最大は %.0f 件", h.usual)
	}
	summary := fmt.Sprintf("%s で、送り元 %s が公開の画面を %s に %.0f 件以上読んだ (%s から。線 %.0f 件。%s)", src, h.ip, c.Config.Window, h.peak.n, start.Format("2006-01-02T15:04Z"), h.line, usual)
	if h.shared != nil {
		addShared(data, h.shared)
		summary += "。人の多い送信元 (shared_sources) の線で判定"
	}
	return Observation{Check: pageHarvestName, Key: strings.Join([]string{src, h.ip, date}, "|"), Severity: sev, Summary: summary, Data: data,
		Fingerprint: fingerprint(sev, nil), grow: replaceSameDay("date")}
}
