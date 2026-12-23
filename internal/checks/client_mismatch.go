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
	"github.com/CircleAround/arata/internal/ja4"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// ClientMismatch は、TLS の指紋 (JA4) と User-Agent の名乗りの食い違いを報告する (ADR 0100)。
// 材料は cwlogs の client_mix_* (waf_client。WAF のログのクエリ client_mix を時の単位で続きから読んで作る日の値)。
//
// 決定 (ADR 0100 の 3 節・4 節の実装):
//   - A (high): kind: app の系統を名乗り、形が shape に合わないか、JA4 が ja4 の一覧に無い。一覧に当たるかは JA4 ごとに見て、
//     当たらない JA4 か形の崩れた要求だけを数える
//   - B (medium か low): kind: browser の系統を名乗り、JA4 の a 部の ALPN が 00 か h1
//   - A も B も finding は (系統, JA4 の a 部と b 部, 日) に束ね、min_count は束の 1 時間の件数で見る。どの時も min_count 未満なら判定しない。
//     c 部だけ違う JA4 を多く使う道具が、JA4 ごとには下限に届かないため (ADR 0100 の追記)
//   - B の常連と新顔 (ADR 0100 の追記): 前の baseline_days の日に、束の 1 時間が min_count 以上の時が 1 度でもあれば常連 (low)、無ければ新顔 (medium)。
//     前の日の記録 (client_mix_hours のある日) が min_baseline_days に満たない間は、新顔か分からないので low にし、coverage.notes に残りの日数を出す。
//     A は常連でも high (本物のアプリを名乗り一覧に無い束は、続いていても鳴らす)
//   - allowlist の client_fingerprints の (JA4, 系統) は外す (束から外してから下限を見る)
//   - 複数のソースに出た組は足す (件数は和、異なり IP は最大)
//   - 片付け: どちらも同じ Key で上がらないので ack は止める (triage.go)。ずっと続く正規の道具は client_fingerprints に書く
//   - hourly と daily の両方に入る
//   - WAF のラベル・規則で B から外した要求 (exclude_waf_labels・exclude_waf_rules。収集の側で外し、client_mix_excluded に数える。ADR 0100 の追記) は、
//     見えないところで消さない。束の finding の data の waf_excluded_requests と、ソース・日ごとの coverage.notes に出す
type ClientMismatch struct {
	Config config.ClientMismatch
}

const clientMismatchName = "client_mismatch"

// 束の内訳に添える JA4 の数の上限。
const clientBundleTop = 20

func (ClientMismatch) Name() string         { return clientMismatchName }
func (ClientMismatch) Cadence() Cadence     { return Hourly }
func (ClientMismatch) Mode() Mode           { return ModeEvent }
func (ClientMismatch) Needs() []record.Kind { return []record.Kind{record.KindWAFClient} }

// Disabled は、見るソースか系統が無いとき (既定) に理由を返す (Insights も流さない。ADR 0014)。
func (c ClientMismatch) Disabled() string {
	switch {
	case len(c.Config.Sources) == 0:
		return "checks." + clientMismatchName + ".sources is empty (nothing to read; see `arata help ai playbook " + clientMismatchName + "`)"
	case len(c.Config.Families) == 0:
		return "checks." + clientMismatchName + ".families is empty (write the genuine app's User-Agent shape and JA4; see `arata help ai playbook " + clientMismatchName + "`)"
	}
	return ""
}

func (c ClientMismatch) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	obs, _, err := c.EvaluateWithNotes(ctx, q, w, al)
	return obs, err
}

// clientGroup は finding 1 つ分 ((系統, JA4 の a 部と b 部)) の値。
type clientGroup struct {
	family string
	app    bool
	id     string // JA4 の a 部と b 部
	hours  map[string]float64
	// 組 (JA4, 形) ごとの件数と異なり IP
	n, ips map[[2]string]float64
}

func (c ClientMismatch) EvaluateWithNotes(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []string, error) {
	// hourly はいつも前の日も評価する (ADR 0147)。注記は窓の日だけ (own)
	dates, own := hourlyDates(w), ownDates(w)
	if len(dates) == 0 {
		return nil, nil, nil
	}
	read := func(name string) ([]record.Metric, error) {
		return q.Metrics(ctx, store.MetricFilter{Metric: name, From: dates[0], To: dates[len(dates)-1]})
	}
	var notes []string
	trunc, err := read(cwlogs.MetricClientMixTruncated)
	if err != nil {
		return nil, nil, err
	}
	for _, m := range trunc {
		if c.Config.Covers(m.Source) && own[m.Date] {
			notes = append(notes, fmt.Sprintf("client_mismatch: %s の %s は client_mix が行の上限に当たった時が %.0f つあり、少なめに数えている", m.Source, m.Date, m.Value))
		}
	}
	excluded, exNotes, err := c.readExcluded(ctx, q, dates, own)
	if err != nil {
		return nil, nil, err
	}
	notes = append(notes, exNotes...)
	groups := map[string]map[string]*clientGroup{} // 日 → finding の Key の頭 → 値
	hours, err := read(cwlogs.MetricClientMixHour)
	if err != nil {
		return nil, nil, err
	}
	for _, m := range hours {
		parts := strings.Split(m.Key, "|")
		if !c.Config.Covers(m.Source) || len(parts) != 4 || len(parts[3]) != 2 {
			continue
		}
		fam, fp, shape, hh := parts[0], parts[1], parts[2], parts[3]
		id, ok := c.bundleOf(fam, fp, shape, m.Date, al)
		if !ok {
			continue
		}
		f, _ := c.Config.Family(fam)
		if groups[m.Date] == nil {
			groups[m.Date] = map[string]*clientGroup{}
		}
		k := fam + "|" + id
		g := groups[m.Date][k]
		if g == nil {
			g = &clientGroup{family: fam, app: f.Kind == config.FamilyApp, id: id, hours: map[string]float64{}, n: map[[2]string]float64{}, ips: map[[2]string]float64{}}
			groups[m.Date][k] = g
		}
		g.hours[hh] += m.Value
		g.n[[2]string{fp, shape}] = 0
	}
	// 組の日の件数と異なり IP (時の値のある組だけ)
	for _, name := range []string{cwlogs.MetricClientMix, cwlogs.MetricClientMixIPs} {
		ms, err := read(name)
		if err != nil {
			return nil, nil, err
		}
		for _, m := range ms {
			parts := strings.Split(m.Key, "|")
			if !c.Config.Covers(m.Source) || len(parts) != 3 {
				continue
			}
			p, valid := ja4.Parse(parts[1])
			if !valid {
				continue
			}
			g := groups[m.Date][parts[0]+"|"+p.AB]
			pair := [2]string{parts[1], parts[2]}
			if g == nil {
				continue
			}
			if _, ok := g.n[pair]; !ok {
				continue // 印の候補でない組 (本物の形と JA4) と、外した JA4
			}
			if name == cwlogs.MetricClientMix {
				g.n[pair] += m.Value
			} else {
				g.ips[pair] = math.Max(g.ips[pair], m.Value)
			}
		}
	}
	looked, err := readClientIPs(ctx, q, c.Config, dates)
	if err != nil {
		return nil, nil, err
	}
	base, err := c.readBaseline(ctx, q, dates, al)
	if err != nil {
		return nil, nil, err
	}
	var obs []Observation
	for _, date := range dates {
		var basis *clientBasis
		short := false
		for _, k := range sortedMapKeys(groups[date]) {
			g := groups[date][k]
			peak := 0.0
			for _, v := range g.hours {
				peak = math.Max(peak, v)
			}
			if peak < float64(c.Config.MinCount) {
				continue
			}
			if basis == nil {
				if basis, err = c.readBasis(ctx, q, date); err != nil {
					return nil, nil, err
				}
			}
			o := c.observe(g, date, peak)
			if n := excluded[date][k]; n > 0 {
				o.Data["waf_excluded_requests"] = n
			}
			if !g.app {
				switch days := base.days(date); {
				case days < c.Config.MinBaselineDays:
					short = true
					o.Severity, o.Fingerprint = Low, fingerprint(Low, nil, o.Data["ja4_a"].(map[string]any)["alpn"])
					o.Summary += fmt.Sprintf("。前の日の記録が %d 日で、新顔か分からない", days)
				case base.regular(date, k):
					o.Severity, o.Fingerprint = Low, fingerprint(Low, nil, o.Data["ja4_a"].(map[string]any)["alpn"])
					o.Data["regular"] = true
					o.Summary += fmt.Sprintf("。前の %d 日にも 1 時間に %d 件以上の時があった束 (常連)", c.Config.BaselineDays, c.Config.MinCount)
				default:
					o.Data["regular"] = false
				}
			}
			c.addBlockHint(o, g, basis, looked[date][k], al)
			obs = append(obs, o)
		}
		if short && own[date] {
			days := base.days(date)
			notes = append(notes, fmt.Sprintf("client_mismatch: %s の B は、前の %d 日のうち記録のある日が %d 日で、常連か新顔かを決められないので low にしている (min_baseline_days %d。あと %d 日)",
				date, c.Config.BaselineDays, days, c.Config.MinBaselineDays, c.Config.MinBaselineDays-days))
		}
	}
	sort.Strings(notes)
	return obs, notes, nil
}

// readExcluded は client_mix_excluded (B から外した要求) を、日 → 束 (<系統>|<a 部と b 部>) → 件数にし、ソース・日ごとの coverage.notes を作る。
// 系統が設定のブラウザの系統で、JA4 の形の key だけを読む。
func (c ClientMismatch) readExcluded(ctx context.Context, q store.Query, dates []string, own map[string]bool) (map[string]map[string]float64, []string, error) {
	ms, err := q.Metrics(ctx, store.MetricFilter{Metric: cwlogs.MetricClientMixExcluded, From: dates[0], To: dates[len(dates)-1]})
	if err != nil {
		return nil, nil, err
	}
	out := map[string]map[string]float64{}
	type at struct{ source, date string }
	total, bundles := map[at]float64{}, map[at]map[string]bool{}
	for _, m := range ms {
		fam, fp, ok := strings.Cut(m.Key, "|")
		f, known := c.Config.Family(fam)
		p, valid := ja4.Parse(fp)
		if !ok || !known || f.Kind != config.FamilyBrowser || !valid || !c.Config.Covers(m.Source) || !(m.Value > 0) {
			continue
		}
		k := fam + "|" + p.AB
		if out[m.Date] == nil {
			out[m.Date] = map[string]float64{}
		}
		out[m.Date][k] += m.Value
		a := at{m.Source, m.Date}
		total[a] += m.Value
		if bundles[a] == nil {
			bundles[a] = map[string]bool{}
		}
		bundles[a][k] = true
	}
	var notes []string
	for a, n := range total {
		if !own[a.date] {
			continue // 注記は窓の日だけ (ADR 0147)
		}
		notes = append(notes, fmt.Sprintf("client_mismatch: %s の %s は、exclude_waf_labels・exclude_waf_rules に当たる要求 %.0f 件 (束 %d) を B から外している (WAF が検証済みのボットなどとして通した要求)",
			a.source, a.date, n, len(bundles[a])))
	}
	return out, notes, nil
}

// bundleOf は時の値の組 (系統, JA4, 形) の束 (JA4 の a 部と b 部) を返す。数えない組 (系統が無い、JA4 の形でない、allowlist で外す、
// A で一覧に当たり形が合う) は false。一覧に当たるかは JA4 ごとに見る (前の版の収集が残した値も、今の一覧で見直す)。
func (c ClientMismatch) bundleOf(fam, fp, shape, date string, al *allowlist.List) (string, bool) {
	f, ok := c.Config.Family(fam)
	p, valid := ja4.Parse(fp)
	if !ok || !valid || al != nil && al.ClientFingerprintAllowed(fp, fam, dayEnd(date)) {
		return "", false
	}
	if f.Kind == config.FamilyApp && shape == "ok" && f.HasJA4(fp) {
		return "", false
	}
	return p.AB, true
}

// clientBaseline は B の常連かを決める前の日の値。
type clientBaseline struct {
	back    int
	min     float64
	hasDay  map[string]bool               // client_mix_hours のある日
	peakDay map[string]map[string]float64 // 日 → 束 (<系統>|<a 部と b 部>) → 1 時間の件数の最大
}

// readBaseline は、評価する日の最も古い日の前の baseline_days から、最も新しい日の前日までを読む。
func (c ClientMismatch) readBaseline(ctx context.Context, q store.Query, dates []string, al *allowlist.List) (*clientBaseline, error) {
	b := &clientBaseline{back: c.Config.BaselineDays, min: float64(c.Config.MinCount), hasDay: map[string]bool{}, peakDay: map[string]map[string]float64{}}
	first, err := time.Parse(record.DateLayout, dates[0])
	if err != nil {
		return b, nil
	}
	f := store.MetricFilter{From: first.AddDate(0, 0, -c.Config.BaselineDays).Format(record.DateLayout), To: dates[len(dates)-1]}
	f.Metric = cwlogs.MetricClientMixHours
	ms, err := q.Metrics(ctx, f)
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		if c.Config.Covers(m.Source) {
			b.hasDay[m.Date] = true
		}
	}
	f.Metric = cwlogs.MetricClientMixHour
	if ms, err = q.Metrics(ctx, f); err != nil {
		return nil, err
	}
	sums := map[[3]string]float64{} // (日, 束, 時)
	for _, m := range ms {
		parts := strings.Split(m.Key, "|")
		if !c.Config.Covers(m.Source) || len(parts) != 4 {
			continue
		}
		id, ok := c.bundleOf(parts[0], parts[1], parts[2], m.Date, al)
		if !ok {
			continue
		}
		sums[[3]string{m.Date, parts[0] + "|" + id, parts[3]}] += m.Value
	}
	for k, v := range sums {
		if b.peakDay[k[0]] == nil {
			b.peakDay[k[0]] = map[string]float64{}
		}
		b.peakDay[k[0]][k[1]] = math.Max(b.peakDay[k[0]][k[1]], v)
	}
	return b, nil
}

// before は date の前の back 日 (古い順でなくてよい)。
func (b *clientBaseline) before(date string) []string {
	d, err := time.Parse(record.DateLayout, date)
	if err != nil {
		return nil
	}
	out := make([]string, 0, b.back)
	for i := 1; i <= b.back; i++ {
		out = append(out, d.AddDate(0, 0, -i).Format(record.DateLayout))
	}
	return out
}

// days は date の前の back 日のうち、記録のある日の数。
func (b *clientBaseline) days(date string) int {
	n := 0
	for _, d := range b.before(date) {
		if b.hasDay[d] {
			n++
		}
	}
	return n
}

// regular は束 k が date の前の back 日に、1 時間に min_count 以上の時があったか。
func (b *clientBaseline) regular(date, k string) bool {
	for _, d := range b.before(date) {
		if b.peakDay[d][k] >= b.min {
			return true
		}
	}
	return false
}

// dayEnd は日の終わりの直前 (allowlist の期限は期限日の終わりまで)。
func dayEnd(date string) time.Time {
	d, err := time.Parse(record.DateLayout, date)
	if err != nil {
		return time.Time{}
	}
	return d.Add(24*time.Hour - time.Second)
}

func (c ClientMismatch) observe(g *clientGroup, date string, peak float64) Observation {
	var requests, ips float64
	shapes := map[string]float64{}
	perJA4 := map[string]float64{}
	ipsJA4 := map[string]float64{}
	for pair, n := range g.n {
		requests += n
		ips = math.Max(ips, g.ips[pair])
		shapes[pair[1]] += n
		perJA4[pair[0]] += n
		ipsJA4[pair[0]] = math.Max(ipsJA4[pair[0]], g.ips[pair])
	}
	fps := sortedMapKeys(perJA4)
	sort.SliceStable(fps, func(i, j int) bool { return perJA4[fps[i]] > perJA4[fps[j]] })
	var list []map[string]any
	for i, fp := range fps {
		if i == clientBundleTop {
			break
		}
		list = append(list, map[string]any{"ja4": fp, "requests": perJA4[fp], "ips": ipsJA4[fp]})
	}
	p, _ := ja4.Parse(fps[0])
	data := map[string]any{"family": g.family, "date": date, "requests": requests, "ips": ips, "hours": g.hours, "peak_hour_requests": peak,
		"ja4_a": map[string]any{"proto": p.Proto, "tls": p.TLS, "sni": p.SNI, "ciphers": p.Ciphers, "extensions": p.Extensions, "alpn": p.ALPN}}
	if g.app {
		f, _ := c.Config.Family(g.family)
		var reasons []string
		for _, fp := range fps {
			if !f.HasJA4(fp) {
				reasons = append(reasons, "ja4_not_listed")
				break
			}
		}
		if shapes["ng"] > 0 {
			reasons = append(reasons, "shape_mismatch")
		}
		data["mark"], data["ja4_ab"], data["ja4_count"], data["ja4s"], data["reasons"], data["shapes"] = "A", g.id, len(fps), list, reasons, shapes
		var why []string
		for _, r := range reasons {
			why = append(why, map[string]string{"ja4_not_listed": "設定の JA4 の一覧に無い指紋", "shape_mismatch": "UA の形が設定と合わない"}[r])
		}
		summary := fmt.Sprintf("アプリ (%s) を名乗る要求 %.0f 件 (IP %.0f、指紋 %d 種) が、%s (%s)", g.family, requests, ips, len(fps), strings.Join(why, "・"), g.id)
		return Observation{Check: clientMismatchName, Key: g.family + "|" + g.id + "|" + date, Severity: High, Summary: summary,
			Fingerprint: fingerprint(High, nil, strings.Join(reasons, ",")), Data: data}
	}
	data["mark"], data["ja4_ab"], data["ja4_count"], data["ja4s"] = "B", g.id, len(fps), list
	tls := "ALPN を送らない TLS (00)"
	if p.ALPN == "h1" {
		tls = "http/1.1 だけを申し出る TLS (ALPN h1)"
	}
	summary := fmt.Sprintf("ブラウザ (%s) を名乗る要求 %.0f 件 (IP %.0f、指紋 %d 種) が、%s", g.family, requests, ips, len(fps), tls)
	return Observation{Check: clientMismatchName, Key: g.family + "|" + g.id + "|" + date, Severity: Medium, Summary: summary,
		Fingerprint: fingerprint(Medium, nil, p.ALPN), Data: data}
}
