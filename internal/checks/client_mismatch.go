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
//   - A (high): kind: app の系統を名乗り、形が shape に合わないか、JA4 が ja4 の一覧に無い。finding は (系統, JA4, 日)
//   - B (medium): kind: browser の系統を名乗り、JA4 の a 部の ALPN が 00 か h1。finding は (系統, JA4 の a 部と b 部, 日) に束ねる
//   - min_count: A は (系統, JA4)、B は束 (系統, a 部と b 部) の 1 時間の件数で見る。どの時も min_count 未満なら判定しない。
//     B を束で見るのは、c 部だけ違う JA4 を多く使う道具が、JA4 ごとには下限に届かないため (ADR 0100 の追記)
//   - allowlist の client_fingerprints の (JA4, 系統) は外す (束から外してから下限を見る)
//   - 複数のソースに出た組は足す (件数は和、異なり IP は最大)
//   - 片付け: どちらも同じ Key で上がらないので ack は止める (triage.go)。ずっと続く正規の道具は client_fingerprints に書く
//   - hourly と daily の両方に入る
type ClientMismatch struct {
	Config config.ClientMismatch
}

const clientMismatchName = "client_mismatch"

// B の内訳に添える JA4 の数の上限。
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

// clientGroup は finding 1 つ分 (A は (系統, JA4)、B は (系統, a 部と b 部)) の値。
type clientGroup struct {
	family string
	app    bool
	id     string // A は JA4、B は a 部と b 部
	hours  map[string]float64
	// 組 (JA4, 形) ごとの件数と異なり IP
	n, ips map[[2]string]float64
}

func (c ClientMismatch) EvaluateWithNotes(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []string, error) {
	dates := windowDates(w)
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
		if c.Config.Covers(m.Source) {
			notes = append(notes, fmt.Sprintf("client_mismatch: %s の %s は client_mix が行の上限に当たった時が %.0f つあり、少なめに数えている", m.Source, m.Date, m.Value))
		}
	}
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
		f, ok := c.Config.Family(fam)
		p, valid := ja4.Parse(fp)
		if !ok || !valid || al != nil && al.ClientFingerprintAllowed(fp, fam, dayEnd(m.Date)) {
			continue
		}
		id := fp
		if f.Kind == config.FamilyBrowser {
			id = p.AB
		}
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
			f, ok := c.Config.Family(parts[0])
			p, valid := ja4.Parse(parts[1])
			if !ok || !valid {
				continue
			}
			id := parts[1]
			if f.Kind == config.FamilyBrowser {
				id = p.AB
			}
			g := groups[m.Date][parts[0]+"|"+id]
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
	var obs []Observation
	for _, date := range dates {
		var basis *clientBasis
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
			c.addBlockHint(o, g, basis, looked[date][k], al)
			obs = append(obs, o)
		}
	}
	sort.Strings(notes)
	return obs, notes, nil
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
	first := g.id
	if !g.app {
		first = sortedMapKeys(perJA4)[0]
	}
	p, _ := ja4.Parse(first)
	data := map[string]any{"family": g.family, "date": date, "requests": requests, "ips": ips, "hours": g.hours, "peak_hour_requests": peak,
		"ja4_a": map[string]any{"proto": p.Proto, "tls": p.TLS, "sni": p.SNI, "ciphers": p.Ciphers, "extensions": p.Extensions, "alpn": p.ALPN}}
	if g.app {
		f, _ := c.Config.Family(g.family)
		var reasons []string
		if !f.HasJA4(g.id) {
			reasons = append(reasons, "ja4_not_listed")
		}
		if shapes["ng"] > 0 {
			reasons = append(reasons, "shape_mismatch")
		}
		data["mark"], data["ja4"], data["reasons"], data["shapes"] = "A", g.id, reasons, shapes
		var why []string
		for _, r := range reasons {
			why = append(why, map[string]string{"ja4_not_listed": "設定の JA4 の一覧に無い指紋", "shape_mismatch": "UA の形が設定と合わない"}[r])
		}
		summary := fmt.Sprintf("アプリ (%s) を名乗る要求 %.0f 件 (IP %.0f) が、%s (%s)", g.family, requests, ips, strings.Join(why, "・"), g.id)
		return Observation{Check: clientMismatchName, Key: g.family + "|" + g.id + "|" + date, Severity: High, Summary: summary,
			Fingerprint: fingerprint(High, nil, strings.Join(reasons, ",")), Data: data}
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
	data["mark"], data["ja4_ab"], data["ja4_count"], data["ja4s"] = "B", g.id, len(fps), list
	tls := "ALPN を送らない TLS (00)"
	if p.ALPN == "h1" {
		tls = "http/1.1 だけを申し出る TLS (ALPN h1)"
	}
	summary := fmt.Sprintf("ブラウザ (%s) を名乗る要求 %.0f 件 (IP %.0f、指紋 %d 種) が、%s", g.family, requests, ips, len(fps), tls)
	return Observation{Check: clientMismatchName, Key: g.family + "|" + g.id + "|" + date, Severity: Medium, Summary: summary,
		Fingerprint: fingerprint(Medium, nil, p.ALPN), Data: data}
}
