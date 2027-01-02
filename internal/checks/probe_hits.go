package checks

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// probeHitKeyPrefix は当たりの Key の頭。Key は `hit|<ソース>|<接頭辞>|<日>` (ほかの Key は探索の送り元の IP)。
const probeHitKeyPrefix = "hit|"

// probeCatchAllPaths は、断りが 1 件も無く、違うパスがこの数以上当たった時に「何にでも成功を返すアプリかもしれない」と書き添える数。重大度は変えない。
const probeCatchAllPaths = 5

type probeHitDay struct {
	count, denied, kinds float64
	statuses, paths      map[string]float64
}

// evaluateHits は、探索のパスへの成功の応答 (probe_paths.hits。ADR 0181)。1 件でも知らせ、平常とは比べない。
//
// 決定: 前の日も評価する (hourlyDates)。hourly のプロファイルに書いた時に、前の日の終わりの時を次の回が見られるように。
func (c ProbePaths) evaluateHits(ctx context.Context, q store.Query, w collect.Window) ([]Observation, []string, error) {
	def := cwlogs.ProbeHitDef(c.Config)
	dates := hourlyDates(w)
	if def == "" || len(dates) == 0 {
		return nil, nil, nil
	}
	type at struct{ date, source string }
	read, lines := map[at]float64{}, map[at]bool{}
	found := map[at]map[string]*probeHitDay{}
	each := func(metric string, f func(k at, key string, v float64)) error {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: metric, From: dates[0], To: dates[len(dates)-1]})
		if err != nil {
			return err
		}
		for _, m := range ms {
			if m.From != record.KindHTTPAccess || !(m.Value > 0) || math.IsInf(m.Value, 1) {
				continue
			}
			key := m.Key
			if metric != cwlogs.MetricLinesTotal {
				rest, ok := strings.CutPrefix(key, def)
				if !ok {
					continue // ほかの設定で数えた値
				}
				key = strings.TrimPrefix(rest, "|")
			}
			f(at{m.Date, m.Source}, key, m.Value)
		}
		return nil
	}
	known := map[string]bool{}
	for _, p := range c.Config.HitPaths() {
		known[p] = true
	}
	hit := func(k at, prefix string) *probeHitDay {
		if found[k] == nil {
			found[k] = map[string]*probeHitDay{}
		}
		if found[k][prefix] == nil {
			found[k][prefix] = &probeHitDay{statuses: map[string]float64{}, paths: map[string]float64{}}
		}
		return found[k][prefix]
	}
	for _, x := range []struct {
		metric string
		f      func(k at, key string, v float64)
	}{
		{cwlogs.MetricLinesTotal, func(k at, _ string, _ float64) { lines[k] = true }},
		{cwlogs.MetricProbeHitRead, func(k at, _ string, v float64) { read[k] = v }},
		{cwlogs.MetricProbeHitStatus, func(k at, key string, v float64) {
			if st, prefix, ok := strings.Cut(key, "|"); ok && known[prefix] {
				h := hit(k, prefix)
				h.count, h.statuses[st] = h.count+v, h.statuses[st]+v
			}
		}},
		{cwlogs.MetricProbeHitPath, func(k at, key string, v float64) {
			if prefix := c.Config.HitPrefix(key); prefix != "" {
				hit(k, prefix).paths[key] = v
			}
		}},
		{cwlogs.MetricProbeHitPaths, func(k at, key string, v float64) {
			if known[key] {
				hit(k, key).kinds = v
			}
		}},
		{cwlogs.MetricProbeHitDenied, func(k at, key string, v float64) {
			if known[key] {
				hit(k, key).denied = v
			}
		}},
	} {
		if err := each(x.metric, x.f); err != nil {
			return nil, nil, err
		}
	}
	var obs []Observation
	for k, byPrefix := range found {
		for prefix, h := range byPrefix {
			if h.count > 0 {
				obs = append(obs, c.hitObservation(k.source, k.date, prefix, h, read[k] != cwlogs.ProbeHitWhole))
			}
		}
	}
	var notes []string
	own := ownDates(w)
	for k := range lines {
		switch {
		case !own[k.date] || read[k] == cwlogs.ProbeHitWhole:
		case read[k] == cwlogs.ProbeHitCut:
			notes = append(notes, fmt.Sprintf("probe_paths: %s の %s は行数の上限で切れたので、件数の少ない当たりが落ちています。探索のパスに成功の応答を返したかは分かりません (出ている当たりは少なくともの数)", k.source, k.date))
		default:
			notes = append(notes, fmt.Sprintf("probe_paths: %s の %s は、今の hits の設定で数えた記録がありません。探索のパスに成功の応答を返したかは分かりません", k.source, k.date))
		}
	}
	sort.Strings(notes)
	return obs, notes, nil
}

func (c ProbePaths) hitObservation(source, date, prefix string, h *probeHitDay, cut bool) Observation {
	names := make([]string, 0, len(h.paths))
	for p := range h.paths {
		names = append(names, p)
	}
	sort.Strings(names)
	names = names[:min(len(names), cwlogs.MaxProbeHitPaths)]
	kinds := max(h.kinds, float64(len(names)))
	sev := Severity(c.Config.Hits.Severity)
	d := map[string]any{"kind": "hit", "source": source, "date": date, "path_prefix": prefix, "count": h.count, "statuses": h.statuses,
		"hit_paths": names, "hit_paths_total": kinds, "denied_count": h.denied}
	least := ""
	if cut {
		least, d["lower_bound"] = "少なくとも ", true
	}
	var sts []string
	for st := range h.statuses {
		sts = append(sts, st)
	}
	sort.Strings(sts)
	s := fmt.Sprintf("機密パスの探索に、アプリが成功の応答を返した: %s へ %s が %s%.0f 件 (%s、%s UTC)", prefix, strings.Join(sts, "・"), least, h.count, source, date)
	if len(names) > 0 {
		s += "。パス: " + listHead(names, 3)
		if kinds > float64(len(names)) {
			s += fmt.Sprintf(" (全部で %.0f 種類)", kinds)
		}
	}
	if h.denied == 0 && kinds >= probeCatchAllPaths {
		d["maybe_catch_all"] = true
		s += "。断った物が 1 件も無いので、どのパスにも成功を返すアプリかもしれない"
	}
	return Observation{Check: c.Name(), Key: probeHitKeyPrefix + source + "|" + prefix + "|" + date, Severity: sev, Summary: s, Data: d,
		// 件数も入れるのは、開いている間に増えた数を data に書き直すため (証拠はパスと日。evidence.go)
		Fingerprint: fingerprint(sev, nil, fmt.Sprintf("%.0f/%.0f/%.0f/%t", h.count, h.denied, kinds, cut), strings.Join(names, ";"))}
}
