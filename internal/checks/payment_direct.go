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
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// payment_probe の direct: ログインの無い要求が来てはいけない口に来た、番号の無い書き込み (ADR 0165 の 6 節)。
//
// 決定 (ADR 0165 の 6 節):
//   - 1 件から知らせる。走査の送り元の数だけ指摘を並べないよう、口ごと・日ごとに最大 5 件にまとめる
//   - 通った要求 (2xx・3xx) のある送り元は、早く通った順に directSolo まで 1 件ずつ、その先は 1 件 (others) にまとめる。重大度は設定の severity
//   - 断られただけの送り元は、初めから 1 件 (refused) にまとめる。口が断れているので medium まで。後で通れば、通った側に新しい指摘として出る
//   - 順は要求の時刻で決めるので、回し方で分け方は変わらない (後の回で増えるのは、後に通った送り元だけ)
//   - allowlist の source_ips は数えない。shared_sources は外さず、印だけを付ける
const (
	paymentDirectKeyPrefix = config.PaymentDirectForm

	directSolo = 3 // 1 件ずつ知らせる、通った送り元の数
	directTop  = 5 // まとめの 1 件に載せる送り元の数

	directOthers  = "others"
	directRefused = "refused"
)

// directHit は、ある日・ある口の、送り元 1 つの要求。
type directHit struct {
	ip               string
	ok, s4, s5       float64
	first, last, pas float64 // UNIX ミリ秒。pas は通った要求の在る行の最初
	shared           bool
	rest             *directHit // 例外 (except) を除いた残り。nil なら何も除いていない
}

// add は部品 1 つの値を足す。
func (h *directHit) add(v map[string]float64) {
	if h.sum() == 0 {
		h.first, h.last = v["first"], v["last"]
	}
	h.ok, h.s4, h.s5 = h.ok+v["ok"], h.s4+v["s4"], h.s5+v["s5"]
	h.first, h.last = math.Min(h.first, v["first"]), math.Max(h.last, v["last"])
	if v["ok"] >= 1 && (h.pas == 0 || v["pass"] < h.pas) {
		h.pas = v["pass"]
	}
}

// directRest は、例外を除いた残り。席 (1 件ずつか、まとめか) は除く前に決まっているので、空いても詰めない。
func directRest(hits []directHit) []directHit {
	var out []directHit
	for _, h := range hits {
		if h.rest != nil {
			h = *h.rest
		}
		if h.sum() > 0 {
			out = append(out, h)
		}
	}
	return out
}

func (h directHit) sum() float64 { return h.ok + h.s4 + h.s5 }

// evaluateDirect は dates の日の観測と注記を返す。
func (c PaymentProbe) evaluateDirect(ctx context.Context, q store.Query, dates []string, own map[string]bool, al *allowlist.List) ([]Observation, []string, error) {
	if len(c.Config.DirectRows) == 0 {
		return nil, nil, nil
	}
	eval := map[string]bool{}
	for _, d := range dates {
		eval[d] = true
	}
	get := func(metric string, fn func(m record.Metric, day time.Time)) error {
		ms, err := q.Metrics(ctx, store.MetricFilter{Metric: metric, From: dates[0], To: dates[len(dates)-1], Sources: c.Config.Sources})
		if err != nil {
			return err
		}
		for _, m := range ms {
			if day, err := time.Parse(record.DateLayout, m.Date); err == nil && eval[m.Date] && c.Config.Covers(m.Source) && m.Value >= 0 && !math.IsInf(m.Value, 1) {
				fn(m, day)
			}
		}
		return nil
	}
	parts := map[string][]paymentPart{}
	if err := get(cwlogs.MetricPaymentDirectRead, func(m record.Metric, day time.Time) {
		if p, ok := paymentPartOf(day, m.Key); ok {
			p.cut = m.Value > 0
			parts[m.Source] = append(parts[m.Source], p)
		}
	}); err != nil {
		return nil, nil, err
	}
	known := map[string]map[paymentPart]bool{}
	for src, l := range parts {
		parts[src], known[src] = disjointParts(l)
	}
	type slot struct {
		src, name, ip string
		part          paymentPart
	}
	cells := map[slot]map[string]float64{}
	if err := get(cwlogs.MetricPaymentDirect, func(m record.Metric, day time.Time) {
		f := strings.Split(m.Key, "|")
		if len(f) != 5 || c.Config.DirectSeverity(f[0]) == "" || !cwlogs.ValidWriteIPSubject(f[1]) || writeIPAllowed(al, f[1]) {
			return
		}
		p, ok := paymentPartOf(day, f[2]+"|"+f[3])
		if !ok || !known[m.Source][p] {
			return
		}
		k := slot{m.Source, f[0], f[1], p}
		if cells[k] == nil {
			cells[k] = map[string]float64{}
		}
		cells[k][f[4]] = m.Value
	}); err != nil {
		return nil, nil, err
	}
	type group struct{ src, name, day string }
	groups := map[group]map[string]*directHit{}
	for k, v := range cells {
		lo, hi := float64(k.part.from), float64(k.part.to)
		in := func(x float64) bool { return x >= lo && x < hi }
		if !(v["ok"]+v["s4"]+v["s5"] >= 1) || !in(v["first"]) || !in(v["last"]) || v["first"] > v["last"] || v["ok"] >= 1 && !in(v["pass"]) {
			continue // ストアの値は信用しない
		}
		g := group{k.src, k.name, time.UnixMilli(k.part.from).UTC().Format(record.DateLayout)}
		if groups[g] == nil {
			groups[g] = map[string]*directHit{}
		}
		h := groups[g][k.ip]
		if h == nil {
			_, shared := writeIPShared(al, k.ip, g.day)
			h = &directHit{ip: k.ip, shared: shared}
			if c.except.has("ip:" + k.ip) {
				h.rest = &directHit{ip: k.ip, shared: shared}
			}
			groups[g][k.ip] = h
		}
		h.add(v)
		if h.rest != nil && !c.except.drop("ip:"+k.ip, c.except.name(k.name), int64(v["first"]), int64(v["last"]), v["ok"]+v["s4"]+v["s5"]) {
			h.rest.add(v)
		}
	}
	var obs []Observation
	for g, hits := range groups {
		var passed, refused []directHit
		for _, h := range hits {
			if h.ok >= 1 {
				passed = append(passed, *h)
			} else {
				refused = append(refused, *h)
			}
		}
		sort.Slice(passed, func(i, j int) bool {
			if passed[i].pas != passed[j].pas {
				return passed[i].pas < passed[j].pas
			}
			return passed[i].ip < passed[j].ip
		})
		severity := Severity(c.Config.DirectSeverity(g.name))
		see := func(bundle string, severity Severity, hits []directHit) {
			if hits = directRest(hits); len(hits) == 0 {
				return
			}
			if !slices.ContainsFunc(hits, func(h directHit) bool { return h.ok >= 1 }) {
				severity = Medium // 通った分は全部、例外で除いた
			}
			obs = append(obs, observeDirect(g.src, g.name, g.day, bundle, severity, hits))
		}
		for i, h := range passed {
			if i == directSolo {
				see(directOthers, severity, passed[directSolo:])
				break
			}
			see("", severity, []directHit{h})
		}
		see(directRefused, Medium, refused)
	}
	skipped := map[string]map[string]float64{} // ソース|日 → 理由
	if err := get(cwlogs.MetricPaymentDirectSkipped, func(m record.Metric, _ time.Time) {
		k := m.Source + "|" + m.Date
		if skipped[k] == nil {
			skipped[k] = map[string]float64{}
		}
		skipped[k][m.Key] = m.Value
	}); err != nil {
		return nil, nil, err
	}
	var notes []string
	for _, src := range c.Config.Sources {
		note := func(format string, a ...any) {
			notes = append(notes, paymentProbeName+": "+src+": direct: "+fmt.Sprintf(format, a...))
		}
		if len(parts[src]) == 0 {
			note("番号の無い書き込みを読んだ部品が無い (判定していない。0 件を「無かった」と読まない)")
			continue
		}
		for _, day := range dates {
			if !own[day] {
				continue
			}
			holes, cuts := partGaps(parts[src], day)
			if len(holes) > 0 {
				note("%s の %s を読んでいない", day, strings.Join(holes, "・"))
			}
			if len(cuts) > 0 {
				note("%s の %s からの部品は行の上限で切れた (出なかった送り元を「無かった」と読まない)", day, strings.Join(cuts, "・"))
			}
			s := skipped[src+"|"+day]
			if n := s[cwlogs.PaymentSkippedUnknown]; n >= 1 {
				note("%s の %.0f 件は、ステータスが分からないので知らせていない (終わりの行が読む範囲に無いか、断りの転送)", day, n)
			}
			if n := s[cwlogs.PaymentSkippedBoundary]; n >= 1 {
				note("%s の %.0f 件は、部品の境をまたいだ番号ありの要求とみて引いた", day, n)
			}
			if n := s[cwlogs.PaymentSkippedDropped]; n >= 1 {
				note("%s は送り元が多く、件数の少ない %.0f 組を残していない (まとめの送り元の数は下限)", day, n)
			}
		}
	}
	return obs, notes, nil
}

// observeDirect は 1 つの指摘。bundle が空なら hits は送り元 1 つ。
func observeDirect(src, name, day, bundle string, severity Severity, hits []directHit) Observation {
	all := directHit{first: hits[0].first, last: hits[0].last}
	shared := 0
	for _, h := range hits {
		all.ok, all.s4, all.s5 = all.ok+h.ok, all.s4+h.s4, all.s5+h.s5
		all.first, all.last = math.Min(all.first, h.first), math.Max(all.last, h.last)
		if h.shared {
			shared++
		}
	}
	rfc := func(ms float64) string { return time.UnixMilli(int64(ms)).UTC().Format(time.RFC3339) }
	data := map[string]any{"source": src, "subject": WriteSubjectIP, "date": day, "form": config.PaymentDirectForm, "endpoint": name, "requests": all.sum(), "passed": all.ok,
		"status_4xx": all.s4, "status_5xx": all.s5, "first_time": rfc(all.first), "last_time": rfc(all.last)}
	counts := fmt.Sprintf("%.0f 件 (通った %.0f、4xx %.0f、5xx %.0f。%s から %s UTC)", all.sum(), all.ok, all.s4, all.s5, rfc(all.first), rfc(all.last))
	var who, summary string
	if bundle == "" {
		ip := hits[0].ip
		who, data["ip"], data["shared"] = writeSubjectKey(WriteSubjectIP, ip), ip, hits[0].shared
		tail := "通った"
		if all.ok < 1 {
			tail = "断られた (通った分は、例外 (except) で除いた)"
		}
		summary = fmt.Sprintf("%s の %s に、利用者の番号の無い書き込みが %s から来て%s: %s", src, name, ip, tail, counts)
	} else {
		who = bundle
		sort.Slice(hits, func(i, j int) bool {
			if hits[i].sum() != hits[j].sum() {
				return hits[i].sum() > hits[j].sum()
			}
			return hits[i].ip < hits[j].ip
		})
		top := []map[string]any{}
		for _, h := range hits[:min(len(hits), directTop)] {
			top = append(top, map[string]any{"ip": h.ip, "requests": h.sum(), "passed": h.ok, "shared": h.shared})
		}
		data["bundle"], data["ips"], data["top_ips"], data["shared_sources"] = bundle, len(hits), top, shared
		tail := "から来て、どれも断られた"
		if bundle == directOthers {
			tail = fmt.Sprintf("からも来て通った (先に通った %d つは別の指摘)", directSolo)
			if all.ok < 1 {
				tail = fmt.Sprintf("からも来て断られた (通った分は、例外 (except) で除いた。先に通った %d つは別)", directSolo)
			}
		}
		summary = fmt.Sprintf("%s の %s に、利用者の番号の無い書き込みが %d の送り元%s: %s", src, name, len(hits), tail, counts)
	}
	return Observation{Check: paymentProbeName, Key: strings.Join([]string{config.PaymentDirectForm, src, who, day, name}, "|"), Severity: severity, Summary: summary,
		Fingerprint: fingerprint(severity, nil, ""), Data: data, grow: replaceSameDay("date")}
}
