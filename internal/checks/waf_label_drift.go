package checks

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/store"
)

// labelDrift は守りの設定のずれ (ADR 0106 の 3 節) を observation (label_config_drift、informational) にする。
//
// 決定:
//   - signal:missing_credential は、ルールグループの設定の利用者名・パスワードの項目の名前が実際のフォームと合わないときに付く。
//     ただし合った設定でも、パスワードの無い正規の送信 (メソッドの上書きでの編集・ソーシャルの登録の続き) に多く付く (実運用のログで確かめた)。
//     半分ほどの割合では設定のずれと区別できないので、「ほぼ全部」(割合が missing_credential_share 以上、分母が missing_credential_min 以上) の日だけにする
//   - 分母は日の値 waf_label_ns (その名前空間のどれかのラベルが付いた要求。ACFP は作成のパスの印を書いていればそれ)。missing_credential は action をまたいで足す
//   - finding にしない (守りの設定の点検の材料で、攻撃の合図ではない)。片付けの操作が要らない置き場所 (proposals) に、WebACL と名前空間ごとに 1 つ
//   - 割合は report の coverage (waf_labels.missing_credential_share) に毎回出る。ここは鳴らす日だけ
func (r *reviewer) labelDrift(ctx context.Context) error {
	l := r.c.Labels
	if len(l.Labels) == 0 {
		return nil
	}
	type dayKey struct{ date, acl, ns string }
	miss, total := map[dayKey]float64{}, map[dayKey]float64{}
	missOf := map[string]string{} // missing_credential のラベル → 名前空間
	for _, ns := range l.Namespaces() {
		if m := l.MissingLabel(ns); m != "" {
			missOf[m] = ns
		}
	}
	if len(missOf) == 0 {
		return nil
	}
	ms, err := r.q.Metrics(ctx, store.MetricFilter{Metric: cwlogs.MetricWAFLabel, From: r.start, To: r.end})
	if err != nil {
		return err
	}
	for _, m := range ms {
		parts := strings.Split(m.Key, "|")
		if len(parts) != 3 || !l.Covers(m.Source) {
			continue
		}
		if ns, ok := missOf[parts[1]]; ok {
			miss[dayKey{m.Date, parts[0], ns}] += m.Value
		}
	}
	ms, err = r.q.Metrics(ctx, store.MetricFilter{Metric: cwlogs.MetricWAFLabelNS, From: r.start, To: r.end})
	if err != nil {
		return err
	}
	for _, m := range ms {
		acl, ns, ok := strings.Cut(m.Key, "|")
		if !ok || !l.Covers(m.Source) {
			continue
		}
		total[dayKey{m.Date, acl, ns}] += m.Value
	}
	type agg struct {
		days           []string
		missing, total float64
		maxShare       float64
	}
	drift := map[[2]string]*agg{}
	for k, t := range total {
		if t < l.MissingCredentialMin || t <= 0 {
			continue
		}
		share := miss[k] / t
		if share < l.MissingCredentialShare {
			continue
		}
		a := drift[[2]string{k.acl, k.ns}]
		if a == nil {
			a = &agg{}
			drift[[2]string{k.acl, k.ns}] = a
		}
		a.days = append(a.days, k.date)
		a.missing += miss[k]
		a.total += t
		a.maxShare = math.Max(a.maxShare, share)
	}
	keys := make([][2]string, 0, len(drift))
	for k := range drift {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i][0] != keys[j][0] {
			return keys[i][0] < keys[j][0]
		}
		return keys[i][1] < keys[j][1]
	})
	for _, k := range keys {
		a := drift[k]
		sort.Strings(a.days)
		name := strings.ToUpper(k[1])
		p := r.observation(AboutLabelConfigDrift, ReasonInformational, k[0])
		p.Summary = fmt.Sprintf("%s の %s: %d 日 (%s) に、要求の %.0f%% 以上に missing_credential が付いた (最大 %.0f%%、%.0f/%.0f)。"+
			"ルールグループの設定の利用者名・パスワードの項目の名前が、フォームと合っていない疑い (資格の検査が効いていない)",
			k[0], name, len(a.days), strings.Join(a.days, ", "), l.MissingCredentialShare*100, a.maxShare*100, a.missing, a.total)
		p.Evidence = map[string]any{"namespace": k[1], "days": a.days, "max_share": math.Round(a.maxShare*1000) / 1000, "missing": a.missing, "total": a.total,
			"missing_credential_share": l.MissingCredentialShare, "missing_credential_min": l.MissingCredentialMin}
		r.props = append(r.props, p)
	}
	return nil
}
