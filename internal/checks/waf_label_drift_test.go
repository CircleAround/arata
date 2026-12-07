package checks

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// 守りの設定のずれ (ADR 0106 の 3 節): signal:missing_credential が「ほぼ全部」の日だけ、waf_review の observation (label_config_drift) にする。値はすべて架空。
func TestWAFReviewLabelDrift(t *testing.T) {
	const (
		atpMiss  = "awswaf:managed:aws:atp:signal:missing_credential"
		acfpMiss = "awswaf:managed:aws:acfp:signal:missing_credential"
		acfpPage = "awswaf:managed:aws:acfp:signal:creation_page"
	)
	st := newStore(t)
	snapshot(t, st, record.KindWAFConfig, wafACL("prod-waf"))
	m := metricSeed{st: st, t: t}
	put := func(d, acl, ns, miss string, allow, block, total float64) {
		m.put(d, "waf", cwlogs.MetricWAFLabel, acl+"|"+miss+"|ALLOW", allow)
		if block > 0 {
			m.put(d, "waf", cwlogs.MetricWAFLabel, acl+"|"+miss+"|BLOCK", block)
		}
		m.put(d, "waf", cwlogs.MetricWAFLabelNS, acl+"|"+ns, total)
	}
	// ATP: 20 件中 19 件 (0.95。閾値ちょうど、分母は下限ちょうど) と、30 件中 30 件 (action をまたいで足す)
	put("2026-10-20", "prod-waf", "atp", atpMiss, 19, 0, 20)
	put("2026-10-21", "prod-waf", "atp", atpMiss, 25, 5, 30)
	// ACFP: 半分ほど (合った設定でもパスワードの無い正規の送信に付く) → 鳴らさない
	put("2026-10-21", "prod-waf", "acfp", acfpMiss, 6, 0, 10)
	// 分母が下限未満 → 鳴らさない
	put("2026-10-21", "stg-waf", "atp", atpMiss, 10, 0, 10)

	labels := config.DefaultChecks().WAFManagedLabels
	labels.Sources, labels.Labels = []string{"waf"}, []string{atpMiss, acfpMiss, acfpPage}
	cfg := config.DefaultChecks()
	cfg.WAFReview = wafReviewConfig()
	c := WAFReview{Config: cfg.WAFReview, SignInPaths: cfg.LoginBruteforce.Paths, ProbePaths: cfg.ProbePaths.Paths, Labels: labels}
	props, obs, err := c.Propose(context.Background(), st, weekly())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range props {
		if p.About == AboutLabelConfigDrift {
			got = append(got, fmt.Sprintf("%s|%s|%s|%s|%v|%v", p.Kind, p.Reason, p.WebACL, p.Scope, p.Evidence["namespace"], p.Evidence["days"]))
			if !strings.Contains(p.Summary, "prod-waf の ATP") || !strings.Contains(p.Summary, "missing_credential") || p.Evidence["max_share"] != 1.0 ||
				p.Evidence["missing"] != 49.0 || p.Evidence["total"] != 50.0 {
				t.Fatalf("%+v", p)
			}
		}
	}
	if strings.Join(got, ",") != "observation|informational|prod-waf|REGIONAL|atp|[2026-10-20 2026-10-21]" {
		t.Fatalf("got %v", got)
	}
	// finding にしない (守りの設定の点検の材料で、攻撃の合図ではない)
	for _, o := range obs {
		if strings.Contains(o.Key, "label") {
			t.Fatalf("finding: %+v", o)
		}
	}
	// waf_managed_labels を書いていなければ見ない
	c.Labels = config.DefaultChecks().WAFManagedLabels
	props, _, _ = c.Propose(context.Background(), st, weekly())
	for _, p := range props {
		if p.About == AboutLabelConfigDrift {
			t.Fatalf("書いていない: %+v", p)
		}
	}
}
