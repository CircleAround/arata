package checks

import (
	"context"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// InputCounter は、判定に使う材料 (行) の数を UTC の日ごとに数えられるチェックが満たす (ADR 0118 の 2 節)。
// 指摘が 0 なのは普通。区別したいのは「材料が 0 (何も見ていない)」で、指摘の数からは分からない。engine は数を report.json の
// coverage.inputs に出し、材料が続けて 0 なら CHECK_NO_INPUT を警告する。
// 数えないチェック (0 が平常そのもの。CloudTrail の注目イベントなど) は満たさない。
type InputCounter interface {
	// InputMetric は材料の日次集計の名前 (report.json の coverage.inputs[].metric)。
	InputMetric() string
	// Inputs は [from, to] (UTC の日 YYYY-MM-DD) のうち、材料のソースを収集した日ごとの材料の数。収集した日で材料が無ければ 0、収集していない日は入れない。
	Inputs(ctx context.Context, q store.Query, from, to string) (map[string]float64, error)
}

// httpMetricInputs は、http_access のソースを収集した日 (lines_total のある日) ごとの metric の和 (キーを問わない)。
// 決定 (ADR 0118 の 2 節): 日次集計は IP ごとの値で、下限で間引かないので、和は材料の行数。
func httpMetricInputs(ctx context.Context, q store.Query, metric, from, to string) (map[string]float64, error) {
	has, err := httpCollectedSet(ctx, q, from, to)
	if err != nil {
		return nil, err
	}
	out := make(map[string]float64, len(has))
	for d := range has {
		out[d] = 0
	}
	if len(has) == 0 {
		return out, nil
	}
	ms, err := q.Metrics(ctx, store.MetricFilter{Metric: metric, From: from, To: to})
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		if _, ok := out[m.Date]; ok && m.From == record.KindHTTPAccess {
			out[m.Date] += m.Value
		}
	}
	return out, nil
}

// 材料: sign-in の失敗 (login_bruteforce の paths・failure_statuses に当たった行)。
func (LoginBruteforce) InputMetric() string { return cwlogs.MetricSignInFailures }
func (c LoginBruteforce) Inputs(ctx context.Context, q store.Query, from, to string) (map[string]float64, error) {
	return httpMetricInputs(ctx, q, c.InputMetric(), from, to)
}

// 材料: 機密パスへの 403/404 (probe_paths の paths・statuses に当たった行)。
func (ProbePaths) InputMetric() string { return cwlogs.MetricProbeHits }
func (c ProbePaths) Inputs(ctx context.Context, q store.Query, from, to string) (map[string]float64, error) {
	return httpMetricInputs(ctx, q, c.InputMetric(), from, to)
}

// 材料: 回数の制限 (rate_limited_ip の statuses。既定 429) の行。
func (RateLimitedIP) InputMetric() string { return cwlogs.MetricRateLimited }
func (c RateLimitedIP) Inputs(ctx context.Context, q store.Query, from, to string) (map[string]float64, error) {
	return httpMetricInputs(ctx, q, c.InputMetric(), from, to)
}

// 材料: endpoints の画面への行 (時間幅ごとの件数の和)。
func (EndpointAbuse) InputMetric() string { return cwlogs.MetricEndpointCount }
func (c EndpointAbuse) Inputs(ctx context.Context, q store.Query, from, to string) (map[string]float64, error) {
	return httpMetricInputs(ctx, q, c.InputMetric(), from, to)
}
