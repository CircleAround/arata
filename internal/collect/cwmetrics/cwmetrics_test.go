package cwmetrics

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	cw "github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"
	"github.com/aws/smithy-go"
)

// fake は GetMetricData の偽物。ロググループ → 日の頭 → 値。呼ばれた入力を残す。
type fake struct {
	points map[string]map[time.Time]float64
	calls  []*cw.GetMetricDataInput
	err    error
	page   int // 0 でなければ、この数の結果ごとに NextToken で分ける
}

func (f *fake) GetMetricData(_ context.Context, in *cw.GetMetricDataInput, _ ...func(*cw.Options)) (*cw.GetMetricDataOutput, error) {
	f.calls = append(f.calls, in)
	if f.err != nil {
		return nil, f.err
	}
	out := &cw.GetMetricDataOutput{}
	start := 0
	if in.NextToken != nil {
		fmt.Sscanf(*in.NextToken, "%d", &start)
	}
	n := 0
	for i, q := range in.MetricDataQueries {
		if i < start {
			continue
		}
		if f.page > 0 && n == f.page {
			out.NextToken = aws.String(fmt.Sprint(i))
			break
		}
		n++
		g := *q.MetricStat.Metric.Dimensions[0].Value
		r := types.MetricDataResult{Id: q.Id, StatusCode: types.StatusCodeComplete}
		for t, v := range f.points[g] {
			if !t.Before(*in.StartTime) && t.Before(*in.EndTime) {
				r.Timestamps = append(r.Timestamps, t)
				r.Values = append(r.Values, v)
			}
		}
		out.MetricDataResults = append(out.MetricDataResults, r)
	}
	return out, nil
}

func dayOf(d int) time.Time { return time.Date(2026, 12, d, 0, 0, 0, 0, time.UTC) }

// 日の頭で区切った [from, to) の日ごとの和を、ロググループごとに返す。点の無い日は返さない (0 と読むかは呼ぶ側が決める)。
// 問い合わせは AWS/Logs の IncomingLogEvents、LogGroupName の次元、1 日の Sum。値はすべて架空。
func TestDaily(t *testing.T) {
	f := &fake{points: map[string]map[time.Time]float64{
		"prod-app":  {dayOf(1): 1200, dayOf(2): 900, dayOf(3): 50},
		"prod-jobs": {dayOf(2): 10},
	}}
	got, err := Daily(context.Background(), f, []string{"prod-app", "prod-jobs", "prod-none"}, dayOf(1), dayOf(3))
	if err != nil {
		t.Fatal(err)
	}
	if got["prod-app"]["2026-12-01"] != 1200 || got["prod-app"]["2026-12-02"] != 900 || len(got["prod-app"]) != 2 {
		t.Fatalf("prod-app: %v", got["prod-app"])
	}
	if len(got["prod-jobs"]) != 1 || len(got["prod-none"]) != 0 {
		t.Fatalf("%v", got)
	}
	q := f.calls[0].MetricDataQueries[0]
	if *q.MetricStat.Metric.Namespace != "AWS/Logs" || *q.MetricStat.Metric.MetricName != "IncomingLogEvents" || *q.MetricStat.Period != 86400 ||
		*q.MetricStat.Stat != "Sum" || *q.MetricStat.Metric.Dimensions[0].Name != "LogGroupName" {
		t.Fatalf("query: %+v", q.MetricStat)
	}
}

// 次のページ (NextToken) を最後まで読む。多いロググループは 500 ずつに分けて問い合わせる (GetMetricData の上限)。
func TestDailyPagesAndBatches(t *testing.T) {
	f := &fake{points: map[string]map[time.Time]float64{}, page: 2}
	var groups []string
	for i := range 501 {
		g := fmt.Sprintf("g-%d", i)
		groups = append(groups, g)
		f.points[g] = map[time.Time]float64{dayOf(1): float64(i + 1)}
	}
	got, err := Daily(context.Background(), f, groups, dayOf(1), dayOf(2))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 501 || got["g-500"]["2026-12-01"] != 501 || got["g-0"]["2026-12-01"] != 1 {
		t.Fatalf("got %d groups", len(got))
	}
	for _, c := range f.calls {
		if len(c.MetricDataQueries) > 500 {
			t.Fatalf("batch of %d", len(c.MetricDataQueries))
		}
	}
}

// 権限が無いときは IsAccessDenied で見分けられるエラーを返す (呼ぶ側が止めずに「分からない」にする)。日の頭でない範囲は断る。
func TestDailyErrors(t *testing.T) {
	f := &fake{err: fmt.Errorf("operation error CloudWatch: GetMetricData: %w", &smithy.GenericAPIError{Code: "AccessDenied", Message: "not authorized"})}
	if _, err := Daily(context.Background(), f, []string{"a"}, dayOf(1), dayOf(2)); err == nil || !IsAccessDenied(err) {
		t.Fatalf("%v", err)
	}
	if IsAccessDenied(errors.New("throttled")) {
		t.Fatal("not denied")
	}
	if _, err := Daily(context.Background(), &fake{}, []string{"a"}, dayOf(1).Add(time.Hour), dayOf(2)); err == nil {
		t.Fatal("from must be a day start")
	}
	// 負の値・NaN は捨てる (AWS の値でも、量の判定に通さない)
	f2 := &fake{points: map[string]map[time.Time]float64{"a": {dayOf(1): -1}}}
	if got, err := Daily(context.Background(), f2, []string{"a"}, dayOf(1), dayOf(2)); err != nil || len(got["a"]) != 0 {
		t.Fatalf("%v %v", got, err)
	}
}
