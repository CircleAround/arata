// Package cwmetrics は CloudWatch の指標 (AWS/Logs の IncomingLogEvents) を読む (ADR 0136)。
// 読むのは数だけで、ログの中身は読まない。権限は cloudwatch:GetMetricData (ロググループごとに絞れない。Resource は *)。
package cwmetrics

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	cw "github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"
	"github.com/aws/smithy-go"

	"github.com/CircleAround/arata/internal/record"
)

// API は使う CloudWatch の操作。
type API interface {
	GetMetricData(ctx context.Context, params *cw.GetMetricDataInput, optFns ...func(*cw.Options)) (*cw.GetMetricDataOutput, error)
}

// ActionGetMetricData は読むのに要る IAM action (doctor が列挙し、権限が無いときに知らせる)。
const ActionGetMetricData = "cloudwatch:GetMetricData"

// MetricIncomingEvents はソースの日の値の名前 (key なし。その日にロググループに届いた行の数。ADR 0136)。
// 値の無い日は、ロググループがその日の頭より前からあると確かめた日だけ 0 を書く (呼ぶ側)。
const MetricIncomingEvents = "incoming_events"

// maxQueries は GetMetricData の 1 回の問い合わせの数の上限。
const maxQueries = 500

const day = 24 * time.Hour

// Daily は [from, to) (どちらも UTC の日の頭) の、ロググループごと・日ごとの IncomingLogEvents の和を返す (日は YYYY-MM-DD)。
// 点の無い日は入れない (0 か分からないかは、ロググループの有無で呼ぶ側が決める)。負の値と NaN は捨てる。
func Daily(ctx context.Context, api API, groups []string, from, to time.Time) (map[string]map[string]float64, error) {
	from, to = from.UTC(), to.UTC()
	if !from.Equal(from.Truncate(day)) || !to.Equal(to.Truncate(day)) || !from.Before(to) {
		return nil, fmt.Errorf("cwmetrics: range must be whole UTC days (from %s, to %s)", from.Format(time.RFC3339), to.Format(time.RFC3339))
	}
	out := map[string]map[string]float64{}
	for start := 0; start < len(groups); start += maxQueries {
		batch := groups[start:min(start+maxQueries, len(groups))]
		ids := map[string]string{}
		in := &cw.GetMetricDataInput{StartTime: aws.Time(from), EndTime: aws.Time(to), ScanBy: types.ScanByTimestampAscending}
		for i, g := range batch {
			id := fmt.Sprintf("q%d", i)
			ids[id] = g
			in.MetricDataQueries = append(in.MetricDataQueries, types.MetricDataQuery{Id: aws.String(id), ReturnData: aws.Bool(true),
				MetricStat: &types.MetricStat{Period: aws.Int32(int32(day / time.Second)), Stat: aws.String("Sum"),
					Metric: &types.Metric{Namespace: aws.String("AWS/Logs"), MetricName: aws.String("IncomingLogEvents"),
						Dimensions: []types.Dimension{{Name: aws.String("LogGroupName"), Value: aws.String(g)}}}}})
		}
		for {
			res, err := api.GetMetricData(ctx, in)
			if err != nil {
				return nil, err
			}
			for _, r := range res.MetricDataResults {
				g, ok := ids[aws.ToString(r.Id)]
				if !ok {
					continue
				}
				for i, ts := range r.Timestamps {
					if i >= len(r.Values) {
						break
					}
					v := r.Values[i]
					if v < 0 || math.IsNaN(v) || math.IsInf(v, 0) || ts.Before(from) || !ts.Before(to) {
						continue
					}
					if out[g] == nil {
						out[g] = map[string]float64{}
					}
					out[g][ts.UTC().Format(record.DateLayout)] += v
				}
			}
			if res.NextToken == nil || *res.NextToken == "" {
				break
			}
			in.NextToken = res.NextToken
		}
	}
	return out, nil
}

// IsAccessDenied は、権限が無いことによる失敗か。
func IsAccessDenied(err error) bool {
	var ae smithy.APIError
	if !errors.As(err, &ae) {
		return false
	}
	switch ae.ErrorCode() {
	case "AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AuthorizationError":
		return true
	}
	return false
}
