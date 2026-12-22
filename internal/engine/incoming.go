package engine

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"

	"github.com/CircleAround/arata/internal/collect/cwmetrics"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/report"
)

// IncomingDelay は、日の IncomingLogEvents を読み終えたとみなすまでの、日の終わりからの待ち (ADR 0136)。
// 決定: CloudWatch の指標は数分遅れて届く。余裕を見て 3 時間。それより前の run は、その日を読まない (途中の日を小さく読まない)。
const IncomingDelay = 3 * time.Hour

// incomingDays は、読み終えた日の [from, to) (UTC の日の頭)。平常帯と同じ曜日の週の分と、評価する日を含む。
func incomingDays(v config.SourceVolumeDrop, now time.Time) (time.Time, time.Time) {
	to := now.UTC().Add(-IncomingDelay).Truncate(24 * time.Hour)
	back := max(v.BaselineDays, 7*v.WeekdayWeeks) + 1
	return to.AddDate(0, 0, -back), to
}

// collectIncoming は、日の行の数が残らないソース (VolumeUnjudgedSources) について、ロググループの IncomingLogEvents を日の値
// (incoming_events) に書く (ADR 0136)。読めなかったソースは、理由を付けて返す (run は止めない。そのソースは「分からない」)。
//
// 決定: 点の無い日は、ロググループがその日の頭より前に作られたと確かめた日だけ 0 を書く (確かめられない日は書かない。
// 読めなかったことを「止まった」と誤らない)。値は (date, source, incoming_events) で置き換える。
func (e *Engine) collectIncoming(ctx context.Context, profileName string) []report.SourceUnjudged {
	targets := VolumeUnjudgedSources(e.cfg, e.deps.Registry)
	if len(targets) == 0 {
		return nil
	}
	v := e.cfg.ChecksFor(profileName).SourceVolumeDrop
	from, to := incomingDays(v, e.deps.Now())
	byID := map[string]config.Source{}
	for _, s := range e.cfg.Sources {
		byID[s.ID] = s
	}
	var out []report.SourceUnjudged
	fail := func(u UnjudgedSource, reason string) {
		out = append(out, report.SourceUnjudged{Check: "source_volume_drop", Source: u.Source, Reason: u.Reason + "; " + reason})
	}
	for _, u := range targets {
		src := byID[u.Source]
		region := src.Regions[0]
		if e.deps.CloudWatch == nil {
			fail(u, "no CloudWatch client")
			continue
		}
		api, err := e.deps.CloudWatch(ctx, e.cfg, src, region)
		if err != nil {
			fail(u, "IncomingLogEvents: "+err.Error())
			continue
		}
		got, err := cwmetrics.Daily(ctx, api, []string{src.LogGroup}, from, to)
		if err != nil {
			if cwmetrics.IsAccessDenied(err) {
				fail(u, fmt.Sprintf("IncomingLogEvents: the role lacks %s (add it to the read-only role)", cwmetrics.ActionGetMetricData))
			} else {
				fail(u, "IncomingLogEvents: "+err.Error())
			}
			continue
		}
		created, err := e.logGroupCreated(ctx, src, region)
		if err != nil {
			e.log.Info("cannot confirm the log group; days without IncomingLogEvents are left unknown", "source", src.ID, "log_group", src.LogGroup, "error", err.Error())
		}
		days := got[src.LogGroup]
		for d := from; d.Before(to); d = d.AddDate(0, 0, 1) {
			date := d.Format(record.DateLayout)
			val, ok := days[date]
			if !ok {
				if created.IsZero() || created.After(d) {
					continue
				}
				val = 0
			}
			if err := e.st.UpsertMetric(ctx, record.Metric{Date: date, Source: src.ID, Metric: cwmetrics.MetricIncomingEvents, Value: val}); err != nil {
				fail(u, "store: "+err.Error())
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Source < out[j].Source })
	return out
}

// logGroupCreated は、ソースのロググループの作成時刻 (見つからなければゼロとエラー)。
func (e *Engine) logGroupCreated(ctx context.Context, src config.Source, region string) (time.Time, error) {
	if e.deps.CloudWatchLogs == nil {
		return time.Time{}, errors.New("no CloudWatch Logs client")
	}
	api, err := e.deps.CloudWatchLogs(ctx, e.cfg, src, region)
	if err != nil {
		return time.Time{}, err
	}
	// 名前の前方一致で引くと、完全一致の名前は最も短いので名前順の先頭のページに入る (cwlogs.loadGroup と同じ)
	res, err := api.DescribeLogGroups(ctx, &cwl.DescribeLogGroupsInput{LogGroupNamePrefix: aws.String(src.LogGroup)})
	if err != nil {
		return time.Time{}, err
	}
	for _, g := range res.LogGroups {
		if aws.ToString(g.LogGroupName) == src.LogGroup {
			if ms := aws.ToInt64(g.CreationTime); ms > 0 {
				return time.UnixMilli(ms).UTC(), nil
			}
		}
	}
	return time.Time{}, fmt.Errorf("log group %s not found", src.LogGroup)
}
