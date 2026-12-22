package engine

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"

	"github.com/CircleAround/arata/internal/checks"
	"github.com/CircleAround/arata/internal/collect/cwmetrics"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

const (
	// maxSuccessors は、止まったソースの finding に添える引っ越しの見込みの数の上限 (ADR 0138)。
	maxSuccessors = 5
	// maxSuccessorPages は、候補を探す DescribeLogGroups のページの上限 (似た名前が多いアカウントで run を遅らせない)。
	maxSuccessorPages = 5
	// successorSeparators はロググループの名前の区間の区切り。
	successorSeparators = "/-_."
)

// successorPrefix は、ロググループの名前から最後の区間を除いた接頭辞 (区切りを含む) と、最後の区間。
// 接頭辞に区切りでない文字が無ければ ok は false (すべてのロググループが候補になるので探さない)。
func successorPrefix(group string) (prefix, last string, ok bool) {
	i := strings.LastIndexAny(group, successorSeparators)
	if i < 0 || i == len(group)-1 {
		return "", "", false
	}
	prefix, last = group[:i+1], group[i+1:]
	return prefix, last, strings.Trim(prefix, successorSeparators) != ""
}

// similarSuccessor は、name が group の引っ越し先に見えるか: 接頭辞で始まり、残りが 1 つの区間 (兄弟) か、元の最後の区間で始まる。
func similarSuccessor(group, name string) bool {
	prefix, last, ok := successorPrefix(group)
	if !ok || name == group || !strings.HasPrefix(name, prefix) {
		return false
	}
	rest := name[len(prefix):]
	return rest != "" && (!strings.ContainsAny(rest, successorSeparators) || strings.HasPrefix(rest, last))
}

// addSuccessors は、source_volume_drop の止まった (high) 観測に、引っ越しの見込み (successor_candidates) を添える (ADR 0138)。
// 候補は、名前が似ていて (similarSuccessor)、平常帯の始まりより後に作られたロググループ。読めれば、その日に届いた行の数も添える。
// 判定は規則だけで、重大度・Key・Fingerprint は変えない。引けなければ観測をそのまま返す (run は止めない)。
func (e *Engine) addSuccessors(ctx context.Context, profileName string, obs []checks.Observation) []checks.Observation {
	v := e.cfg.ChecksFor(profileName).SourceVolumeDrop
	byID := map[string]config.Source{}
	for _, s := range e.cfg.Sources {
		byID[s.ID] = s
	}
	for i, o := range obs {
		if o.Severity != checks.High || o.Key == "" || strings.HasPrefix(o.Key, checks.RiseKeyPrefix) {
			continue
		}
		src, ok := byID[o.Key]
		date, _ := o.Data["date"].(string)
		day, err := time.Parse(record.DateLayout, date)
		if !ok || src.LogGroup == "" || err != nil {
			continue
		}
		if e.successorHook != nil {
			e.successorHook()
		}
		cands, err := e.findSuccessors(ctx, src, day.AddDate(0, 0, -v.BaselineDays), day)
		if err != nil {
			e.log.Info("cannot look for the log group that may have replaced a stopped source", "source", src.ID, "log_group", src.LogGroup, "error", err.Error())
			continue
		}
		if len(cands) == 0 {
			continue
		}
		data := make(map[string]any, len(o.Data)+1)
		for k, val := range o.Data {
			data[k] = val
		}
		list := make([]any, len(cands))
		var names []string
		for j, c := range cands {
			m := map[string]any{"log_group": c.name, "created": c.created.Format(record.DateLayout)}
			s := fmt.Sprintf("%s (%s 作成", c.name, c.created.Format(record.DateLayout))
			if c.known {
				m["incoming_events"] = c.incoming
				s += fmt.Sprintf("、その日に届いた行 %s", groupInt(int64(c.incoming)))
			}
			list[j] = m
			if j < 3 {
				names = append(names, s+")")
			}
		}
		data["successor_candidates"] = list
		obs[i].Data = data
		obs[i].Summary = o.Summary + "。引っ越しの見込み: 似た名前の新しいロググループ " + strings.Join(names, "、")
	}
	return obs
}

type successor struct {
	name     string
	created  time.Time
	incoming float64
	known    bool
}

// findSuccessors は src のロググループの引っ越し先の候補 (作成が since 以後、day の終わりより前)。届いた行の数を読めれば先に並べる。
func (e *Engine) findSuccessors(ctx context.Context, src config.Source, since, day time.Time) ([]successor, error) {
	prefix, _, ok := successorPrefix(src.LogGroup)
	if !ok {
		return nil, nil
	}
	if e.deps.CloudWatchLogs == nil {
		return nil, fmt.Errorf("no CloudWatch Logs client")
	}
	region := src.Regions[0]
	api, err := e.deps.CloudWatchLogs(ctx, e.cfg, src, region)
	if err != nil {
		return nil, err
	}
	end := day.AddDate(0, 0, 1)
	var out []successor
	var token *string
	for page := 0; page < maxSuccessorPages; page++ {
		res, err := api.DescribeLogGroups(ctx, &cwl.DescribeLogGroupsInput{LogGroupNamePrefix: aws.String(prefix), NextToken: token})
		if err != nil {
			return nil, err
		}
		for _, g := range res.LogGroups {
			name := aws.ToString(g.LogGroupName)
			created := time.UnixMilli(aws.ToInt64(g.CreationTime)).UTC()
			if similarSuccessor(src.LogGroup, name) && !created.Before(since) && created.Before(end) {
				out = append(out, successor{name: name, created: created})
			}
		}
		if token = res.NextToken; token == nil {
			break
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	// 届いた行の数 (ADR 0136 の IncomingLogEvents)。読めなければ数を添えない (候補は残す)
	if e.deps.CloudWatch != nil {
		if cw, err := e.deps.CloudWatch(ctx, e.cfg, src, region); err == nil {
			names := make([]string, len(out))
			for i, c := range out {
				names[i] = c.name
			}
			if got, err := cwmetrics.Daily(ctx, cw, names, day, end); err == nil {
				date := day.Format(record.DateLayout)
				for i, c := range out {
					if val, ok := got[c.name][date]; ok {
						out[i].incoming, out[i].known = val, true
					} else if !c.created.After(day) {
						out[i].known = true // その日の頭より前からあって点が無い = 0 (ADR 0136 と同じ)
					}
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if (out[i].incoming > 0) != (out[j].incoming > 0) {
			return out[i].incoming > 0
		}
		if !out[i].created.Equal(out[j].created) {
			return out[i].created.After(out[j].created)
		}
		return out[i].name < out[j].name
	})
	if len(out) > maxSuccessors {
		out = out[:maxSuccessors]
	}
	return out, nil
}

// groupInt は数を 3 桁ごとに区切った文字列 (見出し用)。
func groupInt(n int64) string {
	s := fmt.Sprint(n)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	var b strings.Builder
	for i, r := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(r)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}
