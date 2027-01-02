package checks

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// DefenseEvasion は監査・検知の仕組み (CloudTrail・GuardDuty・Access Analyzer・ログ・Config・Security Hub・WAF のログ) を
// 止める・弱める操作を報告する (ADR 0026)。
//
// 決定:
//   - 成功したもの (errorCode なし) だけ。失敗は access_denied が扱う
//   - 「弱める」かは要求の内容 (collector が requestParameters から取り出した値) だけで判断する。CloudTrail には前の値が残らないので、
//     弱めたか分からない変更 (UpdateTrail の SNS の変更、データイベントの追加など) は報告しない
//   - allowlist で `tags: [deploy]` の承認済みの主体なら 1 段下げる (critical → high、high → medium)。info にはしない (IaC でも監査の無効化は人が見るべき)
//   - 監査対象のロググループ (arata の cloudwatch-logs のソース) への削除・保持期間の短縮は critical
//   - 想定済みの短い保持期間 (expected_log_retention。ADR 0026 の追記) は low。監査対象のロググループとほかの操作は下げない
//   - 1 つの Key に重さの違う操作が集まったら、最も重い 1 件の重大度・理由・data にする (ADR 0026 の追記)
type DefenseEvasion struct {
	Config config.DefenseEvasion
	// AuditLogGroups は arata が監査に使うロググループ (config.Config.AuditLogGroups)。
	AuditLogGroups []string
	// LogBaselineDays はログから作る平常帯の日数 (login_bruteforce / probe_paths の baseline_days の大きい方)。
	// 監査対象のロググループの保持期間がこれより短いと、init で平常帯を作り直せない。
	LogBaselineDays int
	// WAFGlobalUnread は、WAF の変更を見る設定なのに us-east-1 を読むソースが無い (config.Config.WAFGlobalUnread)。注記にだけ使う。
	WAFGlobalUnread bool
}

func (DefenseEvasion) Name() string         { return "defense_evasion" }
func (DefenseEvasion) Cadence() Cadence     { return Daily }
func (DefenseEvasion) Mode() Mode           { return ModeEvent }
func (DefenseEvasion) Needs() []record.Kind { return []record.Kind{record.KindTrailEvent} }

const (
	srcCloudTrail     = "cloudtrail.amazonaws.com"
	srcGuardDuty      = "guardduty.amazonaws.com"
	srcAccessAnalyzer = "access-analyzer.amazonaws.com"
	srcLogs           = "logs.amazonaws.com"
	srcEC2            = "ec2.amazonaws.com"
	srcConfig         = "config.amazonaws.com"
	srcSecurityHub    = "securityhub.amazonaws.com"
	srcWAFv2          = "wafv2.amazonaws.com"
	srcS3             = "s3.amazonaws.com"
	srcRDS            = "rds.amazonaws.com"
	srcLambda         = "lambda.amazonaws.com"
)

var defenseEvasionAPIs = concatAPIs(
	apisOf(srcCloudTrail, "StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors", "PutInsightSelectors"),
	apisOf(srcGuardDuty, "DeleteDetector", "UpdateDetector", "DisassociateFromMasterAccount", "DisassociateFromAdministratorAccount",
		"CreateFilter", "UpdateFilter", "DeletePublishingDestination"),
	apisOf(srcAccessAnalyzer, "DeleteAnalyzer", "CreateArchiveRule"),
	apisOf(srcLogs, "DeleteLogGroup", "DeleteLogStream", "PutRetentionPolicy", "DeleteSubscriptionFilter"),
	apisOf(srcEC2, "DeleteFlowLogs"),
	apisOf(srcConfig, "StopConfigurationRecorder", "DeleteConfigurationRecorder", "DeleteServiceLinkedConfigurationRecorder", "DeleteDeliveryChannel"),
	apisOf(srcSecurityHub, "DisableSecurityHub", "DisableSecurityHubV2", "BatchDisableStandards"),
	apisOf(srcWAFv2, "DeleteLoggingConfiguration", "PutLoggingConfiguration"),
	apisOf(srcS3, "DeleteBucketPolicy", "PutBucketLifecycle"),
)

// DefenseEvasionAPIs は defense_evasion が見る操作 (CreateTrail は証跡の宛先を覚えるためにだけ読む)。
func DefenseEvasionAPIs() []API {
	return append(append([]API(nil), defenseEvasionAPIs...), API{Source: srcCloudTrail, Name: "CreateTrail"})
}

func concatAPIs(ls ...[]API) []API {
	var out []API
	for _, l := range ls {
		out = append(out, l...)
	}
	return out
}

func (c DefenseEvasion) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	obs, _, err := c.EvaluateWithNotes(ctx, q, w, al)
	return obs, err
}

// EvaluateWithNotes は、操作ごとの判定に、WAF の中身の変更 (ADR 0180) を足す。注記は、必ず送られる値を読めなかった記録 (ADR 0182) と、WAF の変更の物。
func (c DefenseEvasion) EvaluateWithNotes(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []string, error) {
	obs, unread, err := c.evaluateAPIs(ctx, q, w, al)
	if err != nil {
		return nil, nil, err
	}
	waf, notes, err := c.evaluateWAF(ctx, q, w, al)
	if err != nil {
		return nil, nil, err
	}
	cf, cfNotes, err := c.evaluateCloudFront(ctx, q, w, al)
	if err != nil {
		return nil, nil, err
	}
	return sortedObs(obsMap(slices.Concat(obs, waf, cf))), slices.Concat(unread, notes, cfNotes), nil
}

func (c DefenseEvasion) evaluateAPIs(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, []string, error) {
	evs, err := windowEvents(ctx, q, w, store.EventFilter{EventSources: apiSources(defenseEvasionAPIs), WriteOnly: true})
	if err != nil {
		return nil, nil, err
	}
	trailBuckets, err := c.trailBuckets(ctx, q, w)
	if err != nil {
		return nil, nil, err
	}
	audit := map[string]bool{}
	for _, g := range c.AuditLogGroups {
		audit[g] = true
	}
	aggs := map[string]*eventAgg{}
	worst := map[string]*worstJudgement{}
	tr := &originTracer{}
	unread := &unreadDetail{}
	for _, e := range evs {
		if e.ErrorCode != "" {
			continue
		}
		api, ok := findAPI(defenseEvasionAPIs, e)
		if !ok {
			continue
		}
		unread.add(api, e)
		j := c.judge(api, e, audit, trailBuckets)
		if j.sev == "" {
			continue
		}
		label := apiLabel(api)
		k := label + "|" + e.PrincipalARN + "|" + j.target
		a, ok := aggs[k]
		if !ok {
			a = newEventAgg()
			a.extra["api"] = label
			a.extra["principal"] = e.PrincipalARN
			a.extra["principal_kind"] = string(e.PrincipalKind)
			a.extra["target"] = j.target
			if knownDeploy(al, e.PrincipalARN, w.To) {
				a.extra["known_deploy_principal"] = true
			}
			aggs[k], worst[k] = a, &worstJudgement{}
		}
		if a.extra["known_deploy_principal"] == true {
			j.sev = lowerOne(j.sev)
		}
		worst[k].add(j)
		a.add(e.Time, e.Name, e.IP)
		a.uses = append(a.uses, tr.note(e))
	}
	// 決定 (ADR 0081): OIDC で入ったセッションから先の操作に、1 段目の手がかりを付ける (判定には使わない)
	if err := tr.load(ctx, q); err != nil {
		return nil, nil, err
	}
	obs := map[string]Observation{}
	for k, a := range aggs {
		top := worst[k]
		for dk, dv := range top.data {
			a.extra[dk] = dv
		}
		tr.attach(a.extra, a.uses)
		target := a.extra["target"].(string)
		shown := target
		if shown == "" {
			shown = "(アカウント)"
		}
		summary := fmt.Sprintf("監査・検知の無効化 %s: %s → %s (%d 件)", a.extra["api"], record.PrincipalLabel(a.extra["principal"].(string), record.PrincipalKind(a.extra["principal_kind"].(string))), shown, a.count)
		if top.reason != "" {
			summary += "。" + top.reason
			a.extra["reason"] = top.reason
		}
		obs[k] = Observation{Check: c.Name(), Key: k, Severity: top.sev, Summary: summary, Data: a.data(),
			Fingerprint: fingerprint(top.sev, a.ips, target, top.reason)}
	}
	return sortedObs(obs), unread.notes(c.Name()), nil
}

type judgement struct {
	sev    Severity
	target string
	reason string
	data   map[string]any
}

// worstJudgement は 1 つの Key に集まった操作のうち、最も重い 1 件の重大度・理由・data。
//
// 決定 (ADR 0026 の追記): 最初の 1 件で決めると、想定済みの 30 日の後に付いた 1 日が low に隠れる。重い物が来たら理由と data ごと置き換え、
// 軽い物は捨てる (件数・時刻・IP は Key の全件のまま)。同じ重さなら今までどおり、後の 1 件の値を上から書く。
type worstJudgement struct {
	sev    Severity
	reason string
	data   map[string]any
}

func (w *worstJudgement) add(j judgement) {
	switch d := j.sev.Rank() - w.sev.Rank(); {
	case d < 0:
		return
	case d > 0:
		*w = worstJudgement{sev: j.sev, data: map[string]any{}}
	}
	for k, v := range j.data {
		w.data[k] = v
	}
	if j.reason != "" {
		w.reason = j.reason
	}
}

// expectedRetention は、主体 principal がロググループ group に days 日の保持を付けるのが想定済みか (expected_log_retention)。
// 先に書いた項目を返す。照合は allowlist の arn_pattern と同じ glob。読めない glob は当たらない (設定の読み込みで誤りになる)。
func (c DefenseEvasion) expectedRetention(group, principal string, days int) (config.ExpectedLogRetention, bool) {
	for _, x := range c.Config.ExpectedLogRetention {
		if days < x.MinDays {
			continue
		}
		if ok, err := allowlist.MatchPattern(x.LogGroup, group); err != nil || !ok {
			continue
		}
		if ok, err := allowlist.MatchPattern(x.Principal, principal); err == nil && ok {
			return x, true
		}
	}
	return config.ExpectedLogRetention{}, false
}

// judge は 1 件の操作の重大度・対象・理由を決める。sev が空なら報告しない。
func (c DefenseEvasion) judge(api API, e record.TrailEvent, audit, trailBuckets map[string]bool) judgement {
	d := e.Data
	j := judgement{data: map[string]any{}}
	switch api.Source {
	case srcCloudTrail:
		j.target = dataStr(d, "name")
		if j.target == "" {
			j.target = dataStr(d, "trail")
		}
		switch api.Name {
		case "StopLogging", "DeleteTrail":
			j.sev = Critical
		case "UpdateTrail":
			var changes []string
			if v, ok := dataBool(d, "multi_region"); ok && !v {
				changes = append(changes, "multi_region=false")
			}
			if v, ok := dataBool(d, "log_validation"); ok && !v {
				changes = append(changes, "log_validation=false")
			}
			if b := dataStr(d, "s3_bucket"); b != "" {
				changes = append(changes, "s3_bucket="+b)
			}
			if len(changes) > 0 {
				j.sev, j.data["changes"] = High, changes
			}
		case "PutEventSelectors":
			if r := dataStrings(d, "selectors_reduced"); len(r) > 0 {
				j.sev, j.data["changes"] = High, r
			}
		case "PutInsightSelectors":
			if v, _ := dataBool(d, "insights_cleared"); v {
				j.sev, j.data["changes"] = High, []string{"insights_cleared"}
			}
		}
	case srcGuardDuty:
		j.target = dataStr(d, "detector_id")
		switch api.Name {
		case "UpdateDetector":
			var changes []string
			if v, ok := dataBool(d, "enable"); ok && !v {
				changes = append(changes, "enable=false")
			}
			for _, f := range dataStrings(d, "features_disabled") {
				changes = append(changes, f+"=DISABLED")
			}
			if len(changes) > 0 {
				j.sev, j.data["changes"] = High, changes
			}
		case "CreateFilter", "UpdateFilter":
			j.target = dataStr(d, "name")
			if dataStr(d, "filter_action") == "ARCHIVE" {
				j.sev, j.reason = High, "findings を自動でアーカイブするフィルタ"
			}
		default:
			j.sev = High
		}
	case srcAccessAnalyzer:
		j.target = dataStr(d, "analyzer")
		if r := dataStr(d, "rule"); r != "" {
			j.target += "/" + r
		}
		j.sev = High
	case srcLogs:
		g := dataStr(d, "log_group")
		j.target = g
		base := High
		if audit[g] {
			base = Critical
			j.data["audit_log_group"] = true
		}
		switch api.Name {
		case "DeleteLogStream":
			if !audit[g] {
				return judgement{}
			}
			j.sev = Critical
		case "PutRetentionPolicy":
			days, ok := dataInt(d, "retention_days")
			if !ok || days >= c.Config.MinLogRetentionDays {
				return judgement{}
			}
			j.sev = base
			j.data["retention_days"] = days
			j.data["min_log_retention_days"] = c.Config.MinLogRetentionDays
			j.reason = fmt.Sprintf("保持期間 %d 日 (下限 %d 日)", days, c.Config.MinLogRetentionDays)
			if audit[g] && c.LogBaselineDays > 0 && days < c.LogBaselineDays {
				j.data["shorter_than_baseline_days"] = true
				j.reason += fmt.Sprintf("。arata の平常帯の日数 (%d 日) より短い", c.LogBaselineDays)
			}
			// 決定 (ADR 0026 の追記): 監査対象のロググループは一覧に当たっても下げない
			if !audit[g] {
				if x, ok := c.expectedRetention(g, e.PrincipalARN, days); ok {
					j.sev = Low
					j.data["expected_retention"] = true
					j.data["expected_log_retention"] = map[string]any{"log_group": x.LogGroup, "principal": x.Principal, "min_days": x.MinDays}
					j.reason += fmt.Sprintf("。想定済み (expected_log_retention の %s、%d 日以上)", x.LogGroup, x.MinDays)
				}
			}
		default:
			j.sev = base
		}
		if audit[g] && j.reason == "" {
			j.reason = "arata の監査対象のロググループ"
		}
	case srcEC2:
		j.target = strings.Join(dataStrings(d, "flow_log_ids"), ",")
		j.sev = High
	case srcConfig:
		j.target = dataStr(d, "recorder")
		if j.target == "" {
			j.target = dataStr(d, "delivery_channel")
		}
		j.sev = High
	case srcSecurityHub:
		j.target = strings.Join(dataStrings(d, "standards"), ",")
		j.sev = High
	case srcWAFv2:
		j.target = dataStr(d, "resource_arn")
		switch api.Name {
		case "DeleteLoggingConfiguration":
			j.sev = High
		case "PutLoggingConfiguration":
			if v, _ := dataBool(d, "logging_filter"); v {
				j.sev, j.reason = High, "ログのフィルタ (記録を減らせる) を設定"
			}
		}
	case srcS3:
		b := dataStr(d, "bucket")
		j.target = b
		if !trailBuckets[b] {
			return judgement{}
		}
		j.sev = High
		j.reason = "CloudTrail の証跡の宛先バケット"
		if days, ok := dataInt(d, "lifecycle_expiration_days"); ok {
			j.data["lifecycle_expiration_days"] = days
			j.reason += fmt.Sprintf("。最短 %d 日で消える", days)
		}
	}
	if ch, ok := j.data["changes"].([]string); ok && j.reason == "" {
		j.reason = "変更: " + strings.Join(ch, ", ")
	}
	return j
}

// trailBuckets は証跡の宛先のバケット: 設定の trail_buckets と、保存済みの CreateTrail / UpdateTrail の s3BucketName (成功したもの)。
func (c DefenseEvasion) trailBuckets(ctx context.Context, q store.Query, w collect.Window) (map[string]bool, error) {
	out := map[string]bool{}
	for _, b := range c.Config.TrailBuckets {
		out[b] = true
	}
	evs, err := q.Events(ctx, time.Time{}, w.To, store.EventFilter{EventSources: []string{srcCloudTrail}, Names: []string{"CreateTrail", "UpdateTrail"}})
	if err != nil {
		return nil, err
	}
	for _, e := range evs {
		if b := dataStr(e.Data, "s3_bucket"); b != "" && e.ErrorCode == "" {
			out[b] = true
		}
	}
	return out, nil
}
