package checks

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// UnusedRegionActivity はふだん使わないリージョン (cloudtrail-unused-regions のソースが引いたリージョン) での書き込みを報告する (ADR 0032)。
// 仮想通貨の採掘のためのインスタンス作成など、漏洩した認証情報の悪用は、利用者が見ないリージョンで行われることが多い。
//
// 決定:
//   - 見るのは cloudtrail-unused-regions のソースのイベントだけ (Sources)。AWS のサービスの主体と ignore_event_sources (グローバルサービス) は数えない
//   - 成功した書き込みが 1 件でもあれば high、計算資源の作成 (compute_apis) なら critical。失敗 (拒否など) は計算資源の作成の試行だけを medium にし、
//     他の失敗は報告しない (権限の列挙は access_denied の領分。使っていないリージョンの拒否はふだん 0 件だが、ノイズの元にしない)
//   - allowlist の `tags: [deploy]` の承認済みの主体 (StackSets などで全リージョンに配る IaC) なら 1 段下げる (info にはしない)
//   - 主体がサービスリンクロール (role/aws-service-role/<サービス>/…) なら、見出しと data (service_linked_role・service_linked_service) で分かるようにする。
//     利用者が機能を有効にした結果として AWS が書き込むことが多いが、書き込みの重大度は下げない (有効にしたのが正規の人かは、ここでは分からない)。Fingerprint にも入れない
//   - サービスリンクロールの読み取り (serviceLinkedRead。設定の service_linked_read_prefixes) だけなら low (ADR 0149)。AWS が一覧の API を readOnly=false で
//     記録することがあるため。計算資源の作成の一覧が先に当たる。同じ Key に書き込みが 1 件でもあれば、その重大度
//   - Key は `<リージョン>|<主体 ARN>`。Fingerprint は重大度と操作の集合 (件数や時刻は入れない)
type UnusedRegionActivity struct {
	Config config.UnusedRegionActivity
	// Sources は cloudtrail-unused-regions のソースの ID (Registry.SetUnusedRegionSources)。
	Sources []string
}

func (UnusedRegionActivity) Name() string         { return "unused_region_activity" }
func (UnusedRegionActivity) Cadence() Cadence     { return Daily }
func (UnusedRegionActivity) Mode() Mode           { return ModeEvent }
func (UnusedRegionActivity) Needs() []record.Kind { return []record.Kind{record.KindUnusedRegionEvent} }

// apiVersionSuffix は Lambda などの eventName に付く API の版 (20150331、20150331v2)。
var apiVersionSuffix = regexp.MustCompile(`^\d{8}(v\d+)?$`)

// apiOf はイベントを IAM の action の形 (`lambda:CreateFunction`) にする (版の接尾辞は外す)。
func apiOf(e record.TrailEvent) string {
	name := e.Name
	if i := strings.IndexFunc(name, func(r rune) bool { return r >= '0' && r <= '9' }); i > 0 && apiVersionSuffix.MatchString(name[i:]) {
		name = name[:i]
	}
	return strings.TrimSuffix(e.EventSource, ".amazonaws.com") + ":" + name
}

func (c UnusedRegionActivity) isCompute(e record.TrailEvent) bool {
	api := apiOf(e)
	for _, a := range c.Config.ComputeAPIs {
		if a == api {
			return true
		}
	}
	return false
}

// serviceLinkedRead は、AWS のサービスリンクロールの読み取りか (ADR 0149)。3 つが全部そろうときだけ true:
//   - 主体がサービスリンクロール (record.ServiceLinkedRole。path は IAM が予約していて、人や普通のロールは名乗れない)
//   - 成功している (ErrorCode が空)
//   - API の名前が prefixes のどれかで始まり、そこで語が切れる (次が小文字でない。List は ListApps に当たり、ListenApps に当たらない)
//
// prefixes が空なら、どれも読み取りとみなさない (暗黙の既定を持たない。ADR 0014)。空の文字列は設定の検査で止めるが、ここでも当てない。
func serviceLinkedRead(e record.TrailEvent, prefixes []string) bool {
	if e.ErrorCode != "" {
		return false
	}
	if _, ok := record.ServiceLinkedRole(e.PrincipalARN); !ok {
		return false
	}
	for _, p := range prefixes {
		rest, ok := strings.CutPrefix(e.Name, p)
		if p != "" && ok && (rest == "" || rest[0] < 'a' || rest[0] > 'z') {
			return true
		}
	}
	return false
}

func (c UnusedRegionActivity) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	if len(c.Sources) == 0 {
		return nil, nil
	}
	evs, err := windowEvents(ctx, q, w, store.EventFilter{Sources: c.Sources, WriteOnly: true})
	if err != nil {
		return nil, err
	}
	ignore := map[string]bool{}
	for _, s := range c.Config.IgnoreEventSources {
		ignore[s] = true
	}
	type agg struct {
		*eventAgg
		sev     Severity
		apis    map[string]bool
		compute map[string]bool
		// computeOK は成功した計算資源の作成があったか (無ければ試行だけ)
		computeOK bool
		// write は、サービスリンクロールの読み取りでないイベントがあったか。lastWrite はその最後の時刻
		write     bool
		lastWrite time.Time
		failed    int
	}
	aggs := map[string]*agg{}
	for _, e := range evs {
		if e.ReadOnly || e.PrincipalKind == record.PrincipalService || ignore[e.EventSource] {
			continue
		}
		compute := c.isCompute(e)
		var sev Severity
		read := false
		switch {
		case e.ErrorCode != "" && compute:
			sev = Medium
		case e.ErrorCode != "":
			continue
		case compute:
			sev = Critical
		case serviceLinkedRead(e, c.Config.ServiceLinkedReadPrefixes):
			sev, read = Low, true
		default:
			sev = High
		}
		deploy := knownDeploy(al, e.PrincipalARN, w.To)
		if deploy {
			sev = lowerOne(sev)
		}
		k := e.Region + "|" + e.PrincipalARN
		a, ok := aggs[k]
		if !ok {
			a = &agg{eventAgg: newEventAgg(), apis: map[string]bool{}, compute: map[string]bool{}}
			a.extra["region"] = e.Region
			a.extra["principal"] = e.PrincipalARN
			a.extra["principal_kind"] = string(e.PrincipalKind)
			if deploy {
				a.extra["known_deploy_principal"] = true
			}
			if svc, ok := record.ServiceLinkedRole(e.PrincipalARN); ok {
				a.extra["service_linked_role"] = true
				a.extra["service_linked_service"] = svc
			}
			aggs[k] = a
		}
		if sev.Rank() > a.sev.Rank() {
			a.sev = sev
		}
		if !read {
			a.write = true
			if e.Time.After(a.lastWrite) {
				a.lastWrite = e.Time
			}
		}
		api := apiOf(e)
		a.apis[api] = true
		if compute {
			a.compute[api] = true
			a.computeOK = a.computeOK || e.ErrorCode == ""
		}
		if e.ErrorCode != "" {
			a.failed++
		}
		a.add(e.Time, e.Name, e.IP)
	}
	obs := map[string]Observation{}
	for k, a := range aggs {
		apis, compute := sortedKeys(a.apis), sortedKeys(a.compute)
		a.extra["apis"] = apis
		a.extra["compute_apis"] = compute
		a.extra["failed"] = a.failed
		region, principal := a.extra["region"].(string), a.extra["principal"].(string)
		act := "書き込み"
		_, slr := a.extra["service_linked_role"]
		if slr && a.write && len(c.Config.ServiceLinkedReadPrefixes) > 0 {
			// 読み取りは last_time だけを進める。書き込みの時刻を別に持たないと、片付けた読み取りより前の時刻で遅れて届いた書き込みが
			// 片付け済みに埋もれる (証拠の write_through。ADR 0149)
			a.extra["last_write_time"] = a.lastWrite.UTC().Format(time.RFC3339)
		}
		if !a.write {
			act = "読み取り (CloudTrail の記録は書き込み)"
			a.extra["service_linked_read"] = true
		}
		summary := fmt.Sprintf("ふだん使わないリージョン %s での%s: %s (%d 件: %s)", region, act,
			record.PrincipalLabel(principal, record.PrincipalKind(a.extra["principal_kind"].(string))), a.count, strings.Join(apis, ", "))
		switch {
		case a.computeOK:
			summary += "。計算資源の作成を含む (" + strings.Join(compute, ", ") + ")"
		case len(compute) > 0:
			summary += "。計算資源の作成の試行 (失敗) を含む (" + strings.Join(compute, ", ") + ")"
		}
		if svc, ok := a.extra["service_linked_service"].(string); ok {
			summary += "。主体は " + svc + " のサービスリンクロール (人の操作に付随することが多い)"
		}
		obs[k] = Observation{Check: c.Name(), Key: k, Severity: a.sev, Summary: summary, Data: a.data(),
			Fingerprint: fingerprint(a.sev, nil, strings.Join(apis, ","))}
	}
	return sortedObs(obs), nil
}
