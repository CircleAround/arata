package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	ct "github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/checks"
	"github.com/CircleAround/arata/internal/codes"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/account"
	"github.com/CircleAround/arata/internal/collect/cloudtrail"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/collect/cwmetrics"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/pathids"
	"github.com/CircleAround/arata/internal/record"
)

// doctor の検査結果の状態。ng が 1 つでもあれば終了コード 2。
const (
	DoctorOK   = "ok"
	DoctorWarn = "warn"
	DoctorNG   = "ng"
)

// DoctorSampleLines は解釈率を見る直近の行数 (設計書 2 章)。
const DoctorSampleLines = 100

// doctor --format json のスキーマの名前と版 (ADR 0054)。名前は `arata schema <名前>` の名前。
// 版は、項目を消す・名前や型や意味を変える・閉じた語彙 (rows[].status) に値を足すときだけ上げる。
const (
	DoctorSchema        = "doctor"
	DoctorSchemaVersion = 1
)

// DoctorRow は検査 1 項目。
type DoctorRow struct {
	Source string `json:"source"`
	Kind   string `json:"kind"`
	Item   string `json:"item"` // config / ip_ranges / ip_orgs / retention / audit_account / permission / log_group / match_rate / stream_prefix / requests / records / queries / check
	Status string `json:"status" jsonschema:"enum=ok|warn|ng|skip"`
	Code   string `json:"code,omitempty"`
	Detail string `json:"detail"`
	// Hint は足りない記録 (ロググループが無い・解釈率が低い・行が無い・ソースが無くチェックが skip) の行に添える、読む文書の案内。
	Hint string `json:"hint,omitempty"`
	// Samples は解釈できなかった行の例 (マスク済み、sample_lines: false なら空)。
	Samples []string `json:"samples,omitempty"`
}

// DoctorResult は doctor の結果。
type DoctorResult struct {
	// Schema と SchemaVersion はスキーマの名前と版 (ADR 0054)。
	Schema        string      `json:"schema" jsonschema:"const=doctor"`
	SchemaVersion int         `json:"schema_version" jsonschema:"const=1"`
	Rows          []DoctorRow `json:"rows"`
	// RequiredActions は設定のソースに必要な IAM action (読み取りロールに付ける)。
	RequiredActions []string `json:"required_actions"`
	// StoreActions は s3:// のストアのバケットに必要な IAM action。監査対象の読み取りロールには付けない (ADR 0034)。
	StoreActions []string `json:"store_actions,omitempty"`
}

// arata help ai logs (docs/ai/logs.md) の節の名前。doctor が足りない記録の行に添える (節が実在することはテストで固定する)。
const (
	LogsGuideChecks   = "チェックと記録の対応"
	LogsGuideCollect  = "記録ごとの集め方"
	LogsGuideVerify   = "確かめ方"
	LogsGuidePitfalls = "よく詰まる点"
)

// logsGuideHint は足りない記録の行に添える案内。
// 決定: 直し方は版と一緒に配る文書 (ADR 0012) に置き、doctor はその節の名前だけを示す (表の DETAIL を長くしない)。
func logsGuideHint(section string) string { return "arata help ai logs (「" + section + "」)" }

// hintLast は最後に足した行に案内を添える。
func (d *doctor) hintLast(section string) {
	d.res.Rows[len(d.res.Rows)-1].Hint = logsGuideHint(section)
}

// Problems は ng の項目があるか。
func (r *DoctorResult) Problems() bool {
	for _, row := range r.Rows {
		if row.Status == DoctorNG {
			return true
		}
	}
	return false
}

// Doctor は設定のソースごとに権限・ロググループ・形式プロファイルの解釈率を実際に問い合わせて検査する (設計書 2 / 8 章)。
// ストアは開かない (run と並行して実行でき、ロックを取らない)。s3:// のストアはバケットを読めるかだけを確かめる。window は解釈率のサンプルを取る範囲 (直近 100 行)。
//
// 決定: 集計クエリのテンプレートは StartQuery して直ちに StopQuery し、Insights の構文検査 (MalformedQueryException) だけを受ける。
// スキャンはほぼ発生しない。
func Doctor(ctx context.Context, cfg *config.Config, deps Deps, window time.Duration, opts ...DoctorOptions) *DoctorResult {
	deps.fill(cfg)
	d := &doctor{cfg: cfg, deps: deps, now: deps.Now(), window: window, res: &DoctorResult{Schema: DoctorSchema, SchemaVersion: DoctorSchemaVersion, Rows: []DoctorRow{}, RequiredActions: []string{}}}
	if len(opts) > 0 {
		d.opts = opts[0]
	}
	al := d.allowlist()
	d.auditAccount(ctx, al)
	d.assumeDestinations(ctx, al)
	d.store(ctx)
	d.ipRanges()
	d.ipOrgs()
	if s := UserIPDaysNotice(cfg); s != "" {
		// 黙って延ばさない (ADR 0131)
		d.res.Rows = append(d.res.Rows, DoctorRow{Source: "-", Kind: "-", Item: "retention", Status: DoctorWarn, Detail: s})
	}
	d.userIPBackups()
	actions := map[string]bool{}
	for _, src := range cfg.Sources {
		switch src.Kind {
		case config.KindCloudTrailLookup:
			actions["cloudtrail:LookupEvents"] = true
			d.cloudtrail(ctx, src)
		case config.KindCloudTrailS3:
			for _, a := range CloudTrailS3Actions {
				actions[a] = true
			}
			d.trailS3(ctx, src)
		case config.KindCloudWatchLogs:
			for _, a := range cwlogs.RequiredActions {
				actions[a] = true
			}
			d.logs(ctx, src)
		case config.KindCloudTrailUnusedRegions:
			for _, a := range account.RequiredActions[src.Kind] {
				actions[a] = true
			}
			d.unusedRegions(ctx, src)
		default:
			for _, a := range account.RequiredActions[src.Kind] {
				actions[a] = true
			}
			d.probe(ctx, src)
			if src.Kind == config.KindCostAnomaly {
				d.costAnomalyCost(src)
			}
		}
	}
	// 決定 (ADR 0136): 日の行の数が残らないソースは、run が IncomingLogEvents を読む。その権限を要る権限に入れ、読めるかを確かめる
	if targets := VolumeUnjudgedSources(cfg, deps.Registry); len(targets) > 0 {
		actions[cwmetrics.ActionGetMetricData] = true
		d.volumeMetrics(ctx, targets)
	}
	d.checks()
	for a := range actions {
		d.res.RequiredActions = append(d.res.RequiredActions, a)
	}
	sort.Strings(d.res.RequiredActions)
	for _, row := range d.res.Rows {
		if row.Status != DoctorNG {
			continue
		}
		attrs := []any{"code", row.Code, "source", row.Source, "item", row.Item, "detail", row.Detail}
		deps.Logger.Error("doctor found a problem", attrs...)
	}
	for _, row := range d.res.Rows {
		if row.Status == DoctorWarn && row.Code == CodeCheckUnused {
			deps.Logger.Warn("doctor found unused checks", "code", row.Code, "item", row.Item, "detail", row.Detail)
		}
	}
	// 決定 (ADR 0118): idle のチェックは run と同じく 1 行にまとめる (理由は表の行ごと)
	if idle := IdleChecks(cfg, deps.Registry); len(idle) > 0 {
		names := make([]string, 0, len(idle))
		for _, ic := range idle {
			names = append(names, ic.Check)
		}
		deps.Logger.Warn("doctor found checks in profiles that watch nothing because of the config", "code", CodeCheckIdle, "checks", names)
	}
	return d.res
}

// ipRanges は設定の ip_ranges (ADR 0095) を読み、事業者ごとの版を出す。一番古い版が IPRangesStaleDays 日より前なら warn
// (取り直しを忘れている。新しい範囲が「クラウドではない」と出る)。書いていなければ行を出さない。
func (d *doctor) ipRanges() {
	if d.cfg.IPRanges == "" {
		// 決定 (ADR 0095 の実装。開発リードの判断): ip_ranges は既定値ではなく任意の項目なので --diff には出さず、
		// 添え書きの効くチェックが動くときだけ、書いていないことと手順の場所を ok の行で示す (状態の語彙は閉じているので info を足さない)
		if d.cloudChecksUsed() {
			d.res.Rows = append(d.res.Rows, DoctorRow{Source: "-", Kind: "-", Item: "ip_ranges", Status: DoctorOK,
				Detail: "書いていない: rate_limited_ip・login_bruteforce の data に cloud (クラウドの事業者とリージョン) を添えない。添えるなら arata help ai ip_ranges の手順で一覧を作り、ip_ranges に書く"})
		}
		return
	}
	t, err := LoadIPRanges(d.cfg)
	if err != nil {
		d.res.Rows = append(d.res.Rows, DoctorRow{Source: "-", Kind: "-", Item: "ip_ranges", Status: DoctorNG, Code: CodeConfigInvalid, Detail: err.Error()})
		return
	}
	var parts []string
	for _, s := range t.Sources() {
		parts = append(parts, s.Provider+" "+s.Date)
	}
	if s, stale := IPRangesStale(t, d.now); stale {
		d.res.Rows = append(d.res.Rows, DoctorRow{Source: "-", Kind: "-", Item: "ip_ranges", Status: DoctorWarn,
			Detail: fmt.Sprintf("一番古い版 (%s %s) が %d 日より前。新しい範囲は「クラウドではない」と出る。一覧を取り直して arata ipranges build を流す (arata help ai ip_ranges)", s.Provider, s.Date, IPRangesStaleDays)})
		return
	}
	d.res.Rows = append(d.res.Rows, DoctorRow{Source: "-", Kind: "-", Item: "ip_ranges", Status: DoctorOK, Detail: strings.Join(parts, ", ")})
}

// cloudChecksUsed は rate_limited_ip か login_bruteforce が、どれかのプロファイルで動くか。
func (d *doctor) cloudChecksUsed() bool {
	reg := checks.NewRegistryFor(d.cfg.Checks)
	for _, p := range d.cfg.Profiles {
		for _, c := range p.ExpandChecks(reg.Defaults()) {
			if c == "rate_limited_ip" || c == "login_bruteforce" {
				return true
			}
		}
	}
	return false
}

// DoctorOptions は doctor の任意の動き。
type DoctorOptions struct {
	// EstimateScan は wafv2 のソースの 1 日のスキャン量を、解釈率のサンプルのクエリのスキャン量から推定する (追加の費用なし)。
	// 既定 (false) は直近 24h に解釈率の集計 (stats) を流して実測する (1 日分のスキャンの費用がかかる)。
	// 決定 (ADR 0028): sandbox で sort+limit のスキャン量は stats の約 75% に少なく出た (途中で読むのをやめることがある) ので、実測を既定にする。
	EstimateScan bool
}

type doctor struct {
	opts   DoctorOptions
	cfg    *config.Config
	deps   Deps
	now    time.Time
	window time.Duration
	res    *DoctorResult
	// waf はソースごとの WebACL の設定の読み取りの結果 (wafResources と wafLabels で 1 回だけ読む)。
	waf map[string]wafConfigRead
	// labelRows はソースごとの直近 24h のラベルの数の行 (費用の実測の 1 本。--no-measure-scan なら無い)。
	labelRows map[string][]map[string]string
	// cookieRows はソースごとの直近 24h の Cookie のヘッダーの数の行 (同じ 1 本。waf_collateral.session を書いたときだけ。ADR 0142 の 4 節)。
	cookieRows map[string][]map[string]string
}

func (d *doctor) add(src config.Source, item, status, code, detail string) {
	d.res.Rows = append(d.res.Rows, DoctorRow{Source: src.ID, Kind: src.Kind, Item: item, Status: status, Code: code, Detail: detail})
}

func (d *doctor) addErr(src config.Source, item string, err error) {
	ce := collect.Classify(src.ID, "", err)
	detail := ce.Err.Error()
	if ce.Action != "" {
		detail = ce.Action + " が拒否された: " + detail
	}
	d.add(src, item, DoctorNG, ce.Code, detail)
}

func (d *doctor) allowlist() *allowlist.List {
	l, err := allowlist.Load(d.cfg.Allowlist)
	if err != nil {
		d.res.Rows = append(d.res.Rows, DoctorRow{Source: "-", Kind: "-", Item: "config", Status: DoctorNG, Code: CodeConfigInvalid, Detail: err.Error()})
		return nil
	}
	return l
}

func (d *doctor) cloudtrail(ctx context.Context, src config.Source) {
	for _, region := range src.Regions {
		api, err := d.deps.CloudTrail(ctx, d.cfg, src, region)
		if err == nil {
			err = d.deps.Limiter.Wait(ctx)
		}
		if err == nil {
			_, err = api.LookupEvents(ctx, &ct.LookupEventsInput{StartTime: aws.Time(d.now.Add(-time.Hour)), EndTime: aws.Time(d.now), MaxResults: aws.Int32(1)})
		}
		if err != nil {
			d.addErr(src, "permission", fmt.Errorf("%s: %w", region, wrapAction(err, "cloudtrail:LookupEvents")))
			continue
		}
		d.add(src, "permission", DoctorOK, "", "cloudtrail:LookupEvents ("+region+")")
	}
}

// wrapAction は ACCESS_DENIED に action を添える。
func wrapAction(err error, action string) error {
	ce := collect.Classify("", action, err)
	if ce.Code == collect.CodeAccessDenied {
		return ce
	}
	return err
}

// probe はアカウント単位のソースの権限を、collector の読み取り API で 1 回ずつ試す (書き込み系の GenerateCredentialReport は試さない)。
// 決定: 拒否された action は ng (ACCESS_DENIED)。そのソースのチェックは run で skip され (posture は取れた項目だけで評価)、他のソースは続行する。
func (d *doctor) probe(ctx context.Context, src config.Source) {
	e := &Engine{cfg: d.cfg, deps: d.deps, log: d.deps.Logger}
	c, err := e.collector(ctx, src)
	if err != nil {
		d.addErr(src, "permission", err)
		return
	}
	p, ok := c.(collect.Prober)
	if !ok {
		return
	}
	for _, r := range p.Probe(ctx) {
		detail := r.Action
		if r.Detail != "" {
			detail += " (" + r.Detail + ")"
		}
		if r.Err != nil {
			d.addErr(src, "permission", wrapAction(fmt.Errorf("%s: %w", detail, r.Err), r.Action))
			continue
		}
		if r.Warn != "" {
			d.add(src, "permission", DoctorWarn, "", detail+": "+r.Warn)
			continue
		}
		d.add(src, "permission", DoctorOK, "", detail)
	}
}

// unusedRegions は有効なリージョンの一覧と、ふだん使わない各リージョンの LookupEvents (1 件) を試す (ADR 0032)。
func (d *doctor) unusedRegions(ctx context.Context, src config.Source) {
	e := &Engine{cfg: d.cfg, deps: d.deps, log: d.deps.Logger}
	c, err := e.collector(ctx, src)
	if err != nil {
		d.addErr(src, "permission", err)
		return
	}
	ur := c.(*cloudtrail.UnusedRegions)
	enabled, targets, results := ur.Probe(ctx, d.now)
	for _, r := range results {
		switch {
		case r.Err != nil && r.Detail != "":
			d.addErr(src, "permission", wrapAction(fmt.Errorf("%s (%s): %w", r.Action, r.Detail, r.Err), r.Action))
		case r.Err != nil:
			d.addErr(src, "permission", wrapAction(r.Err, r.Action))
		case r.Action == cloudtrail.ActionListRegions:
			detail := fmt.Sprintf("%s (有効なリージョン %d、ふだん使うリージョン %s を除く %d", r.Action, len(enabled), strings.Join(d.cfg.ActiveRegions(), ", "), len(targets))
			if len(targets) > 0 {
				detail += ": " + strings.Join(targets, ", ")
			}
			d.add(src, "permission", DoctorOK, "", detail+")")
		default:
			d.add(src, "permission", DoctorOK, "", r.Action+" ("+r.Detail+")")
		}
	}
	if len(results) > 0 && results[0].Err == nil {
		d.add(src, "cost", DoctorOK, "", fmt.Sprintf("LookupEvents は無料。1 回の run でリージョン %d × 1〜数回 (使っていないリージョンはふつう 1 回)", len(targets)))
	}
}

// costAnomalyCost は Cost Explorer の API の費用の見込みを出す (1 回の run で GetAnomalyMonitors 1 回 + GetAnomalies 1 ページ。ADR 0032)。
func (d *doctor) costAnomalyCost(src config.Source) {
	const perRun = 2
	var parts []string
	perDay := 0.0
	for _, name := range sortedProfiles(d.cfg) {
		prof := d.cfg.Profiles[name]
		if !d.profileNeeds(prof, record.KindCostAnomaly) || prof.Window <= 0 {
			continue
		}
		runs := math.Max(1, math.Floor(float64(24*time.Hour)/float64(prof.Window)))
		perDay += runs * perRun * account.CostExplorerUSDPerRequest
		parts = append(parts, fmt.Sprintf("%s: 1 日 %.0f 回 × %d リクエスト", name, runs, perRun))
	}
	detail := fmt.Sprintf("Cost Explorer の API 1 リクエスト %.2f USD。", account.CostExplorerUSDPerRequest)
	if len(parts) == 0 {
		detail += "cost_anomaly を入れたプロファイルが無い"
	} else {
		detail += strings.Join(parts, "、") + fmt.Sprintf(" → 約 %.2f USD/日・%.2f USD/30 日 (異常が多くページが増えればその分増える。doctor 自身も約 %.2f USD)",
			perDay, perDay*30, perRun*account.CostExplorerUSDPerRequest)
	}
	d.add(src, "cost", DoctorOK, "", detail)
}

// volumeMetrics は、日の行の数が残らないソースの IncomingLogEvents (前の日) を読めるかを確かめる (ADR 0136)。
// 読めなくても監査は止まらない (そのソースは「分からない」) ので warn。
func (d *doctor) volumeMetrics(ctx context.Context, targets []UnjudgedSource) {
	byID := map[string]config.Source{}
	for _, s := range d.cfg.Sources {
		byID[s.ID] = s
	}
	to := d.now.UTC().Add(-IncomingDelay).Truncate(24 * time.Hour)
	for _, u := range targets {
		src := byID[u.Source]
		warn := func(detail string) { d.add(src, "volume_metrics", DoctorWarn, CodeVolumeUnjudged, detail) }
		if d.deps.CloudWatch == nil {
			warn("no CloudWatch client")
			continue
		}
		api, err := d.deps.CloudWatch(ctx, d.cfg, src, src.Regions[0])
		if err != nil {
			warn(err.Error())
			continue
		}
		got, err := cwmetrics.Daily(ctx, api, []string{src.LogGroup}, to.AddDate(0, 0, -1), to)
		switch {
		case cwmetrics.IsAccessDenied(err):
			warn(fmt.Sprintf("source_volume_drop cannot read IncomingLogEvents of %s: add %s to the read-only role (until then this source is not judged)", src.LogGroup, cwmetrics.ActionGetMetricData))
		case err != nil:
			warn("IncomingLogEvents: " + err.Error())
		default:
			d.add(src, "volume_metrics", DoctorOK, "", fmt.Sprintf("IncomingLogEvents of %s: %.0f on %s (source_volume_drop judges this source from it)", src.LogGroup, got[src.LogGroup][to.AddDate(0, 0, -1).Format(record.DateLayout)], to.AddDate(0, 0, -1).Format(record.DateLayout)))
		}
	}
}

func (d *doctor) logs(ctx context.Context, src config.Source) {
	api, err := d.deps.CloudWatchLogs(ctx, d.cfg, src, src.Regions[0])
	if err != nil {
		d.addErr(src, "permission", err)
		return
	}
	c, err := cwlogs.New(src, d.cfg.Checks, api)
	if err != nil {
		d.add(src, "config", DoctorNG, CodeConfigInvalid, err.Error())
		return
	}
	c.SetStreamSiblings(streamSiblings(d.cfg.Sources, src))
	for _, msg := range c.LongQueries() {
		d.add(src, "config", DoctorNG, CodeConfigInvalid, msg)
	}
	c.Logger = d.deps.Logger
	c.Now = func() time.Time { return d.now }
	if d.deps.Sleep != nil {
		c.Sleep = d.deps.Sleep
	}
	// ロググループの存在 (名前の前方一致で引き、完全一致を探す)
	out, err := api.DescribeLogGroups(ctx, &cwl.DescribeLogGroupsInput{LogGroupNamePrefix: aws.String(src.LogGroup)})
	if err != nil {
		d.addErr(src, "log_group", wrapAction(err, cwlogs.ActionDescribeLogGroups))
		return
	}
	found := false
	for _, g := range out.LogGroups {
		if aws.ToString(g.LogGroupName) == src.LogGroup {
			found = true
			c.SetLogGroup(g) // 作成時刻と保持期間で問い合わせ範囲を判定する (cwlogs.queryRange)
		}
	}
	if !found {
		d.add(src, "log_group", DoctorNG, collect.CodeLogGroupMissing, src.LogGroup+" が "+src.Regions[0]+" に無い")
		d.hintLast(LogsGuideCollect)
		return
	}
	d.add(src, "log_group", DoctorOK, "", src.LogGroup+" ("+src.Regions[0]+")")

	prof := c.Profile()
	hygiene := d.cfg.Checks.LogHygiene.Covers(src.ID)

	// クエリのテンプレートが Insights に受け付けられるか。決定: 集計だけでなく、サンプル (FORMAT_MISMATCH 時) と doctor 自身のクエリも検査する。
	// 決定 (ADR 0050): format: text のソースは行を解釈しないので、解釈率とサンプルのクエリ (生の行を引く) は流さない。log_hygiene のクエリの構文だけを確かめる
	queries := map[string]string{}
	if prof.Yields != "" {
		queries["lines"] = cwlogs.LinesQuery(prof)
		queries["sample"] = cwlogs.SampleQuery(prof, cwlogs.SampleLines)
		queries["doctor"] = cwlogs.DoctorQuery(prof, DoctorSampleLines)
		if q, ok := cwlogs.StreamsQuery(prof); ok {
			queries["streams"] = q
		}
	}
	for n, q := range c.Queries() {
		queries[n] = q
	}
	// 一覧の問い合わせ (count_suspect。ADR 0069 の 4 節) は結果の値 (一覧の IP) から文を作る。文書用の IP で同じ形の文を作って検査する
	if l := d.cfg.IPList; l != nil && l.CountSuspect != nil && src.Format == config.FormatWAFv2 {
		if q := c.DoctorListedQuery(); q != "" {
			queries["waf_listed"] = q
		}
	}
	if hygiene {
		if _, _, err := cwlogs.HygieneQuery(src, d.cfg.Checks.LogHygiene); err != nil {
			d.add(src, "queries", DoctorNG, collect.CodeQueryInvalid, err.Error())
			return
		}
	}
	if len(queries) == 0 {
		d.add(src, "queries", DoctorWarn, "", "format: text のソースだが、checks.log_hygiene.sources に無い (か kinds が空): どのチェックにも読まれない")
		return
	}
	names := make([]string, 0, len(queries))
	for n := range queries {
		names = append(names, n)
	}
	sort.Strings(names)
	var bad []string
	for _, n := range names {
		if err := c.Validate(ctx, queries[n], d.now.Add(-time.Minute), d.now); err != nil {
			ce := collect.Classify(src.ID, "", err)
			// 決定 (ADR 0053): 権限の拒否はどのクエリでも同じなので、permission の 1 行にまとめ、残りのクエリと解釈率は試さない。
			// log_group が ok でここだけ拒否されるのは、ロールに action が無いか、ロールがこのロググループを読ませない
			// (AllowedLogGroupNames に無い・DeniedLogGroupNames にある。ADR 0053・0062) とき
			if ce.Code == collect.CodeAccessDenied {
				action := ce.Action
				if action == "" {
					action = cwlogs.ActionStartQuery
				}
				d.add(src, "permission", DoctorNG, ce.Code, fmt.Sprintf(
					"%s が拒否された (%s): ロールに action が無いか、ロールがこのロググループを読ませない設定 (readonly-role.yaml の AllowedLogGroupNames に無い・DeniedLogGroupNames にある)。"+
						"AllowedLogGroupNames に無いなら、中身の種類を確かめてから arata config role-params の値でスタックを更新する。DeniedLogGroupNames にあるなら、このソースを sources から外す: %v",
					action, src.LogGroup, ce.Err))
				return
			}
			bad = append(bad, n)
			d.add(src, "queries", DoctorNG, ce.Code, n+": "+ce.Err.Error())
		}
	}
	if len(bad) == 0 {
		d.add(src, "queries", DoctorOK, "", fmt.Sprintf("%d 本のクエリを Insights が受理 (%s)", len(names), strings.Join(names, ", ")))
	}

	// 解釈率: 直近 100 行を形式プロファイルで解釈する
	if prof.Yields != "" {
		rows, err := c.Query(ctx, cwlogs.DoctorQuery(prof, DoctorSampleLines), d.now.Add(-d.window), d.now)
		if err != nil {
			d.addErr(src, "match_rate", err)
		} else {
			d.matchRate(src, prof, rows)
		}
		d.streams(ctx, src, c)
	}
	if prof.RequestLines() {
		d.requests(ctx, src, c)
		if d.cfg.Checks.RateLimitedIP.CountsUsers(src.ID) {
			d.ipUsers(ctx, src, c)
		}
	}
	if src.PathRules() != nil {
		d.pathIDs(ctx, src, c)
	}
	if src.Yields == config.YieldsHTTPUser {
		d.userOnlyRecords(src)
	}
	daily := 0.0
	if prof.Yields == record.KindWAFAction {
		daily = d.wafCost(ctx, src, c)
		d.wafResources(ctx, src)
		d.wafLabels(ctx, src)
		d.wafCookies(src)
		d.wafExcludeRules(ctx, src)
		if c.ClientCovered() {
			d.clientShare(ctx, src, c)
		}
	}
	if hygiene {
		d.hygieneCost(src, daily)
	}
	if src.Yields == config.YieldsHTTPAccess && d.cfg.Checks.SignupBurst.CountsPaths(src.ID) {
		d.signupCost(src)
	}
	if src.Yields == config.YieldsHTTPAccess && d.cfg.Checks.EndpointDeniedSpike.Covers(src.ID) {
		d.deniedCost(src)
	}
	// A (user_activity。ADR 0098 の 5 節): user_inactive_access・user_multi_source (ADR 0099)・trap_hit (ADR 0106) か、signup の行で数える signup_burst のソース
	if d.cfg.Checks.UserInactiveAccess.Covers(src.ID) || d.cfg.Checks.UserMultiSource.Covers(src.ID) || d.cfg.Checks.TrapHit.Covers(src.ID) || d.cfg.Checks.SignupBurst.CountsLines(src.ID) {
		d.partCost(src, "activity_cost", "user_activity (user_inactive_access・user_multi_source・trap_hit・signup_burst の signup の行)", record.KindHTTPUserActivity, record.KindHTTPSignup)
	}
	// write_ip (ADR 0154): 利用者を読まないソースの、番号の無い書き込みを送り元で数える 1 本。時の単位で続きから読む
	if d.cfg.Checks.WriteIPSource(src) {
		d.partCost(src, "write_ip_cost", "write_ip (write_repeat・long_activity の subjects: [ip]。番号の無い書き込み)", record.KindHTTPUserActivity)
	}
	// client_mix (client_mismatch。ADR 0100 の 7 節): wafv2 のソースの 5 本目のクエリ。時の単位で続きから読む
	if prof.Yields == record.KindWAFAction && d.cfg.Checks.ClientMismatch.Covers(src.ID) && len(d.cfg.Checks.ClientMismatch.Families) > 0 {
		d.partCost(src, "client_cost", "client_mix (client_mismatch)", record.KindWAFClient)
	}
	// signup_waf (ADR 0106 の 3 節): wafv2 のソースに足す 1 本。時の単位で続きから読む (1 日に 1 日分)
	if prof.Yields == record.KindWAFAction && d.cfg.Checks.SignupWAF.Enabled(src.ID) {
		d.partCost(src, "signup_waf_cost", "signup_waf (signup_burst の JA4・signup_waf_risk・login_waf_risk・trap_hit の入口・user_id_enumeration の query_ids)", record.KindWAFSignup)
	}
	// D (dest_rows。ADR 0117 の 10 節): dest_fanout のソースに足す 1 本。時の単位で続きから読む (1 日に 1 日分)
	if d.cfg.Checks.DestFanout.Covers(src.ID) {
		d.partCost(src, "dest_cost", "dest_rows (dest_fanout。送り元ごとの宛先の数)", record.KindHTTPDest)
	}
	// user_id_hours (ADR 0164): 日次の U2 の代わりに、時の単位で続きから読む (1 日に 1 日分)
	if d.cfg.Checks.CountsUserIDHours(src) {
		d.partCost(src, "user_ids_cost", "user_id_hours (user_id_enumeration.hourly。日次の user_ids の代わり)", record.KindHTTPUserIDs)
	}
}

// signupCost は signup_burst の B (ADR 0098 の 5 節) の読み取りの費用を出す。
//
// 決定: B は時の単位で続きから読む (読んだ時を読み直さない) ので、何回 run しても 1 日に読むのは 1 日分 (+ request_lines の余白)。
// 費用はプロファイルの数や間隔では増えない。ロググループの量は測らない (hygieneCost と同じ)。max_scan_gb が無ければ warn
func (d *doctor) signupCost(src config.Source) {
	d.partCost(src, "signup_cost", "signup_burst", record.KindHTTPSignup)
}

// deniedCost は endpoint_denied_spike の束の拒否の行 (ADR 0112 の 3 節) の読み取りの費用を出す。
//
// 決定: 行はクエリ B に足す。signup_burst の path_sources にもあるソースは B が既に流れているので、クエリも読む量も増えない
// (行の上限 10,000 を登録の行と分け合う)。それ以外のソースは B を新しく 1 本読む (signup_cost と同じ形)
// endpoint_error_spike の 5xx の行 (ADR 0145) も同じクエリに足すだけなので、費用の行は分けない
func (d *doctor) deniedCost(src config.Source) {
	name, rows := "endpoint_denied_spike", "束の拒否の行"
	if d.cfg.Checks.CountsErrors(src.ID) {
		name, rows = "endpoint_denied_spike・endpoint_error_spike", "束の拒否と 5xx の行"
	}
	if d.cfg.Checks.SignupBurst.CountsPaths(src.ID) {
		d.add(src, "endpoint_denied_cost", DoctorOK, "", name+": signup_burst と同じクエリ B (signup_paths) に"+rows+"を足す。クエリの本数も読む量も増えない (行の上限 10,000 を登録の行と分け合う)")
		return
	}
	d.partCost(src, "endpoint_denied_cost", name+" (クエリ B。signup_paths)", record.KindHTTPDenied)
}

// partCost は時の部品で続きから読むクエリ (B・A) の費用の行。kinds のどれかを要るプロファイルが読む。
func (d *doctor) partCost(src config.Source, item, name string, kinds ...record.Kind) {
	var by []string
	for _, p := range sortedProfiles(d.cfg) {
		for _, k := range kinds {
			if d.profileNeeds(d.cfg.Profiles[p], k) {
				by = append(by, p)
				break
			}
		}
	}
	detail := name + ": "
	status := DoctorOK
	if len(by) == 0 {
		detail += "このクエリを要るチェックを入れたプロファイルが無い (読まれない)"
	} else {
		unit, perDay := "1 時間", 24
		if src.PartLength() == 15*time.Minute {
			unit, perDay = "15 分", 96 // ADR 0101 の 4 節。読む量はほぼ同じで、本数が 4 倍
		}
		detail += fmt.Sprintf("%s の run と collect --incremental が、読み終えた部品を %sずつ 1 本で読む (1 日 %d 本。読んだ部品は読み直さない)。何回 run しても 1 日に読むのは 1 日分。"+
			"初めての run は窓の始まりの日の頭から読む (Logs Insights の東京の単価 %.4f USD/GB)", strings.Join(by, "・"), unit, perDay, InsightsUSDPerGB)
	}
	if src.MaxScanGB <= 0 {
		status = DoctorWarn
		detail += "。max_scan_gb が未設定: 上限なしで読む。設定する"
	} else {
		detail += fmt.Sprintf("。max_scan_gb %.0f は 1 回の収集の全部のクエリ (形式の集計と、時の部品で読むクエリ) の合計に効く", src.MaxScanGB)
	}
	d.add(src, item, status, "", detail)
}

// userOnlyRecords は、http_user だけを出すソース (yields: http_user。ADR 0075) を、どのプロファイルの run が引くかを出す。
// 決定: http_access のチェックはこのソースを引かないので、records: [http_user] か http_user を要るチェックのあるプロファイルが無ければ、
// 何も集まらない。設定としては正しいので ng にせず warn にする (arata collect で引くことはできる)。
func (d *doctor) userOnlyRecords(src config.Source) {
	names := make([]string, 0, len(d.cfg.Profiles))
	for name := range d.cfg.Profiles {
		names = append(names, name)
	}
	sort.Strings(names)
	var by []string
	for _, name := range names {
		prof := d.cfg.Profiles[name]
		var why []string
		for _, r := range prof.Records {
			if r == config.YieldsHTTPUser {
				why = append(why, "records: "+r)
			}
		}
		if d.profileNeeds(prof, record.KindHTTPUser) {
			why = append(why, "http_user を要るチェック")
		}
		if len(why) > 0 {
			by = append(by, name+" ("+strings.Join(why, "、")+")")
		}
	}
	if len(by) == 0 {
		d.add(src, "records", DoctorWarn, "", "yields: http_user のソースを、どのプロファイルの run も引かない (http_access のチェックは引かない)。"+
			"ユーザー ID と auth の日次の集計を貯めるなら、daily のプロファイルに records: [http_user] を書く")
		return
	}
	d.add(src, "records", DoctorOK, "", "http_user だけを出すソース。引くプロファイル: "+strings.Join(by, ", "))
}

// hygieneCost は log_hygiene の読み取りの費用を出す (ADR 0050)。そのチェックを入れたプロファイルの run ごとに 1 本、範囲は run の窓。
//
// 決定: ロググループの量はここでは測らない (測るには 1 日分を読む費用がかかる)。wafv2 のソースは wafCost が測った 1 日の量 (daily。バイト) から見積もる。
// それ以外は単価だけを示す。max_scan_gb が無ければ warn (上限なしで読むことを暗黙にしない)。
func (d *doctor) hygieneCost(src config.Source, daily float64) {
	var parts []string
	perRunMax := 0.0
	for _, name := range sortedProfiles(d.cfg) {
		prof := d.cfg.Profiles[name]
		if !d.profileNeeds(prof, record.KindLogHygiene) || prof.Window <= 0 {
			continue
		}
		part := fmt.Sprintf("%s: run ごとに 1 本、範囲 %.0f 日", name, prof.Window.Hours()/24)
		if daily > 0 {
			gb := daily / 1e9 * prof.Window.Hours() / 24
			perRunMax = math.Max(perRunMax, gb)
			part += fmt.Sprintf(" (約 %.2f GB、約 %.2f USD)", gb, gb*InsightsUSDPerGB)
		}
		parts = append(parts, part)
	}
	detail := "log_hygiene: "
	if len(parts) == 0 {
		detail += "log_hygiene を入れたプロファイルが無い (読まれない)"
	} else {
		detail += strings.Join(parts, "、") + fmt.Sprintf("。範囲のログを 1 回読む (Logs Insights の東京の単価 %.4f USD/GB。1 GB で約 %.3f USD)。値は引かず、種類ごとの行数だけを受け取る", InsightsUSDPerGB, InsightsUSDPerGB)
	}
	status := DoctorOK
	switch {
	case src.MaxScanGB <= 0:
		status = DoctorWarn
		detail += "。max_scan_gb が未設定: 上限なしで読む。設定する"
	case perRunMax > src.MaxScanGB:
		status = DoctorWarn
		detail += fmt.Sprintf("。max_scan_gb %.0f が 1 回の見積もり %.2f GB より小さい: QUERY_LIMIT で失敗し、前回の指摘が維持される", src.MaxScanGB, perRunMax)
	default:
		detail += fmt.Sprintf("。max_scan_gb %.0f (超えたら失敗にして前回の指摘を維持する)", src.MaxScanGB)
	}
	d.add(src, "cost", status, "", detail)
}

func (d *doctor) matchRate(src config.Source, prof cwlogs.Profile, rows []map[string]string) {
	total, matched := len(rows), 0
	var samples []string
	for _, r := range rows {
		if cwlogs.Matched(prof, r) {
			matched++
		} else if src.SampleLines && len(samples) < cwlogs.SampleLines {
			samples = append(samples, cwlogs.MaskSample(r["@message"]))
		}
	}
	if total == 0 {
		d.add(src, "match_rate", DoctorWarn, "", fmt.Sprintf("直近 %s に行が無い (stream_prefix とロググループを確認)", d.window))
		d.hintLast(LogsGuideVerify)
		return
	}
	rate := float64(matched) / float64(total)
	detail := fmt.Sprintf("%.2f (%d/%d 行、閾値 %.2f、形式 %s)", rate, matched, total, src.ExpectedMatchRate, src.Format)
	if rate < src.ExpectedMatchRate {
		d.res.Rows = append(d.res.Rows, DoctorRow{Source: src.ID, Kind: src.Kind, Item: "match_rate", Status: DoctorNG, Code: collect.CodeFormatMismatch, Detail: detail, Samples: samples,
			Hint: logsGuideHint(LogsGuidePitfalls)})
		return
	}
	d.add(src, "match_rate", DoctorOK, "", detail)
}

// requests は request_lines のソースの、行をリクエスト単位にまとめた結果を出す (ADR 0051)。
// 解釈率のクエリ (2 段の stats) を直近 --window に 1 本流す (生ログは引かない)。
//
// 決定: まとめられた割合が閾値未満・鍵の取り違え (request_id の異なりの数が最初の行の数の半分未満) は run と同じく ng (FORMAT_MISMATCH)。
// 行の種類ごとの当たった数を出し、1 行も当たらない種類があれば warn にする (設定を書いた LLM が、当たらない行の種類を見て直せる)。
// 同じ request_id の使い回し・タグの無い最初の行があるときも warn (数は壊れないが、項目が混ざる・集計に入らないリクエストがある)。
func (d *doctor) requests(ctx context.Context, src config.Source, c *cwlogs.Collector) {
	before := c.Scanned()
	s, err := c.RequestSummary(ctx, d.now.Add(-d.window), d.now)
	if err != nil {
		d.addErr(src, "requests", err)
		return
	}
	st := s.Stats
	if st.Total == 0 {
		d.add(src, "requests", DoctorWarn, "", fmt.Sprintf("直近 %s に request_id の付いた行が無い (request.id の正規表現とロググループを確認)", d.window))
		d.hintLast(LogsGuideVerify)
		return
	}
	rate, _ := st.CompleteRate()
	var kinds, missing, loose, drift []string
	for _, k := range s.Kinds {
		kinds = append(kinds, fmt.Sprintf("%s=%d", k.Name, k.Lines))
		if k.Lines == 0 {
			missing = append(missing, k.Name)
		}
		if k.Loose < 0 {
			continue
		}
		loose = append(loose, fmt.Sprintf("%s=%d", k.Name, k.Loose))
		// 決定 (ADR 0098 の 1 節): 緩い形が設定に当たった数を 10 行を超え、かつ 1 割を超えて上回れば、アプリの書式の変化に設定が追いついていない。
		// 緩い形は利用者の入力にも当たるので、小さな差は warn にしない
		if diff := k.Loose - k.Lines; diff > 10 && diff*10 > k.Loose {
			drift = append(drift, fmt.Sprintf("%s (緩い形 %d、当たった %d)", k.Name, k.Loose, k.Lines))
		}
	}
	rc := requestCoverage(&st)
	detail := fmt.Sprintf("まとめられた割合 %.2f (%d/%d リクエスト、閾値 %.2f)、最初の行 %d、ステータスあり %d、request_id の使い回し %d、タグの無い最初の行 %d。"+
		"行の種類: %s。取れている項目: %s。スキャン %.1f MB (直近 %s の 1 本分。run は 1 回に %d 本)",
		rate, st.Complete, st.Total, st.Expected, st.Starts, st.WithStatus, st.Reused, st.StartsUntagged,
		strings.Join(kinds, ", "), strings.Join(c.Profile().Fields(), ", "), (c.Scanned()-before)/1e6, d.window, c.QueryCount())
	if len(loose) > 0 {
		detail += "。アプリの行の緩い形 (決まった書き出しを含む行): " + strings.Join(loose, ", ")
	}
	switch cwlogs.RequestProblem(st) {
	case cwlogs.RequestProblemID:
		d.add(src, "requests", DoctorNG, collect.CodeFormatMismatch,
			fmt.Sprintf("request_id の異なりの数 %d が最初の行の数 %d の半分未満。request.id が別の角括弧 (時刻・ホスト名など) を拾っているか、同じ ID が大量に使い回されている。", st.Total, st.Starts)+detail)
		d.hintLast(LogsGuidePitfalls)
		return
	case cwlogs.RequestProblemComplete:
		d.add(src, "requests", DoctorNG, collect.CodeFormatMismatch, detail)
		d.hintLast(LogsGuidePitfalls)
		return
	}
	// ユーザー ID と auth の行 (ADR 0052)
	if rc.Users != nil {
		detail += "。" + rc.Users.Summary(rc.Starts)
	}
	if rc.Auth != nil {
		detail += "。" + rc.Auth.Summary()
	}
	// ADR 0098 の 1 節: state と登録の行 (report の coverage.formats と同じ 1 行)
	if rc.Users != nil && rc.Users.WithState != nil {
		detail += "。" + rc.Users.StatesSummary()
	}
	if rc.Signups != nil {
		detail += "。" + rc.Signups.Summary()
	}
	if rc.Traps != nil {
		detail += "。" + rc.Traps.Summary()
	}
	if rc.Suspensions != nil {
		detail += "。" + rc.Suspensions.Summary()
	}
	var warns []string
	if u := rc.Users; u != nil {
		// 決定 (ADR 0051 の 4 節): debug_sql は取れていても warn を出し続ける (誤設定に頼る取り方で、直されれば予告なく 0 件になる)
		if u.From == config.UserIDFromDebugSQL {
			warns = append(warns, "request.user_id の from: debug_sql は消えうる取り方 (本番の debug のログは誤設定で、直されれば予告なく 0 件になる。"+
				"debug のログは秘密や個人の値を含み得るので、arata のために残さない)。アプリに actor の行を足して app_line へ移す (arata help ai user_id)")
		}
		if u.WithUser == 0 {
			warns = append(warns, "ユーザー ID の付いたリクエストが 0 件 (この状態の run では、ユーザー ID の要るチェックは skip される。"+
				"request.user_id の正規表現と、アプリがその行を出しているかを確認)")
		}
	}
	if (rc.Users != nil && rc.Users.Invalid > 0) || (rc.Auth != nil && rc.Auth.Invalid > 0) || (st.Signups != nil && st.Signups.Invalid > 0) || (st.Traps != nil && st.Traps.Invalid > 0) ||
		(st.Suspensions != nil && st.Suspensions.Invalid > 0) {
		warns = append(warns, "ユーザー ID・auth・signup・trap・suspension の行の、形に合わない値を捨てた (種類・state・手段は小文字と _、ID は英数字・_・- の 64 文字まで。メールアドレスなどは ID にしない)")
	}
	if len(drift) > 0 {
		warns = append(warns, "設定の正規表現に当たらないアプリの行がある: "+strings.Join(drift, ", ")+
			" (アプリの行の書式が変わったか、正規表現が狭い。CloudWatch Logs で緩い形の行を見て、設定を直す。arata help ai user_id)")
	}
	if a := st.Auth; a != nil && a.ViaUnknown > 0 {
		warns = append(warns, fmt.Sprintf("auth の知らない手段 (other に寄せた) の成功が %d 件 (アプリが新しい手段を出している。arata の数える手段は password・remember・otp・oauth・app・reset・signup・confirm・other)", a.ViaUnknown))
	}
	if t := st.Traps; t != nil && t.Unknown > 0 {
		warns = append(warns, fmt.Sprintf("罠の行の知らない結果・種類 (other に寄せた) が %d 件 (アプリが新しい値を出している。arata の数える結果は lock・record・skip、種類は form・path・api・id。other の結果は record と同じ medium で報告する)", t.Unknown))
	}
	if s := st.Suspensions; s != nil && s.Unknown > 0 {
		warns = append(warns, fmt.Sprintf("凍結の行の知らない action・操作者の種類 (other に寄せた) が %d 件 (アプリが新しい値を出している。arata の数える action は lock・release、種類は admin・api_key・system)", s.Unknown))
	}
	// 決定 (ADR 0106 の 1 節・2 節): 罠が凍結を言ったのに凍結の行が無いのは、アプリの側の凍結の失敗か、行の出し忘れ
	if s := st.Suspensions; s != nil && s.LockWithoutSuspension != nil && *s.LockWithoutSuspension > 0 {
		warns = append(warns, fmt.Sprintf("罠の lock なのに、同じ要求に凍結の行 (suspension action=lock by=system:…) が無い要求が %d 件 (アプリの凍結の失敗か、凍結の行の出し忘れ。"+
			"アプリの運用者に、その時刻の罠の当たりと凍結の処理を確かめてもらう)", *s.LockWithoutSuspension))
	}
	if len(missing) > 0 {
		warns = append(warns, "当たらない行の種類: "+strings.Join(missing, ", "))
	}
	if st.Reused > 0 {
		warns = append(warns, "同じ request_id に最初の行が複数ある (項目が混ざる。件数は減らない)")
	}
	if st.StartsUntagged > 0 {
		warns = append(warns, "request_id の付かない最初の行がある (リクエストにまとめられず、集計に入らない)")
	}
	if len(warns) > 0 {
		d.add(src, "requests", DoctorWarn, "", detail+"。"+strings.Join(warns, "。"))
		return
	}
	d.add(src, "requests", DoctorOK, "", detail)
}

// pathIDs は path_ids (パスの型の規則。ADR 0071 の 2 節・0087) で作った型の数と、1 日に 1 人の利用者しか触らなかった型を出す (クエリを 1 本流す)。
//
// 決定: 名前・ログイン名をパスに使う位置 (templates に :id として書き足すべき位置) は規則で見分けられないので、
// 「1 人しか触らなかった型」を手がかりに出す (名前の区間は利用者ごとに違う)。例は先頭 5 件で、2 人以上が触った型の同じ位置にある値だけを残し、ほかの区間は長さだけにする。
// 型が 1 つも無い・結果が行の上限に当たったときは warn。1 人しか触らなかった型があるだけでは warn にしない (ふだんの、あまり使われない画面でも起きる)。
// streams は stream_prefix のあるソースで、接頭辞の外のストリームに形式に合う行があるかを、接頭辞 (最初の `/` まで) ごとに見る (ADR 0097)。
// collect の STREAM_PREFIX_OUTSIDE は外の行の数だけを知らせるので、名前はここで示す。窓のロググループ全体を 1 本で読む。
func (d *doctor) streams(ctx context.Context, src config.Source, c *cwlogs.Collector) {
	q, ok := cwlogs.StreamsQuery(c.Profile())
	if !ok {
		return
	}
	rows, err := c.Query(ctx, q, d.now.Add(-d.window), d.now)
	if err != nil {
		d.addErr(src, "stream_prefix", err)
		return
	}
	out, unknown := cwlogs.OutsideStreams(c.Profile(), rows)
	// 決定: 判別できない接頭辞 (stream_prefix の一部の名前) が残るときは「無い」と言わない (ok にしない)
	switch {
	case len(out) > 0:
		detail := fmt.Sprintf("直近 %s、stream_prefix (%s) の外のストリームに形式に合う行がある (集めていない): %s。"+
			"ストリームの名前が変わった (実行環境の移行など) なら、stream_prefix を直すか、その接頭辞を読むソースを足す",
			d.window, src.StreamPrefix, headList(out))
		if len(unknown) > 0 {
			detail += "。ほかに外か判別できない接頭辞: " + headList(unknown)
		}
		d.add(src, "stream_prefix", DoctorWarn, codes.StreamPrefixOutside, detail)
	case len(unknown) > 0:
		d.add(src, "stream_prefix", DoctorWarn, "", fmt.Sprintf(
			"直近 %s、stream_prefix (%s) の外か判別できない接頭辞に、形式に合う行がある: %s (名前が stream_prefix の途中で終わる・1 段が 128 文字を超える)。"+
				"collect の STREAM_PREFIX_OUTSIDE (outside_matched) で外の行の数を見る", d.window, src.StreamPrefix, headList(unknown)))
	default:
		d.add(src, "stream_prefix", DoctorOK, "", fmt.Sprintf("直近 %s、stream_prefix (%s) の外のストリームに形式に合う行は無い", d.window, src.StreamPrefix))
	}
}

// headList は接頭辞の一覧の表示 (5 個まで)。
func headList(l []cwlogs.StreamHead) string {
	var parts []string
	for i, s := range l {
		if i == 5 {
			parts = append(parts, fmt.Sprintf("ほか %d", len(l)-5))
			break
		}
		parts = append(parts, fmt.Sprintf("%s %d 行", s.Head, s.Matched))
	}
	return strings.Join(parts, ", ")
}

func (d *doctor) pathIDs(ctx context.Context, src config.Source, c *cwlogs.Collector) {
	before := c.Scanned()
	s, err := c.PathTemplates(ctx, d.now.Add(-d.window), d.now)
	if err != nil {
		d.addErr(src, "path_ids", err)
		return
	}
	if s == nil {
		return
	}
	withID, requests := 0, int64(0)
	for _, t := range s.Templates {
		if strings.Contains(t.Template, pathids.ID) {
			withID++
		}
		requests += t.Requests
	}
	what := "要求"
	if s.Users {
		what = "ログインした要求"
	}
	detail := fmt.Sprintf("直近 %s の%s %d 件、型 %d (ID を含む %d)", d.window, what, requests, len(s.Templates), withID)
	if s.Users {
		detail += fmt.Sprintf("。1 日に 1 人の利用者しか触らなかった型 %d", s.SingleUser())
		if ex := s.SingleUserExamples(5); len(ex) > 0 {
			detail += " (例: " + strings.Join(ex, ", ") + "。<n> は伏せた区間の長さ)"
		}
		detail += "。名前・ログイン名・メールアドレスをパスに使う位置なら、templates に :id として書く (書けば値を持ち帰らない)"
	} else {
		detail += "。ユーザー ID を読まないソースなので、1 人しか触らなかった型は数えない"
	}
	detail += fmt.Sprintf("。スキャン %.1f MB (直近 %s の 1 本分)", (c.Scanned()-before)/1e6, d.window)
	switch {
	case len(s.Templates) == 0:
		d.add(src, "path_ids", DoctorWarn, "", fmt.Sprintf("直近 %s に型を作れる要求が無い (path のある行が無いか、/ で始まらない)。", d.window)+detail)
	case s.Truncated:
		d.add(src, "path_ids", DoctorWarn, "", detail+fmt.Sprintf("。結果が行の上限 (%d) に当たった: 件数の少ない型が欠けている。--window を短くして確かめる", cwlogs.MaxRows))
	default:
		d.add(src, "path_ids", DoctorOK, "", detail)
	}
}

// checks は各プロファイルのチェックのうち、設定のせいで何も見ないもの (設定が空・必要なレコードを出すソースが無い) を警告する。
// 決定 (ADR 0118): 判定は run・config check と同じ IdleChecks。行に CHECK_IDLE の code を付ける。
func (d *doctor) checks() {
	for _, u := range slices.Concat(UnknownChecks(d.cfg, d.deps.Registry), MinSeverityStateChecks(d.cfg, d.deps.Registry), TrialProblems(d.cfg, d.deps.Registry), WatchlistProblems(d.cfg, d.deps.Registry)) {
		d.res.Rows = append(d.res.Rows, DoctorRow{Source: "-", Kind: "-", Item: "check", Status: DoctorNG, Code: CodeConfigInvalid, Detail: u})
	}
	if unused := UnusedChecks(d.cfg, d.deps.Registry); len(unused) > 0 {
		d.res.Rows = append(d.res.Rows, DoctorRow{Source: "-", Kind: "-", Item: "check", Status: DoctorWarn, Code: CodeCheckUnused,
			Detail: fmt.Sprintf("どのプロファイルにも入っていない (実行されない): %s", strings.Join(unused, ", "))})
	}
	for _, ic := range IdleChecks(d.cfg, d.deps.Registry) {
		d.res.Rows = append(d.res.Rows, DoctorRow{Source: "-", Kind: "-", Item: "check", Status: DoctorWarn, Code: CodeCheckIdle,
			Detail: fmt.Sprintf("%s は skip される: %s (profile %s)", ic.Check, ic.Reason, strings.Join(ic.Profiles, ", ")), Hint: logsGuideHint(LogsGuideChecks)})
	}
}

// WriteTable は人向けの表を書く。
func (r *DoctorResult) WriteTable(w io.Writer) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SOURCE\tKIND\tITEM\tSTATUS\tCODE\tDETAIL")
	for _, row := range r.Rows {
		code := row.Code
		if code == "" {
			code = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", row.Source, row.Kind, row.Item, row.Status, code, row.Detail)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	for _, row := range r.Rows {
		for _, s := range row.Samples {
			fmt.Fprintf(w, "  %s: 解釈できなかった行の例: %s\n", row.Source, s)
		}
	}
	// 足りない記録の案内 (同じものは 1 回。出た順)
	seen := map[string]bool{}
	for _, row := range r.Rows {
		if row.Hint != "" && !seen[row.Hint] {
			seen[row.Hint] = true
			fmt.Fprintf(w, "  記録の集め方: %s\n", row.Hint)
		}
	}
	fmt.Fprintf(w, "\n必要な IAM action: %s\n", strings.Join(r.RequiredActions, ", "))
	for _, a := range r.RequiredActions {
		if a == account.ActionGenerateCredentialReport {
			fmt.Fprintf(w, "  (%s だけは書き込み系: 認証情報レポートの生成のみ。拒否されても 4 時間以内に生成済みのレポートがあれば使う)\n", a)
		}
	}
	if len(r.StoreActions) > 0 {
		fmt.Fprintf(w, "ストアのバケットに必要な IAM action (監査対象の読み取りロールとは別): %s\n", strings.Join(r.StoreActions, ", "))
	}
	ng, warn := 0, 0
	for _, row := range r.Rows {
		switch row.Status {
		case DoctorNG:
			ng++
		case DoctorWarn:
			warn++
		}
	}
	fmt.Fprintf(w, "結果: ng %d / warn %d\n", ng, warn)
	return nil
}

// ErrDoctorProblems は doctor が ng を見つけたことを表す (終了コード 2)。
var ErrDoctorProblems = errors.New("doctor found problems")

// UnknownChecks は profiles の checks に書かれた、この版に無いチェックの名前 (「profile hourly: unknown check "x"」。プロファイル名・チェック名の順)。
// doctor と config check が同じ規則で使う (run は実行するプロファイルについて同じことを確かめて CONFIG_INVALID で止まる)。
func UnknownChecks(cfg *config.Config, reg *checks.Registry) []string {
	profiles := make([]string, 0, len(cfg.Profiles))
	for p := range cfg.Profiles {
		profiles = append(profiles, p)
	}
	sort.Strings(profiles)
	var out []string
	for _, pname := range profiles {
		for _, name := range cfg.Profiles[pname].ExpandChecks(reg.Defaults()) {
			if _, ok := reg.Get(name); !ok {
				out = append(out, fmt.Sprintf("profile %s: unknown check %q", pname, name))
			}
		}
	}
	return out
}

// LongQueries は、組み上げると Logs Insights の文の上限を超える、利用者ごとのチェックのクエリ (U1・U2。cwlogs.LongQueries) の説明。
// config check が AWS に繋がずに確かめる (doctor はソースの行に、run はそのソースの誤りとして出す)。
func LongQueries(cfg *config.Config) []string {
	var out []string
	for _, src := range cfg.Sources {
		if src.Kind != config.KindCloudWatchLogs {
			continue
		}
		c, err := cwlogs.New(src, cfg.Checks, nil)
		if err != nil {
			continue // 形式の誤りは設定の読み込みが先に止める
		}
		c.SetStreamSiblings(streamSiblings(cfg.Sources, src))
		out = append(out, c.LongQueries()...)
	}
	return out
}

// MinSeverityStateChecks は、重大度の下限 (min_severity) を書いたプロファイルに入っている state 型のチェック (ADR 0082)。
// 「profile hourly: min_severity: state check "x"」の形。doctor と config check が同じ規則で使う (run は実行するプロファイルについて CONFIG_INVALID で止まる)。
func MinSeverityStateChecks(cfg *config.Config, reg *checks.Registry) []string {
	profiles := make([]string, 0, len(cfg.Profiles))
	for p := range cfg.Profiles {
		profiles = append(profiles, p)
	}
	sort.Strings(profiles)
	var out []string
	for _, pname := range profiles {
		p := cfg.Profiles[pname]
		if p.MinSeverity == "" {
			continue
		}
		for _, name := range p.ExpandChecks(reg.Defaults()) {
			if c, ok := reg.Get(name); ok && !checks.FloorAllows(c, p.MinSeverity) {
				out = append(out, fmt.Sprintf("profile %s: min_severity: state check %q (only event checks can be used with min_severity)", pname, name))
			}
		}
	}
	return out
}

// TrialProblems は、試しの検査 (profiles.<名前>.trial。ADR 0168) に書けない物。run・doctor・config check が同じ規則で使う。
func TrialProblems(cfg *config.Config, reg *checks.Registry) []string {
	var out []string
	for _, name := range cfg.ProfileNames() {
		out = append(out, trialProblems(name, cfg.Profiles[name], reg)...)
	}
	return out
}

func trialProblems(profile string, p config.Profile, reg *checks.Registry) []string {
	var out []string
	in := p.ExpandChecks(reg.Defaults())
	for i, name := range p.Trial {
		bad := func(reason string) { out = append(out, fmt.Sprintf("profile %s: trial: %q %s", profile, name, reason)) }
		c, ok := reg.Get(name)
		switch {
		case !ok || !slices.Contains(in, name):
			bad("is not in checks of this profile (write the name in both)")
		case slices.Contains(p.Trial[:i], name):
			bad("is written twice")
		case c.Mode() != checks.ModeEvent:
			// 観測を渡さないと、前からの指摘を解消してしまう (min_severity と同じ。ADR 0082)
			bad("is a state check (only event checks can be on trial)")
		}
	}
	return out
}
