package checks

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// 窓は appWindow [10-20 09:00, 10-21 09:00) なので評価する日は 10-20 と 10-21。過去は 10-20 の前日から 30 日 (09-20〜10-19)。

type activitySeed struct {
	st *store.Dir
	t  *testing.T
}

func (a activitySeed) put(date, metric, arn, v string, n float64) {
	a.t.Helper()
	if err := a.st.UpsertMetric(context.Background(), record.Metric{Date: date, Source: "trail", From: record.KindTrailEvent,
		Metric: metric, Key: record.ActivityKey(arn, v), Value: n}); err != nil {
		a.t.Fatal(err)
	}
}

// source は date に arn が prefix から events 件 (うち書き込み writes 件) 使われたことを入れる。
func (a activitySeed) source(date, arn, prefix string, events, writes float64) {
	a.put(date, record.MetricPrincipalSource, arn, prefix, events)
	if writes > 0 {
		a.put(date, record.MetricPrincipalSourceWrites, arn, prefix, writes)
	}
}

// history は 09-20〜10-19 の days 日 (10-19 から遡って) に、毎日 prefix から書き込み 1 件 (region) を入れる。
func (a activitySeed) history(arn, prefix, region string, days int) {
	for i := 0; i < days; i++ {
		d := time.Date(2026, 10, 19-i, 0, 0, 0, 0, time.UTC).Format(record.DateLayout)
		a.source(d, arn, prefix, 10, 1)
		a.put(d, record.MetricPrincipalWriteRegion, arn, region, 1)
	}
}

func (a activitySeed) principal(arn string, kind record.PrincipalKind, first time.Time, status string, ips ...string) {
	a.t.Helper()
	if err := a.st.UpsertPrincipalSeen(context.Background(), record.PrincipalSeen{ARN: arn, Kind: kind, FirstTime: first, Time: first, Count: 1}, status); err != nil {
		a.t.Fatal(err)
	}
	for _, ip := range ips {
		if err := a.st.UpsertPrincipalSeen(context.Background(), record.PrincipalSeen{ARN: arn, Kind: kind, IP: ip, FirstTime: now.Add(-2 * time.Hour), Time: now.Add(-time.Hour), Count: 1}, status); err != nil {
			a.t.Fatal(err)
		}
	}
}

func newSourceCheck() PrincipalNewSource {
	c := config.DefaultChecks()
	return PrincipalNewSource{Config: c.PrincipalNewSource, AccessDenied: c.AccessDenied}
}

const newSourceAllowlist = `
principals:
  - arn_pattern: arn:aws:iam::123456789012:role/example-ci-*
    dynamic_source: true
  - arn: arn:aws:iam::123456789012:role/example-approved
source_ips:
  - cidr: 192.0.2.0/24
    note: 本社
`

func TestPrincipalNewSource(t *testing.T) {
	st := newStore(t)
	a := activitySeed{st: st, t: t}
	old := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	const (
		alice    = "arn:aws:iam::123456789012:user/alice"
		deploy   = "arn:aws:iam::123456789012:role/example-deploy"
		ci       = "arn:aws:iam::123456789012:role/example-ci-runner"
		ciBusy   = "arn:aws:iam::123456789012:role/example-ci-busy"
		ops      = "arn:aws:iam::123456789012:user/example-ops"
		scanner  = "arn:aws:iam::123456789012:role/example-scanner"
		stranger = "arn:aws:iam::123456789012:role/example-unknown"
		fresh    = "arn:aws:iam::123456789012:role/example-approved"
		dormant  = "arn:aws:iam::123456789012:user/example-dormant"
		office   = "arn:aws:iam::123456789012:user/example-office"
		v6       = "arn:aws:iam::123456789012:user/example-v6"
		fn       = "arn:aws:iam::123456789012:role/example-fn"
		fnBusy   = "arn:aws:iam::123456789012:role/example-fn-busy"
	)
	const home, day1, day2 = "203.0.113.0/24", "2026-10-20", "2026-10-21"
	coverage(t, st, 30)
	// alice: いつもの /24 の別の IP は新しくない。新しい /24 から読み取りと書き込み 1 件 → low
	a.principal(alice, record.PrincipalUser, old, store.PrincipalBaseline, "198.51.100.7", "203.0.113.99")
	a.history(alice, home, "ap-northeast-1", 30)
	a.source(day1, alice, home, 5, 0)
	a.source(day2, alice, "198.51.100.0/24", 3, 1)
	a.put(day2, record.MetricPrincipalWriteRegion, alice, "ap-northeast-1", 1)
	// deploy: 新しい送信元からの書き込みが 2 日で計 6 件 (min_writes 5 以上) → medium
	a.principal(deploy, record.PrincipalAssumedRole, old, store.PrincipalApproved)
	a.history(deploy, home, "ap-northeast-1", 30)
	a.source(day1, deploy, "198.51.100.0/24", 4, 3)
	a.source(day2, deploy, "198.51.100.0/24", 4, 3)
	// ci (dynamic_source): 新しい送信元だけ (low) は出さない
	a.principal(ci, record.PrincipalAssumedRole, old, store.PrincipalApproved)
	a.history(ci, home, "ap-northeast-1", 30)
	a.source(day2, ci, "198.51.100.0/24", 3, 1)
	// ci-busy (dynamic_source): 書き込みが多ければ medium は出す
	a.principal(ciBusy, record.PrincipalAssumedRole, old, store.PrincipalApproved)
	a.history(ciBusy, home, "ap-northeast-1", 30)
	a.source(day2, ciBusy, "198.51.100.0/24", 20, 10)
	// ops: いつもの送信元から、初めてのリージョンで書き込み → medium
	a.principal(ops, record.PrincipalUser, old, store.PrincipalBaseline)
	a.history(ops, home, "ap-northeast-1", 30)
	a.source(day2, ops, home, 5, 2)
	a.put(day2, record.MetricPrincipalWriteRegion, ops, "us-west-2", 2)
	// scanner: 新しい送信元 + 同じ窓で拒否の急増 (access_denied) → high
	a.principal(scanner, record.PrincipalAssumedRole, old, store.PrincipalBaseline)
	a.history(scanner, home, "ap-northeast-1", 30)
	a.source(day2, scanner, "198.51.100.0/24", 30, 0)
	d := &deniedSeed{st: st, t: t}
	d.put(scanner, record.PrincipalAssumedRole, now.Add(-2*time.Hour), "AccessDenied", "198.51.100.9", apis("iam", 6)...)
	// stranger: 未承認の主体は new_principal が扱う
	a.principal(stranger, record.PrincipalAssumedRole, old, store.PrincipalUnknown)
	a.source(day2, stranger, "198.51.100.0/24", 3, 3)
	// fresh: 過去 30 日の間に現れたばかりの主体 (過去の活動が無い) は、すべてが初めてなので報告しない
	a.principal(fresh, record.PrincipalAssumedRole, time.Date(2026, 10, 15, 0, 0, 0, 0, time.UTC), store.PrincipalApproved)
	a.source(day2, fresh, "198.51.100.0/24", 3, 3)
	a.put(day2, record.MetricPrincipalWriteRegion, fresh, "ap-northeast-1", 3)
	// dormant: 30 日以上使われていなかった主体が新しい送信元から使われた → low (dormant)
	a.principal(dormant, record.PrincipalUser, old, store.PrincipalBaseline)
	a.source(day2, dormant, "198.51.100.0/24", 1, 0)
	// office: 新しい /24 でも allowlist の source_ips の内なら新しい送信元にしない
	a.principal(office, record.PrincipalUser, old, store.PrincipalBaseline)
	a.history(office, home, "ap-northeast-1", 30)
	a.source(day2, office, "192.0.2.0/24", 3, 3)
	// v6: /48 で比べる
	a.principal(v6, record.PrincipalUser, old, store.PrincipalBaseline)
	a.history(v6, "2001:db8:1::/48", "ap-northeast-1", 30)
	a.source(day2, v6, "2001:db8:2::/48", 1, 0)
	// fn / fn-busy: サービス (Lambda など) が引き受けるロールは送信元が毎回変わるので dynamic_source と同じ扱い (low は出さない、medium 以上は出す)
	for i, role := range []string{fn, fnBusy} {
		a.principal(role, record.PrincipalAssumedRole, old, store.PrincipalBaseline)
		a.history(role, home, "ap-northeast-1", 30)
		if err := st.InsertEvent(context.Background(), record.TrailEvent{EventID: fmt.Sprintf("svc-assume-%d", i), Time: now.Add(-10 * 24 * time.Hour), Source: "trail",
			Name: "AssumeRole", EventSource: "sts.amazonaws.com", PrincipalARN: "lambda.amazonaws.com", PrincipalKind: record.PrincipalService, ReadOnly: true,
			Data: map[string]any{"role_arn": role}}); err != nil {
			t.Fatal(err)
		}
	}
	a.source(day2, fn, "198.51.100.0/24", 3, 1)
	a.source(day2, fnBusy, "198.51.100.0/24", 30, 8)

	al, err := allowlist.Parse([]byte(newSourceAllowlist))
	if err != nil {
		t.Fatal(err)
	}
	obs, err := newSourceCheck().Evaluate(context.Background(), st, appWindow, al)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Severity{alice: Low, deploy: Medium, ciBusy: Medium, ops: Medium, scanner: High, dormant: Low, v6: Low, fnBusy: Medium}
	if fmt.Sprint(bySev(obs)) != fmt.Sprint(want) {
		t.Fatalf("severities:\n got  %v\n want %v", bySev(obs), want)
	}
	got := obsByKey(obs)
	al1 := got[alice]
	if fmt.Sprint(al1.Data["new_sources"]) != "[map[events:3 first_time:2026-10-21T07:00:00Z ips:[198.51.100.7] last_time:2026-10-21T08:00:00Z prefix:198.51.100.0/24 writes:1]]" || al1.Data["new_regions"] != nil ||
		!strings.Contains(al1.Summary, "198.51.100.0/24") {
		t.Fatalf("alice: %+v %s", al1.Data, al1.Summary)
	}
	if got[deploy].Data["writes_from_new_sources"] != 6.0 || !strings.Contains(fmt.Sprint(got[deploy].Data["reasons"]), "writes") {
		t.Fatalf("deploy: %+v", got[deploy].Data)
	}
	if got[ciBusy].Data["dynamic_source"] != true {
		t.Fatalf("ci-busy: %+v", got[ciBusy].Data)
	}
	if got[fnBusy].Data["service_assumed"] != true {
		t.Fatalf("fn-busy: %+v", got[fnBusy].Data)
	}
	if fmt.Sprint(got[ops].Data["new_regions"]) != "[map[region:us-west-2 writes:2]]" || got[ops].Data["new_sources"] != nil || !strings.Contains(got[ops].Summary, "us-west-2") {
		t.Fatalf("ops: %+v %s", got[ops].Data, got[ops].Summary)
	}
	if got[scanner].Data["access_denied"] != true || !strings.Contains(got[scanner].Summary, "拒否") {
		t.Fatalf("scanner: %+v %s", got[scanner].Data, got[scanner].Summary)
	}
	if got[dormant].Data["active_in_baseline"] != false {
		t.Fatalf("dormant: %+v", got[dormant].Data)
	}
	if fmt.Sprint(got[v6].Data["new_sources"]) != "[map[events:1 prefix:2001:db8:2::/48 writes:0]]" {
		t.Fatalf("v6: %+v", got[v6].Data)
	}
	for _, o := range obs {
		if o.Data["baseline_days_with_data"] != 30 {
			t.Fatalf("baseline days: %+v", o.Data)
		}
	}
}

// 導入直後 (arata が CloudTrail を収集し終えた過去日が min_baseline_days 未満) は報告しない。
// 判定は収集済みの範囲で行い、活動の有無では行わない (操作の少ないアカウントほど検知できない、を避ける)。
func TestPrincipalNewSourceWarmup(t *testing.T) {
	st := newStore(t)
	a := activitySeed{st: st, t: t}
	const alice = "arn:aws:iam::123456789012:user/alice"
	a.principal(alice, record.PrincipalUser, time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC), store.PrincipalBaseline)
	a.history(alice, "203.0.113.0/24", "ap-northeast-1", 30) // 活動は毎日あるが、収集の記録 (run) が足りない
	a.source("2026-10-21", alice, "198.51.100.0/24", 30, 30)
	coverage(t, st, 14)
	eval := func() []Observation {
		t.Helper()
		obs, err := newSourceCheck().Evaluate(context.Background(), st, appWindow, &allowlist.List{})
		if err != nil {
			t.Fatal(err)
		}
		return obs
	}
	if obs := eval(); len(obs) != 0 {
		t.Fatalf("warmup must not report: %+v", obs)
	}
	coverage(t, st, 15)
	if obs := eval(); len(obs) != 1 || obs[0].Severity != Medium || obs[0].Data["baseline_days_with_data"] != 15 {
		t.Fatalf("after warmup: %+v", obs)
	}
}

// 30 日を収集し終えていて活動が 7 日しか無い (操作の少ない) アカウントでも、新しいリージョンの書き込みを報告する。
// 収集済みで日次集計の無い日は「活動なし」。
func TestPrincipalNewSourceQuietAccount(t *testing.T) {
	st := newStore(t)
	a := activitySeed{st: st, t: t}
	const ops = "arn:aws:iam::123456789012:user/example-ops"
	a.principal(ops, record.PrincipalUser, time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC), store.PrincipalBaseline)
	a.history(ops, "203.0.113.0/24", "ap-northeast-1", 7)
	a.source("2026-10-21", ops, "203.0.113.0/24", 2, 2)
	a.put("2026-10-21", record.MetricPrincipalWriteRegion, ops, "us-west-2", 2)
	// init は 30 日を 2 回に分けて収集した (1 回目は途中で止まり done_until まで)。失敗した run は数えない
	collectedRun(t, st, "init", time.Date(2026, 9, 20, 0, 0, 0, 0, time.UTC), time.Date(2026, 10, 20, 0, 0, 0, 0, time.UTC), "partial",
		map[string]any{TrailCollectedStat: true, "done_until": "2026-10-05T00:00:00Z"})
	collectedRun(t, st, "init", time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC), time.Date(2026, 10, 20, 0, 0, 0, 0, time.UTC), "ok", trailOK())
	collectedRun(t, st, "daily", time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 10, 2, 0, 0, 0, 0, time.UTC), "failed", trailOK())
	c := newSourceCheck()
	obs, err := c.Evaluate(context.Background(), st, appWindow, &allowlist.List{})
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 1 || obs[0].Severity != Medium || obs[0].Data["baseline_days_with_data"] != 30 || fmt.Sprint(obs[0].Data["new_regions"]) != "[map[region:us-west-2 writes:2]]" {
		t.Fatalf("obs: %+v", obs)
	}
	// CloudTrail を引かない run (weekly)・CloudTrail の収集に失敗した run・日次集計を出す前の版の run (印が無い) は収集済みに数えない。
	// 版を上げた既存のストアで、日次集計の無い過去を「活動なし」とみなして全部を新しいとしないため
	st2 := newStore(t)
	a2 := activitySeed{st: st2, t: t}
	a2.principal(ops, record.PrincipalUser, time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC), store.PrincipalBaseline)
	a2.source("2026-10-21", ops, "198.51.100.0/24", 2, 2)
	a2.put("2026-10-21", record.MetricPrincipalWriteRegion, ops, "us-west-2", 2)
	collectedRun(t, st2, "init", time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC), "ok", map[string]any{"records": 10})
	for d := 0; d < 5; d++ {
		collectedRun(t, st2, "weekly", time.Date(2026, 9, 20+7*d, 0, 0, 0, 0, time.UTC), time.Date(2026, 9, 27+7*d, 0, 0, 0, 0, time.UTC), "ok", nil)
	}
	for d := 1; d < 20; d++ {
		collectedRun(t, st2, "daily", time.Date(2026, 10, d, 0, 0, 0, 0, time.UTC), time.Date(2026, 10, d+1, 0, 0, 0, 0, time.UTC), "partial", map[string]any{TrailCollectedStat: false})
	}
	if obs, err := c.Evaluate(context.Background(), st2, appWindow, &allowlist.List{}); err != nil || len(obs) != 0 {
		t.Fatalf("runs without the mark must not count: %+v %v", obs, err)
	}
}

// 主体の活動の日次集計と秘匿値の読み取りの events を足しても、既存のチェック (日次集計を読む login_bruteforce・probe_paths・
// waf_block_trend・waf_review を含む) の結果は変わらない (ADR 0027)。
func TestActivityDoesNotAffectExistingChecks(t *testing.T) {
	st := newStore(t)
	a := activitySeed{st: st, t: t}
	coverage(t, st, 30)
	const alice = "arn:aws:iam::123456789012:user/alice"
	a.principal(alice, record.PrincipalUser, time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC), store.PrincipalBaseline, "198.51.100.7")
	a.history(alice, "203.0.113.0/24", "ap-northeast-1", 30)
	a.source("2026-10-21", alice, "198.51.100.0/24", 100, 100)
	a.put("2026-10-21", record.MetricPrincipalWriteRegion, alice, "us-west-2", 50)
	s := &secretSeed{st: st, t: t}
	for i := 0; i < 30; i++ {
		s.secret(alice, record.PrincipalUser, now.Add(-time.Hour), fmt.Sprintf("prod/s%02d", i))
	}
	al, err := allowlist.Parse([]byte("principals:\n  - arn: " + alice + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	reg := NewRegistry()
	for _, name := range reg.Names() {
		if name == "principal_new_source" || name == "secret_access" {
			continue
		}
		c, _ := reg.Get(name)
		obs, err := c.Evaluate(context.Background(), st, appWindow, al)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(obs) != 0 {
			t.Errorf("%s must not react to activity metrics or secret reads: %+v", name, obs)
		}
	}
	// 新しい 2 つは鳴る (前提の確認)
	for _, name := range []string{"principal_new_source", "secret_access"} {
		c, _ := reg.Get(name)
		if obs, err := c.Evaluate(context.Background(), st, appWindow, al); err != nil || len(obs) != 1 {
			t.Errorf("%s: %+v %v", name, obs, err)
		}
	}
}

// サービスが引き受けるロールでは、実行環境の下回りの書き込み (logs:CreateLogGroup・logs:CreateLogStream) を新しい送信元の書き込みに数えない (ADR 0083)。
// ほかの書き込み・新しいリージョン・access_denied との相関、IAM ユーザーとサービスが引き受けないロールの判定は変えない。
// 下回りの件数の metric の無い日 (足す前の版で集めた日) は 0 として扱う (今までと同じ判定)。
func TestPrincipalNewSourceRuntimeWrites(t *testing.T) {
	st := newStore(t)
	a := activitySeed{st: st, t: t}
	old := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	const (
		fnLogs   = "arn:aws:iam::123456789012:role/example-fn-logs"
		fnMixed  = "arn:aws:iam::123456789012:role/example-fn-mixed"
		fnOld    = "arn:aws:iam::123456789012:role/example-fn-old"
		fnRegion = "arn:aws:iam::123456789012:role/example-fn-region"
		fnDenied = "arn:aws:iam::123456789012:role/example-fn-denied"
		user     = "arn:aws:iam::123456789012:user/alice"
		role     = "arn:aws:iam::123456789012:role/example-deploy"
	)
	const home, newPrefix, day1, day2 = "203.0.113.0/24", "198.51.100.0/24", "2026-10-20", "2026-10-21"
	coverage(t, st, 30)
	runtime := func(date, arn, prefix string, n float64) {
		a.put(date, record.MetricPrincipalSourceRuntimeWrites, arn, prefix, n)
	}
	for i, r := range []string{fnLogs, fnMixed, fnOld, fnRegion, fnDenied} {
		a.principal(r, record.PrincipalAssumedRole, old, store.PrincipalBaseline)
		a.history(r, home, "ap-northeast-1", 30)
		if err := st.InsertEvent(context.Background(), record.TrailEvent{EventID: fmt.Sprintf("svc-assume-rt-%d", i), Time: now.Add(-10 * 24 * time.Hour), Source: "trail",
			Name: "AssumeRole", EventSource: "sts.amazonaws.com", PrincipalARN: "lambda.amazonaws.com", PrincipalKind: record.PrincipalService, ReadOnly: true,
			Data: map[string]any{"role_arn": r}}); err != nil {
			t.Fatal(err)
		}
	}
	// fnLogs: 新しい送信元からの書き込みは下回りの 22 件だけ → 数えると 0 件で low。サービスのロールの low は出さない
	a.source(day1, fnLogs, newPrefix, 77, 11)
	runtime(day1, fnLogs, newPrefix, 11)
	a.source(day2, fnLogs, newPrefix, 77, 11)
	runtime(day2, fnLogs, newPrefix, 11)
	// fnMixed: 下回り 22 件 + ほかの書き込み 8 件 → 8 件 (min_writes 5 以上) で medium
	a.source(day2, fnMixed, newPrefix, 100, 30)
	runtime(day2, fnMixed, newPrefix, 22)
	// fnOld: 下回りの件数の metric が無い日 (足す前の版で集めた日) は 0 として扱う → 今までどおり medium
	a.source(day2, fnOld, newPrefix, 154, 22)
	// fnRegion: 下回りの書き込みでも、初めてのリージョンでの書き込みは medium (new_region は変えない)
	a.source(day2, fnRegion, newPrefix, 10, 2)
	runtime(day2, fnRegion, newPrefix, 2)
	a.put(day2, record.MetricPrincipalWriteRegion, fnRegion, "us-west-2", 2)
	// fnDenied: 下回りの書き込みだけでも、同じ窓で拒否の急増があれば high (相関は変えない)
	a.source(day2, fnDenied, newPrefix, 30, 22)
	runtime(day2, fnDenied, newPrefix, 22)
	d := &deniedSeed{st: st, t: t}
	d.put(fnDenied, record.PrincipalAssumedRole, now.Add(-2*time.Hour), "AccessDenied", "198.51.100.9", apis("iam", 6)...)
	// user / role: IAM ユーザーとサービスが引き受けないロールは差し引かない → medium
	for _, p := range []struct {
		arn  string
		kind record.PrincipalKind
	}{{user, record.PrincipalUser}, {role, record.PrincipalAssumedRole}} {
		a.principal(p.arn, p.kind, old, store.PrincipalBaseline)
		a.history(p.arn, home, "ap-northeast-1", 30)
		a.source(day2, p.arn, newPrefix, 154, 22)
		runtime(day2, p.arn, newPrefix, 22)
	}

	obs, err := newSourceCheck().Evaluate(context.Background(), st, appWindow, &allowlist.List{})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Severity{fnMixed: Medium, fnOld: Medium, fnRegion: Medium, fnDenied: High, user: Medium, role: Medium}
	if fmt.Sprint(bySev(obs)) != fmt.Sprint(want) {
		t.Fatalf("severities:\n got  %v\n want %v", bySev(obs), want)
	}
	got := obsByKey(obs)
	for arn, w := range map[string]struct {
		reasons  string
		writes   float64
		excluded any
	}{
		fnMixed:  {"[new_source new_source_writes]", 30, 22.0},
		fnOld:    {"[new_source new_source_writes]", 22, nil},
		fnRegion: {"[new_source new_region]", 2, 2.0},
		fnDenied: {"[new_source access_denied]", 22, 22.0},
		user:     {"[new_source new_source_writes]", 22, nil},
		role:     {"[new_source new_source_writes]", 22, nil},
	} {
		o := got[arn]
		if fmt.Sprint(o.Data["reasons"]) != w.reasons || o.Data["writes_from_new_sources"] != w.writes || o.Data["runtime_writes_excluded"] != w.excluded {
			t.Errorf("%s: %+v", arn, o.Data)
		}
	}
	if !strings.Contains(got[fnMixed].Summary, "書き込み 30 件") || !strings.Contains(got[fnMixed].Summary, "22 件") {
		t.Errorf("fnMixed summary: %s", got[fnMixed].Summary)
	}
}

// 拒否で high にするのは、拒否が新しい送信元から出たとき (ADR 0192)。見分けられないときは high のまま。
func TestPrincipalNewSourceDeniedOrigin(t *testing.T) {
	const home, other, role = "203.0.113.5", "198.51.100.9", "arn:aws:iam::123456789012:role/example-scanner"
	type want struct {
		sev   Severity
		known bool
		text  string
	}
	high := want{High, false, "新しい送信元からの拒否を含む"}
	unknown := want{High, false, "拒否の送信元は分からない"}
	low := want{Low, true, "は、いつもの送信元から"}
	for name, tc := range map[string]struct {
		denied   map[string]int // IP → 拒否の種類の数
		writes   float64
		region   bool
		expected bool // 新しい送信元からの拒否 (s3) を想定済みにする
		want     want
	}{
		"全部が新しい送信元":             {denied: map[string]int{other: 6}, want: high},
		"いつもの送信元に 1 件だけ混ざる":     {denied: map[string]int{home: 20, other: 1}, want: high},
		"もう 1 つの新しい送信元だけ":       {denied: map[string]int{"192.0.2.77": 6}, want: high},
		"日次集計に無い送信元":            {denied: map[string]int{home: 20, "2001:db8:b::1": 1}, want: high},
		"全部がいつもの送信元":            {denied: map[string]int{home: 6}, want: low},
		"同じ /24 の別の IP":         {denied: map[string]int{"203.0.113.250": 6}, want: low},
		"既知リストの送信元":             {denied: map[string]int{"2001:db8:a::8": 6}, want: low},
		"IP が分からない":             {denied: map[string]int{"": 6}, want: unknown},
		"IP が分からない物といつもの送信元":    {denied: map[string]int{"": 6, home: 1}, want: low},
		"IP が分からない物と新しい送信元 1 件": {denied: map[string]int{"": 6, other: 1}, want: high},
		"IP の形でない":              {denied: map[string]int{home: 6, "example": 1}, want: unknown},
		"いつもの送信元 + 書き込み":        {denied: map[string]int{home: 6}, writes: 9, want: want{Medium, true, low.text}},
		"いつもの送信元 + 新しいリージョン":    {denied: map[string]int{home: 6}, region: true, want: want{Medium, true, low.text}},
		"新しい送信元 1 件 + 書き込み":     {denied: map[string]int{home: 6, other: 1}, writes: 9, want: high},
		"新しい送信元 1 件 + 新しいリージョン": {denied: map[string]int{home: 6, other: 1}, region: true, want: high},
		"新しい送信元からは想定済みの拒否だけ":    {denied: map[string]int{home: 6}, expected: true, want: low},
		"IPv6 の書き方の IPv4 (新しい)": {denied: map[string]int{home: 6, "::ffff:198.51.100.9": 1}, want: high},
	} {
		t.Run(name, func(t *testing.T) {
			st := newStore(t)
			a, d := activitySeed{st: st, t: t}, &deniedSeed{st: st, t: t}
			coverage(t, st, 30)
			a.principal(role, record.PrincipalAssumedRole, time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC), store.PrincipalBaseline, other)
			a.history(role, "203.0.113.0/24", "ap-northeast-1", 30)
			a.source("2026-10-21", role, "198.51.100.0/24", 30, tc.writes)
			a.source("2026-10-21", role, "192.0.2.0/24", 1, 0)
			if tc.region {
				a.put("2026-10-21", record.MetricPrincipalWriteRegion, role, "us-west-2", 1)
			}
			yaml := "source_ips:\n  - cidr: 2001:db8:a::/48\n    note: 本社\n"
			if tc.expected {
				yaml += "principals:\n  - arn: " + role + "\n    note: 点検\n    expected_denied: [\"s3:*\"]\n"
				d.put(role, record.PrincipalAssumedRole, now.Add(-2*time.Hour), "AccessDenied", other, apis("s3", 3)...)
			}
			for ip, n := range tc.denied {
				d.put(role, record.PrincipalAssumedRole, now.Add(-2*time.Hour), "AccessDenied", ip, apis("iam", n)...)
			}
			al, err := allowlist.Parse([]byte(yaml))
			if err != nil {
				t.Fatal(err)
			}
			obs, err := newSourceCheck().Evaluate(context.Background(), st, appWindow, al)
			if err != nil || len(obs) != 1 {
				t.Fatal(err, obs)
			}
			o := obs[0]
			if o.Severity != tc.want.sev || (o.Data["access_denied_from_known_sources"] == true) != tc.want.known || o.Data["access_denied"] != true ||
				strings.Contains(fmt.Sprint(o.Data["reasons"]), reasonAccessDenied) == tc.want.known || !strings.Contains(o.Summary, tc.want.text) {
				t.Errorf("%s %s\n%+v", o.Severity, o.Summary, o.Data)
			}
			for _, w := range []string{"UTC の 2026-10-20〜2026-10-21", "UTC の 10-20 09:00〜10-21 09:00"} { // 送信元を数えた日と、拒否を数えた窓
				if !strings.Contains(o.Summary, w) {
					t.Errorf("見出しに %q が無い: %s", w, o.Summary)
				}
			}
		})
	}
}

// 拒否の IP が多くても、新しい送信元からの 1 件を見落とさない (#447)。
// 拒否の送信元は access_denied の data の ips から読む。この一覧に上限を付けると、落ちた IP の分だけ黙って high が消えるので、ここで止める。
// 上限を付けるなら、先に principal_new_source を、data を通さず全部の IP を受け取る形に直す。
func TestPrincipalNewSourceManyDeniedIPs(t *testing.T) {
	const role = "arn:aws:iam::123456789012:role/example-scanner"
	for name, other := range map[string]string{"並びの先頭": "198.51.100.9", "並びの末尾": "2001:db8:ffff::1"} {
		t.Run(name, func(t *testing.T) {
			st := newStore(t)
			a, d := activitySeed{st: st, t: t}, &deniedSeed{st: st, t: t}
			coverage(t, st, 30)
			a.principal(role, record.PrincipalAssumedRole, time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC), store.PrincipalBaseline)
			a.history(role, "2001:db8:1::/48", "ap-northeast-1", 30)
			prefix, _ := record.SourcePrefix(other)
			a.source("2026-10-21", role, prefix, 1, 0)
			const usual = 1000
			for i := range usual {
				d.put(role, record.PrincipalAssumedRole, now.Add(-time.Hour), "AccessDenied", fmt.Sprintf("2001:db8:1::%x", i+1), apis("iam", 6)[i%6])
			}
			eval := func() Observation {
				t.Helper()
				obs, err := newSourceCheck().Evaluate(context.Background(), st, appWindow, &allowlist.List{})
				if err != nil || len(obs) != 1 {
					t.Fatal(err, obs)
				}
				return obs[0]
			}
			if o := eval(); o.Severity != Low || o.Data["access_denied_from_known_sources"] != true { // 前提: いつもの送信元だけなら上がらない
				t.Fatalf("%s %+v", o.Severity, o.Data)
			}
			d.put(role, record.PrincipalAssumedRole, now.Add(-2*time.Hour), "AccessDenied", other, "iam:List00")
			if o := eval(); o.Severity != High {
				t.Errorf("%d 個のいつもの IP に混ざった、新しい送信元の拒否を見落とした: %s %s", usual, o.Severity, o.Summary)
			}
		})
	}
}

// 前に high で知らせた指摘は、下がっても知らせ直さない。後で新しい送信元からの拒否が出たら上がる。
func TestPrincipalNewSourceDeniedOriginDiff(t *testing.T) {
	obs := func(sev Severity) []Observation {
		return []Observation{{Check: "principal_new_source", Key: "arn:aws:iam::123456789012:role/example-scanner", Severity: sev, Summary: string(sev),
			Data: map[string]any{}, Fingerprint: fingerprint(sev, nil, "198.51.100.0/24", "")}}
	}
	for _, tc := range []struct {
		name     string
		before   Severity
		after    Severity
		resolved bool
		class    Class
		sev      string
	}{
		{"開いた high が下がる", High, Medium, false, ClassStillOpen, "high"},
		{"片付けた high が下がる", High, Low, true, ClassSettled, "high"},
		{"開いた medium が上がる", Medium, High, false, ClassChanged, "high"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := newStore(t)
			n := 0
			p := DiffParams{Check: "principal_new_source", Mode: ModeEvent, Window: appWindow, Now: now, NewID: func() string { n++; return fmt.Sprintf("f%d", n) }}
			res, err := Diff(context.Background(), st, p, obs(tc.before))
			if err != nil || len(res) != 1 {
				t.Fatal(err, res)
			}
			f := res[0].Finding
			f.ReportedAt = now
			if tc.resolved {
				f.Status, f.SettledEvidence, f.SettledAt = store.FindingResolved, f.Evidence, now
			}
			if err := st.UpsertFinding(context.Background(), f); err != nil {
				t.Fatal(err)
			}
			p.Now = now.Add(time.Hour)
			res, err = Diff(context.Background(), st, p, obs(tc.after))
			if err != nil || len(res) != 1 || res[0].Class != tc.class || res[0].Finding.Severity != tc.sev {
				t.Errorf("%v %+v", err, res)
			}
		})
	}
}

// 時刻は、その日の最初・最後と分かるときだけ出す。
func TestUsedTimes(t *testing.T) {
	day := time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC)
	ip := func(first, last time.Duration) store.PrincipalIP {
		return store.PrincipalIP{FirstSeen: day.Add(first), LastSeen: day.Add(last)}
	}
	for name, tc := range map[string]struct {
		ips         []store.PrincipalIP
		first, last time.Time
	}{
		"2 つの IP":   {[]store.PrincipalIP{ip(3*time.Hour, 4*time.Hour), ip(time.Hour, 2*time.Hour)}, day.Add(time.Hour), day.Add(4 * time.Hour)},
		"前から居る IP":  {[]store.PrincipalIP{ip(3*time.Hour, 4*time.Hour), ip(-time.Hour, 2*time.Hour)}, time.Time{}, day.Add(4 * time.Hour)},
		"最後が後ろの IP": {[]store.PrincipalIP{ip(time.Hour, 2*time.Hour), ip(3*time.Hour, 4*time.Hour)}, day.Add(time.Hour), day.Add(4 * time.Hour)},
		"次の日も使った":   {[]store.PrincipalIP{ip(0, 24*time.Hour)}, day, time.Time{}},
		"記録が無い":     {nil, time.Time{}, time.Time{}},
	} {
		if first, last := usedTimes(tc.ips, day, day.AddDate(0, 0, 1)); !first.Equal(tc.first) || !last.Equal(tc.last) {
			t.Errorf("%s: %v %v", name, first, last)
		}
	}
}

// 守る規則: 過去に無い送信元 (読めない値を含む) が 1 つでも混ざれば「いつもの送信元」にしない。並び順に依らず、上げるか上げないかは同じ。
func FuzzDeniedOrigin(f *testing.F) {
	for _, s := range []string{"203.0.113.5", "203.0.113.5,198.51.100.9", "", "::ffff:203.0.113.5", "example,203.0.113.5", "2001:db8:1::1", "203.0.113.5%eth0"} {
		f.Add(s)
	}
	past := map[string]bool{"203.0.113.0/24": true, "2001:db8:1::/48": true}
	f.Fuzz(func(t *testing.T, s string) {
		ips := strings.Split(s, ",")
		all := true
		for _, ip := range ips {
			p, ok := record.SourcePrefix(ip)
			all = all && ok && past[p]
		}
		got := deniedOrigin(ips, past, &allowlist.List{})
		if (got == deniedFromKnown) != all {
			t.Fatalf("%q: %s", s, got)
		}
		slices.Reverse(ips)
		if back := deniedOrigin(ips, past, &allowlist.List{}); (back == deniedFromKnown) != (got == deniedFromKnown) {
			t.Fatalf("%q: %s / %s", s, got, back)
		}
	})
}
