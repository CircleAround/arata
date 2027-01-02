package scaffold

import (
	"bytes"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/CircleAround/arata/internal/allowlist"

	"github.com/CircleAround/arata/internal/checks"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/jsonschema/schematest"
	"github.com/CircleAround/arata/schemas"
)

var update = flag.Bool("update", false, "ゴールデンファイルを更新する")

// TestGenerateGolden は雛形の YAML を固定する。チェックや既定値を変えたら差分を確かめて -update する。
func TestGenerateGolden(t *testing.T) {
	got := Generate(checks.NewRegistry(), "111122223333")
	p := filepath.Join("testdata", "config.yaml")
	if *update {
		if err := os.WriteFile(p, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("%v (run with -update to create)", err)
	}
	if string(want) != string(got) {
		t.Fatalf("template differs from golden (review, then `go test ./internal/scaffold -update`):\n%s", got)
	}
}

// TestGenerateLoads は雛形をそのまま読み込んで Validate が通り、全チェックがどれかのプロファイルに入っていることを確かめる。
func TestGenerateLoads(t *testing.T) {
	reg := checks.NewRegistry()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, Generate(reg, config.AuditAccountNone), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	used := map[string]bool{}
	for _, prof := range cfg.Profiles {
		for _, c := range prof.Checks {
			if strings.HasPrefix(c, "default-") {
				t.Fatalf("template must not use %s", c)
			}
			used[c] = true
		}
	}
	for _, n := range reg.Names() {
		if !used[n] {
			t.Errorf("check %s is in no profile", n)
		}
	}
	// CloudTrail (ふだん使わないリージョンを含む) と週次用のアカウント単位のソースを有効にし、cost-anomaly (有料) と cloudwatch-logs はコメントの例だけ
	var kinds []string
	for _, s := range cfg.Sources {
		kinds = append(kinds, s.Kind)
	}
	if strings.Join(kinds, ",") != "cloudtrail-lookup,cloudtrail-unused-regions,iam-credential-report,guardduty,access-analyzer,posture" {
		t.Fatalf("sources: %v", kinds)
	}
}

// TestGenerateMatchesDefaults は雛形の checks: が config.DefaultChecks() と一致し、全パラメータが明示されていることを確かめる (ドリフト防止)。
func TestGenerateMatchesDefaults(t *testing.T) {
	var doc struct {
		Checks    map[string]map[string]any `yaml:"checks"`
		Retention map[string]string         `yaml:"retention"`
	}
	b := Generate(checks.NewRegistry(), config.AuditAccountNone)
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	for _, p := range config.DefaultChecks().Params() {
		if _, ok := doc.Checks[p.Check][p.Key]; !ok {
			t.Errorf("template lacks checks.%s.%s", p.Check, p.Key)
		}
	}
	var got config.Checks
	if err := yaml.Unmarshal(b, &struct {
		Checks *config.Checks `yaml:"checks"`
	}{&got}); err != nil {
		t.Fatal(err)
	}
	want := config.DefaultChecks()
	want.SigninSession.SessionLookback = "3d" // 既定を持たない値は、雛形に案の値を書く (noDefaultParams)
	// sign-in の口は既定を持たない。雛形が、口の定義と行を書く (ADR 0153)
	want.LoginBruteforce.Use, want.LoginBruteforce.Paths, want.LoginBruteforce.Methods = []config.UseRow{{Use: config.Names{"login"}}}, TemplateLoginPaths, []string{"POST"}
	want.DefenseEvasion.WAF = config.DefenseEvasionWAF{Detached: "high", Weakened: "high", Changed: "low", IPSets: "low"} // ADR 0180
	want.UserInactiveAccess.States = []string{"withdrawn", "suspended", "deleted"}
	want.UserInactiveAccess.SuspectIPReasons, want.UserInactiveAccess.CloudRanges = []string{"waf_block", "probe", "sign_in_failure"}, true
	want.UserInactiveAccess.RelayRanges, want.UserMultiSource.RelayRanges = true, true                                // ADR 0104
	want.UserMultiSource.HighHosting = true                                                                           // ADR 0130
	want.UserMultiSource.HighCountries, want.UserMultiSource.HighOrgs = 3, 8                                          // ADR 0129 の 7 節
	want.UserInactiveAccess.StrongIPReasons, want.UserInactiveAccess.Anonymous = []string{"waf_block", "probe"}, true // ADR 0107
	want.WAFManagedLabels.Labels = RecommendedWAFLabels                                                               // ADR 0106 の 3 節
	want.EndpointDeniedSpike.Statuses = []int{400, 401, 403, 422}                                                     // ADR 0112 の 7 節
	want.DestFanout.StrongIPReasons, want.DestFanout.Anonymous = []string{"waf_block", "probe"}, true                 // ADR 0117 の 6 節
	want.SourceVolumeDrop.Sources = config.VolumeSources{config.VolumeSourcesAll}                                     // ADR 0135 の 1 節
	want.SourceHourGap.Sources = config.VolumeSources{config.VolumeSourcesAll}                                        // ADR 0162
	want.LoginWAFRisk.AccountUpdateSeverity = "medium"                                                                // ADR 0140
	want.UserWatch.Severity, want.UserWatch.ForeignSeverity = "high", "high"                                          // ADR 0144
	want.SourceVolumeDrop.RiseRatio = 5                                                                               // ADR 0138
	want.UnusedRegionActivity.ServiceLinkedReadPrefixes = []string{"List", "Describe", "Get"}                         // ADR 0149
	if !reflect.DeepEqual(normalize(got), normalize(want)) {
		t.Fatalf("template checks differ from DefaultChecks:\n got %+v\nwant %+v", got, want)
	}
	r := config.DefaultRetention
	if doc.Retention["raw_jsonl"] != r.RawJSONLRaw || doc.Retention["runs"] != r.RunsRaw || len(doc.Retention) != 11 || doc.Retention["user_ip_days"] != "15d" || doc.Retention["ip_list"] != r.IPListRaw || doc.Retention["ip_user_days"] != r.IPUserDaysRaw ||
		doc.Retention["suspension_open"] != r.SuspensionOpenRaw {
		t.Fatalf("retention: %v", doc.Retention)
	}
}

// normalize は nil と空のスライスを同一視する (exclude_paths の既定は nil、雛形では [])。
func normalize(c config.Checks) []config.Param {
	ps := c.Params()
	for i := range ps {
		if v := reflect.ValueOf(ps[i].Value); v.Kind() == reflect.Slice && v.Len() == 0 {
			ps[i].Value = nil
		}
	}
	return ps
}

func TestDescriptions(t *testing.T) {
	for _, n := range checks.NewRegistry().Names() {
		if Descriptions[n] == "" {
			t.Errorf("Descriptions lacks %s", n)
		}
	}
	for _, p := range config.DefaultChecks().Params() {
		if paramComments[p.Check+"."+p.Key] == "" {
			t.Errorf("paramComments lacks %s.%s", p.Check, p.Key)
		}
	}
}

func TestDiff(t *testing.T) {
	reg := checks.NewRegistry()
	if items, err := Diff(Generate(reg, config.AuditAccountNone), reg); err != nil || len(items) != 0 {
		t.Fatalf("template vs itself: %v %+v", err, items)
	}
	cur := `
name: acme
store: dir:///tmp/x
sources:
  - id: trail
    kind: cloudtrail-lookup
profiles:
  daily:
    window: 24h
    checks: [default-daily, secret_access_unknown]
    overide: {}
checks:
  login_bruteforce:
    min_count: 30
    factor: 3
    methods: [POST]
  probe_paths:
    exclude_paths: []
    bogus: 1
`
	items, err := Diff([]byte(cur), reg)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, it := range items {
		got = append(got, it.Kind+" "+it.Path+" "+it.Current+"|"+it.Template)
	}
	want := []string{
		"unknown_check profiles.daily.checks secret_access_unknown|",
		"unused_check root_usage |hourly, fast, daily",
		"unused_check ecs_exec |hourly, fast, daily",
		"unused_check unknown_assume_role |hourly, fast, daily",
		"unused_check oidc_assume_role |hourly, fast, daily",
		"unused_check credential_hygiene |weekly",
		"unused_check guardduty_findings |weekly",
		"unused_check posture |weekly",
		"unused_check access_analyzer |weekly",
		"unused_check waf_review |weekly",
		"unused_check log_hygiene |weekly",
		"unused_check signup_burst |hourly, fast, daily",
		"unused_check endpoint_denied_spike |hourly, fast, daily",
		"unused_check endpoint_error_spike |hourly, fast, daily",
		"unused_check dest_fanout |hourly, fast, daily",
		"unused_check user_inactive_access |hourly, fast, daily",
		"unused_check user_multi_source |hourly, fast, daily",
		"unused_check client_mismatch |hourly, fast, daily",
		"unused_check trap_hit |hourly, fast, daily",
		"unused_check account_suspension |hourly, fast, daily",
		"unused_check waf_label_spike |hourly, fast, daily",
		"unused_check waf_rule_shift |hourly, fast, daily",
		"unused_check waf_rule_expect |hourly, fast, daily",
		"unused_check waf_collateral |hourly, fast, daily",
		"unused_check signup_waf_risk |hourly, fast, daily",
		"unused_check login_waf_risk |hourly, fast, daily",
		"unused_check user_watch |hourly, fast, daily",
		"unused_check write_repeat |hourly, fast, daily",
		"unused_check long_activity |hourly, fast, daily",
		"unused_check source_hour_gap |hourly, fast, daily",
		"unused_check login_followup |hourly, fast, daily",
		"unused_check payment_probe |hourly, fast, daily",
		"unused_check action_surge |hourly, fast, daily",
		"unused_check new_account_activity |hourly, fast, daily",
		"unused_check page_harvest |hourly, fast, daily",
		"unused_check watchlist |hourly, fast, daily",
		"unused_check watchlist_unreadable |hourly, fast, daily",
		"missing_profile profiles.hourly |root_usage, ecs_exec, unknown_assume_role, oidc_assume_role, signup_burst, endpoint_denied_spike, endpoint_error_spike, dest_fanout, user_inactive_access, user_multi_source, client_mismatch, trap_hit, account_suspension, waf_label_spike, waf_rule_shift, waf_rule_expect, waf_collateral, signup_waf_risk, login_waf_risk, user_watch, write_repeat, long_activity, source_hour_gap, login_followup, payment_probe, action_surge, new_account_activity, page_harvest, watchlist, watchlist_unreadable",
		"missing_profile profiles.fast |root_usage, ecs_exec, unknown_assume_role, oidc_assume_role, signup_burst, endpoint_denied_spike, endpoint_error_spike, dest_fanout, user_inactive_access, user_multi_source, client_mismatch, trap_hit, account_suspension, waf_label_spike, waf_rule_shift, waf_rule_expect, waf_collateral, signup_waf_risk, login_waf_risk, user_watch, write_repeat, long_activity, source_hour_gap, login_followup, payment_probe, action_surge, new_account_activity, page_harvest, watchlist, watchlist_unreadable",
		"missing_profile profiles.weekly |credential_hygiene, guardduty_findings, posture, access_analyzer, waf_review, log_hygiene",
		"param_changed checks.login_bruteforce.min_count 30|20",
		// 節のあるチェックで、書いていないパラメータ (missing_param)。節の無いチェック (secret_access など) は出さない
		"missing_param checks.login_bruteforce.endpoints |[login]", // 既定が無いので、書くまで skip (ADR 0153)
		"missing_param checks.login_bruteforce.failure_statuses |[401, 403, 422]",
		"missing_param checks.login_bruteforce.baseline_days |14",
		"missing_param checks.login_bruteforce.min_baseline_days |7",
		"missing_param checks.login_bruteforce.top_ip_min_count |5",
		"missing_param checks.login_bruteforce.shared_min_count |100",
		"missing_param checks.probe_paths.paths |[/.env, /.git/, /.aws/, /.ssh/, /wp-login.php, /wp-admin, /xmlrpc.php, /phpmyadmin, /pma, /server-status, /actuator, /config.json, /backup, /.DS_Store]",
		"missing_param checks.probe_paths.statuses |[403, 404]",
		"missing_param checks.probe_paths.baseline_days |14",
		"missing_param checks.probe_paths.factor |3",
		"missing_param checks.probe_paths.min_count |10",
		"missing_param checks.probe_paths.min_baseline_days |7",
		"missing_param checks.probe_paths.top_ip_min_count |5",
		"missing_param checks.probe_paths.hits |null",                                                            // 書くまで見ない (ADR 0181)
		"missing_param checks.defense_evasion.waf |{detached: high, weakened: high, changed: low, ip_sets: low}", // 書くまで見ない (ADR 0180)
		"missing_param checks.signin_session.session_lookback |3d",                                               // 既定が無いので節ごと無くても出す (ADR 0092)
		"missing_param checks.signin_session.near_prefix |false",                                                 // 書くまで使わない (ADR 0126)
		"missing_param checks.unused_region_activity.service_linked_read_prefixes |[List, Describe, Get]",        // 書くまで下げない (ADR 0149)
		"missing_param checks.source_volume_drop.sources |all",                                                   // 書くまで skip (ADR 0135 の 1 節)
		"missing_param checks.source_volume_drop.rise_ratio |5",                                                  // 書くまで急増を見ない (ADR 0138)
		"missing_key audit_account |\"<12 桁のアカウント ID>\" か none",
		"missing_key ip_list |active: 7d, reasons: waf_block / probe / sign_in_failure",
		"missing_key retention.user_ip_days |15d",
		"unknown_key profiles.daily.overide |",
		"unknown_key checks.login_bruteforce.methods |", // 前の書き方の鍵 (ADR 0153 で無くなった) も、知らない鍵として出る
		"unknown_key checks.probe_paths.bogus |",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got:\n%s", strings.Join(got, "\n"))
	}
	var b strings.Builder
	if err := WriteDiff(&b, items); err != nil || !strings.Contains(b.String(), "[param_changed] checks.login_bruteforce.min_count: 設定 30 / 雛形 20") {
		t.Fatalf("%v\n%s", err, b.String())
	}
}

// TestGenerateAuditAccount は雛形に「監査する側のアカウント」の選択が残ることを確かめる (ADR 0045)。
func TestGenerateAuditAccount(t *testing.T) {
	reg := checks.NewRegistry()
	for _, tc := range []struct{ in, line string }{
		{"111122223333", `audit_account: "111122223333"`},
		{config.AuditAccountNone, "audit_account: none"},
	} {
		b := Generate(reg, tc.in)
		if n := strings.Count(string(b), "\n"+tc.line+" "); n != 1 {
			t.Fatalf("%s: want 1 line %q, got %d", tc.in, tc.line, n)
		}
		p := filepath.Join(t.TempDir(), "arata.yaml")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load(p)
		if err != nil || cfg.AuditAccount != tc.in {
			t.Fatalf("%s: loaded %q, %v", tc.in, cfg.AuditAccount, err)
		}
		if items, err := Diff(b, reg); err != nil || len(items) != 0 {
			t.Fatalf("%s: template vs itself: %v %+v", tc.in, err, items)
		}
	}
}

// TestDiffAuditAccount は audit_account の無い設定 (この項目より前の版) が差分に出て、直し方が読めることを確かめる。
func TestDiffAuditAccount(t *testing.T) {
	reg := checks.NewRegistry()
	b := Generate(reg, config.AuditAccountNone)
	old := strings.Replace(string(b), "\naudit_account: none", "\n# audit_account: none", 1)
	if old == string(b) {
		t.Fatal("template has no audit_account line")
	}
	items, err := Diff([]byte(old), reg)
	if err != nil || len(items) != 1 || items[0].Kind != DiffMissingKey || items[0].Path != "audit_account" {
		t.Fatalf("%v %+v", err, items)
	}
	for _, w := range []string{"audit_account: none", "allowlist", "account:"} {
		if !strings.Contains(items[0].Detail, w) {
			t.Errorf("detail lacks %q: %s", w, items[0].Detail)
		}
	}
	// 値が誤っていても「無い」とは言わない (誤りは config check / Load が止める)
	if items, err := Diff([]byte(strings.Replace(string(b), "audit_account: none", "audit_account: self", 1)), reg); err != nil || len(items) != 0 {
		t.Fatalf("%v %+v", err, items)
	}
}

// TestAuditAllowlist は init が既知リストに書く「監査する側のアカウント」の項目を固定する。
func TestAuditAllowlist(t *testing.T) {
	day := time.Date(2026, 11, 13, 23, 30, 0, 0, time.UTC)
	out, added, err := AuditAllowlist(nil, "111122223333", "", day, "")
	if err != nil {
		t.Fatal(err)
	}
	wantEntry := `  - account: "111122223333"
    note: 監査する側のアカウント。このアカウントの実行用ロールが、監査対象の読み取り専用ロールを引き受けて arata を動かす (arata config init --audit-account が記入)
    approved_at: 2026-11-13
`
	if added != wantEntry {
		t.Fatalf("added:\n%s", added)
	}
	if !strings.HasPrefix(string(out), schemas.EditorLine("", "allowlist")+"# 既知リスト") || !strings.HasSuffix(string(out), "principals:\n"+wantEntry) {
		t.Fatalf("new file:\n%s", out)
	}
	l, err := allowlist.Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if st := l.Account("111122223333", day); st != allowlist.StatusApproved {
		t.Fatalf("status %s", st)
	}
	// dynamic_source は書かない: 外部アカウントそのものは principal_new_source の対象 (IAM ユーザーとロール) でない
	if l.Principals[0].DynamicSource || l.Principals[0].ApprovedBy != "" || len(l.Principals[0].Tags) != 0 {
		t.Fatalf("%+v", l.Principals[0])
	}
	// --by を付けたときだけ approved_by を書く
	if _, added, err := AuditAllowlist(nil, "111122223333", "alice", day, ""); err != nil || !strings.Contains(added, "    approved_by: alice\n    approved_at: 2026-11-13\n") {
		t.Fatalf("%v\n%s", err, added)
	}
	// 既にある既知リストには末尾に足し、ほかの行は変えない
	src := "# 手で書いた既知リスト\nprincipals:\n  - arn: arn:aws:iam::123456789012:role/Deploy   # デプロイ\n    tags: [deploy]\nsource_ips:\n  - cidr: 203.0.113.0/24\n"
	out, _, err = AuditAllowlist([]byte(src), "111122223333", "", day, "")
	want := "# 手で書いた既知リスト\nprincipals:\n  - arn: arn:aws:iam::123456789012:role/Deploy   # デプロイ\n    tags: [deploy]\n" + wantEntry + "source_ips:\n  - cidr: 203.0.113.0/24\n"
	if err != nil || string(out) != want {
		t.Fatalf("%v\n%s", err, out)
	}
	// 同じアカウントが既に書いてあれば足さない
	if _, _, err := AuditAllowlist(out, "111122223333", "", day, ""); !errors.Is(err, allowlist.ErrAlreadyListed) {
		t.Fatalf("err = %v", err)
	}
	// 壊れた既知リストは書き換えない
	if _, _, err := AuditAllowlist([]byte("principals:\n  - note: x\n"), "111122223333", "", day, ""); err == nil || errors.Is(err, allowlist.ErrAlreadyListed) {
		t.Fatalf("err = %v", err)
	}
}

// config init --diff --format json の型から作ったスキーマを、schemas/ のファイルで固定する (ADR 0054)。
// 最上位は配列のまま、版 1 として固定する (schema / schema_version の項目は持てない)。
func TestDiffSchemaIsFixed(t *testing.T) {
	schematest.Golden(t, schematest.Spec{Name: DiffSchema, Version: DiffSchemaVersion, Type: []DiffItem{},
		Description: "arata config init --diff --format json の出力。設定とこの版の雛形の差分の配列 (最上位が配列。schema の項目は無い)"}, *update)
}

// TestGenerateForRepo は、監査を回すリポジトリの一式 (arata repo init。ADR 0059) 向けの雛形を確かめる:
// name・store・aws.region・aws.profile が引数の値で埋まり、そのまま読み込める。値を渡さなければ config init の雛形と同じ。
func TestGenerateForRepo(t *testing.T) {
	reg := checks.NewRegistry()
	if got, want := GenerateWith(reg, Options{AuditAccount: config.AuditAccountNone}), Generate(reg, config.AuditAccountNone); !bytes.Equal(got, want) {
		t.Fatal("GenerateWith without values must equal Generate")
	}
	body := GenerateWith(reg, Options{AuditAccount: "111122223333", Name: "prod", Store: "s3://example-arata-store/prod", Region: "us-west-2", Profile: "arata-audit"})
	p := filepath.Join(t.TempDir(), "arata.yaml")
	if err := os.WriteFile(p, body, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Name != "prod" || cfg.Store.Bucket != "example-arata-store" || cfg.Store.Prefix != "prod" || cfg.AWS.Region != "us-west-2" || cfg.AWS.Profile != "arata-audit" {
		t.Fatalf("name=%q store=%+v aws=%+v", cfg.Name, cfg.Store, cfg.AWS)
	}
	for _, bad := range []string{"my-service", "dir:///var/lib"} {
		if strings.Contains(string(body), bad) {
			t.Errorf("the repo template must not keep the placeholder %q", bad)
		}
	}
}

// 雛形の weekly は「黙らせているもの」の節を出す (silenced: true。ADR 0068)。書いていない既存の設定は、差分に出て足し方が読める。
func TestDiffSilenced(t *testing.T) {
	reg := checks.NewRegistry()
	b := Generate(reg, config.AuditAccountNone)
	if n := strings.Count(string(b), "\n    silenced: true "); n != 1 {
		t.Fatalf("the template must write silenced: true once (weekly): %d", n)
	}
	p := filepath.Join(t.TempDir(), "arata.yaml")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(p)
	if err != nil || !cfg.Profiles["weekly"].Silenced || cfg.Profiles["daily"].Silenced {
		t.Fatalf("weekly only: %v %+v", err, cfg.Profiles)
	}
	old := strings.Replace(string(b), "\n    silenced: true ", "\n    # silenced: true ", 1)
	items, err := Diff([]byte(old), reg)
	if err != nil || len(items) != 1 || items[0].Kind != DiffMissingKey || items[0].Path != "profiles.weekly.silenced" || items[0].Template != "true" {
		t.Fatalf("%v %+v", err, items)
	}
	if !strings.Contains(items[0].Detail, "黙らせている") {
		t.Errorf("detail: %s", items[0].Detail)
	}
	// 意図して false と書いたものは差分にしない (書いた値は利用者の判断)
	if items, err := Diff([]byte(strings.Replace(string(b), "\n    silenced: true ", "\n    silenced: false ", 1)), reg); err != nil || len(items) != 0 {
		t.Fatalf("%v %+v", err, items)
	}
}

// missing_param: 雛形が書くのに設定に無いパラメータ (版を上げて増えた既定値が、見えないまま効くのを防ぐ。ADR 0014)。
// 出すのは、設定にそのチェックの節があり、どれかのプロファイルで動くチェックだけ (節ごと書いていないチェックは、全部を既定値に任せている)。
func TestDiffMissingParam(t *testing.T) {
	reg := checks.NewRegistry()
	full := string(Generate(reg, config.AuditAccountNone))
	// 雛形から secret_access.bulk_exempt_within の行だけを消す (この項目より前の版で作った設定)
	lines := strings.Split(full, "\n")
	var kept []string
	for _, l := range lines {
		if !strings.HasPrefix(strings.TrimSpace(l), "bulk_exempt_within:") {
			kept = append(kept, l)
		}
	}
	if len(kept) != len(lines)-1 {
		t.Fatalf("the template must write bulk_exempt_within once")
	}
	items, err := Diff([]byte(strings.Join(kept, "\n")), reg)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Kind != DiffMissingParam || items[0].Path != "checks.secret_access.bulk_exempt_within" || items[0].Template != "2m" ||
		!strings.Contains(items[0].Detail, "既定値") || !strings.Contains(items[0].Detail, "bulk: exempt") {
		t.Fatalf("items: %+v", items)
	}
	var b strings.Builder
	if err := WriteDiff(&b, items); err != nil || !strings.Contains(b.String(), "[missing_param] checks.secret_access.bulk_exempt_within (雛形では 2m)") {
		t.Fatalf("%v\n%s", err, b.String())
	}

	// 節ごと無いチェック・どのプロファイルでも動かないチェックの節は出さない
	cur := `
profiles:
  daily:
    checks: [secret_access]
checks:
  login_bruteforce:
    min_count: 20
audit_account: none
ip_list: {}
`
	items, err = Diff([]byte(cur), reg)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		if it.Kind == DiffMissingParam {
			t.Errorf("unexpected missing_param: %+v", it)
		}
	}
}

// 雛形の hourly は重大度の下限 (min_severity: high) を書く (ADR 0082)。書いていない既存の設定は、差分に出て足す行が読める。
func TestDiffMinSeverity(t *testing.T) {
	reg := checks.NewRegistry()
	b := Generate(reg, config.AuditAccountNone)
	if n := strings.Count(string(b), "\n    min_severity: high "); n != 2 {
		t.Fatalf("the template must write min_severity: high twice (hourly, fast): %d", n)
	}
	p := filepath.Join(t.TempDir(), "arata.yaml")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(p)
	if err != nil || cfg.Profiles["hourly"].MinSeverity != "high" || cfg.Profiles["fast"].MinSeverity != "high" || cfg.Profiles["daily"].MinSeverity != "" {
		t.Fatalf("hourly only: %v %+v", err, cfg.Profiles)
	}
	old := strings.Replace(string(b), "\n    min_severity: high ", "\n    # min_severity: high ", 1)
	items, err := Diff([]byte(old), reg)
	if err != nil || len(items) != 1 || items[0].Kind != DiffMissingKey || items[0].Path != "profiles.hourly.min_severity" || items[0].Template != "high" {
		t.Fatalf("%v %+v", err, items)
	}
	if !strings.Contains(items[0].Detail, "daily") {
		t.Errorf("detail: %s", items[0].Detail)
	}
	// 空文字・null は書いていないのと同じに見せる (config は CONFIG_INVALID、repo check --flash は ng。足す行を出す)
	for _, v := range []string{`""`, "~", "null"} {
		items, err := Diff([]byte(strings.Replace(string(b), "\n    min_severity: high ", "\n    min_severity: "+v+" ", 1)), reg)
		if err != nil || len(items) != 1 || items[0].Path != "profiles.hourly.min_severity" || items[0].Template != "high" {
			t.Fatalf("%s: %v %+v", v, err, items)
		}
	}
	// 書いた値は利用者の判断 (critical に上げても差分にしない)
	if items, err := Diff([]byte(strings.Replace(string(b), "\n    min_severity: high ", "\n    min_severity: critical ", 1)), reg); err != nil || len(items) != 0 {
		t.Fatalf("%v %+v", err, items)
	}
}

// 既定を持たないパラメータ (signin_session.session_lookback。ADR 0092 の 5 節) は、雛形に案の値を書き、
// 動くチェックの設定に無ければ節ごと無くても missing_param で出す。書いた値は既定と比べない (param_changed にしない)
func TestDiffNoDefaultParam(t *testing.T) {
	reg := checks.NewRegistry()
	full := string(Generate(reg, config.AuditAccountNone))
	if !strings.Contains(full, "    session_lookback: 3d ") {
		t.Fatal("the template must write session_lookback: 3d")
	}
	if items, err := Diff([]byte(full), reg); err != nil || len(items) != 0 {
		t.Fatalf("template vs itself: %+v %v", items, err)
	}
	changed := strings.Replace(full, "    session_lookback: 3d ", "    session_lookback: 12h ", 1)
	if items, err := Diff([]byte(changed), reg); err != nil || len(items) != 0 {
		t.Fatalf("a written value must not be compared: %+v %v", items, err)
	}
	cur := "profiles:\n  daily:\n    checks: [signin_session]\naudit_account: none\nip_list: {}\n"
	items, err := Diff([]byte(cur), reg)
	if err != nil {
		t.Fatal(err)
	}
	var found, foundNear bool
	for _, it := range items {
		if it.Kind == DiffMissingParam {
			switch {
			case it.Path == "checks.signin_session.session_lookback" && it.Template == "3d" && strings.Contains(it.Detail, "skip"):
				found = true
			// near_prefix (ADR 0126) も既定を持たない。書かなくてもチェックは動き、下げないだけ。雛形は false を書く
			case it.Path == "checks.signin_session.near_prefix" && it.Template == "false" && strings.Contains(it.Detail, "書くまで使わない") && strings.Contains(it.Detail, "/16"):
				foundNear = true
			default:
				t.Errorf("unexpected missing_param: %+v", it)
			}
		}
	}
	if !found || !foundNear {
		t.Fatalf("missing session_lookback / near_prefix is not reported: %+v", items)
	}
	if !strings.Contains(full, "    near_prefix: false ") {
		t.Fatal("the template must write near_prefix: false")
	}
	on := strings.Replace(full, "    near_prefix: false ", "    near_prefix: true ", 1)
	if items, err := Diff([]byte(on), reg); err != nil || len(items) != 0 {
		t.Fatalf("near_prefix: true must not be reported as changed: %+v %v", items, err)
	}
	// どのプロファイルでも動かないなら出さない
	items, _ = Diff([]byte("profiles:\n  daily:\n    checks: [root_usage]\naudit_account: none\nip_list: {}\n"), reg)
	for _, it := range items {
		if it.Kind == DiffMissingParam {
			t.Errorf("unexpected missing_param: %+v", it)
		}
	}
}

// 雛形の推奨のラベルは、設定の形を通り、上限に収まり、ATP と ACFP の missing_credential と ACFP の作成のパスの印を含む (守りの設定のずれの材料)。
func TestRecommendedWAFLabels(t *testing.T) {
	w := config.WAFManagedLabels{Labels: RecommendedWAFLabels}
	if len(RecommendedWAFLabels) > config.MaxWAFManagedLabels || w.MissingLabel("atp") == "" || w.MissingLabel("acfp") == "" || w.Denominator("acfp") == "" {
		t.Fatalf("%v", RecommendedWAFLabels)
	}
	for _, l := range RecommendedWAFLabels {
		if !config.ValidWAFManagedLabel(l) || strings.Contains(l, "_response") {
			t.Errorf("%q", l)
		}
	}
}

// fast のプロファイル (ADR 0101 の 3 節): 15 分ごとに判定する。hourly と同じチェック (アプリの 4 つと CloudTrail の 4 つと trap_hit・account_suspension) を、重大度の下限 high で並べる。
// 雛形にそのまま入り、設定として読め、無い設定では config init --diff に missing_profile で出る (上の TestDiff)。
func TestGenerateFastProfile(t *testing.T) {
	reg := checks.NewRegistry()
	b := string(Generate(reg, config.AuditAccountNone))
	i := strings.Index(b, "\n  fast:")
	if i < 0 {
		t.Fatal("雛形に profiles.fast が無い")
	}
	j := strings.Index(b[i+1:], "\n  daily:")
	if j < 0 || !strings.Contains(b[i:i+1+j], "parts: 15m") || !strings.Contains(b[i:i+1+j], "--collect-every 15m") {
		t.Fatalf("fast の説明に parts: 15m が無い:\n%s", b[i:i+1+max(j, 0)])
	}
	p := filepath.Join(t.TempDir(), "arata.yaml")
	if err := os.WriteFile(p, []byte(b), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	fast := cfg.Profiles["fast"]
	if fast.Window != time.Hour || fast.MinSeverity != "high" || strings.Join(fast.Checks, ",") != strings.Join(cfg.Profiles["hourly"].Checks, ",") ||
		!slices.Contains(fast.Checks, "account_suspension") || !slices.Contains(fast.Checks, "trap_hit") ||
		!strings.Contains(strings.Join(fast.Checks, ","), "root_usage") || !strings.Contains(strings.Join(fast.Checks, ","), "client_mismatch") {
		t.Fatalf("%+v", fast)
	}
	// どれも event 型 (min_severity を書けるのは event 型だけ。ADR 0082)
	for _, n := range fast.Checks {
		if c, ok := reg.Get(n); !ok || !checks.FloorAllows(c, "high") {
			t.Errorf("%s は、重大度の下限のあるプロファイルに入れられない", n)
		}
	}
}

// intended_block_paths (ADR 0084 の追記) は雛形に空の一覧で書く。この項目より前の版で作った設定では、差分に missing_param で出る (ADR 0014)。
func TestDiffIntendedBlockPaths(t *testing.T) {
	reg := checks.NewRegistry()
	full := string(Generate(reg, config.AuditAccountNone))
	var kept []string
	n := 0
	for _, l := range strings.Split(full, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "intended_block_paths: []") {
			n++
			continue
		}
		kept = append(kept, l)
	}
	if n != 1 {
		t.Fatalf("the template must write intended_block_paths: [] once (got %d)", n)
	}
	items, err := Diff([]byte(strings.Join(kept, "\n")), reg)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Kind != DiffMissingParam || items[0].Path != "checks.waf_review.intended_block_paths" || items[0].Template != "[]" {
		t.Fatalf("items: %+v", items)
	}
}

// expected_log_retention (ADR 0026 の追記) は雛形に空の一覧で書く。この項目より前の版で作った設定では、差分に missing_param で出る (ADR 0014)。
func TestDiffExpectedLogRetention(t *testing.T) {
	reg := checks.NewRegistry()
	var kept []string
	n := 0
	for _, l := range strings.Split(string(Generate(reg, config.AuditAccountNone)), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "expected_log_retention: []") {
			n++
			continue
		}
		kept = append(kept, l)
	}
	if n != 1 {
		t.Fatalf("the template must write expected_log_retention: [] once (got %d)", n)
	}
	items, err := Diff([]byte(strings.Join(kept, "\n")), reg)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Kind != DiffMissingParam || items[0].Path != "checks.defense_evasion.expected_log_retention" || items[0].Template != "[]" {
		t.Fatalf("items: %+v", items)
	}
}

// retention.user_ip_days (ADR 0131): 書いていない設定には missing_key で出し、書いた値は比べない。
func TestDiffUserIPDays(t *testing.T) {
	reg := checks.NewRegistry()
	b := string(Generate(reg, config.AuditAccountNone))
	var keep []string
	for _, l := range strings.Split(b, "\n") {
		if !strings.HasPrefix(l, "  user_ip_days: ") {
			keep = append(keep, l)
		}
	}
	items, err := Diff([]byte(strings.Join(keep, "\n")), reg)
	if err != nil || len(items) != 1 || items[0].Kind != DiffMissingKey || items[0].Path != "retention.user_ip_days" || items[0].Template != "15d" {
		t.Fatalf("%v %+v", err, items)
	}
	if items, err := Diff([]byte(strings.Replace(b, "user_ip_days: 15d", "user_ip_days: 20d", 1)), reg); err != nil || len(items) != 0 {
		t.Fatalf("%v %+v", err, items)
	}
}
