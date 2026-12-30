package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const minimal = `
name: acme
store: dir:///var/lib/arata/acme
sources:
  - id: trail
    kind: cloudtrail-lookup
profiles:
  daily:
    window: 24h
    checks: [default-daily, root_usage]
`

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	schemaInput.Accepts(t, []byte(body)) // Load が通す設定は、スキーマにも合う (ADR 0137)
	return p
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := Load(write(t, minimal))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Name != "acme" || cfg.Store.Dir != "/var/lib/arata/acme" {
		t.Fatalf("unexpected: %+v", cfg)
	}
	if cfg.Retention.RawJSONL != 365*24*time.Hour || cfg.Retention.Events != 90*24*time.Hour ||
		cfg.Retention.Metrics != 400*24*time.Hour || cfg.Retention.Findings != 180*24*time.Hour || cfg.Retention.Runs != 400*24*time.Hour {
		t.Fatalf("retention defaults: %+v", cfg.Retention)
	}
	if cfg.AWS.Region != "ap-northeast-1" {
		t.Fatalf("region default: %q", cfg.AWS.Region)
	}
	if strings.Join(cfg.Sources[0].Regions, ",") != "ap-northeast-1,us-east-1" {
		t.Fatalf("source regions default to aws.region + us-east-1: %v", cfg.Sources[0].Regions)
	}
	if cfg.Profiles["daily"].Window != 24*time.Hour || cfg.Profiles["daily"].MaxCatchup != 7*24*time.Hour {
		t.Fatalf("window / max_catchup: %+v", cfg.Profiles["daily"])
	}
	// allowlist の既定は設定ファイルと同じディレクトリの allowlist.yaml
	if filepath.Base(cfg.Allowlist) != "allowlist.yaml" || !filepath.IsAbs(cfg.Allowlist) {
		t.Fatalf("allowlist default: %q", cfg.Allowlist)
	}
}

func TestSourceRegions(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
		err  bool
	}{
		{"regions list", strings.Replace(minimal, "    kind: cloudtrail-lookup\n", "    kind: cloudtrail-lookup\n    regions: [us-east-1, ap-northeast-1, us-east-1]\n", 1), "us-east-1,ap-northeast-1", false},
		{"single region compat", strings.Replace(minimal, "    kind: cloudtrail-lookup\n", "    kind: cloudtrail-lookup\n    region: eu-west-1\n", 1), "eu-west-1", false},
		{"aws.region is us-east-1", "aws:\n  region: us-east-1\n" + minimal, "us-east-1", false},
		{"both", strings.Replace(minimal, "    kind: cloudtrail-lookup\n", "    kind: cloudtrail-lookup\n    region: eu-west-1\n    regions: [us-east-1]\n", 1), "", true},
		{"max_catchup", strings.Replace(minimal, "    window: 24h\n", "    window: 24h\n    max_catchup: 2d\n", 1), "ap-northeast-1,us-east-1", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Load(write(t, tc.body))
			if (err != nil) != tc.err {
				t.Fatalf("err=%v", err)
			}
			if err != nil {
				return
			}
			if got := strings.Join(cfg.Sources[0].Regions, ","); got != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
			if tc.name == "max_catchup" && cfg.Profiles["daily"].MaxCatchup != 48*time.Hour {
				t.Fatalf("max_catchup: %v", cfg.Profiles["daily"].MaxCatchup)
			}
		})
	}
}

func TestParseDuration(t *testing.T) {
	cases := []struct {
		in   string
		want time.Duration
		err  bool
	}{
		{"24h", 24 * time.Hour, false},
		{"7d", 7 * 24 * time.Hour, false},
		{"90m", 90 * time.Minute, false},
		{"1w", 0, true},
		{"", 0, true},
		{"-1d", 0, true},
	}
	for _, tc := range cases {
		got, err := ParseDuration(tc.in)
		if (err != nil) != tc.err {
			t.Errorf("%q: err=%v", tc.in, err)
		}
		if got != tc.want {
			t.Errorf("%q: got %v want %v", tc.in, got, tc.want)
		}
	}
}

func TestValidation(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"unknown kind", strings.Replace(minimal, "cloudtrail-lookup", "cloudwatch-logz", 1), "unsupported kind"},
		{"bad store scheme", strings.Replace(minimal, "dir://", "ftp://", 1), "store"},
		{"no sources", strings.Replace(minimal, "    kind: cloudtrail-lookup\n", "    kind: cloudtrail-lookup\n", 1) + "", ""},
		{"duplicate id", minimal + "  - id: trail\n    kind: cloudtrail-lookup\n", ""},
		{"unknown check", strings.Replace(minimal, "root_usage", "nope", 1), ""},
		{"no profiles", strings.Split(minimal, "profiles:")[0], "profiles"},
		{"bad window", strings.Replace(minimal, "24h", "1w", 1), "window"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(write(t, tc.body))
			switch tc.name {
			case "no sources", "unknown check":
				// sources の重複は Validate で弾く。unknown check は checks パッケージが判定するので config では通す。
				if tc.name == "unknown check" && err != nil {
					t.Fatalf("unexpected: %v", err)
				}
				return
			case "duplicate id":
				if err == nil || !strings.Contains(err.Error(), "duplicate") {
					t.Fatalf("expected duplicate error, got %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestExpandChecks(t *testing.T) {
	p := Profile{Checks: []string{"default-daily", "root_usage"}}
	got := p.ExpandChecks(map[string][]string{"daily": {"iam_changes", "new_principal"}})
	want := []string{"iam_changes", "new_principal", "root_usage"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v", got)
	}
}

func logsSource(extra string) string {
	return strings.Replace(minimal, "profiles:", "  - id: web\n    kind: cloudwatch-logs\n    log_group: /app/nginx\n"+extra+"profiles:", 1)
}

func TestCloudWatchLogsSource(t *testing.T) {
	cfg, err := Load(write(t, logsSource("    format: nginx_access\n")))
	if err != nil {
		t.Fatal(err)
	}
	s := cfg.Sources[1]
	if s.Yields != "http_access" || s.ExpectedMatchRate != 0.8 || !s.SampleLines || strings.Join(s.Regions, ",") != "ap-northeast-1" {
		t.Fatalf("defaults: %+v", s)
	}
	cfg, err = Load(write(t, logsSource("    format: json\n    expected_match_rate: 0.6\n    sample_lines: false\n    fields: { ip: remote_ip, path: path, status: status, time: \"@timestamp\" }\n")))
	if err != nil {
		t.Fatal(err)
	}
	if s := cfg.Sources[1]; s.ExpectedMatchRate != 0.6 || s.SampleLines {
		t.Fatalf("overrides: %+v", s)
	}
	if _, err := Load(write(t, logsSource("    format: wafv2\n"))); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(write(t, logsSource("    format: regex\n    regex: 'Started (?P<method>\\w+) \"(?P<path>/admin/[^\"]*)\" for (?P<ip>[\\d.]+)'\n"))); err != nil {
		t.Fatal(err)
	}

	bad := []struct{ name, extra, want string }{
		{"no format", "", "format"},
		{"unknown format", "    format: apache\n", "format"},
		{"yields mismatch", "    format: wafv2\n    yields: http_access\n", "cannot yield"},
		{"rate", "    format: nginx_access\n    expected_match_rate: 1.5\n", "expected_match_rate"},
		{"json lacks path", "    format: json\n    fields: { ip: remote_ip }\n", "path is required"},
		{"json unknown field", "    format: json\n    fields: { ip: a, path: b, email: c }\n", "unknown normalized field"},
		{"regex lacks ip", "    format: regex\n    regex: '(?P<path>/\\S+)'\n", "(?P<ip>"},
		{"regex backref", "    format: regex\n    regex: '(?P<ip>\\S+) (?P<path>\\S+) \\1'\n", "regex"},
		{"regex lookahead", "    format: regex\n    regex: '(?P<ip>\\S+)(?=x) (?P<path>\\S+)'\n", "regex"},
		{"two regions", "    format: nginx_access\n    regions: [ap-northeast-1, us-east-1]\n", "single region"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(write(t, logsSource(tc.extra)))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
	if _, err := Load(write(t, strings.Replace(minimal, "    kind: cloudtrail-lookup\n", "    kind: cloudwatch-logs\n    format: nginx_access\n", 1))); err == nil || !strings.Contains(err.Error(), "log_group") {
		t.Fatalf("log_group required: %v", err)
	}
}

func TestChecksConfig(t *testing.T) {
	cfg, err := Load(write(t, minimal))
	if err != nil {
		t.Fatal(err)
	}
	lb := cfg.Checks.LoginBruteforce
	if strings.Join(lb.Paths, ",") != "/users/sign_in,/login,/signin" || lb.Baseline.BaselineDays != 14 || lb.Baseline.Factor != 3 || lb.Baseline.MinCount != 20 {
		t.Fatalf("login_bruteforce defaults: %+v", lb)
	}
	if cfg.Checks.WAFBlockTrend.TopN != 5 || len(cfg.Checks.ProbePaths.Paths) == 0 || cfg.Checks.ProbePaths.Baseline.MinCount != 10 {
		t.Fatalf("defaults: %+v", cfg.Checks)
	}
	cfg, err = Load(write(t, minimal+"checks:\n  login_bruteforce:\n    paths: [/session]\n    factor: 5\n    min_count: 3\n  probe_paths:\n    exclude_paths: [/admin/assets]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if lb := cfg.Checks.LoginBruteforce; lb.Paths[0] != "/session" || lb.Baseline.Factor != 5 || lb.Baseline.MinCount != 3 || lb.Baseline.BaselineDays != 14 {
		t.Fatalf("overrides: %+v", lb)
	}
	for _, body := range []string{
		minimal + "checks:\n  probe_paths:\n    paths: [admin]\n",
		minimal + "checks:\n  login_bruteforce:\n    min_baseline_days: 30\n",
		minimal + "checks:\n  bogus: {}\n",
	} {
		if _, err := Load(write(t, body)); err == nil {
			t.Fatalf("expected error for %q", body)
		}
	}
}

func TestIngestDelay(t *testing.T) {
	src := func(extra string) string {
		return `
name: acme
store: dir:///var/lib/arata/acme
sources:
  - id: trail
    kind: cloudtrail-lookup
` + extra + `
  - id: nginx
    kind: cloudwatch-logs
    log_group: /app/nginx
    format: nginx_access
profiles:
  daily:
    window: 24h
    checks: [default-daily]
`
	}
	cfg, err := Load(write(t, src("")))
	if err != nil {
		t.Fatal(err)
	}
	// 既定: CloudTrail は記録まで 5〜15 分、CloudWatch Logs は取り込みに数分の遅延がある
	if cfg.Sources[0].IngestDelay != 15*time.Minute || cfg.Sources[1].IngestDelay != 5*time.Minute {
		t.Fatalf("ingest_delay defaults: %v %v", cfg.Sources[0].IngestDelay, cfg.Sources[1].IngestDelay)
	}
	if cfg.MaxIngestDelay() != 15*time.Minute {
		t.Fatalf("max ingest delay: %v", cfg.MaxIngestDelay())
	}
	for raw, want := range map[string]time.Duration{"30m": 30 * time.Minute, "1h": time.Hour, "0": 0, "0s": 0} {
		cfg, err := Load(write(t, src("    ingest_delay: "+raw)))
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if cfg.Sources[0].IngestDelay != want {
			t.Fatalf("%s: got %v", raw, cfg.Sources[0].IngestDelay)
		}
	}
	for _, raw := range []string{"-5m", "abc"} {
		if _, err := Load(write(t, src("    ingest_delay: "+raw))); err == nil || !strings.Contains(err.Error(), "ingest_delay") {
			t.Fatalf("%s must be rejected: %v", raw, err)
		}
	}
}

func TestAccessDeniedConfig(t *testing.T) {
	cfg, err := Load(write(t, minimal))
	if err != nil {
		t.Fatal(err)
	}
	ad := cfg.Checks.AccessDenied
	if strings.Join(ad.ErrorCodes, ",") != "AccessDenied,AccessDeniedException,UnauthorizedOperation,Client.UnauthorizedOperation" ||
		ad.MinDistinctAPIs != 5 || ad.HighDistinctAPIs != 20 || ad.Baseline.MinCount != 50 || ad.Baseline.Factor != 3 ||
		ad.Baseline.BaselineDays != 14 || ad.Baseline.MinBaselineDays != 7 {
		t.Fatalf("access_denied defaults: %+v", ad)
	}
	cfg, err = Load(write(t, minimal+"checks:\n  access_denied:\n    error_codes: [AccessDenied]\n    min_distinct_apis: 3\n"))
	if err != nil {
		t.Fatal(err)
	}
	if ad := cfg.Checks.AccessDenied; strings.Join(ad.ErrorCodes, ",") != "AccessDenied" || ad.MinDistinctAPIs != 3 || ad.HighDistinctAPIs != 20 {
		t.Fatalf("access_denied: %+v", ad)
	}
	for _, body := range []string{
		minimal + "checks:\n  access_denied:\n    min_distinct_apis: 30\n", // high_distinct_apis (20) 未満でなければならない
		minimal + "checks:\n  access_denied:\n    min_baseline_days: 30\n",
		minimal + "checks:\n  access_denied:\n    error_codes: [\"\"]\n",
	} {
		if _, err := Load(write(t, body)); err == nil {
			t.Fatalf("expected error for %q", body)
		}
	}
	// error_codes は保存する (events に残す) 条件なので overrides では変えられない
	body := strings.Replace(minimal, "    checks: [default-daily, root_usage]\n", "    checks: [default-daily, root_usage]\n    overrides:\n      access_denied: { error_codes: [AccessDenied] }\n", 1)
	if _, err := Load(write(t, body)); err == nil || !strings.Contains(err.Error(), "access_denied.error_codes") {
		t.Fatalf("want collection condition error, got %v", err)
	}
}

func TestProfileOverrides(t *testing.T) {
	body := strings.Replace(minimal, "    checks: [default-daily, root_usage]\n",
		"    checks: [default-daily, root_usage]\n    overrides:\n      login_bruteforce: { factor: 5, min_count: 50 }\n  weekly:\n    window: 7d\n    checks: [new_principal]\n", 1) +
		"checks:\n  login_bruteforce:\n    min_count: 30\n    top_ip_min_count: 8\n"
	cfg, err := Load(write(t, body))
	if err != nil {
		t.Fatal(err)
	}
	d := cfg.ChecksFor("daily").LoginBruteforce
	if d.Baseline.Factor != 5 || d.Baseline.MinCount != 50 || d.TopIPMinCount != 8 || d.Baseline.BaselineDays != 14 {
		t.Fatalf("daily: %+v", d)
	}
	// 上書きしないプロファイルは全体の checks: の値 (全体の値は変わらない)
	if w := cfg.ChecksFor("weekly").LoginBruteforce; w.Baseline.Factor != 3 || w.Baseline.MinCount != 30 {
		t.Fatalf("weekly: %+v", w)
	}
	if cfg.Checks.LoginBruteforce.Baseline.MinCount != 30 {
		t.Fatalf("global must not change: %+v", cfg.Checks.LoginBruteforce)
	}
	origin := map[string]string{}
	for _, p := range cfg.ParamsFor("daily") {
		if p.Check == "login_bruteforce" {
			origin[p.Key] = p.Origin + "=" + fmt.Sprint(p.Value)
		}
	}
	want := map[string]string{"factor": "overrides=5", "min_count": "overrides=50", "top_ip_min_count": "checks=8", "baseline_days": "default=14", "paths": "default=[/users/sign_in /login /signin]"}
	for k, v := range want {
		if origin[k] != v {
			t.Errorf("%s: got %q want %q", k, origin[k], v)
		}
	}

	bad := []struct{ name, overrides, want string }{
		{"collection condition", "      login_bruteforce: { paths: [/x] }\n      probe_paths: { exclude_paths: [/admin] }\n", "login_bruteforce.paths, probe_paths.exclude_paths"},
		{"invalid merged", "      login_bruteforce: { min_baseline_days: 30 }\n", "overrides"},
		{"unknown check", "      root_usage: {}\n", "root_usage"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			body := strings.Replace(minimal, "    checks: [default-daily, root_usage]\n", "    checks: [default-daily, root_usage]\n    overrides:\n"+tc.overrides, 1)
			_, err := Load(write(t, body))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestParamChecks(t *testing.T) {
	if got := strings.Join(ParamChecks(), ","); got != "login_bruteforce,probe_paths,waf_block_trend,waf_review,access_denied,defense_evasion,public_exposure,principal_new_source,secret_access,signin_session,oidc_assume_role,endpoint_abuse,unused_region_activity,cost_anomaly,user_denied,user_id_enumeration,user_path_breadth,rate_limited_ip,signup_burst,endpoint_denied_spike,endpoint_error_spike,user_inactive_access,user_multi_source,trap_hit,dest_fanout,account_suspension,client_mismatch,waf_managed_labels,waf_label_spike,waf_rule_shift,waf_collateral,signup_waf,signup_waf_risk,login_waf_risk,user_watch,write_repeat,long_activity,credential_hygiene,posture,log_hygiene,source_volume_drop" {
		t.Fatalf("got %s", got)
	}
}

func TestUnknownKeys(t *testing.T) {
	body := minimal + "    overide:\n      x: 1\nchecks:\n  login_bruteforce:\n    factr: 2\n    factor: 3\n  bogus: {}\nretention:\n  raw_jsonl: 30d\nnope: 1\n"
	body = strings.Replace(body, "    kind: cloudtrail-lookup\n", "    kind: cloudtrail-lookup\n    regoins: [x]\n", 1)
	got, err := UnknownKeys([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	want := "sources[0].regoins,profiles.daily.overide,checks.login_bruteforce.factr,checks.bogus,nope"
	if strings.Join(got, ",") != want {
		t.Fatalf("got %v", got)
	}
	if got, _ := UnknownKeys([]byte(minimal)); len(got) != 0 {
		t.Fatalf("minimal: %v", got)
	}
}

func TestSnapshotSources(t *testing.T) {
	body := strings.Replace(minimal, "profiles:", "  - id: iam\n    kind: iam-credential-report\n  - id: gd\n    kind: guardduty\n    regions: [ap-northeast-1, us-east-1]\n  - id: aa\n    kind: access-analyzer\n  - id: posture\n    kind: posture\nprofiles:", 1)
	cfg, err := Load(write(t, body))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"iam": "ap-northeast-1", "gd": "ap-northeast-1,us-east-1", "aa": "ap-northeast-1", "posture": "ap-northeast-1"}
	for _, s := range cfg.Sources[1:] {
		if strings.Join(s.Regions, ",") != want[s.ID] || s.IngestDelay != 0 {
			t.Fatalf("%s: %v %v", s.ID, s.Regions, s.IngestDelay)
		}
	}
	if cfg.Checks.CredentialHygiene.UnusedDays != 90 || cfg.Checks.Posture.MinPasswordLength != 14 {
		t.Fatalf("defaults: %+v", cfg.Checks)
	}
	if _, err := Load(write(t, minimal+"checks:\n  posture:\n    min_password_length: 200\n")); err == nil {
		t.Fatal("min_password_length must be validated")
	}
}

func TestWAFReviewConfig(t *testing.T) {
	body := strings.Replace(minimal, "profiles:", "  - id: waf_config\n    kind: waf-config\nprofiles:", 1)
	cfg, err := Load(write(t, body))
	if err != nil {
		t.Fatal(err)
	}
	wr := cfg.Checks.WAFReview
	if wr.TopPaths != 50 || strings.Join(wr.RatePathGroups, ",") != "/login,/api/" || wr.Days != 7 || wr.MinDistinctIPs != 10 ||
		wr.UnusedDays != 30 || len(wr.TrustedCIDRs) != 0 || len(wr.IntendedBlockRules) != 0 || cfg.Sources[1].Regions[0] != "ap-northeast-1" {
		t.Fatalf("defaults: %+v %v", wr, cfg.Sources[1].Regions)
	}
	for _, bad := range []string{
		"  waf_review:\n    trusted_cidrs: [203.0.113.1]\n",
		"  waf_review:\n    rate_path_groups: [login]\n",
		"  waf_review:\n    unused_days: -1\n",
		"  waf_review:\n    min_distinct_ips: 60\n",
		// 意図して止めるルールの名前 (ADR 0084): 空・重複・ルール名に使えない文字・区切りの多すぎるものは誤り
		"  waf_review:\n    intended_block_rules: [\"\"]\n",
		"  waf_review:\n    intended_block_rules: [block-geo-example, block-geo-example]\n",
		"  waf_review:\n    intended_block_rules: [\"block geo\"]\n",
		"  waf_review:\n    intended_block_rules: [a/b/c]\n",
		"  waf_review:\n    intended_block_rules: [/inner]\n",
		"  waf_review:\n    intended_block_rules: [\"prod-waf|block-geo-example\"]\n",
	} {
		if _, err := Load(write(t, minimal+"checks:\n"+bad)); err == nil || !strings.Contains(err.Error(), "waf_review") {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	if _, err := Load(write(t, minimal+"checks:\n  waf_review:\n    trusted_cidrs: [203.0.113.0/24, 2001:db8::/32]\n")); err != nil {
		t.Fatal(err)
	}
	if c, err := Load(write(t, minimal+"checks:\n  waf_review:\n    intended_block_rules: [block-geo-example, AWS-AWSManagedRulesCommonRuleSet/SizeRestrictions_BODY]\n")); err != nil ||
		strings.Join(c.Checks.WAFReview.IntendedBlockRules, ",") != "block-geo-example,AWS-AWSManagedRulesCommonRuleSet/SizeRestrictions_BODY" {
		t.Fatal(err)
	}
	// 集計条件は overrides で変えられない
	ov := strings.Replace(minimal, "    checks: [default-daily, root_usage]\n", "    checks: [default-daily, root_usage]\n    overrides:\n      waf_review: { trusted_cidrs: [203.0.113.0/24] }\n", 1)
	if _, err := Load(write(t, ov)); err == nil || !strings.Contains(err.Error(), "waf_review.trusted_cidrs") {
		t.Fatalf("overrides: %v", err)
	}
}

func TestStripPathPrefix(t *testing.T) {
	src := "  - id: waf\n    kind: cloudwatch-logs\n    log_group: aws-waf-logs-prod\n    format: wafv2\n    strip_path_prefix: %s\nprofiles:"
	cfg, err := Load(write(t, strings.Replace(minimal, "profiles:", fmt.Sprintf(src, "/prod"), 1)))
	if err != nil || cfg.Sources[1].StripPathPrefix != "/prod" {
		t.Fatalf("%v", err)
	}
	for _, bad := range []string{"prod", "/prod/"} {
		if _, err := Load(write(t, strings.Replace(minimal, "profiles:", fmt.Sprintf(src, bad), 1))); err == nil || !strings.Contains(err.Error(), "strip_path_prefix") {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	nginx := "  - id: web\n    kind: cloudwatch-logs\n    log_group: prod-nginx-access\n    format: nginx_access\n    strip_path_prefix: /prod\nprofiles:"
	if _, err := Load(write(t, strings.Replace(minimal, "profiles:", nginx, 1))); err == nil || !strings.Contains(err.Error(), "only for format wafv2") {
		t.Fatalf("nginx: %v", err)
	}
}

// count_to_block の提案を廃止したので、その閾値は知らないキー (config init --diff に unknown_key として出る)。
func TestWAFReviewRemovedKeys(t *testing.T) {
	got, err := UnknownKeys([]byte(minimal + "checks:\n  waf_review:\n    count_days: 14\n    count_ratio: 0.95\n    count_min_matches: 100\n"))
	if err != nil || strings.Join(got, ",") != "checks.waf_review.count_days,checks.waf_review.count_ratio,checks.waf_review.count_min_matches" {
		t.Fatalf("%v %v", got, err)
	}
}

func TestSecurityChecksConfig(t *testing.T) {
	cfg, err := Load(write(t, minimal))
	if err != nil {
		t.Fatal(err)
	}
	de, pe := cfg.Checks.DefenseEvasion, cfg.Checks.PublicExposure
	if de.MinLogRetentionDays != 90 || len(de.TrailBuckets) != 0 {
		t.Fatalf("defense_evasion defaults: %+v", de)
	}
	if fmt.Sprint(pe.SensitivePorts) != "[22 3389 3306 5432 1433 1521 6379 11211 27017 9200 5601 2375]" {
		t.Fatalf("public_exposure defaults: %+v", pe)
	}
	if ns, sa := cfg.Checks.PrincipalNewSource, cfg.Checks.SecretAccess; ns != (PrincipalNewSource{BaselineDays: 30, MinBaselineDays: 15, MinWrites: 5}) ||
		sa != (SecretAccess{BaselineDays: 14, MinBaselineDays: 7, Factor: 3, MinDistinct: 10, BulkExemptWithin: "2m"}) || sa.BulkExemptWithinDuration() != 2*time.Minute {
		t.Fatalf("principal_new_source / secret_access defaults: %+v %+v", ns, sa)
	}
	if c, err := Load(write(t, minimal+"checks:\n  secret_access:\n    bulk_exempt_within: 15m\n")); err != nil || c.Checks.SecretAccess.BulkExemptWithinDuration() != 15*time.Minute {
		t.Fatalf("bulk_exempt_within: %+v %v", c, err)
	}
	// min_baseline_days を書かなければ baseline_days の半分 (導入直後は報告しない)
	if c, err := Load(write(t, minimal+"checks:\n  principal_new_source:\n    baseline_days: 60\n")); err != nil || c.Checks.PrincipalNewSource.MinBaselineDays != 30 {
		t.Fatalf("derived min_baseline_days: %+v %v", c, err)
	}
	cfg, err = Load(write(t, minimal+"checks:\n  defense_evasion:\n    min_log_retention_days: 30\n    trail_buckets: [example-trail-bucket]\n  public_exposure:\n    sensitive_ports: [8080]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if de := cfg.Checks.DefenseEvasion; de.MinLogRetentionDays != 30 || strings.Join(de.TrailBuckets, ",") != "example-trail-bucket" ||
		fmt.Sprint(cfg.Checks.PublicExposure.SensitivePorts) != "[8080]" {
		t.Fatalf("%+v", cfg.Checks)
	}
	for _, body := range []string{
		minimal + "checks:\n  defense_evasion:\n    min_log_retention_days: -1\n",
		minimal + "checks:\n  public_exposure:\n    sensitive_ports: [70000]\n",
		minimal + "checks:\n  defense_evasion:\n    trail_buckets: [\"\"]\n",
		minimal + "checks:\n  principal_new_source:\n    baseline_days: 10\n    min_baseline_days: 11\n",
		minimal + "checks:\n  principal_new_source:\n    min_writes: -1\n",
		minimal + "checks:\n  secret_access:\n    min_distinct: -1\n",
		minimal + "checks:\n  secret_access:\n    factor: -1\n",
		// bulk_exempt_within (ADR 0076): 0 より長く 15 分以下
		minimal + "checks:\n  secret_access:\n    bulk_exempt_within: 16m\n",
		minimal + "checks:\n  secret_access:\n    bulk_exempt_within: -1m\n",
		minimal + "checks:\n  secret_access:\n    bulk_exempt_within: 0s\n",
		minimal + "checks:\n  secret_access:\n    bulk_exempt_within: soon\n",
	} {
		if _, err := Load(write(t, body)); err == nil {
			t.Fatalf("expected error for %q", body)
		}
	}
}

// 監査対象のロググループは cloudwatch-logs のソースの log_group から作る (利用者が別に書かない)。
func TestAuditLogGroups(t *testing.T) {
	body := strings.Replace(minimal, "profiles:", "  - id: nginx\n    kind: cloudwatch-logs\n    log_group: prod-nginx-access\n    format: nginx_access\nprofiles:", 1)
	cfg, err := Load(write(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cfg.AuditLogGroups(), ","); got != "prod-nginx-access" {
		t.Fatalf("audit log groups: %q", got)
	}
}

// endpoint_abuse は既定で endpoints が空 (何もしない)。閾値の既定は雛形と config init --diff に出る。
func TestEndpointAbuseConfig(t *testing.T) {
	cfg, err := Load(write(t, logsSource("    format: nginx_access\n")))
	if err != nil {
		t.Fatal(err)
	}
	ea := cfg.Checks.EndpointAbuse
	if len(ea.Endpoints) != 0 || ea.Window != "10m" || ea.BaselineDays != 14 || ea.MinBaselineDays != 7 || ea.Factor != 3 ||
		ea.MinDistinctIPs != 10 || ea.MinCount != 20 || ea.UAConcentration.MinIPs != 5 || len(ea.FollowUps) != 0 || len(ea.ExcludePaths) != 0 {
		t.Fatalf("endpoint_abuse defaults: %+v", ea)
	}
	if ea.WindowDuration() != 10*time.Minute {
		t.Fatalf("window: %v", ea.WindowDuration())
	}
	good := "checks:\n  endpoint_abuse:\n    endpoints:\n" +
		"      - { name: signup, paths: [/signup], methods: [POST], sources: [web] }\n" +
		"      - { name: message, paths: [/messages, \"/messages/*\", \"/**/messages\", \"/users/:id/messages\"], methods: [POST] }\n" +
		"    follow_ups:\n      - { from: signup, to: message }\n"
	cfg, err = Load(write(t, logsSource("    format: nginx_access\n")+good))
	if err != nil {
		t.Fatal(err)
	}
	ea = cfg.Checks.EndpointAbuse
	if len(ea.Endpoints) != 2 || ea.Endpoints[0].Name != "signup" || len(ea.FollowUps) != 1 {
		t.Fatalf("%+v", ea)
	}
	// follow_ups の within / min_ips の既定
	if f := ea.FollowUps[0]; f.Within != "30m" || f.MinIPs != 5 || f.WithinDuration() != 30*time.Minute {
		t.Fatalf("follow_up defaults: %+v", f)
	}

	ep := func(s string) string { return "checks:\n  endpoint_abuse:\n    endpoints:\n" + s }
	bad := []struct{ name, body, want string }{
		{"no name", ep("      - { paths: [/signup] }\n"), "name"},
		{"dup name", ep("      - { name: a, paths: [/a] }\n      - { name: a, paths: [/b] }\n"), "duplicate"},
		{"bad name", ep("      - { name: \"a|b\", paths: [/a] }\n"), "name"},
		{"no paths", ep("      - { name: a }\n"), "paths"},
		{"relative path", ep("      - { name: a, paths: [signup] }\n"), "must start with /"},
		{"unknown source", ep("      - { name: a, paths: [/a], sources: [nope] }\n"), "nope"},
		{"not http source", ep("      - { name: a, paths: [/a], sources: [trail] }\n"), "trail"},
		{"wafv2 source", ep("      - { name: a, paths: [/a], sources: [waf] }\n"), "not support yet"},
		{"window not dividing a day", "checks:\n  endpoint_abuse:\n    window: 7m\n", "window"},
		{"window too long", "checks:\n  endpoint_abuse:\n    window: 2h\n", "window"},
		{"window seconds", "checks:\n  endpoint_abuse:\n    window: 90s\n", "window"},
		{"follow unknown", ep("      - { name: a, paths: [/a] }\n") + "    follow_ups:\n      - { from: a, to: b }\n", "follow_ups"},
		{"follow within", ep("      - { name: a, paths: [/a] }\n      - { name: b, paths: [/b] }\n") + "    follow_ups:\n      - { from: a, to: b, within: 2d }\n", "within"},
		{"min_baseline_days", "checks:\n  endpoint_abuse:\n    min_baseline_days: 20\n", "endpoint_abuse"},
		{"min_distinct_ips", "checks:\n  endpoint_abuse:\n    min_distinct_ips: -1\n", "endpoint_abuse"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			src := logsSource("    format: nginx_access\n")
			src = strings.Replace(src, "profiles:", "  - id: waf\n    kind: cloudwatch-logs\n    log_group: aws-waf-logs-app\n    format: wafv2\nprofiles:", 1)
			_, err := Load(write(t, src+tc.body))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
	// endpoints / window / follow_ups は日次集計の条件なので overrides では変えられない。閾値は変えられる
	body := strings.Replace(logsSource("    format: nginx_access\n"), "    checks: [default-daily, root_usage]\n",
		"    checks: [default-daily, root_usage]\n    overrides:\n      endpoint_abuse: { window: 5m }\n", 1)
	if _, err := Load(write(t, body)); err == nil || !strings.Contains(err.Error(), "endpoint_abuse.window") {
		t.Fatalf("want collection condition error, got %v", err)
	}
	body = strings.Replace(logsSource("    format: nginx_access\n"), "    checks: [default-daily, root_usage]\n",
		"    checks: [default-daily, root_usage]\n    overrides:\n      endpoint_abuse: { min_distinct_ips: 30 }\n", 1)
	if cfg, err := Load(write(t, body)); err != nil || cfg.ChecksFor("daily").EndpointAbuse.MinDistinctIPs != 30 {
		t.Fatalf("override threshold: %v", err)
	}
}

// wafv2 のソースの resources (httpSourceId の完全一致か glob)。設計: WAF v2 (ADR 0028)
func TestWAFResources(t *testing.T) {
	src := "  - id: waf\n    kind: cloudwatch-logs\n    log_group: aws-waf-logs-prod\n    format: wafv2\n    resources: %s\nprofiles:"
	cfg, err := Load(write(t, strings.Replace(minimal, "profiles:", fmt.Sprintf(src, `["123456789012:abcde12345:prod", "app-alb-*"]`), 1)))
	if err != nil || strings.Join(cfg.Sources[1].Resources, ",") != "123456789012:abcde12345:prod,app-alb-*" {
		t.Fatalf("%v %+v", err, cfg)
	}
	for _, bad := range []string{`[""]`, `["a/b c"]`} {
		if _, err := Load(write(t, strings.Replace(minimal, "profiles:", fmt.Sprintf(src, bad), 1))); err == nil || !strings.Contains(err.Error(), "resources") {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	nginx := "  - id: web\n    kind: cloudwatch-logs\n    log_group: prod-nginx-access\n    format: nginx_access\n    resources: [x]\nprofiles:"
	if _, err := Load(write(t, strings.Replace(minimal, "profiles:", nginx, 1))); err == nil || !strings.Contains(err.Error(), "only for format wafv2") {
		t.Fatalf("nginx: %v", err)
	}
}

func TestWAFReviewChallengeConfig(t *testing.T) {
	cfg, err := Load(write(t, minimal))
	if err != nil {
		t.Fatal(err)
	}
	wr := cfg.Checks.WAFReview
	if wr.ChallengeMinDistinctIPs != 10 || wr.ChallengeSolveRatio != 0.5 || wr.ChallengeTopRules != 10 {
		t.Fatalf("defaults: %+v", wr)
	}
	for _, bad := range []string{
		"  waf_review:\n    challenge_solve_ratio: 1.5\n",
		"  waf_review:\n    challenge_min_distinct_ips: -1\n",
		"  waf_review:\n    challenge_top_rules: -1\n",
	} {
		if _, err := Load(write(t, minimal+"checks:\n"+bad)); err == nil || !strings.Contains(err.Error(), "challenge") {
			t.Fatalf("%q: %v", bad, err)
		}
	}
}

// P-D: 使っていないリージョンの書き込み (unused_region_activity) と費用の異常 (cost_anomaly) のソースと設定 (ADR 0032)。
func TestUnusedRegionAndCostAnomalySources(t *testing.T) {
	body := strings.Replace(minimal, "profiles:", "  - id: unused\n    kind: cloudtrail-unused-regions\n  - id: cost\n    kind: cost-anomaly\nprofiles:", 1)
	cfg, err := Load(write(t, body))
	if err != nil {
		t.Fatal(err)
	}
	unused, cost := cfg.Sources[1], cfg.Sources[2]
	// 未使用リージョンは実行時に ListRegions で決める (regions は持たない)。再走査は cloudtrail-lookup と同じ 15m
	if len(unused.Regions) != 0 || unused.IngestDelay != 15*time.Minute {
		t.Fatalf("unused-regions source: %+v", unused)
	}
	// Cost Explorer の API は us-east-1 だけ
	if strings.Join(cost.Regions, ",") != "us-east-1" || cost.IngestDelay != 0 {
		t.Fatalf("cost-anomaly source: %+v", cost)
	}
	// ふだん使うリージョン = cloudtrail-lookup の regions の和
	if got := strings.Join(cfg.ActiveRegions(), ","); got != "ap-northeast-1,us-east-1" {
		t.Fatalf("active regions: %q", got)
	}
	ur, ca := cfg.Checks.UnusedRegionActivity, cfg.Checks.CostAnomaly
	if !contains(ur.ComputeAPIs, "ec2:RunInstances") || !contains(ur.ComputeAPIs, "lambda:CreateFunction") || !contains(ur.IgnoreEventSources, "iam.amazonaws.com") {
		t.Fatalf("unused_region_activity defaults: %+v", ur)
	}
	// サービスリンクロールの読み取りを下げる名前は、書かなければ空 (下げない。ADR 0014・0149)
	if len(ur.ServiceLinkedReadPrefixes) != 0 {
		t.Fatalf("service_linked_read_prefixes must have no default: %v", ur.ServiceLinkedReadPrefixes)
	}
	if ca != (CostAnomaly{LookbackDays: 7, MinImpactUSD: 10, MediumImpactRatio: 0.5, HighImpactRatio: 1.0}) {
		t.Fatalf("cost_anomaly defaults: %+v", ca)
	}

	// cloudtrail-lookup が無ければ「ふだん使うリージョン」が分からないので設定の誤り
	noTrail := "name: acme\nstore: dir:///var/lib/arata/acme\nsources:\n  - id: unused\n    kind: cloudtrail-unused-regions\nprofiles:\n  daily:\n    window: 24h\n    checks: [unused_region_activity]\n"
	if _, err := Load(write(t, noTrail)); err == nil || !strings.Contains(err.Error(), "cloudtrail-lookup (か cloudtrail-s3) の regions") {
		t.Fatalf("unused-regions without cloudtrail-lookup: %v", err)
	}
	for _, b := range []string{
		strings.Replace(minimal, "profiles:", "  - id: unused\n    kind: cloudtrail-unused-regions\n    regions: [eu-west-1]\nprofiles:", 1),
		strings.Replace(minimal, "profiles:", "  - id: cost\n    kind: cost-anomaly\n    regions: [ap-northeast-1]\nprofiles:", 1),
		minimal + "checks:\n  cost_anomaly:\n    medium_impact_ratio: 2\n    high_impact_ratio: 1\n",
		minimal + "checks:\n  cost_anomaly:\n    min_impact_usd: -1\n",
		minimal + "checks:\n  cost_anomaly:\n    lookback_days: 100\n",
		minimal + "checks:\n  unused_region_activity:\n    compute_apis: [RunInstances]\n",
		minimal + "checks:\n  unused_region_activity:\n    ignore_event_sources: [\"\"]\n",
		// 空の文字列は全部の名前に当たる。語でない書き方 (*・小文字) も止める
		minimal + "checks:\n  unused_region_activity:\n    service_linked_read_prefixes: [\"\"]\n",
		minimal + "checks:\n  unused_region_activity:\n    service_linked_read_prefixes: [\"List*\"]\n",
		minimal + "checks:\n  unused_region_activity:\n    service_linked_read_prefixes: [list]\n",
	} {
		if _, err := Load(write(t, b)); err == nil {
			t.Fatalf("expected error for %q", b)
		}
	}
	// 収集の条件 (GetAnomalies の範囲と下限) は overrides で変えられない
	ov := minimal + "    overrides:\n      cost_anomaly:\n        lookback_days: 3\n"
	if _, err := Load(write(t, ov)); err == nil {
		t.Fatal("lookback_days must not be overridable")
	}
}

func TestParseS3Store(t *testing.T) {
	s3 := func(url string) string { return strings.Replace(minimal, "dir:///var/lib/arata/acme", url, 1) }
	cases := []struct {
		name, body, bucket, prefix string
	}{
		{"bucket and prefix", s3("s3://example-arata-store/audit/acme"), "example-arata-store", "audit/acme"},
		{"trailing slash", s3("s3://example-arata-store/audit/acme/"), "example-arata-store", "audit/acme"},
		{"bucket only", s3("s3://example-arata-store"), "example-arata-store", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Load(write(t, tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Store.Scheme != "s3" || cfg.Store.Bucket != tc.bucket || cfg.Store.Prefix != tc.prefix || cfg.Store.Dir != "" {
				t.Fatalf("store: %+v", cfg.Store)
			}
		})
	}
}

func TestStoreCredentials(t *testing.T) {
	s3 := strings.Replace(minimal, "dir:///var/lib/arata/acme", "s3://example-arata-store/acme", 1)
	cfg, err := Load(write(t, "store_profile: arata-store\nstore_region: us-west-2\n"+s3))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.StoreProfile != "arata-store" || cfg.StoreRegion != "us-west-2" {
		t.Fatalf("store credentials: %q %q", cfg.StoreProfile, cfg.StoreRegion)
	}
	// 省略時: プロファイルは標準の連鎖 (空)、リージョンは aws.region
	cfg, err = Load(write(t, s3))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.StoreProfile != "" || cfg.StoreRegion != "ap-northeast-1" {
		t.Fatalf("store defaults: %q %q", cfg.StoreProfile, cfg.StoreRegion)
	}
}

func TestStoreInvalid(t *testing.T) {
	s3 := func(url string) string { return strings.Replace(minimal, "dir:///var/lib/arata/acme", url, 1) }
	cases := []struct{ name, body, want string }{
		{"empty bucket", s3("s3://"), "bucket"},
		{"empty bucket with prefix", s3("s3:///acme"), "bucket"},
		{"double slash in prefix", s3("s3://example-arata-store/a//b"), "prefix"},
		// dir:// では使われない設定を黙って無視しない
		{"store_profile on dir", "store_profile: arata-store\n" + minimal, "store_profile"},
		{"store_region on dir", "store_region: us-west-2\n" + minimal, "store_region"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(write(t, tc.body))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error with %q, got %v", tc.want, err)
			}
		})
	}
}

// source の id と profile 名はファイルのパスと S3 のキーになる。ストアの外へ書かせない。
func TestNamesUsedInPaths(t *testing.T) {
	for _, bad := range []string{"../../etc/cron.d/x", "a/b", `a\b`, "..", "."} {
		src := strings.Replace(minimal, "id: trail", fmt.Sprintf("id: %q", bad), 1)
		if _, err := Load(write(t, src)); err == nil || !strings.Contains(err.Error(), "source id") {
			t.Errorf("source id %q: %v", bad, err)
		}
		prof := strings.Replace(minimal, "  daily:\n", fmt.Sprintf("  %q:\n", bad), 1)
		if _, err := Load(write(t, prof)); err == nil || !strings.Contains(err.Error(), "profile") {
			t.Errorf("profile %q: %v", bad, err)
		}
	}
	for _, good := range []string{"nginx-access", "waf_prod", "trail.ap-northeast-1"} {
		if _, err := Load(write(t, strings.Replace(minimal, "id: trail", "id: "+good, 1))); err != nil {
			t.Errorf("source id %q: %v", good, err)
		}
	}
}

// MaxTrailIngestDelay は CloudTrail の読み取りと発行を引くソース (cloudtrail-lookup・cloudtrail-s3) の ingest_delay の最大。
// secret_access が、窓の終わりの bulk: exempt の読み取りを発行待ちにする幅 (ADR 0076 の追記)。
func TestMaxTrailIngestDelay(t *testing.T) {
	cfg := &Config{Sources: []Source{
		{Kind: KindCloudTrailLookup, IngestDelay: 10 * time.Minute},
		{Kind: KindCloudTrailS3, IngestDelay: 12 * time.Minute},
		{Kind: KindCloudWatchLogs, IngestDelay: 30 * time.Minute},
		{Kind: KindCloudTrailUnusedRegions, IngestDelay: 20 * time.Minute},
	}}
	if got := cfg.MaxTrailIngestDelay(); got != 12*time.Minute {
		t.Fatalf("got %v", got)
	}
	if got := (&Config{Sources: []Source{{Kind: KindCloudWatchLogs, IngestDelay: 5 * time.Minute}}}).MaxTrailIngestDelay(); got != 0 {
		t.Fatalf("CloudTrail のソースが無ければ 0: %v", got)
	}
}
