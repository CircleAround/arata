package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/jsonschema/schematest"
)

// config check --format json の型から作ったスキーマを、schemas/ のファイルで固定する (ADR 0054)。
func TestConfigCheckSchemaIsFixed(t *testing.T) {
	schematest.Golden(t, schematest.Spec{Name: configCheckSchema, Version: configCheckSchemaVersion, Versioned: true, Type: configCheckOutput{},
		Description: "arata config check --format json の出力。設定と allowlist.yaml の形の検査の結果。AWS にもストアにも繋がずに出す"}, *update)
}

// checkJSON は config check --format json を流し、出力がスキーマと型に合うことを確かめて返す。
func (c *cli) checkJSON(wantExit int, args ...string) configCheckOutput {
	c.t.Helper()
	if len(args) == 0 {
		args = []string{"-c", c.cfg}
	}
	if code := c.run(append([]string{"config", "check", "--format", "json"}, args...)...); code != wantExit {
		c.t.Fatalf("exit %d, want %d\n%s%s", code, wantExit, c.stdout, c.stderr)
	}
	var out configCheckOutput
	schematest.Conforms(c.t, configCheckSchema, c.stdout.Bytes(), &out)
	return out
}

// warn だけなら ok: true で終了コード 0。行は text と同じ内容で、ファイルと行は path / line に分かれる。
func TestConfigCheckJSON(t *testing.T) {
	c := newCLI(t)
	c.offline()
	c.writeAllowlist(`principals:
  - arn: arn:aws:iam::123456789012:role/Deploy
    note: デプロイ
    tags: [deploy]
  - account: "111122223333"
    note: 監視 SaaS
  - arn: arn:aws:iam::123456789012:role/Deploy
    note: デプロイ (期限つき)
    expires: 2027-03-31
source_ips:
  - cidr: 203.0.113.0/24
`)
	out := c.checkJSON(0)
	compareGolden(t, "config_check.json", c.checkOut())
	// チェックの行 (CHECK_IDLE。ADR 0118) は TestConfigCheckIdleChecks が見る。ここでは設定と allowlist の行だけを見る
	var rows []configCheckRow
	for _, r := range out.Rows {
		if r.Item != "check" {
			rows = append(rows, r)
		}
	}
	out.Rows = rows
	if !out.OK || len(out.Rows) != 3 || strings.Contains(c.stderr.String(), "CONFIG_INVALID") {
		t.Fatalf("%+v\n%s", out, c.stderr)
	}
	al := filepath.Join(c.dir, "allowlist.yaml")
	if r := out.Rows[1]; r.Status != "warn" || r.Item != "allowlist" || r.Path != al || r.Line != 7 {
		t.Fatalf("warn row: %+v", r)
	}
	if r := out.Rows[0]; r.Status != "ok" || r.Item != "config" || r.Path != c.cfg || r.Line != 0 {
		t.Fatalf("config row: %+v", r)
	}
}

// ng があれば ok: false で終了コード 2 (text と同じ)。標準エラーの code も同じ。
func TestConfigCheckJSONProblems(t *testing.T) {
	c := newCLI(t)
	c.offline()
	c.writeAllowlist(`principals:
  - arn: arn:aws:iam::123456789012:role/Deploy
    note: デプロイ

  - arn: arn:aws:iam::123456789012:role/Ops
    account: "111122223333"
`)
	out := c.checkJSON(2)
	if out.OK || strings.Join(c.codes(), ",") != "CONFIG_INVALID" {
		t.Fatalf("%+v %v", out, c.codes())
	}
	var ng []configCheckRow
	for _, r := range out.Rows {
		if r.Status == "ng" {
			ng = append(ng, r)
		}
	}
	if len(ng) != 1 || ng[0].Item != "allowlist" || ng[0].Line != 5 || !strings.HasSuffix(ng[0].Path, "allowlist.yaml") {
		t.Fatalf("ng rows: %+v", ng)
	}
}

// 設定を読めないときは、設定の ng の行と、allowlist を検査していない (skip) 行。skip の行はファイルを指さない。
func TestConfigCheckJSONNoConfig(t *testing.T) {
	c := newCLI(t)
	c.offline()
	none := filepath.Join(c.dir, "none.yaml")
	out := c.checkJSON(2, "-c", none)
	if out.OK || len(out.Rows) != 2 {
		t.Fatalf("%+v", out)
	}
	if r := out.Rows[0]; r.Status != "ng" || r.Item != "config" || r.Path != none {
		t.Fatalf("%+v", r)
	}
	if r := out.Rows[1]; r.Status != "skip" || r.Item != "allowlist" || r.Path != "" || r.Line != 0 {
		t.Fatalf("%+v", r)
	}
	// text は今までと同じ行
	if code := c.run("config", "check", "-c", none); code != 2 || !strings.Contains(c.stdout.String(), "\nskip  allowlist: 設定を読めないので検査していません") {
		t.Fatalf("exit %d\n%s", code, c.stdout)
	}
}

func TestConfigCheckRejectsUnknownFormat(t *testing.T) {
	c := newCLI(t)
	c.offline()
	if code := c.run("config", "check", "-c", c.cfg, "--format", "table"); code != 2 || c.stdout.Len() != 0 || !strings.Contains(c.stderr.String(), "text|json") {
		t.Fatalf("exit %d\n%s%s", code, c.stdout, c.stderr)
	}
}

// config check のヘルプは、secrets_access の主体の書き方 (principal / principal_pattern。ADR 0079) と bulk: exempt の規則 (ADR 0073) にも触れる
func TestConfigCheckHelpSecretsAccess(t *testing.T) {
	c := newCLI(t)
	c.run("config", "check", "--help")
	for _, want := range []string{"secrets_access の主体 (principal / principal_pattern のどれか 1 つ", "末尾の -* だけ", "bulk: exempt"} {
		if !strings.Contains(c.stdout.String(), want) {
			t.Errorf("config check help lacks %q:\n%s", want, c.stdout)
		}
	}
}

// プロファイルに入っているが設定のせいで何も見ないチェック (ADR 0118) は warn の行 (item check、code CHECK_IDLE、check に名前)。終了コードは 0。
func TestConfigCheckIdleChecks(t *testing.T) {
	c := newCLI(t)
	c.offline()
	// sign-in の口は書く (書かなければ、理由は口が無いことになる。ADR 0153)。ここで見るのは、口はあるが読むソースが無いときの理由
	b, _ := os.ReadFile(c.cfg)
	c.writeConfig(string(b) + "endpoints:\n  login: [{ methods: [POST], paths: [/users/sign_in] }]\nchecks:\n  login_bruteforce:\n    endpoints: [login]\n")
	out := c.checkJSON(0)
	got := map[string]configCheckRow{}
	for _, r := range out.Rows {
		if r.Code == "CHECK_IDLE" {
			got[r.Check] = r
		}
	}
	if r := got["endpoint_abuse"]; r.Status != "warn" || r.Item != "check" || !strings.Contains(r.Message, "checks.endpoint_abuse.endpoints is empty") {
		t.Fatalf("endpoint_abuse: %+v", r)
	}
	if r := got["login_bruteforce"]; r.Status != "warn" || !strings.Contains(r.Message, "no http_access source") || !strings.Contains(r.Message, "daily") {
		t.Fatalf("login_bruteforce: %+v", r)
	}
	if _, ok := got["root_usage"]; ok || !out.OK {
		t.Fatalf("rows: %+v", out.Rows)
	}
}

// retention.user_ip_days を書かずに要る日数が既定より長いときは、実際の日数と理由を warn で出す (黙って延ばさない。ADR 0131)。書いた値が短ければ ng。
func TestConfigCheckUserIPDays(t *testing.T) {
	c := newCLI(t)
	c.offline()
	c.writeAllowlist("principals: []\n")
	body := func(retention string) string {
		return `
name: acme
store: dir://` + c.dir + `/store
audit_account: none
aws:
  region: ap-northeast-1
sources:
  - id: web
    kind: cloudwatch-logs
    log_group: /app/web
    format: request_lines
    request:
      id: '\[(?P<request_id>[A-Za-z0-9-]{1,64})\] '
      lines:
        - { name: started, regex: 'Started (?P<method>[A-Z]+) "(?P<path>[^"?]*)" for (?P<ip>\S+) at ' }
        - { name: completed, regex: 'Completed (?P<status>\d{3}) ' }
      user_id:
        from: app_line
        regex: '\] actor kind=(?P<user_kind>[a-z_]{1,32}) id=(?P<user_id>[A-Za-z0-9_-]{1,64})(?: state=(?P<user_state>[a-z_]{1,32}))?$'
profiles:
  monthly:
    window: 30d
    checks: [user_multi_source]
checks:
  user_multi_source:
    sources: [web]
` + retention
	}
	c.writeConfig(body(""))
	var found *configCheckRow
	for _, r := range c.checkJSON(0).Rows {
		if r.Item == "retention" {
			found = &r
		}
	}
	if found == nil || found.Status != "warn" || !strings.Contains(found.Message, "32d 残す (profile monthly: window 30d + ingest_delay 5m (31d) + previous day 1d)") {
		t.Fatalf("%+v", found)
	}
	c.writeConfig(body("retention:\n  user_ip_days: 32d\n"))
	for _, r := range c.checkJSON(0).Rows {
		if r.Item == "retention" {
			t.Fatalf("書いた設定に出した: %+v", r)
		}
	}
	c.writeConfig(body("retention:\n  user_ip_days: 31d\n"))
	if out := c.checkJSON(2); out.OK || !strings.Contains(c.stdout.String(), "must be at least 32d (profile monthly: window 30d + ingest_delay 5m (31d) + previous day 1d)") {
		t.Fatalf("%+v", out)
	}
}

// 日の行の数が残らないソース (指標で見る。ADR 0136) は ok の行、どのチェックも読まないソース (SOURCE_UNREAD) は warn の行 (ADR 0135 の 2 節)。
// 終了コードは 0 のまま (動かないこと自体は設定の誤りではない)。値はすべて架空。
func TestConfigCheckVolumeUnjudged(t *testing.T) {
	c := newCLI(t)
	c.offline()
	c.writeAllowlist("principals: []\n")
	c.writeConfig(`
name: acme
store: dir://` + c.dir + `/store
audit_account: none
aws:
  region: ap-northeast-1
sources:
  - id: web
    kind: cloudwatch-logs
    log_group: prod-nginx-access
    format: nginx_access
  - id: app
    kind: cloudwatch-logs
    log_group: prod-app
    format: text
  - id: spare
    kind: cloudwatch-logs
    log_group: prod-spare
    format: text
profiles:
  daily:
    window: 24h
    checks: [login_bruteforce, source_volume_drop]
  weekly:
    window: 7d
    checks: [log_hygiene]
endpoints:
  login: [{ methods: [POST], paths: [/users/sign_in] }]
checks:
  login_bruteforce:
    endpoints: [login]
  log_hygiene:
    sources: [app]
    kinds: [secret_aws_access_key]
  source_volume_drop:
    sources: all
`)
	out := c.checkJSON(0)
	var vol, unread []configCheckRow
	for _, r := range out.Rows {
		switch {
		case r.Item == "source" && r.Check == "source_volume_drop":
			vol = append(vol, r)
		case r.Code == "SOURCE_UNREAD":
			unread = append(unread, r)
		}
	}
	// 日の行の数が残らないソースは、run が IncomingLogEvents で見る (ADR 0136)。権限は AWS に繋がないと分からないので ok の行で、要る権限を書く
	if len(vol) != 2 || vol[0].Source != "app" || vol[1].Source != "spare" || vol[0].Status != "ok" || vol[0].Code != "" || !strings.Contains(vol[0].Message, "cloudwatch:GetMetricData") {
		t.Fatalf("source_volume_drop rows: %+v", vol)
	}
	if len(unread) != 1 || unread[0].Source != "spare" || unread[0].Status != "warn" {
		t.Fatalf("SOURCE_UNREAD: %+v", unread)
	}
	if !out.OK {
		t.Fatalf("warn must not fail: %+v", out.Rows)
	}
}

// 同じロググループを format: text と、番号の無い書き込みだけを出す request_lines の 2 つのソースで書いた設定 (ADR 0154):
// 量を IncomingLogEvents で見るのは設定の順で最初の 1 つだけ。見ない側は「どのソースで見るか」を ok の行で出す。値はすべて架空。
func TestConfigCheckVolumeSameGroup(t *testing.T) {
	c := newCLI(t)
	c.offline()
	c.writeAllowlist("principals: []\n")
	c.writeConfig(`
name: acme
store: dir://` + c.dir + `/store
audit_account: none
aws:
  region: ap-northeast-1
sources:
  - id: applog
    kind: cloudwatch-logs
    log_group: prod-app
    format: text
  - id: app_writes
    kind: cloudwatch-logs
    log_group: prod-app
    format: request_lines
    yields: http_user_activity
    request:
      id: '\[(?P<request_id>[0-9a-f-]+)\]'
      lines:
        - { name: started, regex: 'Started (?P<method>[A-Z]+) "(?P<path>[^"]+)" for (?P<ip>\S+)' }
        - { name: completed, regex: 'Completed (?P<status>\d+)' }
profiles:
  hourly:
    window: 1h
    checks: [write_repeat]
  daily:
    window: 24h
    checks: [source_volume_drop]
  weekly:
    window: 7d
    checks: [log_hygiene]
checks:
  write_repeat:
    sources: [app_writes]
    subjects: [ip]
  log_hygiene:
    sources: [applog]
    kinds: [secret_aws_access_key]
  source_volume_drop:
    sources: all
`)
	out := c.checkJSON(0)
	var vol []configCheckRow
	for _, r := range out.Rows {
		if r.Item == "source" && r.Check == "source_volume_drop" {
			vol = append(vol, r)
		}
		if r.Code == "SOURCE_UNREAD" {
			t.Fatalf("読むチェックのあるソースが、読まれないと出た: %+v", r)
		}
	}
	if len(vol) != 2 || vol[0].Source != "applog" || !strings.Contains(vol[0].Message, "cloudwatch:GetMetricData") ||
		vol[1].Source != "app_writes" || vol[1].Status != "ok" || !strings.Contains(vol[1].Message, "with applog (same log group") {
		t.Fatalf("source_volume_drop rows: %+v", vol)
	}
}
