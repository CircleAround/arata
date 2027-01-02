package engine

import (
	"bytes"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	ai "github.com/CircleAround/arata/docs/ai"
	"github.com/CircleAround/arata/internal/checks"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// logsGuideSources は、この版が持つソースの種類を全部 (cloudwatch-logs は形式ごとに 1 つ) 書いた設定。
// ソースの種類や形式を足したら、ここにも足す (足さないと TestLogsGuideTable が落ちる)。
const logsGuideSources = `
  - { id: unused, kind: cloudtrail-unused-regions }
  - { id: cost, kind: cost-anomaly }
  - { id: iam, kind: iam-credential-report }
  - { id: guardduty, kind: guardduty }
  - { id: analyzer, kind: access-analyzer }
  - { id: posture, kind: posture }
  - { id: waf_config, kind: waf-config }
  - { id: nginx, kind: cloudwatch-logs, log_group: prod-nginx-access, format: nginx_access }
  - { id: alb, kind: cloudwatch-logs, log_group: prod-alb-access, format: alb_access }
  - { id: waf, kind: cloudwatch-logs, log_group: aws-waf-logs-prod, format: wafv2 }
  - { id: app, kind: cloudwatch-logs, log_group: prod-app, format: json, fields: { ip: remote_ip, path: path } }
  - { id: app_re, kind: cloudwatch-logs, log_group: prod-app, format: regex, regex: '(?P<ip>\S+) (?P<path>\S+)' }
  - { id: app_lines, kind: cloudwatch-logs, log_group: prod-app, format: request_lines, request: { id: '\[(?P<request_id>\S+)\] ', lines: [{ name: started, regex: '(?P<ip>\S+) (?P<path>\S+)' }] } }
  - { id: app_text, kind: cloudwatch-logs, log_group: prod-app, format: text }
  - { id: app_state, kind: cloudwatch-logs, log_group: prod-app-audit, format: request_lines, yields: http_user, request: { id: '\[(?P<request_id>\S+)\] ', lines: [{ name: started, regex: '(?P<method>[A-Z]+) (?P<ip>\S+) (?P<path>\S+)' }, { name: completed, regex: 'Completed (?P<status>\d{3})' }], user_id: { from: app_line, regex: 'actor kind=(?P<user_kind>[a-z_]{1,32}) id=(?P<user_id>[A-Za-z0-9_-]{1,64})(?: state=(?P<user_state>[a-z_]{1,32}))?$' }, signup: { regex: 'signup result=(?P<signup_result>success) kind=(?P<signup_kind>[a-z_]{1,32}) id=(?P<signup_id>[A-Za-z0-9_-]{1,64})$' } } }
  - { id: app_dest, kind: cloudwatch-logs, log_group: prod-app, format: request_lines, request: { id: '\[(?P<request_id>\S+)\] ', lines: [{ name: started, regex: '(?P<ip>\S+) (?P<path>\S+)' }], dest: { regex: 'dest op=(?P<dest_op>[a-z_]{1,32}) h=(?P<dest_h>[0-9a-f]{4})$' } } }
  - { id: app_user, kind: cloudwatch-logs, log_group: prod-app, format: request_lines, yields: http_user, request: { id: '\[(?P<request_id>\S+)\] ', lines: [{ name: started, regex: '(?P<ip>\S+) (?P<path>\S+)' }], user_id: { from: app_line, regex: 'actor kind=(?P<user_kind>[a-z_]{1,32}) id=(?P<user_id>[A-Za-z0-9_-]{1,64})$' } } }
`

// logsGuideChecks は log_hygiene が読むソース (設定に書いたものだけが log_hygiene の記録を出す。ADR 0050)。
const logsGuideChecks = `endpoints:
  signup: [{ methods: [POST], paths: [/users] }]
  login: [{ paths: [/users/sign_in] }]
checks:
  log_hygiene: { sources: [app_text], kinds: [debug_sql] }
  user_denied: { sources: [app_user] }
  signup_burst: { path_sources: [nginx, alb], sources: [app_state], endpoints: [signup], success_statuses: [201] }
  user_inactive_access: { sources: [app_state], states: [withdrawn] }
  client_mismatch: { sources: [waf], families: [{ name: browser, kind: browser, claim: 'Mozilla' }] }
  signup_waf: { sources: [waf], endpoints: [signup] }
  signup_waf_risk: { labels: [awswaf:managed:aws:acfp:risk_score:high] }
  endpoint_denied_spike: { sources: [nginx, alb], statuses: [401], endpoints: [login] }
  endpoint_error_spike: { error_statuses: [500] }
  dest_fanout: { sources: [app_dest], ops: [reset_request] }
`

// logsGuideTable は「チェックと記録の対応」の表を、Registry (チェックの Needs / StoredNeeds) とソースの種類 (kindsOf) から作る。
// 行は「要るソースの組」ごと。並びは Registry の登録順で最初に出た順。
func logsGuideTable(t *testing.T) string {
	t.Helper()
	h := newHarnessWith(t, logsGuideSources, logsGuideChecks)
	// 形式を全部書いているか (形式を足したのに上の設定に足していなければ落とす)
	formats := map[string]bool{}
	for _, src := range h.cfg.Sources {
		if src.Kind == config.KindCloudWatchLogs {
			formats[src.Format] = true
		}
	}
	for _, f := range config.Formats() {
		if !formats[f] {
			t.Fatalf("format %s is not in logsGuideSources", f)
		}
	}
	// レコードの種類 → それを出すソースの書き方 (cloudwatch-logs は形式を名前順に並べる)
	labels := map[record.Kind][]string{}
	logFormats := map[record.Kind][]string{}
	for _, src := range h.cfg.Sources {
		for _, k := range kindsOf(h.cfg, src) {
			if src.Kind == config.KindCloudWatchLogs {
				if !contains(logFormats[k], src.Format) {
					logFormats[k] = append(logFormats[k], src.Format)
				}
				continue
			}
			if !contains(labels[k], src.Kind) {
				labels[k] = append(labels[k], src.Kind)
			}
		}
	}
	// cloudtrail-s3 は cloudtrail-lookup と同じ記録を出すが、同じ設定に並べられない (ADR 0063) ので、ここで並べる
	for _, k := range kindsOf(h.cfg, config.Source{Kind: config.KindCloudTrailS3}) {
		labels[k] = append(labels[k], config.KindCloudTrailS3)
	}
	for k, fs := range logFormats {
		sort.Strings(fs)
		labels[k] = append(labels[k], config.KindCloudWatchLogs+" ("+strings.Join(fs, " / ")+")")
	}
	reg := checks.NewRegistry()
	type row struct{ kinds, checks []string }
	rows := map[string]*row{}
	var order []string
	for _, name := range reg.Names() {
		c, _ := reg.Get(name)
		needs := append([]record.Kind{}, c.Needs()...)
		if sn, ok := c.(checks.StoredNeeder); ok {
			needs = append(needs, sn.StoredNeeds()...)
		}
		var srcs, kinds []string
		for _, k := range needs {
			if len(labels[k]) == 0 {
				t.Fatalf("%s needs %s, which no source in logsGuideSources yields (add the new source kind there)", name, k)
			}
			kinds = append(kinds, string(k))
			if l := strings.Join(labels[k], " か "); !contains(srcs, l) {
				srcs = append(srcs, l)
			}
		}
		if len(needs) == 0 {
			// 収集させず、ほかのチェックの収集が残した日の値を読むチェック (source_volume_drop。ADR 0109。source_hour_gap。ADR 0162)
			srcs, kinds = []string{"cloudwatch-logs (どの形式も。ほかのチェックが読んだソース)"}, []string{"(日の値を読むだけ。source_volume_drop は lines_total・lines_hours、source_hour_gap は collect: hourly か request_lines のソースの部品ごとの数)"}
		}
		key := strings.Join(srcs, " + ")
		if rows[key] == nil {
			rows[key] = &row{}
			order = append(order, key)
		}
		for _, k := range kinds {
			if !contains(rows[key].kinds, k) {
				rows[key].kinds = append(rows[key].kinds, k)
			}
		}
		rows[key].checks = append(rows[key].checks, fmt.Sprintf("%s (%s)", name, c.Cadence()))
	}
	var b strings.Builder
	b.WriteString("| ソース (kind。括弧は format) | 出る記録 | 動くチェック (周期) |\n|---|---|---|\n")
	for _, key := range order {
		fmt.Fprintf(&b, "| %s | %s | %s |\n", key, strings.Join(rows[key].kinds, ", "), strings.Join(rows[key].checks, ", "))
	}
	return b.String()
}

// doctorSample は doctor の解釈率のサンプル (直近の行) の応答。
func doctorSample(matched, unmatched int) cwlogstest.Response {
	var rows []map[string]string
	for i := 0; i < matched; i++ {
		rows = append(rows, cwlogstest.Rows("@timestamp", "2026-10-21 08:00:00.000", "@message", "ok", "arata_matched", "1"))
	}
	for i := 0; i < unmatched; i++ {
		rows = append(rows, cwlogstest.Rows("@timestamp", "2026-10-21 08:00:00.000", "@message", "Started GET", "arata_matched", "0"))
	}
	return cwlogstest.Response{Rows: rows}
}

// TestLogsGuideTable は arata help ai logs の「チェックと記録の対応」の表が、コードから作った表と一字一句同じであることを固定する。
// チェックを足す・Needs を変える・ソースの種類や形式を足すと落ちる。落ちたら、出力された表を docs/ai/logs.md に貼る。
func TestLogsGuideTable(t *testing.T) {
	tp, err := ai.Lookup("logs")
	if err != nil {
		t.Fatal(err)
	}
	want := logsGuideTable(t)
	var got []string
	for _, s := range tp.Parse().Sections {
		if s.Title != "チェックと記録の対応" {
			continue
		}
		for _, line := range strings.Split(s.Body, "\n") {
			if strings.HasPrefix(line, "|") {
				got = append(got, line)
			}
		}
	}
	if strings.Join(got, "\n")+"\n" != want {
		t.Fatalf("docs/ai/logs.md の「チェックと記録の対応」の表がコードと違う。次の表に置き換える:\n%s", want)
	}
}

// TestDoctorLogsGuideHints は doctor が「足りない記録」を出す行に、arata help ai logs の該当の節を添えることを確かめる。
// 節の名前は文書に実在するものだけ。
func TestDoctorLogsGuideHints(t *testing.T) {
	tp, err := ai.Lookup("logs")
	if err != nil {
		t.Fatal(err)
	}
	titles := map[string]bool{}
	for _, s := range tp.Parse().Sections {
		titles[s.Title] = true
	}
	for _, sec := range []string{LogsGuideChecks, LogsGuideCollect, LogsGuideVerify, LogsGuidePitfalls} {
		if !titles[sec] {
			t.Errorf("arata help ai logs has no section %q", sec)
		}
	}
	// ロググループが無い (web)、解釈率が低い (app)、行が無い (quiet)、ソースが無くチェックが skip (waf_block_trend など)
	h := newHarnessWith(t, `
  - { id: web, kind: cloudwatch-logs, log_group: prod-nginx-access, format: nginx_access }
  - { id: app, kind: cloudwatch-logs, log_group: prod-app, format: json, fields: { ip: remote_ip, path: path } }
`, "")
	h.logs.LogGroups = []string{"prod-app"}
	h.logs.On("sort @timestamp desc", doctorSample(10, 90))
	res := Doctor(t.Context(), h.cfg, h.deps, 24*time.Hour)
	hints := map[string]string{}
	for _, row := range res.Rows {
		switch {
		case row.Code == "LOG_GROUP_MISSING", row.Code == "FORMAT_MISMATCH":
			hints[row.Code] = row.Hint
		case row.Item == "check" && strings.Contains(row.Detail, "skip される"):
			hints["skip"] = row.Hint
		case row.Hint != "":
			t.Errorf("unexpected hint on %+v", row)
		}
	}
	for key, sec := range map[string]string{"LOG_GROUP_MISSING": LogsGuideCollect, "FORMAT_MISMATCH": LogsGuidePitfalls, "skip": LogsGuideChecks} {
		if want := "arata help ai logs (「" + sec + "」)"; hints[key] != want {
			t.Errorf("%s: hint %q, want %q", key, hints[key], want)
		}
	}
	// 表: 案内は表の後ろに 1 行ずつ (同じものは 1 回)。足りない記録が無ければ出さない
	var out bytes.Buffer
	if err := res.WriteTable(&out); err != nil {
		t.Fatal(err)
	}
	for _, sec := range []string{LogsGuideCollect, LogsGuidePitfalls, LogsGuideChecks} {
		if n := strings.Count(out.String(), "arata help ai logs (「"+sec+"」)"); n != 1 {
			t.Errorf("table must show the hint for %q once, got %d:\n%s", sec, n, out.String())
		}
	}
	ok := &DoctorResult{Rows: []DoctorRow{{Source: "trail", Kind: "cloudtrail-lookup", Item: "permission", Status: DoctorOK}}}
	out.Reset()
	if err := ok.WriteTable(&out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "arata help ai logs") {
		t.Errorf("no hint when nothing is missing:\n%s", out.String())
	}

	// 行が無い (warn) にも、確かめ方の節を添える
	h2 := newHarnessWith(t, `
  - { id: quiet, kind: cloudwatch-logs, log_group: prod-nginx-access, format: nginx_access }
`, "")
	h2.logs.LogGroups = []string{"prod-nginx-access"}
	res = Doctor(t.Context(), h2.cfg, h2.deps, 24*time.Hour)
	found := false
	for _, row := range res.Rows {
		if row.Source == "quiet" && row.Item == "match_rate" {
			found = true
			if want := "arata help ai logs (「" + LogsGuideVerify + "」)"; row.Status != DoctorWarn || row.Hint != want {
				t.Errorf("no lines: %+v, want hint %q", row, want)
			}
		}
	}
	if !found {
		t.Fatal("no match_rate row for the source without lines")
	}
}

// TestRequestLinesGuide は arata help ai request_lines の見本が、そのまま読める設定で、見本の行をリクエストの鍵でまとめられることを確かめる。
func TestRequestLinesGuide(t *testing.T) {
	tp, err := ai.Lookup("request_lines")
	if err != nil {
		t.Fatal(err)
	}
	body := tp.Markdown()
	_, rest, ok := strings.Cut(body, "```yaml\nsources:\n")
	if !ok {
		t.Fatal("見本の設定 (```yaml) が無い")
	}
	yml, _, _ := strings.Cut(rest, "```")
	h := newHarnessWith(t, yml, "")
	src := h.cfg.Sources[len(h.cfg.Sources)-1]
	if src.Format != config.FormatRequestLines || src.Request == nil || len(src.Request.Lines) != 3 {
		t.Fatalf("見本の設定: %+v", src)
	}
	// 雛形 (config init) とテストの見本と同じ鍵
	if !strings.Contains(requestLinesSource, "id: '"+src.Request.ID+"'") {
		t.Fatalf("見本の鍵がテストの設定と違う: %s", src.Request.ID)
	}
	_, rest, _ = strings.Cut(body, "```\n")
	sample, _, _ := strings.Cut(rest, "```")
	id := regexp.MustCompile(src.Request.ID)
	lines := strings.Split(strings.TrimSpace(sample), "\n")
	if len(lines) < 3 {
		t.Fatalf("見本の行: %q", sample)
	}
	for _, l := range append(lines, "[5b0c1d2e-7a3f-4c1b-9e2d-0a1b2c3d4e5f] ActionController::RoutingError (No route matches [GET] \"/x\"):") {
		if m := id.FindStringSubmatch(l); m == nil || m[1] != "5b0c1d2e-7a3f-4c1b-9e2d-0a1b2c3d4e5f" {
			t.Errorf("見本の鍵が見本の行に当たらない: %q → %v", l, m)
		}
	}
	if m := regexp.MustCompile(src.Request.Lines[0].Regex).FindStringSubmatch(lines[0]); m == nil {
		t.Errorf("最初の行の正規表現が見本の行に当たらない: %q", lines[0])
	}
	// 顧客の情報を書かない: アカウント ID は架空の値だけ、メールアドレスは書かない
	for _, n := range regexp.MustCompile(`\b\d{12}\b`).FindAllString(body, -1) {
		if n != "123456789012" && n != "111122223333" {
			t.Errorf("account id %s", n)
		}
	}
	if m := regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`).FindString(body); m != "" {
		t.Errorf("email address %q", m)
	}
}
