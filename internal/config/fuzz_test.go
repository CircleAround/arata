package config

import (
	"github.com/CircleAround/arata/internal/pathids"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// ファズテスト (ADR 0041)。設定は利用者が書くファイル。壊れた値でもパニックせず、受け入れた値は書いたとおりの意味になる。

func FuzzParseDuration(f *testing.F) {
	durationRe, delayRe := regexp.MustCompile(durationPattern), regexp.MustCompile(delayPattern) // 設定のスキーマの pattern (ADR 0137)
	for _, s := range []string{"26h", "30d", "1d", "90m", "0d", "0", "-1d", "1.5h", "1h30m", "d", "", "106751d", "106752d", "213504d", "9223372036854775807d", "1e3d", " 1d", "+1d", "1dd"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		d, err := ParseDuration(s)
		if err != nil {
			if d != 0 {
				t.Fatalf("ParseDuration(%q) がエラーなのに %v を返した", s, d)
			}
		} else {
			if d <= 0 {
				t.Fatalf("ParseDuration(%q) = %v: 正でない", s, d)
			}
			// 日数は桁あふれで別の長さにならない
			if n, ok := strings.CutSuffix(s, "d"); ok {
				if days, err := strconv.Atoi(n); err != nil || d/(24*time.Hour) != time.Duration(days) || d%(24*time.Hour) != 0 {
					t.Fatalf("ParseDuration(%q) = %v: 書いた日数と違う", s, d)
				}
			}
		}
		if d2, err := parseDelay(s); err == nil && d2 < 0 {
			t.Fatalf("parseDelay(%q) = %v: 負", s, d2)
		} else if err == nil && !delayRe.MatchString(s) {
			t.Fatalf("parseDelay(%q) は受け入れるが、設定のスキーマの形に合わない", s)
		}
		if err == nil && !durationRe.MatchString(s) {
			t.Fatalf("ParseDuration(%q) は受け入れるが、設定のスキーマの形に合わない", s)
		}
	})
}

func FuzzParseStore(f *testing.F) {
	storeRe := regexp.MustCompile(storePattern)
	for _, s := range []string{"dir:///var/lib/arata/acme", "dir://", "s3://example-bucket/arata/acme", "s3://example-bucket", "s3://example-bucket/", "s3:///x", "s3://b//x", "s3://b/a//c/",
		"s3://b/../x", "file:///x", "", "S3://b/x", "s3://b/a/"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, u string) {
		st, err := parseStore(u)
		if err != nil {
			if st != (Store{}) {
				t.Fatalf("parseStore(%q) がエラーなのに %+v を返した", u, st)
			}
			return
		}
		if !storeRe.MatchString(u) {
			t.Fatalf("parseStore(%q) は受け入れるが、設定のスキーマの形に合わない", u)
		}
		switch st.Scheme {
		case "dir":
			if st.Dir == "" || u != "dir://"+st.Dir || st.Bucket != "" || st.Prefix != "" {
				t.Fatalf("parseStore(%q) = %+v", u, st)
			}
		case "s3":
			if st.Bucket == "" || strings.Contains(st.Bucket, "/") || st.Dir != "" {
				t.Fatalf("parseStore(%q) = %+v: バケット名が不正", u, st)
			}
			// 接頭辞はキーの先頭になる。空の区間があると、同じ場所を別のキーとして読み書きする
			if strings.HasPrefix(st.Prefix, "/") || strings.HasSuffix(st.Prefix, "/") || strings.Contains(st.Prefix, "//") {
				t.Fatalf("parseStore(%q) = %+v: 接頭辞に空の区間", u, st)
			}
			if rest := strings.TrimPrefix(u, "s3://"+st.Bucket); strings.Trim(rest, "/") != st.Prefix && strings.TrimSuffix(strings.TrimPrefix(rest, "/"), "/") != st.Prefix {
				t.Fatalf("parseStore(%q) = %+v: 接頭辞が書いたものと違う", u, st)
			}
		default:
			t.Fatalf("parseStore(%q) = %+v: 知らない scheme", u, st)
		}
	})
}

// 設定ファイル全体。読めたら検証済みの値が入っている。読めなければエラー (パニックしない)。
func FuzzLoad(f *testing.F) {
	for _, p := range []string{"../../examples/arata.yaml", "../../examples/arata-trail-s3.yaml"} {
		b, err := os.ReadFile(p)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	for _, s := range []string{
		"name: a\nstore: dir:///tmp/x\naudit_account: none\nsources: [{id: t, kind: cloudtrail-s3, bucket: b-1, prefix: x/../y, account_id: '123456789012', regions: [us-east-1]}]\nprofiles: {d: {window: 1h, checks: [root_usage]}}\n",
		"name: acme\nstore: dir:///tmp/x\naudit_account: none\n", "name: acme\nstore: s3://example-bucket/p\naudit_account: none\nsources: [{id: a, kind: cloudtrail-lookup}]\nprofiles: {daily: {checks: [default-daily]}}\n",
		"sources: [{id: web, kind: cloudwatch-logs, log_group: prod-nginx-access, format: nginx_access, yields: http_access, ingest_delay: 0d}]\n",
		"name: a\nstore: dir:///tmp/x\naudit_account: none\nsources: [{id: app, kind: cloudwatch-logs, log_group: prod-app, regions: [ap-northeast-1], format: request_lines, yields: http_user, request: {id: '\\[(?P<request_id>\\w+)\\]', lines: [{name: s, regex: 'Started (?P<path>\\S+) for (?P<ip>\\S+)'}], user_id: {from: app_line, regex: 'actor kind=(?P<user_kind>[a-z]+) id=(?P<user_id>\\d+)$'}}}]\nprofiles: {daily: {window: 24h, checks: [probe_paths], records: [http_user]}}\n",
		"name: a\nstore: dir:///tmp/x\naudit_account: none\nsources: [{id: t, kind: cloudtrail-lookup}]\nprofiles: {hourly: {window: 1h, min_severity: high, checks: [root_usage, ecs_exec]}}\n",
		"name: a\nstore: dir:///tmp/x\naudit_account: none\nsources: [{id: web, kind: cloudwatch-logs, log_group: prod-nginx-access, regions: [ap-northeast-1], format: nginx_access, path_ids: {segments: ['[0-9]{1,20}'], templates: ['/users/:id/profile', '/billing/charges/:id/:any'], formats: [json], max_segments: 8}}]\nprofiles: {daily: {window: 24h, checks: [probe_paths]}}\n",
		"name: a\nstore: dir:///tmp/x\naudit_account: none\nsources: [{id: t, kind: cloudtrail-lookup}]\nprofiles: {hourly: {window: 1h, min_severity: info, checks: [root_usage]}}\n",
		"name: a\nstore: dir:///tmp/x\naudit_account: none\nsources: [{id: t, kind: cloudtrail-lookup}]\nprofiles: {hourly: {window: 1h, min_severity: '', checks: [root_usage]}}\n",
		"name: a\nstore: dir:///tmp/x\naudit_account: none\nsources: [{id: t, kind: cloudtrail-lookup}]\nprofiles: {hourly: {window: 1h, min_severity: ~, checks: [root_usage]}}\n",
		"name: a\nstore: dir:///tmp/x\naudit_account: none\nsources: [{id: web, kind: cloudwatch-logs, log_group: prod-nginx-access, format: nginx_access, parts: 15m}, {id: t, kind: cloudtrail-lookup, parts: 1h}]\nprofiles: {daily: {window: 24h, checks: [probe_paths]}}\n",
		"name: a\nstore: dir:///tmp/x\naudit_account: none\nsources: [{id: web, kind: cloudwatch-logs, log_group: prod-nginx-access, format: nginx_access, parts: 15M}]\n",
		// source_volume_drop の sources: all (ADR 0135)
		"name: a\nstore: dir:///tmp/x\naudit_account: none\nsources: [{id: web, kind: cloudwatch-logs, log_group: prod-nginx-access, format: nginx_access}, {id: t, kind: cloudtrail-lookup}]\nprofiles: {daily: {window: 24h, checks: [source_volume_drop]}}\nchecks: {source_volume_drop: {sources: all}}\n",
		"name: a\nstore: dir:///tmp/x\naudit_account: none\nsources: [{id: all, kind: cloudwatch-logs, log_group: prod-nginx-access, format: nginx_access}]\nchecks: {source_volume_drop: {sources: [all, all]}}\n",
		// waf_collateral.labels の exclude_rules (ADR 0142 の追記)
		"name: a\nstore: dir:///tmp/x\naudit_account: none\nsources: [{id: waf, kind: cloudwatch-logs, log_group: aws-waf-logs-example, format: wafv2, collect: hourly}]\nchecks: {waf_managed_labels: {sources: [waf], labels: ['awswaf:managed:aws:bot-control:bot:verified']}, waf_collateral: {labels: [{label: 'awswaf:managed:aws:bot-control:bot:verified', severity: medium, exclude_rules: [crawler-limit-example, 'a|b', crawler-limit-example]}]}}\n",
		"sources: [null]\nprofiles: {x: null}\nchecks: null\n", "profiles: {a: {window: 9223372036854775807d}}\n", "name: [1]\n", "- x\n", "a: &a [*a]\n", "",
	} {
		f.Add([]byte(s))
	}
	dir, err := os.MkdirTemp("", "arata-fuzz-*")
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "arata.yaml")
	f.Fuzz(func(t *testing.T, b []byte) {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(path)
		if err != nil {
			if cfg != nil {
				t.Fatal("エラーなのに設定を返した")
			}
			return
		}
		// Load が通す設定は、スキーマにも合う (例外は schematest.Input の asRead と logsOnlyFields の 3 つだけ。ADR 0137)
		schemaInput.Accepts(t, b)
		if cfg.Store.Scheme != "dir" && cfg.Store.Scheme != "s3" {
			t.Fatalf("store を検証せずに受け入れた: %+v", cfg.Store)
		}
		ids := map[string]bool{}
		for _, s := range cfg.Sources {
			if s.ID == "" || ids[s.ID] || !SupportedKinds[s.Kind] || s.IngestDelay < 0 {
				t.Fatalf("source を検証せずに受け入れた: %+v", s)
			}
			// id はストアのパスに使う (ADR 0037)
			if strings.ContainsAny(s.ID, `/\`) || strings.Contains(s.ID, "..") {
				t.Fatalf("パスの区切りを含む source の id を受け入れた: %q", s.ID)
			}
			ids[s.ID] = true
			// 部品の長さは 15 分か 1 時間だけで、cloudwatch-logs だけ (ADR 0101 の 1 節。ストアの部品の書式と重なりの検査はこの 2 つだけを前提にする)
			if l := s.PartLength(); (l != 15*time.Minute && l != time.Hour) || (s.Parts != "" && s.Kind != KindCloudWatchLogs) || (s.Parts != "" && s.Parts != PartsQuarter && s.Parts != PartsHour) {
				t.Fatalf("parts を検証せずに受け入れた: %+v", s)
			}
			// cloudtrail-s3 の値は S3 のキーと読み取り専用ロールのパラメータになる (ADR 0063): バケットは名前だけ、接頭辞に空・.・.. の区間やワイルドカードが無い、アカウントは 12 桁
			if s.Kind == KindCloudTrailS3 {
				if !bucketName.MatchString(s.Bucket) || !accountID.MatchString(s.AccountID) || len(s.Regions) == 0 {
					t.Fatalf("cloudtrail-s3 を検証せずに受け入れた: %+v", s)
				}
				for _, seg := range strings.Split(strings.Trim(s.Prefix, "/"), "/") {
					if s.Prefix != "" && (seg == "" || seg == "." || seg == ".." || seg == "AWSLogs") || strings.ContainsAny(s.Prefix, "*?") {
						t.Fatalf("cloudtrail-s3 の prefix を検証せずに受け入れた: %q", s.Prefix)
					}
				}
			} else if s.Bucket != "" || s.Prefix != "" || s.AccountID != "" || s.OrganizationID != "" {
				t.Fatalf("cloudtrail-s3 でないソースに bucket などを受け入れた: %+v", s)
			}
		}
		userSources := 0
		for _, s := range cfg.Sources {
			// http_user だけを出すソースは、ユーザー ID の取り方を持つ (何も出さないソースを受け取らない。ADR 0075)
			if s.Yields == YieldsHTTPUser && (s.Format != FormatRequestLines || s.UserIDFrom() == UserIDFromNone) {
				t.Fatalf("ユーザー ID の取り方の無い yields: http_user を受け入れた: %+v", s)
			}
			if s.UserIDFrom() != UserIDFromNone {
				userSources++
			}
			// path_ids を受け入れたソースは、検証した規則を持ち、その文は長さの上限に収まる (ADR 0087 の 5 節)
			if s.PathIDs != nil && (s.PathRules() == nil || s.PathRules().QueryLen() > pathids.MaxQueryLen) {
				t.Fatalf("path_ids を検証せずに受け入れた: %+v", s.PathIDs)
			}
		}
		for name, p := range cfg.Profiles {
			if strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
				t.Fatalf("パスの区切りを含む profile 名を受け入れた: %q", name)
			}
			// records は決まった種類だけで、重複が無く、それを出すソースがある
			seen := map[string]bool{}
			for _, r := range p.Records {
				if !contains(ProfileRecords, r) || seen[r] || userSources == 0 {
					t.Fatalf("profile %s の records を検証せずに受け入れた: %v", name, p.Records)
				}
				seen[r] = true
			}
			// 重大度の下限は、決まった値か、書いていない (下限なし) だけ。書いたのに空・null は受け取らない (ADR 0082)
			if p.MinSeverity != "" && !contains(MinSeverities, p.MinSeverity) || p.MinSeverityRaw.Kind != 0 && p.MinSeverity == "" {
				t.Fatalf("profile %s の min_severity を検証せずに受け入れた: %q", name, p.MinSeverity)
			}
		}
		// source_volume_drop の見るソースは、設定の cloudwatch-logs のソースだけ (all を広げた後に all の語は残らない。ADR 0135 の 1 節)
		kinds := map[string]string{}
		for _, s := range cfg.Sources {
			kinds[s.ID] = s.Kind
		}
		for _, id := range cfg.Checks.SourceVolumeDrop.Sources {
			if kinds[id] != KindCloudWatchLogs {
				t.Fatalf("source_volume_drop.sources を検証せずに受け入れた: %v", cfg.Checks.SourceVolumeDrop.Sources)
			}
		}
		cfg.MaxIngestDelay()
		cfg.AuditLogGroups()
	})
}

// FuzzParseAuditAccount は --audit-account / audit_account の値 (利用者の入力) の解釈を確かめる。
// 守る規則: 受け付けるのは「ASCII の数字ちょうど 12 桁」か「none」だけ。受け付けた ID は入力そのもので、none と同時には成り立たない。
// 受け付けた値は allowlist の account: と設定の YAML に引用符付きでそのまま書くので、数字以外 (改行・引用符・空白) を 1 文字も通さない。
func FuzzParseAuditAccount(f *testing.F) {
	for _, s := range []string{"111122223333", "999999999999", "none", "", "None", " none", "none\n", "11112222333", "1111222233334", "111122223333\n", "１１１１２２２２３３３３",
		"1111 2222 3333", "0x1111222233", "1e11", "-11122223333", "+11122223333", "111122223333\"\nprincipals: []", "\x00", "nonenone"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		id, none, err := ParseAuditAccount(s)
		if err != nil {
			if id != "" || none {
				t.Fatalf("ParseAuditAccount(%q) がエラーなのに %q, %v を返した", s, id, none)
			}
			if s == AuditAccountNone {
				t.Fatalf("none を拒否した: %v", err)
			}
			return
		}
		if none {
			if s != AuditAccountNone || id != "" {
				t.Fatalf("ParseAuditAccount(%q) = %q, none", s, id)
			}
			return
		}
		if id != s || len(id) != 12 {
			t.Fatalf("ParseAuditAccount(%q) = %q: 入力そのものの 12 桁でない", s, id)
		}
		for i := 0; i < len(id); i++ {
			if id[i] < '0' || id[i] > '9' {
				t.Fatalf("ParseAuditAccount(%q) が数字以外を通した", s)
			}
		}
	})
}
