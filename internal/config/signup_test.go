package config

import (
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// signup_burst (ADR 0098 の 3 節。パスで数える形) の設定。値はすべて架空。

const signupPaths = `  signup_burst:
    path_sources: [web]
    paths: [/users, /api/signup]
    methods: [POST]
    success_statuses: [201, 302]
`

func TestSignupBurstDefaults(t *testing.T) {
	s := DefaultChecks().SignupBurst
	if len(s.PathSources) != 0 || len(s.Paths) != 0 || len(s.Methods) != 0 || len(s.SuccessStatuses) != 0 {
		t.Fatalf("path_sources・paths・methods・success_statuses は既定で空 (暗黙の既定を持たない): %+v", s)
	}
	if s.Window != "10m" || s.WindowDuration() != 10*time.Minute || s.MinCount != 3 || s.SharedMinCount != 15 {
		t.Fatalf("既定: %+v", s)
	}
}

func TestSignupBurstPathSources(t *testing.T) {
	for _, src := range []string{railsRequest, "    format: nginx_access\n", "    format: alb_access\n"} {
		cfg, err := Load(write(t, logsSource(src)+"checks:\n"+signupPaths))
		if err != nil {
			t.Fatalf("%s: %v", src, err)
		}
		s := cfg.Checks.SignupBurst
		if !s.CountsPaths("web") || s.CountsPaths("trail") || ints(s.SuccessStatuses) != "201,302" {
			t.Fatalf("%+v", s)
		}
	}
}

func TestSignupBurstInvalid(t *testing.T) {
	without := func(key string) string {
		var out []string
		for _, l := range strings.Split(signupPaths, "\n") {
			if !strings.HasPrefix(strings.TrimSpace(l), key+":") {
				out = append(out, l)
			}
		}
		return strings.Join(out, "\n")
	}
	for _, c := range []struct{ name, body, want string }{
		{"知らないソース", "  signup_burst:\n    path_sources: [nope]\n    paths: [/users]\n    methods: [POST]\n    success_statuses: [201]\n", `source "nope"`},
		{"cloudwatch-logs でないソース", strings.Replace(signupPaths, "[web]", "[trail]", 1), "cloudwatch-logs"},
		{"同じソースを 2 回", strings.Replace(signupPaths, "[web]", "[web, web]", 1), "twice"},
		{"paths が無い", without("paths"), "paths is required"},
		{"methods が無い", without("methods"), "methods is required"},
		{"success_statuses が無い", without("success_statuses"), "success_statuses is required"},
		{"/ で始まらないパス", strings.Replace(signupPaths, "/users,", "users,", 1), "must start with /"},
		{"空のメソッド", strings.Replace(signupPaths, "[POST]", `[""]`, 1), "methods"},
		{"範囲の外のステータス", strings.Replace(signupPaths, "[201, 302]", "[99]", 1), "100-599"},
		{"window が 1 時間を超える", signupPaths + "    window: 2h\n", "window"},
		{"window が分の単位でない", signupPaths + "    window: 90s\n", "window"},
		{"min_count が 1", signupPaths + "    min_count: 1\n", "min_count"},
		{"shared_min_count が min_count より小さい", signupPaths + "    min_count: 5\n    shared_min_count: 4\n", "shared_min_count"},
	} {
		_, err := Load(write(t, logsSource(railsRequest)+"checks:\n"+c.body))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want containing %q", c.name, err, c.want)
		}
	}
}

// 送り元・パス・メソッド・ステータスを取り出さない形式のソースは数えられないので誤りにする。
func TestSignupBurstNeedsFields(t *testing.T) {
	for _, c := range []struct{ name, src, want string }{
		{"request_lines で method が無い", strings.Replace(railsRequest, `(?P<method>[A-Z]+)`, `[A-Z]+`, 1), "method"},
		{"json で status が無い", "    format: json\n    fields: { ip: remote_ip, path: path, method: method }\n", "status"},
		{"regex で method が無い", "    format: regex\n    regex: '^(?P<ip>\\S+) (?P<path>\\S+) (?P<status>\\d+)$'\n", "method"},
		{"http_user だけのソース", railsRequest + userBlock("app_line", actorRegex) + "    yields: http_user\n", "http_access"},
	} {
		_, err := Load(write(t, logsSource(c.src)+"checks:\n"+signupPaths))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want containing %q", c.name, err, c.want)
		}
	}
	// json と regex でも、4 つを取り出していれば通る
	for _, src := range []string{
		"    format: json\n    fields: { ip: remote_ip, path: path, method: method, status: status }\n",
		"    format: regex\n    regex: '^(?P<ip>\\S+) (?P<method>[A-Z]+) (?P<path>\\S+) (?P<status>\\d+)$'\n",
	} {
		if _, err := Load(write(t, logsSource(src)+"checks:\n"+signupPaths)); err != nil {
			t.Errorf("%s: %v", src, err)
		}
	}
}

// 集計の条件 (path_sources・paths・methods・success_statuses・window) は overrides で変えられない。判定の閾値は変えられる。
func TestSignupBurstOverrides(t *testing.T) {
	for _, key := range []string{"path_sources: [web]", "paths: [/x]", "methods: [PUT]", "success_statuses: [200]", "window: 5m"} {
		var o Checks
		if err := yaml.Unmarshal([]byte("signup_burst:\n  "+key+"\n"), &o); err != nil {
			t.Fatal(err)
		}
		if err := validateOverrides(o); err == nil {
			t.Errorf("%s: overrides で変えられてしまう", key)
		}
	}
	for _, key := range []string{"min_count: 5", "shared_min_count: 30"} {
		var o Checks
		if err := yaml.Unmarshal([]byte("signup_burst:\n  "+key+"\n"), &o); err != nil {
			t.Fatal(err)
		}
		if err := validateOverrides(o); err != nil {
			t.Errorf("%s: %v", key, err)
		}
	}
}

// 送り元の束と登録の方法の偏り (ADR 0106 の 4 節・7 節)。閾値は仮の値。
func TestSignupBurstPrefixAndVia(t *testing.T) {
	d := DefaultChecks().SignupBurst
	if d.PrefixMinCount != 6 || d.ViaBaselineDays != 14 || d.ViaMinBaselineDays != 7 || d.ViaFactor != 3 || d.ViaMinCount != 10 {
		t.Fatalf("既定: %+v", d)
	}
	for _, c := range []struct{ body, want string }{
		{"prefix_min_count: 1", "prefix_min_count"},
		{"via_baseline_days: 0\nvia_min_baseline_days: 3", ""},
		{"via_min_baseline_days: 20", "via_min_baseline_days"},
		{"via_factor: -1", "via_factor"},
		{"via_min_count: -1", "via_min_count"},
	} {
		s := DefaultChecks().SignupBurst
		err := yamlValidate(t, c.body, &s)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%q: %v", c.body, err)
		}
	}
}

// yamlValidate は body を s に重ね、既定を埋めて確かめる。
func yamlValidate(t *testing.T, body string, s *SignupBurst) error {
	t.Helper()
	if err := yaml.Unmarshal([]byte(body), s); err != nil {
		t.Fatal(err)
	}
	s.applyDefaults()
	return s.validate()
}
