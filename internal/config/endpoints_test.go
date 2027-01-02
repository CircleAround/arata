package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// 名前付きの口 (ADR 0153)。値はすべて架空。

// epBase は、口を引く検査をひととおり書いた設定。web は手前のログ (nginx)、app はアプリのログ (request_lines)、waf は WAF のログ。
const epBase = `
name: acme
store: dir:///var/lib/arata/acme
audit_account: none
sources:
  - id: trail
    kind: cloudtrail-lookup
  - id: web
    kind: cloudwatch-logs
    log_group: prod-nginx-access
    format: nginx_access
  - id: waf
    kind: cloudwatch-logs
    log_group: aws-waf-logs-prod
    format: wafv2
    collect: hourly
profiles:
  daily:
    window: 24h
    checks: [default-daily]
endpoints:
  login:              [{methods: [POST], paths: [/sign_in]}]
  signup:             [{methods: [POST], paths: [/users]}]
  password_reset_web: [{methods: [POST], paths: [/password]}]
  password_reset_app: [{methods: [POST], paths: [/api/app/password]}]
  profile_update:     [{methods: [PUT, PATCH], front_methods: [POST], paths: ['/users/:id']}]
  card_register:      [{methods: [POST], paths: ['/cards*', '/payments/*/card']}]
  payment_notify:     [{methods: [POST], paths: [/webhooks/pay]}]
  app_auth:           [{paths: ['/api/app/auth/**']}]
  app_all:            [{paths: ['/api/app/**']}]
  all_writes:         [{methods: [POST, PUT, PATCH, DELETE], paths: ['/**']}]
  orders:
    - {methods: [POST], paths: [/orders, '/orders/:id/pay']}
    - {methods: [PUT, PATCH], paths: ['/orders/:id']}
endpoint_groups:
  password_reset: [password_reset_web, password_reset_app]
  account:        [password_reset_web, profile_update]
checks:
  write_repeat:
    endpoints:
      - {use: payment_notify, exclude: true}
      - {use: card_register, min_count: 30, high_count: 100, min_subjects: 3}
      - {use: [password_reset_app, orders], min_count: 50}
      - {use: password_reset, min_count: 60}
      - {use: all_writes, min_subjects: 4}
  endpoint_abuse:
    sources: [web]
    endpoints: [login, password_reset, {use: card_register, min_count: 40, statuses: [200, 302]}]
    follow_ups: [{from: login, to: card_register}]
  endpoint_denied_spike:
    sources: [web]
    statuses: [400, 401, 403, 422]
    endpoints: [login, password_reset, account, app_auth, app_all]
  endpoint_error_spike:
    error_statuses: [500]
    endpoints: [{use: login, min_count: 5, severity: high}]
  login_bruteforce:
    endpoints: [login]
  signup_burst:
    path_sources: [web]
    success_statuses: [302]
    endpoints: [signup]
  signup_waf:
    sources: [waf]
    endpoints: [signup]
  waf_collateral:
    endpoints: [{use: payment_notify, severity: high}]
`

func loadEP(t *testing.T, body string) (*Config, error) {
	t.Helper()
	return Load(write(t, body))
}

func TestEndpointsResolve(t *testing.T) {
	cfg, err := loadEP(t, epBase)
	if err != nil {
		t.Fatal(err)
	}
	c := cfg.Checks
	// endpoint_abuse: 名前が画面の名前。束は 1 つにまとめる。行の線は行だけに付く。ソースは検査に 1 つ
	got := fmt.Sprintf("%+v", c.EndpointAbuse.Endpoints)
	for _, want := range []string{"Name:login Paths:[/sign_in] Methods:[POST]", "Name:password_reset Paths:[/password /api/app/password] Methods:[POST]",
		"Name:card_register Paths:[/cards* /payments/*/card] Methods:[POST] Statuses:[200 302] Sources:[web]"} {
		if !strings.Contains(got, want) {
			t.Errorf("endpoint_abuse: %q が無い: %s", want, got)
		}
	}
	ea := c.EndpointAbuse.Endpoints
	if len(ea) != 3 || ea[0].MinCount != nil || ea[2].MinCount == nil || *ea[2].MinCount != 40 || ea[2].MinDistinctIPs != nil {
		t.Errorf("endpoint_abuse の行の線: %+v", ea)
	}
	// endpoint_denied_spike: 広い口を下に書ける (上から最初の 1 行)。メソッドを書かない口は、メソッドを問わない。
	// 束 account は、上の束 password_reset で使った口を除いた残り (profile_update)。同じ口を、別の検査では口の名前で引ける
	if got := strings.ReplaceAll(fmt.Sprintf("%+v", c.EndpointDeniedSpike.Groups), " Parts:[]", ""); got != "[{Name:login Paths:[/sign_in] Methods:[POST]} {Name:password_reset Paths:[/password /api/app/password] Methods:[POST]} {Name:account Paths:[/users/:id] Methods:[PUT PATCH POST]} {Name:app_auth Paths:[/api/app/auth/**] Methods:[]} {Name:app_all Paths:[/api/app/**] Methods:[]}]" {
		t.Errorf("endpoint_denied_spike: %s", got)
	}
	if got := fmt.Sprintf("%+v", c.EndpointErrorSpike.GroupOverrides); got != "[{Group:login MinCount:5 Severity:high}]" {
		t.Errorf("endpoint_error_spike: %s", got)
	}
	if fmt.Sprint(c.LoginBruteforce.Paths, c.LoginBruteforce.Methods) != "[/sign_in] [POST]" {
		t.Errorf("login_bruteforce: %v %v", c.LoginBruteforce.Paths, c.LoginBruteforce.Methods)
	}
	if fmt.Sprint(c.SignupBurst.Paths, c.SignupBurst.Methods, c.SignupWAF.CreationPaths) != "[/users] [POST] [/users]" {
		t.Errorf("signup: %v %v %v", c.SignupBurst.Paths, c.SignupBurst.Methods, c.SignupWAF.CreationPaths)
	}
	if got := fmt.Sprintf("%+v", c.WAFCollateral.Endpoints); got != "[{Name:payment_notify Method:POST Methods:[] Path:/webhooks/pay Severity:high}]" {
		t.Errorf("waf_collateral: %s", got)
	}
	// write_repeat: 上から最初の 1 行。上の行で使った口 (password_reset_app) は、下の束から除く。メソッドの違う行を 2 つ持つ口も、行ごとに開く
	w := c.WriteRepeat
	var rows []string
	for _, o := range w.Overrides {
		s := strings.Join(o.Methods, "|") + " " + o.Path
		switch {
		case o.Exclude:
			s += " exclude"
		case o.MinCount != nil:
			s += fmt.Sprintf(" min=%v", *o.MinCount)
		case o.MinSubjects != nil:
			s += fmt.Sprintf(" subjects=%d", *o.MinSubjects)
		}
		rows = append(rows, s)
	}
	want := []string{"POST /webhooks/pay exclude", "POST /cards* min=30", "POST /payments/*/card min=30", "POST /api/app/password min=50",
		"POST /orders min=50", "POST /orders/:id/pay min=50", "PUT|PATCH /orders/:id min=50", "POST /password min=60", "POST|PUT|PATCH|DELETE /** subjects=4"}
	if strings.Join(rows, "\n") != strings.Join(want, "\n") {
		t.Errorf("write_repeat:\n%s\n期待\n%s", strings.Join(rows, "\n"), strings.Join(want, "\n"))
	}
	for ep, wantPath := range map[string]string{"POST /webhooks/pay": "/webhooks/pay", "POST /cards_new": "/cards*", "POST /cards": "/cards*", "POST /payments/:id/card": "/payments/*/card",
		"PATCH /orders/:id": "/orders/:id", "POST /password": "/password", "DELETE /anything/else": "/**", "POST /api/app/password": "/api/app/password"} {
		if o, ok := w.Override(ep); !ok || o.Path != wantPath {
			t.Errorf("write_repeat の %s: %v %s (期待 %s)", ep, ok, o.Path, wantPath)
		}
	}
	// 使った場所が残る (config show endpoints の材料)
	if got := strings.Join(cfg.endpointUse["password_reset_web"], " "); got != "checks.endpoint_abuse.endpoints checks.endpoint_denied_spike.endpoints checks.write_repeat.endpoints" {
		t.Errorf("使った場所: %s", got)
	}
}

// front_methods: 手前のログ (nginx・ALB・WAF) を読む検査は methods に足して当て、アプリのログを読む検査は使わない。
func TestEndpointsFrontMethods(t *testing.T) {
	cfg, err := loadEP(t, epBase)
	if err != nil {
		t.Fatal(err)
	}
	if g := cfg.Checks.EndpointDeniedSpike.Groups[2]; g.Name != "account" || fmt.Sprint(g.Methods) != "[PUT PATCH POST]" {
		t.Errorf("手前のソース: %+v", g)
	}
	// 同じ検査をアプリのログで読むと、methods だけ
	app := strings.Replace(epBase, "    format: nginx_access\n", "    format: request_lines\n    request:\n      id: '\\[(?P<request_id>[a-z0-9-]+)\\]'\n      lines:\n        - name: started\n          regex: 'Started (?P<method>[A-Z]+) \"(?P<path>[^\"?]*)[^\"]*\" for (?P<ip>\\S+) at '\n        - name: completed\n          regex: 'Completed (?P<status>\\d{3}) '\n", 1)
	cfg, err = loadEP(t, app)
	if err != nil {
		t.Fatal(err)
	}
	if g := cfg.Checks.EndpointDeniedSpike.Groups[2]; fmt.Sprint(g.Methods) != "[PUT PATCH]" {
		t.Errorf("アプリのソース: %v", g.Methods)
	}
	// 形式から決まらないソース (json・regex) は、method_view を書かせる
	js := strings.Replace(epBase, "    format: nginx_access\n", "    format: json\n    fields: {ip: remote_addr, path: uri, method: verb, status: code}\n", 1)
	if _, err := Load(write0(t, js)); err == nil || !strings.Contains(err.Error(), "write method_view: front") {
		t.Fatalf("json のソース: %v", err)
	}
	cfg, err = loadEP(t, strings.Replace(js, "    format: json\n", "    format: json\n    method_view: app\n", 1))
	if err != nil {
		t.Fatal(err)
	}
	if g := cfg.Checks.EndpointDeniedSpike.Groups[2]; fmt.Sprint(g.Methods) != "[PUT PATCH]" {
		t.Errorf("method_view: app: %v", g.Methods)
	}
	// write_repeat はアプリのログのメソッドだけ (front_methods は使わない)
	body := strings.Replace(epBase, "      - {use: payment_notify, exclude: true}\n", "      - {use: [payment_notify, profile_update], exclude: true}\n", 1)
	if cfg, err = loadEP(t, body); err != nil {
		t.Fatal(err)
	}
	if o, ok := cfg.Checks.WriteRepeat.Override("PATCH /users/:id"); !ok || fmt.Sprint(o.Methods) != "[PUT PATCH]" {
		t.Errorf("write_repeat: %v %v", ok, o.Methods)
	}
}

// modFn は設定の文を書き換える関数。
type modFn func(string) string

func (f modFn) andThen(g modFn) modFn { return func(s string) string { return g(f(s)) } }

// write0 は、スキーマとの照合をしないで設定を書く (誤りの設定用)。
func write0(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// 誤りにする書き方。どれも、黙って当たらない・二重に数える設定になるもの。
func TestEndpointsInvalid(t *testing.T) {
	rep := func(old, new string) modFn {
		return func(s string) string {
			if !strings.Contains(s, old) {
				t.Fatalf("置き換える行が無い: %q", old)
			}
			return strings.Replace(s, old, new, 1)
		}
	}
	for name, tc := range map[string]struct {
		mod  modFn
		want string
	}{
		"無い名前":                   {rep("endpoints: [login]\n  signup_burst", "endpoints: [nope]\n  signup_burst"), `no endpoint or endpoint group is named "nope"`},
		"口と束の名前の重なり":             {rep("  password_reset: [password_reset_web, password_reset_app]", "  login: [password_reset_web, password_reset_app]"), "also the name of an endpoint"},
		"束の中の束":                  {rep("  account:        [password_reset_web, profile_update]", "  account:        [password_reset, profile_update]"), "is a group"},
		"束に無い口":                  {rep("  account:        [password_reset_web, profile_update]", "  account:        [nope]"), `no endpoint is named "nope"`},
		"同じメソッドとパスの二重の定義":        {rep("  signup:             [{methods: [POST], paths: [/users]}]", "  signup:             [{methods: [POST, GET], paths: [/sign_in]}]"), "both define POST /sign_in"},
		"any_extension で同じ":      {rep("  signup:             [{methods: [POST], paths: [/users]}]", "  signup:             [{methods: [PATCH], paths: ['/users/:id.json']}]").andThen(rep("paths: ['/users/:id']}]", "paths: ['/users/:id'], any_extension: true}]")), "both define PATCH"},
		"メソッドの無い口の二重の定義":         {rep("  app_all:            [{paths: ['/api/app/**']}]", "  app_all:            [{paths: ['/api/app/auth/**']}]"), "for any method"},
		"front_methods のぶつかり":    {rep("  signup:             [{methods: [POST], paths: [/users]}]", "  signup:             [{methods: [POST], paths: ['/users/:id']}]"), "front_methods POST"},
		"front_methods だけ":       {rep("[{methods: [PUT, PATCH], front_methods: [POST], paths: ['/users/:id']}]", "[{front_methods: [POST], paths: ['/users/:id']}]"), "front_methods needs methods"},
		"パスが無い":                  {rep("  login:              [{methods: [POST], paths: [/sign_in]}]", "  login:              [{methods: [POST]}]"), "paths is required"},
		"正規表現のパス":                {rep("paths: [/sign_in]", "paths: ['^/sign_in$']"), "not a regular expression"},
		"小文字のメソッド":               {rep("  login:              [{methods: [POST], paths: [/sign_in]}]", "  login:              [{methods: [post], paths: [/sign_in]}]"), "upper-case"},
		"名前の形":                   {rep("  login:              [{methods: [POST], paths: [/sign_in]}]\n", "  login:              [{methods: [POST], paths: [/sign_in]}]\n  'a b': [{paths: [/x]}]\n"), "must be 1-64"},
		"口の定義に線":                 {rep("  login:              [{methods: [POST], paths: [/sign_in]}]", "  login:              [{methods: [POST], paths: [/sign_in], min_count: 5}]"), "min_count"},
		"使われない口":                 {rep("  login:              [{methods: [POST], paths: [/sign_in]}]\n", "  login:              [{methods: [POST], paths: [/sign_in]}]\n  unused: [{paths: [/x]}]\n"), `"unused" is not used by any check`},
		"使われない束":                 {rep("  account:        [password_reset_web, profile_update]", "  account:        [password_reset_web, profile_update]\n  spare: [login]"), `"spare" is not used by any check`},
		"同じ名前の行が 2 つ":            {rep("    endpoints: [login, password_reset, account, app_auth, app_all]", "    endpoints: [login, password_reset, login]"), "already listed in row 0"},
		"上の束で使った口":               {rep("    endpoints: [login, password_reset, account, app_auth, app_all]", "    endpoints: [password_reset, password_reset_web]"), "already used by row 0"},
		"口が残らない束":                {rep("    endpoints: [login, password_reset, account, app_auth, app_all]", "    endpoints: [password_reset_web, password_reset_app, password_reset]"), "every endpoint of the group"},
		"前の行に全部隠れた行":             {rep("    endpoints: [login, password_reset, account, app_auth, app_all]", "    endpoints: [app_all, app_auth]"), `"app_auth" is hidden by "app_all"`},
		"全部に当たる口を先に書いた":          {rep("      - {use: payment_notify, exclude: true}\n", "      - {use: all_writes, min_subjects: 4}\n      - {use: payment_notify, exclude: true}\n"), `hidden by "all_writes"`},
		"その検査に書けない上書き":           {rep("    endpoints: [login, password_reset, account, app_auth, app_all]", "    endpoints: [{use: login, min_count: 5}]"), `"min_count" cannot be written in this check's row`},
		"行に use が無い":             {rep("    endpoints: [{use: login, min_count: 5, severity: high}]", "    endpoints: [{min_count: 5, severity: high}]"), "use is required"},
		"古い行の書き方":                {rep("    endpoints: [login, password_reset, account, app_auth, app_all]", "    endpoints: [{name: login, paths: [/sign_in]}]"), "defined once under the top-level"},
		"古い groups":              {rep("    endpoints: [login, password_reset, account, app_auth, app_all]", "    groups: [{name: login, paths: [/sign_in]}]"), "checks.endpoint_denied_spike.groups is no longer read"},
		"古い overrides":           {rep("      - {use: payment_notify, exclude: true}\n", "").andThen(rep("  write_repeat:\n    endpoints:\n", "  write_repeat:\n    overrides:\n")), "checks.write_repeat.overrides is no longer read"},
		"古い sign-in の paths":     {rep("  login_bruteforce:\n    endpoints: [login]", "  login_bruteforce:\n    paths: [/sign_in]"), "checks.login_bruteforce.paths is no longer read"},
		"周期ごとの上書き":               {rep("    checks: [default-daily]", "    checks: [default-daily]\n    overrides: {login_bruteforce: {min_count: 50}}"), "A profile can differ in checks, window, min_severity"},
		"endpoint_abuse の隠れた行":   {rep("    endpoints: [login, password_reset, {use: card_register, min_count: 40, statuses: [200, 302]}]", "    endpoints: [all_writes, login]").andThen(rep("    follow_ups: [{from: login, to: card_register}]\n", "")), `"login" is hidden by "all_writes"`},
		"signup_burst のメソッドの組":   {rep("  signup_burst:\n    path_sources: [web]\n    success_statuses: [302]\n    endpoints: [signup]", "  signup_burst:\n    path_sources: [web]\n    success_statuses: [302]\n    endpoints: [orders]"), "one set of methods per row"},
		"denied の名前の形":           {rep("  app_all:            [{paths: ['/api/app/**']}]", "  App-All:            [{paths: ['/api/app/**']}]").andThen(rep("app_auth, app_all]", "app_auth, App-All]")), "must be 1-32 of a-z, 0-9 and _ here"},
		"error_spike の無い行":       {rep("    endpoints: [{use: login, min_count: 5, severity: high}]", "    endpoints: [{use: signup, min_count: 5}]"), "not a name listed in endpoint_denied_spike"},
		"sign-in の glob":         {rep("  login_bruteforce:\n    endpoints: [login]", "  login_bruteforce:\n    endpoints: [card_register]"), "must be written out"},
		"WAF で POST に見えない口":      {rep("  signup_waf:\n    sources: [waf]\n    endpoints: [signup]", "  signup_waf:\n    sources: [waf]\n    endpoints: [signup, orders]"), "counts POST in the WAF log"},
		"waf_collateral の口の形":    {rep("    endpoints: [{use: payment_notify, severity: high}]", "    endpoints: [{use: card_register, severity: high}]"), "one path and one set of methods"},
		"write_repeat の書き込みでない口": {rep("  app_auth:           [{paths: ['/api/app/auth/**']}]", "  app_auth:           [{methods: [GET], paths: ['/api/app/auth/**']}]").andThen(rep("      - {use: card_register, min_count: 30", "      - {use: app_auth, exclude: true}\n      - {use: card_register, min_count: 30")), "counts writes only"},
		"write_repeat の当たりえない区間": {rep("  payment_notify:     [{methods: [POST], paths: [/webhooks/pay]}]", "  payment_notify:     [{methods: [POST], paths: [/webhooks/0a1b2c3d4e5f60718293a4b5]}]"), "becomes :id"},
	} {
		t.Run(name, func(t *testing.T) {
			p := write0(t, tc.mod(epBase))
			if _, err := Load(p); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
}

// 行の書き方: 名前だけ、{use: 名前}、{use: [名前, …]}。
func TestEndpointRowYAML(t *testing.T) {
	var rows []WriteRow
	if err := yaml.Unmarshal([]byte("- a\n- {use: b, exclude: true}\n- {use: [c, d], min_count: 5}\n"), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 || fmt.Sprint(rows[0].Use, rows[1].Use, rows[1].Exclude, rows[2].Use, *rows[2].MinCount) != "[a] [b] true [c d] 5" {
		t.Fatalf("%+v", rows)
	}
	for body, want := range map[string]string{
		"- {use: a, nope: 1}":         `"nope" cannot be written in this check's row (it accepts use, exclude, min_count, high_count, subjects, min_subjects)`,
		"- {use: a, use: b}":          "written twice",
		"- {use: [a, [b]]}":           "each item must be a name",
		"- {use: {a: b}}":             "must be a name or a list of names",
		"- [a]":                       "must be a name or {use:",
		"- {use: a, min_count: many}": "min_count",
		"- ''":                        "is required",
		"- {path: /x, exclude: true}": "defined once under the top-level",
		"- {use: a, methods: [POST]}": "defined once under the top-level",
	} {
		if err := yaml.Unmarshal([]byte(body), &rows); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: want %q, got %v", body, want, err)
		}
	}
}

// sign-in の口を書かない設定は、既定のパスを持たない (ADR 0014)。
func TestLoginEndpointsHaveNoDefault(t *testing.T) {
	cfg, err := loadEP(t, strings.Replace(epBase, "  login_bruteforce:\n    endpoints: [login]\n", "", 1))
	if err != nil {
		t.Fatal(err)
	}
	if lb := cfg.Checks.LoginBruteforce; len(lb.Paths) != 0 || len(lb.Methods) != 0 {
		t.Fatalf("書いていないのに sign-in のパスがある: %v %v", lb.Paths, lb.Methods)
	}
}

// globCovers は「含まれる」と言い切れる形だけを答える (分からない重なりを、隠れた行として誤りにしない)。
func TestGlobCovers(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{{"/**", "/a/b", true}, {"/**", "/**", true}, {"/api/**", "/api/app/x", true}, {"/api/**", "/api", true}, {"/api/**", "/apix", false}, {"/api/*", "/api/x", false},
		{"/a/:id/**", "/a/:id/b", false}, {"/a", "/a", true}, {"/a", "/a/", false}} {
		if got := globCovers(tc.a, tc.b); got != tc.want {
			t.Errorf("globCovers(%q, %q) = %v", tc.a, tc.b, got)
		}
	}
}

// write_repeat の何も変えない行: 検査の値のままにしたい口を、下の広い行より上に置ける (名前だけの行でも { use } でも)。
func TestWriteRepeatPlainRow(t *testing.T) {
	body := strings.Replace(epBase, "      - {use: password_reset, min_count: 60}\n", "      - password_reset\n", 1)
	if body == epBase {
		t.Fatal("the base config has changed")
	}
	c, err := loadEP(t, body)
	if err != nil {
		t.Fatal(err)
	}
	var plain *WriteRepeatOverride
	for i, o := range c.Checks.WriteRepeat.Overrides {
		if o.Path == "/password" {
			plain = &c.Checks.WriteRepeat.Overrides[i]
		}
	}
	// 下の all_writes (min_subjects: 4) より上にあり、線は検査の値のまま
	if plain == nil || plain.Exclude || plain.MinCount != nil || plain.MinSubjects != nil {
		t.Fatalf("%+v\n%+v", plain, c.Checks.WriteRepeat.Overrides)
	}
	last := c.Checks.WriteRepeat.Overrides[len(c.Checks.WriteRepeat.Overrides)-1]
	if last.Path != "/**" || last.MinSubjects == nil || *last.MinSubjects != 4 {
		t.Fatalf("%+v", last)
	}
}

// 区間の一部の * (ADR 0153): 口の区間の文字に当てる。伏せた区間 (:id・:x) と空の区間には当てない (元の文字が分からない)。
func TestPartStar(t *testing.T) {
	for _, tc := range []struct {
		glob, seg string
		want      bool
	}{
		{"cards*", "cards", true}, {"cards*", "cards_new", true}, {"*-export", "csv-export", true}, {"a*b*c", "aXbYc", true},
		{"cards*", "card", false}, {"a*b*c", "acb", false},
		{":i*", ":id", false}, {"*d", ":id", false}, {"*x", ":x", false}, {":*", ":x", false}, {"a*", "", false},
		{"*", "cards", false}, {"cards", "cards", false}, // 区間の全体の * と、* の無い区間は、別の枝が当てる
	} {
		if got := partStar(tc.glob, tc.seg); got != tc.want {
			t.Errorf("partStar(%q, %q) = %v", tc.glob, tc.seg, got)
		}
	}
	// 口の全体の照合でも同じ: 伏せた区間の口には当たらない
	for path, want := range map[string]bool{"/cards": true, "/cards_new": true, "/:x": false, "/:id": false, "/cards/new": false} {
		if got := matchWriteGlob("/cards*", path); got != want {
			t.Errorf("matchWriteGlob(/cards*, %q) = %v", path, got)
		}
		if got := matchWriteGlob("/*s*", path); got != want {
			t.Errorf("matchWriteGlob(/*s*, %q) = %v", path, got)
		}
	}
}

// sources[].method_view に書けるのは front と app だけ (スキーマと同じ)。
func TestSourceMethodView(t *testing.T) {
	js := func(view string) string {
		return strings.Replace(epBase, "    format: nginx_access\n", "    format: json\n    fields: { ip: ip, path: path, method: method, status: status }\n    method_view: "+view+"\n", 1)
	}
	for _, ok := range []string{"front", "app"} {
		if _, err := Load(write0(t, js(ok))); err != nil && strings.Contains(err.Error(), "method_view "+`"`) {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, ng := range []string{"y", "Front", "both"} {
		if _, err := Load(write0(t, js(ng))); err == nil || !strings.Contains(err.Error(), "method_view") || !strings.Contains(err.Error(), "front") {
			t.Errorf("%s: %v", ng, err)
		}
	}
}

// endpoint_abuse・endpoint_denied_spike の行は、メソッドの組の違う口や any_extension の口を、部分の並びで持つ (ADR 0153 の 5 節)。
// 重なる 2 行は誤りにしない (上から最初の 1 行に数える)。
func TestEndpointsRowParts(t *testing.T) {
	rep := func(old, new string) modFn {
		return func(s string) string {
			if !strings.Contains(s, old) {
				t.Fatalf("置き換える行が無い: %q", old)
			}
			return strings.Replace(s, old, new, 1)
		}
	}
	body := rep("  login:              [{methods: [POST], paths: [/sign_in]}]\n", `  login:              [{methods: [POST], paths: [/sign_in]}]
  reset_form:   [{methods: [GET], paths: [/password/new]}]
  reset_update: [{methods: [PUT, PATCH], paths: [/password]}]
  bank_account: [{methods: [PUT, PATCH], front_methods: [POST], paths: ['/users/:id/bank'], any_extension: true}]
`).andThen(rep("  account:        [password_reset_web, profile_update]", "  account:        [password_reset_web, profile_update]\n  reset_all: [reset_form, password_reset_web, reset_update]")).
		andThen(rep("    endpoints: [login, password_reset, {use: card_register, min_count: 40, statuses: [200, 302]}]", "    endpoints: [login, reset_all, bank_account, orders, {use: card_register, min_count: 40, statuses: [200, 302]}, all_writes]")).
		andThen(rep("    endpoints: [login, password_reset, account, app_auth, app_all]", "    endpoints: [login, reset_all, bank_account, account, app_auth, app_all]")).
		andThen(rep("    endpoints: [{use: login, min_count: 5, severity: high}]", "    endpoints: [{use: reset_all, min_count: 5, severity: high}]"))(epBase)
	cfg, err := loadEP(t, body)
	if err != nil {
		t.Fatal(err)
	}
	wantReset := "[{Paths:[/password/new] Methods:[GET] AnyExtension:false} {Paths:[/password] Methods:[POST] AnyExtension:false} {Paths:[/password] Methods:[PUT PATCH] AnyExtension:false}]"
	// 手前のログ (nginx) を読むので、front_methods の POST も足す
	wantBank := "[{Paths:[/users/:id/bank] Methods:[PUT PATCH POST] AnyExtension:true}]"
	ea := map[string]AbuseEndpoint{}
	var order []string
	for _, ep := range cfg.Checks.EndpointAbuse.Endpoints {
		ea[ep.Name] = ep
		order = append(order, ep.Name)
	}
	if got := strings.Join(order, " "); got != "login reset_all bank_account orders card_register all_writes" {
		t.Fatalf("endpoint_abuse の行の順: %s", got)
	}
	if got := fmt.Sprintf("%+v", ea["reset_all"].PathParts()); got != wantReset || len(ea["reset_all"].Paths) != 0 {
		t.Errorf("endpoint_abuse の reset_all: %s", got)
	}
	if got := fmt.Sprintf("%+v", ea["bank_account"].PathParts()); got != wantBank {
		t.Errorf("endpoint_abuse の bank_account: %s", got)
	}
	if got := fmt.Sprintf("%+v", ea["orders"].PathParts()); got != "[{Paths:[/orders /orders/:id/pay] Methods:[POST] AnyExtension:false} {Paths:[/orders/:id] Methods:[PUT PATCH] AnyExtension:false}]" {
		t.Errorf("endpoint_abuse の orders: %s", got)
	}
	// 部分が 1 つで拡張子も無い行は、前と同じ形 (パスとメソッド 1 組)
	if ep := ea["login"]; len(ep.Parts) != 0 || fmt.Sprint(ep.Paths, ep.Methods) != "[/sign_in] [POST]" {
		t.Errorf("endpoint_abuse の login: %+v", ep)
	}
	ed := map[string]DeniedGroup{}
	for _, g := range cfg.Checks.EndpointDeniedSpike.Groups {
		ed[g.Name] = g
	}
	if got := fmt.Sprintf("%+v", ed["reset_all"].PathParts()); got != wantReset {
		t.Errorf("endpoint_denied_spike の reset_all: %s", got)
	}
	if got := fmt.Sprintf("%+v", ed["bank_account"].PathParts()); got != wantBank {
		t.Errorf("endpoint_denied_spike の bank_account: %s", got)
	}
	if !cfg.Checks.EndpointDeniedSpike.UsesMethods() {
		t.Error("UsesMethods = false")
	}
}
