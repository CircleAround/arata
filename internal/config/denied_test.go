package config

import (
	"strings"
	"testing"
)

// endpoint_denied_spike の集計の条件 (ADR 0112 の 2 節・7 節)。値はすべて架空。

const deniedSpike = `  endpoint_denied_spike:
    sources: [web]
    statuses: [400, 401, 403, 422]
    groups:
      - name: login
        paths: ['/users/sign_in', '/api/v1/sessions']
        methods: [POST]
      - name: app_api
        paths: ['/api/v1/**']
`

func TestEndpointDeniedSpikeDefaults(t *testing.T) {
	d := DefaultChecks().EndpointDeniedSpike
	if len(d.Sources) != 0 || len(d.Statuses) != 0 || len(d.Groups) != 0 {
		t.Fatalf("sources・statuses・groups は既定で空 (暗黙の既定を持たない): %+v", d)
	}
	if d.Covers("web") {
		t.Fatal("何も書かなければ数えない")
	}
	// 判定の既定値 (ADR 0112 の追記 1 節で実データから決めた値)
	if d.BaselineDays != 14 || d.MinBaselineDays != 7 || d.MinCount != 30 || d.BandFactor != 3 || d.MinSources != 20 || d.SourcesFactor != 3 ||
		d.MinDayCount != 100 || d.DayFactor != 2 {
		t.Fatalf("既定: %+v", d)
	}
}

func TestEndpointDeniedSpikeJudgmentInvalid(t *testing.T) {
	for _, c := range []struct{ add, want string }{
		{"    baseline_days: 0\n    min_baseline_days: -1\n", "min_baseline_days"},
		{"    min_baseline_days: 20\n", "min_baseline_days"},
		{"    min_count: -1\n", "min_count"},
		{"    band_factor: -1\n", "band_factor"},
		{"    min_sources: -1\n", "min_sources"},
		{"    sources_factor: -2\n", "sources_factor"},
		{"    min_day_count: -1\n", "min_day_count"},
		{"    day_factor: -1\n", "day_factor"},
		{"    baseline_days: 400\n", "baseline_days"},
	} {
		_, err := Load(write(t, logsSource("    format: nginx_access\n")+"checks:\n"+deniedSpike+c.add))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: want %q, got %v", c.add, c.want, err)
		}
	}
}

// 超えた印を作り直すのに、平常帯の 2 倍の日数の窓の値が要る (ADR 0112 の追記 3 節)。保持がそれより短ければ誤り。
func TestEndpointDeniedSpikeRetention(t *testing.T) {
	body := logsSource("    format: nginx_access\n") + "checks:\n" + deniedSpike + "retention:\n  metrics: 20d\n"
	if _, err := Load(write(t, body)); err == nil || !strings.Contains(err.Error(), "retention") {
		t.Fatalf("got %v", err)
	}
	body = logsSource("    format: nginx_access\n") + "checks:\n" + deniedSpike + "retention:\n  metrics: 30d\n"
	if _, err := Load(write(t, body)); err != nil {
		t.Fatal(err)
	}
	// 束を数えないなら確かめない
	body = logsSource("    format: nginx_access\n") + "retention:\n  metrics: 20d\n"
	if _, err := Load(write(t, body)); err != nil {
		t.Fatal(err)
	}
}

func TestEndpointDeniedSpikeLoad(t *testing.T) {
	for _, src := range []string{railsRequest, "    format: nginx_access\n", "    format: alb_access\n"} {
		cfg, err := Load(write(t, logsSource(src)+"checks:\n"+deniedSpike))
		if err != nil {
			t.Fatalf("%s: %v", src, err)
		}
		d := cfg.Checks.EndpointDeniedSpike
		if !d.Covers("web") || d.Covers("trail") || len(d.Groups) != 2 || d.Groups[0].Name != "login" || d.Groups[1].Paths[0] != "/api/v1/**" {
			t.Fatalf("%+v", d)
		}
		if !d.UsesMethods() {
			t.Fatal("methods を書いた束があれば method で分ける")
		}
	}
}

func TestEndpointDeniedSpikeGroupsEmpty(t *testing.T) {
	// groups が空なら何もしない (B も足さない。7 節)
	cfg, err := Load(write(t, logsSource("    format: nginx_access\n")+"checks:\n  endpoint_denied_spike:\n    sources: [web]\n    statuses: [401]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Checks.EndpointDeniedSpike.Covers("web") {
		t.Fatal("束が無ければ数えない")
	}
}

func TestEndpointDeniedSpikeInvalid(t *testing.T) {
	group := func(name string) string {
		return "      - name: " + name + "\n        paths: ['/x']\n"
	}
	many := func(n int, f func(i int) string) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			b.WriteString(f(i))
		}
		return b.String()
	}
	for _, c := range []struct{ name, body, want string }{
		{"知らないソース", strings.Replace(deniedSpike, "[web]", "[nope]", 1), `source "nope"`},
		{"cloudwatch-logs でないソース", strings.Replace(deniedSpike, "[web]", "[trail]", 1), "cloudwatch-logs"},
		{"同じソースを 2 回", strings.Replace(deniedSpike, "[web]", "[web, web]", 1), "twice"},
		{"statuses が無い", strings.Replace(deniedSpike, "    statuses: [400, 401, 403, 422]\n", "", 1), "statuses is required"},
		{"404 は誤り", strings.Replace(deniedSpike, "403, 422", "403, 404", 1), "404"},
		{"429 は誤り", strings.Replace(deniedSpike, "403, 422", "403, 429", 1), "429"},
		{"4xx でない", strings.Replace(deniedSpike, "403, 422", "403, 500", 1), "400-499"},
		{"同じステータスを 2 回", strings.Replace(deniedSpike, "403, 422", "403, 403", 1), "twice"},
		{"束の名前の形", strings.Replace(deniedSpike, "name: login", "name: Login", 1), "name"},
		{"束の名前の重なり", strings.Replace(deniedSpike, "name: app_api", "name: login", 1), "twice"},
		{"パスの無い束", strings.Replace(deniedSpike, "        paths: ['/api/v1/**']\n", "", 1), "paths"},
		{"/ で始まらないパス", strings.Replace(deniedSpike, "'/api/v1/**'", "'api'", 1), "must start with /"},
		{"抜け出せる文字", strings.Replace(deniedSpike, "'/api/v1/**'", `'/a"b'`, 1), "must start with /"},
		{"空のメソッド", strings.Replace(deniedSpike, "[POST]", "['']", 1), "methods"},
		{"束が多すぎる", "  endpoint_denied_spike:\n    sources: [web]\n    statuses: [401]\n    groups:\n" + many(9, func(i int) string { return group("g" + string(rune('a'+i))) }), "up to 8"},
		{"パスが多すぎる", "  endpoint_denied_spike:\n    sources: [web]\n    statuses: [401]\n    groups:\n      - name: g\n        paths: [" +
			strings.TrimSuffix(many(11, func(i int) string { return "'/p" + string(rune('a'+i)) + "', " }), ", ") + "]\n", "up to 10"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Load(write(t, logsSource("    format: nginx_access\n")+"checks:\n"+c.body))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want %q, got %v", c.want, err)
			}
		})
	}
}

func TestEndpointDeniedSpikeSourceFields(t *testing.T) {
	// ステータスを取り出さない json のソースは数えられない
	src := "    format: json\n    fields: {ip: ip, path: path, method: method}\n"
	_, err := Load(write(t, logsSource(src)+"checks:\n"+deniedSpike))
	if err == nil || !strings.Contains(err.Error(), "status") {
		t.Fatalf("got %v", err)
	}
}

func TestEndpointDeniedSpikeSignupStatuses(t *testing.T) {
	// 同じソースで登録の成功と束の拒否のステータスが重なると、B の行で見分けられない
	body := signupPaths + deniedSpike
	body = strings.Replace(body, "success_statuses: [201, 302]", "success_statuses: [201, 422]", 1)
	_, err := Load(write(t, logsSource("    format: nginx_access\n")+"checks:\n"+body))
	if err == nil || !strings.Contains(err.Error(), "422") {
		t.Fatalf("got %v", err)
	}
	// 重ならなければよい
	if _, err := Load(write(t, logsSource("    format: nginx_access\n")+"checks:\n"+signupPaths+deniedSpike)); err != nil {
		t.Fatal(err)
	}
}

func TestEndpointDeniedSpikeNotOverridable(t *testing.T) {
	for _, k := range []string{"groups", "statuses", "sources"} {
		if !CollectionParams[k] {
			t.Fatalf("%s は集計の条件 (overrides で変えられない)", k)
		}
	}
}

// FuzzDeniedGroup は束の名前とパスの規則: 通った名前は日の値・時の値の key と、クエリの印の名前に入るので、
// 区切り (| : ,)・空白・引用符・正規表現の記号を含まない。通ったパスは / で始まり、クエリの /…/ と '…' から抜け出せない (FuzzWAFPath と同じ規則)。
func FuzzDeniedGroup(f *testing.F) {
	for _, s := range [][2]string{{"login", "/users/sign_in"}, {"app_api", "/api/v1/**"}, {"a|b", "/a"}, {"Login", "/a"}, {"", "/"}, {"a:b", "/a'b"}, {strings.Repeat("a", 33), `/a"b`}} {
		f.Add(s[0], s[1])
	}
	ok := EndpointDeniedSpike{Statuses: []int{401}, Groups: []DeniedGroup{{Name: "login", Paths: []string{"/users/sign_in"}}}}
	ok.applyDefaults()
	if err := ok.validate(); err != nil {
		f.Fatalf("正しい束が通らない (性質を確かめられない): %v", err)
	}
	f.Fuzz(func(t *testing.T, name, path string) {
		d := EndpointDeniedSpike{Statuses: []int{401}, Groups: []DeniedGroup{{Name: name, Paths: []string{path}}}}
		d.applyDefaults()
		if d.validate() != nil {
			return
		}
		if len(name) == 0 || len(name) > 32 || strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789_") != "" {
			t.Fatalf("通ってはいけない名前: %q", name)
		}
		if !strings.HasPrefix(path, "/") || len(path) > 201 || strings.ContainsAny(path, "'\"\\ \t\r\n|()[]{}+?^$,#") {
			t.Fatalf("通ってはいけないパス: %q", path)
		}
	})
}
