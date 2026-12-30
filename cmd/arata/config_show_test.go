package main

import (
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/jsonschema/schematest"
)

// config show endpoints --format json の型から作ったスキーマを、schemas/ のファイルで固定する (ADR 0054・0153)。
func TestConfigEndpointsSchemaIsFixed(t *testing.T) {
	schematest.Golden(t, schematest.Spec{Name: config.EndpointsViewSchema, Version: config.EndpointsViewSchemaVersion, Versioned: true, Type: config.EndpointsView{},
		Description: "arata config show endpoints --format json の出力。名前付きの口 (endpoints・endpoint_groups) と、検査ごとの行・最終の値・値を書いた場所。AWS にもストアにも繋がずに出す"}, *update)
}

// 架空の口と行 (ADR 0153)。
const showEndpointsConfig = `sources:
  - id: web
    kind: cloudwatch-logs
    log_group: prod-nginx-access
    format: nginx_access
endpoints:
  login:              [{methods: [POST], paths: [/sign_in]}]
  password_reset_web: [{methods: [POST], paths: [/password]}]
  password_reset_app: [{methods: [POST], paths: [/api/app/password]}]
  card_register:      [{methods: [POST], paths: ['/cards*']}]
  payment_notify:     [{methods: [POST], paths: [/webhooks/pay]}]
  all_writes:         [{methods: [POST, PUT, PATCH, DELETE], paths: ['/**']}]
endpoint_groups:
  password_reset: [password_reset_web, password_reset_app]
profiles:
  daily: {window: 24h, checks: [login_bruteforce, endpoint_abuse, write_repeat]}
checks:
  login_bruteforce:
    endpoints: [login]
  endpoint_abuse:
    sources: [web]
    min_count: 25
    endpoints: [login, password_reset, {use: card_register, min_count: 40}]
  write_repeat:
    endpoints:
      - {use: payment_notify, exclude: true}
      - {use: password_reset_app, min_count: 50}
      - {use: password_reset, min_count: 70}
      - {use: all_writes, min_subjects: 3}
`

func TestConfigShowEndpoints(t *testing.T) {
	c := newCLI(t)
	c.writeConfig("name: acme\nstore: dir://" + c.dir + "/store\naws:\n  region: ap-northeast-1\naudit_account: none\n" + showEndpointsConfig)
	if code := c.run("config", "show", "endpoints", "-c", c.cfg, "--format", "json"); code != 0 {
		t.Fatalf("exit %d\n%s%s", code, c.stdout, c.stderr)
	}
	var out config.EndpointsView
	schematest.Conforms(t, config.EndpointsViewSchema, c.stdout.Bytes(), &out)
	compareGolden(t, "config_show_endpoints.json", c.stdout.Bytes())

	rows := map[string]config.RowView{}
	places := map[string]config.CheckRows{}
	for _, p := range out.Checks {
		places[p.Where] = p
		for _, r := range p.Rows {
			rows[p.Where+"|"+r.Name] = r
		}
	}
	val := func(r config.RowView, key string) config.RowValue {
		t.Helper()
		for _, v := range r.Values {
			if v.Key == key {
				return v
			}
		}
		t.Fatalf("%s: no %s in %+v", r.Name, key, r.Values)
		return config.RowValue{}
	}
	const abuse, wr = "checks.endpoint_abuse.endpoints", "checks.write_repeat.endpoints"
	// 行に書いた値は口 (か束)、書かなければ検査の値 (checks: か既定)
	if v := val(rows[abuse+"|card_register"], "min_count"); v.Value != 40.0 || v.Origin != "endpoint" {
		t.Fatalf("%+v", v)
	}
	if v := val(rows[abuse+"|login"], "min_count"); v.Value != 25.0 || v.Origin != "checks" {
		t.Fatalf("%+v", v)
	}
	if v := val(rows[abuse+"|password_reset"], "min_distinct_ips"); v.Origin != "default" {
		t.Fatalf("%+v", v)
	}
	if r := rows[abuse+"|password_reset"]; r.Kind != "group" || strings.Join(r.Members, ",") != "password_reset_web,password_reset_app" {
		t.Fatalf("%+v", r)
	}
	// 上の行で使った口は、下の束から除く。束の行に書いた値は束
	r := rows[wr+"|password_reset"]
	if strings.Join(r.Members, ",") != "password_reset_web" {
		t.Fatalf("members: %+v", r)
	}
	if v := val(r, "min_count"); v.Value != 70.0 || v.Origin != "group" {
		t.Fatalf("%+v", v)
	}
	if v := val(rows[wr+"|payment_notify"], "exclude"); v.Value != true || v.Origin != "endpoint" {
		t.Fatalf("%+v", v)
	}
	// どの行にも書いていない口の扱い: write_repeat は検査の値で数える、endpoint_abuse は数えない
	if p := places[wr]; p.Unlisted != "check_values" || len(p.UnlistedEndpoints) != 0 || strings.Join(rows[wr+"|all_writes"].Covers, ",") != "card_register,login" {
		t.Fatalf("%+v", p)
	}
	if p := places[abuse]; p.Check != "endpoint_abuse" || p.Unlisted != "not_counted" || strings.Join(p.UnlistedEndpoints, ",") != "all_writes,payment_notify" {
		t.Fatalf("%+v", p)
	}
	// 口ごと: どの検査のどの行に当たるか
	for _, e := range out.Endpoints {
		if e.Name != "password_reset_app" {
			continue
		}
		var got []string
		for _, u := range e.Uses {
			got = append(got, u.Check+":"+u.Row)
		}
		if strings.Join(got, " ") != "endpoint_abuse:password_reset write_repeat:password_reset_app" || strings.Join(e.Groups, ",") != "password_reset" {
			t.Fatalf("%v %+v", got, e)
		}
	}
	if len(out.Endpoints) != 6 || len(out.Groups) != 1 {
		t.Fatalf("%+v", out)
	}

	// text は人向け (文言は固定しない。ゴールデンで変化に気づくだけ)
	if code := c.run("config", "show", "endpoints", "-c", c.cfg); code != 0 {
		t.Fatalf("exit %d\n%s%s", code, c.stdout, c.stderr)
	}
	compareGolden(t, "config_show_endpoints.txt", c.stdout.Bytes())
	if code := c.run("config", "show", "endpoints", "-c", c.cfg, "--format", "yaml"); code != 2 {
		t.Fatalf("知らない形式は 2: %d", code)
	}
}

// 口を書いていない設定でも動く (空の一覧)。
func TestConfigShowEndpointsEmpty(t *testing.T) {
	c := newCLI(t)
	if code := c.run("config", "show", "endpoints", "-c", c.cfg, "--format", "json"); code != 0 {
		t.Fatalf("exit %d\n%s%s", code, c.stdout, c.stderr)
	}
	var out config.EndpointsView
	schematest.Conforms(t, config.EndpointsViewSchema, c.stdout.Bytes(), &out)
	if len(out.Endpoints) != 0 || len(out.Checks) != 0 {
		t.Fatalf("%+v", out)
	}
}
