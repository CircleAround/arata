package config

import (
	"strings"
	"testing"
)

// user_id_enumeration.query_ids (ADR 0169)。値はすべて架空。

func queryIDsConfig(rows, more string) string {
	return strings.Replace(minimal, "profiles:", "  - { id: alb, kind: cloudwatch-logs, log_group: prod-nginx-access, format: nginx_access, yields: http_access }\n  - { id: waf, kind: cloudwatch-logs, log_group: aws-waf-logs-example, format: wafv2 }\nprofiles:", 1) + "endpoints:\n" +
		"  signup: [{ methods: [POST], paths: [/users] }]\n" +
		"  login: [{ methods: [POST], paths: [/login] }]\n" +
		"  message_new: [{ methods: [GET], paths: [/messages/new] }]\n" +
		"  memo_edit: [{ methods: [PUT], front_methods: [POST], paths: [/memos/edit], any_extension: true }]\n" +
		"  anymethod: [{ paths: [/any] }]\n" +
		"  Upper: [{ methods: [GET], paths: [/upper] }]\n" +
		"checks:\n  endpoint_abuse: { endpoints: [message_new, memo_edit, anymethod, Upper, login, signup] }\n  user_id_enumeration:\n    query_ids: " + rows + "\n" + more
}

const signupWAFBlock = "  signup_waf: { sources: [waf], endpoints: [signup] }\n"

func TestQueryIDsLoad(t *testing.T) {
	cfg, err := Load(write(t, queryIDsConfig("[{ use: message_new, param: recipient_id, min_distinct: 20 }, { use: memo_edit, param: 'memo-id', min_distinct: 5 }]", signupWAFBlock)))
	if err != nil {
		t.Fatal(err)
	}
	ue := cfg.Checks.UserIDEnumeration
	if !ue.CountsQueryIDs() || len(ue.QueryEndpoints) != 2 || ue.Hourly.Enabled() {
		t.Fatalf("%+v", ue)
	}
	if e := ue.QueryEndpoints[0]; e.Name != "message_new" || e.Param != "recipient_id" || e.MinDistinct != 20 || len(e.Entries) != 1 || e.Entries[0].Method != "GET" {
		t.Fatalf("%+v", e)
	}
	// WAF は手前のログなので、front_methods も当てる
	if e := ue.QueryEndpoints[1]; !e.Entries[0].AnyExtension || strings.Join(e.Entries[0].MethodList(), ",") != "POST,PUT" {
		t.Fatalf("%+v", e)
	}
	// 送り元を持つ日の値を読むので、期限の見積もりに入る。登録の時刻は読まない
	cfg.Profiles = map[string]Profile{"hourly": {Checks: []string{"user_id_enumeration"}}}
	if n := cfg.UserIPNeed(); n.Days == 0 || strings.Contains(n.Reason, "new_user_within") {
		t.Fatalf("%+v", n)
	}
}

func TestQueryIDsUnset(t *testing.T) {
	if (UserIDEnumeration{}).CountsQueryIDs() {
		t.Fatal("書いていないのに数える")
	}
}

func TestQueryIDsErrors(t *testing.T) {
	many := "[{ use: message_new, param: a, min_distinct: 2 }, { use: memo_edit, param: a, min_distinct: 2 }, { use: signup, param: a, min_distinct: 2 }, { use: login, param: a, min_distinct: 2 }, { use: Upper, param: a, min_distinct: 2 }, { use: anymethod, param: a, min_distinct: 2 }]"
	for _, x := range []struct{ name, rows, more, want string }{
		{"signup_waf が無い", "[{ use: message_new, param: id, min_distinct: 20 }]", "", "signup_waf.sources"},
		{"名前だけの行", "[message_new]", signupWAFBlock, "param"},
		{"param が無い", "[{ use: message_new, min_distinct: 20 }]", signupWAFBlock, "param"},
		{"param の形", "[{ use: message_new, param: 'a=b', min_distinct: 20 }]", signupWAFBlock, "param"},
		{"param に正規表現", "[{ use: message_new, param: '.*', min_distinct: 20 }]", signupWAFBlock, "param"},
		{"線が無い", "[{ use: message_new, param: id }]", signupWAFBlock, "min_distinct"},
		{"1 つの番号は替えたことにならない", "[{ use: message_new, param: id, min_distinct: 1 }]", signupWAFBlock, "min_distinct"},
		{"無い口", "[{ use: nothing, param: id, min_distinct: 20 }]", signupWAFBlock, "nothing"},
		{"列に使えない名前", "[{ use: Upper, param: id, min_distinct: 20 }]", signupWAFBlock, "a-z"},
		{"メソッドの無い口", "[{ use: anymethod, param: id, min_distinct: 20 }]", signupWAFBlock, "methods"},
		{"同じ口が 2 行", "[{ use: message_new, param: id, min_distinct: 20 }, { use: message_new, param: to, min_distinct: 20 }]", signupWAFBlock, "already"},
		{"ログインの口", "[{ use: login, param: id, min_distinct: 20 }]", signupWAFBlock + "  login_waf_risk: { endpoints: [login], labels: ['awswaf:managed:aws:atp:signal:credential_compromised'] }\n", "login"},
		{"多すぎる", many, signupWAFBlock, "up to 5"},
		{"知らない鍵", "[{ use: message_new, param: id, min_distinct: 20, severity: high }]", signupWAFBlock, "severity"},
	} {
		if _, err := Load(write(t, queryIDsConfig(x.rows, x.more))); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: %v (want %q)", x.name, err, x.want)
		}
	}
}
