package config

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

const expRole = "arn:aws:iam::123456789012:role/example-deploy"

// expected_log_retention (ADR 0026 の追記): ロググループの glob・主体・日数の下限の 3 つを書く。
func TestExpectedLogRetentionValidate(t *testing.T) {
	load := func(body string) (*Config, error) {
		return Load(write(t, minimal+"checks:\n  defense_evasion:\n"+body))
	}
	item := func(group, principal, days string) string {
		return fmt.Sprintf("    expected_log_retention: [{ log_group: %q, principal: %q, min_days: %s }]\n", group, principal, days)
	}
	const group = "/example-app/staging/*"
	c, err := load(item(group, expRole, "30"))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Checks.DefenseEvasion.ExpectedLogRetention; len(got) != 1 || got[0] != (ExpectedLogRetention{LogGroup: group, Principal: expRole, MinDays: 30}) {
		t.Fatalf("got %+v", got)
	}
	if c, err := Load(write(t, minimal)); err != nil || len(c.Checks.DefenseEvasion.ExpectedLogRetention) != 0 {
		t.Fatalf("既定は空: %v", err)
	}
	for _, ok := range []string{
		item("example-staging", expRole, "1"),
		item("*-staging", expRole, "89"),
		item(group, "arn:aws:iam::123456789012:role/example-*", "30"),
		item(group, "arn:aws:iam::123456789012:role/path/example-deploy", "30"),
		"    expected_log_retention: [{ log_group: /a/*, principal: \"" + expRole + "\", min_days: 30 }, { log_group: /b/*, principal: \"" + expRole + "\", min_days: 30 }]\n",
	} {
		if _, err := load(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	many := "    expected_log_retention:\n"
	for i := 0; i <= MaxExpectedLogRetention; i++ {
		many += fmt.Sprintf("      - { log_group: /example-app/g%d, principal: %q, min_days: 30 }\n", i, expRole)
	}
	for _, tt := range []struct{ name, body, want string }{
		{"群が無い", "    expected_log_retention: [{ principal: \"" + expRole + "\", min_days: 30 }]\n", "log_group"},
		{"主体が無い", "    expected_log_retention: [{ log_group: /example-app/staging/*, min_days: 30 }]\n", "principal"},
		{"日数が無い", "    expected_log_retention: [{ log_group: /example-app/staging/*, principal: \"" + expRole + "\" }]\n", "min_days"},
		{"全部に当たる", item("*", expRole, "30"), "fixed part"},
		{"全部に当たる (/)", item("/*", expRole, "30"), "fixed part"},
		{"全部に当たる (?)", item("/?*/*", expRole, "30"), "fixed part"},
		{"記号だけ", item("*-*", expRole, "30"), "fixed part"},
		{"ARN は書けない", item("arn:aws:logs:ap-northeast-1:123456789012:log-group:x", expRole, "30"), "log_group"},
		{"空白", item("/example app/*", expRole, "30"), "log_group"},
		{"長すぎる", item(strings.Repeat("a", 513), expRole, "30"), "512"},
		{"ARN でない主体", item(group, "example-deploy", "30"), "arn:"},
		{"全部の主体", item(group, "*", "30"), "arn:"},
		{"アカウントが無い", item(group, "arn:aws:iam::*:role/example-deploy", "30"), "12-digit"},
		{"アカウントの全主体", item(group, "arn:aws:iam::123456789012:*", "30"), "fixed part"},
		{"アカウントの全ロール", item(group, "arn:aws:iam::123456789012:role/*", "30"), "fixed part"},
		{"名前が空", item(group, "arn:aws:iam::123456789012:role/", "30"), "fixed part"},
		{"セッションの ARN", item(group, "arn:aws:sts::123456789012:assumed-role/example-deploy/x", "30"), "assumed-role"},
		{"主体の空白", item(group, expRole+" ", "30"), "principal"},
		{"0 日", item(group, expRole, "0"), "min_days"},
		{"負の日数", item(group, expRole, "-1"), "min_days"},
		{"下限と同じ", item(group, expRole, "90"), "min_log_retention_days"},
		{"下限を下げた", "    min_log_retention_days: 30\n" + item(group, expRole, "30"), "min_log_retention_days"},
		{"同じ項目", "    expected_log_retention: [{ log_group: /a/*, principal: \"" + expRole + "\", min_days: 30 }, { log_group: /a/*, principal: \"" + expRole + "\", min_days: 7 }]\n", "listed twice"},
		{"知らない項目", "    expected_log_retention: [{ log_group: /a/*, principal: \"" + expRole + "\", min_days: 30, reason: x }]\n", "reason"},
		{"多すぎる", many, "at most"},
	} {
		if _, err := load(tt.body); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: got %v, want %q", tt.name, err, tt.want)
		}
	}
}

// 判定のパラメータなので overrides でも書ける。min_log_retention_days だけを上書きしたときも、合わせた値で確かめる。
func TestExpectedLogRetentionOverride(t *testing.T) {
	with := func(v string) string {
		s := strings.Replace(minimal, "    checks: [default-daily, root_usage]\n", "    checks: [default-daily, root_usage]\n    overrides:\n      defense_evasion: "+v+"\n", 1)
		if s == minimal {
			t.Fatal("minimal の形が変わった")
		}
		return s
	}
	item := "expected_log_retention: [{ log_group: /example-app/staging/*, principal: \"" + expRole + "\", min_days: 30 }]"
	if _, err := Load(write(t, with("{ "+item+" }"))); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(write(t, with("{ min_log_retention_days: 30 }")+"checks:\n  defense_evasion:\n    "+item+"\n")); err == nil || !strings.Contains(err.Error(), "min_log_retention_days") {
		t.Fatalf("got %v", err)
	}
}

// 検証を通った項目の規則 (ファズ): 群は固定の部分 (英数字) を持つ 512 バイト以内の glob、主体は 12 桁のアカウントを書いた ARN で名前に固定の部分を持つ。
// 日数は 1 以上で下限より小さい。
func FuzzExpectedLogRetentionValidate(f *testing.F) {
	f.Add("/example-app/staging/*", expRole, 30, 90)
	f.Add("*", "arn:aws:iam::123456789012:role/*", 0, 1)
	f.Add("/?*/", "arn:aws:iam::123456789012:*", 90, 90)
	f.Add("\xff", "arn:aws:iam::123456789012:role/\xff", -1, -1)
	account := regexp.MustCompile(`^arn:[^:]*:[^:]*:[^:]*:[0-9]{12}:.*[A-Za-z0-9]`)
	f.Fuzz(func(t *testing.T, group, principal string, days, floor int) {
		e := ExpectedLogRetention{LogGroup: group, Principal: principal, MinDays: days}
		if e.Validate(floor) != nil {
			return
		}
		if len(group) > 512 || strings.ContainsAny(group, " \t\r\n:|\\\"") || !strings.ContainsFunc(group, func(r rune) bool {
			return r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
		}) {
			t.Fatalf("log_group %q を受け入れた", group)
		}
		if !account.MatchString(principal) || strings.Contains(principal, ":assumed-role/") || strings.ContainsAny(principal, " \t\r\n|") {
			t.Fatalf("principal %q を受け入れた", principal)
		}
		if days < 1 || days >= floor {
			t.Fatalf("min_days %d (下限 %d) を受け入れた", days, floor)
		}
		if validateExpectedLogRetention([]ExpectedLogRetention{e, e}, floor) == nil {
			t.Fatal("重複を受け入れた")
		}
	})
}
