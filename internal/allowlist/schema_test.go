package allowlist

import (
	"flag"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/CircleAround/arata/internal/ja4"
	"github.com/CircleAround/arata/internal/jsonschema"
	"github.com/CircleAround/arata/internal/jsonschema/schematest"
	"github.com/CircleAround/arata/internal/record"
)

var update = flag.Bool("update", false, "スキーマのファイルを更新する")

// 既知リスト (allowlist.yaml) の JSON Schema の材料 (ADR 0137)。説明と書かないときの動きは、型のタグに書く。
// 形は検証と同じ正規表現を引く。まとめて書いたもの (検証が正規表現 1 つでないもの) は、検証より広い (下の総当たりとファズが、狭くないことを確かめる)。
var schemaOptions = jsonschema.Options{YAML: true, Values: map[string]any{
	"bulk": []string{BulkExempt},
	"date": `^[0-9]{4}-[0-9]{2}-[0-9]{2}$`,
	"cidr": `^[0-9A-Fa-f:.]+/[0-9]+$`,
	// arn_pattern はアカウントの欄を固定する (compileARNPattern)
	"arnPattern": `^arn:[^:]*:[^:]*:[^:]*:[0-9]{12}:`,
	// principal_pattern の glob は末尾の -* だけ (CheckPrincipalPattern)
	"principalPattern": strings.TrimSuffix(principalPatternPrefixRe.String(), "$") + `[A-Za-z0-9+=,.@_/-]+-\*$`,
	"account":          accountRe.String(),
	"deniedGlob":       deniedGlobRe.String(),
	"familyName":       clientFamilyName.String(),
	"roleGlob":         ecma(destinationRoleRe.String()),
	"caller":           ecma(pairCallerRe.String()),
	"callerPattern":    ecma(pairCallerPatternRe.String()),
	"oidcRole":         ecma(oidcRoleRe.String()),
	"hours":            ecma(oidcHoursRe.String()),
	"refGlob":          `^(\*|refs/[A-Za-z0-9._/@+=*?-]*)$`,
	"oidcProvider":     ecma(record.OIDCProviderPattern),
	"githubRepo":       ecma(record.GitHubRepoPattern),
	"githubEnv":        ecma(record.GitHubEnvironmentPattern),
	"ja4":              ja4.ListPattern,
}}

// ecma は、JSON Schema の正規表現 (ECMA 262) に無い `\z` を `$` にする (m の無い `$` は、どちらの書き方でも末尾だけに一致する)。
func ecma(re string) string { return strings.TrimSuffix(re, `\z`) + "$" }

var schemaInput = schematest.Input{Name: "allowlist", Type: reflect.TypeOf(List{}), Load: func(_ testing.TB, body []byte) error {
	_, err := Parse(body)
	return err
}}

// TestAllowlistSchema は schemas/allowlist.schema.json を型から作ったものに固定する。
func TestAllowlistSchema(t *testing.T) {
	schematest.Golden(t, schematest.Spec{Name: "allowlist", Version: 1, Type: List{}, Input: &schemaOptions,
		Description: "既知リスト (allowlist.yaml) の書き方。人が承認した主体・送信元だけを書く。エディタの補完と、書き間違いの早い発見に使う。" +
			"ここに合っても、項目どうしの規則 (どれか 1 つだけ、note が要る組など) は arata config check だけが確かめる。x-arata-unset は、書かないときの動き",
	}, *update)
}

func TestAllowlistSchemaDescribesEveryField(t *testing.T) { schemaInput.Described(t, 60) }

func TestAllowlistSchemaAcceptsTheCorpus(t *testing.T) {
	schemaInput.Corpus(t, "testdata/schema/all.yaml", "../../examples/allowlist.yaml", "../../examples/audit-repo/aws/prod/allowlist.yaml", "../../examples/audit-repo/aws/staging/allowlist.yaml")
}

// 1 つの値だけを変えた既知リストでも、Parse が通すならスキーマに合う。
func TestAllowlistSchemaIsNotStricterThanParse(t *testing.T) {
	tried, accepted := schemaInput.Mutate(t, func(t *testing.T) [][2]*yaml.Node {
		n := schematest.ReadNode(t, "testdata/schema/all.yaml")
		return [][2]*yaml.Node{{n, n}}
	}, "123456789012", "arn:aws:iam::123456789012:role/a-b-*", "arn:aws:sts::123456789012:assumed-role/a/b", "arn:aws-cn:iam::123456789012:root", "arn:a:b:c:123456789012:",
		"::/0", "::ffff:198.51.100.0/120", "10.0.0.0/0008", "refs/", "refs/heads/*", `"*"`, `"?"`, "logs:*", "'*_aaaaaaaaaaaa'", "t13d311100_eeeeeeeeeeee", "00:00-23:59", "a.b", "exempt")
	if tried < 1500 || accepted < 500 {
		t.Fatalf("tried %d, accepted %d", tried, accepted)
	}
}

// 空の既知リストは読める (init の直後)。スキーマも誤りにしない。
func TestAllowlistSchemaAcceptsAnEmptyList(t *testing.T) {
	for _, body := range []string{"null\n", "{}\n", "principals:\n", "principals: []\nadmin_users: []\n"} {
		if !schemaInput.Accepts(t, []byte(body)) {
			t.Errorf("Parse refuses %q", body)
		}
		if err := schemaInput.VerifyNode(t, schematest.ParseNode(t, []byte(body))); err != nil {
			t.Errorf("%q: %v", body, err)
		}
	}
}

// よくある書き間違いは、エディタで分かる。
func TestAllowlistSchemaFindsMistakes(t *testing.T) {
	for name, body := range map[string]string{
		"キーの綴り":          "principals: [{arm: arn:aws:iam::123456789012:user/alice}]",
		"節の綴り":           "principal: []",
		"アカウントの桁":        `principals: [{account: "1234"}]`,
		"広すぎる glob":      "principals: [{arn_pattern: 'arn:*'}]",
		"期限の形":           "principals: [{account: '111122223333', expires: 2026/12/31}]",
		"/ の無い CIDR":     "source_ips: [{cidr: 203.0.113.1}]",
		"note が無い":       "shared_sources: [{cidr: 198.51.100.0/24}]",
		"require_mfa 無し": "assume_pairs: [{caller: 'arn:aws:iam::123456789012:user/alice', roles: [x], note: n}]",
		"bulk の語":        "secrets_access: [{principal: x, secrets: [a], bulk: skip}]",
	} {
		if schemaInput.Load(t, []byte(body)) == nil {
			t.Errorf("%s: Parse accepts it", name)
		}
		if schemaInput.VerifyNode(t, schematest.ParseNode(t, []byte(body))) == nil {
			t.Errorf("%s: the schema accepts it", name)
		}
	}
}
