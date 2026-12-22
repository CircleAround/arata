package notify

import (
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/CircleAround/arata/internal/jsonschema"
	"github.com/CircleAround/arata/internal/jsonschema/schematest"
)

// aratam の設定 (aratam.yaml) の JSON Schema の材料 (arata の ADR 0137)。説明と書かないときの動きは、型のタグに書く。
// 決定: スキーマはテストだけで作る。aratam のバイナリにスキーマの生成器をつながない (cmd/aratam/deps_test.go)。
var schemaOptions = jsonschema.Options{YAML: true, Values: map[string]any{
	"duration":  `^\+?([0-9]+d|(([0-9]+\.?[0-9]*|\.[0-9]+)(ns|us|µs|μs|ms|s|m|h))+)$`,
	"severity":  []string{"critical", "high", "medium", "low"},
	"onQuiet":   []string{"short", "silent"},
	"provider":  []string{ProviderBedrock, ProviderClaudeCLI, ProviderNone},
	"format":    []string{FormatBlocks, FormatText},
	"details":   []string{DetailsInline, DetailsThread},
	"timezone":  zoneName.String(),
	"envName":   envName.String(),
	"channelID": slackChannelID.String(),
}}

var schemaInput = schematest.Input{Name: "aratam-config", Type: reflect.TypeOf(Config{}), Load: func(t testing.TB, body []byte) error {
	_, err := loadBody(t, body)
	return err
}}

func loadBody(t testing.TB, body []byte) (*Config, error) {
	t.Helper()
	f, err := os.CreateTemp("", "aratam-schema-*.yaml") // 総当たりで何度も呼ぶので、t.TempDir は使わない
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(body); err == nil {
		err = f.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	return LoadConfig(f.Name())
}

// TestConfigSchema は schemas/aratam-config.schema.json を設定の型から作ったものに固定する。
func TestConfigSchema(t *testing.T) {
	schematest.Golden(t, schematest.Spec{Name: "aratam-config", Version: 1, Type: Config{}, Input: &schemaOptions,
		Description: "aratam の設定ファイル (aratam.yaml) の書き方。エディタの補完と、書き間違いの早い発見に使う。" +
			"ここに合っても、項目どうしの規則 (provider ごとに要る項目、Slack への送り方は 1 つだけ、など) は aratam config check だけが確かめる。" +
			"default は書かないときに効く値、x-arata-unset は default で表せない、書かないときの動き、x-arata-template は aratam config init が書く勧める値 (既定ではない)",
	}, *update)
}

func TestConfigSchemaDescribesEveryField(t *testing.T) { schemaInput.Described(t, 22) }

func TestConfigSchemaAcceptsTheCorpus(t *testing.T) {
	schemaInput.Corpus(t, "testdata/schema/bot.yaml", "testdata/schema/webhook.yaml", "../../examples/audit-repo/aws/prod/aratam.yaml", "../../examples/audit-repo/aws/staging/aratam.yaml")
}

// 1 つの値だけを変えた設定でも、LoadConfig が通すならスキーマに合う。
func TestConfigSchemaIsNotStricterThanLoad(t *testing.T) {
	tried, accepted := schemaInput.Mutate(t, func(t *testing.T) [][2]*yaml.Node {
		var out [][2]*yaml.Node
		for _, p := range []string{"bot", "webhook"} {
			n := schematest.ReadNode(t, "testdata/schema/"+p+".yaml")
			out = append(out, [2]*yaml.Node{n, n})
		}
		// provider: none では、llm のほかの項目を見ない
		n := schematest.ParseNode(t, []byte(strings.Replace(string(schematest.Marshal(t, out[0][0])), "provider: bedrock", "provider: none", 1)))
		return append(out, [2]*yaml.Node{n, n})
	}, "+1d", ".5h", "1h1h", "UTC", "Etc/GMT+9", "critical", "low", "silent", "none", "claude-cli", "text", "inline", "D012345678", "_X")
	if tried < 700 || accepted < 200 {
		t.Fatalf("tried %d, accepted %d", tried, accepted)
	}
}

// 雛形のコメントは、型のタグの説明と同じ文。雛形が書く値は、既定 (default) か勧める値 (template) のタグと同じ。
// 雛形は手で書くファイルなので (aratam の依存を増やさない)、二重に持つ文がずれないことを、ここで確かめる。
func TestScaffoldMatchesTheTags(t *testing.T) {
	comments := map[string]string{}
	line := regexp.MustCompile(`^( *)([a-z_]+):(?: (.*?))? +# (.*)$`)
	section := ""
	for _, l := range strings.Split(string(Scaffold()), "\n") {
		if s, ok := strings.CutSuffix(l, ":"); ok && !strings.HasPrefix(l, " ") {
			section = s + "."
		} else if m := line.FindStringSubmatch(l); m != nil {
			if m[1] == "" {
				section = ""
			}
			comments[section+m[2]] = m[4]
		}
	}
	values := map[string]any{}
	if err := yaml.Unmarshal(Scaffold(), &values); err != nil {
		t.Fatal(err)
	}
	n := 0
	var walk func(rt reflect.Type, prefix string, values map[string]any)
	walk = func(rt reflect.Type, prefix string, values map[string]any) {
		fields, err := jsonschema.YAMLFields(rt)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range fields {
			at := prefix + f.Name
			if f.Field.Type.Kind() == reflect.Struct {
				walk(f.Field.Type, at+".", values[f.Name].(map[string]any))
				continue
			}
			n++
			if d, _ := f.Tag("desc"); d != comments[at] {
				t.Errorf("%s:\nthe tag      %q\nthe scaffold %q", at, d, comments[at])
			}
			v, stated := values[f.Name].(string)
			if !stated {
				t.Errorf("the scaffold does not state %s", at)
			}
			def, _ := f.Tag("default")
			tpl, _ := f.Tag("template")
			if v == def || at == "name" {
				v = "" // 既定と同じ値と、監査対象の名前の例は、勧める値ではない
			}
			if tpl != v {
				t.Errorf("%s: the scaffold writes %q, the template tag says %q", at, v, tpl)
			}
		}
	}
	walk(reflect.TypeOf(Config{}), "", values)
	if n != 20 {
		t.Fatalf("%d fields", n)
	}
}

// default のタグは、書かないときに本当に効く値。
func TestDefaultTagsAreWhatIsUsed(t *testing.T) {
	def := map[string]string{}
	for _, rt := range []reflect.Type{reflect.TypeOf(Config{}), reflect.TypeOf(LLMConfig{}), reflect.TypeOf(SlackConfig{})} {
		fields, _ := jsonschema.YAMLFields(rt)
		for _, f := range fields {
			if v, ok := f.Tag("default"); ok {
				def[f.Name] = v
			}
		}
	}
	zone, err := ParseZone("")
	if want := map[string]string{"timezone": zone.Name(), "details": (SlackConfig{}).DetailsMode()}; err != nil || !reflect.DeepEqual(def, want) {
		t.Fatalf("the default tags say %v, the code uses %v (%v)", def, want, err)
	}
}

// よくある書き間違いは、エディタで分かる。
func TestConfigSchemaFindsMistakes(t *testing.T) {
	b, err := os.ReadFile("testdata/schema/bot.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string][2]string{
		"キーの綴り":         {"on_quiet:", "onquiet:"},
		"チャンネルの名前":      {"C0123456789", `"#general"`},
		"トークンを貼った":      {"bot_token_env: ARATAM_SLACK_BOT_TOKEN", "bot_token_env: xoxb-fake-token"},
		"長さの形":          {"26h", "1 day"},
		"まだ無い provider": {"provider: bedrock", "provider: openai-api"},
		"format が無い":    {"  format: blocks\n", ""},
	} {
		body := strings.Replace(string(b), r[0], r[1], 1)
		if body == string(b) || schemaInput.Load(t, []byte(body)) == nil {
			t.Errorf("%s: LoadConfig accepts it", name)
		}
		if schemaInput.VerifyNode(t, schematest.ParseNode(t, []byte(body))) == nil {
			t.Errorf("%s: the schema accepts it", name)
		}
	}
}

// FuzzConfigSchema は、LoadConfig が通す設定がスキーマにも合うことを確かめる。
func FuzzConfigSchema(f *testing.F) {
	for _, p := range []string{"bot", "webhook"} {
		b, err := os.ReadFile("testdata/schema/" + p + ".yaml")
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add(Scaffold())
	f.Add([]byte("name: 1\nmax_age: +1d\nurgent_severity: high\non_quiet: short\nllm: {provider: none, timeout: [x]}\nslack: &a {webhook_env: yes, format: text}\n"))
	f.Add([]byte("a: &a [*a]\n"))
	f.Fuzz(func(t *testing.T, b []byte) { schemaInput.Accepts(t, b) })
}
