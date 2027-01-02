package engine

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"testing"

	"gopkg.in/yaml.v3"
)

// runnerEval は、ひな形のパラメータに値を当てる。CloudFormation と同じく、値の無いパラメータ・ひな形に無い名前・形に合わない値は誤りにする。
// OIDC プロバイダは、作った物の代わりに架空の名前を置く。
func runnerEval(t *testing.T, doc *yaml.Node, params map[string]string) (cfnEval, error) {
	t.Helper()
	root := doc.Content[0]
	e := cfnEval{t: t, params: map[string]string{"GitHubOIDCProvider": "<GitHubOIDCProvider>"}, conds: mapGet(root, "Conditions")}
	ps := mapGet(root, "Parameters")
	for k := range params {
		if mapGet(ps, k) == nil {
			return e, fmt.Errorf("parameter %s does not exist in the template", k)
		}
	}
	for i := 0; i+1 < len(ps.Content); i += 2 {
		name, def := ps.Content[i].Value, ps.Content[i+1]
		v, ok := params[name]
		if d := mapGet(def, "Default"); !ok && d != nil {
			v, ok = d.Value, true
		}
		if !ok {
			return e, fmt.Errorf("parameter %s must have a value", name)
		}
		if p := mapGet(def, "AllowedPattern"); p != nil && !regexp.MustCompile("^(?:"+p.Value+")$").MatchString(v) {
			return e, fmt.Errorf("parameter %s failed to satisfy constraint", name)
		}
		e.params[name] = v
	}
	return e, nil
}

// runnerParams は、environment に移し終えたスタックの値 (架空)。
func runnerParams(more ...string) map[string]string {
	m := map[string]string{"GitHubRepository": "example-org@1234567/security-audit@7654321", "GitHubEnvironment": "audit",
		"AuditRoleArns": "arn:aws:iam::123456789012:role/arata-readonly"}
	for i := 0; i+1 < len(more); i += 2 {
		m[more[i]] = more[i+1]
	}
	return m
}

func runnerTrustCases() map[string]map[string]string {
	const ref = "example-org/security-audit/.github/workflows/arata-audit.yml@refs/heads/main"
	const provider = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
	return map[string]map[string]string{
		"environment":            runnerParams(),
		"environment + workflow": runnerParams("GitHubWorkflowRef", ref),
		"environment + provider": runnerParams("OIDCProviderArn", provider),
		"environment + branch":   runnerParams("GitHubBranch", "release/1.x", "GitHubWorkflowRef", ref, "OIDCProviderArn", provider),
	}
}

func resolveTrust(t *testing.T, doc *yaml.Node, params map[string]string) any {
	t.Helper()
	e, err := runnerEval(t, doc, params)
	if err != nil {
		t.Fatal(err)
	}
	role := mapGet(mapGet(doc.Content[0], "Resources"), "RunnerRole")
	return e.eval(mapGet(mapGet(role, "Properties"), "AssumeRolePolicyDocument"))
}

// environment に移し終えたスタックでは、ひな形を替えても信頼ポリシーは変わらない (ADR 0191)。
// testdata/runner_trust.json は、KeepBranchSubject のあった前のひな形に同じ値 (KeepBranchSubject=false) を渡して解いた物。今のひな形から作り直さない。
func TestRunnerTrustUnchanged(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "runner_trust.json"))
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]any
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	_, doc := loadRunnerTemplate(t)
	cases := runnerTrustCases()
	if len(want) != len(cases) {
		t.Fatalf("期待の値が %d 組、場合が %d 組", len(want), len(cases))
	}
	for name, params := range cases {
		if got := resolveTrust(t, doc, params); !reflect.DeepEqual(got, want[name]) {
			g, _ := json.MarshalIndent(got, "", "  ")
			w, _ := json.MarshalIndent(want[name], "", "  ")
			t.Errorf("%s: 信頼ポリシーが変わった\n前 %s\n今 %s", name, w, g)
		}
	}
}

// environment を書かない・空にすると、スタックを作れない。消した引数も受けない。
func TestRunnerRequiresEnvironment(t *testing.T) {
	_, doc := loadRunnerTemplate(t)
	missing := runnerParams()
	delete(missing, "GitHubEnvironment")
	for name, params := range map[string]map[string]string{
		"書かない":  missing,
		"空":     runnerParams("GitHubEnvironment", ""),
		"消した引数": runnerParams("KeepBranchSubject", "false"),
	} {
		if _, err := runnerEval(t, doc, params); err == nil {
			t.Errorf("%s: 受けてしまう", name)
		}
	}
}
