package config

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func loadText(t *testing.T, body string) (*Config, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "arata.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(p)
}

// 受けなくした書き方 (#438) は、黙って既定に落とさず誤りにし、消す行と書く行を出す。空や null でも、行があれば誤り。
func TestLoadRejectsOldForms(t *testing.T) {
	const ok = "name: acme\nstore: dir:///tmp/arata-test\naudit_account: none\nsources:\n  - {id: trail, kind: cloudtrail-lookup}\n  - {id: app, kind: cloudwatch-logs, log_group: prod-app, format: nginx_access, regions: [eu-west-1]}\nprofiles: {daily: {window: 24h, checks: [root_usage]}}\n"
	if _, err := loadText(t, ok); err != nil {
		t.Fatal(err)
	}
	for name, x := range map[string]struct {
		from, to string
		want     []string
	}{
		"region":               {"regions: [eu-west-1]", "region: eu-west-1", []string{"line 6", "sources[].region ", "remove", "regions: [eu-west-1]"}},
		"region が空":            {"regions: [eu-west-1]", `region: ""`, []string{"line 6", "sources[].region ", "remove"}},
		"region が null":        {"regions: [eu-west-1]", "region: ", []string{"line 6", "sources[].region "}},
		"両方":                   {"regions: [eu-west-1]", "regions: [eu-west-1], region: eu-west-1", []string{"sources[].region "}},
		"audit_account が無い":    {"audit_account: none\n", "", []string{"audit_account is required", "audit_account: none", "12-digit"}},
		"audit_account が空":     {"audit_account: none", `audit_account: ""`, []string{"audit_account is required"}},
		"audit_account が null": {"audit_account: none", "audit_account:", []string{"audit_account is required"}},
	} {
		_, err := loadText(t, strings.Replace(ok, x.from, x.to, 1))
		if err == nil {
			t.Errorf("%s: 誤りにならない", name)
			continue
		}
		for _, w := range x.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: %q が無い: %v", name, w, err)
			}
		}
	}
	// 当たった行は 1 度に全部出す (直しては流すのくり返しにしない)
	both := strings.Replace(strings.Replace(ok, "regions: [eu-west-1]", "region: eu-west-1", 1), "{id: trail, kind: cloudtrail-lookup}", "{id: trail, kind: cloudtrail-lookup, region: us-west-2}", 1)
	both = strings.Replace(both, "audit_account: none\n", "", 1)
	if _, err := loadText(t, both); err == nil || !strings.Contains(err.Error(), "regions: [us-west-2]") || !strings.Contains(err.Error(), "regions: [eu-west-1]") || !strings.Contains(err.Error(), "audit_account is required") {
		t.Errorf("全部を出していない: %v", err)
	}
	// 値がリージョンの形でなければ、そのまま写さない
	if _, err := loadText(t, strings.Replace(ok, "regions: [eu-west-1]", `region: "x]\ny: 1"`, 1)); err == nil || strings.Contains(err.Error(), "y: 1") {
		t.Errorf("値をそのまま出した: %v", err)
	}
	// 空の audit_account も、ほかの行と一緒に 1 度に出す
	empty := strings.Replace(strings.Replace(ok, "regions: [eu-west-1]", "region: eu-west-1", 1), "audit_account: none", `audit_account: ""`, 1)
	if _, err := loadText(t, empty); err == nil || !strings.Contains(err.Error(), "sources[].region") || !strings.Contains(err.Error(), "audit_account is required") {
		t.Errorf("空の audit_account を一緒に出していない: %v", err)
	}
	// 行の番号の順 (表の順や種類の順ではない)
	order := strings.Replace(ok, "regions: [eu-west-1]", "region: eu-west-1", 1) + "checks:\n  login_bruteforce:\n    methods: [POST]\n    paths: [/login]\n"
	_, err := loadText(t, order)
	if err == nil {
		t.Fatal("誤りにならない")
	}
	at := -1
	for _, w := range []string{"line 6: ", "line 10: ", "line 11: "} {
		i := strings.Index(err.Error(), w)
		if i <= at {
			t.Errorf("%q が無いか、順が違う: %v", w, err)
		}
		at = i
	}
}

// FuzzOldForms: 設定 (利用者のファイル) の受けなくなった書き方の見分け (ADR 0153・0188)。守る規則:
//   - 壊れた YAML・思わぬ形 (並びの代わりの値、別名、入れ子の途中で切れた節) でも止まらない
//   - 誤りの行の番号は 1 以上で、本文のバイト数を超えず、小さい順に並ぶ
func FuzzOldForms(f *testing.F) {
	for _, s := range []string{
		"audit_account: none\nsources:\n  - {id: app, region: eu-west-1}\n",
		"audit_account:\nsources: [1, {region: }, {region: [a]}, [{region: x}]]\n",
		"sources: {region: x}\n",
		"profiles:\n  a: {overrides: {}}\n  b: 1\n  ? [x]\n  : {overrides: 1}\n",
		"checks: {signup_burst: {paths: [/a], methods: }, login_bruteforce: 1}\n",
		"a: &a\n  region: x\nsources: [*a, {<<: *a}]\nchecks: *a\n",
		"sources: &a [*a]\n", "- 1\n", "x", "", "\x00", "sources:\n  - region", "sources: [{region",
	} {
		f.Add([]byte(s))
	}
	line := regexp.MustCompile(`(?m)^line (-?[0-9]+): `)
	f.Fuzz(func(t *testing.T, b []byte) {
		err := oldForms(b)
		if err == nil {
			return
		}
		last := 1
		for _, h := range line.FindAllStringSubmatch(err.Error(), -1) {
			n, aerr := strconv.Atoi(h[1])
			if aerr != nil || n < last || n > len(b)+1 {
				t.Fatalf("line %s after %d in %d bytes: %v", h[1], last, len(b), err)
			}
			last = n
		}
	})
}
