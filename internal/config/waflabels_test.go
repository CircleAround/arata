package config

import (
	"strings"
	"testing"
)

// WAF のマネージドのルールグループのラベルの件数 (waf_managed_labels。ADR 0106 の 3 節の 1 段目)。値はすべて架空。

const (
	atpMissing  = "awswaf:managed:aws:atp:signal:missing_credential"
	acfpMissing = "awswaf:managed:aws:acfp:signal:missing_credential"
	acfpCreate  = "awswaf:managed:aws:acfp:signal:creation_page"
)

func TestWAFManagedLabels(t *testing.T) {
	body := logsSource("    format: wafv2\n") + "checks:\n  waf_managed_labels:\n    sources: [web]\n    labels: [" + atpMissing + ", " + acfpCreate + ", " + acfpMissing +
		", awswaf:managed:aws:atp:aggregate:volumetric:ip:high]\n    missing_credential_share: 0.9\n    missing_credential_min: 50\n"
	cfg, err := Load(write(t, body))
	if err != nil {
		t.Fatal(err)
	}
	c := cfg.Checks.WAFManagedLabels
	if !c.Enabled("web") || c.Enabled("trail") || c.MissingCredentialShare != 0.9 || c.MissingCredentialMin != 50 {
		t.Fatalf("%+v", c)
	}
	// 名前空間 (ATP・ACFP) は、その名前空間のラベルを書いたときだけ。ACFP の分母は作成のパスの印 (書いていれば)
	if got := strings.Join(c.Namespaces(), ","); got != "acfp,atp" {
		t.Fatalf("namespaces: %s", got)
	}
	if c.MissingLabel("atp") != atpMissing || c.MissingLabel("acfp") != acfpMissing || c.Denominator("acfp") != acfpCreate || c.Denominator("atp") != "" {
		t.Fatalf("missing / denominator: %+v", c)
	}
	// missing_credential を書いていない名前空間は割合を出さない
	if (WAFManagedLabels{Labels: []string{"awswaf:managed:aws:atp:signal:credential_compromised"}}).MissingLabel("atp") != "" {
		t.Fatal("書いていない missing_credential")
	}
}

func TestWAFManagedLabelsDefaults(t *testing.T) {
	// 暗黙の既定を持たない (ADR 0014)。ラベルは雛形が推奨を書き出す。割合の閾値だけ既定がある
	c := DefaultChecks().WAFManagedLabels
	if len(c.Sources) != 0 || len(c.Labels) != 0 || c.MissingCredentialShare != 0.95 || c.MissingCredentialMin != 20 {
		t.Fatalf("%+v", c)
	}
	if c.Enabled("web") {
		t.Fatal("空なら数えない")
	}
}

func TestWAFManagedLabelsInvalid(t *testing.T) {
	waf := logsSource("    format: wafv2\n")
	many := make([]string, MaxWAFManagedLabels+1)
	for i := range many {
		many[i] = "awswaf:managed:aws:atp:x" + string(rune('a'+i%26)) + string(rune('a'+i/26))
	}
	for _, c := range []struct{ name, src, checks, want string }{
		{"awswaf: で始まらない", waf, "labels: [managed:aws:atp:signal:missing_credential]", "awswaf:"},
		{"引用符", waf, `labels: ["awswaf:managed:aws:atp:x'y"]`, "awswaf:"},
		{"二重引用符", waf, `labels: ['awswaf:managed:aws:atp:x"y']`, "awswaf:"},
		{"逆斜線", waf, `labels: ['awswaf:managed:aws:atp:x\y']`, "awswaf:"},
		{"空白", waf, `labels: ["awswaf:managed:aws:atp:x y"]`, "awswaf:"},
		{"長すぎる", waf, "labels: [awswaf:" + strings.Repeat("a", 201) + "]", "awswaf:"},
		{"重複", waf, "labels: [" + atpMissing + ", " + atpMissing + "]", "twice"},
		{"多すぎる", waf, "labels: [" + strings.Join(many, ", ") + "]", "up to 60"},
		{"割合", waf, "labels: [" + atpMissing + "]\n    missing_credential_share: 1.5", "missing_credential_share"},
		{"分母の下限", waf, "labels: [" + atpMissing + "]\n    missing_credential_min: -1", "missing_credential_min"},
		{"wafv2 でないソース", logsSource("    format: nginx_access\n"), "labels: [" + atpMissing + "]", "wafv2"},
		{"無いソース", waf, "labels: [" + atpMissing + "]\n    sources: [nope]", "not defined"},
		{"重なったソース", waf, "labels: [" + atpMissing + "]\n    sources: [web, web]", "twice"},
	} {
		src := "    sources: [web]\n"
		if strings.Contains(c.checks, "sources:") {
			src = ""
		}
		_, err := Load(write(t, c.src+"checks:\n  waf_managed_labels:\n"+src+"    "+c.checks+"\n"))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want error containing %q", c.name, err, c.want)
		}
	}
}

// ValidWAFManagedLabel を通った名前は、Insights のクエリの文字列 ('…') から抜け出せない (ADR 0106 の 3 節。ファズ)。
func FuzzWAFManagedLabel(f *testing.F) {
	for _, s := range []string{atpMissing, acfpCreate, "awswaf:x", "awswaf:", "awswaf:a'b", `awswaf:a"b`, `awswaf:a\b`, "awswaf:a b", "AWSWAF:a", "awswaf:" + strings.Repeat("a", 200)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if !ValidWAFManagedLabel(s) {
			return
		}
		if !strings.HasPrefix(s, "awswaf:") || len(s) > 7+200 || len(s) <= 7 || strings.ContainsAny(s, "'\"\\ \t\r\n|,") {
			t.Fatalf("通ってはいけない名前: %q", s)
		}
	})
}
