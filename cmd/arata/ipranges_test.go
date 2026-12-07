package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/ipranges"
)

const iprangesTestdata = "../../internal/ipranges/testdata/"

func TestIPRangesBuild(t *testing.T) {
	c := newCLI(t)
	out := filepath.Join(c.dir, "ip-ranges.tsv")
	if code := c.run("ipranges", "build", "--aws", iprangesTestdata+"ip-ranges.json", "--gcp", iprangesTestdata+"cloud.json",
		"--azure", iprangesTestdata+"ServiceTags_Public_20261116.json", "--oci", iprangesTestdata+"public_ip_ranges.json", "--out", out); code != 0 {
		t.Fatalf("exit %d\n%s", code, c.stderr)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	tb, err := ipranges.Parse(strings.NewReader(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	if len(tb.Sources()) != 4 || len(tb.Ranges()) != 12 {
		t.Fatalf("sources %d ranges %d", len(tb.Sources()), len(tb.Ranges()))
	}
	for _, want := range []string{out, "aws", "azure", "gcp", "oci", "2026-11-16"} {
		if !strings.Contains(c.stdout.String(), want) {
			t.Fatalf("stdout must contain %q:\n%s", want, c.stdout)
		}
	}
	// 同じ入力なら同じファイル (取り直しで差分が無ければ PR が要らない)
	before := string(b)
	if code := c.run("ipranges", "build", "--aws", iprangesTestdata+"ip-ranges.json", "--gcp", iprangesTestdata+"cloud.json",
		"--azure", iprangesTestdata+"ServiceTags_Public_20261116.json", "--oci", iprangesTestdata+"public_ip_ranges.json", "--out", out); code != 0 {
		t.Fatalf("exit %d\n%s", code, c.stderr)
	}
	if b2, _ := os.ReadFile(out); string(b2) != before {
		t.Fatal("not deterministic")
	}
	c.assertCodesInVocabulary()
}

// 中継の出口 (ADR 0104): --icloud-relay は取った日 (--icloud-relay-fetched) が要る。
func TestIPRangesBuildRelay(t *testing.T) {
	c := newCLI(t)
	out := filepath.Join(c.dir, "ip-ranges.tsv")
	if code := c.run("ipranges", "build", "--aws", iprangesTestdata+"ip-ranges.json", "--icloud-relay", iprangesTestdata+"egress-ip-ranges.csv",
		"--icloud-relay-fetched", "2026-12-01", "--out", out); code != 0 {
		t.Fatalf("exit %d\n%s", code, c.stderr)
	}
	b, _ := os.ReadFile(out)
	tb, err := ipranges.Parse(strings.NewReader(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	if !tb.HasRelay() || len(tb.Sources()) != 2 {
		t.Fatalf("sources %+v", tb.Sources())
	}
	if !strings.Contains(c.stdout.String(), "icloud_relay") {
		t.Fatalf("stdout:\n%s", c.stdout)
	}
	for name, args := range map[string][]string{
		"relay without fetched": {"--icloud-relay", iprangesTestdata + "egress-ip-ranges.csv", "--out", out},
		"fetched without relay": {"--aws", iprangesTestdata + "ip-ranges.json", "--icloud-relay-fetched", "2026-12-01", "--out", out},
	} {
		if code := c.run(append([]string{"ipranges", "build"}, args...)...); code != 2 {
			t.Errorf("%s: exit %d, want 2\n%s", name, code, c.stderr)
		}
	}
	c.assertCodesInVocabulary()
}

// 匿名のネットワークの出口 (ADR 0107): --tor-exit は取った日 (--tor-exit-fetched) が要る。
func TestIPRangesBuildTorExit(t *testing.T) {
	c := newCLI(t)
	out := filepath.Join(c.dir, "ip-ranges.tsv")
	if code := c.run("ipranges", "build", "--aws", iprangesTestdata+"ip-ranges.json", "--tor-exit", iprangesTestdata+"torbulkexitlist",
		"--tor-exit-fetched", "2026-12-07", "--out", out); code != 0 {
		t.Fatalf("exit %d\n%s", code, c.stderr)
	}
	b, _ := os.ReadFile(out)
	tb, err := ipranges.Parse(strings.NewReader(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	if !tb.HasAnonymous() || len(tb.Sources()) != 2 {
		t.Fatalf("sources %+v", tb.Sources())
	}
	if !strings.Contains(c.stdout.String(), "tor_exit") {
		t.Fatalf("stdout:\n%s", c.stdout)
	}
	for name, args := range map[string][]string{
		"tor without fetched": {"--tor-exit", iprangesTestdata + "torbulkexitlist", "--out", out},
		"fetched without tor": {"--aws", iprangesTestdata + "ip-ranges.json", "--tor-exit-fetched", "2026-12-07", "--out", out},
	} {
		if code := c.run(append([]string{"ipranges", "build"}, args...)...); code != 2 {
			t.Errorf("%s: exit %d, want 2\n%s", name, code, c.stderr)
		}
	}
	c.assertCodesInVocabulary()
}

func TestIPRangesBuildRejects(t *testing.T) {
	c := newCLI(t)
	out := filepath.Join(c.dir, "ip-ranges.tsv")
	if err := os.WriteFile(out, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	azure := filepath.Join(c.dir, "azure.json")
	b, _ := os.ReadFile(iprangesTestdata + "ServiceTags_Public_20261116.json")
	if err := os.WriteFile(azure, b, 0o644); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"no input":          {"--out", out},
		"no out":            {"--aws", iprangesTestdata + "ip-ranges.json"},
		"azure renamed":     {"--aws", iprangesTestdata + "ip-ranges.json", "--azure", azure, "--out", out},
		"missing file":      {"--aws", filepath.Join(c.dir, "nope.json"), "--out", out},
		"wrong provider fn": {"--aws", iprangesTestdata + "cloud.json", "--out", out},
	} {
		if code := c.run(append([]string{"ipranges", "build"}, args...)...); code != 2 {
			t.Errorf("%s: exit %d, want 2\n%s", name, code, c.stderr)
		}
		// 失敗したら、前のファイルを残す (取れない事業者があれば何も書かない)
		if got, _ := os.ReadFile(out); string(got) != "keep" {
			t.Fatalf("%s: the old file was changed", name)
		}
	}
	c.assertCodesInVocabulary()
}

// rangesFile は架空の、まとめた範囲の一覧 (ADR 0095)。aws の版は 2026-10-01、oci は 2026-07-01 (2026-10-21 の時点で 90 日より前)。
const rangesFile = "# arata ip_ranges 1\n" +
	"#source\taws\tsyncToken=1\t2026-10-01\tip-ranges.json\taaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n" +
	"#source\toci\tlast_updated_timestamp=2026-07-01T00:00:00\t2026-07-01\tpublic_ip_ranges.json\tbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n" +
	"aws\tap-northeast-1\t198.51.100.0/25\n" +
	"oci\tap-tokyo-1\t2001:db8:10::/48\n"

func (c *cli) withRanges(body string) {
	c.t.Helper()
	if err := os.WriteFile(filepath.Join(c.dir, "ip-ranges.tsv"), []byte(body), 0o600); err != nil {
		c.t.Fatal(err)
	}
	b, err := os.ReadFile(c.cfg)
	if err != nil {
		c.t.Fatal(err)
	}
	c.writeConfig(string(b) + "ip_ranges: ip-ranges.tsv\n")
}

func TestConfigCheckIPRanges(t *testing.T) {
	c := newCLI(t)
	c.offline()
	c.withRanges(rangesFile)
	c.writeAllowlist(`shared_sources:
  - cidr: 198.51.100.0/24
    note: 試験の会場
  - cidr: 192.0.2.0/24
    note: 説明会の会場
`)
	if code := c.run("config", "check", "-c", c.cfg); code != 0 {
		t.Fatalf("exit %d\n%s%s", code, c.stdout, c.stderr)
	}
	out := string(c.checkOut())
	for _, want := range []string{
		"ok    <dir>/ip-ranges.tsv: aws 2026-10-01 (1 ranges), oci 2026-07-01 (1 ranges)",
		"warn  <dir>/allowlist.yaml:2: shared_sources[0]: 198.51.100.0/24 overlaps a cloud provider's range (aws ap-northeast-1 198.51.100.0/25)",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("output must contain %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "shared_sources[1]") {
		t.Fatalf("192.0.2.0/24 is not in the ranges:\n%s", out)
	}

	// 形が違えば ng (run も止まる)
	c2 := newCLI(t)
	c2.offline()
	c2.withRanges("# arata ip_ranges 1\naws\tx\t198.51.100.0/24\n")
	if code := c2.run("config", "check", "-c", c2.cfg); code != 2 {
		t.Fatalf("exit %d\n%s", code, c2.stdout)
	}
	if !strings.Contains(string(c2.checkOut()), "ng    <dir>/ip-ranges.tsv: ip_ranges: line 2") {
		t.Fatalf("output:\n%s", c2.checkOut())
	}
	// 無ければ ng
	c3 := newCLI(t)
	c3.offline()
	c3.withRanges(rangesFile)
	_ = os.Remove(filepath.Join(c3.dir, "ip-ranges.tsv"))
	if code := c3.run("config", "check", "-c", c3.cfg); code != 2 {
		t.Fatalf("missing file: exit %d\n%s", code, c3.stdout)
	}
	c.assertCodesInVocabulary()
}

func TestDoctorIPRangesStale(t *testing.T) {
	c := newCLI(t)
	c.withRanges(rangesFile)
	c.run("doctor", "-c", c.cfg)
	out := c.stdout.String()
	if !strings.Contains(out, "ip_ranges") || !strings.Contains(out, "oci 2026-07-01") || !strings.Contains(out, "arata ipranges build") {
		t.Fatalf("doctor must warn that the oldest version is older than 90 days:\n%s", out)
	}
}

// ip_ranges を書いていなければ、添え書きの効くチェックが動くときだけ、書いていないことと手順の場所を ok の行で示す。
func TestDoctorIPRangesNotSet(t *testing.T) {
	c := newCLI(t)
	c.run("doctor", "-c", c.cfg)
	if out := c.stdout.String(); !strings.Contains(out, "ip_ranges") || !strings.Contains(out, "arata help ai ip_ranges") {
		t.Fatalf("doctor must show that ip_ranges is not set:\n%s", out)
	}
	// 動かないなら出さない
	c2 := newCLI(t)
	b, _ := os.ReadFile(c2.cfg)
	c2.writeConfig(strings.NewReplacer("default-daily, ", "", "default-weekly", "root_usage").Replace(string(b)))
	c2.run("doctor", "-c", c2.cfg)
	if strings.Contains(c2.stdout.String(), "ip_ranges") {
		t.Fatalf("no cloud checks, no row:\n%s", c2.stdout)
	}
}
