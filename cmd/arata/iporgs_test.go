package main

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/iporgs"
)

// iporgs build と config check の ip_orgs (ADR 0129)。一覧はすべて架空で、外には繋がない。

const (
	orgsASN = "192.0.2.0,192.0.2.255,64500,Example Telecom\n198.51.100.0,198.51.100.255,64501,Example Net\n203.0.113.0,203.0.113.255,64502,Example Mobile\n2001:db8::,2001:db8::ffff,64503,Example Cable\n"
	orgsCC  = "192.0.2.0,192.0.2.255,JP\n198.51.100.0,198.51.100.255,US\n203.0.113.0,203.0.113.255,FR\n2001:db8::,2001:db8::ffff,JP\n"
)

func (c *cli) dbip(month, asn, cc string) (string, string) {
	c.t.Helper()
	var out []string
	for name, body := range map[string]string{"dbip-asn-lite-": asn, "dbip-country-lite-": cc} {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		_, _ = z.Write([]byte(body))
		_ = z.Close()
		p := filepath.Join(c.dir, name+month+".csv.gz")
		if err := os.WriteFile(p, b.Bytes(), 0o600); err != nil {
			c.t.Fatal(err)
		}
		out = append(out, p)
	}
	if strings.Contains(out[0], "country") {
		out[0], out[1] = out[1], out[0]
	}
	return out[0], out[1]
}

func knownForTest(t *testing.T, k ...iporgs.KnownAnswer) {
	t.Helper()
	old := ipOrgsKnown
	ipOrgsKnown = k
	t.Cleanup(func() { ipOrgsKnown = old })
}

func TestIPOrgsBuild(t *testing.T) {
	knownForTest(t, iporgs.KnownAnswer{IP: "192.0.2.1", ASN: 64500, Country: "JP", Owner: "example"})
	c := newCLI(t)
	out := filepath.Join(c.dir, "ip-orgs.tsv")
	build := func(month, asn, cc string, extra ...string) int {
		a, b := c.dbip(month, asn, cc)
		return c.run(append([]string{"iporgs", "build", "--asn", a, "--country", b, "--out", out}, extra...)...)
	}
	if code := build("2026-09", orgsASN, orgsCC); code != 0 {
		t.Fatalf("exit %d\n%s", code, c.stderr)
	}
	for _, want := range []string{"2026-09", "4 AS", "ok  192.0.2.1", "no previous file", "wrote "} {
		if !strings.Contains(c.stdout.String(), want) {
			t.Errorf("%q が無い:\n%s", want, c.stdout)
		}
	}
	before, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	unchanged := func(name string) {
		t.Helper()
		if b, _ := os.ReadFile(out); !bytes.Equal(b, before) {
			t.Fatalf("%s: 止まったのに書き換えた", name)
		}
	}
	// 答えの分かっている IP が外れたら書かない。--force で通る
	moved := strings.Replace(orgsASN, "64500,Example Telecom", "64510,Example Telecom", 1)
	if code := build("2026-10", moved, orgsCC); code == 0 || !strings.Contains(c.stdout.String(), "NG  192.0.2.1") {
		t.Fatalf("known answer: exit %d\n%s", code, c.stdout)
	}
	unchanged("known answer")
	// 範囲が半分に減ったら書かない
	if code := build("2026-10", strings.Join(strings.SplitAfter(orgsASN, "\n")[:1], "")+"2001:db8::,2001:db8::ffff,64503,Example Cable\n", orgsCC); code == 0 || !strings.Contains(c.stdout.String(), "NG  AS: 4 -> 2") {
		t.Fatalf("change: exit %d\n%s", code, c.stdout)
	}
	unchanged("change")
	// 形の誤りは --force でも通さない
	if code := build("2026-10", strings.Replace(orgsASN, "192.0.2.0,192.0.2.255", "192.0.2.255,192.0.2.0", 1), orgsCC, "--force"); code == 0 {
		t.Fatalf("broken ranges passed with --force\n%s", c.stdout)
	}
	unchanged("broken")
	// 前のファイルが読めないなら止まる
	if err := os.WriteFile(out, []byte("broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := build("2026-10", orgsASN, orgsCC); code == 0 {
		t.Fatal("the previous file is broken")
	}
	if code := build("2026-10", moved, orgsCC, "--force"); code != 0 || !strings.Contains(c.stdout.String(), "--force: 2 failed checks") {
		t.Fatalf("--force: exit %d\n%s", code, c.stdout)
	}
	c.assertCodesInVocabulary()
	if code := c.run("iporgs", "build", "--out", out); code == 0 {
		t.Fatal("--asn と --country は必須")
	}
}

func TestConfigCheckIPOrgs(t *testing.T) {
	knownForTest(t)
	c := newCLI(t)
	c.offline()
	b, err := os.ReadFile(c.cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.writeConfig(string(b) + "ip_orgs: ip-orgs.tsv\n")
	if code := c.run("config", "check", "-c", c.cfg); code != 2 || !strings.Contains(string(c.checkOut()), "ng    <dir>/ip-orgs.tsv: ip_orgs:") {
		t.Fatalf("missing: exit %d\n%s", code, c.checkOut())
	}
	asn, cc := c.dbip("2026-10", orgsASN, orgsCC)
	if code := c.run("iporgs", "build", "--asn", asn, "--country", cc, "--out", filepath.Join(c.dir, "ip-orgs.tsv")); code != 0 {
		t.Fatalf("%s", c.stderr)
	}
	if code := c.run("config", "check", "-c", c.cfg); code != 0 || !strings.Contains(string(c.checkOut()), "ok    <dir>/ip-orgs.tsv: DB-IP Lite 2026-10: 4 AS") {
		t.Fatalf("ok: exit %d\n%s", code, c.checkOut())
	}
}
