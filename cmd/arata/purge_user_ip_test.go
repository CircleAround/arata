package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/jsonschema/schematest"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store/storetest"
)

func TestPurgeUserIPSchemaIsFixed(t *testing.T) {
	schematest.Golden(t, schematest.Spec{Name: purgeSchema, Version: purgeSchemaVersion, Versioned: true, Type: purgeOutput{},
		Description: "arata purge-user-ip --format json の出力。前の版が溜めた利用者の ID と IP の組の件数と、消す前と後の判定の比較。ID・IP は持たない"}, *update)
}

const (
	purgeID = "example-user-42"
	purgeIP = "198.51.100.77"
)

// oldPairs は、前の版が書いた組を原本に足す (ストアの metrics には、次の rebuild でも入らない)。
func oldPairs(t *testing.T, dir string) []byte {
	t.Helper()
	line, err := record.Marshal(record.Metric{Date: "2026-10-05", Source: "app", From: record.KindHTTPUserActivity, Metric: "signup_ids", Key: "user:" + purgeID + "|" + purgeIP, Value: 1})
	if err != nil {
		t.Fatal(err)
	}
	line = append(line, '\n')
	if dir != "" {
		if err := os.MkdirAll(filepath.Join(dir, "raw", "app"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "raw", "app", "2026-10-05.jsonl"), line, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return line
}

func (c *cli) purge(want int, args ...string) purgeOutput {
	c.t.Helper()
	args = append([]string{"purge-user-ip", "--config", c.cfg}, args...)
	if code := c.run(args...); code != want {
		c.t.Fatalf("%v: exit %d\n%s%s", args, code, c.stdout, c.stderr)
	}
	for _, s := range []string{purgeID, purgeIP} {
		if strings.Contains(c.stdout.String()+c.stderr.String(), s) {
			c.t.Fatalf("出力に利用者の ID か IP がある: %s%s", c.stdout, c.stderr)
		}
	}
	var out purgeOutput
	if strings.Contains(strings.Join(args, " "), "json") && want == 0 {
		schematest.Conforms(c.t, purgeSchema, c.stdout.Bytes(), &purgeOutput{})
		if err := json.Unmarshal(c.stdout.Bytes(), &out); err != nil {
			c.t.Fatal(err)
		}
	}
	return out
}

func TestPurgeUserIPCommand(t *testing.T) {
	c := newCLI(t)
	if c.purge(2); strings.Join(c.codes(), ",") != "STORE_CORRUPT" {
		t.Fatalf("ストアが無いとき: %v", c.codes())
	}
	c.rootLogin("r1")
	if code := c.run("run", "--config", c.cfg, "--profile", "daily"); code != 0 {
		t.Fatalf("run: exit %d\n%s", code, c.stderr)
	}
	if out := c.purge(0, "--format", "json"); out.Action != "nothing" || out.Comparison != nil || out.Places[2].State != "absent" {
		t.Fatalf("%+v", out)
	}
	dir := filepath.Join(c.dir, "store")
	raw := filepath.Join(dir, "raw", "app", "2026-10-05.jsonl")
	line := oldPairs(t, dir)

	out := c.purge(0, "--format", "json")
	if p := out.Places[1]; out.Action != "count" || p.Place != "raw" || p.Rows != 1 || p.Oldest != "2026-10-05" || p.Files != 1 || out.Comparison == nil || !out.Comparison.Same || out.Backup != nil {
		t.Fatalf("%+v", out)
	}
	c.purge(0)
	for _, w := range []string{"raw (原本): 1 行 (1 ファイル)、最も古い日 2026-10-05", "判定は変わらない", "消すには --apply を付ける"} {
		if !strings.Contains(c.stdout.String(), w) {
			t.Errorf("%q が無い:\n%s", w, c.stdout)
		}
	}
	if b, err := os.ReadFile(raw); err != nil || string(b) != string(line) {
		t.Fatalf("数えるだけで原本が変わった: %v", err)
	}

	if out = c.purge(0, "--apply", "--format", "json"); out.Action != "purge" || out.Backup == nil || out.Backup.DeleteAfter == "" {
		t.Fatalf("%+v", out)
	}
	if b, err := os.ReadFile(raw); err != nil || len(b) != 0 {
		t.Fatalf("原本に組が残った: %q %v", b, err)
	}
	if got := c.purge(0, "--restore", out.Backup.Path, "--format", "json"); got.Action != "restore_check" || got.RestoredFiles != 1 {
		t.Fatalf("%+v", got)
	}
	if b, _ := os.ReadFile(raw); len(b) != 0 {
		t.Fatal("確かめるだけで戻した")
	}
	if got := c.purge(0, "--restore", out.Backup.Path, "--apply", "--format", "json"); got.Action != "restore" || got.ReplacedDatabase == "" {
		t.Fatalf("%+v", got)
	}
	if b, _ := os.ReadFile(raw); string(b) != string(line) {
		t.Fatal("原本が戻っていない")
	}
	if c.purge(2, "--restore", "none"); strings.Join(c.codes(), ",") != "USER_IP_PURGE_FAILED" {
		t.Fatalf("%v", c.codes())
	}
	if c.purge(2, "--format", "md"); c.stdout.Len() != 0 {
		t.Fatal("知らない形式で出力した")
	}
	c.assertCodesInVocabulary()
}

func TestPurgeUserIPCommandS3(t *testing.T) {
	c, f := newS3CLI(t)
	c.rootLogin("r1")
	if code := c.run("run", "--config", c.cfg, "--profile", "daily"); code != 0 {
		t.Fatalf("run: exit %d\n%s", code, c.stderr)
	}
	f.Put("acme/raw/app/2026-10-05.jsonl", oldPairs(t, ""))
	before := f.Snapshot()
	if c.purge(2, "--apply"); strings.Join(c.codes(), ",") != "USER_IP_PURGE_FAILED" || !strings.Contains(c.stderr.String(), "versioning") {
		t.Fatalf("バージョニングが無効なのに断らなかった: %s", c.stderr)
	}
	if out := c.purge(0, "--format", "json"); out.Action != "count" || storetest.ETagOf(f.Get(s3DB)) != before[s3DB] {
		t.Fatalf("%+v", out)
	}
	f.Versioning = "Enabled"
	out := c.purge(0, "--apply", "--format", "json")
	if out.Action != "purge" || out.Backup != nil || len(out.PreviousVersions) != 2 || out.PreviousVersions[0].VersionID == "" {
		t.Fatalf("%+v", out)
	}
	if len(f.Get("acme/raw/app/2026-10-05.jsonl")) != 0 {
		t.Fatal("原本に組が残った")
	}
	c.assertCodesInVocabulary()
}
