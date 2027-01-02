package main

import (
	"encoding/json"
	"maps"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/jsonschema/schematest"
	"github.com/CircleAround/arata/internal/store"
)

func TestStoreStatsSchemaIsFixed(t *testing.T) {
	schematest.Golden(t, schematest.Spec{Name: storeStatsSchema, Version: storeStatsSchemaVersion, Versioned: true, Type: storeStatsOutput{},
		Description: "arata store stats --format json の出力。ストアの SQLite の大きさを、表と値の名前ごとに分けたもの。行の中身は持たない"}, *update)
}

func TestStoreStatsCommand(t *testing.T) {
	c, f := newS3CLI(t)
	c.rootLogin("r1")
	if code := c.run("run", "--config", c.cfg, "--profile", "daily"); code != 0 {
		t.Fatalf("run: exit %d\n%s", code, c.stderr)
	}
	before := f.Snapshot()
	if code := c.run("store", "stats", "--config", c.cfg, "--format", "json"); code != 0 {
		t.Fatalf("exit %d\n%s", code, c.stderr)
	}
	schematest.Conforms(t, storeStatsSchema, c.stdout.Bytes(), &storeStatsOutput{})
	var out storeStatsOutput
	if err := json.Unmarshal(c.stdout.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.LimitBytes != store.MaxDatabaseBytes || out.DatabaseBytes <= 0 || len(out.Tables) == 0 {
		t.Fatalf("%+v", out)
	}
	if strings.Contains(c.stdout.String(), acct) || strings.Contains(c.stdout.String(), "198.51.100.8") {
		t.Fatalf("行の中身が出た: %s", c.stdout)
	}
	if code := c.run("store", "stats", "--config", c.cfg); code != 0 || !strings.Contains(c.stdout.String(), "上限") || !strings.Contains(c.stdout.String(), "runs: 1 行") {
		t.Fatalf("exit %d\n%s", code, c.stdout)
	}
	if !maps.Equal(before, f.Snapshot()) {
		t.Fatal("読むだけのコマンドがストアを変えた")
	}
	if code := c.run("store", "stats", "--config", c.cfg, "--format", "md"); code != 2 || c.stdout.Len() != 0 {
		t.Fatalf("知らない形式: exit %d %s", code, c.stdout)
	}
	c.assertCodesInVocabulary()
}

func TestStoreStatsDirHasNoLimit(t *testing.T) {
	c := newCLI(t)
	if code := c.run("store", "stats", "--config", c.cfg, "--format", "json"); code != 0 || strings.Contains(c.stdout.String(), "limit_bytes") {
		t.Fatalf("exit %d\n%s%s", code, c.stdout, c.stderr)
	}
}
