package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/jsonschema/schematest"
)

func TestWatchlistCheckSchemaIsFixed(t *testing.T) {
	schematest.Golden(t, schematest.Spec{Name: watchlistCheckSchema, Version: watchlistCheckSchemaVersion, Versioned: true, Type: watchlistCheckOutput{},
		Description: "arata watchlist check --format json の出力。見張りの一覧の形の検査の結果と、--against の時は今のファイルとの違い。対象と ref の値は出さない。AWS にもストアにも繋がずに出す"}, *update)
}

const watchNow = `version: 1
types:
  leak: { any_of: [email_change, foreign], severity: high }
watch:
  - { id: w-1, target: "user:9137", type: leak, from: 2026-10-20T00:00:00Z, expires: 2026-10-25T00:00:00Z, ref: "case-7731" }
  - { id: w-2, target: "user:9138", type: leak, from: 2026-10-20T00:00:00Z, expires: 2026-10-25T00:00:00Z }
  - { id: w-3, target: "user:9139", type: leak, from: 2026-10-10T00:00:00Z, expires: 2026-10-11T00:00:00Z }
`

const exceptNext = `except:
  - { id: e-1, target: "user:9140", check: write_repeat, use: bulk_cancel, from: 2026-10-20T00:00:00Z, expires: 2026-10-25T00:00:00Z }
`

const watchNext = `version: 1
types:
  leak: { any_of: [email_change, foreign], severity: high }
  bulk: { any_of: [bulk_cancel], severity: medium }
watch:
  - { id: w-1, target: "ip:203.0.113.7", type: leak, from: 2026-10-20T00:00:00Z, expires: 2026-10-26T00:00:00Z, ref: "case-7731" }
  - { id: w-4, target: "user:9140", type: bulk, from: 2026-10-20T00:00:00Z, expires: 2026-10-25T00:00:00Z }
`

func (c *cli) file(name, body string) string {
	c.t.Helper()
	p := filepath.Join(c.t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		c.t.Fatal(err)
	}
	return p
}

var tempDirs = regexp.MustCompile(`/Test[A-Za-z]+[0-9]+/`)

// noValues は、対象と ref の値がどこにも出ていないことを確かめる。
func (c *cli) noValues() {
	c.t.Helper()
	// 置き場所の乱数 (TempDir) に同じ数字が入ることがあるので、除いてから見る
	s := tempDirs.ReplaceAllString(c.stdout.String()+c.stderr.String(), "")
	for _, v := range []string{"913", "914", "203.0.113.7", "case-77"} {
		if strings.Contains(s, v) {
			c.t.Errorf("値 %s が出た:\n%s", v, s)
		}
	}
}

// 設定なしで形を確かめ、今のファイルとの違いを id と項目の名前だけで出す。
func TestWatchlistCheckAgainst(t *testing.T) {
	c := newCLI(t)
	c.offline()
	t.Chdir(t.TempDir())
	now, next := c.file("now.yaml", watchNow), c.file("next.yaml", watchNext)
	if code := c.run("watchlist", "check", next, "--against", now, "--format", "json"); code != 0 {
		t.Fatalf("exit %d\n%s%s", code, c.stdout, c.stderr)
	}
	var out watchlistCheckOutput
	schematest.Conforms(t, watchlistCheckSchema, c.stdout.Bytes(), &out)
	c.noValues()
	a := out.Against
	if !out.OK || out.ConfigChecked || out.Rows != 2 || strings.Join(out.Unchecked, ",") != "bulk_cancel" || a == nil ||
		strings.Join(a.Added, ",") != "w-4" || strings.Join(a.Removed, ",") != "w-3" || strings.Join(a.RemovedActive, ",") != "w-2" ||
		len(a.Changed) != 1 || a.Changed[0].ID != "w-1" || strings.Join(a.Changed[0].Fields, ",") != "target,expires" {
		t.Fatalf("%+v\n%+v", out, a)
	}
	if code := c.run("watchlist", "check", next, "--against", now); code != 0 {
		t.Fatalf("exit %d", code)
	}
	c.noValues()
	if code := c.run("watchlist", "check", c.file("with.yaml", watchNext+exceptNext), "--against", next); code != 0 || !strings.Contains(c.stdout.String(), "足した例外 (知らせが減る) 1: e-1") ||
		!strings.Contains(c.stdout.String(), "2 行 (ほかに例外 1)") {
		t.Errorf("例外: exit %d\n%s", code, c.stdout)
	}
	c.noValues()
	if code := c.run("watchlist", "check", next, "--against", now); code != 0 {
		t.Fatalf("exit %d", code)
	}
	for _, want := range []string{"期限の前に消える 1: w-2", "外した (期限を過ぎていた) 1: w-3", "足した 1: w-4", "w-1: target, expires", "確かめていない語: bulk_cancel"} {
		if !strings.Contains(c.stdout.String(), want) {
			t.Errorf("%q が無い:\n%s", want, c.stdout)
		}
	}
}

// 誤りは行の番号と種類だけで出し、終了コード 2。設定を渡せば、口の名前と材料のソースも確かめる。
func TestWatchlistCheckProblems(t *testing.T) {
	c := newCLI(t)
	c.offline()
	for _, x := range []struct {
		name, body, want string
		config           bool
	}{
		{"壊れた YAML", watchNow + "  - {", "invalid_yaml", false},
		{"対象の誤り", strings.Replace(watchNow, "user:9138", "user:9138*", 1), ":6: invalid_target", false},
		{"例外", watchNow + "except:\n  - { id: e-1, target: \"user:9140\" }\n", ":9: missing_field", false},
		{"設定に無い口", watchNext, "unknown_operation", true},
		{"例外の名前が設定に無い", "version: 1\nexcept:\n  - { id: e-1, target: \"user:9140\", check: write_repeat, use: bulk_cancel, from: 2026-10-20T00:00:00Z, expires: 2026-10-25T00:00:00Z }\n", ":3: unknown_use", true},
		{"材料のソースが無い", watchNow, ":5: no_material", true},
	} {
		args := []string{"watchlist", "check", c.file("w.yaml", x.body)}
		if x.config {
			args = append(args, "-c", c.cfg)
		} else {
			t.Chdir(t.TempDir())
		}
		if code := c.run(args...); code != 2 || !strings.Contains(c.stdout.String(), x.want) {
			t.Errorf("%s: exit %d\n%s%s", x.name, code, c.stdout, c.stderr)
		}
		c.noValues()
	}
	if code := c.run("watchlist", "check", filepath.Join(t.TempDir(), "none.yaml")); code != 2 {
		t.Errorf("無いファイル: exit %d", code)
	}
}

// 設定を指していず、./arata.yaml も無い時だけ、静かに形だけを確かめる。指した設定が無い・在るのに壊れている時は誤り (黙って形だけにしない)。
func TestWatchlistCheckWithoutConfig(t *testing.T) {
	c := newCLI(t)
	c.offline()
	t.Chdir(t.TempDir())
	file, none, broken := c.file("w.yaml", watchNow), filepath.Join(t.TempDir(), "none.yaml"), c.file("broken.yaml", "version: [\n")
	if code := c.run("watchlist", "check", file); code != 0 || c.stderr.Len() != 0 || !strings.Contains(c.stdout.String(), "形だけ") {
		t.Errorf("設定なし: exit %d\n%s%s", code, c.stdout, c.stderr)
	}
	bad := func(name string, args ...string) {
		t.Helper()
		if code := c.run(append([]string{"watchlist", "check", file}, args...)...); code != 2 || !strings.Contains(c.stderr.String(), "CONFIG_INVALID") || strings.Contains(c.stdout.String(), "形だけ") {
			t.Errorf("%s: exit %d\n%s%s", name, code, c.stdout, c.stderr)
		}
	}
	bad("-c の先が無い", "-c", none)
	bad("-c の先が壊れている", "-c", broken)
	for _, p := range []string{none, broken} {
		c.env["ARATA_CONFIG"] = p
		bad("ARATA_CONFIG=" + filepath.Base(p))
	}
	delete(c.env, "ARATA_CONFIG")
	if err := os.WriteFile("arata.yaml", []byte("version: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bad("./arata.yaml が壊れている")
}
