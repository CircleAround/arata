package config

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/jsonschema"
)

// 書いてあるが読み込みが使わない行 (ADR 0139): キーが null の行と、ソースの kind が読まない項目。
// Load は止めず (段 A)、Config.Ignored に行と場所を残す。config check と run が warn にする。値はすべて架空。
func TestIgnoredKeys(t *testing.T) {
	body := "name: acme\nstore: dir:///var/lib/arata/acme\naudit_account: none\n~: 1\nsources:\n" +
		"  - id: trail\n    kind: cloudtrail-lookup\n    format: bogus\n    expected_match_rate: 5\n" +
		"  - id: web\n    kind: cloudwatch-logs\n    log_group: prod-nginx-access\n    format: nginx_access\n" +
		"profiles:\n  daily:\n    window: 24h\n    checks: [root_usage]\n"
	cfg, err := Load(write(t, body))
	if err != nil {
		t.Fatalf("段 A では読み込みは止めない: %v", err)
	}
	var got []string
	for _, i := range cfg.Ignored {
		got = append(got, i.Path)
	}
	if want := []string{"~", "sources[0].format", "sources[0].expected_match_rate"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("ignored: %v\nwant %v", got, want)
	}
	if cfg.Ignored[1].Line != 8 || !strings.Contains(cfg.Ignored[1].Reason, KindCloudWatchLogs) || !strings.Contains(cfg.Ignored[1].Reason, KindCloudTrailLookup) {
		t.Fatalf("row: %+v", cfg.Ignored[1])
	}
	// cloudwatch-logs のソースの同じ項目は対象の外 (web は 1 つも出ない)。雛形は何も出ない
	clean := "name: acme\nstore: dir:///var/lib/arata/acme\naudit_account: none\nsources:\n  - id: web\n    kind: cloudwatch-logs\n    log_group: prod-nginx-access\n    format: nginx_access\nprofiles:\n  daily:\n    window: 24h\n    checks: [root_usage]\n"
	if cfg, err := Load(write(t, clean)); err != nil || len(cfg.Ignored) != 0 {
		t.Fatalf("clean: %v %+v", err, cfg)
	}
}

// kinds のタグは、説明の「。<kind> 用」と食い違わない (どちらかだけ直す漏れを見る)。タグの値は受け付ける kind だけ。
// 説明が kind を名指ししない項目 (format: wafv2 用など、cloudwatch-logs の中の書き分け) にもタグは付けてよい。
func TestSourceKindsTags(t *testing.T) {
	fields, err := jsonschema.YAMLFields(reflect.TypeOf(Source{}))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range fields {
		kinds, ok := f.Tag("kinds")
		desc, _ := f.Tag("desc")
		for k := range SupportedKinds {
			if strings.HasSuffix(desc, "。"+k+" 用") && !slices.Contains(strings.Split(kinds, ","), k) {
				t.Errorf("%s: desc says it is for %s, but the kinds tag is %q", f.Name, k, kinds)
			}
		}
		if !ok {
			continue
		}
		n++
		for _, k := range strings.Split(kinds, ",") {
			if !SupportedKinds[k] {
				t.Errorf("%s: kinds tag has %q, not a kind", f.Name, k)
			}
		}
	}
	if n < 8 {
		t.Fatalf("only %d fields have a kinds tag", n)
	}
}
