package config

import (
	"strings"
	"testing"
)

const watchlistBase = `name: example
store: dir:///var/lib/example-audit
aws: { region: ap-northeast-1 }
sources: [{ id: trail, kind: cloudtrail-lookup }]
profiles:
  daily: { window: 24h, checks: [root_usage] }
`

func TestWatchlistPath(t *testing.T) {
	for path, ok := range map[string]bool{
		"watchlist.yaml": true, "ops/watchlist.yaml": true, "a b.yaml": true,
		"''": false, "/etc/watchlist.yaml": false, "../watchlist.yaml": false, "a/../../w.yaml": false, "a/./w.yaml": false, "a//w.yaml": false, "a/": false, ".": false,
		"s3://example-other/watchlist.yaml": false, "'a\\b.yaml'": false,
		"audit.sqlite": false, "audit.sqlite.gz": false, "audit.sqlite-wal": false, "raw/w.yaml": false, "raw": false, "reports/w.yaml": false, "Reports/w.yaml": false, ".lock": false,
	} {
		_, err := loadEP(t, watchlistBase+"watchlist: { path: "+path+" }\n")
		if (err == nil) != ok {
			t.Errorf("%s: %v", path, err)
		}
		if err != nil && !strings.Contains(err.Error(), "watchlist") {
			t.Errorf("%s: 誤りの場所が分からない: %v", path, err)
		}
	}
}

// 書かなければ何も変わらない (使われない口は今までどおり誤り)。書けば、一覧が名前で引く口を、どの検査も使わなくてもよい。
func TestWatchlistAllowsUnusedEndpoints(t *testing.T) {
	const eps = "endpoints:\n  bulk_cancel: [{ methods: [POST], paths: ['/orders/:id/cancel'] }]\n  order_list: [{ methods: [GET], paths: [/orders] }]\n"
	if _, err := loadEP(t, watchlistBase+eps); err == nil || !strings.Contains(err.Error(), "not used by any check") {
		t.Fatalf("今までの誤りが消えた: %v", err)
	}
	c, err := loadEP(t, watchlistBase+eps+"watchlist: { path: watchlist.yaml }\n")
	if err != nil {
		t.Fatal(err)
	}
	// 書き込みの無い口は、見張りの語にならない (書いても当たらない)
	if v := c.WatchVocabulary(); strings.Join(v.Endpoints, ",") != "bulk_cancel" || v.Open {
		t.Errorf("%+v", v)
	}
	if got := c.WatchEndpointOf([]string{"write", "order_list", "bulk_cancel"}, "POST /orders/:id/cancel"); got != "bulk_cancel" {
		t.Errorf("%q", got)
	}
}
