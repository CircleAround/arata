package config

import (
	"strings"
	"testing"
)

const watchlistBase = `name: example
store: dir:///var/lib/example-audit
audit_account: none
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

const exceptConfig = `name: example
store: dir:///var/lib/example-audit
audit_account: none
aws: { region: ap-northeast-1 }
watchlist: { path: watchlist.yaml }
sources:
  - id: web
    kind: cloudwatch-logs
    log_group: example-web
    format: request_lines
    request:
      id: '(?:^| -- : )\[(?P<request_id>[A-Za-z0-9_@-]{1,255})\] '
      lines:
        - { name: started, regex: 'Started (?P<method>[A-Z]+) "(?P<path>[^"?]*)[^"]*" for (?P<ip>\S+) at ' }
        - { name: completed, regex: 'Completed (?P<status>\d{3}) ' }
      user_id:
        from: app_line
        regex: ' -- : \[[A-Za-z0-9_@-]{1,255}\] actor kind=(?P<user_kind>[a-z_]{1,32}) id=(?P<user_id>[A-Za-z0-9_-]{1,64})(?: state=(?P<user_state>[a-z_]{1,32}))?$'
profiles:
  daily: { window: 24h, checks: [root_usage] }
endpoints:
  bulk_cancel: [{ methods: [POST], paths: ['/orders/:id/cancel'] }]
  orders: [{ methods: [POST], paths: ['/orders/**'] }]
  orders_read: [{ methods: [GET, PUT], paths: ['/orders/**'] }]
  notes: [{ methods: [POST], paths: [/notes] }]
  email: [{ methods: [PATCH], paths: [/account/email] }]
  account: [{ methods: [PATCH], paths: ['/account/*'] }]
  card: [{ methods: [POST], paths: [/cards] }]
  pay: [{ methods: [POST], paths: ['/orders/:id/pay'] }]
endpoint_groups:
  both: [bulk_cancel, notes]
checks:
  user_inactive_access: { sources: [web], states: [withdrawn], after_reset: { email_change: [email] } }
`

// 例外に書ける組: その検査が数える名前と、数える対象の種類だけ。重なりは、迷えば重なる側に倒す。
func TestExceptUseAndOverlap(t *testing.T) {
	c, err := loadEP(t, exceptConfig)
	if err != nil {
		t.Fatal(err)
	}
	ch := &c.Checks
	use := c.WatchVocabulary().Use
	if got := use("write_repeat", "bulk_cancel", false); got != "unknown_use" {
		t.Errorf("ソースの無い検査: %q", got)
	}
	ch.WriteRepeat.Sources, ch.LongActivity.Sources = []string{"web"}, []string{"other"}
	ch.LoginFollowup.Sources, ch.LoginFollowup.Heavy, ch.LoginFollowup.Light = []string{"web"}, []string{"email_change"}, []LoginFollowupLight{{Name: "pay"}}
	ch.PaymentProbe.Sources, ch.PaymentProbe.Flows = []string{"web"}, []PaymentFlow{{Register: "card", Complete: "pay"}}
	ch.PaymentProbe.DirectRows = []PaymentDirectRow{{Name: "pay", Severity: "high"}}
	for _, x := range []struct {
		check, use string
		ip         bool
		want       string
	}{
		{"write_repeat", "bulk_cancel", false, ""}, {"write_repeat", "both", false, ""}, {"write_repeat", "write", false, "unknown_use"}, {"write_repeat", "email_change", false, "unknown_use"},
		{"write_repeat", "bulk_cancel", true, "target_mismatch"}, // 送り元の単位で数えていない
		{"long_activity", "notes", false, "unknown_use"},         // write_repeat に書いたソースでないので、口の内訳が無い
		{"login_followup", "email_change", false, ""}, {"login_followup", "pay", false, ""}, {"login_followup", "email_change", true, "target_mismatch"}, {"login_followup", "foreign", false, "unknown_use"},
		{"payment_probe", "card", false, ""}, {"payment_probe", "card", true, "target_mismatch"}, {"payment_probe", "pay", true, ""}, {"payment_probe", "pay", false, "target_mismatch"}, {"payment_probe", "notes", false, "unknown_use"},
		{"user_denied", "notes", false, "unknown_use"},
	} {
		if got := use(x.check, x.use, x.ip); got != x.want {
			t.Errorf("%s %s ip=%t: %q want %q", x.check, x.use, x.ip, got, x.want)
		}
	}
	ch.LongActivity.Sources = []string{"web"}
	if got := use("long_activity", "notes", false); got != "" {
		t.Errorf("内訳の在るソース: %q", got)
	}
	for _, x := range []struct {
		check, use, word string
		want             bool
	}{
		{"write_repeat", "bulk_cancel", "write", true}, {"write_repeat", "bulk_cancel", "bulk_cancel", true}, {"write_repeat", "bulk_cancel", "both", true}, {"write_repeat", "bulk_cancel", "orders", true},
		{"write_repeat", "bulk_cancel", "notes", false}, {"write_repeat", "bulk_cancel", "orders_read", false}, {"write_repeat", "bulk_cancel", "foreign", false}, {"write_repeat", "bulk_cancel", "email_change", false},
		{"write_repeat", "account", "email_change", true}, {"login_followup", "email_change", "account", true}, {"login_followup", "email_change", "email_change", true}, {"login_followup", "email_change", "new_source", false},
		{"payment_probe", "pay", "orders", true}, {"payment_probe", "card", "orders", false},
	} {
		if got := c.ExceptOverlaps(x.check, x.use, x.word); got != x.want {
			t.Errorf("重なり %s %s × %s: %t", x.check, x.use, x.word, got)
		}
	}
	for _, x := range []struct {
		use, ep   string
		hit, sole bool
	}{
		{"bulk_cancel", "POST /orders/:id/cancel", true, true}, {"both", "POST /notes", true, false}, {"orders", "POST /orders/:id/cancel", true, false}, {"bulk_cancel", "GET /orders/:id/cancel", false, false}, {"nothing", "POST /notes", false, false},
	} {
		if hit, sole := c.ExceptHit(x.use, x.ep); hit != x.hit || sole != x.sole {
			t.Errorf("当たり %s %s: %t %t", x.use, x.ep, hit, sole)
		}
	}
}
