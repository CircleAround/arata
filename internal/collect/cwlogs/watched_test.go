package cwlogs

import (
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
)

// 見張る入口 (after_reset と flow.update) の、複数のメソッドと拡張子 (ADR 0124)。値はすべて架空。実 AWS には接続しない (cwlogstest.Sim)。

func watchedChecks() config.Checks {
	c := activityChecks()
	c.UserInactiveAccess.AfterReset = config.AfterReset{
		EmailChange: []config.Endpoint{{Methods: []string{"PUT", "PATCH"}, Path: "/account", AnyExtension: true}},
		LinkChange:  []config.Endpoint{{Method: "DELETE", Path: "/items/:id", AnyExtension: true}, {Method: "POST", Path: "/links"}},
	}
	return c
}

func TestActivityQueryWatched(t *testing.T) {
	_, plain := rejectedActivity(t, signalSource(), watchedChecks())
	checkGolden(t, "activity_watched_query.golden", plain+"\n")
	_, short := rejectedActivity(t, signalSource(), watchedChecks(), "/unauthenticated")
	checkGolden(t, "activity_watched_rejected_query.golden", short+"\n")

	// methods の並び順では変わらず、1 つだけの methods は method と同じ
	c := watchedChecks()
	c.UserInactiveAccess.AfterReset.EmailChange[0].Methods = []string{"PATCH", "PUT"}
	c.UserInactiveAccess.AfterReset.LinkChange[1] = config.Endpoint{Methods: []string{"POST"}, Path: "/links"}
	if _, q := rejectedActivity(t, signalSource(), c); q != plain {
		t.Errorf("methods の並び順で A が変わった:\n%s", q)
	}
}

// PUT と PATCH の 2 行を 1 行にまとめて拡張子も見る A は、まとめる前より長くならない (rejected_paths を書かない設定)。
func TestActivityQueryWatchedLength(t *testing.T) {
	a, b := watchedChecks(), watchedChecks()
	a.UserInactiveAccess.AfterReset = config.AfterReset{EmailChange: []config.Endpoint{{Method: "PUT", Path: "/account"}, {Method: "PATCH", Path: "/account"}}}
	b.UserInactiveAccess.AfterReset = config.AfterReset{EmailChange: watchedChecks().UserInactiveAccess.AfterReset.EmailChange}
	_, two := rejectedActivity(t, signalSource(), a)
	_, one := rejectedActivity(t, signalSource(), b)
	if len(one) > len(two) {
		t.Errorf("まとめた A %d、2 行の A %d", len(one), len(two))
	}
}

func TestCollectActivityWatched(t *testing.T) {
	var ev []cwlogstest.Event
	n := 0
	add := func(at time.Time, method, uri string, status int, line string) {
		n++
		ev = append(ev, userReq(at, rid(n), method, uri, "198.51.100.7", status, line)...)
	}
	add(day21(2, 0, 0), "PUT", "/password/reset", 302, "auth result=success kind=user id=80 via=reset")
	for i, r := range [][2]string{
		// 当たる: email_change 5、link_change 4
		{"PUT", "/account"}, {"PATCH", "/account.json"}, {"PUT", "/account.json/"}, {"PATCH", "/account.abcdefghijklmnop?x=1.2"}, {"PUT", "/account/"},
		{"DELETE", "/items/12"}, {"DELETE", "/items/12.json"}, {"DELETE", "/items/0a1b2c3d-0000-4000-8000-00000000000a.xml/"}, {"POST", "/links"},
		// 当たらない
		{"POST", "/account.json"}, {"PUT", "/account."}, {"PUT", "/account.a.b"}, {"PUT", "/account.json//"}, {"PUT", "/accounts.json"}, {"PUT", "/account/.json"},
		{"DELETE", "/items/search"}, {"DELETE", "/items/search.json"}, {"DELETE", "/items/12.json/x"}, {"POST", "/links.json"},
	} {
		add(day21(2, 1+i, 0), r[0], r[1], 200, "actor kind=user id=80")
	}
	add(day21(2, 40, 0), "PATCH", "/account.json", 403, "actor kind=user id=80") // 通っていない
	plain := collectRejected(t, ev, watchedChecks())
	for k, want := range map[string]float64{"email_change": 5, "link_change": 4} {
		if got := plain["2026-10-21|"+MetricSignalAfter+"|user:80|"+k]; got != want {
			t.Errorf("%s = %v, want %v", k, got, want)
		}
	}
	// 短い形 (rejected_paths を書いたとき) でも同じ
	if short := collectRejected(t, ev, watchedChecks(), "/never/matches"); !reflect.DeepEqual(plain, short) {
		t.Errorf("短い形で日の値が変わった:\n%v\n%v", plain, short)
	}
}

// 更新は拡張子と 2 つのメソッドに当たり、同じパスの申し込みとリンクは全体一致のまま。
func TestResetFlowWatched(t *testing.T) {
	f := config.ResetFlow{Sources: []string{"web"},
		Request: []config.Endpoint{{Method: "POST", Path: "/password"}},
		Link:    []config.Endpoint{{Method: "GET", Path: "/password/edit"}},
		Update:  []config.Endpoint{{Methods: []string{"PUT", "PATCH"}, Path: "/password", AnyExtension: true}},
		Window:  "15m", MaxUpdateAttempts: 5}
	at := func(m int) time.Time { return time.Date(2026, 10, 21, 2, m, 0, 0, time.UTC) }
	reqs := [][2]string{{"POST", "/password"}, {"POST", "/password.json"}, {"GET", "/password/edit"}, {"GET", "/password/edit.json"},
		{"PUT", "/password"}, {"PATCH", "/password.json"}, {"PATCH", "/password.json/"}, {"DELETE", "/password.json"}}
	for _, src := range []config.Source{nginxSource(), railsSource()} {
		p, err := ProfileFor(src)
		if err != nil {
			t.Fatal(err)
		}
		q, err := ResetFlowQuery(p, f)
		if err != nil {
			t.Fatal(err)
		}
		checkGolden(t, "reset_flow_query_watched_"+string(src.Format)+".golden", q.Query+"\n")
		var ev []cwlogstest.Event
		for i, r := range reqs {
			if src.Format == config.FormatNginxAccess {
				ev = append(ev, nginxEv(at(1), "203.0.113.7", r[0], r[1], 302, "Browser/1", 1))
			} else {
				ev = append(ev, railsReq(at(1), "", rid(i+1), r[0], r[1], "203.0.113.7", 302)...)
			}
		}
		rows := (&cwlogstest.Sim{Events: ev}).Rows(q.Query, at(0), at(10), nil)
		if len(rows) != 1 || rows[0][resetFlowCol("request")] != "1" || rows[0][resetFlowCol("link")] != "1" || rows[0][resetFlowCol("update")] != "3" {
			t.Errorf("%s: %v", src.Format, rows)
		}
		g := f
		g.Update = []config.Endpoint{{Methods: []string{"PATCH", "PUT"}, Path: "/password", AnyExtension: true}}
		if q2, err := ResetFlowQuery(p, g); err != nil || q2.Query != q.Query {
			t.Errorf("%s: methods の並び順で C が変わった (%v)", src.Format, err)
		}
	}
}

// 印は当たり方で決まる: 書き方だけの違いでは変わらず、当たり方が変われば変わる。今の書き方の値は前の版と同じ (上げただけで部品を読み直し扱いにしない)。
func TestLinkReadMarkWatched(t *testing.T) {
	put, patch := config.Endpoint{Method: "PUT", Path: "/a"}, config.Endpoint{Method: "PATCH", Path: "/a"}
	both := func(ext bool, m ...string) []config.Endpoint {
		return []config.Endpoint{{Methods: m, Path: "/a", AnyExtension: ext}}
	}
	if got := linkReadMark([]config.Endpoint{{Method: "POST", Path: "/a"}, {Method: "DELETE", Path: "/b"}}); got != "30f40640" {
		t.Errorf("今の書き方の印が変わった: %q", got)
	}
	two := linkReadMark([]config.Endpoint{put, patch})
	if linkReadMark(both(false, "PUT", "PATCH")) != two || linkReadMark(both(false, "PATCH", "PUT")) != two {
		t.Error("同じ当たり方で印が違う")
	}
	ext := linkReadMark(both(true, "PUT", "PATCH"))
	if ext == two || ext != linkReadMark(both(true, "PATCH", "PUT")) || two == linkReadMark([]config.Endpoint{put}) {
		t.Error("当たり方が変わったのに印が同じか、並び順で変わった")
	}
}

// 規則 (ADR 0124): 拡張子を落とす印の正規表現 (2 つの形) と Go の照合は、どのパスにも同じ答えを返す。
// 拡張子を落とす入口は、落とさない入口が当たるパスには必ず当たり、増えるのは「元のパス + 拡張子 1 つ (+ 末尾の /)」だけ。
// 弾いたパスとの重なりの検査は、そのパスに当たる入口を見落とさない。
func FuzzWatchedEndpoint(f *testing.F) {
	for _, s := range [][3]string{
		{"", "/account", "/account.json"}, {"", "/account", "/account.json/"}, {"", "/account", "/account.json//"}, {"", "/account", "/account."},
		{"", "/items/:id", "/items/12.json"}, {"", "/items/:id", "/items/search.json"}, {"", "/a.b", "/a.b.c?x.y"}, {"", "/**/x", "/a/x.js#.b"},
		{"/prod", "/a", "/prod/a.json"}, {"", "/*a", "/.a.a"}, {"", "/a", "/a.\n"}, {"", "/a", "/a/.json"}, {"", "/:id/b*c", "/1/bc.é"},
	} {
		f.Add(s[0], s[1], s[2])
	}
	f.Fuzz(func(t *testing.T, prefix, glob, path string) {
		if prefix != "" && !strings.HasPrefix(prefix, "/") || !strings.HasPrefix(path, "/") || len(glob) > 64 || len(path) > 128 ||
			!utf8.ValidString(prefix) || !utf8.ValidString(path) {
			return
		}
		e := config.Endpoint{Method: "PUT", Path: glob, AnyExtension: true}
		if e.ValidateWatched() != nil {
			return
		}
		want := matchGlob(prefix, glob, path, true)
		for _, short := range []bool{false, true} {
			re := endpointFlag("f", prefix, e, short)
			if got := regexp.MustCompile(strings.ReplaceAll(re, "(?<", "(?P<")).MatchString(path); got != want {
				t.Fatalf("short %v: %q %q on %q = %v, Go は %v (%s)", short, prefix, glob, path, got, want, re)
			}
		}
		// filter の条件と束の印 (endpoint_abuse・endpoint_denied_spike の any_extension の口。ADR 0153) も、同じパスに当たる
		for name, re := range map[string]string{"filter": pathRegexExt(prefix, glob), "flag": flagRegexExt("f", prefix, glob, true), "any": flagRegexAnyExt("f", prefix, []string{glob, glob}, true)} {
			if got := regexp.MustCompile(strings.ReplaceAll(re, "(?<", "(?P<")).MatchString(path); got != want {
				t.Fatalf("%s: %q %q on %q = %v, Go は %v (%s)", name, prefix, glob, path, got, want, re)
			}
		}
		plain := MatchGlob(prefix, glob, path)
		if plain && !want {
			t.Fatalf("%q は拡張子を落とすと %q に当たらなくなった", glob, path)
		}
		if strings.ContainsAny(path, "?#") {
			return
		}
		if want && !plain {
			p := strings.TrimSuffix(path, "/")
			i := strings.LastIndexByte(p, '.')
			if i < 0 || i == len(p)-1 || strings.Contains(p[i:], "/") || !MatchGlob(prefix, glob, p[:i]) {
				t.Fatalf("%q が %q に当たった", glob, path)
			}
		}
		if prefix == "" && want && config.ValidateRejectedPaths([]string{path}) == nil && !e.Overlaps(path) {
			t.Fatalf("Overlaps(%q, %q) = false、入口は当たる", glob, path)
		}
	})
}
