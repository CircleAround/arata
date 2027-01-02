package cwlogs

import (
	"fmt"
	"maps"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// ロック中に外部の ID の連携で入り直した後の要求 (relogin。ADR 0123)。値はすべて架空。実 AWS には接続しない (cwlogstest.Sim)。

func reloginChecks(link bool) config.Checks {
	c := exemptChecks()
	c.UserInactiveAccess.Relogin = config.Relogin{States: []string{"locked"}, Via: []string{"oauth"}, Window: "1h"}
	if link {
		c.UserInactiveAccess.AfterReset.LinkChange = reloginLinks
	}
	return c
}

func reloginCollector(t testing.TB, c config.Checks) *Collector {
	t.Helper()
	col, err := New(signalSource(), c, &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	return col
}

// クエリ A は、relogin を書いたときだけ、通った要求の最初の時刻の列 (a_tp) が 1 つ増える。ほかは 1 文字も変わらない (ADR 0160)。
func TestActivityQueryReloginColumn(t *testing.T) {
	with := reloginChecks(true)
	without := with
	without.UserInactiveAccess.Relogin = config.Relogin{}
	a, err := reloginCollector(t, with).activityQuery()
	if err != nil {
		t.Fatal(err)
	}
	b, err := reloginCollector(t, without).activityQuery()
	if err != nil {
		t.Fatal(err)
	}
	const column = ", min(rl_first+0*coalesce(a_ok,a_pr)) as a_tp"
	if strings.Count(a.Query, column) != 1 || strings.Replace(a.Query, column, "", 1) != b.Query {
		t.Fatalf("列 1 つのほかが変わった:\n%s\n%s", a.Query, b.Query)
	}
}

// reloginQueryLen は、下のテストの設定の A の、a_tp を足す前 (v0.86.1) の長さ。
const reloginQueryLen = 6724

// 取り合いの見方 (長さの上限に近い設定) では、列を足しても、文は足す前 (v0.86.1) より長くならない。
func TestActivityQueryReloginLength(t *testing.T) {
	c := contentionChecks()
	c.UserInactiveAccess.Relogin = reloginChecks(true).UserInactiveAccess.Relogin
	c.UserInactiveAccess.AfterReset = config.AfterReset{
		AccountUpdate:  []config.Endpoint{{Method: "PATCH", Path: "/a"}, {Method: "PATCH", Path: "/b"}},
		PasswordChange: []config.Endpoint{{Method: "PUT", Path: "/c"}},
		LinkChange:     reloginLinks,
		Outbound:       []config.Endpoint{{Method: "POST", Path: "/d"}, {Method: "POST", Path: "/e"}},
		PayoutChange:   []config.Endpoint{{Method: "POST", Path: "/f"}},
		AccountClose:   []config.Endpoint{{Method: "POST", Path: "/g"}, {Method: "POST", Path: "/h"}},
	}
	q := contentionQuery(t, c, "/unauthenticated")
	if n := len(q); n > reloginQueryLen {
		t.Errorf("A の長さ %d (足す前は %d)", n, reloginQueryLen)
	}
}

// ログから日の値までの通し (要求 → A → 部品 → 日の値)。
func TestCollectActivityRelogin(t *testing.T) {
	var ev []cwlogstest.Event
	n := 0
	add := func(at time.Time, method, uri, ip string, status int, line ...string) {
		n++
		ev = append(ev, userReq(at, rid(n), method, uri, ip, status, line...)...)
	}
	const ip = "198.51.100.7"
	login := func(h, m int, ip, id, via string) {
		add(day21(h, m, 0), "GET", "/auth/callback", ip, 302, "auth result=success kind=user id="+id+" via="+via)
	}
	use := func(h, m int, ip, id string) {
		add(day21(h, m, 0), "GET", "/items", ip, 200, "actor kind=user id="+id+" state=locked")
	}
	login(2, 0, ip, "70", "oauth") // 70: 入り直しの後だけ。除外の入口は 2 度引かない
	use(2, 5, ip, "70")
	use(2, 59, ip, "70")
	add(day21(2, 10, 0), "GET", "/api/app/version", ip, 200, "actor kind=user id=70 state=locked")
	login(2, 0, ip, "71", "remember") // 71: 手段が違う
	use(2, 5, ip, "71")
	login(2, 0, ip, "72", "oauth") // 72: /24 は同じだが IP が違う
	use(2, 5, "198.51.100.8", "72")
	login(2, 0, ip, "73", "oauth") // 73: 次の時の行の最後が窓を過ぎる
	use(3, 0, ip, "73")
	use(3, 1, ip, "73")
	login(2, 10, ip, "74", "oauth") // 74: 行の最初がログインの前
	use(2, 5, ip, "74")
	use(2, 15, ip, "74")
	login(2, 0, ip, "75", "oauth") // 75: 書いていない状態
	add(day21(2, 5, 0), "GET", "/items", ip, 200, "actor kind=user id=75 state=withdrawn")
	login(2, 0, ip, "76", "oauth") // 76: 別の送り元で、前に連携が変わった
	add(day21(1, 0, 0), "POST", "/account/links", "203.0.113.9", 200, "actor kind=user id=76")
	use(2, 5, ip, "76")
	login(2, 0, ip, "77", "oauth") // 77: 失敗した連携の変更は数えない
	add(day21(1, 0, 0), "POST", "/account/links", "203.0.113.9", 422, "actor kind=user id=77")
	use(2, 5, ip, "77")
	add(day21(2, 0, 0), "POST", "/auth", ip, 401, "auth result=failure kind=user id=78 via=oauth") // 78: 失敗の auth
	use(2, 5, ip, "78")
	login(2, 0, ip, "99", "oauth") // 79: ほかの利用者の auth
	use(2, 5, ip, "79")

	// 80: アプリが古い token で拒まれ (401)、外部の ID で入り直してから使う (ADR 0160)
	add(day21(2, 9, 5), "GET", "/api/me", ip, 401, "actor kind=user id=80 state=locked")
	login(2, 10, ip, "80", "oauth")
	use(2, 11, ip, "80")
	use(2, 50, ip, "80")
	// 81: 画面が古い cookie で拒まれ (GET の 302)、ログインの戻りの要求にも state が付く
	add(day21(2, 8, 0), "GET", "/mypage", ip, 302, "actor kind=user id=81 state=locked")
	add(day21(2, 10, 0), "GET", "/auth/callback", ip, 302, "auth result=success kind=user id=81 via=oauth", "actor kind=user id=81 state=locked")
	use(2, 11, ip, "81")
	// 82: 拒まれた要求の後、ログインの前に 1 件でも通っていれば下げない
	add(day21(2, 7, 0), "GET", "/api/me", ip, 401, "actor kind=user id=82 state=locked")
	use(2, 8, ip, "82")
	login(2, 10, ip, "82", "oauth")
	use(2, 11, ip, "82")
	// 83: 拒まれた後、別の IP の入り直し
	add(day21(2, 7, 0), "GET", "/api/me", ip, 401, "actor kind=user id=83 state=locked")
	login(2, 10, "198.51.100.8", "83", "oauth")
	use(2, 11, ip, "83")
	// 84: 拒まれた後、入り直さずに通る
	add(day21(2, 7, 0), "GET", "/api/me", ip, 401, "actor kind=user id=84 state=locked")
	use(2, 11, ip, "84")
	// 番号の無い書き込み (口の軸で行が割れる形でも同じ答え)
	add(day21(2, 7, 0), "POST", "/login", "192.0.2.77", 401)
	add(day21(2, 12, 0), "POST", "/items", ip, 200, "actor kind=user id=80 state=locked")

	run := func(c config.Checks) map[string]float64 {
		f := &cwlogstest.Fake{}
		f.On("as "+activityHits, (&cwlogstest.Sim{Events: ev}).Response(nil))
		col, err := New(signalSource(), c, f)
		if err != nil {
			t.Fatal(err)
		}
		col.Now = func() time.Time { return activityNow }
		col.Parts = &memParts{}
		if len(c.WriteRepeat.Sources) > 0 {
			col.Write = ipPlan()
		}
		// 前の日は読んである (行なし)
		for h := day21(0, 0, 0).AddDate(0, 0, -2); h.Before(day21(0, 0, 0)); h = h.Add(time.Hour) {
			if err := col.Parts.PutPart(t.Context(), "web", ActivityPartsQuery, h, time.Hour, nil, 0); err != nil {
				t.Fatal(err)
			}
		}
		col.LastSeenRetentionDays = 400
		col.LastSeen = &memLastSeen{since: "2026-01-01", prev: map[string]string{}, last: map[string]string{}}
		col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true})
		sink := &sinkRecorder{}
		if err := col.Collect(t.Context(), collect.Window{From: activityNow.Add(-time.Hour), To: activityNow}, sink); err != nil {
			t.Fatal(err)
		}
		return sink.metrics()
	}
	split := func(m map[string]float64) (relogin map[string]float64, rest map[string]float64) {
		relogin, rest = map[string]float64{}, maps.Clone(m)
		for k, v := range m {
			if key, ok := strings.CutPrefix(k, "2026-10-21|"+MetricInactivePassedRelogin+"|"); ok {
				relogin[key] = v
				delete(rest, k)
			}
		}
		return relogin, rest
	}
	got, rest := split(run(reloginChecks(true)))
	if want := map[string]float64{"user:70|locked": 2, "user:77|locked": 1, "user:80|locked": 3, "user:81|locked": 1}; !maps.Equal(got, want) {
		t.Errorf("入り直しの後 %v, want %v", got, want)
	}
	if rest["2026-10-21|"+MetricInactivePassed+"|user:70|locked"] != 3 || rest["2026-10-21|"+MetricInactivePassedExempt+"|user:70|locked"] != 1 {
		t.Errorf("通った数と除外の数は今のまま: %v", rest)
	}
	// 取り合いの見方と、口ごとに行の割れる形 (write_repeat・番号の無い書き込み) でも同じ
	wide := reloginChecks(true)
	wide.UserInactiveAccess.Contention = contentionConfig()
	wide.WriteRepeat = writeRepeatCfg()
	if w, _ := split(run(wide)); !maps.Equal(w, got) {
		t.Errorf("取り合いと書き込みの口を足すと変わった: %v, want %v", w, got)
	}
	// 書かなければ出さず、ほかの日の値 (R・N・D など) は書いても変わらない
	c := reloginChecks(true)
	c.UserInactiveAccess.Relogin = config.Relogin{}
	if plain, plainRest := split(run(c)); len(plain) != 0 || !maps.Equal(plainRest, rest) {
		t.Errorf("relogin でほかの日の値が変わった:\n%v\n%v", plainRest, rest)
	}
}

// reloginLinks は reloginChecks(true) の連携の変更の入口。
var reloginLinks = []config.Endpoint{{Method: "POST", Path: "/account/links"}}

// reloginRow は A の行 1 つ。本物と同じく、0 件の数の列は無い (Insights は "0" を返さない)。連携の変更の入口の印は、部品を置く前に書き添えた形。
func reloginRow(first, last time.Time, ip string, kv ...string) map[string]string {
	r := cwlogstest.Rows(kv...)
	r["t"] = first.Truncate(time.Hour).Format("2006-01-02 15:04:05.000")
	r["a_t"], r["a_t2"] = strconv.FormatInt(first.UnixMilli(), 10), strconv.FormatInt(last.UnixMilli(), 10)
	r["ip"] = ip
	if _, ok := r[activityHits]; !ok {
		r[activityHits] = "1"
	}
	r[activityLinkRead] = linkReadMark(reloginLinks)
	return r
}

func authRow(at time.Time, ip string) map[string]string {
	return reloginRow(at, at, ip, "a_akind", "user", "a_aid", "70", "a_avia", "oauth")
}

func lockedRow(first, last time.Time, ip string) map[string]string {
	return reloginRow(first, last, ip, "user_kind", "user", "user_id", "70", "user_state", "locked", "a_n", "2", "a_n_ok", "2")
}

func linkRow(at time.Time) map[string]string {
	return reloginRow(at, at, "203.0.113.9", "user_kind", "user", "user_id", "70", "a_n_ok", "1", "a_n_link_change", "1")
}

// emitRelogin は部品を並べて 10-21 の日の値を作り、user:70 の入り直しの後の数を返す。rows は時ごとの部品に分ける。skip の時の部品は置かない。
func emitRelogin(t testing.TB, c config.Checks, rows []map[string]string, skip ...time.Time) float64 {
	t.Helper()
	col := reloginCollector(t, c)
	col.Parts = &memParts{}
	by := map[time.Time][]map[string]string{}
	for _, r := range rows {
		h, ok := parseTime(r["t"])
		if !ok {
			t.Fatal(r)
		}
		by[h.Truncate(time.Hour)] = append(by[h.Truncate(time.Hour)], r)
	}
	day := day21(0, 0, 0)
	missing := map[time.Time]bool{}
	for _, h := range skip {
		missing[h] = true
	}
	for h := day.AddDate(0, 0, -1); h.Before(day.AddDate(0, 0, 1)); h = h.Add(time.Hour) {
		if !missing[h] {
			if err := col.Parts.PutPart(t.Context(), "web", ActivityPartsQuery, h, time.Hour, by[h], 0); err != nil {
				t.Fatal(err)
			}
		}
	}
	col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true})
	sink := &sinkRecorder{}
	if err := col.emitActivity(t.Context(), day, day.AddDate(0, 0, 1), sink); err != nil {
		t.Fatal(err)
	}
	return sink.metrics()["2026-10-21|"+MetricInactivePassedRelogin+"|user:70|locked"]
}

func TestReloginRows(t *testing.T) {
	const ip = "198.51.100.7"
	at := day21
	prev := func(h, m int) time.Time { return day21(h, m, 0).AddDate(0, 0, -1) }
	base := []map[string]string{authRow(at(10, 0, 0), ip), lockedRow(at(10, 5, 0), at(10, 30, 0), ip)}
	with := func(rows ...map[string]string) []map[string]string {
		return append(append([]map[string]string{}, base...), rows...)
	}
	edit := func(r map[string]string, kv ...string) map[string]string {
		r = maps.Clone(r)
		for i := 0; i < len(kv); i += 2 {
			if r[kv[i]] = kv[i+1]; kv[i+1] == "" {
				delete(r, kv[i])
			}
		}
		return r
	}
	ms := func(t time.Time) string { return strconv.FormatInt(t.UnixMilli(), 10) }
	// early は、最初の要求 (拒まれた) が 10:05、ログイン (late) が 10:10、通った要求の最初が passed の行
	late := authRow(at(10, 10, 0), ip)
	early := func(passed time.Time) map[string]string {
		return edit(lockedRow(at(10, 5, 0), at(10, 30, 0), ip), activityFirstPassed, ms(passed), "a_n", "3")
	}
	var manyLinks, manyAuths []map[string]string
	for i := 0; i < maxSignalSpans; i++ {
		// 窓の外の古い行で上限まで埋める
		manyLinks = append(manyLinks, linkRow(prev(9, 0)))
		manyAuths = append(manyAuths, authRow(prev(23, i%60), "203.0.113.9"))
	}
	for _, c := range []struct {
		name       string
		rows       []map[string]string
		skip       []time.Time
		link, none float64 // link_change を書いたとき、書かないとき
	}{
		{"入り直しの後", base, nil, 2, 2},
		{"ログインと同じ分", []map[string]string{authRow(at(10, 5, 59), ip), lockedRow(at(10, 5, 1), at(10, 5, 2), ip)}, nil, 2, 2},
		{"窓のちょうど終わり", []map[string]string{authRow(at(10, 0, 0), ip), lockedRow(at(11, 0, 0), at(11, 0, 59), ip)}, nil, 2, 2},
		{"窓の 1 分後", []map[string]string{authRow(at(10, 0, 0), ip), lockedRow(at(11, 0, 0), at(11, 1, 0), ip)}, nil, 0, 0},
		{"日をまたぐログイン", []map[string]string{authRow(prev(23, 50), ip), lockedRow(at(0, 10, 0), at(0, 40, 0), ip)}, nil, 2, 2},
		{"1 行に 2 回のログイン (後のほうで窓に入る)", []map[string]string{reloginRow(at(10, 0, 0), at(10, 40, 0), ip, "a_akind", "user", "a_aid", "70", "a_avia", "oauth", "a_n", "2"),
			lockedRow(at(11, 5, 0), at(11, 30, 0), ip)}, nil, 2, 2},
		{"IPv4 の書き方の違い", []map[string]string{authRow(at(10, 0, 0), "::ffff:"+ip), base[1]}, nil, 2, 2},
		{"読めない IP どうし", []map[string]string{authRow(at(10, 0, 0), "-"), lockedRow(at(10, 5, 0), at(10, 30, 0), "-")}, nil, 0, 0},
		{"空の IP どうし", []map[string]string{authRow(at(10, 0, 0), ""), lockedRow(at(10, 5, 0), at(10, 30, 0), "")}, nil, 0, 0},
		{"最後の時刻が読めない要求", []map[string]string{base[0], edit(base[1], "a_t2", "")}, nil, 0, 0},
		{"最初の時刻が読めない要求", []map[string]string{base[0], edit(base[1], "a_t", "x")}, nil, 0, 0},
		{"時刻の読めない auth", []map[string]string{edit(base[0], "a_t", ""), base[1]}, nil, 0, 0},

		// 通った要求の最初の時刻 (a_tp。ADR 0160)。拒まれた要求だけがログインの前なら下げ、読めない・範囲の外なら行の最初 (a_t) に戻る
		{"拒まれた要求だけがログインの前", []map[string]string{late, early(at(10, 11, 0))}, nil, 2, 2},
		{"通った要求もログインの前", []map[string]string{late, early(at(10, 9, 0))}, nil, 0, 0},
		{"ログインの前の要求があり、a_tp の無い旧い部品", []map[string]string{late, edit(early(at(10, 11, 0)), activityFirstPassed, "")}, nil, 0, 0},
		{"a_tp が読めない", []map[string]string{late, edit(early(at(10, 11, 0)), activityFirstPassed, "x")}, nil, 0, 0},
		{"a_tp が行の最初より前", []map[string]string{late, early(at(10, 4, 0))}, nil, 0, 0},
		{"a_tp が行の最後より後", []map[string]string{late, early(at(10, 31, 0))}, nil, 0, 0},
		{"拒まれた要求が窓の外", []map[string]string{authRow(at(9, 55, 0), ip), edit(lockedRow(at(10, 5, 0), at(10, 56, 0), ip), activityFirstPassed, ms(at(10, 6, 0)))}, nil, 0, 0},
		{"連携の変更は、拒まれた要求の前の 24h から見る", []map[string]string{late, early(at(10, 11, 0)), linkRow(prev(10, 8))}, nil, 0, 2},

		{"前の 24h の連携の変更", with(linkRow(prev(10, 30))), nil, 0, 2},
		{"24h より前の連携の変更", with(linkRow(prev(10, 4))), nil, 2, 2},
		{"最後の要求の後の連携の変更", with(linkRow(at(10, 31, 0))), nil, 2, 2},
		{"要求の間の連携の変更", with(linkRow(at(10, 20, 0))), nil, 0, 2},
		{"ロック中の要求の連携の変更", []map[string]string{base[0], edit(base[1], "a_n_link_change", "1")}, nil, 0, 2},
		{"ほかの利用者の連携の変更", with(edit(linkRow(at(9, 0, 0)), "user_id", "71")), nil, 2, 2},
		{"時刻の読めない連携の変更は、その時の全体", with(edit(linkRow(prev(10, 1)), "a_t2", "")), nil, 0, 2},
		{"数でない連携の変更", with(edit(linkRow(at(3, 0, 0)), "a_n_link_change", "x")), nil, 0, 2},
		{"連携の変更の無い行 (列なし)", with(edit(linkRow(at(3, 0, 0)), "a_n_link_change", "")), nil, 2, 2},
		{"link_change を書く前に読んだ部品 (印なし)", with(edit(linkRow(at(3, 0, 0)), "user_id", "71", "a_n_link_change", "", activityLinkRead, "")), nil, 0, 2},
		{"別の入口で読んだ部品 (印が違う)", with(edit(linkRow(at(3, 0, 0)), "user_id", "71", "a_n_link_change", "", activityLinkRead, linkReadMark(reloginLinks[:0]))), nil, 0, 2},
		{"24h より前の印の無い部品", with(edit(linkRow(prev(9, 0)), "a_n_link_change", "", activityLinkRead, "")), nil, 2, 2},
		{"連携の変更が覚える上限を超えた", with(append(manyLinks, linkRow(at(9, 0, 0)))...), nil, 0, 2},

		// 読んでいない部品・上限に当たった部品は、link_change を書いたときだけ下げない理由になる
		{"前の 24h に欠けた部品", base, []time.Time{prev(12, 0)}, 0, 2},
		{"24h の端にかかる欠けた部品", base, []time.Time{prev(10, 0)}, 0, 2},
		{"24h より前の欠けた部品", base, []time.Time{prev(9, 0)}, 2, 2},
		{"要求より後の欠けた部品", base, []time.Time{at(11, 0, 0)}, 2, 2},
		{"前の 24h に上限に当たった部品", with(edit(linkRow(prev(12, 0)), "user_id", "71", activityTrunc, "1")), nil, 0, 2},
		{"24h より前の上限に当たった部品", with(edit(linkRow(prev(9, 0)), "user_id", "71", activityTrunc, "1")), nil, 2, 2},

		// auth が見えなければ、どちらの設定でも下げない
		{"auth の部品が欠けた", []map[string]string{lockedRow(at(11, 0, 0), at(11, 0, 0), ip)}, []time.Time{at(10, 0, 0)}, 0, 0},
		{"auth が覚える上限で落ちた", []map[string]string{authRow(at(0, 0, 0), ip), lockedRow(at(0, 5, 0), at(0, 5, 0), ip)}, nil, 2, 2},
	} {
		if c.name == "auth が覚える上限で落ちた" {
			c.rows, c.link, c.none = append(append([]map[string]string{}, manyAuths...), c.rows...), 0, 0
		}
		for _, link := range []bool{true, false} {
			want := c.none
			if link {
				want = c.link
			}
			if got := emitRelogin(t, reloginChecks(link), c.rows, c.skip...); got != want {
				t.Errorf("%s (link_change %v): %v, want %v", c.name, link, got, want)
			}
		}
	}
}

// 15 分の部品が 1 つ欠けても、その時を読んだことにしない。
func TestReloginQuarterGap(t *testing.T) {
	from, to := day21(0, 0, 0), day21(3, 0, 0)
	for _, missing := range []bool{false, true} {
		p := &memParts{}
		for q := from; q.Before(to); q = q.Add(15 * time.Minute) {
			if missing && q.Equal(day21(1, 15, 0)) {
				continue
			}
			if err := p.PutPart(t.Context(), "web", ActivityPartsQuery, q, 15*time.Minute, nil, 0); err != nil {
				t.Fatal(err)
			}
		}
		spans, err := p.PartSpans(t.Context(), "web", ActivityPartsQuery, from, to)
		if err != nil {
			t.Fatal(err)
		}
		in := newReloginInput(config.Relogin{States: []string{"locked"}, Via: []string{"oauth"}, Window: "1h"}, reloginLinks, spans, from)
		if got := in.known(from, day21(2, 50, 0)); got == missing {
			t.Errorf("欠け %v: known = %v", missing, got)
		}
		if !in.known(day21(1, 30, 0), day21(2, 50, 0)) || in.known(from.Add(-time.Minute), from) {
			t.Error("欠けの外は読んだ、読んだ範囲の前は読んでいない")
		}
	}
}

// 連携の変更の入口の印は、最後に見た日のストアが無くても全部の行に書き添える。入口の並びの順では変わらず、入口を変えれば変わる。
func TestLinkReadMark(t *testing.T) {
	for _, link := range []bool{true, false} {
		col := reloginCollector(t, reloginChecks(link)) // LastSeen なし
		rows := []map[string]string{{"user_id": "70"}, {"ip": "198.51.100.7"}}
		if err := col.annotateActivity(t.Context(), day21(1, 0, 0), rows, false); err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			if got, ok := r[activityLinkRead]; ok != link || link && got != linkReadMark(reloginLinks) {
				t.Errorf("link_change %v: %v", link, r)
			}
		}
	}
	a, b := config.Endpoint{Method: "POST", Path: "/a"}, config.Endpoint{Method: "DELETE", Path: "/b"}
	m := linkReadMark([]config.Endpoint{a, b})
	if m != linkReadMark([]config.Endpoint{b, a}) || m == linkReadMark([]config.Endpoint{a}) || m == linkReadMark([]config.Endpoint{a, {Method: "POST", Path: "/b"}}) {
		t.Errorf("印 %q", m)
	}
}

// 残す数の上限では、下げられない通った要求のある利用者を先に残す。
func TestReloginStoreOrder(t *testing.T) {
	col := reloginCollector(t, reloginChecks(false))
	col.Parts = &memParts{}
	var rows []map[string]string
	for i := 0; i < inactiveStoreTop; i++ {
		id := fmt.Sprint(1000 + i)
		a, l := authRow(day21(1, 0, 0), "198.51.100.7"), lockedRow(day21(1, 1, 0), day21(1, 2, 0), "198.51.100.7")
		a["a_aid"], l["user_id"], l["a_n"], l["a_n_ok"] = id, id, "9", "9"
		rows = append(rows, a, l)
	}
	rows = append(rows, lockedRow(day21(1, 1, 0), day21(1, 2, 0), "198.51.100.7"))
	if err := col.Parts.PutPart(t.Context(), "web", ActivityPartsQuery, day21(1, 0, 0), time.Hour, rows, 0); err != nil {
		t.Fatal(err)
	}
	col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true})
	sink := &sinkRecorder{}
	if err := col.emitActivity(t.Context(), day21(0, 0, 0), day21(2, 0, 0), sink); err != nil {
		t.Fatal(err)
	}
	if m := sink.metrics(); m["2026-10-21|"+MetricInactivePassed+"|user:70|locked"] != 2 || m["2026-10-21|"+MetricInactiveDropped+"|"] != 1 {
		t.Fatalf("critical の利用者が押し出された")
	}
}

// 規則 (ADR 0123): 下げるのは、書いた状態の行で、同じ利用者・同じ IP の oauth の成功が、行の最初の分以前・最後の分から窓の中にあり、
// 前の 24h に連携の変更が無いときだけ。数は、通った数から除外の数を引いた残りを超えない。
func FuzzRelogin(f *testing.F) {
	f.Add(int16(0), int16(5), int16(30), int16(-3000), "198.51.100.7", "198.51.100.7", "oauth", "locked", "3", "1", "0", true, int16(6), true)
	f.Add(int16(10), int16(5), int16(30), int16(-3000), "198.51.100.7", "198.51.100.7", "oauth", "locked", "3", "1", "0", true, int16(11), true)
	f.Add(int16(10), int16(5), int16(30), int16(-3000), "198.51.100.7", "198.51.100.7", "oauth", "locked", "3", "1", "0", true, int16(9), true)
	f.Add(int16(0), int16(5), int16(30), int16(-60), "198.51.100.7", "198.51.100.7", "oauth", "locked", "3", "1", "1", true, int16(0), false)
	f.Add(int16(0), int16(5), int16(5), int16(0), "198.51.100.7", "198.51.100.8", "remember", "withdrawn", "1e308", "NaN", "", false, int16(700), true)
	f.Add(int16(-20), int16(59), int16(59), int16(0), "::ffff:192.0.2.1", "192.0.2.1", "oauth", "locked", "2", "-1", "x", true, int16(-700), true)
	f.Fuzz(func(t *testing.T, authAt, first, last, linkAt int16, authIP, useIP, via, state, ok, exempt, links string, link bool, passedAt int16, withPassed bool) {
		base := day21(12, 0, 0)
		clamp := func(m int16, lo, hi int) time.Time {
			return base.Add(time.Duration(max(lo, min(hi, int(m)))) * time.Minute)
		}
		// 部品を置く範囲 (前の日の 0 時から) に収める。行の最後は最初と同じ時の中
		at, t0, tl := clamp(authAt, -700, 700), clamp(first, -700, 700), clamp(linkAt, -2100, 700)
		t1 := t0.Add(time.Duration(int(last)&0x3f) * time.Minute)
		if !t1.Truncate(time.Hour).Equal(t0.Truncate(time.Hour)) {
			t1 = t0
		}
		a, u, l := authRow(at, authIP), lockedRow(t0, t1, useIP), linkRow(tl)
		a["a_avia"], u["user_state"], u["a_n"], u["a_n_ok"], u[activityExempt], l["a_n_link_change"] = via, state, "5", ok, exempt, links
		// 通った要求の最初の時刻。行の最初と最後の間にあるときだけ使い、ほかは行の最初 (a_t) で決める (ADR 0160)
		from := t0
		if withPassed {
			p := clamp(passedAt, -700, 700)
			u[activityFirstPassed] = strconv.FormatInt(p.UnixMilli(), 10)
			if !p.Before(t0) && !p.After(t1) {
				from = p
			}
		}
		got := emitRelogin(t, reloginChecks(link), []map[string]string{a, u, l})
		if got == 0 {
			return
		}
		r, _ := readActivityRow(u)
		if got < 0 || got > r.passed-r.exempt {
			t.Fatalf("%v は残り %v - %v を超える", got, r.passed, r.exempt)
		}
		x, err1 := netip.ParseAddr(strings.TrimSpace(authIP))
		y, err2 := netip.ParseAddr(strings.TrimSpace(useIP))
		if err1 != nil || err2 != nil || x.Unmap() != y.Unmap() || via != "oauth" || !(state == "locked") {
			t.Fatalf("送り元 %q %q・手段 %q・状態 %q で下げた", authIP, useIP, via, state)
		}
		if from.Before(at) || t1.After(at.Add(time.Hour)) {
			t.Fatalf("auth %v、通った要求 %v〜%v で下げた", at, from, t1)
		}
		// 値の無い列は 0 件。数でない値・負の値は、変更があったとみなす
		n, err := strconv.ParseFloat(strings.TrimSpace(links), 64)
		if link && !tl.After(t1) && !tl.Before(t0.Add(-24*time.Hour)) && links != "" && (err != nil || !(n >= 0 && n < 1)) {
			t.Fatalf("連携の変更 %q (%v) の後の %v で下げた", links, tl, t0)
		}
	})
}
