package cwlogs

import (
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// write_repeat (同じ書き込みの口のくり返し。ADR 0151) の材料。値はすべて架空。実 AWS には接続しない (cwlogstest.Sim)。

func writeRepeatCfg() config.WriteRepeat {
	return config.WriteRepeat{Sources: []string{"web"}, SubjectMin: 20, StoreMin: 10, BaselineDays: 14, MinBaselineDays: 7, MinCount: 100, HighCount: 300, Factor: 3, MinSubjects: 3}
}

func writeChecks() config.Checks {
	c := contentionChecks()
	c.WriteRepeat = writeRepeatCfg()
	return c
}

// 書かない設定・ほかのソースにだけ書いた設定の A は、1 文字も変わらない (印の行も足さない)。今の golden も、そのまま通る。
func TestActivityQueryWithoutWriteRepeat(t *testing.T) {
	for name, base := range map[string]func() config.Checks{"activity": activityChecks, "after_reset": afterChecks, "contention": contentionChecks} {
		for _, rejected := range [][]string{nil, {"/unauthenticated"}} {
			want, err := contentionCollector(t, base(), rejected...).activityQuery()
			if err != nil {
				t.Fatal(err)
			}
			c := base()
			c.WriteRepeat = writeRepeatCfg()
			c.WriteRepeat.Sources = []string{"other"}
			got, err := contentionCollector(t, c, rejected...).activityQuery()
			if err != nil {
				t.Fatal(err)
			}
			if got.Query != want.Query || !maps.Equal(got.Stamp, want.Stamp) {
				t.Errorf("%s: write_repeat を書かないソースの A が変わった", name)
			}
			for _, col := range []string{activityWriteKey, activityWriteRaw, activityWritePath, activityWrite4xx, activityWrite5xx, "replace(", "count_distinct"} {
				if strings.Contains(want.Query, col) {
					t.Errorf("%s: 書かない A に %s がある", name, col)
				}
			}
		}
	}
	// user_state を読まないソース (signup の行だけ) は、書いても変わらない
	src := userSource(` -- : \[[A-Za-z0-9_@-]{1,255}\] actor kind=(?P<user_kind>[a-z_]{1,32}) id=(?P<user_id>[A-Za-z0-9_-]{1,64})$`, "")
	src.Request.Signup = &config.RequestSignup{Regex: signupRegex}
	on, off := activityChecks(), activityChecks()
	on.WriteRepeat = writeRepeatCfg()
	a, err := New(src, on, &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	b, err := New(src, off, &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	qa, _ := a.activityQuery()
	qb, _ := b.activityQuery()
	if qa.Query != qb.Query || qa.Stamp != nil || a.writeCovered() {
		t.Fatal("user_state を読まないソースの A が変わった")
	}
}

// writeRepeatExtra は、口の軸と列で増える文字の数の上限 (ADR 0151。長い設定の残りの字数から決めた。これを超える形にしない)。
const writeRepeatExtra = 401

func TestActivityQueryWriteRepeat(t *testing.T) {
	q := contentionQuery(t, writeChecks())
	checkGolden(t, "activity_write_repeat_query.golden", q+"\n")
	(&cwlogstest.Sim{}).Rows(q, now, now, nil)
	for _, want := range []string{
		`| fields concat(method, " ", path) as a_mp`,
		`| parse a_mp /^(?<a_wr>(?:POST|PUT|PATCH|DELETE) [^?#]*)/`,
		`| fields replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(a_wr,"0",""),"1",""),"2",""),"3",""),"4",""),"5",""),"6",""),"7",""),"8",""),"9","") as a_wk`,
		`| parse status /^(?:(?<a_4>4)|(?<a_5>5))/`,
		", count_distinct(a_wr) as a_nd, count(a_4) as a_n4, count(a_5) as a_n5 by t, ip, ",
		", a_wk\n| fields coalesce(a_mark, 0) * 1000000 + coalesce(a_n_f, 0) as a_rk\n| sort a_rk desc\n| limit 10000",
	} {
		if !strings.Contains(q, want) {
			t.Errorf("A に %q が無い:\n%s", want, q)
		}
	}
	// 増える字数は、どの形でも同じで、上限まで。並べ替えの行は変えない (印のある行を先に残す順のまま)
	for name, base := range map[string]func() config.Checks{"activity": activityChecks, "after_reset": afterChecks, "contention": contentionChecks} {
		for _, rejected := range [][]string{nil, {"/unauthenticated"}} {
			c := base()
			off := contentionQuery(t, c, rejected...)
			c.WriteRepeat = writeRepeatCfg()
			col := contentionCollector(t, c, rejected...)
			on, err := col.activityQuery()
			if err != nil {
				t.Fatal(err)
			}
			(&cwlogstest.Sim{}).Rows(on.Query, now, now, nil)
			// 短い形 (contention) で rejected_paths を書かない設定だけは、使っていなかった 1 段目の path の集計 (27 文字) が戻る
			want := writeRepeatExtra
			if name == "contention" && len(rejected) == 0 {
				want += len(", earliest(rl_path) as path")
			}
			if d := len(on.Query) - len(off); d != want {
				t.Errorf("%s: 増えた字数 %d, want %d", name, d, want)
			}
			if on.Stamp[activityWriteRead] != "1" {
				t.Errorf("%s: 口を読んだ印が無い: %v", name, on.Stamp)
			}
			tail := func(q string) string {
				return q[strings.LastIndex(q, "\n| stats "):][strings.Index(q[strings.LastIndex(q, "\n| stats "):], " by t, ip"):]
			}
			if got, want := tail(on.Query), strings.Replace(tail(off), "\n", ", a_wk\n", 1); got != want {
				t.Errorf("%s: 集計の軸と並べ替えが違う:\n%s\n%s", name, got, want)
			}
		}
	}
}

// 生のパスを持ち帰って Go で畳む形 (writeKeyByQuery = false) に替えても、同じ日の値になる (替えるのは 1 か所)。
func TestWriteRepeatRawPathForm(t *testing.T) {
	ev := writeEvents()
	run := func() (string, map[string]float64) {
		q := contentionQuery(t, writeChecks())
		(&cwlogstest.Sim{}).Rows(q, now, now, nil)
		return q, writeMetrics(collectWrite(t, writeChecks(), ev, time.Hour))
	}
	byQuery, want := run()
	writeKeyByQuery = false
	defer func() { writeKeyByQuery = true }()
	raw, got := run()
	if len(raw) >= len(byQuery) || strings.Contains(raw, "replace(") || !strings.Contains(raw, ", a_wr\n") {
		t.Fatalf("生のパスの形の文が違う (%d, %d)", len(raw), len(byQuery))
	}
	wantMetrics(t, got, want)
}

// writeEvents は口のくり返しのログ (06 時台)。equivalentEvents の上に重ねる。
func writeEvents() []cwlogstest.Event {
	ev := equivalentEvents()
	n := 50000
	add := func(at time.Time, method, uri, ip string, status int, extra ...string) {
		n++
		ev = append(ev, userReq(at, rid(n), method, uri, ip, status, extra...)...)
	}
	at := func(i int) time.Time { return day21(6, i%60, i%50) }
	// 300: 同じ対象に 120 回 (2 つの送り元から。4xx が 100、5xx が 5)
	for i := 0; i < 120; i++ {
		status := 422
		switch {
		case i >= 105:
			status = 200
		case i >= 100:
			status = 500
		}
		add(at(i), "POST", "/orders/7/pay?try="+strconv.Itoa(i), fmt.Sprintf("198.51.100.%d", 40+i%2), status, "actor kind=user id=300")
	}
	// 301: 対象の散った一括作業 (110 の別々の ID)。数字の ID と UUID の ID が混ざる
	for i := 0; i < 110; i++ {
		id := strconv.Itoa(1000 + i)
		if i%2 == 1 {
			id = fmt.Sprintf("3f2a9c1e-7b4d-4e8a-9f10-%012x", i*7919)
		}
		add(at(i), "DELETE", "/api/v1/slots/"+id, "198.51.100.42", 204, "actor kind=user id=301")
	}
	// 302〜305: 同じ口を、それぞれ 25 回 (many_subjects の形)。306 は 19 回で足切りに届かない
	for u := 302; u <= 306; u++ {
		for i := 0; i < 25; i++ {
			if u == 306 && i >= 19 {
				break
			}
			add(at(i+u), "PUT", "/cards/"+strconv.Itoa(u), fmt.Sprintf("198.51.100.%d", u-250), 302, "actor kind=user id="+strconv.Itoa(u))
		}
	}
	// 307: state の付いた利用者も数える。308: 代わりの操作 (by) は数えない。309: 書き込みでない要求は口にならない。310: 除外する利用者
	for i := 0; i < 30; i++ {
		add(at(i), "PATCH", "/profile", "198.51.100.60", 200, "actor kind=user id=307 state=withdrawn")
		add(at(i), "POST", "/orders/7/pay", "198.51.100.61", 200, "actor kind=user id=308 by=staff:5")
		add(at(i), "GET", "/orders/7/pay", "198.51.100.62", 200, "actor kind=user id=309")
		add(at(i), "POST", "/sync/items", "198.51.100.63", 200, "actor kind=user id=310")
	}
	// 311: 別の時 (07 時台) に 12 回。候補にはならないが、口の最大には残る
	for i := 0; i < 12; i++ {
		add(day21(7, i, 0), "POST", "/comments", "198.51.100.64", 201, "actor kind=user id=311")
	}
	// 本物のログと同じ時刻の順に並べる。偽の Insights は、順位の同じ行をログの並びの順で返す。同じ分の中に順位の同じ行があるとき、
	// 今の読み手の 2 つ (登録の ID の送り元、再設定の送り元) は最初に来た行を採るので、並びを時刻の順にして、足し戻した行の順 (最初の要求の早い順) と比べられるようにする
	sort.SliceStable(ev, func(i, j int) bool { return ev[i].Time.Before(ev[j].Time) })
	return ev
}

func collectWrite(t *testing.T, c config.Checks, ev []cwlogstest.Event, step time.Duration) *sinkRecorder {
	t.Helper()
	return collectWritePlan(t, c, nil, ev, step)
}

// collectWritePlan は collectWrite と同じ収集を、送り元の単位の指定 plan (ADR 0154。nil なら無し) を付けて流す。
func collectWritePlan(t *testing.T, c config.Checks, plan *WritePlan, ev []cwlogstest.Event, step time.Duration) *sinkRecorder {
	t.Helper()
	src := signalSource()
	src.Request.Trap = &config.RequestTrap{Regex: trapRegex}
	sim := &cwlogstest.Sim{Events: ev}
	f := &cwlogstest.Fake{}
	f.On("as "+activityHits, sim.Response(nil))
	col, err := New(src, c, f)
	if err != nil {
		t.Fatal(err)
	}
	col.Parts = &memParts{}
	col.Write = plan
	col.LastSeen = &memLastSeen{since: "2026-01-01", prev: map[string]string{}, last: map[string]string{"user:80": "2026-10-20", "user:180": "2026-05-01"}}
	col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true, record.KindHTTPSignup: true})
	sink := &sinkRecorder{}
	for at := day21(9, 3, 0).Add(-2 * step); !at.After(day21(9, 3, 0)); at = at.Add(step) { // 続きから読む収集も通す
		col.Now = func() time.Time { return at }
		if err := col.Collect(t.Context(), collect.Window{From: at.Add(-24 * time.Hour), To: at}, sink); err != nil {
			t.Fatal(err)
		}
	}
	return sink
}

func writeMetrics(s *sinkRecorder) map[string]float64 {
	out := map[string]float64{}
	for k, v := range s.metrics() {
		if rest, ok := strings.CutPrefix(k, "2026-10-21|"); ok && strings.HasPrefix(rest, "write_repeat_") {
			out[rest] = v
		}
	}
	return out
}

func TestCollectWriteRepeat(t *testing.T) {
	c := writeChecks()
	c.WriteRepeat.ExemptUsers = []config.UserExempt{{User: "user:310", Reason: "連携", Expires: "2026-10-21"}}
	sink := collectWrite(t, c, writeEvents(), time.Hour)
	got := writeMetrics(sink)
	want := map[string]float64{
		// 300: 件数 120、実パスは 1 つ (問い合わせの違いと、送り元の違いは数えない)。4xx 100、5xx 5
		"write_repeat_hour|user:300|06|n|POST /orders/:id/pay": 120, "write_repeat_hour|user:300|06|paths|POST /orders/:id/pay": 1,
		"write_repeat_hour|user:300|06|s4|POST /orders/:id/pay": 100, "write_repeat_hour|user:300|06|s5|POST /orders/:id/pay": 5,
		// 301: 数字の ID も UUID の ID も 1 つの口に畳む。実パスは 110
		"write_repeat_hour|user:301|06|n|DELETE /api/v/slots/:id": 110, "write_repeat_hour|user:301|06|paths|DELETE /api/v/slots/:id": 110,
		"write_repeat_hour|user:302|06|n|PUT /cards/:id": 25, "write_repeat_hour|user:302|06|paths|PUT /cards/:id": 1,
		"write_repeat_hour|user:303|06|n|PUT /cards/:id": 25, "write_repeat_hour|user:303|06|paths|PUT /cards/:id": 1,
		"write_repeat_hour|user:304|06|n|PUT /cards/:id": 25, "write_repeat_hour|user:304|06|paths|PUT /cards/:id": 1,
		"write_repeat_hour|user:305|06|n|PUT /cards/:id": 25, "write_repeat_hour|user:305|06|paths|PUT /cards/:id": 1,
		"write_repeat_hour|user:307|06|n|PATCH /profile": 30, "write_repeat_hour|user:307|06|paths|PATCH /profile": 1,
		"write_repeat_peak|POST /orders/:id/pay": 120, "write_repeat_peak|DELETE /api/v/slots/:id": 110, "write_repeat_peak|PUT /cards/:id": 25,
		"write_repeat_peak|PATCH /profile": 30, "write_repeat_peak|POST /comments": 12,
		// 足切り (20) 以上の利用者の数。306 (19 回) は入らない
		"write_repeat_subjects|POST /orders/:id/pay": 1, "write_repeat_subjects|DELETE /api/v/slots/:id": 1, "write_repeat_subjects|PUT /cards/:id": 4, "write_repeat_subjects|PATCH /profile": 1,
		"write_repeat_floor|peak": 10, "write_repeat_floor|subjects": 0,
	}
	for h := 0; h <= 8; h++ {
		want[fmt.Sprintf("write_repeat_hours_read|%02d", h)] = 0
	}
	// equivalentEvents の書き込みは、どれも下限に届かない (口の最大にも候補にも出ない)
	for k := range got {
		if _, ok := want[k]; !ok && got[k] >= 10 && !strings.HasPrefix(k, "write_repeat_hour|") {
			t.Errorf("思わぬ値 %s = %v", k, got[k])
		}
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %v, want %v", k, got[k], v)
		}
	}
	for k := range got {
		// IP を残さない。除外した利用者 (310)、代わりの操作 (308)、書き込みでない要求 (309) は出ない
		if strings.Contains(k, "198.51.100.") || strings.Contains(k, "user:310") || strings.Contains(k, "user:308") || strings.Contains(k, "user:309") || strings.Contains(k, "/sync/") {
			t.Errorf("残してはいけない値 %s", k)
		}
		if _, ok := want[k]; !ok && strings.HasPrefix(k, "write_repeat_hour|") {
			t.Errorf("候補でない組 %s = %v", k, got[k])
		}
	}
	// 期限を過ぎた除外は効かない
	c.WriteRepeat.ExemptUsers[0].Expires = "2026-10-20"
	if got := writeMetrics(collectWrite(t, c, writeEvents(), time.Hour)); got["write_repeat_hour|user:310|06|n|POST /sync/items"] != 30 {
		t.Errorf("期限を過ぎた除外が効いている: %v", got["write_repeat_hour|user:310|06|n|POST /sync/items"])
	}
}

// 口を足した A の行を足し戻すと、口を足さない A の行と同じになる (同じログを両方の文に通す)。行の順は見ない (順で答えの変わる所は TestWriteRepeatKeepsOtherMetrics が見る)。
func TestWriteRepeatMergedRowsSame(t *testing.T) {
	ev := writeEvents()
	from, to := day21(0, 0, 0), day21(8, 0, 0)
	lines := func(rows []map[string]string) []string {
		var out []string
		for _, r := range rows {
			var l []string
			for _, k := range slices.Sorted(maps.Keys(r)) {
				l = append(l, k+"="+r[k])
			}
			out = append(out, strings.Join(l, " "))
		}
		sort.Strings(out)
		return out
	}
	rows := func(q string) []map[string]string {
		return (&cwlogstest.Sim{Events: ev}).Rows(strings.ReplaceAll(q, "limit 10000", "limit 1000000"), from, to, nil)
	}
	for name, base := range map[string]func() config.Checks{"activity": activityChecks, "after_reset": afterChecks, "contention": contentionChecks} {
		for _, rejected := range [][]string{nil, {"/unauthenticated"}} {
			t.Run(fmt.Sprintf("%s/rejected=%d", name, len(rejected)), func(t *testing.T) {
				c := base()
				off := rows(contentionQuery(t, c, rejected...))
				c.WriteRepeat = writeRepeatCfg()
				on := rows(contentionQuery(t, c, rejected...))
				if len(on) <= len(off)+50 {
					t.Fatalf("口で割れた行が少ない: %d と %d (比べになっていない)", len(on), len(off))
				}
				// 部品に置くときと同じに、形を整えてから足し戻す
				normalizeWriteRows(on)
				got, want := lines(mergeWriteRows(on)), lines(off)
				if !slices.Equal(got, want) {
					for i := range max(len(got), len(want)) {
						if i >= len(got) || i >= len(want) || got[i] != want[i] {
							t.Fatalf("行が違う (%d, %d 行):\n足し戻し %s\n今の形   %s", len(got), len(want), at(got, i), at(want, i))
						}
					}
				}
				// 口の列の無い行は、同じ並びのまま返す
				if same := mergeWriteRows(off); len(same) != len(off) || len(off) > 0 && &same[0] != &off[0] {
					t.Fatal("口の列の無い行を作り直した")
				}
			})
		}
	}
}

// write_repeat を書いても、クエリ A の行から作るほかの日の値は変わらない: 同じログを両方の設定で収集し、write_repeat_* のほかの全部の日の値が一致する。
// 続きから読む収集 (1 時間ごと・3 時間ごと) も通す。
func TestWriteRepeatKeepsOtherMetrics(t *testing.T) {
	ev := writeEvents()
	n := 70000
	add := func(at time.Time, method, uri, ip string, status int, extra ...string) {
		n++
		ev = append(ev, userReq(at, rid(n), method, uri, ip, status, extra...)...)
	}
	for i, ip := range []string{"203.0.113.1", "198.51.100.2", "192.0.2.3", "192.168.0.4", "10.1.0.5", "2001:db8:1::1"} {
		add(day21(2, 5*i, 0), "GET", "/items", ip, 200, "actor kind=user id=180")
		add(day21(2, 5*i, 20), "POST", "/items/"+strconv.Itoa(i)+"/tags", ip, 201, "actor kind=user id=180") // 同じ利用者・同じ送り元の行が口で割れる
		add(day21(4, 5+5*i, 0), "GET", "/items", ip, 200, "actor kind=user id=182")
		add(day21(5, 5*i, 0), "GET", "/items", ip, 401, "actor kind=user id=181 state=withdrawn")
		add(day21(5, 5*i, 10), "POST", "/orders/"+strconv.Itoa(i), ip, 302, "actor kind=user id=181 state=withdrawn")
		add(day21(6, 5*i, 0), "POST", "/users/sign_in", ip, 422, "auth result=failure kind=user id=180 via=password reason=invalid")
		add(day21(6, 5*i, 30), "POST", "/users/sign_in", ip, 200, "auth result=failure kind=user id=80 via=password reason=invalid", "actor kind=user id=182")
		add(day21(6, 5*i, 40), "PATCH", "/account/email", ip, 200, "actor kind=user id=182")
		add(day21(6, 5*i, 45), "PUT", "/account/payout", ip, 200, "actor kind=user id=182")
	}
	add(day21(4, 0, 0), "POST", "/users", "203.0.113.7", 302, "signup result=success kind=user id=182 via=form")
	add(day21(3, 0, 0), "POST", "/users/sign_in", "192.0.2.70", 302, "auth result=success kind=user id=180 via=password")
	add(day21(3, 5, 0), "POST", "/messages", "192.0.2.70", 200, "actor kind=user id=180")
	add(day21(3, 6, 0), "POST", "/messages/5/read", "192.0.2.70", 200, "actor kind=user id=180")
	add(day21(3, 10, 0), "GET", "/admin.php", "192.0.2.71", 404, "actor kind=user id=180", "trap result=record name=fake_admin kind=user id=180 reason=path")
	add(day21(3, 11, 0), "POST", "/admin.php", "192.0.2.71", 404, "auth result=failure kind=user id=180 via=password", "trap result=lock name=fake_admin kind=user id=180 reason=path")
	for i := 0; i < 6; i++ {
		add(day21(3, 20+i, 0), []string{"POST", "PUT", "DELETE"}[i%3], "/admin/items/"+strconv.Itoa(i%4), "192.0.2.72", 200, "actor kind=admin id=1001")
	}
	sort.SliceStable(ev, func(i, j int) bool { return ev[i].Time.Before(ev[j].Time) }) // writeEvents と同じ理由
	run := func(write bool, step time.Duration) map[string]float64 {
		c := contentionChecks()
		if write {
			c.WriteRepeat = writeRepeatCfg()
		}
		c.UserMultiSource = config.UserMultiSource{Sources: []string{"web"}, HighWide: 5, CriticalWide: 4, NewWithin: "24h"}
		c.TrapHit = config.TrapHit{Sources: []string{"web"}}
		c.UserWatch = userWatch("admin:1001")
		c.SignupWAF, c.LoginWAFRisk = loginWAFChecks().SignupWAF, loginRisk()
		c.SignupWAFRisk = config.SignupWAFRisk{Labels: []string{compromised}, JoinWindow: "2m", FollowDays: 3}
		return collectWrite(t, c, ev, step).metrics()
	}
	for _, step := range []time.Duration{time.Hour, 3 * time.Hour} {
		on, off := run(true, step), run(false, step)
		own := 0
		for k, v := range on {
			if strings.Contains(k, "|write_repeat_") {
				own++
				continue
			}
			if w, ok := off[k]; !ok || w != v {
				t.Errorf("%s: write_repeat あり %v、なし %v (%v)", k, v, w, ok)
			}
		}
		for k, v := range off {
			if _, ok := on[k]; !ok {
				t.Errorf("%s: write_repeat ありに無い (%v)", k, v)
			}
			if strings.Contains(k, "|write_repeat_") {
				t.Errorf("書かないのに write_repeat の日の値がある: %s", k)
			}
		}
		if own == 0 {
			t.Error("write_repeat の日の値が無い (比べになっていない)")
		}
		// 空どうしを比べて通さない: A の行から作る日の値の、どの組も入っている
		names := map[string]bool{}
		for k := range off {
			names[strings.SplitN(k, "|", 3)[1]] = true
		}
		for _, want := range []string{MetricInactiveRequests, MetricInactivePassed, MetricSignalUsers, MetricSignalIPs, MetricSignalAfter, MetricResetEvents, MetricMultiWide, MetricMultiMarks, MetricMultiIPs,
			MetricLoginIDs, MetricLoginWrites, MetricTrapIPHits, MetricTrapIPIDs, MetricUserWatchHour, MetricUserWatchCountry, MetricSignupIDs, MetricSignupCount, MetricActivityHours} {
			if !names[want] {
				t.Errorf("%s が無い (%d)", want, len(off))
			}
		}
	}
}

// 行の上限に当たった時も、印のある行 (state の付いた利用者・見張る利用者・成功の auth) は、口で割れた行もすべて残る。
// 落ちるのは印の無い行だけで、今と同じ「切れた時」になる。
func TestWriteRepeatLimitKeepsMarkedRows(t *testing.T) {
	var ev []cwlogstest.Event
	n := 0
	add := func(at time.Time, method, uri, ip string, status int, extra ...string) {
		n++
		ev = append(ev, userReq(at, rid(n), method, uri, ip, status, extra...)...)
	}
	// 印の無い利用者 4000 人が、それぞれ 3 つの口に書き込む (口で割れて 12000 行。上限は 10000)
	for u := 0; u < 4000; u++ {
		for j, p := range []string{"/items", "/orders", "/comments"} {
			add(day21(2, u%60, j), "POST", p, "198.51.100.9", 200, "actor kind=user id="+strconv.Itoa(2000+u))
		}
	}
	// 印のある行は後ろに置く (並べ替えで前に出ることを見る)
	for j := 0; j < 40; j++ {
		add(day21(2, 59, 30), "POST", "/w/"+string(rune('a'+j%26))+string(rune('a'+j/26)), "198.51.100.10", 200, "actor kind=user id=90 state=withdrawn")
		add(day21(2, 59, 31), "PUT", "/a/"+string(rune('a'+j%26))+string(rune('a'+j/26)), "198.51.100.11", 200, "actor kind=admin id=1001")
	}
	add(day21(2, 59, 40), "POST", "/users/sign_in", "198.51.100.12", 302, "auth result=success kind=user id=91 via=reset")
	count := func(write bool) (marked, total int, rows []map[string]string) {
		c := contentionChecks()
		c.UserWatch = userWatch("admin:1001")
		if write {
			c.WriteRepeat = writeRepeatCfg()
		}
		rows = (&cwlogstest.Sim{Events: ev}).Rows(contentionQuery(t, c), day21(2, 0, 0), day21(3, 0, 0), nil)
		for _, r := range rows {
			if num(r["a_mark"]) >= 1 {
				marked++
			}
		}
		return marked, len(rows), rows
	}
	offMarked, offTotal, _ := count(false)
	onMarked, onTotal, rows := count(true)
	if offTotal != 4003 || offMarked != 3 {
		t.Fatalf("口を足さない A: %d 行、印 %d", offTotal, offMarked)
	}
	if onTotal != MaxRows || onMarked != 81 {
		t.Fatalf("口を足した A: %d 行 (上限 %d)、印のある行 %d (want 81)", onTotal, MaxRows, onMarked)
	}
	// 足し戻した後の印のある行は、口を足さない A と同じ (件数も欠けない)
	normalizeWriteRows(rows)
	var got []string
	for _, r := range mergeWriteRows(rows) {
		if num(r["a_mark"]) >= 1 {
			got = append(got, r["user_id"]+r["a_aid"]+" "+r[activityHits]+" "+r["a_mark"])
		}
	}
	sort.Strings(got)
	if want := []string{"1001 40 40", "90 40 40", "91 1 1"}; !slices.Equal(got, want) {
		t.Fatalf("印のある行 %v, want %v", got, want)
	}
}

// 口を読む前の部品 (印の無い時) は、口を読んだ時に数えない。口の列の無い行から値を作らない。
func TestWriteRepeatOldParts(t *testing.T) {
	col := contentionCollector(t, writeChecks())
	parts := &memParts{}
	col.Parts = parts
	col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true})
	row := func(h int, kv ...string) map[string]string {
		m := map[string]string{"t": day21(h, 0, 0).Format("2006-01-02 15:04:05.000"), "ip": "198.51.100.7", activityHits: "150", "user_kind": "user", "user_id": "42", "a_n_ok": "150"}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	put := func(h int, rows ...map[string]string) {
		if err := parts.PutParts(t.Context(), col.src.ID, ActivityPartsQuery, day21(h, 0, 0), rows, 0); err != nil {
			t.Fatal(err)
		}
	}
	stamp := func(h int) map[string]string {
		return map[string]string{"t": day21(h, 0, 0).Format("2006-01-02 15:04:05.000"), activityWriteRead: "1"}
	}
	put(1, row(1))                                   // 旧い部品 (口の列も印も無い)
	put(2, row(2, activityWriteKey, "POST /orders")) // 印が無い (口を読む設定で読んだ部品ではない)
	put(3, row(3, activityWriteKey, "POST /orders", activityWritePath, "1"), stamp(3))
	put(4, stamp(4))                                                                                                                               // 口を読んだが、行が無い
	put(5, row(5, activityWriteKey, "POST /orders/123"), row(5, activityWriteKey, "GET /orders"), row(5, activityWriteKey, "POST /a|b"), stamp(5)) // 形の違う口は読まない
	put(6, row(6, activityWriteKey, "POST /orders", activityTrunc, "1"), stamp(6))
	sink := &sinkRecorder{}
	if err := col.emitActivity(t.Context(), day21(0, 0, 0), day21(8, 0, 0), sink); err != nil {
		t.Fatal(err)
	}
	wantMetrics(t, writeMetrics(sink), map[string]float64{
		"write_repeat_hours_read|03": 0, "write_repeat_hours_read|04": 0, "write_repeat_hours_read|05": 0, "write_repeat_hours_read|06": 1,
		"write_repeat_hour|user:42|03|n|POST /orders": 150, "write_repeat_hour|user:42|03|paths|POST /orders": 1,
		"write_repeat_hour|user:42|06|n|POST /orders": 150, "write_repeat_hour|user:42|06|paths|POST /orders": 1,
		"write_repeat_peak|POST /orders": 150, "write_repeat_subjects|POST /orders": 1, "write_repeat_floor|peak": 10, "write_repeat_floor|subjects": 0,
	})
}

// 残す口が上限を超えた日は、切った印と、残した口の最小の値 (無い口をみなす値) を残す。
func TestWriteRepeatStoreTop(t *testing.T) {
	col := contentionCollector(t, writeChecks())
	parts := &memParts{}
	col.Parts = parts
	col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true})
	rows := []map[string]string{{"t": day21(2, 0, 0).Format("2006-01-02 15:04:05.000"), activityWriteRead: "1"}}
	word := func(i int) string {
		return string(rune('a'+i%26)) + string(rune('a'+i/26%26)) + string(rune('a'+i/676))
	}
	for i := 0; i < writeRepeatStoreTop+7; i++ {
		rows = append(rows, map[string]string{"t": rows[0]["t"], "ip": "198.51.100.7", activityHits: strconv.Itoa(30 + i), "user_kind": "user", "user_id": "42", activityWriteKey: "POST /e/" + word(i)})
	}
	if err := parts.PutParts(t.Context(), col.src.ID, ActivityPartsQuery, day21(2, 0, 0), rows, 0); err != nil {
		t.Fatal(err)
	}
	sink := &sinkRecorder{}
	if err := col.emitActivity(t.Context(), day21(0, 0, 0), day21(8, 0, 0), sink); err != nil {
		t.Fatal(err)
	}
	got := writeMetrics(sink)
	peaks := 0
	for k := range got {
		if strings.HasPrefix(k, "write_repeat_peak|") {
			peaks++
		}
	}
	// 30〜36 件の 7 つを落とし、残した最小は 37
	if peaks != writeRepeatStoreTop || got["write_repeat_dropped|peak"] != 7 || got["write_repeat_floor|peak"] != 37 {
		t.Fatalf("残した口 %d、落とした %v、無い口の値 %v", peaks, got["write_repeat_dropped|peak"], got["write_repeat_floor|peak"])
	}
	if got["write_repeat_dropped|subjects"] != 7 || got["write_repeat_floor|subjects"] != 1 {
		t.Fatalf("利用者の数: 落とした %v、無い口の値 %v", got["write_repeat_dropped|subjects"], got["write_repeat_floor|subjects"])
	}
}

func TestWriteEndpoint(t *testing.T) {
	for raw, want := range map[string]string{
		"POST /orders":                    "POST /orders",
		"POST /orders/123/cancel":         "POST /orders/:id/cancel",
		"POST /orders//cancel":            "POST /orders/:id/cancel", // クエリが数字を落とした後
		"DELETE /orders/123":              "DELETE /orders/:id",
		"DELETE /orders/":                 "DELETE /orders/:id", // 末尾の / と、数字を落とした ID は見分けられない
		"PUT /":                           "PUT /",
		"PATCH /api/v1/users/42?x=1#frag": "PATCH /api/v/users/:id",
		"POST /slots/3f2a9c1e-7b4d-4e8a-9f10-0123456789ab": "POST /slots/:id",
		"POST /slots/facedcbe-bd-ea-f-ab":                  "POST /slots/:id",     // 数字を落とした UUID
		"POST /slots/----":                                 "POST /slots/:id",     // 数字だけの UUID
		"POST /files/9f86d081884c7d659a2feaa0c55ad015":     "POST /files/:id",     // 長い 16 進
		"POST /files/fdcdafeaacad":                         "POST /files/:id",     // 数字を落とした長い 16 進
		"POST /feed/add/cafe":                              "POST /feed/add/cafe", // 16 進の文字だけの短い語は残す
		"POST /users/alice@example.com/invite":             "POST /users/:x/invite",
		"POST /t/abcdefghijklmnopqrstuvwxyzabcdef":         "POST /t/:x", // 長い値
		"POST /a%20b/c|d/e:f":                              "POST /:x/:x/:x",
		"POST /orders/:id":                                 "POST /orders/:x", // ログの値で印を偽れない
		"POST /reports/summary.csv":                        "POST /reports/summary.csv",
		"POST /a/b/c/d/e/f/g/h/i/j/k/l/m/n":                "POST /a/b/c/d/e/f/g/h/i/j/k/l/…",
		"POST /../etc":                                     "POST /:x/etc",
		"POST /日本語":                                        "POST /:x",
		"GET /orders":                                      "", "OPTIONS /orders": "", "POST orders": "", "POST": "", "": "", "post /orders": "", "POST  /orders": "",
	} {
		got, ok := WriteEndpoint(raw)
		if got != want || ok != (want != "") {
			t.Errorf("%q: %q (%v), want %q", raw, got, ok, want)
		}
		if ok && !ValidWriteEndpoint(got) {
			t.Errorf("%q: 口 %q が形に合わない", raw, got)
		}
	}
	if _, ok := WriteEndpoint("POST /" + strings.Repeat("a", writeMaxRaw)); ok {
		t.Error("長すぎる値を口にした")
	}
}

// 口はログ由来の値 (ADR 0041)。どんな値からも、作る口は形に合う: 数字・空白・日の値の区切り・パスに使わない文字を含まず、長さに上限がある。
// 数字をクエリが落とした後の値からも、落とす前の値からも、同じ口になる。
func FuzzWriteEndpoint(f *testing.F) {
	f.Add("POST /admin/confirm_monthly_report_export_settings_change/12")
	f.Add("PUT " + strings.Repeat("/bulk_update_shipping_notes_and_more_words_here", 14))
	for _, s := range []string{"POST /orders/123/cancel", "DELETE /slots/3f2a9c1e-7b4d-4e8a-9f10-0123456789ab", "PUT /a|b/c d/%00", "PATCH /users/alice@example.com", "POST /" + strings.Repeat("9/", 40), "GET /x", "POST /:id/…/:x"} {
		f.Add(s)
	}
	digits := regexp.MustCompile(`[0-9]`)
	f.Fuzz(func(t *testing.T, raw string) {
		ep, ok := WriteEndpoint(raw)
		if !ok {
			if ep != "" {
				t.Fatalf("口でないのに値 %q", ep)
			}
			return
		}
		if !ValidWriteEndpoint(ep) || strings.ContainsAny(ep, "0123456789|?#@%\n\t") || strings.Count(ep, " ") != 1 || len(ep) > writeMaxEndpoint {
			t.Fatalf("%q → 形に合わない口 %q", raw, ep)
		}
		method, _, _ := strings.Cut(raw, " ")
		if !strings.HasPrefix(ep, method+" /") {
			t.Fatalf("%q → メソッドが違う %q", raw, ep)
		}
		// クエリが数字を落とした値からも同じ口 (UUID と長い 16 進は、落とす前の形でしか分からないものがあるので、落とした値の口が :id でない区間だけ比べる)
		if !strings.ContainsAny(raw, "?#") {
			if dropped, ok2 := WriteEndpoint(digits.ReplaceAllString(raw, "")); !ok2 || strings.Count(dropped, "/") != strings.Count(ep, "/") {
				t.Fatalf("%q: 数字を落とした値の口 %q (%v) と区間の数が違う (%q)", raw, dropped, ok2, ep)
			}
		}
	})
}

// A の部品の行はログ由来の値 (ADR 0041)。どんな行からも: 足し戻しは件数の和を変えず、口の列を残さない。日の値は形に合う key だけで、
// 値は 0 以上の有限の数、異なる実パスの数・4xx・5xx は件数を超えない。IP を残さない。
func FuzzWriteRepeatRows(f *testing.F) {
	f.Add("2026-10-21 02:00:00.000", "198.51.100.7", "150", "user", "42", "POST /orders/:id", "3", "7", "2", "", "1")
	f.Add("2026-10-21 02:00:00.000", "198.51.100.7", "1e308", "user", "42", "POST /a|b", "1e308", "NaN", "-1", "1", "1")
	f.Add("bad", "x", "25", "User", "4|2", "GET /orders", "", "", "", "", "")
	f.Add("2026-10-21 02:00:00.000", "2001:db8::1", "40", "admin", "1001", "DELETE /api/v/items/:id/…", "40", "40", "40", "", "1")
	keyRe := regexp.MustCompile(`^[a-z_]{1,32}:[A-Za-z0-9_-]{1,64}\|([01][0-9]|2[0-3])\|(n|paths|s4|s5)\|(POST|PUT|PATCH|DELETE) /`)
	f.Fuzz(func(t *testing.T, at, ip, n, kind, id, ep, paths, s4, s5, trunc, stamp string) {
		row := func(hash string) map[string]string {
			return map[string]string{"t": at, "ip": ip, activityHits: n, "user_kind": kind, "user_id": id, "a_n_ok": n, activityWriteKey: ep, activityWritePath: paths,
				activityWrite4xx: s4, activityWrite5xx: s5, activityTrunc: trunc, activityWriteHash: hash}
		}
		rows := []map[string]string{row("a"), row("b"), row("a"), {"t": at, activityWriteRead: stamp}}
		merged := mergeWriteRows(rows)
		var sum float64
		for _, r := range merged {
			for _, k := range writeCols {
				if _, ok := r[k]; ok {
					t.Fatalf("足し戻した行に口の列 %s がある: %v", k, r)
				}
			}
			sum += num(r[activityHits])
		}
		if v, err := strconv.ParseFloat(strings.TrimSpace(n), 64); err == nil && v > 0 && !math.IsInf(v, 0) && len(merged) == 1 && math.Abs(sum-3*v) > 1e-9*math.Abs(3*v) {
			t.Fatalf("足し戻した件数 %v, want %v", sum, 3*v)
		}
		parts := &memParts{}
		col := contentionCollector(t, writeChecks())
		col.Parts = parts
		col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true})
		if err := parts.PutParts(t.Context(), col.src.ID, ActivityPartsQuery, day21(2, 0, 0), rows, 0); err != nil {
			t.Fatal(err)
		}
		sink := &sinkRecorder{}
		if err := col.emitActivity(t.Context(), day21(0, 0, 0), day21(4, 0, 0), sink); err != nil {
			t.Fatal(err)
		}
		vals := map[string]float64{}
		for _, r := range sink.recs {
			m := r.(record.Metric)
			if !strings.HasPrefix(m.Metric, "write_repeat_") {
				continue
			}
			if !(m.Value >= 0) || math.IsInf(m.Value, 1) || ip != "" && len(ip) > 3 && strings.Contains(m.Key, ip) {
				t.Fatalf("値 %+v", m)
			}
			switch m.Metric {
			case MetricWriteRepeatHour:
				if !keyRe.MatchString(m.Key) || !ValidWriteEndpoint(strings.SplitN(m.Key, "|", 4)[3]) {
					t.Fatalf("key %q", m.Key)
				}
				vals[strings.SplitN(m.Key, "|", 4)[2]] = m.Value
			case MetricWriteRepeatPeak, MetricWriteRepeatSubjects:
				if !ValidWriteEndpoint(m.Key) {
					t.Fatalf("key %q", m.Key)
				}
			}
			if stamp != "1" {
				t.Fatalf("口を読んだ印の無い部品から値を作った: %+v", m)
			}
		}
		if vals[WriteRepeatPaths] > vals[WriteRepeatN] || vals[WriteRepeat4xx]+vals[WriteRepeat5xx] > vals[WriteRepeatN] {
			t.Fatalf("件数を超えた: %v", vals)
		}
	})
}

// 足し戻した行の順: 印の多い行が先、同じ順位の中は最初の要求の早い順。口で割れた行の並びに依らない。
func TestMergeWriteRowsOrder(t *testing.T) {
	row := func(ip, at, mark, key string) map[string]string {
		m := map[string]string{"t": "2026-10-21 02:00:00.000", "ip": ip, "a_t": at, "a_t2": at, activityHits: "1", "user_kind": "user", "user_id": "42"}
		if mark != "" {
			m["a_mark"], m["user_state"] = mark, "locked"
		}
		if key != "" {
			m[activityWriteKey] = key
		}
		return m
	}
	rows := []map[string]string{
		row("198.51.100.3", "2026-10-21 02:30:00.000", "", "POST /a"),
		row("198.51.100.1", "2026-10-21 02:20:00.000", "", ""),
		row("198.51.100.3", "2026-10-21 02:05:00.000", "", "POST /b"),
		row("198.51.100.2", "2026-10-21 02:50:00.000", "1", "POST /a"),
		row("198.51.100.2", "2026-10-21 02:40:00.000", "1", ""),
		{"t": "2026-10-21 02:00:00.000", activityWriteRead: "1"},
	}
	var got []string
	for _, r := range mergeWriteRows(rows) {
		got = append(got, r["ip"]+" "+r["a_t"][11:16]+"-"+r["a_t2"][11:16]+" "+r[activityHits]+" "+r["a_mark"])
	}
	want := []string{"198.51.100.2 02:40-02:50 2 2", "198.51.100.3 02:05-02:30 2 ", "198.51.100.1 02:20-02:20 1 "}
	if !slices.Equal(got, want) {
		t.Fatalf("%q, want %q", got, want)
	}
}

// 足し戻した行の、通った要求の最初の時刻 (a_tp) は、割れた行の最小。通った数があるのに読めない行が混ざれば、列を落とす (行の最初で決める側に戻す。ADR 0160)。
func TestMergeWriteRowsFirstPassed(t *testing.T) {
	row := func(key, at, passed, ok string) map[string]string {
		m := map[string]string{"t": "2026-10-21 02:00:00.000", "ip": "198.51.100.3", "a_t": at, "a_t2": at, activityHits: "1", "user_kind": "user", "user_id": "42",
			"user_state": "locked", activityWriteKey: key}
		if passed != "" {
			m[activityFirstPassed] = passed
		}
		if ok != "" {
			m["a_n_ok"] = ok
		}
		return m
	}
	const t1, t2, t3 = "2026-10-21 02:05:00.000", "2026-10-21 02:10:00.000", "2026-10-21 02:20:00.000"
	for _, c := range []struct {
		name string
		rows []map[string]string
		want string
	}{
		{"拒まれた行には列が無い", []map[string]string{row("", t1, "", ""), row("POST /a", t3, t3, "1"), row("POST /b", t2, t2, "1")}, t2},
		{"全部拒まれた", []map[string]string{row("", t1, "", ""), row("POST /a", t3, "", "")}, ""},
		{"通ったのに列が無い", []map[string]string{row("", t1, "", "1"), row("POST /a", t3, t3, "1")}, ""},
		{"通ったのに読めない", []map[string]string{row("POST /a", t3, t3, "1"), row("", t1, "x", "1")}, ""},
	} {
		got := mergeWriteRows(c.rows)
		if len(got) != 1 || got[0][activityFirstPassed] != c.want || got[0]["a_t"] != t1 {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

// _ でつないだ英小文字の語の名前 (画面や操作の名前) は、24 文字を超えても残す (ADR 0151 の追記)。伏せると、同じ階層の別々の口が 1 つに混ざる。
// 各語 20 文字以下・全体 64 文字以下。ほかの形の長い値 (1 語、大文字の混ざる値、- つなぎ) は今までどおり伏せる。名前はすべて架空。
func TestWriteEndpointLongNames(t *testing.T) {
	const n26, n45 = "bulk_update_shipping_notes", "confirm_monthly_report_export_settings_change" // 26 文字と 45 文字
	if len(n26) != 26 || len(n45) != 45 {
		t.Fatalf("%d %d", len(n26), len(n45))
	}
	for raw, want := range map[string]string{
		"POST /admin/" + n26:                                         "POST /admin/" + n26,
		"POST /admin/" + n45:                                         "POST /admin/" + n45,
		"PUT /admin/items/12/" + n26 + "?a=1":                        "PUT /admin/items/:id/" + n26,
		"POST /admin/bulk_update2_shipping_notes_v3":                 "POST /admin/bulk_update_shipping_notes_v",                  // 数字を落とした後の形で見る
		"POST /a/" + strings.Repeat("abcdefghij_", 5) + "abcdefghi":  "POST /a/" + strings.Repeat("abcdefghij_", 5) + "abcdefghi", // 全体 64 文字
		"POST /a/" + strings.Repeat("abcdefghij_", 5) + "abcdefghij": "POST /a/:x",                                                // 全体 65 文字
		"POST /a/short_" + strings.Repeat("w", 20) + "_name":         "POST /a/short_" + strings.Repeat("w", 20) + "_name",        // 語が 20 文字
		"POST /a/short_" + strings.Repeat("w", 21) + "_name":         "POST /a/:x",                                                // 語が 21 文字
		"POST /a/" + strings.Repeat("longword", 4):                   "POST /a/:x",                                                // 長い 1 語
		"POST /a/Bulk_Update_Shipping_Notes_Now":                     "POST /a/:x",                                                // 大文字が混ざる
		"POST /a/bulk-update-shipping-notes-now":                     "POST /a/:x",                                                // - つなぎ (slug と見分けられない)
		"POST /a/bulk_update_shipping__notes":                        "POST /a/:x",                                                // 空の語
		"POST /a/_bulk_update_shipping_notes":                        "POST /a/:x",
		"POST /a/bulk_update_shipping.notes_now":                     "POST /a/:x",
		"DELETE /a/abcdefabcdefabcdefabcdefabcdef":                   "DELETE /a/:id", // 長い 16 進の規則が先
		"DELETE /a/3f2a9c1e-7b4d-4e8a-9f10-0123456789ab":             "DELETE /a/:id",
	} {
		got, ok := WriteEndpoint(raw)
		if !ok || got != want {
			t.Errorf("%q → %q (%v), want %q", raw, got, ok, want)
		}
		if !ValidWriteEndpoint(got) {
			t.Errorf("%q: 作った口 %q が、読む側の検査を通らない", raw, got)
		}
	}
	// 同じ階層の 2 つの長い名前は、別々の口になる
	a, _ := WriteEndpoint("POST /admin/bulk_update_shipping_notes")
	b, _ := WriteEndpoint("POST /admin/bulk_delete_shipping_notes")
	if a == b {
		t.Fatalf("別々の口が混ざった: %q", a)
	}
	// 12 区間がどれも長い名前でも、作った口は読む側を通る
	long := "POST" + " " + strings.Repeat("/"+n45+"_and_more_words_to_fill", 14)
	if got, ok := WriteEndpoint(long); !ok || !ValidWriteEndpoint(got) || strings.Count(got, "/") != 13 {
		t.Fatalf("%q %v", got, ok)
	}
}
