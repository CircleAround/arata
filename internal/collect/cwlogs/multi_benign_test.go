package cwlogs

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/store"
)

// user_multi_source.benign_writes (ADR 0186) の日の値。値はすべて架空。実 AWS には接続しない (cwlogstest.Sim)。

func benignChecks() config.Checks {
	c := writeChecks()
	c.UserMultiSource = config.UserMultiSource{Sources: []string{"web"}, HighWide: 5, CriticalWide: 4, NewWithin: "24h",
		BenignWrites: []config.BenignWrite{{Name: "schedule_create", Methods: []string{"POST"}, Path: "/schedules", AnyExtension: true}}}
	return c
}

func benignEvents() []cwlogstest.Event {
	var ev []cwlogstest.Event
	n := 0
	add := func(at time.Time, method, uri, ip, id string, status int) {
		n++
		ev = append(ev, userReq(at, rid(n), method, uri, ip, status, "actor kind=user id="+id)...)
	}
	ips := []string{"203.0.113.1", "198.51.100.2", "192.0.2.3", "192.168.0.4"}
	for _, id := range []string{"80", "81", "82"} {
		for i, ip := range ips {
			add(day21(2, 5*i, 0), "GET", "/items", ip, id, 200)
		}
		add(day21(2, 30, 0), "POST", "/schedules", ips[0], id, 302)
		add(day21(2, 31, 0), "POST", "/schedules.json", ips[1], id, 201)
		add(day21(4, 0, 0), "POST", "/schedules", ips[2], id, 302)
		add(day21(4, 5, 0), "POST", "/messages", ips[2], id, 403) // 通らなかった書き込み
	}
	add(day21(1, 10, 0), "POST", "/messages", ips[0], "81", 302)     // 届いた窓より前
	add(day21(6, 10, 0), "POST", "/messages", "10.9.0.1", "82", 201) // 後から、別の送り元
	add(day21(3, 0, 0), "POST", "/schedules", ips[0], "83", 302)     // 届いていない利用者
	return ev
}

// 本物の A の文を読み替える Sim を通し、2 つの数 (口を見ない合計と、口ごとの数) が合う・合わないを確かめる。回の分け方で変わらない。
func TestCollectMultiWrites(t *testing.T) {
	for _, step := range []time.Duration{time.Hour, 3 * time.Hour} {
		m := collectWrite(t, benignChecks(), benignEvents(), step).metrics()
		for user, want := range map[string][2]float64{"80": {3, 3}, "81": {4, 3}, "82": {4, 3}} {
			get := func(k string) float64 {
				v, ok := m["2026-10-21|"+MetricMultiWrites+"|user:"+user+"|"+k]
				if !ok {
					t.Fatalf("%s: %s が無い", user, k)
				}
				return v
			}
			if got := [2]float64{get(MultiWritesTotal), get(MultiWritesEndpoint + "schedule_create")}; got != want || get(MultiWritesUnknown) != 0 || get(MultiWritesIncomplete) != 0 ||
				get(MultiWritesWindow) != 2 || get(MultiWritesFrom) != float64(day21(0, 0, 0).Unix()) || get(MultiWritesThrough) != float64(day21(9, 0, 0).Unix()) || get(MultiWritesUntil) != float64(day21(26, 0, 0).Unix()) {
				t.Errorf("%s %s: %v, want %v (窓 %v、unknown %v、incomplete %v、%s まで)", step, user, got, want, get(MultiWritesWindow), get(MultiWritesUnknown), get(MultiWritesIncomplete), time.Unix(int64(get(MultiWritesThrough)), 0).UTC())
			}
		}
		for k := range m {
			if strings.Contains(k, MetricMultiWrites+"|user:83") {
				t.Errorf("届いていない利用者: %s", k)
			}
		}
	}
	// 書かない設定では、A の文も日の値も変わらない
	c := benignChecks()
	on, off := collectWrite(t, c, benignEvents(), time.Hour).metrics(), map[string]float64(nil)
	query := func(c config.Checks) string {
		col := contentionCollector(t, c)
		q, err := col.activityQuery()
		if err != nil {
			t.Fatal(err)
		}
		return q.Query
	}
	with := query(c)
	c.UserMultiSource.BenignWrites = nil
	off = collectWrite(t, c, benignEvents(), time.Hour).metrics()
	for k, v := range on {
		if w, ok := off[k]; !strings.Contains(k, MetricMultiWrites) && (!ok || w != v) || ok && strings.Contains(k, MetricMultiWrites) {
			t.Errorf("%s: %v, %v", k, v, w)
		}
	}
	if with != query(c) {
		t.Error("A の文が変わった")
	}
}

// benignRow は部品の 1 行。kv は上書き (値が空なら消す)。
func benignRow(at time.Time, kv ...string) map[string]string {
	ms := fmt.Sprint(at.UnixMilli())
	r := map[string]string{"t": at.Truncate(time.Hour).Format(partTimeLayout), "a_t": ms, "a_t2": ms, "ip": "10.1.0.1", "user_kind": "user", "user_id": "1",
		"a_n": "1", "a_n_pr": "1", "a_n_w": "1", "a_wk": "POST /schedules", "a_wh": "x"}
	for i := 0; i+1 < len(kv); i += 2 {
		if r[kv[i]] = kv[i+1]; kv[i+1] == "" {
			delete(r, kv[i])
		}
	}
	return r
}

func TestReadMultiWrites(t *testing.T) {
	c := &Collector{checks: benignChecks()}
	d := day21(0, 0, 0)
	crit := day21(10, 0, 0)
	parts := func(hours int) []store.PartSpan {
		var out []store.PartSpan
		for h := 0; h < hours; h++ {
			out = append(out, store.PartSpan{Start: day21(h, 0, 0), Length: time.Hour, Rows: []map[string]string{{"t": day21(h, 0, 0).Format(partTimeLayout), activityWriteRead: "1"}}})
		}
		return out
	}
	good := benignRow(day21(10, 30, 0))
	index := func(p []store.PartSpan) []multiWritePart { return indexMultiWrites(p, map[string]bool{"user:1": true}) }
	type want struct{ total, named, unknown, incomplete, window float64 }
	for _, x := range []struct {
		name string
		edit func(p []store.PartSpan) []store.PartSpan
		want want
	}{
		{"書いた口だけ", func(p []store.PartSpan) []store.PartSpan { return p }, want{1, 1, 0, 0, 1}},
		{"ほかの口", func(p []store.PartSpan) []store.PartSpan {
			p[12].Rows = append(p[12].Rows, benignRow(day21(12, 0, 0), "a_wk", "POST /messages"))
			return p
		}, want{2, 1, 0, 0, 1}},
		{"日の最初の時のほかの口", func(p []store.PartSpan) []store.PartSpan {
			p[0].Rows = append(p[0].Rows, benignRow(day21(0, 1, 0), "a_wk", "POST /messages"))
			return p
		}, want{2, 1, 0, 0, 1}},
		{"口の読めない書き込み", func(p []store.PartSpan) []store.PartSpan {
			p[12].Rows = append(p[12].Rows, benignRow(day21(12, 0, 0), "a_wk", ""))
			return p
		}, want{2, 1, 0, 0, 1}},
		{"書き込みに数えられていない転送", func(p []store.PartSpan) []store.PartSpan {
			p[12].Rows = append(p[12].Rows, benignRow(day21(12, 0, 0), "a_wk", "", "a_n_w", ""))
			return p
		}, want{1, 1, 1, 0, 1}},
		{"通ったか分からない", func(p []store.PartSpan) []store.PartSpan {
			p[12].Rows = append(p[12].Rows, benignRow(day21(12, 0, 0), "a_n_pr", "", "a_n_w", ""))
			return p
		}, want{1, 1, 1, 0, 1}},
		{"通らなかった", func(p []store.PartSpan) []store.PartSpan {
			p[12].Rows = append(p[12].Rows, benignRow(day21(12, 0, 0), "a_wk", "POST /messages", "a_n", "2", "a_n_pr", "", "a_n_w", "", "a_n4", "1", "a_n5", "1"))
			return p
		}, want{1, 1, 0, 0, 1}},
		{"2 つのずれが打ち消し合う", func(p []store.PartSpan) []store.PartSpan {
			p[12].Rows = append(p[12].Rows, benignRow(day21(12, 0, 0), "a_n_w", ""), benignRow(day21(12, 1, 0), "a_wk", "POST /messages"))
			return p
		}, want{2, 2, 1, 0, 1}},
		{"切れた部品", func(p []store.PartSpan) []store.PartSpan {
			p[3].Rows[0][activityTrunc] = "1"
			return p
		}, want{1, 1, 0, 4, 1}},
		{"口を読んでいない部品", func(p []store.PartSpan) []store.PartSpan {
			delete(p[3].Rows[0], activityWriteRead)
			return p
		}, want{1, 1, 0, 4, 1}},
		{"抜け", func(p []store.PartSpan) []store.PartSpan { return append(p[:3:3], p[4:]...) }, want{1, 1, 0, 4, 1}},
		{"窓の中に無い", func(p []store.PartSpan) []store.PartSpan {
			p[12].Rows, p[10].Rows = append(p[12].Rows, benignRow(day21(12, 0, 0))), p[10].Rows[:1]
			return p
		}, want{1, 1, 0, 0, 0}},
		{"ほかの利用者", func(p []store.PartSpan) []store.PartSpan {
			p[12].Rows = append(p[12].Rows, benignRow(day21(12, 0, 0), "a_wk", "POST /messages", "user_id", "2"))
			return p
		}, want{1, 1, 0, 0, 1}},
		{"前の日", func(p []store.PartSpan) []store.PartSpan {
			return append([]store.PartSpan{{Start: day21(-1, 0, 0), Length: time.Hour, Rows: []map[string]string{benignRow(day21(-1, 59, 0), "a_wk", "POST /messages")}}}, p...)
		}, want{1, 1, 0, 0, 1}},
		{"数が上限に当たる", func(p []store.PartSpan) []store.PartSpan {
			p[10].Rows = append(p[10].Rows, benignRow(day21(10, 40, 0), "a_n", "1e300", "a_n_pr", fmt.Sprint(maxRequestCount), "a_n_w", fmt.Sprint(maxRequestCount)))
			return p
		}, want{maxRequestCount, maxRequestCount, 0, 1, maxRequestCount}},
	} {
		p := parts(15)
		p[10].Rows = append(p[10].Rows, good)
		got := c.readMultiWrites("user:1", d, crit, index(x.edit(p)))
		if g := (want{got.total, got.named["schedule_create"], got.unknown, got.incomplete, got.window}); g != x.want || !got.through.Equal(day21(15, 0, 0)) {
			t.Errorf("%s: %+v (%s), want %+v", x.name, g, got.through, x.want)
		}
	}
	// 範囲の端: 届いた窓の始まりの 24 時間後の直前は入り、その時からは入らない
	for h, want := range map[int]float64{33: 2, 34: 1} {
		p := parts(36)
		p[10].Rows = append(p[10].Rows, good)
		p[h].Rows = append(p[h].Rows, benignRow(day21(h, 0, 0), "a_wk", "POST /messages"))
		if got := c.readMultiWrites("user:1", d, crit, index(p)); got.total != want || got.incomplete != 0 || !got.through.Equal(day21(34, 0, 0)) {
			t.Errorf("%d 時: %+v", h, got)
		}
	}
	// 届いた窓が次の日に始まる・届いていない利用者は出さない
	emit := func(string, string, string, float64) error { t.Error("出した"); return nil }
	for _, at := range []time.Time{{}, day21(24, 0, 0)} {
		if err := c.emitMultiWrites(d, "user:1", at, index(parts(30)), emit); err != nil {
			t.Fatal(err)
		}
	}
}

// FuzzMultiWrites の性質: 部品の行がどんな値でも、範囲の中に「書いた口でない、通った書き込み」か「通ったか分からない書き込み」が 1 件でもあれば、
// 3 つの条件 (合計 = 書いた口の合計、unknown = 0、incomplete = 0) はそろわない。数は有限で負にならない。
func FuzzMultiWrites(f *testing.F) {
	f.Add("POST /schedules", "1", "0", "1", "1", "POST /messages", "1", "0", "1", "1", uint8(3))
	f.Add("POST /schedules", "2", "2", "", "1", "", "1", "0", "1", "1", uint8(12))
	f.Add("POST /schedules", "5", "", "3", "2", "POST /:x", "1e300", "NaN", "-1", "Inf", uint8(20))
	c := &Collector{checks: benignChecks()}
	d := day21(0, 0, 0)
	f.Fuzz(func(t *testing.T, ep1, n1, ok1, pr1, w1, ep2, n2, ok2, pr2, w2 string, hour uint8) {
		h := int(hour) % 30
		var spans []store.PartSpan
		for i := 0; i < 30; i++ {
			spans = append(spans, store.PartSpan{Start: day21(i, 0, 0), Length: time.Hour, Rows: []map[string]string{{"t": day21(i, 0, 0).Format(partTimeLayout), activityWriteRead: "1"}}})
		}
		rows := []map[string]string{
			benignRow(day21(10, 30, 0), "a_wk", ep1, "a_n", n1, "a_n_ok", ok1, "a_n_pr", pr1, "a_n_w", w1),
			benignRow(day21(h, 5, 0), "a_wk", ep2, "a_n", n2, "a_n_ok", ok2, "a_n_pr", pr2, "a_n_w", w2),
		}
		spans[10].Rows = append(spans[10].Rows, rows[0])
		spans[h].Rows = append(spans[h].Rows, rows[1])
		got := c.readMultiWrites("user:1", d, day21(10, 0, 0), indexMultiWrites(spans, map[string]bool{"user:1": true}))
		named := 0.0
		for _, v := range got.named {
			named += v
		}
		for _, v := range []float64{got.total, got.unknown, got.incomplete, got.window, named} {
			if !(v >= 0) || v > maxRequestCount {
				t.Fatalf("%+v", got)
			}
		}
		if got.total != named || got.unknown != 0 || got.incomplete != 0 {
			return // 下げない
		}
		for _, r := range rows {
			row, ok := readActivityRow(r)
			if !ok {
				continue
			}
			if c.checks.UserMultiSource.BenignWriteOf(r["a_wk"]) == "" && num(r["a_n_w"]) >= 1 {
				t.Fatalf("書いた口でない書き込みを見落とした: %v %+v", r, got)
			}
			if ValidWriteEndpoint(r["a_wk"]) && row.n > num(r["a_n_ok"])+num(r["a_n_pr"])+1 {
				t.Fatalf("通ったか分からない書き込みを見落とした: %v %+v", r, got)
			}
		}
	})
}
