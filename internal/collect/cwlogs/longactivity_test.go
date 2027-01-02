package cwlogs

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/store"
)

// long_activity (ADR 0152) の日の値。材料はクエリ A が今も数えている通った書き込み (a_n_w) だけで、A の文は 1 文字も変えない。値はすべて架空。

func longActivityCfg() config.LongActivity {
	return config.LongActivity{Sources: []string{"web"}, ActiveWrites: 20, MinHours: 6}
}

// 書いても、A の文は 1 文字も変わらない (write_repeat を書いた設定でも、書かない設定でも)。
func TestLongActivityKeepsQuery(t *testing.T) {
	for name, base := range map[string]func() config.Checks{"after_reset": afterChecks, "contention": contentionChecks, "write_repeat": writeChecks} {
		want, err := contentionCollector(t, base()).activityQuery()
		if err != nil {
			t.Fatal(err)
		}
		c := base()
		c.LongActivity = longActivityCfg()
		got, err := contentionCollector(t, c).activityQuery()
		if err != nil {
			t.Fatal(err)
		}
		if got.Query != want.Query || fmt.Sprint(got.Stamp) != fmt.Sprint(want.Stamp) {
			t.Errorf("%s: long_activity を書いたら A が変わった", name)
		}
		if !strings.Contains(got.Query, "as "+activityWrites) {
			t.Errorf("%s: A が書き込みを数えていない (比べになっていない)", name)
		}
	}
}

func longEvents() []cwlogstest.Event {
	ev := equivalentEvents()
	n := 90000
	add := func(at time.Time, method, uri, ip string, status int, extra ...string) {
		n++
		ev = append(ev, userReq(at, rid(n), method, uri, ip, status, extra...)...)
	}
	writes := func(h int, user string, count int, ips ...string) {
		for i := 0; i < count; i++ {
			add(day21(h, (i*2)%60, i%50), []string{"POST", "PUT", "PATCH", "DELETE"}[i%4], fmt.Sprintf("/items/%d", i), ips[i%len(ips)], 200, "actor kind=user id="+user)
		}
	}
	// 400: 02〜04 時に 25 回ずつ。03 時は 2 つの送り元に割れる (足してから比べる)
	writes(2, "400", 25, "198.51.100.40")
	writes(3, "400", 25, "198.51.100.40", "198.51.100.41")
	writes(4, "400", 25, "198.51.100.40")
	// 401: 通った書き込みは 19 回 (線に届かない)。断られた書き込み (422) と GET は数えない
	writes(3, "401", 19, "198.51.100.42")
	for i := 0; i < 30; i++ {
		add(day21(3, i, 30), "POST", "/items", "198.51.100.42", 422, "actor kind=user id=401")
		add(day21(3, i, 40), "GET", "/items", "198.51.100.42", 200, "actor kind=user id=401")
	}
	// 402: ちょうど 20 回。403: 除外した利用者。利用者の無い要求 (IP だけの主体) は対象外
	writes(5, "402", 20, "198.51.100.43", "198.51.100.44")
	writes(5, "403", 40, "198.51.100.45")
	for i := 0; i < 40; i++ {
		add(day21(5, i, 5), "POST", "/contact", "198.51.100.46", 200)
	}
	sort.SliceStable(ev, func(i, j int) bool { return ev[i].Time.Before(ev[j].Time) })
	return ev
}

func longMetrics(s *sinkRecorder) map[string]float64 {
	out := map[string]float64{}
	for k, v := range s.metrics() {
		if rest, ok := strings.CutPrefix(k, "2026-10-21|"); ok && strings.HasPrefix(rest, "long_activity_") {
			out[rest] = v
		}
	}
	return out
}

func TestCollectLongActivity(t *testing.T) {
	for _, step := range []time.Duration{time.Hour, 3 * time.Hour} {
		c := contentionChecks()
		c.LongActivity = longActivityCfg()
		c.LongActivity.ExemptUsers = []config.UserExempt{{User: "user:403", Reason: "連携", Expires: "2026-10-21"}}
		got := longMetrics(collectWrite(t, c, longEvents(), step))
		want := map[string]float64{"long_activity_hour|user:400|02": 25, "long_activity_hour|user:400|03": 25, "long_activity_hour|user:400|04": 25, "long_activity_hour|user:402|05": 20}
		for h := 0; h <= 8; h++ {
			want[fmt.Sprintf("long_activity_hours_read|%02d", h)] = 0
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("step %v:\n got %v\nwant %v", step, got, want)
		}
	}
	// 期限を過ぎた除外は効かない
	c := contentionChecks()
	c.LongActivity = longActivityCfg()
	c.LongActivity.ExemptUsers = []config.UserExempt{{User: "user:403", Reason: "連携", Expires: "2026-10-20"}}
	if got := longMetrics(collectWrite(t, c, longEvents(), time.Hour)); got["long_activity_hour|user:403|05"] != 40 {
		t.Fatalf("期限の後なのに数えていない: %v", got)
	}
}

// 口の列のある部品 (write_repeat も書いたソース) では、稼働した時の多い口を添える。数と時は変わらない。線に届かない利用者・除外した利用者の口は残さない。
func TestCollectLongActivityTop(t *testing.T) {
	c := writeChecks()
	c.LongActivity = longActivityCfg()
	c.LongActivity.ExemptUsers = []config.UserExempt{{User: "user:403", Reason: "連携", Expires: "2026-10-21"}}
	got := longMetrics(collectWrite(t, c, longEvents(), time.Hour))
	want := map[string]float64{"long_activity_hour|user:400|02": 25, "long_activity_hour|user:400|03": 25, "long_activity_hour|user:400|04": 25, "long_activity_hour|user:402|05": 20}
	for h := 0; h <= 8; h++ {
		want[fmt.Sprintf("long_activity_hours_read|%02d", h)] = 0
	}
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		for _, hh := range []string{"02", "03", "04"} {
			want["long_activity_top|user:400|"+hh+"|"+m+" /items/:id"] = 6
		}
		want["long_activity_top|user:402|05|"+m+" /items/:id"] = 5
	}
	for _, hh := range []string{"02", "03", "04"} {
		want["long_activity_top|user:400|"+hh+"|POST /items/:id"] = 7
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("\n got %v\nwant %v", got, want)
	}
}

// 1 つの時に残す口は、多い順に longActivityTopEndpoints まで。
func TestLongActivityTopIsCapped(t *testing.T) {
	c := writeChecks()
	c.LongActivity = longActivityCfg()
	col := contentionCollector(t, c)
	rows := []map[string]string{}
	for i, p := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		n := fmt.Sprint(10 + i)
		rows = append(rows, map[string]string{"t": "2026-10-21 02:00:00.000", "ip": "198.51.100.40", activityHits: n, "a_n_ok": n, activityWrites: n, "user_kind": "user", "user_id": "400", activityWriteKey: "POST /" + p})
	}
	raw := []store.PartSpan{{Start: day21(2, 0, 0), Length: time.Hour, Rows: rows}}
	sink := &sinkRecorder{}
	if err := col.emitLongActivity(t.Context(), day21(0, 0, 0), day21(4, 0, 0), mergeWriteSpans(raw), raw, sink); err != nil {
		t.Fatal(err)
	}
	got := longMetrics(sink)
	if len(got) != 2+longActivityTopEndpoints || got["long_activity_hour|user:400|02"] != 91 || got["long_activity_top|user:400|02|POST /g"] != 16 || got["long_activity_top|user:400|02|POST /c"] != 12 {
		t.Fatal(got)
	}
}

// 書かなければ long_activity の日の値は無く、書いても、ほかの日の値は 1 つも変わらない (write_repeat を書いた設定でも)。
func TestLongActivityKeepsOtherMetrics(t *testing.T) {
	ev := longEvents()
	for name, base := range map[string]func() config.Checks{"contention": contentionChecks, "write_repeat": writeChecks} {
		on := base()
		on.LongActivity = longActivityCfg()
		with, without := collectWrite(t, on, ev, time.Hour).metrics(), collectWrite(t, base(), ev, time.Hour).metrics()
		own := 0
		for k, v := range with {
			if strings.Contains(k, "|long_activity_") {
				own++
				continue
			}
			if w, ok := without[k]; !ok || w != v {
				t.Errorf("%s: %s: long_activity あり %v、なし %v (%v)", name, k, v, w, ok)
			}
		}
		for k := range without {
			if _, ok := with[k]; !ok || strings.Contains(k, "|long_activity_") {
				t.Errorf("%s: %s: 書かないのにある・書いたら消えた", name, k)
			}
		}
		if own == 0 || len(without) < 20 {
			t.Errorf("%s: 比べになっていない (%d / %d)", name, own, len(without))
		}
	}
}

// 行の上限で切れた時は、読んだ時の印を 1 にする (書き込みの数は下限)。
func TestLongActivityTruncatedHour(t *testing.T) {
	c := contentionChecks()
	c.LongActivity = longActivityCfg()
	col := contentionCollector(t, c)
	parts := &memParts{}
	col.Parts = parts
	rows := []map[string]string{
		{"t": "2026-10-21 02:00:00.000", "ip": "198.51.100.40", activityHits: "30", "a_n_ok": "30", activityWrites: "22", "user_kind": "user", "user_id": "400", activityTrunc: "1"},
		{"t": "2026-10-21 02:00:00.000", "ip": "198.51.100.41", activityHits: "9", "a_n_ok": "9", activityWrites: "9", "user_kind": "user", "user_id": "400", activityTrunc: "1"},
		{"t": "2026-10-21 02:00:00.000", "ip": "198.51.100.42", activityHits: "50", "a_n_ok": "5", activityWrites: "50", "user_kind": "user", "user_id": "404", activityTrunc: "1"}, // 書き込みは通った数を超えない
		{"t": "2026-10-21 02:00:00.000", "ip": "198.51.100.43", activityHits: "50", "a_n_ok": "50", activityWrites: "50"},                                                           // 利用者の無い行
	}
	if err := parts.PutPart(t.Context(), "web", ActivityPartsQuery, day21(2, 0, 0), time.Hour, rows, 30); err != nil {
		t.Fatal(err)
	}
	sink := &sinkRecorder{}
	spans, err := parts.PartSpans(t.Context(), "web", ActivityPartsQuery, day21(0, 0, 0), day21(4, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if err := col.emitLongActivity(t.Context(), day21(0, 0, 0), day21(4, 0, 0), spans, spans, sink); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(longMetrics(sink)); got != "map[long_activity_hours_read|02:1 long_activity_hour|user:400|02:31]" {
		t.Fatal(got)
	}
}

// A の部品の行はログ由来の値 (ADR 0041)。どんな行からも: 日の値は形に合う key だけ (<種類>:<ID>|<時> か <時>)、値は線以上の有限の数で、IP を残さない。
func FuzzLongActivityRows(f *testing.F) {
	f.Add("2026-10-21 02:00:00.000", "198.51.100.40", "30", "30", "25", "user", "400", "", "POST /items/:id")
	f.Add("2026-10-21 02:59:59.999", "x", "1e400", "-1", "NaN", "user|x", "4 00", "1", "GET /a|b")
	f.Add("2026-10-21 02:00:00.000", "198.51.100.40", "30", "30", "25", "user", "400", "", "POST /items/198.51.100.40")
	f.Add("", "", "", "", "", "", "", "", "")
	keyRe := regexp.MustCompile(`^2026-10-21\|long_activity_(hour\|[a-z_]{1,32}:[A-Za-z0-9_-]{1,64}\|(?:[01][0-9]|2[0-3])|hours_read\|(?:[01][0-9]|2[0-3])|dropped\|hour|top\|[a-z_]{1,32}:[A-Za-z0-9_-]{1,64}\|(?:[01][0-9]|2[0-3])\|(?:POST|PUT|PATCH|DELETE) /[^|0-9 ]*)$`)
	f.Fuzz(func(t *testing.T, at, ip, n, ok, w, kind, id, trunc, ep string) {
		c := contentionChecks()
		c.LongActivity = longActivityCfg()
		col := contentionCollector(t, c)
		parts := &memParts{}
		rows := []map[string]string{{"t": at, "ip": ip, activityHits: n, "a_n_ok": ok, activityWrites: w, "user_kind": kind, "user_id": id, activityTrunc: trunc, activityWriteKey: ep}}
		if err := parts.PutPart(t.Context(), "web", ActivityPartsQuery, day21(2, 0, 0), time.Hour, rows, 30); err != nil {
			t.Fatal(err)
		}
		spans, _ := parts.PartSpans(t.Context(), "web", ActivityPartsQuery, day21(0, 0, 0), day21(4, 0, 0))
		sink := &sinkRecorder{}
		if err := col.emitLongActivity(t.Context(), day21(0, 0, 0), day21(4, 0, 0), spans, spans, sink); err != nil {
			t.Fatal(err)
		}
		for k, v := range sink.metrics() {
			if !keyRe.MatchString(k) || strings.Contains(k, "198.51.100") || !(v >= 0) || v > maxRequestCount {
				t.Fatalf("%q = %v", k, v)
			}
			if strings.Contains(k, "long_activity_hour|") && v < 20 {
				t.Fatalf("線に届かない時を残した: %q = %v", k, v)
			}
		}
	})
}
