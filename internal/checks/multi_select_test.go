package checks

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/ipranges"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// user_multi_source の、収集が日の値に残す窓とチェックの判定の組 (ADR 0099・0104)。値はすべて架空。

const multiDay = "2026-10-21"

// multiWin は窓 1 つ (始まりと IP)。
type multiWin struct {
	at  time.Time
	ips []string
}

// wideOf は広い送り元の数。
func wideOf(ips []string) int {
	w := map[netip.Prefix]bool{}
	for _, ip := range ips {
		w[widePrefix(netip.MustParseAddr(ip))] = true
	}
	return len(w)
}

// memQuery はこのチェックが読む物だけを持つ、メモリの Query (ファズ用。SQLite を開くと遅い)。
type memQuery struct {
	store.Query
	metrics []record.Metric
	windows []store.MultiWindowUser
}

func (q memQuery) Metrics(_ context.Context, f store.MetricFilter) ([]record.Metric, error) {
	var out []record.Metric
	for _, m := range q.metrics {
		if m.Metric == f.Metric && m.Date >= f.From && m.Date <= f.To {
			out = append(out, m)
		}
	}
	return out, nil
}

func (q memQuery) MultiWindows(context.Context, string, string) ([]store.MultiWindowUser, error) {
	return q.windows, nil
}

func (q memQuery) IPUserDays(context.Context, string, string) ([]store.IPUserRow, error) {
	return nil, nil
}

// multiMetrics はソース source の user:1 の日の値。残す窓は、収集と同じ関数 (MultiCounter・MultiDay・MultiNewID) で選ぶ。created がゼロなら登録の行が無い。
func multiMetrics(u UserMultiSource, al *allowlist.List, source string, wins []multiWin, state bool, created time.Time) []record.Metric {
	var day cwlogs.MultiDay
	byStart := map[time.Time]multiWin{}
	for _, w := range wins {
		wide := wideOf(w.ips)
		if wide < config.MultiSourceStoreMin {
			continue
		}
		var kept []netip.Addr
		for _, ip := range w.ips[:min(len(w.ips), 20)] { // 日の値に残る IP の上限
			kept = append(kept, netip.MustParseAddr(ip))
		}
		n, _ := u.Counter(al).Count(kept, len(w.ips), wide)
		day = day.Add(cwlogs.MultiPick{Start: w.at, N: n, Wide: wide}, !created.IsZero() && cwlogs.MultiNewID(created, w.at, u.Config.NewWithinDuration()))
		byStart[w.at] = w
	}
	if len(byStart) == 0 {
		return nil
	}
	var out []record.Metric
	put := func(metric, key string, v float64) {
		out = append(out, record.Metric{Date: multiDay, Source: source, Metric: metric, Key: "user:1" + key, Value: v})
	}
	best := byStart[day.Best.Start]
	put(cwlogs.MetricMultiWide, "", float64(day.Best.Wide))
	put(cwlogs.MetricMultiDetail, "|hour", float64(best.at.Unix()))
	put(cwlogs.MetricMultiDetail, "|ips", float64(len(best.ips)))
	for _, ip := range best.ips[:min(len(best.ips), 20)] {
		put(cwlogs.MetricMultiIPs, "|"+ip, float64(best.at.Unix()))
	}
	if state {
		put(cwlogs.MetricMultiMarks, "|state", 1)
	}
	if day.NewID != nil {
		put(cwlogs.MetricMultiMarks, "|new_id", float64(created.Unix()))
		put(cwlogs.MetricMultiDetail, "|new_id_wide", float64(day.NewID.N))
		put(cwlogs.MetricMultiDetail, "|new_id_hour", float64(day.NewID.Start.Unix()))
	}
	return out
}

// multiFuzzPool はファズで使う 32 の IP: ふつうの送り元 (10.<0..11>)、source_ips (10.<24..31>)、中継の出口 (172.<16..25>)、同じ /16 の 2 つ目。
func multiFuzzPool() []string {
	var out []string
	add := func(a, b, d byte) { out = append(out, netip.AddrFrom4([4]byte{a, b, 0, d}).String()) }
	for n := byte(0); n < 12; n++ {
		add(10, n, 1)
	}
	for n := byte(24); n < 32; n++ {
		add(10, n, 1)
	}
	for n := byte(16); n < 26; n++ {
		add(172, n, 1)
	}
	add(10, 0, 2)
	add(172, 16, 2)
	return out
}

// multiFuzzInput はバイトの列から、2 つのソースの 3 つずつの窓を作る (下の 5 ビットが IP、上の 3 ビットが窓)。
func multiFuzzInput(b []byte, pool []string) map[string][]multiWin {
	hours := []int{2, 5, 9}
	out := map[string][]multiWin{}
	for _, src := range []string{"app", "app2"} {
		for _, h := range hours {
			out[src] = append(out[src], multiWin{at: time.Date(2026, 10, 21, h, 0, 0, 0, time.UTC)})
		}
	}
	for _, x := range b {
		slot := int(x>>5) % 6
		w := &out[[]string{"app", "app2"}[slot/3]][slot%3]
		if ip := pool[int(x&31)%len(pool)]; !slices.Contains(w.ips, ip) {
			w.ips = append(w.ips, ip)
		}
	}
	return out
}

// multiMarkMetrics は app の user:1 の印 N とアカウントの変更。
func multiMarkMetrics(n, change bool) []record.Metric {
	var out []record.Metric
	for k, on := range map[string]bool{"N": n, "email_change": change} {
		if on {
			out = append(out, record.Metric{Date: multiDay, Source: "app", Metric: cwlogs.MetricMultiMarks, Key: "user:1|" + k, Value: 1})
		}
	}
	return out
}

// 性質: 1 日のどれか 1 つの窓だけを渡したときの重大度より、全部の窓を渡したときの重大度は軽くならない。
func FuzzMultiSourceAnyWindow(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 32, 33, 34, 35, 36}, byte(1), byte(0))
	f.Add([]byte{0, 1, 2, 3, 4, 96, 97, 98, 99}, byte(2), byte(30))
	f.Add([]byte{0, 1, 2, 3, 32, 33, 34, 35, 36}, byte(32), byte(0))     // N だけ
	f.Add([]byte{0, 1, 2, 3, 96, 97, 98, 99, 100}, byte(32+64), byte(0)) // N とアカウントの変更
	f.Add([]byte{22, 23, 24, 25, 0, 33, 34, 35, 36}, byte(7), byte(3))
	ranges, err := ipranges.Parse(strings.NewReader(ipranges.Header + "\n#source\ticloud_relay\tfetched=2026-10-01\t2026-10-01\tegress-ip-ranges.csv\t" + strings.Repeat("a", 64) +
		"\nicloud_relay\tUS\t172.16.0.0/12\n"))
	if err != nil {
		f.Fatal(err)
	}
	base := UserMultiSource{Config: multiConfig("app", "app2"), Ranges: ranges}
	pool := multiFuzzPool()
	al, err := allowlist.Parse([]byte("source_ips:\n  - cidr: 10.24.0.0/13\n    note: 本社\n"))
	if err != nil {
		f.Fatal(err)
	}
	rank := map[Severity]int{"": 0, Medium: 1, High: 2, Critical: 3}
	f.Fuzz(func(t *testing.T, b []byte, flags, hours byte) {
		if len(b) == 0 || len(b) > 48 {
			return
		}
		u, list, state := base, (*allowlist.List)(nil), flags&2 != 0
		u.Config.RelayRanges = flags&1 != 0
		if flags&4 != 0 {
			list = al
		}
		if flags&8 != 0 {
			u.Config.CriticalWide = 3
		}
		var created time.Time
		if flags&16 != 0 {
			created = time.Date(2026, 10, 20, 0, 0, 0, 0, time.UTC).Add(time.Duration(hours%36) * time.Hour)
		}
		in := multiFuzzInput(b, pool)
		run := func(in map[string][]multiWin) Severity {
			var q memQuery
			for _, src := range []string{"app", "app2"} {
				ms := multiMetrics(u, list, src, in[src], state, created)
				// 印 N とアカウントの変更はその日の印 (窓に依らない。app だけに付ける)
				if len(ms) > 0 && src == "app" {
					ms = append(ms, multiMarkMetrics(flags&32 != 0, flags&64 != 0)...)
				}
				q.metrics = append(q.metrics, ms...)
			}
			obs, err := u.Evaluate(t.Context(), q, appWindow, list)
			if err != nil || len(obs) > 1 {
				t.Fatalf("%+v (%v)", obs, err)
			}
			if len(obs) == 0 {
				return ""
			}
			return obs[0].Severity
		}
		all := run(in)
		for src, wins := range in {
			for _, w := range wins {
				if one := run(map[string][]multiWin{src: {w}}); rank[all] < rank[one] {
					t.Fatalf("%s の 1 つの窓なら %q、全部なら %q", src, one, all)
				}
			}
		}
	})
}
