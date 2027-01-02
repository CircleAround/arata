package cwlogs

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
	"github.com/CircleAround/arata/internal/watchlist"
)

// 見張りの一覧 (ADR 0166) の材料。値はすべて架空。

func listRow(id, target string, ops ...string) watchlist.Row {
	return watchlist.Row{ID: id, Target: target, Operations: ops, Severity: "high", From: day21(0, 0, 0).AddDate(0, 0, -3), Expires: day21(0, 0, 0).AddDate(0, 0, 3)}
}

func watchPlan(rows ...watchlist.Row) *WatchPlan {
	return &WatchPlan{Rows: rows, Endpoints: true, Anonymous: true, Mark: func(w string) bool { return w == "foreign" }, EndpointOf: func(words []string, ep string) string {
		if ep == "DELETE /orders/:id" && slices.Contains(words, "cancel") {
			return "cancel"
		}
		return ""
	}}
}

// watchText は読んだ行を「<id> <対象でないほうの主体> <操作> <最初>-<最後> <数>」の形で並べる。
func watchText(p *WatchPlan, in *watchOps) string {
	names := map[string]string{}
	for _, r := range p.Rows {
		names[r.MaterialKey()] = r.ID
	}
	hm := func(s int64) string { return time.Unix(s, 0).UTC().Format("15:04:05") }
	var out []string
	for o, n := range in.ops {
		out = append(out, fmt.Sprintf("%s %s %s %s %s-%s %.0f", names[o.Row], o.User, o.IP, o.Operation, hm(o.First), hm(o.Last), n))
	}
	for l, last := range in.logins {
		out = append(out, fmt.Sprintf("%s %s %s login %s-%s", names[l.Row], l.User, l.IP, hm(l.First), hm(last)))
	}
	for g := range in.gaps {
		out = append(out, "gap "+g.start.Format("15:04")+" "+g.reason)
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}

func TestReadWatch(t *testing.T) {
	const ip, del, upd = "203.0.113.1", "DELETE /orders/:id", "PUT /email"
	five := []map[string]string{
		directRow("42", ip, upd, "05:10:00.000", "05:12:00.000", "3", "a_n_ok", "2", activityWrite4xx, "1", AfterCol("email_change"), "2"),
		directRow("42", ip, del, "05:20:00.000", "05:20:00.000", "1", "a_n_pr", "1"),
		directRow("42", ip, "POST /notes", "05:30:00.000", "05:31:00.000", "4", "a_n_ok", "4"),
		directRow("42", ip, "POST /notes/new", "05:32:00.000", "05:32:00.000", "1", activityWrite4xx, "1"), // 断られた書き込みは数えない
		directRow("42", ip, "", "05:33:00.000", "05:33:00.000", "9", "a_n_ok", "9"),                        // 読むだけの要求
		directRow("43", ip, "POST /notes", "05:40:00.000", "05:40:00.000", "1", "a_n_ok", "1"),
		directRow("", ip, "POST /notes", "05:50:00.000", "05:50:00.000", "2", "a_n_ok", "2"), // 番号なし
		{"t": "2026-10-21 05:00:00.000", "a_t": "2026-10-21 05:05:00.000", "a_t2": "2026-10-21 05:06:00.000", activityHits: "1", "ip": ip, "a_akind": "user", "a_aid": "42", "a_avia": "password"},
		{"t": "2026-10-21 05:00:00.000", "a_t": "2026-10-21 05:07:00.000", "a_t2": "2026-10-21 05:07:00.000", activityHits: "1", "ip": ip, "a_akind": "user", "a_aid": "42", "a_avia": "reset"},
	}
	spans := directSpans(five, nil)
	for _, c := range []struct {
		name string
		row  watchlist.Row
		want string
	}{
		{"利用者: 細かい語だけに出す", listRow("w", "user:42", "write", "email_change", "cancel"), `w user:42 203.0.113.1 cancel 05:20:00-05:20:00 1
w user:42 203.0.113.1 email_change 05:10:00-05:12:00 2
w user:42 203.0.113.1 write 05:30:00-05:31:00 4`},
		{"利用者: write だけなら全部", listRow("w", "user:42", "write"), `w user:42 203.0.113.1 write 05:10:00-05:12:00 2
w user:42 203.0.113.1 write 05:20:00-05:20:00 1
w user:42 203.0.113.1 write 05:30:00-05:31:00 4`},
		{"送り元: 番号の無い書き込みも", listRow("w", "ip:203.0.113.1", "write", "foreign"), `w - 203.0.113.1 write 05:50:00-05:50:00 2
w user:42 203.0.113.1 login 05:05:00-05:06:00
w user:42 203.0.113.1 write 05:10:00-05:12:00 2
w user:42 203.0.113.1 write 05:20:00-05:20:00 1
w user:42 203.0.113.1 write 05:30:00-05:31:00 4
w user:43 203.0.113.1 write 05:40:00-05:40:00 1`},
		{"ログインの印: 再設定のログインは見ない", listRow("w", "user:42", "foreign"), `w user:42 203.0.113.1 login 05:05:00-05:06:00`},
		{"ほかの人は出ない", listRow("w", "user:99", "write", "foreign"), ``},
		{"種類の違う同じ番号は別人", listRow("w", "admin:42", "write"), ``},
	} {
		p := watchPlan(c.row)
		if got := watchText(p, readWatch(p, day21(0, 0, 0), day21(7, 0, 0), spans)); got != c.want {
			t.Errorf("%s:\n%s\n期待:\n%s", c.name, got, c.want)
		}
	}
	// 行の順を入れ替えても同じ
	rev := slices.Clone(five)
	slices.Reverse(rev)
	p := watchPlan(listRow("w", "ip:203.0.113.1", "write", "email_change", "foreign"))
	if a, b := watchText(p, readWatch(p, day21(0, 0, 0), day21(7, 0, 0), spans)), watchText(p, readWatch(p, day21(0, 0, 0), day21(7, 0, 0), directSpans(rev, nil))); a != b {
		t.Errorf("行の順で変わった:\n%s\n%s", a, b)
	}
}

// 最後の時刻の列の無いソースでは、2 件以上の行の最後を、部品の終わりまでと読む (期間の境を決めつけない)。
func TestReadWatchOpenEnd(t *testing.T) {
	five := []map[string]string{directRow("42", "203.0.113.1", "POST /notes", "05:30:00.000", "", "2", "a_n_ok", "2"), directRow("42", "203.0.113.1", "POST /notes/x", "05:31:00.000", "", "1", "a_n_ok", "1")}
	p := watchPlan(listRow("w", "user:42", "write"))
	if got := watchText(p, readWatch(p, day21(0, 0, 0), day21(7, 0, 0), directSpans(five, nil))); got != "w user:42 203.0.113.1 write 05:30:00-05:59:59 2\nw user:42 203.0.113.1 write 05:31:00-05:31:00 1" {
		t.Errorf("%s", got)
	}
}

// 切れた部品・口を読んでいない旧い部品・番号の無い書き込みを読んでいない旧い部品を、理由つきで残す。
func TestReadWatchGaps(t *testing.T) {
	spans := directSpans([]map[string]string{{"t": "2026-10-21 05:00:00.000", activityTrunc: "1"}}, nil)
	delete(spans[1].Rows[0], activityWriteRead)
	delete(spans[1].Rows[0], activityIPRead)
	p := watchPlan(listRow("w", "user:42", "write"))
	if got := watchText(p, readWatch(p, day21(0, 0, 0), day21(7, 0, 0), spans)); got != "gap 05:00 truncated\ngap 06:00 no_anonymous\ngap 06:00 no_endpoints" {
		t.Errorf("%s", got)
	}
	// 口も番号の無い書き込みも読まないソースでは、印が無いのはふつう
	p.Endpoints, p.Anonymous = false, false
	if got := watchText(p, readWatch(p, day21(0, 0, 0), day21(7, 0, 0), spans)); got != "gap 05:00 truncated" {
		t.Errorf("%s", got)
	}
}

// 材料は、期間に掛かる日だけに作る。作った印 (分) は、その日に読んだ部品の長さの和。
func TestEmitWatchBuiltDays(t *testing.T) {
	r := listRow("w", "user:42", "write")
	r.From = day21(5, 30, 0)
	c := &Collector{Watch: watchPlan(r)}
	c.src.ID = "web"
	spans := append([]store.PartSpan{{Start: day21(0, 0, 0).Add(-time.Hour), Length: time.Hour, Rows: []map[string]string{directRow("42", "203.0.113.1", "POST /notes", "05:30:00.000", "", "1", "a_n_ok", "1")}}}, directSpans(nil, nil)...)
	sink := &sinkRecorder{}
	if err := c.emitWatchlist(t.Context(), day21(0, 0, 0).AddDate(0, 0, -1), day21(7, 0, 0), spans, sink); err != nil {
		t.Fatal(err)
	}
	built := map[string]float64{}
	for k, v := range sink.metrics() {
		if strings.Contains(k, MetricWatchlistBuilt) {
			built[k] = v
		}
	}
	if len(built) != 1 || built["2026-10-21|"+MetricWatchlistBuilt+"|"+r.MaterialKey()] != 120 {
		t.Errorf("%v", built)
	}
	// 一覧が空なら、何も出さない
	c.Watch, sink = watchPlan(), &sinkRecorder{}
	if err := c.emitWatchlist(t.Context(), day21(0, 0, 0), day21(7, 0, 0), spans, sink); err != nil || len(sink.recs) != 0 {
		t.Errorf("%v %v", sink.recs, err)
	}
}

// A の行はログ由来 (ADR 0041)。守る規則: パニックしない・key は読み直せて元に戻る・対象の行だけ・操作は書いた語だけ・数は 1 以上で有限・
// 最初は最後を超えず部品の中・利用者と IP の両方を持つ key は期限のある表に置く。
func FuzzWatchRows(f *testing.F) {
	f.Add("2026-10-21 05:00:00.000", "2026-10-21 05:10:00.000", "2026-10-21 05:20:00.000", "203.0.113.1", "3", "user", "42", "2", "1", "PUT /email", "user", "42", "password")
	f.Add("2026-10-21 05:00:00.000", "1792548603000", "x", "203.0.113.1", "1e400", "", "", "NaN", "-1", "DELETE /orders/:id", "user", "4|2", "reset")
	f.Add("", "", "", "::ffff:203.0.113.1", "1", "user|x", "", "", "", "POST /a|b", "", "", "")
	f.Fuzz(func(t *testing.T, at, first, last, ip, n, kind, id, ok, after, ep, akind, aid, via string) {
		raw := map[string]string{"t": at, "a_t": first, "a_t2": last, "ip": ip, activityHits: n, "user_kind": kind, "user_id": id, "a_n_ok": ok, activityWrites: ok,
			AfterCol("email_change"): after, activityWriteKey: ep, "a_akind": akind, "a_aid": aid, "a_avia": via}
		c := &Collector{Watch: watchPlan(listRow("w1", "user:42", "email_change", "cancel", "write", "foreign"), listRow("w2", "ip:203.0.113.1", "write", "foreign"))}
		c.src.ID = "web"
		byKey := map[string]watchlist.Row{}
		for _, r := range c.Watch.Rows {
			byKey[r.MaterialKey()] = r
		}
		sink := &sinkRecorder{}
		if err := c.emitWatchlist(t.Context(), day21(0, 0, 0), day21(7, 0, 0), directSpans([]map[string]string{raw}, nil), sink); err != nil {
			t.Fatal(err)
		}
		for _, rec := range sink.recs {
			m := rec.(record.Metric)
			if err := checkUserIPKey(rec); err != nil {
				t.Fatal(err)
			}
			switch m.Metric {
			case MetricWatchlistOp:
				o, good := ParseWatchOp(m.Key)
				r := byKey[o.Row]
				if !good || o.Key() != m.Key || !slices.Contains(r.Operations, o.Operation) || o.Operation == "foreign" || !(m.Value >= 1) || m.Value > maxRequestCount ||
					r.User() != "" && o.User != r.User() || r.User() == "" && o.IP != r.IP().String() || o.First > o.Last || o.First < day21(5, 0, 0).Unix() || o.Last >= day21(6, 0, 0).Unix() {
					t.Fatalf("%q = %v", m.Key, m.Value)
				}
			case MetricWatchlistLogin:
				l, good := ParseWatchLogin(m.Key)
				if !good || l.Key() != m.Key || byKey[l.Row].ID == "" || m.Value < float64(l.First) || l.First < day21(5, 0, 0).Unix() || m.Value >= float64(day21(6, 0, 0).Unix()) {
					t.Fatalf("%q = %v", m.Key, m.Value)
				}
			}
		}
	})
}
