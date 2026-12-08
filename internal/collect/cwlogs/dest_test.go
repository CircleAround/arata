package cwlogs

import (
	"context"
	"math"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/ipranges"
	"github.com/CircleAround/arata/internal/record"
)

// 送り元ごとの宛先の数 (クエリ D。ADR 0117)。値はすべて架空 (宛先は 16 ビットの値だけ)。実 AWS には接続しない (cwlogstest.Sim)。

// destRegex は試しの設定。値の形を正規表現で絞らず (h=\w+)、arata の側の規則 (16 進 4 桁・入口の形) が効くことを確かめる。
// 勧める形 (`h=(?P<dest_h>[0-9a-f]{4})`) は ADR 0117 の 2 節と help ai の頁。
const destRegex = ` -- : \[[A-Za-z0-9_@-]{1,255}\] dest op=(?P<dest_op>\w+) h=(?P<dest_h>\w+)$`

// destNow は D を読む時刻。時 H は H + 1h + max_duration (60s) を過ぎてから読むので、04:03 では前の日の頭から 03:00 まで。
var destNow = time.Date(2026, 10, 21, 4, 3, 0, 0, time.UTC)

func destSource() config.Source {
	s := railsSource()
	s.Request.Dest = &config.RequestDest{Regex: destRegex}
	return s
}

func destChecks() config.Checks {
	c := checksCfg()
	c.DestFanout = config.DestFanout{Sources: []string{"web"}, Ops: []string{"reset_request", "confirm_resend", "login_failure"}}
	return c
}

func destLine(op, h string) string { return "dest op=" + op + " h=" + h }

func destCollector(t *testing.T, src config.Source, sim *cwlogstest.Sim, parts *memParts, at time.Time) (*Collector, *cwlogstest.Fake) {
	t.Helper()
	f := &cwlogstest.Fake{}
	f.On("as "+destCount, sim.Response(nil))
	col, err := New(src, destChecks(), f)
	if err != nil {
		t.Fatal(err)
	}
	col.Sleep = func(context.Context, time.Duration) error { return nil }
	col.Now = func() time.Time { return at }
	col.Parts = parts
	col.Select(map[record.Kind]bool{record.KindHTTPDest: true})
	return col, f
}

func TestDestQuery(t *testing.T) {
	p, err := ProfileFor(destSource())
	if err != nil {
		t.Fatal(err)
	}
	q, err := DestQuery(p, destSource().Request)
	if err != nil {
		t.Fatal(err)
	}
	(&cwlogstest.Sim{}).Rows(q.Query, destNow, destNow, nil) // 同じ一時フィールドを 2 度定義していない
	checkGolden(t, "dest_query.golden", q.Query+"\n")
	if q.Name != DestPartsQuery || len(q.Query) > UserQueryLen {
		t.Fatalf("name %q, len %d", q.Name, len(q.Query))
	}
	// 決定 (ADR 0117 の 4 節): D は利用者を読まない (actor・auth の行を parse しない)
	for _, no := range []string{"actor kind=", "rl_user", "auth result="} {
		if strings.Contains(q.Query, no) {
			t.Errorf("D が利用者を読む: %q", no)
		}
	}
	// request_lines でないソースは D を作らない
	if _, err := DestQuery(Profile{}, destSource().Request); err == nil {
		t.Fatal("request_lines でないプロファイルで作った")
	}
}

func destEvents() []cwlogstest.Event {
	n := 0
	var ev []cwlogstest.Event
	add := func(at time.Time, ip string, extra ...string) {
		n++
		ev = append(ev, userReq(at, rid(n), "POST", "/password", ip, 302, extra...)...)
	}
	at := func(d, h, m int) time.Time { return time.Date(2026, 10, d, h, m, 0, 0, time.UTC) }
	// 列挙の形: 1 つの送り元から 30 分で 8 つの宛先 (01:40〜02:10 で、正時をまたぐ)
	hs := []string{"0a01", "0a02", "0a03", "0a04", "0a05", "0a06", "0a07", "0a08"}
	for i, h := range hs {
		add(at(21, 1, 40).Add(time.Duration(i)*4*time.Minute), "203.0.113.7", destLine("reset_request", h))
	}
	// 同じ送り元が、同じ宛先に再送を混ぜる (宛先の数は増えない。要求の数は増える)
	add(at(21, 1, 41), "203.0.113.7", destLine("confirm_resend", "0a01"))
	// ふつうの本人: 同じ宛先への申し込みと再送 (宛先 1)
	add(at(21, 2, 0), "198.51.100.5", destLine("reset_request", "1b2c"))
	add(at(21, 2, 3), "198.51.100.5", destLine("confirm_resend", "1b2c"))
	// 同じ /24 の別の IP から少しずつ (まとまりで数える)
	add(at(21, 2, 20), "192.0.2.10", destLine("login_failure", "2c01"))
	add(at(21, 2, 21), "192.0.2.11", destLine("login_failure", "2c02"))
	add(at(21, 2, 22), "192.0.2.12", destLine("login_failure", "2c03"))
	// 数えない入口 (ops に無い) と、形の合わない値と、1 つの要求に 2 行
	add(at(21, 2, 30), "198.51.100.9", destLine("signup", "3d01"))
	add(at(21, 2, 31), "198.51.100.9", destLine("reset_request", "XYZW"))
	add(at(21, 2, 32), "198.51.100.9", destLine("reset_request", "3d02"), destLine("reset_request", "3d03"))
	// dest の行の無い要求は数えない
	add(at(21, 2, 33), "198.51.100.9")
	// 前の日の終わり
	add(at(20, 23, 50), "2001:db8:5::9", destLine("reset_request", "4e01"))
	add(at(20, 23, 55), "2001:db8:5::9", destLine("reset_request", "4e02"))
	return ev
}

func TestCollectDest(t *testing.T) {
	sim := &cwlogstest.Sim{Events: destEvents()}
	parts := &memParts{}
	col, f := destCollector(t, destSource(), sim, parts, destNow)
	if got := col.Yields(); !slices.Contains(got, record.KindHTTPDest) {
		t.Fatalf("D を選んだ収集の種類: %v", got)
	}
	if col.Queries()[DestPartsQuery] == "" {
		t.Fatalf("queries %v", col.Queries())
	}
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: destNow.Add(-24 * time.Hour), To: destNow}, sink); err != nil {
		t.Fatal(err)
	}
	if n := len(f.Queries()); n != 28 {
		t.Fatalf("queries = %d, want 28 (前の日の頭から 03:00 まで)", n)
	}
	for _, r := range sink.recs {
		if m := r.(record.Metric); m.From != record.KindHTTPDest {
			t.Fatalf("From = %q", m.From)
		}
	}
	m := sink.metrics()
	day, prev := "2026-10-21", "2026-10-20"
	unix := func(h, mi int) float64 { return float64(time.Date(2026, 10, 21, h, mi, 0, 0, time.UTC).Unix()) }
	want := map[string]float64{
		// 列挙: 01:40〜02:08 の 8 つは、01:00 の窓 (〜02:00) に 5、02:00 の窓に 3。窓は 1 時間の部品の格子 (正時)
		day + "|" + MetricDestWindowMax + "|203.0.113.7":                       5,
		day + "|" + MetricDestWindowAt + "|203.0.113.7":                        unix(1, 0),
		day + "|" + MetricDestWindowRequests + "|203.0.113.7":                  6,
		day + "|" + MetricDestWindowOp + "|203.0.113.7|reset_request":          5,
		day + "|" + MetricDestWindowOp + "|203.0.113.7|confirm_resend":         1,
		day + "|" + MetricDestWindowOpRequests + "|203.0.113.7|reset_request":  5,
		day + "|" + MetricDestWindowOpRequests + "|203.0.113.7|confirm_resend": 1,
		// まとまり: 3 つの IP から 3 つの宛先
		day + "|" + MetricDestGroupWindowMax + "|192.0.2.0/24": 3,
		day + "|" + MetricDestGroupWindowAt + "|192.0.2.0/24":  unix(2, 0),
		day + "|" + MetricDestGroupWindowIPs + "|192.0.2.0/24": 3,
		// 入口ごとの要求の数 (数える入口だけ)・数えない入口・形の合わない行・1 つの要求に 2 行
		day + "|" + MetricDestRequests + "|reset_request":  9,
		day + "|" + MetricDestRequests + "|confirm_resend": 2,
		day + "|" + MetricDestRequests + "|login_failure":  3,
		day + "|" + MetricDestOtherOp + "|":                1,
		day + "|" + MetricDestInvalid + "|":                1,
		day + "|" + MetricDestMulti + "|":                  1,
		day + "|" + MetricDestHours + "|":                  4,
		day + "|" + MetricDestTruncated + "|":              0,
		// 前の日: 宛先 2 の送り元は残す (下限 2)
		prev + "|" + MetricDestWindowMax + "|2001:db8:5::9": 2,
		prev + "|" + MetricDestHours + "|":                  24,
	}
	for k, v := range want {
		if got, ok := m[k]; !ok || got != v {
			t.Errorf("%s = %v (ok %v), want %v", k, got, ok, v)
		}
	}
	for k := range m {
		// 宛先 1 の送り元 (ふつうの本人) と、1 つずつの IP は残さない
		for _, ip := range []string{"198.51.100.5", "192.0.2.10", "198.51.100.9"} {
			if strings.HasSuffix(k, "|"+ip) || strings.Contains(k, "|"+ip+"|") {
				t.Errorf("下限より少ない送り元を残した: %s", k)
			}
		}
		// 宛先の値は日の値に入らない
		for _, h := range []string{"0a01", "1b2c", "2c01", "4e01"} {
			if strings.Contains(k, h) {
				t.Errorf("宛先の値が日の値に入った: %s", k)
			}
		}
	}
	// 同じ時刻にもう一度回しても、読んだ時を読み直さない
	col, f = destCollector(t, destSource(), sim, parts, destNow)
	if err := col.Collect(t.Context(), collect.Window{From: destNow.Add(-time.Hour), To: destNow}, &sinkRecorder{}); err != nil {
		t.Fatal(err)
	}
	if n := len(f.Queries()); n != 0 {
		t.Fatalf("読み直した: %d", n)
	}
	// dest_fanout に書いていないソースは D を流さない
	col, err := New(destSource(), checksCfg(), &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	col.Select(map[record.Kind]bool{record.KindHTTPDest: true})
	if col.destSelected() || col.Queries()[DestPartsQuery] != "" {
		t.Fatal("書いていないソースで D を流す")
	}
	// http_dest を求めない run は D を流さない (hourly の取得だけの run など)
	col, _ = destCollector(t, destSource(), sim, &memParts{}, destNow)
	col.Select(map[record.Kind]bool{record.KindHTTPAccess: true})
	if col.destSelected() {
		t.Fatal("求められていないのに流す")
	}
}

// 15 分の部品のソースでは、窓は 15 分の格子の上を滑る (ADR 0117 の 4 節。ADR 0101 の 2 節)。
func TestCollectDestQuarterGrid(t *testing.T) {
	src := destSource()
	src.Parts = config.PartsQuarter
	sim := &cwlogstest.Sim{Events: destEvents()}
	col, _ := destCollector(t, src, sim, &memParts{}, destNow)
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: destNow.Add(-24 * time.Hour), To: destNow}, sink); err != nil {
		t.Fatal(err)
	}
	m := sink.metrics()
	// 01:15 から 60 分の窓に 8 つ全部が入る (01:40〜02:08。01:30 の窓も 8 で、同じ最大なら早い方)
	if got := m["2026-10-21|"+MetricDestWindowMax+"|203.0.113.7"]; got != 8 {
		t.Fatalf("15 分の格子の最大 = %v, want 8: %v", got, m)
	}
	if got := m["2026-10-21|"+MetricDestWindowAt+"|203.0.113.7"]; got != float64(time.Date(2026, 10, 21, 1, 15, 0, 0, time.UTC).Unix()) {
		t.Fatalf("at = %v", got)
	}
}

// まとまりの数え方は engine が渡す (allowlist の source_ips・shared_sources・中継の出口は、まとまりにしない。ADR 0117 の 5 節)。
func TestCollectDestGroupHook(t *testing.T) {
	sim := &cwlogstest.Sim{Events: destEvents()}
	col, _ := destCollector(t, destSource(), sim, &memParts{}, destNow)
	col.DestGroup = func(ip netip.Addr, _ time.Time) (string, bool) {
		if ip == netip.MustParseAddr("192.0.2.11") {
			return "", false
		}
		return defaultDestGroup(ip, time.Time{})
	}
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: destNow.Add(-24 * time.Hour), To: destNow}, sink); err != nil {
		t.Fatal(err)
	}
	m := sink.metrics()
	if got := m["2026-10-21|"+MetricDestGroupWindowIPs+"|192.0.2.0/24"]; got != 2 {
		t.Fatalf("外した IP を数えた: %v", got)
	}
	if got := m["2026-10-21|"+MetricDestGroupWindowMax+"|192.0.2.0/24"]; got != 2 {
		t.Fatalf("max = %v", got)
	}
}

// 行の上限に当たった部品は日の値 dest_truncated に数える (少なめに数えた印)。
func TestCollectDestTruncated(t *testing.T) {
	sim := &cwlogstest.Sim{Events: destEvents()}
	f := &cwlogstest.Fake{}
	base := sim.Response(nil)
	f.On("as "+destCount, cwlogstest.Response{RowsFor: func(in *cwl.StartQueryInput) []map[string]string {
		rows := base.RowsFor(in)
		if len(rows) == 0 {
			return rows
		}
		out := make([]map[string]string, MaxRows)
		for i := range out {
			out[i] = rows[i%len(rows)]
		}
		return out
	}})
	col, err := New(destSource(), destChecks(), f)
	if err != nil {
		t.Fatal(err)
	}
	col.Sleep = func(context.Context, time.Duration) error { return nil }
	col.Now = func() time.Time { return destNow }
	col.Parts = &memParts{}
	col.Select(map[record.Kind]bool{record.KindHTTPDest: true})
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: destNow.Add(-24 * time.Hour), To: destNow}, sink); err != nil {
		t.Fatal(err)
	}
	if !col.DestTruncated() {
		t.Fatal("上限に当たったのに印が無い")
	}
	if got := sink.metrics()["2026-10-21|"+MetricDestTruncated+"|"]; got != 2 {
		t.Fatalf("truncated = %v, want 2 (01:00 と 02:00 の部品)", got)
	}
}

// D の結果の行はログ由来 (ADR 0041)。読む関数と日の値を作る関数に任意の行を渡し、出す値の規則を確かめる。
func FuzzDestRows(f *testing.F) {
	f.Add("2026-10-21 02:01:00.000", "203.0.113.7", "reset_request", "0a01", "1", "1", "1")
	f.Add("2026-10-21 02:01:00.000", "fe80::1%eth0", "reset_request", "0a01", "1", "1", "1")
	f.Add("1700000000000", "::ffff:192.0.2.1", "a|b", "0A01", "1e308", "NaN", "-1")
	f.Add("x", "2001:db8::1", "login_failure", "zzzz", "Inf", "2", "1.5")
	f.Add("2026-10-21 02:01:00.000", "192.0.2.1", "reset_request", "0a01 x", "3", "1", "1")
	f.Fuzz(func(t *testing.T, at, ip, op, h, n, lines, valid string) {
		row := map[string]string{"t": at, "ip": ip, "dest_op": op, "dest_h": h, destCount: n, rlDestLines: lines, rlDests: valid}
		ops := []string{"reset_request", "login_failure"}
		for _, d := range readDestRows([]map[string]string{row, row}, ops) {
			// 規則: 時刻は分、数は 1 以上で上限で丸めた整数、送り元はゾーンなし・IPv4 に写した形なし
			if !d.t.Equal(d.t.Truncate(time.Minute)) || !(d.n >= 1) || d.n > maxRequestCount || d.n != math.Floor(d.n) {
				t.Fatalf("行 %+v", d)
			}
			if !d.ip.IsValid() || d.ip.Zone() != "" || d.ip.Is4In6() {
				t.Fatalf("送り元 %+v", d)
			}
			switch d.state {
			case destValid:
				// 数える行は、数える入口と 16 進 4 桁の値だけ
				if !slices.Contains(ops, d.op) || !validDestHash(d.h) {
					t.Fatalf("数える行 %+v", d)
				}
			case destOtherOp:
				if slices.Contains(ops, d.op) || !config.ValidDestOp(d.op) || !validDestHash(d.h) {
					t.Fatalf("数えない入口 %+v", d)
				}
			case destInvalid, destMulti:
				if d.op != "" || d.h != "" {
					t.Fatalf("形の合わない行に値が残った %+v", d)
				}
			default:
				t.Fatalf("state %+v", d)
			}
		}
		days := destDays(readDestRows([]map[string]string{row}, ops), time.Hour, defaultDestGroup)
		for day, v := range days {
			if _, err := time.Parse(record.DateLayout, day); err != nil {
				t.Fatalf("日 %q", day)
			}
			// 規則: 日の値の key に宛先の値が入らない (送り元は netip の正規の形、まとまりは正規の /24・/64)
			for src, w := range v.ips {
				if a, err := netip.ParseAddr(src); err != nil || a.String() != src || w.max < destStoreMin || w.max > 1<<16 {
					t.Fatalf("送り元の key %q %+v", src, w)
				}
			}
			for g, w := range v.groups {
				if !ipranges.ValidSourceGroup(g) || strings.HasPrefix(g, "relay:") || w.ips < 2 || w.max < destStoreMin {
					t.Fatalf("まとまりの key %q %+v", g, w)
				}
			}
			for op := range v.requests {
				if !slices.Contains(ops, op) {
					t.Fatalf("入口の key %q", op)
				}
			}
		}
	})
}

func TestValidDestHash(t *testing.T) {
	for _, c := range []struct {
		h  string
		ok bool
	}{{"0a01", true}, {"ffff", true}, {"0A01", false}, {"0a0", false}, {"0a011", false}, {"0a0g", false}, {"", false}} {
		if validDestHash(c.h) != c.ok {
			t.Errorf("%q: want %v", c.h, c.ok)
		}
	}
}
