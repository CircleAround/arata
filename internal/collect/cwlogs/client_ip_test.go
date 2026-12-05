package cwlogs

import (
	"strings"
	"testing"
	"time"

	cwl "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/record"
)

// 止める案の IP を知るクエリ (ADR 0100 の 5 節)。clientRows の 02 時に、A の候補 (app_ios の道具の JA4、40 件) と
// B の束 (browser の t13d311100_eeeeeeeeeeee、120 + 30 件) がある。値はすべて架空。

type clientIPSetup struct {
	max     int
	allowed func(fp, family string, at time.Time) bool
}

func clientIPRows(in *cwl.StartQueryInput) []map[string]string {
	q := *in.QueryString
	switch {
	case strings.Contains(q, "cm_app_ios"):
		return []map[string]string{cwlogstest.Rows("ip", "203.0.113.7", "n", "30"), cwlogstest.Rows("ip", "2001:db8::5", "n", "10"), cwlogstest.Rows("ip", "not-an-ip", "n", "3")}
	case strings.Contains(q, "cm_browser"):
		return []map[string]string{cwlogstest.Rows("ip", "198.51.100.9", "n", "140"), cwlogstest.Rows("ip", "::ffff:192.0.2.4", "n", "10")}
	}
	return nil
}

func clientIPCollector(t *testing.T, parts *memParts, s clientIPSetup) (*sinkRecorder, *cwlogstest.Fake) {
	t.Helper()
	f := &cwlogstest.Fake{}
	f.On("ja4Fingerprint as ja4", cwlogstest.Response{RowsFor: clientRows})
	f.On("stats count(*) as n by ip", cwlogstest.Response{RowsFor: clientIPRows})
	checks := clientChecks()
	checks.ClientMismatch.MaxIPLookups = s.max
	col, err := New(wafSource(), checks, f)
	if err != nil {
		t.Fatal(err)
	}
	col.Now = func() time.Time { return clientNow }
	col.Parts = parts
	col.ClientAllowed = s.allowed
	col.Select(map[record.Kind]bool{record.KindWAFClient: true})
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: clientNow.Add(-3 * time.Hour), To: clientNow}, sink); err != nil {
		t.Fatal(err)
	}
	return sink, f
}

func ipQueries(f *cwlogstest.Fake) []*cwl.StartQueryInput {
	var out []*cwl.StartQueryInput
	for _, in := range f.Started {
		if strings.Contains(*in.QueryString, "stats count(*) as n by ip") {
			out = append(out, in)
		}
	}
	return out
}

// 道具の束 (a 部と b 部)。A も B も束で引く (ADR 0100 の追記)。
const ja4ToolAB = "t13d311100_eeeeeeeeeeee"

func TestClientIPLookup(t *testing.T) {
	parts := &memParts{}
	sink, f := clientIPCollector(t, parts, clientIPSetup{max: 6})
	qs := ipQueries(f)
	if len(qs) != 2 {
		t.Fatalf("%d lookups", len(qs))
	}
	h2 := time.Date(2026, 10, 21, 2, 0, 0, 0, time.UTC)
	for _, in := range qs {
		// 引くのはその組の件数の最も多い時の 1 時間だけ。JA4 と名乗りの組で絞る
		if time.Unix(*in.StartTime, 0).UTC() != h2 || !strings.Contains(*in.QueryString, `filter action = "ALLOW" and ja4Fingerprint in [`) ||
			!strings.Contains(*in.QueryString, "| filter ispresent(cm_") || !strings.Contains(*in.QueryString, "| limit 20") {
			t.Fatalf("%s", *in.QueryString)
		}
	}
	// A は先に引く (high を先に)。B は束ねた JA4 の集合で引く
	if !strings.Contains(*qs[0].QueryString, `ja4Fingerprint in ["`+ja4Tool+`"]`) || !strings.Contains(*qs[0].QueryString, "cm_app_ios") ||
		!strings.Contains(*qs[1].QueryString, `ja4Fingerprint in ["`+ja4ToolC2+`", "`+ja4Tool+`"]`) {
		t.Fatalf("%s\n%s", *qs[0].QueryString, *qs[1].QueryString)
	}
	day := "2026-10-21"
	got := sink.metrics()
	want := map[string]float64{
		day + "|" + MetricClientIP + "|app_ios|" + ja4ToolAB + "|203.0.113.7":        30,
		day + "|" + MetricClientIP + "|app_ios|" + ja4ToolAB + "|2001:db8::5":        10,
		day + "|" + MetricClientIP + "|browser|t13d311100_eeeeeeeeeeee|198.51.100.9": 140,
		day + "|" + MetricClientIP + "|browser|t13d311100_eeeeeeeeeeee|192.0.2.4":    10, // IPv4 を写した IPv6 は IPv4 に
		day + "|" + MetricClientIPHour + "|app_ios|" + ja4ToolAB:                     float64(h2.Unix()),
		day + "|" + MetricClientIPHour + "|browser|t13d311100_eeeeeeeeeeee":          float64(h2.Unix()),
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %v want %v", k, got[k], v)
		}
	}
	for k := range got {
		if strings.Contains(k, "not-an-ip") {
			t.Fatalf("invalid IP in a key: %s", k)
		}
	}
	// 次の run は、引いた組を引き直さない (日の値は部品から作り直す)
	sink, f = clientIPCollector(t, parts, clientIPSetup{max: 6})
	if n := len(ipQueries(f)); n != 0 {
		t.Fatalf("looked up again: %d", n)
	}
	_ = sink
}

// 上限を超えた組は引かず、印 (client_ip_skipped) を残す。allowlist の (JA4, 系統) は束から外して引く。
func TestClientIPLookupBudgetAndAllowlist(t *testing.T) {
	sink, f := clientIPCollector(t, &memParts{}, clientIPSetup{max: 1})
	if n := len(ipQueries(f)); n != 1 {
		t.Fatalf("%d lookups", n)
	}
	got := sink.metrics()
	if got["2026-10-21|"+MetricClientIPSkipped+"|browser|t13d311100_eeeeeeeeeeee"] != 1 || got["2026-10-21|"+MetricClientIPHour+"|app_ios|"+ja4ToolAB] == 0 {
		t.Fatalf("%v", got)
	}
	allowed := func(fp, family string, _ time.Time) bool { return fp == ja4Tool && family == "browser" }
	_, f = clientIPCollector(t, &memParts{}, clientIPSetup{max: 6, allowed: allowed})
	qs := ipQueries(f)
	if len(qs) != 2 || !strings.Contains(*qs[1].QueryString, `ja4Fingerprint in ["`+ja4ToolC2+`"]`) {
		t.Fatalf("%d %v", len(qs), qs)
	}
}

// 守る規則: パニックしない。読めた IP は netip の正規の形 (IPv4 を写した IPv6 は IPv4、zone なし)、件数は 1 以上の有限の整数。
func FuzzReadClientIPRow(f *testing.F) {
	for _, s := range [][2]string{{"203.0.113.7", "3"}, {"::ffff:192.0.2.4", "1e400"}, {"fe80::1%eth0", "2"}, {"x", "NaN"}, {"2001:DB8::1", "-1"}} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, ip, n string) {
		a, v, ok := readClientIPRow(map[string]string{"ip": ip, "n": n})
		if !ok {
			return
		}
		if !a.IsValid() || a.Zone() != "" || a.Is4In6() || v < 1 || v != float64(int64(v)) {
			t.Fatalf("%v %v from %q %q", a, v, ip, n)
		}
	})
}

// JA4 の形でない値は文に入れない (ストアの部分の行もログ由来の値)。
func TestClientIPQueryRejectsInvalidJA4(t *testing.T) {
	p, _ := ProfileFor(wafSource())
	f := clientChecks().ClientMismatch.Families[1]
	for _, fps := range [][]string{nil, {`t13d311100_eeeeeeeeeeee_ffffffffffff"] or 1=1 | fields x`}, {ja4Tool, "x"}} {
		if _, err := ClientIPQuery(p, clientChecks(), f, fps); err == nil {
			t.Fatalf("%q", fps)
		}
	}
}
