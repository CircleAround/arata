package cwlogs

import (
	"math"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/record"
)

// A の結果の行はログ由来 (ADR 0041)。読む関数と、部分の行から日の値を作る関数に任意の行を渡し、出す値の規則を確かめる。
func FuzzActivityRows(f *testing.F) {
	f.Add("2026-10-21 02:10:00.000", "198.51.100.7", "2", "1", "0", "user", "50", "withdrawn", "", "", "")
	f.Add("2026-10-21 04:00:00.000", "203.0.113.7", "1", "", "", "", "", "", "user", "60", "form")
	f.Add("2026-10-21 03:00:00.000", "fe80::1%eth0", "1e308", "1e308", "1e308", "user", "51", "active", "user", "a|b", "x y")
	f.Add("1700000000000", "::ffff:192.0.2.1", "NaN", "-1", "Inf", "User", "5 0", "with|drawn", "user", "61", "")
	f.Fuzz(func(t *testing.T, at, ip, n, ok, pr, kind, id, state, skind, sid, via string) {
		row := map[string]string{"t": at, "ip": ip, activityHits: n, "a_n_ok": ok, "a_n_pr": pr,
			"a_kind": kind, "a_id": id, "a_state": state, "a_skind": skind, "a_sid": sid, "signup_via": via}
		if r, good := readActivityRow(row); good {
			// 規則: 数は 1 以上の有限の値で上限で丸める。通った数は数を超えない。身元は形に合ったときだけ
			if !(r.n >= 1) || r.n > maxRequestCount || r.passed < 0 || r.passed > r.n {
				t.Fatalf("数 %+v", r)
			}
			if r.user != "" && (!ValidUserState(r.state) || r.state == "active" || strings.ContainsAny(r.user, "| ")) {
				t.Fatalf("身元 %+v", r)
			}
			if r.ip.IsValid() && (r.ip.Zone() != "" || r.ip.Is4In6()) {
				t.Fatalf("IP %v", r.ip)
			}
		}
		parts := &memParts{}
		col, _ := activityCollector(t, nil, parts, activityNow, record.KindHTTPUserActivity, record.KindHTTPSignup)
		h := time.Date(2026, 10, 21, 2, 0, 0, 0, time.UTC)
		// 同じ行を 2 つの時に置く (同じ ID の登録が 2 度出ても 1 件の規則も通す)
		if err := parts.PutParts(t.Context(), col.src.ID, ActivityPartsQuery, h, []map[string]string{row, row}, 0); err != nil {
			t.Fatal(err)
		}
		if err := parts.PutParts(t.Context(), col.src.ID, ActivityPartsQuery, h.Add(time.Hour), []map[string]string{row}, 0); err != nil {
			t.Fatal(err)
		}
		sink := &sinkRecorder{}
		if err := col.emitActivity(t.Context(), DayStart(h), h.Add(2*time.Hour), sink); err != nil {
			t.Fatal(err)
		}
		keyPart := regexp.MustCompile(`^[A-Za-z0-9_:.-]{0,200}$`)
		for _, rec := range sink.recs {
			m := rec.(record.Metric)
			if _, err := time.Parse(record.DateLayout, m.Date); err != nil {
				t.Fatalf("日 %q", m.Date)
			}
			// 規則: 値は有限で負でない。key の各部分は ID・状態・IP の形 (ログ由来の任意の文字列が key にならない)
			if math.IsNaN(m.Value) || math.IsInf(m.Value, 0) || m.Value < 0 {
				t.Fatalf("値 %+v", m)
			}
			for _, p := range strings.Split(m.Key, "|") {
				if !keyPart.MatchString(p) {
					t.Fatalf("key %q (%s)", m.Key, m.Metric)
				}
			}
			switch m.Metric {
			case MetricInactiveRequests, MetricInactivePassed, MetricInactiveFirst:
				ks := strings.Split(m.Key, "|")
				if len(ks) < 2 || !ValidUserState(ks[1]) || ks[1] == "active" {
					t.Fatalf("state の key %q", m.Key)
				}
				// IP の読めない行は、IP の部分を空にする (first_ip は無い)
				if m.Metric == MetricInactiveFirst && len(ks) == 3 && ks[2] != "" {
					if a, err := netip.ParseAddr(ks[2]); err != nil || a.String() != ks[2] {
						t.Fatalf("IP の key %q", m.Key)
					}
				}
			}
		}
		got := sink.metrics()
		for k, v := range got {
			if strings.Contains(k, "|"+MetricInactivePassed+"|") {
				if req := got[strings.Replace(k, "|"+MetricInactivePassed+"|", "|"+MetricInactiveRequests+"|", 1)]; v > req {
					t.Fatalf("通った数 %v が要求の数 %v を超える (%s)", v, req, k)
				}
			}
		}
	})
}
