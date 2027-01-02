package cwlogs

import (
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// A の結果の行はログ由来 (ADR 0041)。読む関数と、部分の行から日の値を作る関数に任意の行を渡し、出す値の規則を確かめる。
func FuzzActivityRows(f *testing.F) {
	f.Add("2026-10-21 02:00:00.000", "1792548600000", "198.51.100.7", "2", "1", "0", "user", "50", "withdrawn", "", "", "", "", "")
	f.Add("2026-10-21 04:00:00.000", "", "203.0.113.7", "1", "", "", "", "", "", "user", "60", "form", "", "")
	f.Add("2026-10-21 03:00:00.000", "x", "fe80::1%eth0", "1e308", "1e308", "1e308", "user", "51", "active", "user", "a|b", "x y", "", "")
	f.Add("1700000000000", "-1", "::ffff:192.0.2.1", "NaN", "-1", "Inf", "User", "5 0", "with|drawn", "user", "61", "", "?", "")
	f.Add("2026-10-21 01:00:00.000", "1792544400000", "192.0.2.10", "5", "", "", "user", "42", "", "", "", "", "2026-06-01", "2026-05-01")
	f.Add("2026-10-21 01:00:00.000", "", "192.0.2.10", "5", "", "", "user", "42", "", "", "", "", "2026-1x-01", "2026-13-01")
	f.Fuzz(func(t *testing.T, at, first, ip, n, ok, pr, kind, id, state, skind, sid, via, prev, since string) {
		row := map[string]string{"t": at, "a_t": first, "ip": ip, activityHits: n, "a_n_ok": ok, "a_n_pr": pr,
			"user_kind": kind, "user_id": id, "user_state": state, "a_skind": skind, "a_sid": sid, "signup_via": via, "a_prev": prev, "a_since": since, activitySignup: prev, activitySignupSince: since,
			activityExempt: n,                                                                                                       // 除外の数 (ADR 0105) は件数と同じ値にして、通った数を超える値も読ませる
			activityWrites: n, AfterCol("outbound"): ok, AfterCol("link_change"): pr, AfterCol("account_update"): n, "a_n_other": n} // 書き込みと入口の種類の数 (ADR 0107)。知らない種類の列も混ぜる
		// v0.40.0 の形の部分の行 (利用者の列が a_kind・a_id・a_state) も同じ規則で読む (版をまたぐ互換)
		oldRow := map[string]string{"t": at, "ip": ip, activityHits: n, "a_n_ok": ok, "a_n_pr": pr,
			"a_kind": kind, "a_id": id, "a_state": state, "a_skind": skind, "a_sid": sid, "signup_via": via}
		if r, good := readActivityRow(oldRow); good && (r.seen || r.prev != "" || r.since != "" || r.user != "" && r.state == "") {
			t.Fatalf("旧い形の行をふつうの活動にした: %+v", r)
		}
		for _, in := range []map[string]string{row, oldRow} {
			r, good := readActivityRow(in)
			if !good {
				continue
			}
			// 規則: 数は 1 以上の有限の値で上限で丸める。通った数は数を超えない。身元は形に合ったときだけ
			if !(r.n >= 1) || r.n > maxRequestCount || r.passed < 0 || r.passed > r.n {
				t.Fatalf("数 %+v", r)
			}
			// 規則 (#406): 書き添えた登録の日は、読める日か空だけ
			for _, d := range []string{r.reg, r.regSince} {
				if _, err := time.Parse(record.DateLayout, d); d != "" && err != nil {
					t.Fatalf("登録の日 %q", d)
				}
			}
			// 規則 (ADR 0105): 除外の数は通った数を超えず、state の付いた行だけが持つ
			if r.exempt < 0 || r.exempt > r.passed || r.exempt > 0 && r.state == "" {
				t.Fatalf("除外 %+v", r)
			}
			// 規則 (ADR 0107): 書き込みと入口の種類の数は通った数を超えず、種類は決まった名前だけ
			if r.writes < 0 || r.writes > r.passed {
				t.Fatalf("書き込み %+v", r)
			}
			for k, v := range r.after {
				if !slices.Contains(config.AfterResetKinds, k) || !(v >= 1) || v > r.passed {
					t.Fatalf("入口の種類 %+v", r)
				}
			}
			if r.user != "" && (r.state != "" && (!ValidUserState(r.state) || r.state == "active") || strings.ContainsAny(r.user, "| ")) {
				t.Fatalf("身元 %+v", r)
			}
			// 規則: ふつうの活動は state の無い利用者だけ。書き添えの日は日付の形か、前の日の "" ("記録なし")・"?" だけ
			if r.seen && (r.user == "" || r.state != "") {
				t.Fatalf("活動 %+v", r)
			}
			for _, d := range []string{r.prev, r.since} {
				if _, err := time.Parse(record.DateLayout, d); err != nil && d != "" && !(d == "?" && d == r.prev) {
					t.Fatalf("書き添え %+v", r)
				}
			}
			// 規則: 分は時の中
			if h, ok := parseTime(at); ok && (r.t.Before(h.Truncate(time.Hour)) || !r.t.Before(h.Truncate(time.Hour).Add(time.Hour))) {
				t.Fatalf("分 %v が時 %v の外", r.t, h)
			}
			if r.ip.IsValid() && (r.ip.Zone() != "" || r.ip.Is4In6()) {
				t.Fatalf("IP %v", r.ip)
			}
		}
		parts := &memParts{}
		col, _ := activityCollector(t, nil, parts, activityNow, record.KindHTTPUserActivity, record.KindHTTPSignup)
		col.LastSeen = &memLastSeen{since: "2026-01-01"}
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
			case MetricInactiveSignals:
				// 規則: 印の組の key は決まった値だけ (ログ由来の値が key にならない)。数は 1 以上
				if m.Key != "D" || m.Value < 1 {
					t.Fatalf("印の組 %+v", m)
				}
			case MetricInactiveRequests, MetricInactivePassed, MetricInactivePassedExempt, MetricInactiveFirst:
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
			if strings.Contains(k, "|"+MetricInactivePassedExempt+"|") {
				if p := got[strings.Replace(k, "|"+MetricInactivePassedExempt+"|", "|"+MetricInactivePassed+"|", 1)]; !(v >= 1) || v > p {
					t.Fatalf("除外の数 %v が通った数 %v を超える (%s)", v, p, k)
				}
			}
		}
	})
}
