package cwlogs

import (
	"math"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// 印 R (再設定の後の利用)・N (認証の行なしの復帰) と組 (ADR 0098 の 2 節。3 段目の後半)。値はすべて架空。実 AWS には接続しない (cwlogstest.Sim)。

func signalSource() config.Source {
	src := activitySource()
	src.Request.Auth = &config.RequestAuth{Regex: authRegex}
	return src
}

func signalEvents() []cwlogstest.Event {
	var ev []cwlogstest.Event
	n := 0
	add := func(at time.Time, ip string, extra ...string) {
		n++
		ev = append(ev, userReq(at, rid(n), "GET", "/items", ip, 200, extra...)...)
	}
	// 70: 休眠のアカウントを再設定し、10 分後に別の送り元から使う (R+D)
	add(day21(2, 10, 0), "198.51.100.30", "auth result=success kind=user id=70 via=reset")
	add(day21(2, 20, 0), "198.51.100.31", "actor kind=user id=70")
	// 71: 同じ送り元が 1 時間の中に 2 つ目の id を再設定する (R。送り元は 2 つの id を再設定した)
	add(day21(2, 15, 0), "198.51.100.30", "auth result=success kind=user id=71 via=reset")
	add(day21(2, 40, 0), "198.51.100.32", "actor kind=user id=71")
	// 代わりの再設定 (by の付いた auth) は数えない
	add(day21(2, 50, 0), "198.51.100.30", "auth result=success kind=user id=76 via=reset by=staff:5")
	add(day21(2, 55, 0), "198.51.100.33", "actor kind=user id=76")
	// 72: 休眠のアカウントが auth の行なしに戻る (N+D)
	add(day21(3, 0, 0), "192.0.2.50", "actor kind=user id=72")
	// 73: 休眠のアカウントがログインしてから使う (D だけ)
	add(day21(3, 50, 0), "192.0.2.51", "auth result=success kind=user id=73 via=password")
	add(day21(4, 5, 0), "192.0.2.51", "actor kind=user id=73")
	// 74: 2 日空けて auth の行なしに戻る (N だけ)
	add(day21(5, 0, 0), "192.0.2.52", "actor kind=user id=74")
	// 75: 再設定の後、窓 (1h) を過ぎてから使う (印なし)
	add(day21(6, 0, 0), "192.0.2.53", "auth result=success kind=user id=75 via=reset")
	add(day21(7, 30, 0), "192.0.2.53", "actor kind=user id=75")
	// 登録と、その後の最初の利用 (60 は別の送り元、61 は同じ送り元、62 は使わない)。作ったばかりの ID は休眠にしない
	add(day21(4, 0, 0), "203.0.113.7", "signup result=success kind=user id=60 via=form")
	add(day21(4, 1, 0), "203.0.113.7", "signup result=success kind=user id=61 via=form")
	add(day21(4, 2, 0), "203.0.113.7", "signup result=success kind=user id=62 via=form")
	add(day21(4, 30, 0), "198.51.100.40", "actor kind=user id=60")
	add(day21(4, 45, 0), "203.0.113.7", "actor kind=user id=61")
	return ev
}

func TestActivityQueryAuth(t *testing.T) {
	col, err := New(signalSource(), activityChecks(), &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	q, err := ActivityQuery(col.prof, nil)
	if err != nil {
		t.Fatal(err)
	}
	(&cwlogstest.Sim{}).Rows(q.Query, now, now, nil)
	for _, want := range []string{
		"| filter not ispresent(auth_by_id)",
		`| fields concat(coalesce(auth_result, ""), " ", coalesce(auth_via, ""), " ", coalesce(auth_kind, ""), " ", coalesce(auth_id, "")) as a_au`,
		"| parse a_au /^success (?<a_avia>[a-z_]{1,32})? (?<a_akind>[a-z_]{1,32}) (?<a_aid>[A-Za-z0-9_-]{1,64})$/",
		"| fields coalesce(user_id, a_aid, a_sid) as a_any",
		"| fields coalesce(user_state, a_sid, a_aid) as a_m",
		"min(rl_first) as a_t, max(rl_first) as a_t2",
		"by t, ip, user_kind, user_id, user_state, a_akind, a_aid, a_avia, a_skind, a_sid, signup_via",
	} {
		if !strings.Contains(q.Query, want) {
			t.Errorf("A に %q が無い:\n%s", want, q.Query)
		}
	}
	if len(q.Query) > UserQueryLen {
		t.Fatalf("len %d", len(q.Query))
	}
}

func TestCollectActivitySignals(t *testing.T) {
	sim := &cwlogstest.Sim{Events: signalEvents()}
	parts := &memParts{}
	f := &cwlogstest.Fake{}
	f.On("as "+activityHits, sim.Response(nil))
	col, err := New(signalSource(), activityChecks(), f)
	if err != nil {
		t.Fatal(err)
	}
	col.Now = func() time.Time { return activityNow }
	col.Parts = parts
	col.LastSeenRetentionDays = 400
	col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true, record.KindHTTPSignup: true})
	col.LastSeen = &memLastSeen{since: "2026-01-01", prev: map[string]string{}, last: map[string]string{
		"user:70": "2026-05-01", "user:71": "2026-10-20", "user:72": "2026-03-01", "user:73": "2026-04-01", "user:74": "2026-10-19", "user:75": "2026-10-20", "user:76": "2026-10-20"}}
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: activityNow.Add(-time.Hour), To: activityNow}, sink); err != nil {
		t.Fatal(err)
	}
	day := "2026-10-21"
	u := func(h, m int) float64 { return float64(day21(h, m, 0).Unix()) }
	date := func(d string) float64 { v, _ := time.Parse(record.DateLayout, d); return float64(v.Unix()) }
	want := map[string]float64{
		// 組の数 (その組だけを持った利用者の数)。60・61 は作ったばかりなので数えない
		day + "|" + MetricInactiveSignals + "|R+D": 1,
		day + "|" + MetricInactiveSignals + "|R":   1,
		day + "|" + MetricInactiveSignals + "|N+D": 1,
		day + "|" + MetricInactiveSignals + "|D":   1,
		day + "|" + MetricInactiveSignals + "|N":   1,
		// X をチェックの側で決める候補 (R のある利用者と N+D)
		day + "|" + MetricSignalUsers + "|user:70|R+D":                           u(2, 10),
		day + "|" + MetricSignalUsers + "|user:71|R":                             u(2, 15),
		day + "|" + MetricSignalUsers + "|user:72|N+D":                           u(3, 0),
		day + "|" + MetricSignalIPs + "|user:70|reset|198.51.100.30":             u(2, 10),
		day + "|" + MetricSignalIPs + "|user:70|use|198.51.100.31":               u(2, 20),
		day + "|" + MetricSignalIPs + "|user:71|reset|198.51.100.30":             u(2, 15),
		day + "|" + MetricSignalIPs + "|user:71|use|198.51.100.32":               u(2, 40),
		day + "|" + MetricSignalIPs + "|user:72|use|192.0.2.50":                  u(3, 0),
		day + "|" + MetricSignalPrev + "|user:70":                                date("2026-05-01"),
		day + "|" + MetricSignalPrev + "|user:72":                                date("2026-03-01"),
		day + "|" + MetricResetIPs + "|198.51.100.30":                            2,
		day + "|" + MetricSignupWindowUse + "|203.0.113.7|user:60|198.51.100.40": u(4, 30),
		day + "|" + MetricSignupWindowUse + "|203.0.113.7|user:61|203.0.113.7":   u(4, 45),
	}
	m := sink.metrics()
	for k, w := range want {
		if got, ok := m[k]; !ok || got != w {
			t.Errorf("%s = %v (ok %v), want %v", k, got, ok, w)
		}
	}
	for k := range m {
		if strings.Contains(k, "|"+MetricSignalUsers+"|") || strings.Contains(k, "|"+MetricSignalIPs+"|") || strings.Contains(k, "|"+MetricSignalPrev+"|") ||
			strings.Contains(k, "|"+MetricInactiveSignals+"|") || strings.Contains(k, "|"+MetricSignupWindowUse+"|") || strings.Contains(k, "|"+MetricResetIPs+"|") {
			if _, ok := want[k]; !ok {
				t.Errorf("余分な値 %s = %v", k, m[k])
			}
		}
	}
}

// A の auth の列と、R・N の組み立てはログ由来の値を読む (ADR 0041)。任意の行から出す値の規則を確かめる。
func FuzzActivitySignals(f *testing.F) {
	f.Add("2026-10-21 02:00:00.000", "1792548600000", "1792549200000", "198.51.100.30", "user", "70", "reset", "70", "2026-05-01")
	f.Add("2026-10-21 02:00:00.000", "1792549200000", "1792548600000", "198.51.100.30", "user", "none", "password", "71", "")
	f.Add("2026-10-21 02:00:00.000", "x", "-1", "::ffff:192.0.2.1", "User", "a|b", "re set", "7 2", "?")
	f.Add("1700000000000", "1e308", "NaN", "fe80::1%eth0", "user", "72", "", "72", "2026-13-01")
	f.Fuzz(func(t *testing.T, at, first, last, ip, akind, aid, avia, uid, prev string) {
		auth := map[string]string{"t": at, "a_t": first, "a_t2": last, "ip": ip, activityHits: "1", "a_akind": akind, "a_aid": aid, "a_avia": avia}
		r, ok := readActivityRow(auth)
		if ok {
			// 規則: 最後の分は最初の分より前にならず、同じ時の中。auth の相手は形に合い none でないときだけ、手段は相手のあるときだけ
			if r.tLast.Before(r.t) || !r.tLast.Truncate(time.Hour).Equal(r.t.Truncate(time.Hour)) {
				t.Fatalf("分 %v %v", r.t, r.tLast)
			}
			if r.auth != "" {
				k, id, _ := strings.Cut(r.auth, ":")
				if !ValidUserKind(k) || !ValidUserID(id) || id == "none" {
					t.Fatalf("auth %q", r.auth)
				}
			} else if r.authVia != "" {
				t.Fatalf("相手の無い手段 %+v", r)
			}
		}
		use := map[string]string{"t": at, "a_t": last, "ip": ip, activityHits: "2", "user_kind": "user", "user_id": uid, "a_prev": prev, "a_since": "2026-01-01"}
		parts := &memParts{}
		col, err := New(signalSource(), activityChecks(), &cwlogstest.Fake{})
		if err != nil {
			t.Fatal(err)
		}
		col.Parts = parts
		col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true, record.KindHTTPSignup: true})
		h := time.Date(2026, 10, 21, 2, 0, 0, 0, time.UTC)
		reset := map[string]string{"t": "2026-10-21 02:00:00.000", "ip": ip, activityHits: "1", "a_akind": "user", "a_aid": uid, "a_avia": "reset"}
		if err := parts.PutParts(t.Context(), col.src.ID, ActivityPartsQuery, h, []map[string]string{reset, auth, use}, 0); err != nil {
			t.Fatal(err)
		}
		sink := &sinkRecorder{}
		if err := col.emitActivity(t.Context(), DayStart(h), h.Add(time.Hour), sink); err != nil {
			t.Fatal(err)
		}
		combos := map[string]bool{"R": true, "N": true, "D": true, "R+N": true, "R+D": true, "N+D": true, "R+N+D": true}
		for _, rec := range sink.recs {
			m := rec.(record.Metric)
			if math.IsNaN(m.Value) || math.IsInf(m.Value, 0) || m.Value < 0 {
				t.Fatalf("値 %+v", m)
			}
			ks := strings.Split(m.Key, "|")
			switch m.Metric {
			case MetricInactiveSignals:
				// 規則: 組の key は R・N・D の決まった並びだけ。X は収集の側では付けない
				if !combos[m.Key] {
					t.Fatalf("組 %q", m.Key)
				}
			case MetricSignalUsers:
				// 規則: 候補は R のある組か N+D (ほかの組はチェックに渡さない)
				if len(ks) != 2 || !validUserKey(ks[0]) || !combos[ks[1]] || !strings.HasPrefix(ks[1], "R") && ks[1] != "N+D" {
					t.Fatalf("候補 %q", m.Key)
				}
			case MetricSignalIPs, MetricResetIPs:
				addr := ks[len(ks)-1]
				if a, err := netip.ParseAddr(addr); err != nil || a.String() != addr || a.Zone() != "" {
					t.Fatalf("送り元 %q", m.Key)
				}
				if m.Metric == MetricSignalIPs && (len(ks) != 3 || !validUserKey(ks[0]) || ks[1] != "reset" && ks[1] != "use") {
					t.Fatalf("送り元の key %q", m.Key)
				}
				if m.Metric == MetricResetIPs && m.Value < 2 {
					t.Fatalf("再設定の数 %+v", m)
				}
			}
		}
	})
}

func validUserKey(s string) bool {
	k, id, ok := strings.Cut(s, ":")
	return ok && ValidUserKind(k) && ValidUserID(id)
}
