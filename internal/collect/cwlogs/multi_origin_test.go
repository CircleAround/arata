package cwlogs

import (
	"context"
	"encoding/binary"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// 組織と国の判定の材料 (利用者ごとの 60 分の窓と IP。ADR 0129 の 3 節)。値はすべて架空。実 AWS には接続しない (cwlogstest.Sim)。

type memMultiWindows struct {
	days  map[string][]store.MultiWindowUser // <ソース>|<日>
	keeps []string
}

func (m *memMultiWindows) ReplaceMultiWindows(_ context.Context, source, date string, us []store.MultiWindowUser, keep string) error {
	if m.days == nil {
		m.days = map[string][]store.MultiWindowUser{}
	}
	m.days[source+"|"+date] = us
	m.keeps = append(m.keeps, keep)
	return nil
}

func originCollect(t *testing.T, ev []cwlogstest.Event, from, now time.Time, parts string, mw *memMultiWindows) map[string]float64 {
	t.Helper()
	sim := &cwlogstest.Sim{Events: ev}
	f := &cwlogstest.Fake{}
	f.On("as "+activityHits, sim.Response(nil))
	col, err := New(activitySource(), multiChecks(false), f)
	if err != nil {
		t.Fatal(err)
	}
	setParts(col, parts)
	col.Now = func() time.Time { return now }
	col.Parts = &memParts{}
	if mw != nil {
		col.MultiWindows = mw
	}
	col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true})
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: from, To: now}, sink); err != nil {
		t.Fatal(err)
	}
	return sink.metrics()
}

func windowIPs(u store.MultiWindowUser, i int) string {
	var out []string
	for _, ip := range u.IPs {
		if ip.Windows&(1<<i) != 0 {
			out = append(out, ip.IP)
		}
	}
	return strings.Join(out, " ")
}

// 最も多い窓 (7 か所) のほかに、別の 5 か所の窓があれば、どちらも残す (隠れた時間)。ほかの窓に丸ごと含まれる窓は残さない。
func TestCollectMultiWindows(t *testing.T) {
	var ev []cwlogstest.Event
	n := 0
	add := func(h, m int, ips ...string) {
		for i, ip := range ips {
			n++
			ev = append(ev, userReq(day21(h, m+i, 0), rid(n), "GET", "/items", ip, 200, "actor kind=user id=90")...)
		}
	}
	seven := []string{"10.1.0.1", "10.2.0.1", "10.3.0.1", "10.4.0.1", "10.5.0.1", "10.6.0.1", "10.7.0.1"}
	five := []string{"10.1.0.1", "10.2.0.1", "192.0.2.1", "198.51.100.1", "203.0.113.1"}
	add(2, 5, seven...)
	add(4, 5, five...)
	add(6, 5, seven[:4]...) // 02 時の窓に含まれる
	add(7, 5, seven[:2]...) // 2 か所: 残す数に届かない
	for _, parts := range []string{"", config.PartsQuarter} {
		mw := &memMultiWindows{}
		m := originCollect(t, ev, activityNow.Add(-time.Hour), activityNow, parts, mw)
		us := mw.days["web|2026-10-21"]
		if len(us) != 1 || us[0].User != "user:90" || us[0].Cut || len(us[0].Starts) != 2 {
			t.Fatalf("parts %q: %+v", parts, mw.days)
		}
		if got := windowIPs(us[0], 0); got != strings.Join(seven, " ") {
			t.Errorf("parts %q: 1 つ目 %q", parts, got)
		}
		if got := windowIPs(us[0], 1); got != strings.Join(five, " ") {
			t.Errorf("parts %q: 2 つ目 %q", parts, got)
		}
		// 書く日の 3 日前より前を消す
		if len(mw.keeps) == 0 || mw.keeps[len(mw.keeps)-1] != "2026-10-18" {
			t.Errorf("keep: %v", mw.keeps)
		}
		// 置き場所を渡さなければ (使わない設定)、何も残さず、日の値も同じ
		if off := originCollect(t, ev, activityNow.Add(-time.Hour), activityNow, parts, nil); !reflect.DeepEqual(m, off) {
			t.Errorf("parts %q: 日の値が変わった", parts)
		}
	}
}

// IP が 64 を超えたら、全部は残せなかった印を付ける。
func TestCollectMultiWindowsCut(t *testing.T) {
	var ev []cwlogstest.Event
	for i := 0; i < 65; i++ {
		ip := netip.AddrFrom4([4]byte{10, byte(i % 5), 0, byte(i)}).String()
		ev = append(ev, userReq(day21(2, i%50, 0), rid(i+1), "GET", "/items", ip, 200, "actor kind=user id=90")...)
	}
	mw := &memMultiWindows{}
	originCollect(t, ev, activityNow.Add(-time.Hour), activityNow, "", mw)
	if us := mw.days["web|2026-10-21"]; len(us) != 1 || !us[0].Cut || len(us[0].IPs) != maxWindowIPs {
		t.Fatalf("%+v", us)
	}
}

// 窓の選び方 (ADR 0041)。守る規則:
//   - 残した窓はどれも、残したほかの窓に含まれない。残さなかった窓は、残したどれかに含まれる (cut でなければ)
//   - 窓は MaxMultiWindows まで、IP は maxWindowIPs まで。どの IP も窓に 1 つはいる
func FuzzMaximalWindows(f *testing.F) {
	f.Add([]byte{7, 0, 3, 0, 56, 0, 7, 0})
	f.Add([]byte{255, 255, 1, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		var in []ipWindow
		for i := 0; i+1 < len(b) && i < 400; i += 2 {
			m := binary.LittleEndian.Uint16(b[i:])
			w := ipWindow{start: day21(0, 0, 0).Add(time.Duration(i) * time.Minute)}
			for k := 0; k < 16; k++ {
				if m&(1<<k) != 0 {
					w.ips = append(w.ips, netip.AddrFrom4([4]byte{10, byte(k), 0, byte(i % 7)}))
				}
			}
			if len(w.ips) > 0 {
				in = append(in, w)
			}
		}
		u := packWindows("user:1", in)
		if len(u.Starts) > store.MaxMultiWindows || len(u.IPs) > maxWindowIPs {
			t.Fatalf("上限: %d %d", len(u.Starts), len(u.IPs))
		}
		sets := make([][]string, len(u.Starts))
		for _, ip := range u.IPs {
			if ip.Windows == 0 || ip.Windows>>len(u.Starts) != 0 {
				t.Fatalf("窓の番号: %b", ip.Windows)
			}
			for i := range sets {
				if ip.Windows&(1<<i) != 0 {
					sets[i] = append(sets[i], ip.IP)
				}
			}
		}
		sub := func(a, b []string) bool {
			for _, x := range a {
				if !slices.Contains(b, x) {
					return false
				}
			}
			return true
		}
		if u.Cut {
			return
		}
		for i := range sets {
			for j := range sets {
				if i != j && sub(sets[i], sets[j]) {
					t.Fatalf("%v は %v に含まれる", sets[i], sets[j])
				}
			}
		}
		for _, w := range in {
			var l []string
			for _, a := range w.ips {
				l = append(l, a.String())
			}
			if !slices.ContainsFunc(sets, func(s []string) bool { return sub(l, s) }) {
				t.Fatalf("落とした窓 %v を含む窓が無い", l)
			}
		}
	})
}
