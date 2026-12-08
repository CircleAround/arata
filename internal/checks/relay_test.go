package checks

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/ipranges"
	"github.com/CircleAround/arata/internal/store"
)

// 中継の出口 (ADR 0104)。値はすべて架空 (中継の範囲は私用の範囲を借りる)。
//   - 192.0.2.0/25: aws ap-northeast-1、198.51.100.0/24: azure (cloudTable と同じ)
//   - 10.0.0.0/8: icloud_relay JP、172.16.0.0/12: icloud_relay US、2001:db8:e::/48: icloud_relay JP
//   - 172.16.0.0/16: aws us-east-1 (中継の出口がクラウドの範囲にもある場合)
func relayTable(t testing.TB) *ipranges.Table {
	t.Helper()
	sha := strings.Repeat("a", 64)
	tb, err := ipranges.Parse(strings.NewReader(ipranges.Header + "\n" +
		"#source\taws\tsyncToken=1\t2026-10-01\tip-ranges.json\t" + sha + "\n" +
		"#source\tazure\tchangeNumber=1\t2026-10-01\tServiceTags_Public_20261001.json\t" + sha + "\n" +
		"#source\ticloud_relay\tfetched=2026-10-01\t2026-10-01\tegress-ip-ranges.csv\t" + sha + "\n" +
		"aws\tap-northeast-1\t192.0.2.0/25\n" +
		"aws\tus-east-1\t172.16.0.0/16\n" +
		"azure\t\t198.51.100.0/24\n" +
		"icloud_relay\tJP\t10.0.0.0/8\n" +
		"icloud_relay\tUS\t172.16.0.0/12\n" +
		"icloud_relay\tJP\t2001:db8:e::/48\n"))
	if err != nil {
		t.Fatal(err)
	}
	return tb
}

// user_multi_source の relay_ranges: 同じ中継の事業者の出口は、まとめて 1 つの広い送り元として数える。
func TestUserMultiSourceRelay(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d := "2026-10-21"
	h := func(hh int) time.Time { return time.Date(2026, 10, 21, hh, 0, 0, 0, time.UTC) }
	// 5 つの広い送り元のうち 4 つが中継の出口 (10.1/16・10.2/16・10.3/16・172.16/16): まとめると 2 で、報告しない
	relay4 := []string{"10.1.0.5", "10.2.0.5", "10.3.0.5", "172.16.0.6", "192.168.0.4"}
	putMulti(m, d, "app", "user:90", multiSeed{wide: 5, hour: h(2), ips: relay4})
	// 中継の出口 2 つ + ふつうの送り元 5 つ: 7 → 6 (high のまま)
	mixed := []string{"10.1.0.5", "10.2.0.5", "192.168.0.4", "192.0.2.10", "198.51.100.2", "203.0.113.1", "2001:db8:1::1"}
	putMulti(m, d, "app", "user:91", multiSeed{wide: 7, hour: h(3), ips: mixed})
	// IP を全部は残していない (IP 21、残したのは 5): 残した IP のうち中継だけの /16 (4 つ) を引き、事業者の数 (1) を足す。9 → 6
	putMulti(m, d, "app", "user:92", multiSeed{wide: 9, hour: h(4), ips: relay4})
	m.put(d, "app", "multi_source_detail", "user:92|ips", 21)

	on := multiConfig("app")
	on.RelayRanges = true
	obs := evaluate(t, UserMultiSource{Config: on, Ranges: relayTable(t)}, st, nil)
	if got := keysOf(obs); got != "user:91|2026-10-21,user:92|2026-10-21" {
		t.Fatalf("obs: %s", got)
	}
	o := obs["user:91|2026-10-21"]
	if o.Severity != High || o.Data["wide_sources"] != 6 || o.Data["wide_sources_raw"] != 7 {
		t.Fatalf("%+v", o.Data)
	}
	rs, ok := o.Data["relay_sources"].(map[string]map[string]int)
	if !ok || rs[ipranges.ICloudRelay]["ips"] != 2 || rs[ipranges.ICloudRelay]["wide"] != 2 || len(rs) != 1 {
		t.Fatalf("relay_sources: %#v", o.Data["relay_sources"])
	}
	srcs := o.Data["sources"].([]map[string]any)
	if r, ok := srcs[0]["relay"].(map[string]any); !ok || r["provider"] != ipranges.ICloudRelay || r["region"] != "JP" || srcs[0]["cloud"] != nil {
		t.Fatalf("relay on the source: %+v", srcs[0])
	}
	if srcs[3]["relay"] != nil || !equalCloud(srcs[3]["cloud"], "aws", "ap-northeast-1") {
		t.Fatalf("cloud source: %+v", srcs[3])
	}
	if !strings.Contains(o.Summary, "中継") {
		t.Fatalf("summary: %s", o.Summary)
	}
	if o := obs["user:92|2026-10-21"]; o.Data["wide_sources"] != 6 || o.Data["wide_sources_raw"] != 9 {
		t.Fatalf("partial: %+v", o.Data)
	}

	// relay_ranges を書かなければ、今までどおり (中継の出口を添えるだけ)
	off := evaluate(t, UserMultiSource{Config: multiConfig("app"), Ranges: relayTable(t)}, st, nil)
	if got := keysOf(off); got != "user:90|2026-10-21,user:91|2026-10-21,user:92|2026-10-21" {
		t.Fatalf("off: %s", got)
	}
	if o := off["user:90|2026-10-21"]; o.Data["wide_sources"] != 5 || o.Data["relay_sources"] != nil || o.Data["wide_sources_raw"] != nil {
		t.Fatalf("off: %+v", o.Data)
	}
	if srcs := off["user:90|2026-10-21"].Data["sources"].([]map[string]any); srcs[0]["relay"] == nil {
		t.Fatalf("off: relay is still added: %+v", srcs[0])
	}
}

// relay_ranges を書いたのに、ip_ranges に中継の一覧が無い: 何もしないことを coverage.notes に出す。
func TestUserMultiSourceRelayNote(t *testing.T) {
	st := newStore(t)
	on := multiConfig("app")
	on.RelayRanges = true
	for _, tb := range []*ipranges.Table{nil, cloudTable(t)} {
		_, notes, err := UserMultiSource{Config: on, Ranges: tb}.EvaluateWithNotes(t.Context(), st, appWindow, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.Join(notes, "\n"), "relay_ranges") {
			t.Fatalf("notes: %q", notes)
		}
	}
	_, notes, _ := UserMultiSource{Config: on, Ranges: relayTable(t)}.EvaluateWithNotes(t.Context(), st, appWindow, nil)
	if strings.Contains(strings.Join(notes, "\n"), "relay_ranges") {
		t.Fatalf("notes: %q", notes)
	}
}

// user_inactive_access の relay_ranges: 中継の出口は、怪しい IP の一覧 (ip_list) に当たっても、クラウドの範囲に当たっても x_reasons に入れない。
// ほかの理由 (reset_many など) は今までどおり。中継の出口であることと、外した理由は data の relay に残す (ADR 0104 の 4 節)。
// ADR 0107: 中継の出口の X は、外した組 (not_x) を含めて弱い X 1 つ。R と弱い X は medium、R と D と弱い X は high。
func TestUserInactiveAccessRelay(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d := "2026-10-21"
	at := func(h, mi int) time.Time { return time.Date(2026, 10, 21, h, mi, 0, 0, time.UTC) }
	if err := st.ReplaceIPListDay(t.Context(), "app", d, []store.IPListRow{
		{Date: d, Source: "app", Reason: "sign_in_failure", IP: "10.9.0.1", Count: 40},
		{Date: d, Source: "app", Reason: "sign_in_failure", IP: "10.9.0.4", Count: 40},
	}, ""); err != nil {
		t.Fatal(err)
	}
	putCand(m, d, "user:60", "R", at(2, 0), "", "reset", "10.9.0.1", "use", "192.0.2.220")   // 中継の出口が ip_list に当たる
	putCand(m, d, "user:61", "R", at(2, 5), "", "reset", "172.16.0.9", "use", "192.0.2.221") // 中継の出口がクラウドの範囲にもある
	putCand(m, d, "user:62", "R", at(2, 10), "", "reset", "10.9.0.3", "use", "192.0.2.222")  // 中継の出口が 2 つの id を再設定した: X のまま
	m.put(d, "app", cwlogs.MetricResetIPs, "10.9.0.3", 2)
	putCand(m, d, "user:63", "R+D", at(2, 15), "2026-05-01", "reset", "192.0.2.223", "use", "10.9.0.4") // R+D で報告。中継の出口であることを残す

	c, _ := signalChecks(t, st)
	c.Ranges = relayTable(t)
	before, _, err := c.EvaluateWithNotes(t.Context(), st, appWindow, appAllowlist(t))
	if err != nil {
		t.Fatal(err)
	}
	b := map[string]Observation{}
	for _, o := range before {
		b[o.Key] = o
	}
	// relay_ranges を書かなければ、今までどおり X (ip_list・cloud) になる。中継の出口であることは添える
	if k := keysOf(b); k != "user:60|2026-10-21,user:61|2026-10-21,user:62|2026-10-21,user:63|2026-10-21" {
		t.Fatalf("before: %s", k)
	}
	if r, ok := b["user:60|2026-10-21"].Data["relay"].(map[string]map[string]any); !ok || r["10.9.0.1"]["provider"] != ipranges.ICloudRelay || r["10.9.0.1"]["not_x"] != nil {
		t.Fatalf("before relay: %#v", b["user:60|2026-10-21"].Data["relay"])
	}

	c.Config.RelayRanges = true
	obs, notes, err := c.EvaluateWithNotes(t.Context(), st, appWindow, appAllowlist(t))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Observation{}
	for _, o := range obs {
		got[o.Key] = o
	}
	if k := keysOf(got); k != "user:60|2026-10-21,user:61|2026-10-21,user:62|2026-10-21,user:63|2026-10-21" {
		t.Fatalf("obs: %s", k)
	}
	for key, want := range map[string]Severity{"user:60|2026-10-21": Medium, "user:61|2026-10-21": Medium, "user:62|2026-10-21": Medium, "user:63|2026-10-21": High} {
		if o := got[key]; o.Severity != want || marksOf(o) == "" || strings.Contains(marksOf(o), "x=strong") {
			t.Errorf("%s: %v %s, want %v with a weak X", key, o.Severity, marksOf(o), want)
		}
	}
	if o := got["user:60|2026-10-21"]; o.Data["x_reasons"] != nil {
		t.Fatalf("user:60: the relay exit must not be in x_reasons: %+v", o.Data)
	}
	o := got["user:62|2026-10-21"]
	if x := o.Data["x_reasons"].(map[string][]string); strings.Join(x["10.9.0.3"], ",") != "reset_many" {
		t.Fatalf("x: %+v", o.Data)
	}
	o = got["user:63|2026-10-21"]
	if strings.Join(o.Data["signals"].([]string), ",") != "R,D" || o.Data["x_reasons"] != nil {
		t.Fatalf("user:63: %+v", o.Data)
	}
	r, ok := o.Data["relay"].(map[string]map[string]any)
	if !ok || r["10.9.0.4"]["provider"] != ipranges.ICloudRelay || r["10.9.0.4"]["region"] != "JP" || strings.Join(r["10.9.0.4"]["not_x"].([]string), ",") != "ip_list" {
		t.Fatalf("relay: %#v", o.Data["relay"])
	}
	// 外した組は notes の組の数で、X の無い組として数える
	if all := strings.Join(notes, "\n"); !strings.Contains(all, "R 2 人") || !strings.Contains(all, "R+X 1 人") {
		t.Fatalf("notes:\n%s", all)
	}
	// relay_ranges を書いたのに中継の一覧が無い: notes に出す
	c.Ranges = cloudTable(t)
	_, notes, _ = c.EvaluateWithNotes(t.Context(), st, appWindow, appAllowlist(t))
	if !strings.Contains(strings.Join(notes, "\n"), "relay_ranges") {
		t.Fatalf("notes: %q", notes)
	}
}

// FuzzRelayWideCount: 送り元の IP は日の値の key (ログ由来。信用できない入力。ADR 0041)。守る規則:
//   - まとめた数は、まとめる前の数を超えない
//   - 残した IP が全部なら、まとめた数 = min(中継でない広い送り元の数 + 中継の事業者の数, 残した IP の広い送り元の数)
//     (全部を残したときは本体が IP から数え直すので、まとめる前の数も残した IP から数える。収集の値 (v.wide) は使わない。
//     収集は同じ IP の組から広い送り元を数えるので、実際の入力では 2 つは等しい。ファズは extraWide で食い違わせる)
//   - 全部は残していなければ、残した IP から数え直した数 (と、まとめる前の数の小さい方) を下回らない
//   - relay_sources の ips の和は、残した IP のうち中継の出口の数
func FuzzRelayWideCount(f *testing.F) {
	f.Add("10.1.0.5,10.2.0.5,172.16.0.6,192.0.2.10", uint8(0), uint8(0))
	f.Add("2001:db8:e::1,2001:db8:e:1::1,::ffff:10.0.0.1,bad,10.9.0.1", uint8(3), uint8(2))
	f.Add("", uint8(1), uint8(1))
	tb := relayTable(f)
	f.Fuzz(func(t *testing.T, list string, extraIPs, extraWide uint8) {
		v := &multiUser{first: map[string]float64{}}
		raw := map[netip.Prefix]bool{}
		nonRelay := map[netip.Prefix]bool{}
		providers := map[string]bool{}
		relayIPs := 0
		for i, ip := range strings.Split(list, ",") {
			if i >= 20 {
				break
			}
			a, err := netip.ParseAddr(ip)
			if err != nil || v.first[ip] != 0 {
				continue
			}
			v.first[ip] = float64(i + 1)
			p := widePrefix(a.Unmap())
			raw[p] = true
			if r, ok := tb.LookupRelay(a); ok {
				providers[r.Provider] = true
				relayIPs++
			} else {
				nonRelay[p] = true
			}
		}
		v.ips = float64(len(v.first) + int(extraIPs))
		v.wide = float64(len(raw) + int(extraWide))
		cfg := multiConfig("app")
		cfg.RelayRanges = true
		n, relay := UserMultiSource{Config: cfg, Ranges: tb}.wideCount(v, nil)
		sum := 0
		for _, e := range relay {
			sum += e["ips"]
		}
		if sum != relayIPs || (relay == nil) != (relayIPs == 0) {
			t.Fatalf("relay_sources %v, relay ips %d", relay, relayIPs)
		}
		if n > int(v.wide) {
			t.Fatalf("grouped %d > raw %v", n, v.wide)
		}
		if relayIPs == 0 {
			if n != int(v.wide) {
				t.Fatalf("no relay: %d != %v", n, v.wide)
			}
			return
		}
		want := min(len(nonRelay)+len(providers), int(v.wide))
		if extraIPs == 0 && len(v.first) > 0 {
			if all := min(len(nonRelay)+len(providers), len(raw)); n != all {
				t.Fatalf("all kept: %d, want %d", n, all)
			}
		} else if n < want {
			t.Fatalf("partial: %d < %d", n, want)
		}
	})
}
