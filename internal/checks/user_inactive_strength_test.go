package checks

import (
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/ipranges"
	"github.com/CircleAround/arata/internal/store"
)

// 再設定の後の利用 (R) の重さを印の強さで決める (ADR 0107)。値はすべて架空 (中継の範囲は私用の範囲を借りる)。
//   - strengthTable: relayTable に Tor の出口 198.51.100.66/32 と 2001:db8:7::1/128 を足したもの
//     (192.0.2.0/25 aws、172.16.0.0/16 aws、198.51.100.0/24 azure、10.0.0.0/8・172.16.0.0/12 icloud_relay)
//   - 怪しい IP の一覧: 192.0.2.150 (waf_block)、192.0.2.151 (sign_in_failure)、10.9.0.1 (sign_in_failure)、10.9.0.2 (waf_block)、192.0.2.160 (waf_block。shared_sources)
//   - allowlist: 203.0.113.0/24 は source_ips、192.0.2.160/32 は shared_sources
func strengthTable(t testing.TB) *ipranges.Table {
	t.Helper()
	sha := strings.Repeat("a", 64)
	tb, err := ipranges.Parse(strings.NewReader(ipranges.Header + "\n" +
		"#source\taws\tsyncToken=1\t2026-10-01\tip-ranges.json\t" + sha + "\n" +
		"#source\tazure\tchangeNumber=1\t2026-10-01\tServiceTags_Public_20261001.json\t" + sha + "\n" +
		"#source\ticloud_relay\tfetched=2026-10-01\t2026-10-01\tegress-ip-ranges.csv\t" + sha + "\n" +
		"#source\ttor_exit\tfetched=2026-10-01\t2026-10-01\ttorbulkexitlist\t" + sha + "\n" +
		"aws\tap-northeast-1\t192.0.2.0/25\n" +
		"aws\tus-east-1\t172.16.0.0/16\n" +
		"azure\t\t198.51.100.0/24\n" +
		"icloud_relay\tJP\t10.0.0.0/8\n" +
		"icloud_relay\tUS\t172.16.0.0/12\n" +
		"tor_exit\t\t198.51.100.66/32\n" +
		"tor_exit\t\t2001:db8:7::1/128\n"))
	if err != nil {
		t.Fatal(err)
	}
	return tb
}

func strengthAllowlist(t *testing.T) *allowlist.List {
	t.Helper()
	al, err := allowlist.Parse([]byte("source_ips:\n  - cidr: 203.0.113.0/24\n    note: 本社\nshared_sources:\n  - cidr: 192.0.2.160/32\n    note: 会場\n"))
	if err != nil {
		t.Fatal(err)
	}
	return al
}

func strengthCheck(t *testing.T, st *store.Dir, d string) UserInactiveAccess {
	t.Helper()
	if err := st.ReplaceIPListDay(t.Context(), "app", d, []store.IPListRow{
		{Date: d, Source: "app", Reason: "waf_block", IP: "192.0.2.150", Count: 3},
		{Date: d, Source: "app", Reason: "sign_in_failure", IP: "192.0.2.151", Count: 40},
		{Date: d, Source: "app", Reason: "sign_in_failure", IP: "10.9.0.1", Count: 40},
		{Date: d, Source: "app", Reason: "waf_block", IP: "10.9.0.2", Count: 3},
		{Date: d, Source: "app", Reason: "waf_block", IP: "192.0.2.160", Count: 3},
	}, ""); err != nil {
		t.Fatal(err)
	}
	cfg := inactiveConfig("app")
	cfg.DormantDays, cfg.ResetWindow, cfg.ReturnGap = 90, "1h", "24h"
	cfg.SuspectIPReasons, cfg.StrongIPReasons = []string{"waf_block", "probe", "sign_in_failure"}, []string{"waf_block", "probe"}
	cfg.CloudRanges, cfg.RelayRanges, cfg.Anonymous = true, true, true
	return UserInactiveAccess{Config: cfg, IPList: &config.IPList{Active: 7 * 24 * time.Hour}, Ranges: strengthTable(t)}
}

func marksOf(o Observation) string {
	ms, _ := o.Data["marks"].([]map[string]string)
	var out []string
	for _, m := range ms {
		out = append(out, m["name"]+"="+m["strength"])
	}
	return strings.Join(out, ",")
}

// 受け入れの条件 (ADR 0107 の 8 節。1 つ目の PR で見える部分。再設定の流れは 2 つ目の PR で足す)。
//   - 乗っ取りの形: 退会済みのアカウント (通った要求あり) の再設定が、匿名のネットワークの出口から。R の組は high、S と合わせて critical
//   - 誤報の形: 本人の再設定が中継の出口から。出口は怪しい IP の一覧 (sign_in_failure) とクラウドの範囲に当たる。high にならない (medium)
func TestResetTakeoverAcceptance(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d := "2026-10-21"
	at := func(h, mi, s int) time.Time { return time.Date(2026, 10, 21, h, mi, s, 0, time.UTC) }
	// 乗っ取りの形
	putInactive(m, d, "app", "user:42", "withdrawn", "198.51.100.66", 30, 28, at(3, 10, 0))
	putCand(m, d, "user:42", "R", at(3, 0, 0), "", "reset", "198.51.100.66", "use", "198.51.100.66")
	// 誤報の形 (172.16.0.9 は中継の出口で、クラウドの範囲にも当たる。一覧には sign_in_failure で載っている)
	if err := st.ReplaceIPListDay(t.Context(), "app", "2026-10-20", []store.IPListRow{{Date: "2026-10-20", Source: "app", Reason: "sign_in_failure", IP: "172.16.0.9", Count: 40}}, ""); err != nil {
		t.Fatal(err)
	}
	putCand(m, d, "user:43", "R", at(4, 0, 12), "", "reset", "172.16.0.9", "use", "172.16.0.9")

	c := strengthCheck(t, st, d)
	got := evaluate(t, c, st, strengthAllowlist(t))
	o := got["user:42|"+d]
	if o.Severity != Critical || o.Data["r_severity"] != "high" || marksOf(o) != "inactive_state=strong,x=strong" {
		t.Fatalf("乗っ取りの形: %v %v %s\n%s", o.Severity, o.Data["r_severity"], marksOf(o), o.Summary)
	}
	if a, ok := o.Data["anonymous"].(map[string]map[string]any); !ok || a["198.51.100.66"]["provider"] != ipranges.TorExit {
		t.Fatalf("anonymous: %#v", o.Data["anonymous"])
	}
	o = got["user:43|"+d]
	if o.Severity != Medium || o.Data["r_severity"] != "medium" || marksOf(o) != "x=weak" {
		t.Fatalf("誤報の形: %v %v %s\n%s", o.Severity, o.Data["r_severity"], marksOf(o), o.Summary)
	}
	// relay_ranges を書かない設定でも、中継の出口は弱い (ADR 0107 の 2 節)
	c.Config.RelayRanges = false
	if o := evaluate(t, c, st, strengthAllowlist(t))["user:43|"+d]; o.Severity != Medium || marksOf(o) != "x=weak" {
		t.Fatalf("relay_ranges: false: %v %s", o.Severity, marksOf(o))
	}
}

// 印の強弱と重大度の表 (ADR 0107 の 2 節・3 節・5 節)。
func TestUserInactiveAccessStrength(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d := "2026-10-21"
	at := func(h, mi int) time.Time { return time.Date(2026, 10, 21, h, mi, 0, 0, time.UTC) }
	type tc struct {
		user, combo, prev, ip string
		sev                   Severity // "" は報告しない
		marks                 string
	}
	cases := []tc{
		{"user:1", "R", "", "192.0.2.150", High, "x=strong"},                             // 攻撃の一覧の理由 (waf_block)
		{"user:2", "R", "", "192.0.2.151", Medium, "x=weak"},                             // 強くない理由 (sign_in_failure)。クラウドにも当たるが弱い X は 1 つ
		{"user:3", "R", "", "10.9.0.2", Medium, "x=weak"},                                // 強い理由でも中継の出口なら弱い
		{"user:4", "R", "", "192.0.2.160", Medium, "x=weak"},                             // 強い理由でも shared_sources なら弱い
		{"user:5", "R", "", "192.0.2.201", High, "x=strong"},                             // 2 つの id を再設定した送り元 (中継でない)
		{"user:6", "R", "", "10.9.0.3", Medium, "x=weak"},                                // 2 つの id を再設定した中継の出口
		{"user:7", "R", "", "198.51.100.10", Medium, "x=weak"},                           // クラウドの範囲だけ
		{"user:8", "R+D", "2026-05-01", "192.0.2.220", Medium, "dormant=weak"},           // 休眠は弱い印
		{"user:9", "R+D", "2026-05-01", "10.9.0.1", High, "dormant=weak,x=weak"},         // 弱い印 2 つ
		{"user:10", "R", "", "192.0.2.221", "", ""},                                      // R だけは報告しない
		{"user:11", "N+D", "2026-05-01", "10.9.0.1", Medium, "dormant=weak,x=weak"},      // N と D と弱い X
		{"user:12", "N+D", "2026-05-01", "198.51.100.66", High, "dormant=weak,x=strong"}, // N と D と強い X
		{"user:13", "N+D", "2026-05-01", "192.0.2.222", "", ""},                          // N と D だけは報告しない
		{"user:14", "R", "", "203.0.113.9", "", ""},                                      // source_ips の送り元は X にしない
		{"user:15", "R", "", "2001:db8:7::1", High, "x=strong"},                          // 匿名のネットワーク (IPv6)
	}
	for i, c := range cases {
		putCand(m, d, c.user, c.combo, at(1+i/6, i%6*10), c.prev, "reset", c.ip, "use", c.ip)
	}
	m.put(d, "app", cwlogs.MetricResetIPs, "192.0.2.201", 2)
	m.put(d, "app", cwlogs.MetricResetIPs, "10.9.0.3", 2)

	ck := strengthCheck(t, st, d)
	got := evaluate(t, ck, st, strengthAllowlist(t))
	for _, c := range cases {
		o, ok := got[c.user+"|"+d]
		if c.sev == "" {
			if ok {
				t.Errorf("%s: want no finding, got %v %s", c.user, o.Severity, marksOf(o))
			}
			continue
		}
		if !ok || o.Severity != c.sev || marksOf(o) != c.marks || o.Data["r_severity"] != nil && o.Data["r_severity"] != string(c.sev) {
			t.Errorf("%s: %v %s (r_severity %v), want %v %s\n%s", c.user, o.Severity, marksOf(o), o.Data["r_severity"], c.sev, c.marks, o.Summary)
		}
	}
	// anonymous: false なら匿名のネットワークの出口は弱い X
	ck.Config.Anonymous = false
	got = evaluate(t, ck, st, strengthAllowlist(t))
	if o := got["user:15|"+d]; o.Severity != Medium || marksOf(o) != "x=weak" {
		t.Errorf("anonymous: false: %v %s", o.Severity, marksOf(o))
	}
	if o := got["user:12|"+d]; o.Severity != Medium {
		t.Errorf("anonymous: false (N+D): %v %s", o.Severity, marksOf(o))
	}
}

// Fingerprint は重大度と印の名前と強さで作り、件数では変わらない (ADR 0107 の 6 節)。
// 同じ (利用者, 日) で印が増えれば (弱い印 1 つの medium → 弱い印 2 つの high) Fingerprint が変わる。
func TestUserInactiveAccessStrengthFingerprint(t *testing.T) {
	d := "2026-10-21"
	at := time.Date(2026, 10, 21, 2, 0, 0, 0, time.UTC)
	fp := func(prev string, extra func(metricSeed)) Observation {
		st := newStore(t)
		m := metricSeed{st, t}
		combo := "R"
		if prev != "" {
			combo = "R+D"
		}
		putCand(m, d, "user:20", combo, at, prev, "reset", "198.51.100.10", "use", "198.51.100.10")
		if extra != nil {
			extra(m)
		}
		return evaluate(t, strengthCheck(t, st, d), st, strengthAllowlist(t))["user:20|"+d]
	}
	a := fp("", nil)
	b := fp("", func(m metricSeed) {
		m.put(d, "app", cwlogs.MetricSignalIPs, "user:20|use|198.51.100.11", float64(at.Add(time.Minute).Unix()))
	})
	c := fp("2026-05-01", nil)
	if a.Severity != Medium || b.Severity != Medium || c.Severity != High {
		t.Fatalf("%v %v %v", a.Severity, b.Severity, c.Severity)
	}
	if a.Fingerprint != b.Fingerprint {
		t.Errorf("送り元が増えただけで Fingerprint が変わった")
	}
	if a.Fingerprint == c.Fingerprint {
		t.Errorf("印が増えて high になったのに Fingerprint が同じ")
	}
}
