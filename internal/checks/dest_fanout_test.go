package checks

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/store"
)

// dest_fanout (ADR 0117 の 5・6 節)。値はすべて架空。窓は appWindow (評価する日は 10-20 と 10-21)。
// 中継・Tor・クラウドの範囲は strengthTable (198.51.100.66 は tor_exit、10.0.0.0/8 は icloud_relay、192.0.2.0/25 は aws)。

func destConfig(sources ...string) config.DestFanout {
	c := config.DefaultChecks().DestFanout
	c.Sources, c.Ops = sources, []string{"reset_request", "confirm_resend", "login_failure"}
	return c
}

func destAt(d, h, mi int) time.Time { return time.Date(2026, 10, d, h, mi, 0, 0, time.UTC) }

// putDest は送り元 1 つの日の値 (窓の最大・始まり・要求の数と、入口ごとの宛先・要求の数) を置く。
func putDest(m metricSeed, date, source, ip string, max float64, at time.Time, requests float64, ops map[string][2]float64) {
	m.put(date, source, cwlogs.MetricDestWindowMax, ip, max)
	m.put(date, source, cwlogs.MetricDestWindowAt, ip, float64(at.Unix()))
	m.put(date, source, cwlogs.MetricDestWindowRequests, ip, requests)
	for op, v := range ops {
		m.put(date, source, cwlogs.MetricDestWindowOp, ip+"|"+op, v[0])
		m.put(date, source, cwlogs.MetricDestWindowOpRequests, ip+"|"+op, v[1])
	}
}

func putDestGroup(m metricSeed, date, source, group string, max float64, at time.Time, ips float64) {
	m.put(date, source, cwlogs.MetricDestGroupWindowMax, group, max)
	m.put(date, source, cwlogs.MetricDestGroupWindowAt, group, float64(at.Unix()))
	m.put(date, source, cwlogs.MetricDestGroupWindowIPs, group, ips)
}

func evalDest(t *testing.T, c DestFanout, st *store.Dir) (map[string]Observation, []string) {
	t.Helper()
	obs, notes, err := c.EvaluateWithNotes(context.Background(), st, appWindow, strengthAllowlist(t))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Observation{}
	for _, o := range obs {
		if o.Check != destFanoutName || o.Summary == "" || o.Fingerprint == "" || strings.Contains(o.Fingerprint, "2026-") {
			t.Fatalf("observation incomplete: %+v", o)
		}
		out[o.Key] = o
	}
	return out, notes
}

func TestDestFanout(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d := "2026-10-21"
	putDest(m, d, "app", "192.0.2.200", 3, destAt(21, 1, 0), 5, map[string][2]float64{"reset_request": {3, 4}, "confirm_resend": {1, 1}}) // 下限 3: medium
	putDest(m, d, "app", "192.0.2.201", 7, destAt(21, 2, 15), 9, nil)                                                                     // high_dests 6 以上: high
	putDest(m, d, "app", "192.0.2.202", 2, destAt(21, 3, 0), 2, nil)                                                                      // 下限未満
	putDest(m, d, "app", "198.51.100.66", 3, destAt(21, 4, 0), 3, nil)                                                                    // Tor の出口: 1 段上げる
	putDest(m, d, "app", "10.1.2.3", 4, destAt(21, 5, 0), 4, nil)                                                                         // 中継の出口: 上げない (relay を添える)
	putDest(m, d, "app", "203.0.113.9", 40, destAt(21, 6, 0), 40, nil)                                                                    // source_ips: 数えない
	putDest(m, d, "app", "192.0.2.160", 9, destAt(21, 7, 0), 9, nil)                                                                      // shared_sources: 下限 15 未満
	putDest(m, d, "other", "192.0.2.210", 9, destAt(21, 7, 0), 9, nil)                                                                    // sources に無いソース
	putDest(m, "2026-10-20", "app", "192.0.2.200", 4, destAt(20, 9, 0), 4, nil)                                                           // 別の日は別の finding
	putDest(m, "2026-10-18", "app", "192.0.2.220", 9, destAt(18, 9, 0), 9, nil)                                                           // 窓の外 (hourly は窓の前の日 10-19 まで見る。ADR 0147)
	// ip_list の強い理由 (probe) の送り元は 1 段上げる
	putDest(m, d, "app", "192.0.2.150", 3, destAt(21, 8, 0), 3, nil)
	if err := st.ReplaceIPListDay(t.Context(), "app", d, []store.IPListRow{{Date: d, Source: "app", Reason: "probe", IP: "192.0.2.150", Count: 30}}, ""); err != nil {
		t.Fatal(err)
	}
	c := destConfig("app")
	c.StrongIPReasons, c.Anonymous = []string{"probe"}, true
	obs, _ := evalDest(t, DestFanout{Config: c, Ranges: strengthTable(t), IPList: &config.IPList{Active: 7 * 24 * time.Hour}}, st)
	if keysOf(obs) != "10.1.2.3|2026-10-21,192.0.2.150|2026-10-21,192.0.2.200|2026-10-20,192.0.2.200|2026-10-21,192.0.2.201|2026-10-21,198.51.100.66|2026-10-21" {
		t.Fatalf("obs: %v", keysOf(obs))
	}
	for key, want := range map[string]Severity{"192.0.2.200|2026-10-21": Medium, "192.0.2.201|2026-10-21": High, "198.51.100.66|2026-10-21": High,
		"10.1.2.3|2026-10-21": Medium, "192.0.2.150|2026-10-21": High} {
		if obs[key].Severity != want {
			t.Errorf("%s: %s, want %s (%+v)", key, obs[key].Severity, want, obs[key].Data)
		}
	}
	o := obs["192.0.2.200|2026-10-21"]
	if o.Data["ip"] != "192.0.2.200" || o.Data["max_dests"] != 3.0 || o.Data["requests"] != 5.0 || o.Data["window"] != "60m" || o.Data["min_dests"] != 3.0 ||
		o.Data["window_start"] != "2026-10-21T01:00:00Z" {
		t.Fatalf("%+v", o.Data)
	}
	ops, _ := o.Data["ops"].(map[string]map[string]float64)
	if ops["reset_request"]["dests"] != 3 || ops["reset_request"]["requests"] != 4 || ops["confirm_resend"]["dests"] != 1 {
		t.Fatalf("ops: %+v", o.Data["ops"])
	}
	if !strings.Contains(o.Summary, "192.0.2.200") || !strings.Contains(o.Summary, "3 つの宛先") {
		t.Fatalf("summary: %s", o.Summary)
	}
	if r := strings.Join(evStrings(obs["198.51.100.66|2026-10-21"].Data["reasons"]), ","); r != "min_dests,anonymous" {
		t.Errorf("tor reasons: %s", r)
	}
	if r := strings.Join(evStrings(obs["192.0.2.150|2026-10-21"].Data["reasons"]), ","); r != "min_dests,ip_list" {
		t.Errorf("ip_list reasons: %s", r)
	}
	if obs["198.51.100.66|2026-10-21"].Data["cloud"] == nil {
		t.Errorf("クラウドの範囲は添える: %+v", obs["198.51.100.66|2026-10-21"].Data)
	}
	if r, _ := obs["10.1.2.3|2026-10-21"].Data["relay"].(map[string]any); r["provider"] != "icloud_relay" {
		t.Errorf("中継の出口は添えるだけ: %+v", obs["10.1.2.3|2026-10-21"].Data)
	}
	if strings.Contains(o.Fingerprint, "3") {
		t.Fatalf("数を fingerprint に入れない: %q", o.Fingerprint)
	}
}

// anonymous・strong_ip_reasons を書かなければ上げない (添えるだけ)。
func TestDestFanoutNoRaise(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	putDest(m, "2026-10-21", "app", "198.51.100.66", 3, destAt(21, 4, 0), 3, nil)
	obs, notes := evalDest(t, DestFanout{Config: destConfig("app"), Ranges: strengthTable(t)}, st)
	o := obs["198.51.100.66|2026-10-21"]
	if o.Severity != Medium || o.Data["anonymous"] != true {
		t.Fatalf("%+v", o)
	}
	_ = notes
}

func TestDestFanoutShared(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	putDest(m, "2026-10-21", "app", "192.0.2.160", 16, destAt(21, 4, 0), 16, nil) // 会場でも 15 以上は medium (上げない)
	obs, _ := evalDest(t, DestFanout{Config: destConfig("app")}, st)
	o := obs["192.0.2.160|2026-10-21"]
	if o.Severity != Medium || o.Data["shared"] != true || o.Data["min_dests"] != 15.0 || !strings.Contains(o.Summary, "shared_sources") {
		t.Fatalf("%+v", o)
	}
}

// まとまり: 宛先の数が group_min_dests 以上で IP が 2 つ以上。まとまりの IP が IP の finding になったら、まとまりは出さない。
func TestDestFanoutGroup(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d := "2026-10-21"
	putDestGroup(m, d, "app", "192.0.2.0/24", 9, destAt(21, 1, 0), 4)    // medium
	putDestGroup(m, d, "app", "2001:db8:5::/64", 7, destAt(21, 1, 0), 3) // 下限 8 未満
	putDestGroup(m, d, "app", "198.51.100.0/24", 12, destAt(21, 1, 0), 3)
	putDest(m, d, "app", "198.51.100.7", 3, destAt(21, 1, 0), 3, nil) // このまとまりの IP が IP の finding: まとまりは出さない
	obs, _ := evalDest(t, DestFanout{Config: destConfig("app")}, st)
	if keysOf(obs) != "198.51.100.7|2026-10-21,group=192.0.2.0/24|2026-10-21" {
		t.Fatalf("obs: %v", keysOf(obs))
	}
	o := obs["group=192.0.2.0/24|2026-10-21"]
	if o.Severity != Medium || o.Data["group"] != "192.0.2.0/24" || o.Data["ips"] != 4.0 || o.Data["max_dests"] != 9.0 || o.Data["min_dests"] != 8.0 {
		t.Fatalf("%+v", o)
	}
}

// coverage.notes: 行の無い入口 (0 の入口)、捨てた行、上限で切れた部品、使えない材料。
func TestDestFanoutNotes(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d := "2026-10-21"
	m.put(d, "app", cwlogs.MetricDestHours, "", 24)
	m.put(d, "app", cwlogs.MetricDestRequests, "reset_request", 120)
	m.put(d, "app", cwlogs.MetricDestRequests, "confirm_resend", 4)
	m.put(d, "app", cwlogs.MetricDestRequests, "login_failure", 0)
	m.put(d, "app", cwlogs.MetricDestMulti, "", 2)
	m.put(d, "app", cwlogs.MetricDestInvalid, "", 1)
	m.put(d, "app", cwlogs.MetricDestTruncated, "", 1)
	c := destConfig("app")
	c.StrongIPReasons, c.Anonymous = []string{"probe"}, true
	_, notes := evalDest(t, DestFanout{Config: c}, st)
	all := strings.Join(notes, "\n")
	for _, want := range []string{"login_failure", "0 件", "dest_multi 2", "dest_invalid 1", "上限", "tor_exit", "ip_list"} {
		if !strings.Contains(all, want) {
			t.Errorf("notes lack %q:\n%s", want, all)
		}
	}
	if strings.Contains(all, "reset_request の") {
		t.Errorf("行のある入口は注記しない:\n%s", all)
	}
}

func TestDestFanoutDisabled(t *testing.T) {
	if r := (DestFanout{Config: config.DefaultChecks().DestFanout}).Disabled(); !strings.Contains(r, "checks.dest_fanout.sources") {
		t.Fatalf("%q", r)
	}
	if r := (DestFanout{Config: destConfig("app")}).Disabled(); r != "" {
		t.Fatalf("%q", r)
	}
}

// signup_burst と同じ日の同じ送り元なら related で指し合う (確認メールの再送と登録の集中。ADR 0117 の 8 節)。
func TestDestFanoutRelatedSignup(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d := "2026-10-21"
	putDest(m, d, "app", "192.0.2.200", 4, destAt(21, 1, 0), 4, nil)
	putSignup(m, d, "app", "192.0.2.200", 3, 3, destAt(21, 1, 5))
	sb := config.DefaultChecks().SignupBurst
	sb.Sources = []string{"app"}
	obs, _ := evalDest(t, DestFanout{Config: destConfig("app"), Signup: sb}, st)
	if r := evStrings(obs["192.0.2.200|2026-10-21"].Data["related"]); strings.Join(r, ",") != signupBurstName {
		t.Fatalf("dest_fanout related: %v", r)
	}
	sobs := evaluate(t, SignupBurst{Config: sb, Dest: destConfig("app")}, st, strengthAllowlist(t))
	if r := evStrings(sobs["192.0.2.200|2026-10-21"].Data["related"]); strings.Join(r, ",") != destFanoutName {
		t.Fatalf("signup_burst related: %v", r)
	}
}

// FuzzValidDestIP: 日の値の key (ストアの値。もとはログ) を送り元の IP として読むのは、正規の形の IP だけ。
// 規則: 受けた値は netip で読め、ゾーンが無く、正規の形 (IPv4 に写した IPv6 は IPv4) で、読み直しても同じ文字列になる。区切り (|) を含まない。
func FuzzValidDestIP(f *testing.F) {
	for _, s := range []string{"192.0.2.1", "2001:db8::1", "::ffff:192.0.2.1", "fe80::1%eth0", "192.0.2.1|x", "", "192.0.2.01", "2001:DB8::1", "group=192.0.2.0/24"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if !validDestIP(s) {
			return
		}
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" || a.Is4In6() || a.String() != s || strings.ContainsAny(s, "|=/") {
			t.Fatalf("accepted %q", s)
		}
	})
}
