package checks

import (
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/store"
)

// user_multi_source (同じ利用者の 1 時間の多数の広い送り元。ADR 0099)。値はすべて架空。窓は appWindow (評価する日は 10-20 と 10-21)。
// cloudTable: 192.0.2.0/25 は aws、198.51.100.0/24 は azure。appAllowlist: 203.0.113.0/24 は source_ips。

func multiConfig(sources ...string) config.UserMultiSource {
	return config.UserMultiSource{Sources: sources, HighWide: 5, CriticalWide: 4, NewWithin: "24h"}
}

type multiSeed struct {
	wide  float64
	hour  time.Time
	ips   []string // 最初の時刻は hour から 1 分ずつ
	marks map[string]float64
}

func putMulti(m metricSeed, date, source, user string, s multiSeed) {
	m.put(date, source, cwlogs.MetricMultiWide, user, s.wide)
	m.put(date, source, cwlogs.MetricMultiDetail, user+"|hour", float64(s.hour.Unix()))
	m.put(date, source, cwlogs.MetricMultiDetail, user+"|ips", float64(len(s.ips)))
	m.put(date, source, cwlogs.MetricMultiDetail, user+"|narrow", float64(len(s.ips)))
	m.put(date, source, cwlogs.MetricMultiDetail, user+"|wide_2h", s.wide+1)
	for i, ip := range s.ips {
		m.put(date, source, cwlogs.MetricMultiIPs, user+"|"+ip, float64(s.hour.Add(time.Duration(i)*time.Minute).Unix()))
		m.put(date, source, cwlogs.MetricMultiIPRequests, user+"|"+ip, 3)
		m.put(date, source, cwlogs.MetricMultiIPPassed, user+"|"+ip, 2)
	}
	for k, v := range s.marks {
		m.put(date, source, cwlogs.MetricMultiMarks, user+"|"+k, v)
	}
}

func TestUserMultiSource(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d := "2026-10-21"
	h := func(hh int) time.Time { return time.Date(2026, 10, 21, hh, 0, 0, 0, time.UTC) }
	six := []string{"192.0.2.10", "198.51.100.2", "192.168.0.4", "10.1.0.5", "172.16.0.6", "2001:db8::1"}
	four := six[:4]
	putMulti(m, d, "app", "user:80", multiSeed{wide: 6, hour: h(2), ips: six})                                                             // high
	putMulti(m, d, "app", "user:81", multiSeed{wide: 4, hour: h(3), ips: four, marks: map[string]float64{"state": 4}})                     // critical (state)
	m.put(d, "app", cwlogs.MetricMultiStates, "user:81|withdrawn", 4)                                                                      //
	putMulti(m, d, "app", "user:82", multiSeed{wide: 4, hour: h(4), ips: four, marks: map[string]float64{"new_id": float64(h(3).Unix())}}) // critical (登録の時刻)
	putMulti(m, d, "app", "user:83", multiSeed{wide: 4, hour: h(5), ips: four, marks: map[string]float64{"D": 1, "R": 1}})                 // critical (0098 の印)
	putMulti(m, d, "app", "user:84", multiSeed{wide: 4, hour: h(6), ips: four})                                                            // 印が無い: 報告しない
	putMulti(m, d, "app", "user:85", multiSeed{wide: 3, hour: h(7), ips: six[:3], marks: map[string]float64{"state": 1}})                  // critical_wide に届かない
	putMulti(m, d, "other", "user:86", multiSeed{wide: 9, hour: h(8), ips: six})                                                           // sources に無いソース
	// source_ips の送り元は数えない: 5 つのうち 1 つが source_ips なので 4 (印が無いので報告しない)
	putMulti(m, d, "app", "user:87", multiSeed{wide: 5, hour: h(9), ips: []string{"203.0.113.5", "198.51.100.2", "192.168.0.4", "10.1.0.5", "172.16.0.6"}})
	// 2 つのソースに出た利用者は、多い方
	putMulti(m, "2026-10-20", "app", "user:88", multiSeed{wide: 3, hour: h(1).AddDate(0, 0, -1), ips: six[:3]})
	putMulti(m, "2026-10-20", "app2", "user:88", multiSeed{wide: 5, hour: h(2).AddDate(0, 0, -1), ips: six[:5]})
	list := &config.IPList{Active: 7 * 24 * time.Hour}
	if err := st.ReplaceIPListDay(t.Context(), "app", "2026-10-20", []store.IPListRow{{Date: "2026-10-20", Source: "app", Reason: "sign_in_failure", IP: "192.168.0.4", Count: 40}}, ""); err != nil {
		t.Fatal(err)
	}
	c := UserMultiSource{Config: multiConfig("app", "app2"), IPList: list, Ranges: cloudTable(t)}
	obs := evaluate(t, c, st, appAllowlist(t))
	if got := keysOf(obs); got != "user:80|2026-10-21,user:81|2026-10-21,user:82|2026-10-21,user:83|2026-10-21,user:88|2026-10-20" {
		t.Fatalf("obs: %s", got)
	}
	o := obs["user:80|2026-10-21"]
	if o.Severity != High || o.Data["wide_sources"] != 6 || o.Data["hour"] != "2026-10-21T02:00:00Z" || o.Data["wide_sources_2h"] != 7.0 || o.Data["ips"] != 6.0 || o.Data["narrow_sources"] != 6.0 {
		t.Fatalf("%+v", o.Data)
	}
	srcs := o.Data["sources"].([]map[string]any)
	if len(srcs) != 6 || srcs[0]["ip"] != "192.0.2.10" || srcs[3]["wide"] != "10.1.0.0/16" || srcs[0]["first_at"] != "2026-10-21T02:00:00Z" || srcs[0]["requests"] != 3.0 || srcs[0]["passed"] != 2.0 {
		t.Fatalf("%+v", srcs)
	}
	// クラウドの範囲と怪しい IP の一覧は添えるだけ (重大度を変えない。6 節)
	if !equalCloud(srcs[0]["cloud"], "aws", "ap-northeast-1") || srcs[1]["cloud"] == nil || srcs[2]["ip_list"] == nil || srcs[3]["cloud"] != nil || srcs[5]["wide"] != "2001:db8::/32" {
		t.Fatalf("%+v", srcs)
	}
	if !strings.Contains(o.Summary, "user:80") || !strings.Contains(o.Summary, "6") {
		t.Fatalf("summary: %s", o.Summary)
	}
	if o := obs["user:81|2026-10-21"]; o.Severity != Critical || strings.Join(o.Data["reasons"].([]string), ",") != "state" || strings.Join(o.Data["states"].([]string), ",") != "withdrawn" ||
		strings.Join(o.Data["related"].([]string), ",") != "user_inactive_access" {
		t.Fatalf("%+v", o)
	}
	if o := obs["user:82|2026-10-21"]; o.Severity != Critical || strings.Join(o.Data["reasons"].([]string), ",") != "new_id" || o.Data["created_at"] != "2026-10-21T03:00:00Z" {
		t.Fatalf("%+v", o.Data)
	}
	if o := obs["user:83|2026-10-21"]; o.Severity != Critical || strings.Join(o.Data["reasons"].([]string), ",") != "takeover_mark" || strings.Join(o.Data["signals"].([]string), ",") != "R,D" {
		t.Fatalf("%+v", o.Data)
	}
	if o := obs["user:88|2026-10-20"]; o.Severity != High || o.Data["wide_sources"] != 5 || o.Data["source"] != "app2" {
		t.Fatalf("%+v", o.Data)
	}
	// 数が増えても changed にしない。critical と high は別の fingerprint
	if strings.Contains(obs["user:80|2026-10-21"].Fingerprint, "6") || obs["user:80|2026-10-21"].Fingerprint == obs["user:81|2026-10-21"].Fingerprint {
		t.Fatalf("fingerprint")
	}
}

// 閾値は判定だけのパラメータ (overrides で変えられる)。
func TestUserMultiSourceThresholds(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	putMulti(m, "2026-10-21", "app", "user:80", multiSeed{wide: 4, hour: time.Date(2026, 10, 21, 2, 0, 0, 0, time.UTC), ips: []string{"192.0.2.10", "198.51.100.2", "192.168.0.4", "10.1.0.5"}})
	cfg := multiConfig("app")
	cfg.HighWide, cfg.CriticalWide = 4, 3
	if o := evaluate(t, UserMultiSource{Config: cfg}, st, nil)["user:80|2026-10-21"]; o.Severity != High {
		t.Fatalf("%+v", o)
	}
}

func TestUserMultiSourceDisabled(t *testing.T) {
	if r := (UserMultiSource{}).Disabled(); !strings.Contains(r, "sources") {
		t.Fatalf("sources が空なら読まない: %q", r)
	}
	if r := (UserMultiSource{Config: multiConfig("app")}).Disabled(); r != "" {
		t.Fatal(r)
	}
}

// signup の行を読まないソースでは new_id を使わない。そのことを coverage.notes に出す (#210 のレビュー)。
func TestUserMultiSourceNoSignupNote(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	m.put("2026-10-21", "app", cwlogs.MetricMultiNoSignup, "", 1)
	m.put("2026-10-21", "other", cwlogs.MetricMultiNoSignup, "", 1) // sources に無いソース
	_, notes, err := UserMultiSource{Config: multiConfig("app")}.EvaluateWithNotes(t.Context(), st, appWindow, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, n := range notes {
		if strings.Contains(n, "signup") {
			got = append(got, n)
		}
	}
	if len(got) != 1 || !strings.Contains(got[0], "app") || !strings.Contains(got[0], "new_id") {
		t.Fatalf("%q", notes)
	}
}

// 止める案 (block_hint。ADR 0099 の 7 節): 送り元の IP を /32 (IPv6 は /128) だけで出し、巻き添えの根拠として、
// 評価する日の前の 14 日の ip_user_days (同じソース) の利用者の数の和と、その IP を見た日の数を添える。範囲は出さない。
func TestUserMultiSourceBlockHint(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d := "2026-10-21"
	h := time.Date(2026, 10, 21, 2, 0, 0, 0, time.UTC)
	putMulti(m, d, "app", "user:80", multiSeed{wide: 5, hour: h, ips: []string{"192.0.2.10", "198.51.100.2", "192.168.0.4", "10.1.0.5", "2001:db8::1"}})
	put := func(src, date string, rows ...store.IPUserRow) {
		t.Helper()
		if err := st.ReplaceIPUserDay(t.Context(), src, date, rows, ""); err != nil {
			t.Fatal(err)
		}
	}
	put("app", "2026-10-06", store.IPUserRow{IP: "198.51.100.2", Users: 9}) // 15 日前: 根拠の外 (前の 14 日は 10-07〜10-20)
	put("app", "2026-10-08", store.IPUserRow{IP: "198.51.100.2", Users: 2})
	put("app", "2026-10-20", store.IPUserRow{IP: "198.51.100.2", Users: 1}, store.IPUserRow{IP: "2001:db8::1", Users: 3})
	put("app", "2026-10-21", store.IPUserRow{IP: "198.51.100.2", Users: 50}) // 評価する日: 根拠の外
	put("other", "2026-10-20", store.IPUserRow{IP: "192.0.2.10", Users: 7})  // ほかのソース: 数えない
	m.put("2026-10-20", "app", cwlogs.MetricActivityTruncated, "", 1)        // 時の部品が切れた日を含む
	obs := evaluate(t, UserMultiSource{Config: multiConfig("app")}, st, nil)
	bh, ok := obs["user:80|2026-10-21"].Data["block_hint"].(map[string]any)
	if !ok {
		t.Fatalf("%+v", obs["user:80|2026-10-21"].Data)
	}
	ips := bh["ips"].([]map[string]any)
	byIP := map[string]map[string]any{}
	for _, e := range ips {
		byIP[e["ip"].(string)] = e
	}
	if len(ips) != 5 || bh["basis"] != "ip_user_days" || bh["basis_days"] != 14 || bh["days_with_data"] != 2 || bh["truncated_days"] != 1 {
		t.Fatalf("%+v", bh)
	}
	if e := byIP["198.51.100.2/32"]; e["other_users_14d"] != 3 || e["days_seen_14d"] != 2 {
		t.Fatalf("%+v", e)
	}
	if e := byIP["2001:db8::1/128"]; e["other_users_14d"] != 3 || e["days_seen_14d"] != 1 {
		t.Fatalf("%+v", e)
	}
	if e := byIP["192.0.2.10/32"]; e["other_users_14d"] != 0 || e["days_seen_14d"] != 0 {
		t.Fatalf("%+v", e)
	}
	for ip := range byIP {
		if !strings.HasSuffix(ip, "/32") && !strings.HasSuffix(ip, "/128") {
			t.Fatalf("範囲を出さない: %s", ip)
		}
	}
}

// new_id は当たる窓の数 (new_id_wide) で決める。残した窓が当たらなくても critical で、その窓の始まりと数を添える。前の版の日の値 (new_id_wide が無い) は残した窓の数で決める。
func TestUserMultiSourceNewIDWindow(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d := "2026-10-21"
	h := func(hh int) time.Time { return time.Date(2026, 10, 21, hh, 0, 0, 0, time.UTC) }
	ips := []string{"192.0.2.10", "198.51.100.2", "192.168.0.4", "10.1.0.5", "172.16.0.6"}
	mark := map[string]float64{"new_id": float64(h(1).Unix())}
	for user, n := range map[string]float64{"user:1": 4, "user:2": 3, "user:3": 0} {
		putMulti(m, d, "app", user, multiSeed{wide: 5, hour: h(9), ips: ips, marks: mark})
		if n > 0 {
			m.put(d, "app", cwlogs.MetricMultiDetail, user+"|new_id_wide", n)
			m.put(d, "app", cwlogs.MetricMultiDetail, user+"|new_id_hour", float64(h(2).Unix()))
		}
	}
	obs := evaluate(t, UserMultiSource{Config: multiConfig("app")}, st, nil)
	if o := obs["user:1|"+d]; o.Severity != Critical || o.Data["new_id_hour"] != "2026-10-21T02:00:00Z" || o.Data["new_id_wide_sources"] != 4 || !strings.Contains(o.Summary, "作ったばかりに当たる 1 時間") {
		t.Errorf("当たる窓が 4: %+v", o)
	}
	if o := obs["user:2|"+d]; o.Severity != High || o.Data["created_at"] != nil || o.Data["reasons"] != nil {
		t.Errorf("当たる窓が 3: %+v", o)
	}
	if o := obs["user:3|"+d]; o.Severity != Critical || o.Data["new_id_hour"] != nil {
		t.Errorf("前の版の日の値: %+v", o)
	}
}

// 2 つのソースに出た利用者は、印で critical になるソースを先に採る。
func TestUserMultiSourceMarkedSourceFirst(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	at := time.Date(2026, 10, 21, 2, 0, 0, 0, time.UTC)
	ips := []string{"192.0.2.10", "198.51.100.2", "192.168.0.4", "10.1.0.5", "172.16.0.6"}
	putMulti(m, "2026-10-21", "app", "user:1", multiSeed{wide: 5, hour: at, ips: ips})
	putMulti(m, "2026-10-21", "app2", "user:1", multiSeed{wide: 4, hour: at, ips: ips[:4], marks: map[string]float64{"state": 1}})
	if o := evaluate(t, UserMultiSource{Config: multiConfig("app", "app2")}, st, nil)["user:1|2026-10-21"]; o.Severity != Critical || o.Data["source"] != "app2" {
		t.Fatalf("%+v", o)
	}
}
