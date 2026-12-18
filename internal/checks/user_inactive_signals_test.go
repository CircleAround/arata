package checks

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/store"
)

// R・N・D・X の組と重大度 (ADR 0098 の 2 節。3 段目の後半。重さは ADR 0107 の印の強さ)。X はチェックの側で決める。値はすべて架空。
// cloudTable: 192.0.2.0/25 は aws、198.51.100.0/24 は azure。appAllowlist: 203.0.113.0/24 は source_ips。X の無い送り元は 192.0.2.200 以降。

func putCand(m metricSeed, date, user, combo string, at time.Time, prev string, ips ...string) {
	m.put(date, "app", cwlogs.MetricSignalUsers, user+"|"+combo, float64(at.Unix()))
	for i := 0; i+1 < len(ips); i += 2 {
		m.put(date, "app", cwlogs.MetricSignalIPs, user+"|"+ips[i]+"|"+ips[i+1], float64(at.Add(time.Duration(i)*time.Minute).Unix()))
	}
	if strings.Contains(combo, "D") {
		v := 0.0
		if prev != "" {
			p, _ := time.Parse("2006-01-02", prev)
			v = float64(p.Unix())
		}
		m.put(date, "app", cwlogs.MetricSignalPrev, user, v)
	}
}

func signalChecks(t *testing.T, st *store.Dir) (UserInactiveAccess, SignupBurst) {
	t.Helper()
	cfg := inactiveConfig("app")
	cfg.DormantDays, cfg.ResetWindow, cfg.ReturnGap = 90, "1h", "24h"
	cfg.SuspectIPReasons, cfg.CloudRanges = []string{"sign_in_failure"}, true
	sb := config.DefaultChecks().SignupBurst
	sb.Sources = []string{"app"}
	list := &config.IPList{Active: 7 * 24 * time.Hour}
	if err := st.ReplaceIPListDay(t.Context(), "app", "2026-10-20", []store.IPListRow{{Date: "2026-10-20", Source: "app", Reason: "sign_in_failure", IP: "192.0.2.203", Count: 40}}, ""); err != nil {
		t.Fatal(err)
	}
	ranges := cloudTable(t)
	return UserInactiveAccess{Config: cfg, Signup: sb, IPList: list, Ranges: ranges}, SignupBurst{Config: sb, Inactive: cfg, Ranges: ranges}
}

func TestUserInactiveAccessSignals(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d := "2026-10-21"
	at := func(h, mi int) time.Time { return time.Date(2026, 10, 21, h, mi, 0, 0, time.UTC) }
	putCand(m, d, "user:70", "R+D", at(2, 10), "2026-05-01", "reset", "192.0.2.220", "use", "192.0.2.221") // R+D: 休眠は弱い印 1 つで medium (ADR 0107)
	putCand(m, d, "user:71", "R", at(2, 15), "", "reset", "192.0.2.201", "use", "192.0.2.202")             // R+X (2 つの id を再設定した送り元)
	m.put(d, "app", cwlogs.MetricResetIPs, "192.0.2.201", 2)
	putCand(m, d, "user:72", "N+D", at(3, 0), "", "use", "192.0.2.203")                       // N+D+弱い X (sign_in_failure の一覧。記録なしの休眠): medium (ADR 0107)
	putCand(m, d, "user:73", "N+D", at(3, 5), "2026-03-01", "use", "192.0.2.204")             // N+D だけ: 報告しない
	putCand(m, d, "user:74", "R", at(4, 0), "", "reset", "192.0.2.205", "use", "192.0.2.10")  // R+弱い X (クラウド): medium (ADR 0107)
	putCand(m, d, "user:75", "R", at(4, 5), "", "reset", "203.0.113.9", "use", "192.0.2.230") // source_ips の送り元は X にしない
	m.put(d, "app", cwlogs.MetricResetIPs, "203.0.113.9", 3)
	putCand(m, d, "user:76", "R", at(5, 0), "", "reset", "192.0.2.206", "use", "192.0.2.207") // R+X (同じ日の signup_burst の送り元)。作られた ID でもある
	putSignup(m, d, "app", "192.0.2.207", 3, 3, at(1, 0))
	m.put(d, "app", cwlogs.MetricSignupWindowIDs, "192.0.2.207|user:76", float64(at(1, 0).Unix()))
	m.put(d, "app", cwlogs.MetricSignupWindowIDs, "192.0.2.207|user:78", float64(at(1, 1).Unix()))
	putCand(m, d, "user:77", "R", at(6, 0), "", "reset", "192.0.2.210", "use", "192.0.2.211") // R だけ: 報告しない
	// S (critical) と R+D が同じ利用者・同じ日: 1 つの finding にまとめる
	putInactive(m, d, "app", "user:50", "withdrawn", "192.0.2.240", 2, 1, at(7, 0))
	putCand(m, d, "user:50", "R+D", at(6, 30), "2026-01-02", "reset", "192.0.2.241", "use", "192.0.2.242")
	m.put(d, "other", cwlogs.MetricSignalUsers, "user:79|R+D", float64(at(1, 0).Unix())) // sources に無いソース

	c, _ := signalChecks(t, st)
	obs, notes, err := c.EvaluateWithNotes(t.Context(), st, appWindow, appAllowlist(t))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Observation{}
	for _, o := range obs {
		got[o.Key] = o
	}
	if k := keysOf(got); k != "user:50|2026-10-21,user:70|2026-10-21,user:71|2026-10-21,user:72|2026-10-21,user:74|2026-10-21,user:76|2026-10-21" {
		t.Fatalf("obs: %s", k)
	}
	sig := func(o Observation) string { return strings.Join(o.Data["signals"].([]string), ",") }
	for key, want := range map[string]struct {
		sev     Severity
		signals string
		x       string // X の理由 (送り元=理由)
	}{
		"user:70|2026-10-21": {Medium, "R,D", ""},
		"user:71|2026-10-21": {High, "R,X", "192.0.2.201=reset_many"},
		"user:72|2026-10-21": {Medium, "N,D,X", "192.0.2.203=ip_list"},
		"user:74|2026-10-21": {Medium, "R,X", "192.0.2.10=cloud"},
		"user:76|2026-10-21": {High, "R,X", "192.0.2.207=signup_burst"},
		"user:50|2026-10-21": {Critical, "S,R,D", ""},
	} {
		o := got[key]
		if o.Severity != want.sev || sig(o) != want.signals {
			t.Errorf("%s: %v %s, want %v %s (%s)", key, o.Severity, sig(o), want.sev, want.signals, o.Summary)
		}
		var xs []string
		if x, ok := o.Data["x_reasons"].(map[string][]string); ok {
			for _, ip := range sortedMapKeys(x) {
				xs = append(xs, ip+"="+strings.Join(x[ip], ","))
			}
		}
		if strings.Join(xs, " ") != want.x {
			t.Errorf("%s: X %v, want %s", key, xs, want.x)
		}
	}
	o := got["user:70|2026-10-21"]
	if o.Data["reset_at"] != "2026-10-21T02:10:00Z" || o.Data["reset_ip"] != "192.0.2.220" || o.Data["use_ip"] != "192.0.2.221" || o.Data["prev_date"] != "2026-05-01" {
		t.Fatalf("data: %+v", o.Data)
	}
	if got["user:72|2026-10-21"].Data["prev_date"] != "none" {
		t.Fatalf("記録なし: %+v", got["user:72|2026-10-21"].Data)
	}
	if o := got["user:50|2026-10-21"]; o.Data["passed"] != 1.0 || o.Data["reset_ip"] != "192.0.2.241" {
		t.Fatalf("S と R のまとめ: %+v", o.Data)
	}
	if o := got["user:76|2026-10-21"]; strings.Join(o.Data["related"].([]string), ",") != signupBurstName || o.Data["signup_ip"] != "192.0.2.207" {
		t.Fatalf("related: %+v", o.Data)
	}
	if o := got["user:71|2026-10-21"]; o.Data["related"] != nil {
		t.Fatalf("related の無い finding: %+v", o.Data)
	}
	all := strings.Join(notes, "\n")
	if !strings.Contains(all, "app の X を足した組 (窓の中の日の和): N+D 1 人、N+D+X 1 人、R 2 人、R+D 2 人、R+X 3 人") || strings.Contains(all, "ip_ranges") {
		t.Fatalf("notes:\n%s", all)
	}
	// cloud_ranges を書いたのに ip_ranges が無い・suspect_ip_reasons を書いたのに ip_list が無い: X にその材料を使えないことを notes に出す
	c.Ranges, c.IPList = nil, nil
	_, notes, err = c.EvaluateWithNotes(t.Context(), st, appWindow, appAllowlist(t))
	if all := strings.Join(notes, "\n"); err != nil || !strings.Contains(all, "cloud_ranges を書いたが ip_ranges が無い") || !strings.Contains(all, "suspect_ip_reasons を書いたが ip_list が無い") {
		t.Fatalf("notes: %v\n%s", err, all)
	}
}

// signup_burst: 作られた ID が同じ日に user_inactive_access の印 (S・R) を持てば related で指す。ID ごとに、同じ日の登録の後の最初の利用の送り元を添える。
func TestSignupBurstRelatedAndFirstUse(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d := "2026-10-21"
	at := time.Date(2026, 10, 21, 1, 0, 0, 0, time.UTC)
	putSignup(m, d, "app", "192.0.2.207", 3, 3, at)
	for i, id := range []string{"user:76", "user:78", "user:80"} {
		m.put(d, "app", cwlogs.MetricSignupWindowIDs, "192.0.2.207|"+id, float64(at.Add(time.Duration(i)*time.Minute).Unix()))
	}
	m.put(d, "app", cwlogs.MetricSignupWindowUse, "192.0.2.207|user:76|192.0.2.207", float64(at.Add(10*time.Minute).Unix()))
	m.put(d, "app", cwlogs.MetricSignupWindowUse, "192.0.2.207|user:78|192.0.2.212", float64(at.Add(20*time.Minute).Unix()))
	putCand(m, d, "user:76", "R", at.Add(time.Hour), "", "reset", "192.0.2.206", "use", "192.0.2.207")
	putInactive(m, d, "app", "user:80", "withdrawn", "192.0.2.213", 1, 0, at.Add(2*time.Hour))
	_, c := signalChecks(t, st)
	obs := evaluate(t, c, st, appAllowlist(t))
	o, ok := obs["192.0.2.207|2026-10-21"]
	if !ok {
		t.Fatalf("%v", obs)
	}
	if strings.Join(o.Data["related"].([]string), ",") != userInactiveAccessName || strings.Join(o.Data["related_users"].([]string), ",") != "user:76,user:80" {
		t.Fatalf("related: %+v", o.Data)
	}
	uses := o.Data["first_use"].([]map[string]any)
	if len(uses) != 2 || uses[0]["id"] != "user:76" || uses[0]["first_ip"] != "192.0.2.207" || uses[0]["same_ip"] != true || uses[0]["at"] != "2026-10-21T01:10:00Z" ||
		uses[1]["id"] != "user:78" || uses[1]["first_ip"] != "192.0.2.212" || uses[1]["same_ip"] != false {
		t.Fatalf("first_use: %+v", uses)
	}
	// user_inactive_access を読まない設定では related を付けない
	c.Inactive = config.UserInactiveAccess{}
	if o := evaluate(t, c, st, appAllowlist(t))["192.0.2.207|2026-10-21"]; o.Data["related"] != nil {
		t.Fatalf("%+v", o.Data)
	}
}

// X の理由 multi_source (ADR 0099 の 6 節): 候補の再設定か利用の送り元の時に、その利用者が critical_wide 以上の広い送り元から使われた。
// user_multi_source も同じソースを読むときだけ。allowlist の source_ips の送り元は X にしない。
func TestUserInactiveAccessXMultiSource(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d := "2026-10-21"
	at := func(h, mi int) time.Time { return time.Date(2026, 10, 21, h, mi, 0, 0, time.UTC) }
	putCand(m, d, "user:77", "R", at(6, 0), "", "reset", "192.0.2.210", "use", "192.0.2.211") // R+X (multi_source)
	m.put(d, "app", cwlogs.MetricSignalIPWide, "user:77|use|192.0.2.211", 4)
	putCand(m, d, "user:78", "R", at(7, 0), "", "reset", "192.0.2.212", "use", "192.0.2.213") // critical_wide に届かない: 報告しない
	m.put(d, "app", cwlogs.MetricSignalIPWide, "user:78|use|192.0.2.213", 3)
	putCand(m, d, "user:79", "R", at(8, 0), "", "reset", "192.0.2.214", "use", "203.0.113.20") // source_ips の送り元は X にしない
	m.put(d, "app", cwlogs.MetricSignalIPWide, "user:79|use|203.0.113.20", 6)

	c, _ := signalChecks(t, st)
	c.Multi = config.UserMultiSource{Sources: []string{"app"}, HighWide: 5, CriticalWide: 4, NewWithin: "24h"}
	obs, _, err := c.EvaluateWithNotes(t.Context(), st, appWindow, appAllowlist(t))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Observation{}
	for _, o := range obs {
		got[o.Key] = o
	}
	if k := keysOf(got); k != "user:77|2026-10-21" {
		t.Fatalf("obs: %s", k)
	}
	o := got["user:77|2026-10-21"]
	x, _ := o.Data["x_reasons"].(map[string][]string)
	if o.Severity != High || strings.Join(x["192.0.2.211"], ",") != "multi_source" || strings.Join(o.Data["signals"].([]string), ",") != "R,X" {
		t.Fatalf("%+v", o.Data)
	}
	// user_multi_source を読まない設定では multi_source を使わない
	c.Multi = config.UserMultiSource{}
	obs, _, err = c.EvaluateWithNotes(t.Context(), st, appWindow, appAllowlist(t))
	if err != nil || len(obs) != 0 {
		t.Fatalf("%v %+v", err, obs)
	}
}

// signup_burst の観測には、送り元 (ip) を持たない物 (送り元の束・登録の方法の偏り・同じ JA4 の束ね) もある。
// X の材料に使うのは送り元 1 つの観測だけで、ほかは飛ばす (送り元の無い観測で run 全体が落ちていた)。
func TestUserInactiveAccessSignupWithoutIP(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d := "2026-10-21"
	at := func(h, mi int) time.Time { return time.Date(2026, 10, 21, h, mi, 0, 0, time.UTC) }
	putPrefix(m, d, "app", "2001:db8:4::/48", 6, 2, at(4, 0), map[string]float64{"2001:db8:4::1": 3, "2001:db8:4::2": 3}, nil)
	putCand(m, d, "user:76", "R", at(5, 0), "", "reset", "192.0.2.206", "use", "192.0.2.207") // R+X (同じ日の signup_burst の送り元)
	putSignup(m, d, "app", "192.0.2.207", 3, 3, at(1, 0))
	c, sb := signalChecks(t, st)
	if keys := keysOf(evaluate(t, sb, st, appAllowlist(t))); !strings.Contains(keys, "prefix|2001:db8:4::/48|2026-10-21") {
		t.Fatalf("送り元の無い観測が出ていない (試しの前提): %s", keys)
	}
	obs, _, err := c.EvaluateWithNotes(t.Context(), st, appWindow, appAllowlist(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 1 || obs[0].Key != "user:76|2026-10-21" || obs[0].Severity != High ||
		fmt.Sprint(obs[0].Data["x_reasons"]) != "map[192.0.2.207:[signup_burst]]" {
		t.Fatalf("obs: %+v", obs)
	}
}
