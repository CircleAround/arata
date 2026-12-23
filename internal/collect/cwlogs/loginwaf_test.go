package cwlogs

import (
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// login_waf_risk の材料 (ADR 0140 の 2 節)。値はすべて架空。実 AWS には接続しない。

const compromised = "awswaf:managed:aws:atp:signal:credential_compromised"

func loginRisk() config.LoginWAFRisk {
	r := config.DefaultChecks().LoginWAFRisk
	r.LoginPaths, r.Labels, r.AccountUpdateSeverity = []string{"/login", "/api/*/sessions"}, []string{compromised}, "medium"
	ep := func(path string, m ...string) config.LoginWAFEntry {
		return config.LoginWAFEntry{Endpoint: config.Endpoint{Methods: m, Path: path}}
	}
	upd := ep("/users/:id", "POST", "PATCH")
	upd.UserInPath, upd.AnyExtension = true, true
	r.WAFPaths = config.LoginWAFPaths{AccountUpdate: []config.LoginWAFEntry{upd}, AccountChange: []config.LoginWAFEntry{ep("/settings/bank_account", "POST")},
		Withdraw: []config.LoginWAFEntry{ep("/account/close", "POST"), ep("/account/close/confirm", "POST")}, EmailConfirm: []config.LoginWAFEntry{ep("/users/confirmation", "GET")}}
	return r
}

func loginWAFChecks() config.Checks {
	c := signupWAFChecks()
	c.LoginWAFRisk = loginRisk()
	return c
}

// クエリは 1 本のまま、ログインと書き込みの列だけが増える。書かなければ 1 文字も変わらない。
func TestLoginWAFQuery(t *testing.T) {
	p, _ := ProfileFor(wafSource())
	before, err := SignupWAFQuery(p, signupWAFChecks())
	if err != nil {
		t.Fatal(err)
	}
	c := signupWAFChecks()
	c.LoginWAFRisk.WAFPaths = loginRisk().WAFPaths // labels と login_paths が空なら動かない
	if q, err := SignupWAFQuery(p, c); err != nil || q.Query != before.Query {
		t.Fatalf("書いていないのに変わった: %v\n%s", err, q.Query)
	}
	q, err := SignupWAFQuery(p, loginWAFChecks())
	if err != nil {
		t.Fatal(err)
	}
	// :id の正規表現そのものは固定しない (ほかのクエリと共通の idSegment)
	checkGolden(t, "signup_waf_login_query.golden", strings.ReplaceAll(q.Query, uncaptureGroups(idSegment), "<:id>")+"\n")
	// ログインの行は印のラベルの付いた行だけを残す (登録の行を 10000 行の上限で押し出さない)
	if !strings.Contains(q.Query, `(ispresent(sw_login) and @message like /"name":"(?:`+compromised+`)"/)`) {
		t.Fatalf("ラベルの無いログインを残す:\n%s", q.Query)
	}
	// 罠の入口が無くても、同じ形で動く
	c = loginWAFChecks()
	c.TrapHit.WAFPaths, c.SignupWAFRisk.Labels = nil, nil
	if q, err = SignupWAFQuery(p, c); err != nil || strings.Contains(q.Query, "sw_trap") || !strings.Contains(q.Query, "ispresent(sw_login)") {
		t.Fatalf("%v\n%s", err, q.Query)
	}
}

func mpRegex(t *testing.T, q, name string) *regexp.Regexp {
	t.Helper()
	for _, line := range strings.Split(q, "\n") {
		if strings.HasPrefix(line, "| parse sw_mp /") && strings.Contains(line, "(?<"+name+">") {
			return regexp.MustCompile(strings.ReplaceAll(strings.TrimSuffix(strings.TrimPrefix(line, "| parse sw_mp /"), "/"), "(?<", "(?P<"))
		}
	}
	t.Fatalf("no parse for %s in\n%s", name, q)
	return nil
}

func TestLoginWAFQueryMatch(t *testing.T) {
	q, err := SignupWAFQuery(Profile{}, loginWAFChecks())
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		name, in string
		want     bool
	}{
		{"sw_login", "POST /login", true}, {"sw_login", "POST /Login/?next=/x", true}, {"sw_login", "GET /login", false}, {"sw_login", "POST /login/otp", false},
		{"sw_login", "POST /api/v1/sessions", true},
		{"sw_account_update", "POST /users/42", true}, {"sw_account_update", "PATCH /users/42.json", true}, {"sw_account_update", "DELETE /users/42", false}, {"sw_account_update", "POST /users", false},
		{"sw_account_change", "POST /settings/bank_account", true}, {"sw_account_change", "PATCH /settings/bank_account", false},
		{"sw_withdraw", "POST /account/close/confirm", true}, {"sw_withdraw", "POST /account/closed", false},
		{"sw_email_confirm", "GET /users/confirmation?confirmation_token=x", true}, {"sw_email_confirm", "POST /users/confirmation", false},
	} {
		if got := mpRegex(t, q.Query, x.name).MatchString(x.in); got != x.want {
			t.Errorf("%s %q: %v", x.name, x.in, got)
		}
	}
	re := mpRegex(t, q.Query, "sw_u0")
	if m := re.FindStringSubmatch("PATCH /users/42.json?x=1"); m == nil || m[re.SubexpIndex("sw_u0")] != "42" {
		t.Fatalf("パスの利用者の ID: %v", m)
	}
}

// 9000 字を超える文は、収集の時だけでなく config check・doctor (LongQueries) でも捕まえる。
func TestLoginWAFLongQuery(t *testing.T) {
	c := loginWAFChecks()
	col, err := New(wafSource(), c, &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	if l := col.LongQueries(); len(l) != 0 {
		t.Fatalf("%v", l)
	}
	for i := 0; i < config.MaxWAFPaths; i++ {
		c.SignupWAF.CreationPaths = append(c.SignupWAF.CreationPaths, "/s"+strconv.Itoa(i)+strings.Repeat("a", 190))
		c.LoginWAFRisk.LoginPaths = append(c.LoginWAFRisk.LoginPaths, "/l"+strconv.Itoa(i)+strings.Repeat("a", 190))
		c.LoginWAFRisk.Labels = append(c.LoginWAFRisk.Labels, "awswaf:managed:aws:atp:"+strings.Repeat("b", 100)+strconv.Itoa(i))
	}
	if col, err = New(wafSource(), c, &cwlogstest.Fake{}); err != nil {
		t.Fatal(err)
	}
	if l := col.LongQueries(); len(l) != 1 || !strings.Contains(l[0], WAFSignupPartsQuery) || !strings.Contains(l[0], "login_waf_risk") {
		t.Fatalf("%v", l)
	}
	if _, err := SignupWAFQuery(col.prof, c); err == nil {
		t.Fatal("収集は送らずに止める")
	}
}

// lwRow は signup_waf の、ログインか書き込みの行。
func lwRow(at, ip, method, action, col, pathUser string, n int, labels ...string) map[string]string {
	r := swRow(at, ip, swJA4Tool, method, "0", "0", n)
	r["action"], r[col] = action, "1"
	if pathUser != "" {
		r[loginPathUser] = pathUser
	}
	for _, l := range labels {
		r[signupWAFColumn(l)] = strconv.Itoa(n)
	}
	return r
}

func putWAFParts(t *testing.T, c config.Checks, rows []map[string]string) map[string]float64 {
	t.Helper()
	parts := &memParts{}
	at := time.Date(2026, 10, 21, 10, 0, 0, 0, time.UTC)
	if err := parts.PutPart(t.Context(), "waf", WAFSignupPartsQuery, at, time.Hour, rows, 3); err != nil {
		t.Fatal(err)
	}
	sink := &sinkRecorder{}
	if err := (&Collector{src: wafSource(), checks: c, Parts: parts}).emitSignupWAF(t.Context(), at, at.Add(14*time.Hour), sink); err != nil {
		t.Fatal(err)
	}
	return sink.metrics()
}

func TestEmitLoginWAF(t *testing.T) {
	col := func(k string) string { return loginWAFColumns[k] }
	rows := []map[string]string{
		lwRow("2026-10-21 10:00:00.000", "198.51.100.7", "POST", "ALLOW", loginPostColumn, "", 2, compromised),
		lwRow("2026-10-21 10:01:00.000", "198.51.100.7", "POST", "ALLOW", loginPostColumn, "", 1), // 印なし: 残さない
		lwRow("2026-10-21 10:02:00.000", "bad", "POST", "ALLOW", loginPostColumn, "", 1, compromised),
		lwRow("2026-10-21 10:05:00.000", "198.51.100.7", "POST", "ALLOW", col("account_update"), "42", 1),
		lwRow("2026-10-21 10:05:00.000", "198.51.100.7", "PATCH", "ALLOW", col("account_update"), "42", 2),
		lwRow("2026-10-21 10:06:00.000", "198.51.100.7", "POST", "BLOCK", col("account_change"), "", 1),
		lwRow("2026-10-21 10:07:00.000", "198.51.100.7", "POST", "x|y", col("withdraw"), "a|b", 1),
	}
	m := putWAFParts(t, loginWAFChecks(), rows)
	key := func(min int) string {
		return "198.51.100.7|" + strconv.FormatInt(time.Date(2026, 10, 21, 10, min, 0, 0, time.UTC).Unix(), 10)
	}
	want := map[string]float64{
		MetricLoginWAFPosts + "|" + key(0):                            2,
		MetricLoginWAFLabels + "|" + key(0) + "|" + compromised:       2,
		MetricLoginWAFWrites + "|" + key(5) + "|account_update|ALLOW": 3,
		MetricLoginWAFPathUsers + "|" + key(5) + "|account_update|42": 3,
		MetricLoginWAFWrites + "|" + key(6) + "|account_change|BLOCK": 1,
		MetricLoginWAFWrites + "|" + key(7) + "|withdraw|" + otherKey: 1,
	}
	n := 0
	for k, v := range m {
		k = strings.TrimPrefix(k, "2026-10-21|")
		if strings.HasPrefix(k, "login_") {
			n++
			if want[k] != v {
				t.Errorf("%s = %v, want %v", k, v, want[k])
			}
		}
	}
	if n != len(want) {
		t.Errorf("%d 個, want %d: %v", n, len(want), m)
	}
	for k := range putWAFParts(t, signupWAFChecks(), rows) {
		if strings.Contains(k, "|login_") {
			t.Fatalf("書かずに残した: %s", k)
		}
	}
}

// 登録の判定の値は、ログインの行が混ざっても変わらない。
func TestLoginRowsDoNotChangeSignup(t *testing.T) {
	r := lwRow("2026-10-21 10:00:00.000", "198.51.100.7", "POST", "ALLOW", loginPostColumn, "", 3, compromised, riskHigh)
	for k := range putWAFParts(t, loginWAFChecks(), []map[string]string{r}) {
		if strings.Contains(k, MetricWAFSignupRiskPosts) || strings.Contains(k, MetricWAFSignupPostsTotal) {
			t.Fatalf("ログインを登録に数えた: %s", k)
		}
	}
}

func TestEmitLoginWAFDropped(t *testing.T) {
	var rows []map[string]string
	for i := 0; i < loginWAFPostTop+2; i++ {
		rows = append(rows, lwRow("2026-10-21 10:"+strconv.Itoa(10+i%50)+":00.000", netip.AddrFrom4([4]byte{10, 0, byte(i / 256), byte(i)}).String(), "POST", "ALLOW", loginPostColumn, "", 1, compromised))
	}
	if m := putWAFParts(t, loginWAFChecks(), rows); m["2026-10-21|"+MetricLoginWAFPostsDropped+"|"] != 2 {
		t.Fatalf("%v", m["2026-10-21|"+MetricLoginWAFPostsDropped+"|"])
	}
}

func loginActivity(t *testing.T, risk config.LoginWAFRisk) map[string]float64 {
	t.Helper()
	var ev []cwlogstest.Event
	n := 0
	add := func(at time.Time, method, uri, ip string, status int, extra ...string) {
		n++
		ev = append(ev, userReq(at, rid(n), method, uri, ip, status, extra...)...)
	}
	add(day21(2, 10, 0), "POST", "/login", "198.51.100.30", 302, "auth result=success kind=user id=80 via=password")
	add(day21(2, 20, 30), "POST", "/login", "198.51.100.30", 302, "auth result=success kind=user id=80 via=password")
	add(day21(2, 30, 0), "POST", "/login", "198.51.100.30", 401, "auth result=failure kind=user id=80 via=password")
	add(day21(2, 12, 0), "POST", "/messages", "198.51.100.30", 302, "actor kind=user id=80")
	add(day21(2, 14, 0), "POST", "/messages", "198.51.100.30", 302, "actor kind=user id=80")
	add(day21(2, 15, 0), "PATCH", "/account/email", "198.51.100.77", 200, "actor kind=user id=80")
	add(day21(2, 17, 0), "GET", "/items", "198.51.100.30", 200, "actor kind=user id=81")
	add(day21(3, 10, 0), "PUT", "/password/reset", "198.51.100.31", 302, "auth result=success kind=user id=82 via=reset") // 再設定はログインに数えない
	add(day21(3, 40, 0), "POST", "/login", "198.51.100.32", 302, "auth result=success kind=user id=83 via=password")
	sim := &cwlogstest.Sim{Events: ev}
	f := &cwlogstest.Fake{}
	f.On("as "+activityHits, sim.Response(nil))
	c := afterChecks()
	c.LoginWAFRisk = risk
	col, err := New(signalSource(), c, f)
	if err != nil {
		t.Fatal(err)
	}
	col.Now = func() time.Time { return activityNow }
	col.Parts, col.LastSeen = &memParts{}, &memLastSeen{since: "2026-01-01"}
	col.Select(map[record.Kind]bool{record.KindHTTPUserActivity: true})
	sink := &sinkRecorder{}
	if err := col.Collect(t.Context(), collect.Window{From: activityNow.Add(-time.Hour), To: activityNow}, sink); err != nil {
		t.Fatal(err)
	}
	return sink.metrics()
}

func TestEmitLoginIDs(t *testing.T) {
	for k := range loginActivity(t, config.DefaultChecks().LoginWAFRisk) {
		if strings.Contains(k, "|login_") {
			t.Fatalf("書かずに残した: %s", k)
		}
	}
	m := loginActivity(t, loginRisk())
	u := func(h, min int) string { return strconv.FormatInt(day21(h, min, 0).Unix(), 10) }
	day := "2026-10-21|"
	want := map[string]float64{
		// 値は最後の分 (同じ時の 2 回のログインは 1 つの行になる)
		day + MetricLoginIDs + "|user:80|198.51.100.30|" + u(2, 10):                                  float64(day21(2, 20, 0).Unix()),
		day + MetricLoginIDs + "|user:83|198.51.100.32|" + u(3, 40):                                  float64(day21(3, 40, 0).Unix()),
		day + MetricLoginWrites + "|user:80|198.51.100.30|outbound|" + u(2, 12) + "|" + u(2, 14):     2,
		day + MetricLoginWrites + "|user:80|198.51.100.77|email_change|" + u(2, 15) + "|" + u(2, 15): 1,
	}
	n := 0
	for k, v := range m {
		if !strings.Contains(k, "|login_") || strings.Contains(k, "|"+MetricLoginHours+"|") {
			continue
		}
		n++
		if want[k] != v {
			t.Errorf("%s = %v, want %v", k, v, want[k])
		}
	}
	if n != len(want) || !(m[day+MetricLoginHours+"|"] >= 1) || m[day+record.MetricUserIPRecorded+"|"] != 1 {
		t.Fatalf("%d 個, want %d; %v", n, len(want), m)
	}
	r := loginRisk()
	r.MaxLoginsPerDay = 1
	m = loginActivity(t, r)
	if m[day+MetricLoginIDsDropped+"|"] != 1 || m[day+MetricLoginIDs+"|user:80|198.51.100.30|"+u(2, 10)] == 0 {
		t.Fatalf("上限: %v", m)
	}
}

// A の行も signup_waf の行もログ由来 (ADR 0041)。任意の行から login_waf_risk の日の値を作る。
// 守る規則:
//   - key の利用者・送り元・種類・分は、どれも決まった形だけ (送り元の読めない書き込みは "-")。値は有限で 1 以上
//   - 最後の分は最初の分より前にならず、どちらも同じ日。WAF の action は決まった形だけ、パスの利用者の ID は ID の形だけ
func FuzzLoginRows(f *testing.F) {
	f.Add("2026-10-21 02:00:00.000", "1792548600000", "1792548700000", "198.51.100.7", "2", "user", "50", "user", "50", "password", "ALLOW", "42")
	f.Add("2026-10-21 02:00:00.000", "", "", "x", "1e308", "user", "a|b", "user", "none", "reset", "a|b", "a b")
	f.Add("bad", "NaN", "-1", "fe80::1%eth0", "NaN", "", "", "", "", "", "", "")
	f.Fuzz(func(t *testing.T, at, first, last, ip, n, akind, aid, kind, id, via, action, pathUser string) {
		row := map[string]string{"t": at, "a_t": first, "a_t2": last, "ip": ip, activityHits: n, "a_akind": akind, "a_aid": aid, "a_avia": via,
			"user_kind": kind, "user_id": id, "a_n_ok": n, activityWrites: n, AfterCol("outbound"): n, AfterCol("email_change"): "1"}
		parts := &memParts{}
		col, _ := activityCollector(t, nil, parts, activityNow, record.KindHTTPUserActivity)
		col.checks.LoginWAFRisk = loginRisk()
		h := time.Date(2026, 10, 21, 2, 0, 0, 0, time.UTC)
		if err := parts.PutParts(t.Context(), col.src.ID, ActivityPartsQuery, h, []map[string]string{row, row}, 0); err != nil {
			t.Fatal(err)
		}
		sink := &sinkRecorder{}
		if err := col.emitActivity(t.Context(), DayStart(h), h.Add(2*time.Hour), sink); err != nil {
			t.Fatal(err)
		}
		var recs []record.Metric
		for _, r := range sink.recs {
			recs = append(recs, r.(record.Metric))
		}
		w := map[string]string{"t": at, "ip": ip, "action": action, "method": "POST", "n": n, loginPostColumn: "1", loginWAFColumns["withdraw"]: "1",
			loginPathUser: pathUser, signupWAFColumn(compromised): n}
		posts, writes, users := loginWAFDays([]map[string]string{w, w}, riskLabelColumns([]string{compromised}))
		minute := func(date, s string) time.Time {
			sec, err := strconv.ParseInt(s, 10, 64)
			if m := time.Unix(sec, 0).UTC(); err != nil || sec%60 != 0 || m.Format(record.DateLayout) != date {
				t.Fatalf("分 %q (%s)", s, date)
			}
			return time.Unix(sec, 0)
		}
		addr := func(s string) {
			if a, err := netip.ParseAddr(s); err != nil || a.String() != s || a.Zone() != "" {
				t.Fatalf("送り元 %q", s)
			}
		}
		for _, days := range []map[string]map[string]float64{writes, users} {
			for d, m := range days {
				for k, v := range m {
					ks := strings.Split(k, "|")
					if len(ks) != 4 || !slices.Contains(config.LoginWAFKinds, ks[2]) || !(v >= 1) || math.IsInf(v, 0) || !regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`).MatchString(ks[3]) {
						t.Fatalf("%q %v", k, v)
					}
					addr(ks[0])
					minute(d, ks[1])
				}
			}
		}
		for d, m := range posts {
			for k, v := range m {
				ks := strings.Split(k, "|")
				if len(ks) != 2 || !(v.risky >= 1) || math.IsInf(v.risky, 0) {
					t.Fatalf("%q %+v", k, v)
				}
				addr(ks[0])
				minute(d, ks[1])
			}
		}
		for _, m := range recs {
			ks := strings.Split(m.Key, "|")
			user := func() {
				k, id, _ := strings.Cut(ks[0], ":")
				if !ValidUserKind(k) || !ValidUserID(id) || id == "none" && m.Metric == MetricLoginIDs {
					t.Fatalf("利用者 %q", m.Key)
				}
			}
			switch m.Metric {
			case MetricLoginIDs:
				user()
				addr(ks[1])
				if to := minute(m.Date, strconv.FormatInt(int64(m.Value), 10)); len(ks) != 3 || to.Before(minute(m.Date, ks[2])) || via == "reset" {
					t.Fatalf("%+v", m)
				}
			case MetricLoginWrites:
				user()
				if ks[1] != "-" {
					addr(ks[1])
				}
				if len(ks) != 5 || !slices.Contains(config.AfterResetKinds, ks[2]) || minute(m.Date, ks[4]).Before(minute(m.Date, ks[3])) || !(m.Value >= 1) || math.IsInf(m.Value, 0) {
					t.Fatalf("%+v", m)
				}
			}
		}
	})
}

// waf_paths のパスは利用者の設定 (ADR 0041)。検証を通った任意のパスで、クエリの正規表現を確かめる。
// 守る規則: Go でも読め (Insights の /…/ から抜け出さない)、書いたメソッドだけに当たり、MatchGlob が当たるパスに当たる。
func FuzzLoginWAFPathRegex(f *testing.F) {
	for _, s := range []string{"/users/:id", "/a/**", "/", "/a.b/*", "/x$y/(z)", "/**/close", "/users/12/:id"} {
		f.Add(s, "/users/42")
	}
	f.Fuzz(func(t *testing.T, p, path string) {
		e := config.Endpoint{Method: "POST", Path: p}
		if e.ValidateWatched() != nil || strings.ContainsAny(path, "\n\r") || !strings.HasPrefix(path, "/") {
			return
		}
		c := loginWAFChecks()
		c.LoginWAFRisk.WAFPaths = config.LoginWAFPaths{Withdraw: []config.LoginWAFEntry{{Endpoint: e, UserInPath: strings.Count(p+"/", "/:id/") == 1}}}
		q, err := SignupWAFQuery(Profile{}, c)
		if err != nil {
			return // 長すぎる
		}
		if strings.Count(q.Query, "\n") > 20 {
			t.Fatalf("%s", q.Query)
		}
		re := mpRegex(t, q.Query, "sw_withdraw")
		if re.MatchString("GET " + path) {
			t.Fatalf("メソッドを見ない: %s", re)
		}
		if MatchGlob("", p, path) && !re.MatchString("POST "+path) {
			t.Fatalf("%q が %q に当たらない: %s", p, path, re)
		}
		if strings.Contains(q.Query, "sw_u0") {
			if m := mpRegex(t, q.Query, "sw_u0"); re.MatchString("POST "+path) != m.MatchString("POST "+path) {
				t.Fatalf("利用者の ID の正規表現が違う当たり方をする: %s", m)
			}
		}
	})
}
