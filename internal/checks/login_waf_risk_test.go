package checks

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// login_waf_risk (ADR 0140)。値はすべて架空。ログインは 10-21 10:00 の user:1 で、min はそこからの分。

const (
	loginLabel = "awswaf:managed:aws:atp:signal:credential_compromised"
	loginIP    = "198.51.100.7"
	otherIP    = "198.51.100.200"
	relayIP    = "10.1.2.3" // strengthTable の中継の出口
	loginKey   = "user:1|2026-10-21"
)

func loginCheck() LoginWAFRisk {
	c := config.DefaultChecks().LoginWAFRisk
	c.LoginPaths, c.Labels, c.AccountUpdateSeverity = []string{"/login"}, []string{loginLabel}, "medium"
	ep := []config.Endpoint{{Method: "POST", Path: "/x"}}
	return LoginWAFRisk{Config: c, WAF: config.SignupWAF{Sources: []string{"waf"}, CreationPaths: []string{"/users"}},
		After: config.AfterReset{Outbound: ep, EmailChange: ep, PasswordChange: ep, LinkChange: ep, AccountUpdate: ep}}
}

func withSeverity(s string) LoginWAFRisk {
	c := loginCheck()
	c.Config.AccountUpdateSeverity = s
	return c
}

func loginAt(min int) time.Time { return time.Date(2026, 10, 21, 10, min, 0, 0, time.UTC) }

func unix(t time.Time) string { return strconv.FormatInt(t.Unix(), 10) }

type seed func(m metricSeed)

func login(user, ip string, from, to int) seed {
	return func(m metricSeed) {
		m.put(loginAt(from).Format(record.DateLayout), "app", cwlogs.MetricLoginIDs, user+"|"+ip+"|"+unix(loginAt(from)), float64(loginAt(to).Unix()))
	}
}

func post(ip string, min int, n float64) seed {
	return func(m metricSeed) {
		day, k := loginAt(min).Format(record.DateLayout), ip+"|"+unix(loginAt(min))
		m.put(day, "waf", cwlogs.MetricLoginWAFPosts, k, n)
		m.put(day, "waf", cwlogs.MetricLoginWAFLabels, k+"|"+loginLabel, n)
	}
}

func write(ip, kind string, from, to int, n float64) seed {
	return func(m metricSeed) {
		m.put(loginAt(from).Format(record.DateLayout), "app", cwlogs.MetricLoginWrites, "user:1|"+ip+"|"+kind+"|"+unix(loginAt(from))+"|"+unix(loginAt(to)), n)
	}
}

func wafReqAction(ip, kind, action string, min int, n float64) seed {
	return func(m metricSeed) {
		m.put(loginAt(min).Format(record.DateLayout), "waf", cwlogs.MetricLoginWAFWrites, ip+"|"+unix(loginAt(min))+"|"+kind+"|"+action, n)
	}
}

func wafReq(ip, kind string, min int, n float64) seed { return wafReqAction(ip, kind, "ALLOW", min, n) }

func pathUser(ip, kind, id string, min int) seed {
	return func(m metricSeed) {
		m.put(loginAt(min).Format(record.DateLayout), "waf", cwlogs.MetricLoginWAFPathUsers, ip+"|"+unix(loginAt(min))+"|"+kind+"|"+id, 1)
	}
}

func loginEval(t *testing.T, c LoginWAFRisk, seeds ...seed) (map[string]Observation, []string) {
	t.Helper()
	st := newStore(t)
	for _, s := range seeds {
		s(metricSeed{st, t})
	}
	obs, notes, err := c.EvaluateWithNotes(context.Background(), st, appWindow, prefixAllowlist(t))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Observation{}
	for _, o := range obs {
		out[o.Key] = o
	}
	return out, notes
}

// loginOne は、印の付いた user:1 のログイン (loginIP、0 分) に seeds を重ねた観測。
func loginOne(t *testing.T, c LoginWAFRisk, seeds ...seed) Observation {
	t.Helper()
	obs, _ := loginEval(t, c, append([]seed{post(loginIP, 0, 1), login("user:1", loginIP, 0, 0)}, seeds...)...)
	o, ok := obs[loginKey]
	if !ok {
		t.Fatalf("%v", obs)
	}
	return o
}

// 重大度の表 (1 節) と、下げる条件ごとの「印が重なれば high」(4 節)。
func TestLoginWAFRiskSeverity(t *testing.T) {
	high := map[string]seed{
		"email_change":     write(loginIP, "email_change", 10, 10, 1),
		"link_change":      write(loginIP, "link_change", 10, 10, 1),
		"change_elsewhere": write(otherIP, "password_change", 10, 10, 1),
		"outbound":         write(loginIP, "outbound", 10, 20, 5),
		"account_change":   wafReq(loginIP, "account_change", 10, 1),
		"withdraw":         wafReq(loginIP, "withdraw", 10, 4),
	}
	pw, upd, wupd := write(loginIP, "password_change", 5, 5, 1), write(loginIP, "account_update", 5, 5, 1), wafReq(loginIP, "account_update", 5, 1)
	wd := wafReq(loginIP, "withdraw", 6, 3)
	bases := []struct {
		name  string
		c     LoginWAFRisk
		seeds []seed
		want  Severity
	}{
		{"結べただけ", loginCheck(), nil, Low},
		{"パスワードの変更だけ", loginCheck(), []seed{pw}, Low},
		{"退会だけ", loginCheck(), []seed{wd}, Low},
		{"確かめのリンクだけ", loginCheck(), []seed{wafReq(loginIP, "email_confirm", 10, 1)}, Low},
		{"送信が少ない", loginCheck(), []seed{write(loginIP, "outbound", 5, 6, 4)}, Low},
		{"アカウントの変更 low", withSeverity("low"), []seed{upd}, Low},
		{"アカウントの変更 medium", loginCheck(), []seed{upd}, Medium},
		{"アカウントの変更 high", withSeverity("high"), []seed{upd}, High},
		{"WAF のアカウントの変更 low", withSeverity("low"), []seed{wupd}, Low},
		{"WAF のアカウントの変更 medium", loginCheck(), []seed{wupd}, Medium},
		{"パスワードとアカウントの変更", withSeverity("low"), []seed{pw, upd}, Low},
	}
	for _, b := range bases {
		o := loginOne(t, b.c, b.seeds...)
		if o.Severity != b.want {
			t.Errorf("%s: %s, want %s (%v)", b.name, o.Severity, b.want, o.Data["later"])
		}
		for name, s := range high {
			if name == "outbound" && b.name == "送信が少ない" {
				continue // 同じ種類
			}
			o := loginOne(t, b.c, append(slices.Clone(b.seeds), s)...)
			if o.Severity != High || !slices.Contains(o.Data["later"].([]string), name) {
				t.Errorf("%s + %s: %s %v", b.name, name, o.Severity, o.Data["later"])
			}
		}
	}
	for _, sev := range []string{"low", "medium"} {
		for name, s := range map[string][]seed{
			"別の送り元": {write(otherIP, "account_update", 5, 5, 1)},
			"アプリの変更の後の確かめのリンク":  {upd, wafReq(loginIP, "email_confirm", 8, 1)},
			"WAF の変更の後の確かめのリンク": {wupd, wafReq(loginIP, "email_confirm", 8, 1)},
		} {
			if o := loginOne(t, withSeverity(sev), s...); o.Severity != High {
				t.Errorf("%s (%s): %s %v", name, sev, o.Severity, o.Data["later"])
			}
		}
		// 変更より前の確かめのリンク・別の送り元のリンク・窓の外のリンクは印にしない
		for _, s := range []seed{wafReq(loginIP, "email_confirm", 3, 1), wafReq(otherIP, "email_confirm", 8, 1), wafReq(loginIP, "email_confirm", 61, 1)} {
			if o := loginOne(t, withSeverity(sev), upd, s); o.Severity != Severity(sev) {
				t.Errorf("確かめのリンク (%s): %s %v", sev, o.Severity, o.Data["later"])
			}
		}
	}
}

func TestLoginWAFRiskWithdrawOthers(t *testing.T) {
	wd := wafReq(loginIP, "withdraw", 10, 1)
	for _, x := range []struct {
		name string
		s    []seed
		want Severity
	}{
		{"窓の中のほかの利用者", []seed{wd, login("user:2", loginIP, 60, 60)}, High},
		{"窓の後のほかの利用者", []seed{wd, login("user:2", loginIP, 61, 61)}, Low},
		{"窓の前のほかの利用者", []seed{wd, login("user:2", loginIP, -1, -1)}, Low},
		{"別の送り元のほかの利用者", []seed{wd, login("user:2", otherIP, 10, 10)}, Low},
		{"同じ利用者", []seed{wd, login("user:1", loginIP, 20, 20)}, Low},
		{"退会が無い", []seed{login("user:2", loginIP, 10, 10)}, Low},
	} {
		if o := loginOne(t, loginCheck(), x.s...); o.Severity != x.want {
			t.Errorf("%s: %s %v", x.name, o.Severity, o.Data["later"])
		}
	}
}

// 窓: 後の動きは [ログイン, ログイン + 窓]。送信だけは outbound_window。日をまたいでも読む。
func TestLoginWAFRiskWindows(t *testing.T) {
	for _, x := range []struct {
		name string
		s    seed
		want Severity
	}{
		{"60 分", write(loginIP, "email_change", 60, 60, 1), High},
		{"61 分", write(loginIP, "email_change", 61, 61, 1), Low},
		{"ログインの前", write(loginIP, "email_change", -5, -1, 1), Low},
		{"行の幅が重なる", write(loginIP, "email_change", -5, 1, 1), High},
		{"送信は 30 分", write(loginIP, "outbound", 31, 40, 9), Low},
		{"止めた口座の変更", wafReqAction(loginIP, "account_change", "BLOCK", 10, 9), Low},
		{"別の送り元の口座の変更", wafReq(otherIP, "account_change", 10, 9), Low},
	} {
		if o := loginOne(t, loginCheck(), x.s); o.Severity != x.want {
			t.Errorf("%s: %s %v", x.name, o.Severity, o.Data["later"])
		}
	}
	// 評価する日 (10-20・10-21) の前の日の 23:50 のログインを、次の日の書き込みで上げる
	min := -(34*60 + 10) // 10-19 23:50
	obs, _ := loginEval(t, loginCheck(), post(loginIP, min, 1), login("user:1", loginIP, min, min), write(loginIP, "email_change", min+20, min+20, 1))
	if o := obs["user:1|2026-10-19"]; len(obs) != 1 || o.Severity != High {
		t.Fatalf("%+v", obs)
	}
}

func TestLoginWAFRiskJoin(t *testing.T) {
	obs, _ := loginEval(t, loginCheck(),
		post(loginIP, 0, 1), login("user:1", loginIP, 1, 1), // 1 分の差
		login("user:2", loginIP, 3, 3),                                    // 遠い
		login("user:3", otherIP, 0, 0),                                    // 別の送り元
		post("203.0.113.20", 0, 1), login("user:4", "203.0.113.20", 0, 0), // source_ips
		post("198.51.100.9", 30, 1), login("user:5", "198.51.100.9", 10, 50), // 行の幅の中
		func(m metricSeed) { // 数えない WAF のソース
			m.put("2026-10-21", "other", cwlogs.MetricLoginWAFPosts, otherIP+"|"+unix(loginAt(0)), 1)
		})
	if keysOf(obs) != "user:1|2026-10-21,user:5|2026-10-21" {
		t.Fatal(keysOf(obs))
	}
	if o := obs["user:5|2026-10-21"]; o.Data["login_at"] != "2026-10-21T10:30:00Z" || o.Data["estimated"] != true || fmt.Sprint(o.Data["labels"]) != "["+loginLabel+"]" {
		t.Fatalf("%+v", o.Data)
	}
	// 同じ日の 2 回のログインは 1 つの Key で、重い方を取る
	o := loginOne(t, loginCheck(), post(loginIP, 200, 1), login("user:1", loginIP, 200, 200), write(loginIP, "email_change", 210, 210, 1))
	if o.Severity != High || o.Data["logins"] != 2 || o.Data["login_at"] != "2026-10-21T10:00:00Z" {
		t.Fatalf("%+v", o)
	}
}

// ambiguous は重大度を下げない。
func TestLoginWAFRiskAmbiguous(t *testing.T) {
	obs, _ := loginEval(t, loginCheck(), post(loginIP, 0, 1), login("user:1", loginIP, 0, 0), login("user:2", loginIP, 0, 0), write(loginIP, "email_change", 5, 5, 1))
	if o := obs[loginKey]; o.Severity != High || o.Data["ambiguous"] != true || obs["user:2|2026-10-21"].Data["ambiguous"] != true {
		t.Fatalf("%+v", obs)
	}
	if o := loginOne(t, loginCheck(), post(loginIP, 0, 3)); o.Data["ambiguous"] != true || o.Severity != Low {
		t.Fatalf("%+v", o)
	}
	if o := loginOne(t, loginCheck()); o.Data["ambiguous"] != false {
		t.Fatalf("%+v", o)
	}
}

// 中継の出口では WAF の印を外して理由を残す。アプリの印は残る。
func TestLoginWAFRiskRelay(t *testing.T) {
	c := loginCheck()
	c.Ranges = strengthTable(t)
	base := []seed{post(relayIP, 0, 1), login("user:1", relayIP, 0, 0), login("user:2", relayIP, 5, 5), wafReq(relayIP, "account_update", 5, 1),
		wafReq(relayIP, "email_confirm", 6, 1), wafReq(relayIP, "account_change", 7, 1), wafReq(relayIP, "withdraw", 8, 9)}
	obs, _ := loginEval(t, c, base...)
	o := obs[loginKey]
	r, _ := o.Data["relay"].(map[string]any)
	if o.Severity != Low || r["provider"] != "icloud_relay" || fmt.Sprint(r["unmarked"]) != "[account_change account_update email_confirm withdraw withdraw_other_logins]" {
		t.Fatalf("%s %+v", o.Severity, o.Data)
	}
	for _, kind := range []string{"email_change", "link_change"} {
		obs, _ = loginEval(t, c, append(slices.Clone(base), write(relayIP, kind, 9, 9, 1))...)
		if o := obs[loginKey]; o.Severity != High {
			t.Fatalf("%s: %+v", kind, o)
		}
	}
	c.Config.AccountUpdateSeverity = "high"
	obs, _ = loginEval(t, c, append(slices.Clone(base), write(relayIP, "account_update", 9, 9, 1))...)
	if o := obs[loginKey]; o.Severity != High {
		t.Fatalf("%+v", o)
	}
}

// path_user_match は事実を出すだけで、重大度を変えない。
func TestLoginWAFRiskPathUser(t *testing.T) {
	upd := wafReq(loginIP, "account_update", 5, 1)
	for id, want := range map[string]any{"1": true, "2": false, "": nil} {
		s := []seed{upd}
		if id != "" {
			s = append(s, pathUser(loginIP, "account_update", id, 5))
		}
		if o := loginOne(t, loginCheck(), s...); o.Severity != Medium || o.Data["path_user_match"] != want || o.Data["account_update_ambiguous"] != true {
			t.Errorf("%q: %s %+v", id, o.Severity, o.Data)
		}
	}
	if o := loginOne(t, loginCheck(), upd, pathUser(loginIP, "account_update", "1", 5), pathUser(loginIP, "account_update", "2", 5)); o.Data["path_user_match"] != false {
		t.Errorf("混ざった: %+v", o.Data)
	}
	if o := loginOne(t, loginCheck(), wafReq(loginIP, "account_change", 5, 1), pathUser(loginIP, "account_change", "2", 5)); o.Severity != High || o.Data["path_user_match"] != false {
		t.Errorf("食い違いで下げた: %+v", o)
	}
}

// 分からないことを黙って「後の動きなし」にしない。重大度は下げない。
func TestLoginWAFRiskUnknown(t *testing.T) {
	if o := loginOne(t, loginCheck()); o.Data["later_unknown"] != nil {
		t.Fatalf("%+v", o.Data)
	}
	unknown := func(o Observation, k string) string {
		m, _ := o.Data["later_unknown"].(map[string]any)
		return fmt.Sprint(m[k])
	}
	c := loginCheck()
	c.After = config.AfterReset{}
	if o := loginOne(t, c); unknown(o, "kinds") != "[outbound email_change password_change link_change account_update]" || !strings.Contains(o.Summary, "分からない") {
		t.Fatalf("%+v", o)
	}
	// WAF で数えていれば、アカウントの変更は分かる
	c.Config.WAFPaths.AccountUpdate = []config.LoginWAFEntry{{Endpoint: config.Endpoint{Method: "POST", Path: "/x"}}}
	if o := loginOne(t, c); unknown(o, "kinds") != "[outbound email_change password_change link_change]" {
		t.Fatalf("%+v", o.Data)
	}
	// after_reset の列の無いソースのログイン
	c = loginCheck()
	c.Inactive = func(string) bool { return false }
	if o := loginOne(t, c); unknown(o, "kinds") == "<nil>" {
		t.Fatalf("%+v", o.Data)
	}
	// 上限に当たった日: data と coverage に出し、重大度は下げない
	drop := func(m metricSeed) { m.put("2026-10-21", "app", cwlogs.MetricLoginIDsDropped, "", 7) }
	if o := loginOne(t, loginCheck(), drop, write(loginIP, "email_change", 5, 5, 1)); o.Severity != High || unknown(o, "login_ids_dropped") != "[2026-10-21]" {
		t.Fatalf("%+v", o)
	}
	if _, notes := loginEval(t, loginCheck(), drop); len(notes) != 1 || !strings.Contains(notes[0], "max_logins_per_day") {
		t.Fatalf("%v", notes)
	}
	// 読んだのに組の記録が無い日
	hours := func(m metricSeed) { m.put("2026-10-21", "app", cwlogs.MetricLoginHours, "", 3) }
	if o := loginOne(t, loginCheck(), hours); unknown(o, "dates") != "[2026-10-21]" {
		t.Fatalf("%+v", o.Data)
	}
}

func TestLoginWAFRiskDisabled(t *testing.T) {
	c := loginCheck()
	if c.Disabled() != "" || kinds(c.Needs()) != "waf_signup,http_user_activity" || (LoginWAFRisk{}).Disabled() == "" {
		t.Fatalf("%q %s", c.Disabled(), kinds(c.Needs()))
	}
	c.WAF.Sources = nil
	if c.Disabled() == "" {
		t.Fatal("WAF のソースが無い")
	}
}

// 日の値の key と値はログ由来 (ADR 0041)。任意の key と値で判定する。
// 守る規則:
//   - Key は `<kind>:<id>|<日>` で、日は評価する日か、その前の日。重大度は low・medium・high だけ
//   - 項目の分からないアカウントの変更だけなら account_update_severity、ほかの印があれば必ず high、印が無ければ low
//   - ips は IP の正規の形、labels は設定したラベルだけ、later は決まった名前だけ
func FuzzLoginWAFRisk(f *testing.F) {
	at := loginAt(0).Unix()
	k := loginIP + "|" + unix(loginAt(0))
	f.Add("user:1|"+k, "user:1|"+loginIP+"|email_change|"+unix(loginAt(1))+"|"+unix(loginAt(2)), k, k+"|account_change|ALLOW", loginLabel, "1", float64(at), 1.0)
	f.Add("user:1|"+k, "user:1|-|account_update|"+unix(loginAt(1))+"|"+unix(loginAt(1)), k, k+"|email_confirm|ALLOW", "x", "a|b", float64(at), 1e308)
	f.Add("user|", "|||||", "x|y", "|||", "", "", math.NaN(), math.Inf(1))
	f.Fuzz(func(t *testing.T, loginK, writeK, postK, wafK, label, id string, to, v float64) {
		m := func(source, key string, val float64) []record.Metric {
			return []record.Metric{{Date: "2026-10-21", Source: source, Key: key, Value: val}, {Date: "2026-10-20", Source: source, Key: key, Value: val}}
		}
		q := metricsOnlyQuery{suspensionQuery{metrics: map[string][]record.Metric{
			cwlogs.MetricLoginIDs: m("app", loginK, to), cwlogs.MetricLoginWrites: m("app", writeK, v), cwlogs.MetricLoginWAFPosts: m("waf", postK, v),
			cwlogs.MetricLoginWAFLabels: m("waf", postK+"|"+label, v), cwlogs.MetricLoginWAFWrites: m("waf", wafK, v),
			cwlogs.MetricLoginWAFPathUsers: m("waf", strings.TrimSuffix(wafK, "|ALLOW")+"|"+id, v),
		}}}
		obs, err := loginCheck().Evaluate(context.Background(), q, appWindow, prefixAllowlist(t))
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range obs {
			user, date, ok := cutLast(o.Key, "|")
			if !ok || !validUserKey(user) || date < "2026-10-19" || date > "2026-10-21" {
				t.Fatalf("key %q", o.Key)
			}
			later := o.Data["later"].([]string)
			want := Low
			for _, l := range later {
				if !slices.Contains(loginLaterOrder, l) {
					t.Fatalf("later %q", l)
				}
				if l != laterAccountUpdate {
					want = High
				} else if want == Low {
					want = Medium
				}
			}
			if o.Severity != want {
				t.Fatalf("%s %v", o.Severity, later)
			}
			for _, ip := range o.Data["ips"].([]string) {
				if !canonicalIP(ip) {
					t.Fatalf("ip %q", ip)
				}
			}
			for _, l := range o.Data["labels"].([]string) {
				if l != loginLabel {
					t.Fatalf("label %q", l)
				}
			}
		}
	})
}
