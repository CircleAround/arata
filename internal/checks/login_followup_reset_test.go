package checks

import (
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/store"
)

// パスワードの再設定を起点にする (login_followup.reset。ADR 0172)。値はすべて架空。

const resetKey = followKey + "|reset"

func resetCheck(t testing.TB, marks ...string) LoginFollowup {
	c := followCheck(t, marks...)
	c.Config.Reset = true
	return c
}

func freset(user, ip string, s int) seed {
	return func(m metricSeed) {
		fput(m, sec(s), "app", cwlogs.MetricFollowupResets, fmt.Sprintf("%s|%s|%d", user, ip, sec(s)), float64(sec(s)))
	}
}

func TestLoginFollowupReset(t *testing.T) {
	heavy := heavyOp("email_change", 240)
	self := fop(cwlogs.MetricFollowupResetSelf, followUser, "password_change", 0, 0, 1)
	for _, x := range []struct {
		name  string
		seeds []seed
		want  Severity
		aside string
	}{
		{"初めての会社 + 業者の送り元 + 重い操作", []seed{freset(followUser, newHostingIP, 0), heavy}, High, "[]"},
		{"初めての会社だけ", []seed{freset(followUser, newIP, 0), heavy}, Medium, "[]"},
		{"国の外", []seed{freset(followUser, foreignIP, 0), heavy}, High, "[]"},
		{"失敗を何度か → 再設定 → 情報の変更を、いつもの送り元から", []seed{freset(followUser, homeIP, 0), fails(-90, -15, 5), heavy}, "", ""},
		{"休眠と失敗は数えず、data にだけ出す", []seed{freset(followUser, newIP, 0), fails(-90, -15, 5), fprev(90), heavy}, Medium, "[after_failures dormant]"},
		{"漏れた印は見ない", []seed{freset(followUser, newIP, 0), leak(newIP), heavy}, Medium, "[]"},
		{"操作が無い", []seed{freset(followUser, foreignIP, 0)}, "", ""},
		{"窓の外の操作", []seed{freset(followUser, foreignIP, 0), heavyOp("email_change", 3700)}, "", ""},
		{"再設定の要求そのものは、後の操作に数えない", []seed{freset(followUser, foreignIP, 0), heavyOp("password_change", 0), self}, "", ""},
		{"同じ秒の、別の操作は数える", []seed{freset(followUser, foreignIP, 0), fop(cwlogs.MetricFollowupHeavy, followUser, "password_change", 0, 0, 2), self}, High, "[]"},
	} {
		obs, _, _ := followRun(t, resetCheck(t), followStore(t, x.seeds...), appWindow, noAllowlist(t))
		o := obs[resetKey]
		if o.Severity != x.want || len(obs) != map[bool]int{true: 1}[x.want != ""] {
			t.Errorf("%s: %q (%d 件), want %q", x.name, o.Severity, len(obs), x.want)
			continue
		}
		if x.want != "" && (o.Data["via"] != "reset" || fmt.Sprint(o.Data["not_counted_marks"]) != x.aside || !strings.Contains(o.Summary, "再設定の後")) {
			t.Errorf("%s: %v %s", x.name, o.Data, o.Summary)
		}
		// 書かない設定では、日の値が在っても何も出さない
		if obs, _, _ := followRun(t, followCheck(t), followStore(t, x.seeds...), appWindow, noAllowlist(t)); len(obs) != 0 {
			t.Errorf("%s: 書かないのに出た: %v", x.name, obs)
		}
	}
}

// 1 つの流れを 2 件にしない。ほかの時のログインの指摘では消さない。
func TestLoginFollowupResetAndLogin(t *testing.T) {
	late := heavyOp("email_change", 5400+600)
	morning := []seed{flogin(followUser, foreignIP, 0), heavyOp("email_change", 240)}
	for _, x := range []struct {
		name  string
		seeds []seed
		want  string
	}{
		{"再設定 → ログイン → 操作", []seed{freset(followUser, foreignIP, 5400), flogin(followUser, foreignIP, 5460), late}, "login"},
		{"再設定だけ → 操作", []seed{freset(followUser, foreignIP, 5400), late}, "reset"},
		{"前のログインの指摘が在る", append([]seed{freset(followUser, foreignIP, 5400), late}, morning...), "login reset"},
		{"前のログインの指摘が在り、再設定の後にもログインした (後のログインは新しい知らせにならない)",
			append([]seed{freset(followUser, foreignIP, 5400), flogin(followUser, foreignIP, 5460), late}, morning...), "login reset"},
		{"後のログインのほうが軽い", []seed{freset(followUser, foreignIP, 5400), flogin(followUser, homeIP, 5460), fprev(90), late}, "login reset"},
	} {
		obs, _, _ := followRun(t, resetCheck(t), followStore(t, x.seeds...), appWindow, noAllowlist(t))
		var got []string
		for _, k := range []struct{ key, name string }{{followKey, "login"}, {resetKey, "reset"}} {
			if _, ok := obs[k.key]; ok {
				got = append(got, k.name)
			}
		}
		if strings.Join(got, " ") != x.want {
			t.Errorf("%s: %v, want %s", x.name, got, x.want)
		}
	}
}

// いつもの送り元の表: 指摘にした再設定の会社は止める。指摘にならなければ覚える。止めた会社は、再設定では外さない (ログインだけが外す)。
func TestLoginFollowupResetTable(t *testing.T) {
	c := resetCheck(t, config.MarkForeign, config.MarkNewSource)
	row := func(seeds ...seed) store.UserSource {
		t.Helper()
		_, _, rows := followRun(t, c, followStore(t, seeds...), appWindow, noAllowlist(t))
		for _, r := range rows {
			if r.User == followUser && r.Org == newOrg && r.Device == "" {
				return r
			}
		}
		return store.UserSource{}
	}
	heavy := heavyOp("email_change", 240)
	if r := row(freset(followUser, newIP, 0), heavy); r.CleanFrom != store.UserSourceHeld {
		t.Errorf("指摘にしたのに止めない: %+v", r)
	}
	if r := row(freset(followUser, newIP, 0)); r.FirstSeen != sec(0) || r.CleanFrom != 0 {
		t.Errorf("指摘にならないのに覚えない: %+v", r)
	}
	if r := row(freset(followUser, newIP, 0), heavy, freset(followUser, newIP, 1200)); r.CleanFrom != store.UserSourceHeld {
		t.Errorf("再設定で止めが外れた: %+v", r)
	}
	if r := row(freset(followUser, newIP, 0), heavy, flogin(followUser, newIP, 1200)); r.CleanFrom != sec(1200) {
		t.Errorf("ログインで止めが外れない: %+v", r)
	}
}

// Registry: user_inactive_access は、この回に走り、reset を書いた時だけ渡す。同じ利用者・同じ日に同じかそれより重い指摘が在れば、再設定の指摘だけを消す。
func TestLoginFollowupResetTwin(t *testing.T) {
	cfg := config.DefaultChecks()
	cfg.LoginFollowup = resetCheck(t).Config
	for _, runs := range []bool{true, false} {
		for _, on := range []bool{true, false} {
			cfg.LoginFollowup.Reset = on
			r := NewRegistryFor(cfg)
			r.SetFollowupResetTwin(runs)
			c, _ := r.Get(loginFollowupName)
			if got := c.(LoginFollowup).ResetTwin != nil; got != (runs && on) {
				t.Errorf("runs %v reset %v: %v", runs, on, got)
			}
		}
	}
	twin := UserInactiveAccess{Config: config.DefaultChecks().UserInactiveAccess}
	twin.Config.Sources, twin.Config.States = []string{"app"}, []string{"withdrawn"}
	for _, x := range []struct {
		state bool
		want  int
	}{{true, 0}, {false, 1}} {
		c := resetCheck(t)
		c.ResetTwin = &twin
		st := followStore(t, freset(followUser, foreignIP, 0), heavyOp("email_change", 240), func(m metricSeed) {
			if x.state { // 退会した利用者の、通った要求 (critical)
				fput(m, sec(0), "app", cwlogs.MetricInactiveRequests, followUser+"|withdrawn", 3)
				fput(m, sec(0), "app", cwlogs.MetricInactivePassed, followUser+"|withdrawn", 3)
			}
		})
		if obs, _, _ := followRun(t, c, st, appWindow, noAllowlist(t)); len(obs) != x.want {
			t.Errorf("user_inactive_access の指摘が在るか %v: %v", x.state, obs)
		}
	}
}

// reset を書いても、ログインの側の観測は 1 つも変わらない。材料が増えても、再設定の指摘は (ログインの指摘に代わる時のほかは) 消えず、軽くならない。
func TestLoginFollowupResetRules(t *testing.T) {
	with, without := resetCheck(t), followCheck(t)
	for n := int64(1); n <= 60; n++ {
		r := rand.New(rand.NewSource(n))
		ips := []string{homeIP, newIP, foreignIP, newHostingIP}
		ip := ips[r.Intn(4)]
		pool := []seed{freset("user:50", ip, 30), freset("user:51", ip, 60), fails(-60, -30, 4), sharedBy(ip), heavyOp("email_change", 60+r.Intn(4000)),
			lightOp("payment", 300, 300, 1), flogin(followUser, ips[r.Intn(4)], r.Intn(5000)-1000), freset(followUser, ips[r.Intn(4)], r.Intn(3000)), leak(ip), fprev(90)}
		r.Shuffle(len(pool), func(i, j int) { pool[i], pool[j] = pool[j], pool[i] })
		last := 0
		for k := 0; k <= len(pool); k++ {
			seeds := append([]seed{freset(followUser, ip, 0)}, pool[:k]...)
			a, _, _ := followRun(t, with, followStore(t, seeds...), appWindow, noAllowlist(t))
			b, _, _ := followRun(t, without, followStore(t, seeds...), appWindow, noAllowlist(t))
			now := max(a[resetKey].Severity.Rank(), a[followKey].Severity.Rank())
			if now < last {
				t.Fatalf("種 %d・%d: 材料が増えて、消えたか軽くなった", n, k)
			}
			last = now
			for key := range a {
				if strings.HasSuffix(key, "|reset") {
					delete(a, key)
				}
			}
			if !reflect.DeepEqual(a, b) {
				t.Fatalf("種 %d・%d: ログインの側が変わった\n%v\n%v", n, k, a, b)
			}
		}
	}
}

// shared_login: 再設定の起点では、同じ送り元のログインの人も再設定の人も数える。ログインの起点では、再設定の人を数えない (reset を書いても答えが変わらない)。
func TestLoginFollowupResetShared(t *testing.T) {
	c := resetCheck(t, config.MarkSharedLogin)
	var others []seed
	for i := 1; i < config.LoginFollowupSharedUsers; i++ {
		others = append(others, freset(fmt.Sprintf("user:%d", 50+i), newIP, -60*i))
	}
	heavy := heavyOp("email_change", 240)
	obs, _, _ := followRun(t, c, followStore(t, append([]seed{freset(followUser, newIP, 0), heavy}, others...)...), appWindow, noAllowlist(t))
	if o := obs[resetKey]; fmt.Sprint(o.Data["marks"]) != "[shared_login]" {
		t.Errorf("再設定の起点: %v", obs)
	}
	obs, _, _ = followRun(t, c, followStore(t, append([]seed{flogin(followUser, newIP, 0), heavy}, others...)...), appWindow, noAllowlist(t))
	if len(obs) != 0 {
		t.Errorf("ログインの起点に、再設定の人を数えた: %v", obs)
	}
}
