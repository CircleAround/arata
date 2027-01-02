package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// user_watch.waf_actions (ADR 0146)。値とパスはすべて架空。窓は appWindow (評価する日は 10-20 と 10-21)。

const (
	watchIP     = "198.51.100.7"
	watchIP2    = "203.0.113.5"
	watchOtherI = "192.0.2.44"
)

func watchWAFCheck() UserWatch {
	c := watchCheck()
	three, zero := 3, 0
	c.Config.Users[0].MaxActions = map[string]*int{"deletes": &three, "exports": &zero}
	c.Config.WAFActions = []config.UserWatchWAFAction{
		{Name: "deletes", Entries: []config.Endpoint{{Method: "POST", Path: "/admin/members/:id/close"}}},
		{Name: "exports", Entries: []config.Endpoint{{Method: "GET", Path: "/admin/members/export"}}},
		{Name: "bulk", Entries: []config.Endpoint{{Method: "POST", Path: "/admin/members/bulk"}}, MaxTotal: &zero},
	}
	c.WAF = func(id string) bool { return id == "waf" }
	return c
}

func wafMinute(hour, min int) string {
	return strconv.FormatInt(time.Date(2026, 10, 21, hour, min, 0, 0, time.UTC).Unix(), 10)
}

// wafAction は WAF の側の数 (その時を読んだ印も付ける)。
func (m metricSeed) wafAction(ip string, hour, min int, kind string, v float64) {
	m.t.Helper()
	m.put(watchDay, "waf", cwlogs.MetricUserWatchWAF, ip+"|"+wafMinute(hour, min)+"|"+kind, v)
	m.put(watchDay, "waf", cwlogs.MetricUserWatchWAFHoursRead, fmt.Sprintf("%02d", hour), 0)
}

// watchIP はアプリの側の (利用者, 時, 送り元) と、ほかの利用者の数 (その時を読んだ印も付ける)。
func (m metricSeed) watchIP(user, hh, ip string, others float64) {
	m.t.Helper()
	m.put(watchDay, "web", cwlogs.MetricUserWatchIPs, user+"|"+hh+"|"+ip, others)
	m.put(watchDay, "web", cwlogs.MetricUserWatchHoursRead, hh, 0)
}

func actionHours(t *testing.T, o Observation) map[string]watchAction {
	t.Helper()
	by, ok := o.Data["by_hour"].(map[string]watchAction)
	if !ok {
		t.Fatalf("by_hour: %#v", o.Data["by_hour"])
	}
	return by
}

// noSourceIn は、観測と注記に送り元の値が無いことを確かめる (ADR 0146 の 2 節)。
func noSourceIn(t *testing.T, obs map[string]Observation, notes string) {
	t.Helper()
	b, err := json.Marshal(obs)
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{watchIP, watchIP2, watchOtherI, "198.51.100", "203.0.113", "192.0.2"} {
		if strings.Contains(string(b), ip) || strings.Contains(notes, ip) {
			t.Fatalf("送り元 %s が出た:\n%s\n%s", ip, b, notes)
		}
	}
}

// 同じ時・同じ送り元の WAF の数を、その利用者の数とする。別の送り元・別の時は結ばない。max_actions を超えたら severity (0 は 1 件から)。
func TestUserWatchActions(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.watchIP(watchAdmin, "02", watchIP, 0)
	m.watchIP(watchAdmin, "02", watchIP2, 0)
	m.wafAction(watchIP, 2, 5, "deletes", 2)
	m.wafAction(watchIP2, 2, 50, "deletes", 2)   // 同じ時のほかの送り元も、その利用者が使っていれば足す
	m.wafAction(watchOtherI, 2, 6, "deletes", 9) // 利用者の使っていない送り元
	m.wafAction(watchIP, 3, 0, "deletes", 9)     // 利用者のいない時
	m.wafAction(watchIP, 2, 7, "exports", 1)
	m.wafAction(watchIP, 2, 8, "unknown_kind", 9)                                                  // 設定に無い種類
	m.put(watchDay, "other", cwlogs.MetricUserWatchWAF, watchIP+"|"+wafMinute(2, 9)+"|deletes", 9) // signup_waf のソースでない
	m.watchIP(watchStaff, "02", watchIP, 0)                                                        // max_actions を書いていない利用者: 数えるだけ
	got, notes := runWatch(t, m, watchWAFCheck())
	del, exp := watchAdmin+"|"+watchDay+"|action:deletes", watchAdmin+"|"+watchDay+"|action:exports"
	if keysOf(got) != strings.Join([]string{del, exp}, ",") && keysOf(got) != strings.Join([]string{exp, del}, ",") {
		t.Fatalf("%v", keysOf(got))
	}
	o := got[del]
	h := actionHours(t, o)["02"]
	if o.Severity != Medium || h.Count != 4 || h.SharedSource != sharedNo || h.OtherUsers != 0 || h.LowerBound || o.Data["max_actions"] != 3 || o.Data["action"] != "deletes" {
		t.Fatalf("%+v %+v", o, h)
	}
	if !strings.Contains(o.Summary, "deletes") || !strings.Contains(o.Summary, "4 件") || !strings.Contains(o.Summary, "閾値 3") {
		t.Fatalf("%s", o.Summary)
	}
	wantTrial(t, o, map[string]float64{"count": 4, "line": 3})
	wantTrial(t, got[exp], map[string]float64{"count": 1, "line": 0})
	if h := actionHours(t, got[exp])["02"]; h.Count != 1 {
		t.Fatalf("0 は 1 件から: %+v", h)
	}
	// 閾値と同じ数では鳴らない
	c := watchWAFCheck()
	four := 4
	c.Config.Users[0].MaxActions["deletes"] = &four
	if got, _ := runWatch(t, m, c); len(got) != 1 {
		t.Fatalf("%v", keysOf(got))
	}
	noSourceIn(t, got, notes)
}

// 共有の送り元: 重大度は下げず、summary と data に印とほかの利用者の数を出す。A が切れた時は「分からない」。
func TestUserWatchActionsShared(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.watchIP(watchAdmin, "02", watchIP, 2)
	m.watchIP(watchAdmin, "02", watchIP2, 0)
	m.wafAction(watchIP, 2, 5, "deletes", 4)
	m.wafAction(watchIP2, 2, 6, "deletes", 1)
	m.watchIP(watchAdmin, "04", watchIP, 0)
	m.wafAction(watchIP, 4, 5, "deletes", 4)
	m.put(watchDay, "web", cwlogs.MetricUserWatchHoursRead, "04", 1) // A が切れた時
	for _, sev := range []Severity{Medium, High} {
		c := watchWAFCheck()
		c.Config.Severity = string(sev)
		got, notes := runWatch(t, m, c)
		o, ok := got[watchAdmin+"|"+watchDay+"|action:deletes"]
		if !ok || o.Severity != sev {
			t.Fatalf("%s: 重大度を変えた %v", sev, got)
		}
		hs := actionHours(t, o)
		if h := hs["02"]; h.SharedSource != sharedYes || h.OtherUsers != 2 || h.Count != 5 {
			t.Fatalf("%+v", h)
		}
		if h := hs["04"]; h.SharedSource != sharedUnknown || !h.LowerBound {
			t.Fatalf("A が切れた時: %+v", h)
		}
		if o.Data["shared_source"] != sharedYes || o.Data["other_users"] != 2.0 {
			t.Fatalf("%+v", o.Data)
		}
		if !strings.Contains(o.Summary, "同じ送り元にほかの利用者") || !strings.Contains(o.Summary, "2 人") {
			t.Fatalf("%s", o.Summary)
		}
		noSourceIn(t, got, notes)
	}
}

// 両方の時を読み終えてから判定する。signup_waf が切れた時の数は下限。
func TestUserWatchActionsHoursRead(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.watchIP(watchAdmin, "02", watchIP, 0)
	m.put(watchDay, "waf", cwlogs.MetricUserWatchWAF, watchIP+"|"+wafMinute(2, 5)+"|deletes", 9) // WAF の時をまだ読んでいない
	got, notes := runWatch(t, m, watchWAFCheck())
	if len(got) != 0 || !strings.Contains(notes, "signup_waf") || !strings.Contains(notes, "02") {
		t.Fatalf("%v\n%s", keysOf(got), notes)
	}
	m.put(watchDay, "waf", cwlogs.MetricUserWatchWAFHoursRead, "02", 1) // 読んだが切れた
	got, notes = runWatch(t, m, watchWAFCheck())
	o, ok := got[watchAdmin+"|"+watchDay+"|action:deletes"]
	if !ok || !actionHours(t, o)["02"].LowerBound || !strings.Contains(notes, "下限") {
		t.Fatalf("%v\n%s", got, notes)
	}
	// A の時を読んでいなければ (WAF だけ) 判定しない
	m2 := metricSeed{newStore(t), t}
	m2.put(watchDay, "web", cwlogs.MetricUserWatchIPs, watchAdmin+"|05|"+watchIP, 0)
	m2.watch("web", watchAdmin+"|02|requests", 1)
	m2.wafAction(watchIP, 5, 0, "deletes", 9)
	if got, _ := runWatch(t, m2, watchWAFCheck()); len(got) != 0 {
		t.Fatalf("%v", keysOf(got))
	}
}

// max_total: 見張る利用者と結ばずに、時の全体の数で判定する (0 は 1 件から)。送り元は出さない。
func TestUserWatchActionsTotal(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.watch("web", watchAdmin+"|01|requests", 1)
	m.wafAction(watchOtherI, 3, 5, "bulk", 1)
	m.wafAction(watchIP2, 3, 6, "bulk", 2)
	m.wafAction(watchOtherI, 4, 0, "deletes", 50) // max_total を書いていない種類
	got, notes := runWatch(t, m, watchWAFCheck())
	key := "*|" + watchDay + "|total:bulk"
	o, ok := got[key]
	if !ok || len(got) != 1 || o.Severity != Medium || o.Data["max_total"] != 0 || o.Data["action"] != "bulk" {
		t.Fatalf("%v", got)
	}
	wantTrial(t, o, map[string]float64{"count": 3, "line": 0})
	if h := o.Data["by_hour"].(map[string]watchTotal)["03"]; h.Count != 3 || h.LowerBound {
		t.Fatalf("%+v", h)
	}
	noSourceIn(t, got, notes)
}

// waf_actions を書かなければ、WAF の値があっても判定も注記も変わらない。
func TestUserWatchActionsOff(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.watch("web", watchAdmin+"|02|requests", 1)
	m.watchIP(watchAdmin, "02", watchIP, 0)
	m.wafAction(watchIP, 2, 5, "deletes", 9)
	m.wafAction(watchIP, 2, 5, "bulk", 9)
	got, notes := runWatch(t, m, watchCheck())
	if len(got) != 0 || strings.Contains(notes, "signup_waf") || strings.Contains(notes, "waf_actions") {
		t.Fatalf("%v\n%s", got, notes)
	}
	c := watchCheck()
	if c.OptionalNeeds() != nil || c.UserIPNeeds(appWindow) != nil {
		t.Fatal("書いていないのに読む")
	}
	c = watchWAFCheck()
	if fmt.Sprint(c.OptionalNeeds()) != fmt.Sprint([]record.Kind{record.KindWAFSignup}) || len(c.UserIPNeeds(appWindow)) != 1 {
		t.Fatal("waf_signup と組を読む")
	}
}

// ストアの値の key と値は信用しない (ADR 0041)。任意の key と値で判定する。
// 守る規則:
//   - Key は `<設定の利用者>|<窓の日>|action:<設定の種類>` か `*|<窓の日>|total:<max_total を書いた種類>` だけ。重大度は severity のまま (共有の送り元でも下げない)
//   - 観測と注記に送り元 (IP の形の値) を出さない
//   - 数は有限の 0 以上で、閾値を超えた時だけ。data は JSON に書ける
func FuzzUserWatchActions(f *testing.F) {
	f.Add(watchIP+"|"+wafMinute(2, 5)+"|deletes", watchAdmin+"|02|"+watchIP, "02", 4.0, 1.0, 0.0)
	f.Add(watchIP+"|"+wafMinute(2, 5)+"|bulk", watchAdmin+"|02|"+watchIP, "02", 1.0, 0.0, 1.0)
	f.Add("::ffff:"+watchIP+"|"+wafMinute(2, 5)+"|deletes", watchAdmin+"|02|::ffff:"+watchIP, "2", math.Inf(1), math.NaN(), -1.0)
	f.Add(watchIP+"|x|deletes|y", watchAdmin+"|02|"+watchIP+"|z", "02|x", 1e308, 1e308, 1e308)
	f.Add("fe80::1%eth0|"+wafMinute(2, 5)+"|deletes", watchAdmin+"|02|fe80::1%eth0", "02", 5.0, 0.0, 0.0)
	c := watchWAFCheck()
	key := regexp.MustCompile(`^(admin:1001|staff:1002)\|2026-10-2[01]\|action:(deletes|exports|bulk)$|^\*\|2026-10-2[01]\|total:bulk$`)
	ipLike := regexp.MustCompile(`[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+`)
	f.Fuzz(func(t *testing.T, wafKey, ipKey, readKey string, v, others, cut float64) {
		row := func(source, key string, v float64) []record.Metric {
			return []record.Metric{{Date: watchDay, Source: source, Key: key, Value: v}, {Date: "2026-10-01", Source: source, Key: key, Value: v}}
		}
		q := suspensionQuery{metrics: map[string][]record.Metric{
			cwlogs.MetricUserWatchWAF:          row("waf", wafKey, v),
			cwlogs.MetricUserWatchWAFHoursRead: append(row("waf", readKey, cut), row("waf", "02", 0)...),
			cwlogs.MetricUserWatchIPs:          row("web", ipKey, others),
			cwlogs.MetricUserWatchHoursRead:    append(row("web", readKey, cut), row("web", "02", 0)...),
		}}
		obs, notes, err := c.EvaluateWithNotes(context.Background(), q, appWindow, nil)
		if err != nil {
			t.Fatal(err)
		}
		var keyIP string
		if p := strings.Split(wafKey, "|"); len(p) > 0 {
			if a, err := netip.ParseAddr(p[0]); err == nil {
				keyIP = a.String()
			}
		}
		for _, s := range notes {
			if !strings.HasPrefix(s, "user_watch: ") || keyIP != "" && strings.Contains(s, keyIP) || ipLike.MatchString(s) {
				t.Fatalf("注記 %q", s)
			}
		}
		for _, o := range obs {
			if !strings.Contains(o.Key, "|action:") && !strings.Contains(o.Key, "|total:") {
				continue // 要求の数・国外 (FuzzUserWatch が受け持つ)
			}
			if !key.MatchString(o.Key) || o.Severity != Medium {
				t.Fatalf("Key %q %s", o.Key, o.Severity)
			}
			b, err := json.Marshal(o)
			if err != nil {
				t.Fatal(err)
			}
			if keyIP != "" && strings.Contains(string(b), keyIP) || ipLike.Match(b) {
				t.Fatalf("送り元が出た: %s", b)
			}
			var data struct {
				ByHour map[string]struct {
					Count float64 `json:"count"`
				} `json:"by_hour"`
			}
			if err := json.Unmarshal(b, &struct {
				Data any `json:"data"`
			}{&data}); err != nil {
				t.Fatal(err)
			}
			if len(data.ByHour) == 0 {
				t.Fatalf("時が無い: %s", b)
			}
			for hh, h := range data.ByHour {
				if !validHour(hh) || !(h.Count > 0) || math.IsInf(h.Count, 0) {
					t.Fatalf("時 %q %v", hh, h.Count)
				}
			}
		}
	})
}
