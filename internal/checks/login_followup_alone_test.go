package checks

import (
	"fmt"
	"math/rand"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
)

// 操作が無くても知らせる印の組 (login_followup.alone。ADR 0171)。値はすべて架空。

const aloneKey = followKey + "|alone"

func aloneCheck(t testing.TB, rows ...config.FollowupAlone) LoginFollowup {
	c := followCheck(t)
	c.Config.Alone = rows
	return c
}

func TestLoginFollowupAlone(t *testing.T) {
	two := config.FollowupAlone{Marks: []string{config.MarkLeaked, config.MarkDormant}, Severity: "medium"}
	three := config.FollowupAlone{Marks: []string{config.MarkAfterFailures, config.MarkDormant, config.MarkLeaked}, MinFailures: 1, Severity: "high"}
	heavy, old := heavyOp("email_change", 300), fprev(45)
	for _, x := range []struct {
		name  string
		rows  []config.FollowupAlone
		seeds []seed
		alone Severity
		op    Severity
		group string
	}{
		{"組の全部がそろい、操作が無い", []config.FollowupAlone{two}, []seed{leak(homeIP), old}, Medium, "", "[dormant+leaked]"},
		{"1 つ欠ける (漏れた印)", []config.FollowupAlone{two}, []seed{old}, "", "", ""},
		{"1 つ欠ける (休眠)", []config.FollowupAlone{two}, []seed{leak(homeIP)}, "", "", ""},
		{"失敗 1 回: その行の線だけで当たる", []config.FollowupAlone{two, three}, []seed{leak(homeIP), old, fails(-20, -20, 1)}, High, "", "[dormant+after_failures+leaked dormant+leaked]"},
		{"失敗 1 回は、操作との組では印にならない", []config.FollowupAlone{{Marks: []string{config.MarkAfterFailures, config.MarkSharedLogin}, MinFailures: 1, Severity: "medium"}},
			[]seed{fails(-20, -20, 1), heavyOp("email_change", 300)}, "", "", ""},
		{"操作との組が重ければ、印だけの方は出さない", []config.FollowupAlone{two}, []seed{leak(homeIP), old, heavy}, "", High, ""},
		{"同じ重さでも出さない", []config.FollowupAlone{three}, []seed{leak(homeIP), old, fails(-20, -20, 1), heavy}, "", High, ""},
		{"操作との組のほうが軽ければ、両方出す", []config.FollowupAlone{{Marks: []string{config.MarkAfterFailures, config.MarkDormant}, MinFailures: 1, Severity: "high"}},
			[]seed{old, fails(-20, -20, 1), heavy}, High, Medium, "[dormant+after_failures]"},
	} {
		obs, _, _ := followRun(t, aloneCheck(t, x.rows...), followStore(t, append([]seed{flogin(followUser, homeIP, 0)}, x.seeds...)...), appWindow, noAllowlist(t))
		a, op := obs[aloneKey], obs[followKey]
		if a.Severity != x.alone || op.Severity != x.op {
			t.Errorf("%s: 印だけ %q・操作 %q, want %q・%q", x.name, a.Severity, op.Severity, x.alone, x.op)
			continue
		}
		if x.alone == "" {
			continue
		}
		if fmt.Sprint(a.Data["alone"]) != x.group {
			t.Errorf("%s: 組 %v, want %s", x.name, a.Data["alone"], x.group)
		}
		if seen := x.op != ""; a.Data["actions_seen"] != seen || strings.Contains(a.Summary, "重い操作はまだ見えていない") == seen {
			t.Errorf("%s: %v %s", x.name, a.Data, a.Summary)
		}
	}
}

// 材料が足りない時: 組がそろったと読まず、決まらなかった数を注記に出す。後の窓を読み終えていなければ data に出す。
func TestLoginFollowupAloneUnknown(t *testing.T) {
	row := config.FollowupAlone{Marks: []string{config.MarkLeaked, config.MarkDormant}, Severity: "medium"}
	c := aloneCheck(t, row)
	obs, notes, _ := followRun(t, c, followStore(t, flogin(followUser, homeIP, 0), leak(homeIP), fprev(-1)), appWindow, noAllowlist(t))
	if len(obs) != 0 || !slices.ContainsFunc(notes, func(n string) bool {
		return strings.Contains(n, "alone の dormant+leaked") && strings.Contains(n, "1 件")
	}) {
		t.Errorf("印が分からない: %v %v", obs, notes)
	}
	// ほかの印が付いていなければ、分からなくても数えない
	if _, notes, _ := followRun(t, c, followStore(t, flogin(followUser, homeIP, 0), fprev(-1)), appWindow, noAllowlist(t)); slices.ContainsFunc(notes, func(n string) bool { return strings.Contains(n, "alone の") }) {
		t.Errorf("そろいようの無い組を数えた: %v", notes)
	}
	st := newStore(t)
	for _, s := range []seed{fparts("app", cwlogs.MetricFollowupParts, 9, 10), fparts("waf", cwlogs.MetricWAFFollowupParts, 9, 10), flogin(followUser, homeIP, 1800), fprev(45), post(homeIP, 30, 1)} {
		s(metricSeed{st, t})
	}
	obs, _, rows := followRun(t, c, st, appWindow, noAllowlist(t))
	if o := obs[aloneKey]; o.Severity != Medium || fmt.Sprint(o.Data["unknown"]) != "map[follow_unread:true marks:[new_source]]" || !strings.Contains(o.Summary, "まだ全部を読んでいない") || len(rows) != 0 {
		t.Errorf("後の窓を読み終えていない: %+v %v", o, rows)
	}
}

// 片付けた後の証拠は、当たった組だけ。後で別の組が当たれば新しい証拠になり、組の外の印や操作では出直さない。
func TestLoginFollowupAloneEvidence(t *testing.T) {
	c := aloneCheck(t, config.FollowupAlone{Marks: []string{config.MarkLeaked, config.MarkDormant}, Severity: "medium"},
		config.FollowupAlone{Marks: []string{config.MarkSharedLogin, config.MarkDormant}, Severity: "medium"})
	ev := func(seeds ...seed) Evidence {
		t.Helper()
		obs, _, _ := followRun(t, c, followStore(t, append([]seed{flogin(followUser, homeIP, 0), fprev(45)}, seeds...)...), appWindow, noAllowlist(t))
		o, ok := obs[aloneKey]
		if !ok {
			t.Fatal("出ない")
		}
		return EvidenceOf(o)
	}
	first := ev(leak(homeIP))
	if more := ev(leak(homeIP), fails(-90, -15, 3)); !more.CoveredBy(&first) {
		t.Error("組の外の印で出直す")
	}
	if more := ev(leak(homeIP), sharedBy(homeIP)); more.CoveredBy(&first) {
		t.Error("別の組が当たっても出直さない")
	}
}

// 印だけで出したログインの会社は止める (「いつもの送り元」と覚えない)。login_waf_risk が同じかそれより重い指摘を出す時と、許した送り元は出さない。
func TestLoginFollowupAloneHoldAndTwin(t *testing.T) {
	row := config.FollowupAlone{Marks: []string{config.MarkNewSource, config.MarkDormant}, Severity: "medium"}
	seeds := []seed{flogin(followUser, newIP, 0), fprev(45)}
	held := func(c LoginFollowup) bool {
		_, _, rows := followRun(t, c, followStore(t, seeds...), appWindow, noAllowlist(t))
		for _, r := range rows {
			if r.User == followUser && r.Org == newOrg && r.FirstSeen == 0 {
				return true
			}
		}
		return false
	}
	if !held(aloneCheck(t, row)) || held(aloneCheck(t)) {
		t.Error("印だけで出したログインの会社を止めていない (か、書かないのに止めた)")
	}
	risk := loginCheck()
	c := aloneCheck(t, config.FollowupAlone{Marks: []string{config.MarkLeaked, config.MarkNewSource}, Severity: "medium"})
	c.Twin = &risk
	for _, high := range []bool{true, false} {
		st := followStore(t, flogin(followUser, newIP, 0), leak(newIP), func(m metricSeed) {
			m.put("2026-10-21", "app", cwlogs.MetricLoginIDs, followUser+"|"+newIP+"|"+unix(loginAt(0)), float64(loginAt(0).Unix()))
			if high {
				m.put("2026-10-21", "app", cwlogs.MetricLoginWrites, followUser+"|"+newIP+"|email_change|"+unix(loginAt(5))+"|"+unix(loginAt(5)), 1)
			}
		})
		if obs, _, _ := followRun(t, c, st, dayWindow(22), noAllowlist(t)); (obs[aloneKey].Severity == Medium) == high {
			t.Errorf("login_waf_risk が high を出すか %v: %v", high, obs)
		}
	}
	al, err := allowlist.Parse([]byte("source_ips:\n  - cidr: " + newIP + "/32\n    note: 試験の出口\n"))
	if err != nil {
		t.Fatal(err)
	}
	if obs, _, _ := followRun(t, aloneCheck(t, row), followStore(t, seeds...), appWindow, al); len(obs) != 0 {
		t.Errorf("許した送り元: %v", obs)
	}
}

// alone を書いても、操作との組の側の答え・data・証拠は変わらない。材料が増えても、印だけの指摘の Key は、操作との組に代わる時のほかは消えず、軽くならない。
func TestLoginFollowupAloneRules(t *testing.T) {
	rows := []config.FollowupAlone{{Marks: []string{config.MarkLeaked, config.MarkDormant}, Severity: "medium"},
		{Marks: []string{config.MarkLeaked, config.MarkAfterFailures}, MinFailures: 1, Severity: "high"},
		{Marks: []string{config.MarkNewSource, config.MarkSharedLogin}, Severity: "medium"}}
	with, without := aloneCheck(t, rows...), aloneCheck(t)
	for n := int64(1); n <= 40; n++ {
		r := rand.New(rand.NewSource(n))
		ip := []string{homeIP, newIP, foreignIP, homeHostingIP}[r.Intn(4)]
		prev := []seed{fprev(1), fprev(45), fprev(0), fprev(-1)}[r.Intn(4)]
		pool := []seed{leak(ip), fails(-60, -30, float64(1+r.Intn(3))), sharedBy(ip), heavyOp("email_change", 60+r.Intn(4000)), lightOp("payment", 300, 300, 1), flogin(followUser, homeIP, 2000)}
		r.Shuffle(len(pool), func(i, j int) { pool[i], pool[j] = pool[j], pool[i] })
		var last Severity
		for k := 0; k <= len(pool); k++ {
			seeds := append([]seed{flogin(followUser, ip, 0), prev}, pool[:k]...)
			a, _, _ := followRun(t, with, followStore(t, seeds...), appWindow, noAllowlist(t))
			b, _, _ := followRun(t, without, followStore(t, seeds...), appWindow, noAllowlist(t))
			alone := a[aloneKey].Severity
			for key := range a {
				if strings.HasSuffix(key, "|alone") {
					delete(a, key)
				}
			}
			if !reflect.DeepEqual(a, b) {
				t.Fatalf("種 %d・%d: 操作との組の側が変わった\n%v\n%v", n, k, a, b)
			}
			if now := max(alone.Rank(), a[followKey].Severity.Rank()); now < last.Rank() {
				t.Fatalf("種 %d・%d: 材料が増えて、消えたか軽くなった (%s → %s)", n, k, last, alone)
			}
			if alone != "" && a[followKey].Severity.Rank() >= alone.Rank() {
				t.Fatalf("種 %d・%d: 操作との組が同じかそれより重いのに、印だけの方も出した", n, k)
			}
			last = alone
		}
	}
}
