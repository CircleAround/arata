package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// WAF の中身の変更 (ADR 0180) のテスト。値はすべて架空。

const (
	wafSLR    = "arn:aws:iam::123456789012:role/aws-service-role/wafv2.amazonaws.com/ExampleServiceRole"
	wafALB    = "arn:aws:elasticloadbalancing:ap-northeast-1:123456789012:loadbalancer/app/web/1"
	wafTarget = "web_acl/REGIONAL/ap-northeast-1/app"
)

var wafDay = time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC)

func wafRuleOf(name, action, statement string) record.WAFChangeRule {
	return record.WAFChangeRule{Name: name, Priority: 1, Action: action, Statement: statement, Other: "o"}
}

func wafState(rules ...record.WAFChangeRule) record.WAFChange {
	return record.WAFChange{Kind: record.WAFKindWebACL, Scope: "REGIONAL", Name: "app", RulesRead: true, Default: "ALLOW", Rules: rules, Rest: "r"}
}

// wafEv は変更 1 件。lock・next は lockToken のハッシュの代わり。
func wafEv(id, name, principal string, at time.Time, c record.WAFChange, lock, next string) record.TrailEvent {
	c.Lock, c.Next = lock, next
	return record.TrailEvent{EventID: id, Time: at, CollectedAt: at, Source: "trail", Name: name, EventSource: srcWAFv2, Region: "ap-northeast-1",
		PrincipalARN: principal, PrincipalKind: record.PrincipalUser, IP: "198.51.100.1", Data: map[string]any{record.WAFChangeKey: c}}
}

func wafCheck(detached, weakened, changed, ipSets string) DefenseEvasion {
	c := defenseConfig()
	c.Config.WAF = config.DefenseEvasionWAF{Detached: detached, Weakened: weakened, Changed: changed, IPSets: ipSets}
	return c
}

func wafStore(t *testing.T, evs ...record.TrailEvent) *store.Dir {
	t.Helper()
	st := newStore(t)
	for _, e := range evs {
		if err := st.InsertEvent(context.Background(), e); err != nil {
			t.Fatal(err)
		}
	}
	return st
}

func wafEval(t *testing.T, c DefenseEvasion, st store.Query, w collect.Window) (map[string]Observation, []string) {
	t.Helper()
	al, err := allowlist.Parse([]byte(secAllowlist))
	if err != nil {
		t.Fatal(err)
	}
	obs, notes, err := c.EvaluateWithNotes(context.Background(), st, w, al)
	if err != nil {
		t.Fatal(err)
	}
	return obsByKey(obs), notes
}

func wafWindow(from, to time.Duration) collect.Window {
	return collect.Window{From: wafDay.Add(from), To: wafDay.Add(to)}
}

func wafKey(kind, principal, target string) string {
	return "wafv2:" + kind + "|" + principal + "|" + target + "|2026-10-21"
}

var (
	wafBlock = wafRuleOf("block", "BLOCK", "s1")
	wafCount = wafRuleOf("block", "COUNT", "s1")
)

// wafHistoryEvents は、作る → 足す (弱めていない) → 数えるに変える (弱めた) の 3 件。
func wafHistoryEvents(principal string) []record.TrailEvent {
	h := time.Hour
	return []record.TrailEvent{
		wafEv("1", "CreateWebACL", principal, wafDay.Add(-30*h), wafState(wafBlock), "", "L1"),
		wafEv("2", "UpdateWebACL", principal, wafDay.Add(2*h), wafState(wafBlock, wafRuleOf("new", "BLOCK", "s2")), "L1", "L2"),
		wafEv("3", "UpdateWebACL", principal, wafDay.Add(5*h), wafState(wafCount, wafRuleOf("new", "BLOCK", "s2")), "L2", "L3"),
	}
}

// 設定に書いた項目だけを見る。書かなければ 1 件も出ず、注記も出ない。
func TestDefenseEvasionWAFOnlyConfigured(t *testing.T) {
	evs := append(wafHistoryEvents(secUser),
		wafEv("4", "DisassociateWebACL", secUser, wafDay.Add(6*time.Hour), record.WAFChange{Kind: record.WAFKindWebACL, Resource: wafALB}, "", ""),
		wafEv("5", "DeleteWebACL", secUser, wafDay.Add(7*time.Hour), record.WAFChange{Kind: record.WAFKindWebACL, Scope: "REGIONAL", Name: "app"}, "L3", ""),
		wafEv("6", "UpdateIPSet", secUser, wafDay.Add(8*time.Hour), record.WAFChange{Kind: record.WAFKindIPSet, Scope: "REGIONAL", Name: "deny"}, "I1", "I2"),
		wafEv("7", "AssociateWebACL", secUser, wafDay.Add(9*time.Hour), record.WAFChange{Kind: record.WAFKindWebACL, Resource: wafALB, WebACL: "arn:aws:wafv2:x"}, "", ""),
	)
	failed := wafEv("8", "DeleteRuleGroup", secUser, wafDay.Add(10*time.Hour), record.WAFChange{Kind: record.WAFKindRuleGroup, Name: "g"}, "", "")
	failed.ErrorCode = "WAFAssociatedItemException"
	st := wafStore(t, append(evs, failed)...)
	detached1, detached2 := wafKey("detached", secUser, wafALB), wafKey("detached", secUser, wafTarget)
	weakened, changed := wafKey("weakened", secUser, wafTarget), wafKey("changed", secUser, wafTarget)
	attached, ipset := wafKey("changed", secUser, wafALB), wafKey("ip_sets", secUser, "ip_set/REGIONAL/ap-northeast-1/deny")
	for _, tt := range []struct {
		name string
		c    DefenseEvasion
		want map[string]Severity
	}{
		{"書かない", wafCheck("", "", "", ""), map[string]Severity{}},
		{"detached だけ", wafCheck("high", "", "", ""), map[string]Severity{detached1: High, detached2: High}},
		{"weakened だけ", wafCheck("", "high", "", ""), map[string]Severity{weakened: High}},
		{"changed だけなら、弱めた変更もそこに入る", wafCheck("", "", "low", ""), map[string]Severity{changed: Low, attached: Low}},
		{"ip_sets だけ", wafCheck("", "", "", "medium"), map[string]Severity{ipset: Medium}},
		{"全部", wafCheck("high", "high", "medium", "low"), map[string]Severity{detached1: High, detached2: High, weakened: High, changed: Medium, attached: Medium, ipset: Low}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			obs, notes := wafEval(t, tt.c, st, wafWindow(0, 24*time.Hour))
			got := map[string]Severity{}
			for k, o := range obs {
				got[k] = o.Severity
			}
			if !reflect.DeepEqual(got, tt.want) || len(notes) != 0 {
				t.Fatalf("got %v notes %v\nwant %v", got, notes, tt.want)
			}
		})
	}
	// weakened を書かない監査では、弱めた変更の文も changed の指摘に出る
	obs, _ := wafEval(t, wafCheck("", "", "low", ""), st, wafWindow(0, 24*time.Hour))
	if o := obs[changed]; o.Data["count"] != 2 || !strings.Contains(o.Summary, "BLOCK → COUNT") {
		t.Fatalf("%+v", o)
	}
	obs, _ = wafEval(t, wafCheck("", "high", "", ""), st, wafWindow(0, 24*time.Hour))
	if o := obs[weakened]; !strings.Contains(o.Summary, "ルール block の動作 BLOCK → COUNT") || o.Data["date"] != "2026-10-21" || o.Data["restored"] != false {
		t.Fatalf("%+v", o)
	}
}

// deploy の承認済みの主体は 1 段下がる (low より下げない)。
func TestDefenseEvasionWAFDeploy(t *testing.T) {
	st := wafStore(t, wafHistoryEvents(secDeploy)...)
	obs, _ := wafEval(t, wafCheck("", "high", "low", ""), st, wafWindow(0, 24*time.Hour))
	if a, b := obs[wafKey("weakened", secDeploy, wafTarget)], obs[wafKey("changed", secDeploy, wafTarget)]; a.Severity != Medium || b.Severity != Low || a.Data["known_deploy_principal"] != true {
		t.Fatalf("%+v\n%+v", a, b)
	}
}

// 前の変更と比べて、弱めたと言える物・言えない物。
func TestCompareWAF(t *testing.T) {
	group := func(loosened ...string) record.WAFChangeRule {
		r := wafRuleOf("common", "NONE", "g")
		r.Group, r.Loosened = "AWS/Common", loosened
		return r
	}
	rate := func(limit int64, statement string) record.WAFChangeRule {
		r := wafRuleOf("rate", "BLOCK", statement)
		r.Limit = limit
		return r
	}
	blockDefault := wafState(wafBlock)
	blockDefault.Default = "BLOCK"
	moved, other, rest, omitted, unread := wafBlock, wafBlock, wafState(wafBlock), wafState(), wafState()
	moved.Priority, other.Other, rest.Rest, omitted.Omitted, unread.RulesRead = 9, "x", "x", true, false
	groupCount := group()
	groupCount.Action = "COUNT"
	for _, tt := range []struct {
		name     string
		a, b     record.WAFChange
		weakened string
		others   string
		unknown  string
	}{
		{"同じ", wafState(wafBlock), wafState(wafBlock), "", "", ""},
		{"止めるルールが消えた", wafState(wafBlock), wafState(), "止めるルール block が消えた", "", ""},
		{"グループが消えた", wafState(group()), wafState(), "止めるルール common が消えた", "", ""},
		{"数えるだけのルールが消えた", wafState(wafCount), wafState(), "", "ルール block (COUNT) が消えた", ""},
		{"止める → 数える", wafState(wafBlock), wafState(wafCount), "ルール block の動作 BLOCK → COUNT", "", ""},
		{"数える → 止める", wafState(wafCount), wafState(wafBlock), "", "ルール block の動作 COUNT → BLOCK", ""},
		{"止める → CAPTCHA", wafState(wafBlock), wafState(wafRuleOf("block", "CAPTCHA", "s1")), "", "ルール block の動作 BLOCK → CAPTCHA", ""},
		{"数える → 通す", wafState(wafCount), wafState(wafRuleOf("block", "ALLOW", "s1")), "ルール block の動作 COUNT → ALLOW", "", ""},
		{"グループを数えるに", wafState(group()), wafState(groupCount), "ルール common の動作 NONE → COUNT", "", ""},
		{"グループの中を数えるに", wafState(group("A")), wafState(group("A", "B")), "ルール common の中の B を、数える・通すだけにした", "", ""},
		{"グループの中を戻した", wafState(group("A", "B")), wafState(group("A")), "", "ルール common の中の、数える・通すだけのルールを減らした", ""},
		{"既定を通すに", blockDefault, wafState(wafBlock), "既定の動作 BLOCK → ALLOW", "", ""},
		{"既定を止めるに", wafState(wafBlock), blockDefault, "", "既定の動作 ALLOW → BLOCK", ""},
		{"上限を上げた", wafState(rate(300, "s")), wafState(rate(900, "s")), "ルール rate の回数の上限 300 → 900", "", ""},
		{"上限を下げた", wafState(rate(900, "s")), wafState(rate(300, "s")), "", "ルール rate の回数の上限 900 → 300", ""},
		{"上限と数え方を変えた", wafState(rate(300, "s")), wafState(rate(900, "z")), "", "ルール rate の回数の上限 300 → 900;ルール rate の条件を変えた (広げたか狭めたかは分からない)", ""},
		{"通すルールを足した", wafState(), wafState(wafRuleOf("ok", "ALLOW", "s")), "通すルール ok を足した", "", ""},
		{"止めるルールを足した", wafState(), wafState(wafBlock), "", "ルール block (BLOCK) を足した", ""},
		{"条件を変えた", wafState(wafBlock), wafState(wafRuleOf("block", "BLOCK", "s9")), "", "ルール block の条件を変えた (広げたか狭めたかは分からない)", ""},
		{"名前だけを変えた", wafState(wafBlock), wafState(wafRuleOf("renamed", "BLOCK", "s1")), "", "ルール block の名前を renamed に変えた", ""},
		{"通すルールの名前だけを変えた", wafState(wafRuleOf("a", "ALLOW", "s")), wafState(wafRuleOf("b", "ALLOW", "s")), "", "ルール a の名前を b に変えた", ""},
		{"順番", wafState(wafBlock), wafState(moved), "", "ルール block の順番 1 → 9", ""},
		{"ルールのほか", wafState(wafBlock), wafState(other), "", "ルール block のほかの設定を変えた", ""},
		{"全体のほか", wafState(wafBlock), rest, "", "WebACL・ルールグループのほかの設定を変えた", ""},
		{"内容が無い", wafState(wafBlock), omitted, "", "", wafUnknownOmitted},
		{"前を読めない", unread, wafState(), "", "", wafUnknownShape},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := compareWAF(tt.a, tt.b)
			if strings.Join(d.weakened, ";") != tt.weakened || strings.Join(d.others, ";") != tt.others || d.unknown != tt.unknown {
				t.Fatalf("%+v", d)
			}
		})
	}
}

// 比べられない変更は「分からない」: changed を書いていれば指摘に、書いていなければ注記に出す。弱めたとは言わない。
func TestDefenseEvasionWAFUnknown(t *testing.T) {
	h := time.Hour
	omitted := record.WAFChange{Kind: record.WAFKindWebACL, Omitted: true}
	st := wafStore(t,
		wafEv("1", "UpdateWebACL", secUser, wafDay.Add(h), wafState(wafBlock), "L1", "L2"),   // 前の記録が無い
		wafEv("2", "UpdateWebACL", secUser, wafDay.Add(2*h), wafState(), "L3", "L4"),         // 間の変更 (L2 → L3) を見ていない
		wafEv("3", "UpdateWebACL", secUser, wafDay.Add(3*h), omitted, "", "L5"),              // 内容が落ちた
		wafEv("4", "UpdateWebACL", secUser, wafDay.Add(4*h), wafState(wafBlock), "", "L6"),   // lockToken が無い
		wafEv("5", "UpdateWebACL", secUser, wafDay.Add(5*h), wafState(wafBlock), "L6", "L7"), // 前と同じ中身: 出さない
	)
	obs, notes := wafEval(t, wafCheck("", "high", "low", ""), st, wafWindow(0, 24*h))
	o, miss := obs[wafKey("changed", secUser, wafTarget)], obs[wafKey("changed", secUser, "?")]
	if len(obs) != 2 || o.Data["count"] != 3 || !reflect.DeepEqual(o.Data["unknown"], map[string]int{wafUnknownPrevious: 3}) || len(notes) != 0 {
		t.Fatalf("%+v\n%v", obs, notes)
	}
	if !reflect.DeepEqual(miss.Data["unknown"], map[string]int{wafUnknownOmitted: 1}) || !strings.Contains(miss.Summary, "対象は不明") {
		t.Fatalf("%+v", miss)
	}
	obs, notes = wafEval(t, wafCheck("", "high", "", ""), st, wafWindow(0, 24*h))
	if len(obs) != 0 || len(notes) != 1 || !strings.Contains(notes[0], "4 件は、前の変更と比べられず") {
		t.Fatalf("%+v\n%v", obs, notes)
	}
}

// 正規表現の一覧の変更は、いつも「分からない」: changed を書けば指摘に、weakened だけなら注記の件数に出る。
func TestDefenseEvasionWAFRegexSet(t *testing.T) {
	set := record.WAFChange{Kind: record.WAFKindRegexSet, Scope: "REGIONAL", Name: "bad-paths"}
	st := wafStore(t, wafEv("1", "UpdateRegexPatternSet", secUser, wafDay.Add(time.Hour), set, "R1", "R2"), wafEv("2", "UpdateRegexPatternSet", secUser, wafDay.Add(2*time.Hour), set, "R2", "R3"))
	obs, notes := wafEval(t, wafCheck("", "high", "low", ""), st, wafWindow(0, 24*time.Hour))
	o := obs[wafKey("changed", secUser, "regex_pattern_set/REGIONAL/ap-northeast-1/bad-paths")]
	if len(obs) != 1 || len(notes) != 0 || o.Severity != Low || !reflect.DeepEqual(o.Data["unknown"], map[string]int{wafUnknownRegex: 2}) || !strings.Contains(o.Summary, "正規表現の一覧") {
		t.Fatalf("%+v %v", obs, notes)
	}
	obs, notes = wafEval(t, wafCheck("", "high", "", ""), st, wafWindow(0, 24*time.Hour))
	if len(obs) != 0 || len(notes) != 1 || !strings.Contains(notes[0], "2 件は、前の変更と比べられず") {
		t.Fatalf("%+v %v", obs, notes)
	}
}

// サービスにリンクされたロールの変更は指摘にせず、注記に件数と、外した・消した対象の名前を出す。
func TestDefenseEvasionWAFServiceLinked(t *testing.T) {
	evs := append(wafHistoryEvents(wafSLR), wafEv("9", "DisassociateWebACL", wafSLR, wafDay.Add(6*time.Hour), record.WAFChange{Kind: record.WAFKindWebACL, Resource: wafALB}, "", ""))
	obs, notes := wafEval(t, wafCheck("high", "high", "low", "low"), wafStore(t, evs...), wafWindow(0, 24*time.Hour))
	if len(obs) != 0 || len(notes) != 1 || !strings.Contains(notes[0], "3 件") || !strings.Contains(notes[0], wafALB) || strings.Contains(notes[0], wafTarget) {
		t.Fatalf("%+v\n%v", obs, notes)
	}
}

// サービスにリンクされたロールが戻した・間に入った時も、人の変更の判定は変わらない。窓の外の日の変更は、比べる元にするだけで出さない。
func TestDefenseEvasionWAFNeighbours(t *testing.T) {
	h := time.Hour
	evs := wafHistoryEvents(secUser)
	back := wafEv("4", "UpdateWebACL", wafSLR, wafDay.Add(8*h), wafState(wafBlock, wafRuleOf("new", "BLOCK", "s2")), "L3", "L4")
	st := wafStore(t, append(evs, back)...)
	obs, _ := wafEval(t, wafCheck("", "high", "low", ""), st, wafWindow(7*h, 9*h))
	if o := obs[wafKey("weakened", secUser, wafTarget)]; len(obs) != 1 || o.Data["restored"] != true {
		t.Fatalf("%+v", obs)
	}
	next := wafEv("5", "UpdateWebACL", secUser, wafDay.Add(30*h), wafState(wafBlock), "L4", "L5")
	if err := st.InsertEvent(context.Background(), next); err != nil {
		t.Fatal(err)
	}
	obs, _ = wafEval(t, wafCheck("", "high", "low", ""), st, wafWindow(24*h, 48*h))
	if len(obs) != 1 || obs["wafv2:weakened|"+secUser+"|"+wafTarget+"|2026-10-22"].Key == "" {
		t.Fatalf("%+v", obs)
	}
	// 人が弱めた変更の、比べる元 (ロールの変更) が後から届いた
	late := wafHistoryEvents(wafSLR)
	late[1].CollectedAt = wafDay.Add(7 * h)
	late[2].PrincipalARN = secUser
	w := wafWindow(6*h, 8*h)
	w.ScanFrom, w.CollectedAt = wafDay.Add(h), wafDay.Add(7*h)
	obs, _ = wafEval(t, wafCheck("", "high", "", ""), wafStore(t, late...), w)
	if len(obs) != 1 || obs[wafKey("weakened", secUser, wafTarget)].Key == "" {
		t.Fatalf("late: %+v", obs)
	}
	// ロールが弱め、人が戻した: ロールの変更は指摘にしない
	back.PrincipalARN = secUser
	obs, _ = wafEval(t, wafCheck("", "high", "", ""), wafStore(t, append(wafHistoryEvents(wafSLR), back)...), wafWindow(0, 24*h))
	if len(obs) != 0 {
		t.Fatalf("role: %+v", obs)
	}
}

// us-east-1 を読まない設定は注記に出す (変更が 1 件も無くても)。
func TestDefenseEvasionWAFGlobalUnread(t *testing.T) {
	r := NewRegistryFor(config.Checks{DefenseEvasion: wafCheck("high", "", "", "").Config})
	r.SetWAFGlobalUnread(true)
	c, _ := r.Get("defense_evasion")
	if _, notes := wafEval(t, c.(DefenseEvasion), newStore(t), wafWindow(0, time.Hour)); len(notes) != 1 || !strings.Contains(notes[0], "us-east-1") {
		t.Fatalf("%v", notes)
	}
}

// 同じ日のうちに戻したら data と見出しに書く。指摘は消さない。別の日に戻したら書かない。
func TestDefenseEvasionWAFRestored(t *testing.T) {
	both := []record.WAFChangeRule{wafBlock, wafRuleOf("new", "BLOCK", "s2")}
	for name, tt := range map[string]struct {
		at    time.Duration
		rules []record.WAFChangeRule
		want  bool
	}{
		"同じ日に戻した":  {8 * time.Hour, both, true},
		"次の日に戻した":  {26 * time.Hour, both, false},
		"戻しきっていない": {8 * time.Hour, both[1:], false},
	} {
		t.Run(name, func(t *testing.T) {
			back := wafEv("4", "UpdateWebACL", secDeploy, wafDay.Add(tt.at), wafState(tt.rules...), "L3", "L4") // 別の主体が戻した
			obs, _ := wafEval(t, wafCheck("", "high", "", ""), wafStore(t, append(wafHistoryEvents(secUser), back)...), wafWindow(0, 48*time.Hour))
			o, ok := obs[wafKey("weakened", secUser, wafTarget)]
			if !ok || o.Data["restored"] != tt.want || strings.Contains(o.Summary, "戻している") != tt.want {
				t.Fatalf("%+v", o)
			}
		})
	}
}

// 回し方 (1 時間ごと・1 日・2 日) で、その日の最後の観測が変わらない。記録の並び・時刻の同じ記録でも変わらない。
func TestDefenseEvasionWAFCadence(t *testing.T) {
	h := time.Hour
	evs := append(wafHistoryEvents(secUser),
		wafEv("4", "UpdateWebACL", secUser, wafDay.Add(5*h), wafState(wafCount), "L3", "L4"),                                   // 3 と同じ時刻
		wafEv("0", "UpdateWebACL", secUser, wafDay.Add(5*h), wafState(), "L4", "L5"),                                           // 同じ時刻で、ID は逆の順
		wafEv("5", "UpdateWebACL", secUser, wafDay.Add(23*h), wafState(wafBlock, wafRuleOf("new", "BLOCK", "s2")), "L5", "L6"), // 元に戻した
	)
	c := wafCheck("", "high", "low", "")
	slices.Reverse(evs)
	st := wafStore(t, evs...)
	want, _ := wafEval(t, c, st, wafWindow(0, 24*h))
	if len(want) != 2 {
		t.Fatalf("%+v", want)
	}
	if got := want[wafKey("weakened", secUser, wafTarget)].Data["weakened"]; !reflect.DeepEqual(got, []string{"ルール block の動作 BLOCK → COUNT", "止めるルール new が消えた"}) {
		t.Fatalf("weakened: %v", got)
	}
	if want[wafKey("weakened", secUser, wafTarget)].Data["restored"] != true {
		t.Fatal("restored is not recorded")
	}
	for _, step := range []time.Duration{h, 6 * h, 24 * h, 48 * h} {
		got := map[string]Observation{}
		for from := time.Duration(0); from < 24*h; from += step {
			obs, _ := wafEval(t, c, st, wafWindow(from, from+step))
			for k, o := range obs {
				got[k] = o
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("step %s:\n%+v\nwant\n%+v", step, got, want)
		}
	}
}

// 比べる元が後から届いたら、窓の外の次の変更も判定し直す。
func TestDefenseEvasionWAFLateArrival(t *testing.T) {
	h := time.Hour
	evs := wafHistoryEvents(secUser)
	c := wafCheck("", "high", "", "")
	before, notes := wafEval(t, c, wafStore(t, evs[0], evs[2]), wafWindow(4*h, 6*h))
	if len(before) != 0 || len(notes) != 1 {
		t.Fatalf("%+v %v", before, notes)
	}
	evs[1].CollectedAt = wafDay.Add(7 * h) // 2 は、3 を判定した後に届いた
	w := wafWindow(6*h, 8*h)
	w.ScanFrom, w.CollectedAt = wafDay.Add(h), wafDay.Add(7*h)
	after, _ := wafEval(t, c, wafStore(t, evs...), w)
	if _, ok := after[wafKey("weakened", secUser, wafTarget)]; !ok {
		t.Fatalf("%+v", after)
	}
}

// 片付けた後: 弱めた・外した操作は、同じ日でも次の操作で出直す。ふつうの変更と IP の一覧は、次の日まで出直さない。
func TestDefenseEvasionWAFAfterResolve(t *testing.T) {
	h := time.Hour
	detach := func(id string, at time.Duration) record.TrailEvent {
		return wafEv(id, "DisassociateWebACL", secUser, wafDay.Add(at), record.WAFChange{Kind: record.WAFKindWebACL, Resource: wafALB}, "", "")
	}
	ipset := func(id string, at time.Duration) record.TrailEvent {
		return wafEv(id, "UpdateIPSet", secUser, wafDay.Add(at), record.WAFChange{Kind: record.WAFKindIPSet, Name: "deny"}, "", "")
	}
	add := func(id string, at time.Duration, n int, lock, next string) record.TrailEvent {
		return wafEv(id, "UpdateWebACL", secUser, wafDay.Add(at), wafState(wafRuleOf(fmt.Sprintf("r%d", n), "COUNT", fmt.Sprint(n))), lock, next)
	}
	weaken := func(id string, at time.Duration, c record.WAFChange, lock, next string) record.TrailEvent {
		return wafEv(id, "UpdateWebACL", secUser, wafDay.Add(at), c, lock, next)
	}
	base := wafEv("base", "CreateWebACL", secUser, wafDay.Add(-h), wafState(wafBlock), "", "W1")
	for _, tt := range []struct {
		name          string
		first, second []record.TrailEvent
		want          bool
	}{
		{"外した", []record.TrailEvent{detach("1", h)}, []record.TrailEvent{detach("2", 5*h)}, true},
		{"弱めた", []record.TrailEvent{base, weaken("1", h, wafState(wafCount), "W1", "W2")},
			[]record.TrailEvent{weaken("2", 5*h, wafState(wafBlock), "W2", "W3"), weaken("3", 6*h, wafState(wafCount), "W3", "W4")}, true},
		{"弱めた後、ふつうの変更だけ", []record.TrailEvent{base, weaken("1", h, wafState(wafCount), "W1", "W2")},
			[]record.TrailEvent{weaken("2", 5*h, wafState(wafBlock), "W2", "W3")}, false},
		{"ふつうの変更", []record.TrailEvent{add("1", h, 1, "C1", "C2")}, []record.TrailEvent{add("2", 5*h, 2, "C2", "C3")}, false},
		{"IP の一覧", []record.TrailEvent{ipset("1", h)}, []record.TrailEvent{ipset("2", 5*h)}, false},
		{"IP の一覧、次の日", []record.TrailEvent{ipset("1", h)}, []record.TrailEvent{ipset("2", 25*h)}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			c := wafCheck("high", "high", "", "low")
			if tt.name == "ふつうの変更" {
				c = wafCheck("high", "high", "low", "low")
			}
			st := wafStore(t, tt.first...)
			n := 0
			p := DiffParams{Check: "defense_evasion", Mode: ModeEvent, NewID: func() string { n++; return fmt.Sprintf("f%d", n) }}
			run := func(from, to time.Duration) []Result {
				p.Window, p.Now = wafWindow(from, to), wafDay.Add(to)
				obs, _ := wafEval(t, c, st, p.Window)
				var l []Observation
				for _, o := range obs {
					l = append(l, o)
				}
				rs, err := Diff(ctx, st, p, l)
				if err != nil {
					t.Fatal(err)
				}
				return rs
			}
			rs := run(0, 2*h)
			if len(rs) != 1 || rs[0].Class != ClassNew {
				t.Fatalf("first: %+v", rs)
			}
			f := rs[0].Finding
			f.ReportedAt, f.Status = p.Now, "resolved"
			ev, _ := json.Marshal(EvidenceOf(Observation{Check: "defense_evasion", Key: f.Key, Severity: Severity(f.Severity), Data: f.Data, Fingerprint: f.Fingerprint}))
			f.SettledEvidence, f.SettledAt = string(ev), p.Now
			if err := st.UpsertFinding(ctx, f); err != nil {
				t.Fatal(err)
			}
			for _, e := range tt.second {
				if err := st.InsertEvent(ctx, e); err != nil {
					t.Fatal(err)
				}
			}
			news := 0
			for _, r := range run(2*h, 26*h) {
				if r.Class == ClassNew {
					news++
				}
			}
			if (news > 0) != tt.want {
				t.Fatalf("reported again: %d, want %v", news, tt.want)
			}
		})
	}
}

// FuzzCompareWAF の性質: 同じ物どうしは差が無い。読めない側があれば、弱めたとは言わない。弱めたと言うのは、差のある時だけ。
func FuzzCompareWAF(f *testing.F) {
	a, _ := json.Marshal(wafState(wafBlock))
	b, _ := json.Marshal(wafState(wafCount, wafRuleOf("x", "ALLOW", "s")))
	f.Add(a, b)
	f.Add(b, a)
	f.Add([]byte(`{"rules_read":true,"rules":[{"n":"a","l":-1},{"n":"a"}]}`), a)
	f.Fuzz(func(t *testing.T, x, y []byte) {
		var p, q record.WAFChange
		if json.Unmarshal(x, &p) != nil || json.Unmarshal(y, &q) != nil {
			return
		}
		d := compareWAF(p, q)
		if (!p.RulesRead || !q.RulesRead || p.Omitted || q.Omitted) != (d.unknown != "") || d.unknown != "" && len(d.weakened)+len(d.others) > 0 {
			t.Fatalf("unknown: %+v", d)
		}
		if reflect.DeepEqual(p, q) && len(d.weakened) > 0 {
			names := map[string]bool{}
			for _, r := range p.Rules {
				if names[r.Name] {
					return // 名前の重なるルールは WAF に作れない
				}
				names[r.Name] = true
			}
			t.Fatalf("same content: %+v", d)
		}
	})
}
