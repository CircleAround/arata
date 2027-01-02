package checks

import (
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/record"
)

// CloudFront の配信の WebACL の付け外し (ADR 0184) の判定。値はすべて架空。

const (
	cfDist = "distribution/E1"
	cfACL1 = "arn:aws:wafv2:us-east-1:123456789012:global/webacl/app/a1"
	cfACL2 = "arn:aws:wafv2:us-east-1:123456789012:global/webacl/loose/a2"
)

// cfUnreadACL は「WebACL を読めない」の印。
const cfUnreadACL = "?"

func cfEv(id, name string, at time.Duration, dist, acl, lock, next string) record.TrailEvent {
	c := record.WAFChange{Kind: record.WAFKindDistribution, Name: dist, WebACL: acl, ACLRead: true, Lock: lock, Next: next}
	if acl == cfUnreadACL {
		c.WebACL, c.ACLRead = "", false
	}
	e := wafEv(id, name, secUser, wafDay.Add(at), c, lock, next)
	e.EventSource, e.Region = srcCloudFront, "us-east-1"
	return e
}

func cfUp(id string, at time.Duration, acl, lock, next string) record.TrailEvent {
	return cfEv(id, "UpdateDistribution", at, "E1", acl, lock, next)
}

func cfResult(t *testing.T, c DefenseEvasion, w [2]time.Duration, evs ...record.TrailEvent) (string, map[string]Observation, string) {
	t.Helper()
	obs, notes := wafEval(t, c, wafStore(t, evs...), wafWindow(w[0], w[1]))
	var keys []string
	for _, k := range sortedMapKeys(obs) {
		p := strings.Split(k, "|")
		s := strings.TrimPrefix(p[0], "wafv2:") + " " + p[2] + " " + string(obs[k].Severity)
		if obs[k].Data["previous_not_adjacent"] == true {
			s += " 間"
		}
		keys = append(keys, s)
	}
	return strings.Join(keys, ";"), obs, strings.Join(notes, "\n")
}

func TestCloudFrontDetached(t *testing.T) {
	h, day := time.Hour, [2]time.Duration{0, 24 * time.Hour}
	detached := "detached " + cfDist + " high"
	for _, tt := range []struct {
		name       string
		evs        []record.TrailEvent
		want, note string
	}{
		{"版の印でつながる前では付いていた", []record.TrailEvent{cfUp("1", -50*h, cfACL1, "V0", "V1"), cfUp("2", 2*h, "", "V1", "V2")}, detached, ""},
		{"前も空", []record.TrailEvent{cfUp("1", -50*h, "", "V0", "V1"), cfUp("2", 2*h, "", "V1", "V2")}, "", ""},
		{"付いたままの更新", []record.TrailEvent{cfUp("1", -50*h, cfACL1, "V0", "V1"), cfUp("2", 2*h, cfACL1, "V1", "V2")}, "", ""},
		{"つながらないが、最後の記録では付いていた", []record.TrailEvent{cfUp("1", -50*h, cfACL1, "V0", "V1"), cfUp("2", 2*h, "", "V8", "V9")}, detached + " 間", ""},
		{"版の印が無い", []record.TrailEvent{cfUp("1", -50*h, cfACL1, "", ""), cfUp("2", 2*h, "", "", "")}, detached + " 間", ""},
		{"つながらず、最後の記録では空", []record.TrailEvent{cfUp("0", -60*h, cfACL1, "", ""), cfUp("1", -50*h, "", "V0", "V1"), cfUp("2", 2*h, "", "V8", "V9")}, "", ""},
		{"すぐ前の記録は読めず、その前では付いていた", []record.TrailEvent{cfUp("0", -60*h, cfACL1, "", "V0"), cfUp("1", -50*h, cfUnreadACL, "V0", "V1"), cfUp("2", 2*h, "", "V1", "V2")}, detached + " 間", ""},
		{"作った時は付いていた", []record.TrailEvent{cfEv("1", "CreateDistribution", -50*h, "E1", cfACL1, "", "V1"), cfUp("2", 2*h, "", "V1", "V2")}, detached, ""},
		{"ステージングの反映で外れた", []record.TrailEvent{cfUp("1", -50*h, cfACL1, "V0", "V1"), cfEv("2", "UpdateDistributionWithStagingConfig", 2*h, "E1", "", "V1", "V2")}, detached, ""},
		{"前の記録が無い", []record.TrailEvent{cfUp("2", 2*h, "", "V1", "V2")}, "", "1 件は、WebACL の付いていない設定でしたが、前の記録が無く"},
		{"ほかの配信の記録とは比べない", []record.TrailEvent{cfEv("1", "UpdateDistribution", -50*h, "E9", cfACL1, "V0", "V1"), cfUp("2", 2*h, "", "V1", "V2")}, "", "前の記録が無く"},
		{"90 日より前の記録は見ない", []record.TrailEvent{cfUp("1", -92*24*h, cfACL1, "V0", "V1"), cfUp("2", 2*h, "", "V1", "V2")}, "", "前の記録が無く"},
		{"付いている最初の記録は黙る", []record.TrailEvent{cfUp("2", 2*h, cfACL1, "V1", "V2")}, "", ""},
		{"記録を読めない", []record.TrailEvent{cfUp("1", -50*h, cfACL1, "V0", "V1"), cfUp("2", 2*h, cfUnreadACL, "V1", "V2")}, "", "1 件は、配信の設定か ID を記録から読めず"},
		{"ID を読めない", []record.TrailEvent{cfEv("2", "UpdateDistribution", 2*h, "", "", "V1", "V2")}, "", "1 件は、配信の設定か ID を記録から読めず"},
		{"外す操作は 1 件で分かる", []record.TrailEvent{cfEv("2", "DisassociateDistributionWebACL", 2*h, "E1", "", "", "")}, detached, ""},
		{"外す操作の後の更新は、二度知らせない", []record.TrailEvent{cfUp("1", -50*h, cfACL1, "V0", "V1"), cfEv("2", "DisassociateDistributionWebACL", -2*h, "E1", "", "V1", "V2"), cfUp("3", 2*h, "", "V2", "V3")}, "", ""},
		{"同じ秒に 2 件、つながらない", []record.TrailEvent{cfUp("0", -50*h, cfACL1, "", ""), cfUp("1", 2*h, cfACL1, "", ""), cfUp("2", 2*h, "", "", "")}, "", "1 件は、同じ秒に別の変更があって"},
		{"同じ秒に 2 件、つながる (ID の順は逆)", []record.TrailEvent{cfUp("0", -50*h, cfACL1, "", "V0"), cfUp("2", 2*h, cfACL1, "V0", "V1"), cfUp("1", 2*h, "", "V1", "V2")}, detached, ""},
		{"前の 2 件が同じ秒で、値が違う", []record.TrailEvent{cfUp("0", -50*h, cfACL1, "", ""), cfUp("1", -50*h, "", "", ""), cfUp("2", 2*h, "", "", "")}, "", "同じ秒に別の変更があって"},
		{"前の 2 件が同じ秒で、値が同じ", []record.TrailEvent{cfUp("0", -50*h, cfACL1, "", ""), cfUp("1", -50*h, cfACL1, "", ""), cfUp("2", 2*h, "", "", "")}, detached + " 間", ""},
		{"前の 2 件が同じ秒で、つながる", []record.TrailEvent{cfUp("1", -50*h, cfACL1, "A", "B"), cfUp("0", -50*h, "", "B", "C"), cfUp("2", 2*h, "", "", "")}, "", ""},
	} {
		got, _, notes := cfResult(t, wafCheck("high", "", "", ""), day, tt.evs...)
		if got != tt.want || (tt.note == "") != (notes == "") || !strings.Contains(notes, tt.note) {
			t.Errorf("%s: got %q\n注記 %s", tt.name, got, notes)
		}
	}
	tenant := cfEv("1", "DisassociateDistributionTenantWebACL", 2*h, "dt_1", "", "", "")
	tenant.Data[record.WAFChangeKey] = record.WAFChange{Kind: record.WAFKindTenant, Name: "dt_1", ACLRead: true}
	if got, _, _ := cfResult(t, wafCheck("high", "", "", ""), day, tenant); got != "detached distribution_tenant/dt_1 high" {
		t.Errorf("テナント: %q", got)
	}
}

// 付け替えと付けた操作は changed を書いた監査だけ。書かない項目は出さず、外れた時の見出しに前の WebACL が入る。
func TestCloudFrontConfigured(t *testing.T) {
	h, day := time.Hour, [2]time.Duration{0, 24 * time.Hour}
	evs := []record.TrailEvent{cfUp("1", -50*h, cfACL1, "V0", "V1"), cfUp("2", 2*h, cfACL2, "V1", "V2"), cfUp("3", 3*h, "", "V2", "V3"), cfEv("4", "AssociateDistributionWebACL", 4*h, "E1", cfACL1, "V3", "V4"),
		cfUp("5", 5*h, "", "V4", "V5"), cfUp("6", 6*h, cfACL1, "V5", "V6")}
	failed := cfEv("7", "DisassociateDistributionWebACL", 7*h, "E2", "", "", "")
	failed.ErrorCode = "AccessDenied"
	evs = append(evs, failed)
	for _, tt := range []struct {
		c    DefenseEvasion
		want string
	}{
		{wafCheck("", "", "", ""), ""},
		{wafCheck("", "high", "", "high"), ""},
		{wafCheck("high", "", "", ""), "detached " + cfDist + " high"},
		{wafCheck("", "", "low", ""), "changed " + cfDist + " low"},
		{wafCheck("medium", "", "low", ""), "changed " + cfDist + " low;detached " + cfDist + " medium"},
	} {
		got, obs, notes := cfResult(t, tt.c, day, evs...)
		if got != tt.want || notes != "" {
			t.Errorf("%+v: %q %s", tt.c.Config.WAF, got, notes)
		}
		for k, o := range obs {
			changes := fmt.Sprint(o.Data["changes"])
			switch {
			case strings.Contains(k, "detached") && (o.Data["changes_total"] != 2 || !strings.Contains(o.Summary, "WebACL が外れた: "+cfACL1)):
				t.Errorf("%s %s", o.Summary, changes)
			case strings.Contains(k, "changed") && (o.Data["changes_total"] != 2 || !strings.Contains(changes, "WebACL を替えた: "+cfACL1+" → "+cfACL2) || !strings.Contains(changes, "WebACL を付けた: "+cfACL1)):
				t.Errorf("%s %s", o.Summary, changes)
			}
		}
	}
	// 付いている配信の最初の記録では、changed を書いていても注記を出さない
	if got, _, notes := cfResult(t, wafCheck("high", "", "low", ""), day, cfUp("2", 2*h, cfACL1, "V1", "V2")); got != "" || notes != "" {
		t.Errorf("%q %s", got, notes)
	}
	// 失敗した操作は、読めなくても数えない
	refused := cfUp("2", 2*h, cfUnreadACL, "", "")
	refused.ErrorCode = "AccessDenied"
	if got, _, notes := cfResult(t, wafCheck("high", "", "low", ""), day, refused); got != "" || notes != "" {
		t.Errorf("%q %s", got, notes)
	}
	// サービスにリンクされたロールは注記だけ。承認済みのデプロイの主体は 1 段下げる
	linked := cfUp("2", 2*h, "", "V1", "V2")
	linked.PrincipalARN = wafSLR
	if got, _, notes := cfResult(t, wafCheck("high", "", "", ""), day, evs[0], linked); got != "" || !strings.Contains(notes, "付け外し 1 件は、指摘にしていません。対象: "+cfDist) {
		t.Errorf("%q %s", got, notes)
	}
	deploy := cfUp("2", 2*h, "", "V1", "V2")
	deploy.PrincipalARN = secDeploy
	if got, _, _ := cfResult(t, wafCheck("high", "", "", ""), day, evs[0], deploy); got != "detached "+cfDist+" medium" {
		t.Errorf("%q", got)
	}
}

// 回し方 (1 時間ごと・1 日を 1 回) を変えても、同じ Key が同じ日に出る。
func TestCloudFrontCadence(t *testing.T) {
	h := time.Hour
	st := wafStore(t, cfUp("1", -50*h, cfACL1, "V0", "V1"), cfUp("2", 2*h, "", "V1", "V2"), cfUp("3", 3*h, "", "V2", "V3"), cfUp("4", 5*h, cfACL2, "V3", "V4"), cfUp("5", 9*h, "", "V7", "V8"))
	c := wafCheck("high", "", "low", "")
	daily, _ := wafEval(t, c, st, wafWindow(0, 24*h))
	hourly := map[string]Observation{}
	for i := range 24 {
		obs, _ := wafEval(t, c, st, wafWindow(time.Duration(i)*h, time.Duration(i+1)*h))
		for k, o := range obs {
			hourly[k] = o
		}
	}
	if len(daily) != 2 || !reflect.DeepEqual(sortedMapKeys(daily), sortedMapKeys(hourly)) {
		t.Fatalf("%v %v", sortedMapKeys(daily), sortedMapKeys(hourly))
	}
	for k := range daily {
		if !reflect.DeepEqual(daily[k].Data, hourly[k].Data) {
			t.Errorf("%s:\n%v\n%v", k, daily[k].Data, hourly[k].Data)
		}
	}
}

// 比べる元が後から届いた時は、後の変更を判定し直して知らせる。
func TestCloudFrontLateArrival(t *testing.T) {
	h := time.Hour
	c := wafCheck("high", "", "", "")
	late, off := cfUp("1", 1*h, cfACL1, "V0", "V1"), cfUp("2", 5*h, "", "V1", "V2")
	if obs, notes := wafEval(t, c, wafStore(t, off), wafWindow(4*h, 6*h)); len(obs) != 0 || len(notes) != 1 {
		t.Fatalf("%v %v", obs, notes)
	}
	late.CollectedAt = wafDay.Add(7 * h)
	w := wafWindow(6*h, 8*h)
	w.ScanFrom, w.CollectedAt = wafDay, wafDay.Add(7*h)
	if obs, _ := wafEval(t, c, wafStore(t, late, off), w); len(obs) != 1 {
		t.Fatalf("%v", obs)
	}
	off.PrincipalARN = wafSLR // 判定し直した変更が、サービスにリンクされたロールの物なら知らせない
	if obs, _ := wafEval(t, c, wafStore(t, late, off), w); len(obs) != 0 {
		t.Fatalf("%v", obs)
	}
}

// 守る規則: 乱数の変更の列 (欠け・順の入れ替わり・版の印の欠け) でも、「外れた」と知らせるのは、本当に外れた事が前の記録からその時までにあった時だけ。
func FuzzCloudFrontHistory(f *testing.F) {
	f.Add(int64(1), uint8(6))
	f.Add(int64(42), uint8(12))
	f.Fuzz(func(t *testing.T, seed int64, n uint8) {
		r := rand.New(rand.NewSource(seed)) // #nosec G404 -- テストの乱数
		c := wafCheck("high", "", "low", "")
		acls := []string{"", cfACL1, cfACL2}
		var evs []record.TrailEvent
		state, version, at := acls[r.Intn(3)], 0, -10*time.Hour
		type step struct{ before, after string }
		truth := map[string]step{}
		var lastSeen []string
		for i := range int(n%16) + 1 {
			next := acls[r.Intn(3)]
			at += time.Duration(r.Intn(3)) * time.Second * 1800
			e := cfUp(fmt.Sprintf("%02d", r.Intn(50)*20+i), at, next, fmt.Sprintf("V%d", version), fmt.Sprintf("V%d", version+1))
			wc := e.Data[record.WAFChangeKey].(record.WAFChange)
			if r.Intn(4) == 0 {
				wc.Lock = ""
			}
			if r.Intn(4) == 0 {
				wc.ACLRead, wc.WebACL = false, ""
			}
			e.Data[record.WAFChangeKey] = wc
			truth[e.EventID] = step{state, next}
			state, version = next, version+1
			if r.Intn(5) > 0 { // 5 件に 1 件は記録を見ていない
				evs = append(evs, e)
			}
			lastSeen = append(lastSeen, next)
		}
		if len(truth) != int(n%16)+1 {
			return // ID が重なった
		}
		hist := newCFHistory(evs)
		for _, e := range hist[cfDist] {
			j := c.judgeCF(e, hist)
			got := truth[e.EventID]
			if j.kind == wafDetached && (got.after != "" || !j.between && got.before == "") {
				t.Fatalf("%+v %+v", j, got)
			}
			if j.kind == wafDetached && !strings.Contains(strings.Join(lastSeen, " "), "webacl") {
				t.Fatalf("付いた事が無いのに外れたと言う: %+v", j)
			}
			if j.kind == wafChanged && !j.between && got.before == got.after {
				t.Fatalf("%+v %+v", j, got)
			}
		}
	})
}
