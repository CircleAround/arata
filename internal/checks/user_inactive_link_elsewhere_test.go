package checks

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// 別のまとまりのリンク (link_elsewhere。ADR 0125)。再設定と同じまとまりにリンクが無くても、別のまとまりのリンクが最初の更新の直前 (flow.link_near) にあり、
// 申し込みが更新かリンクと同じまとまりから来ていて、そのリンクを別の流れが使っていなければ、no_link にせず本人の形にする (印にしない)。
// 本人の形なので、他人に届く書き込みは弱い印、別のまとまり (リンクのまとまりを含む) からのアカウントの変更は強いまま (ADR 0115)。
// 値はすべて架空 (再設定は 192.0.2.0/24、リンクは 198.51.100.0/24 など。範囲と一覧は strengthTable・strengthCheck)。
func TestResetFlowLinkElsewhere(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	d := "2026-10-21"
	at := func(h, mi int) time.Time { return time.Date(2026, 10, 21, h, mi, 0, 0, time.UTC) }
	m.put("2026-10-20", "app", cwlogs.MetricResetFlowHours, "", 24)
	m.put(d, "app", cwlogs.MetricResetFlowHours, "", 24)
	// switched は回線を切り替えた本人の形: 申し込みを ip から、リンクを linkIP から (最初の更新の 1 分前)、更新を ip から
	switched := func(ip, linkIP string, h int) {
		putStep(m, "request", ip, at(h, 0), 1)
		putStep(m, "link", linkIP, at(h, 1), 1)
		putStep(m, "update", ip, at(h, 2), 1)
		putStep(m, "update", ip, at(h, 3), 1)
	}
	type tc struct {
		name, user, ip string
		h              int
		setup          func(user string)
		sev            Severity
		marks, owner   string
		rescued        bool
		rejected       any // flow.link_elsewhere_rejected (nil は書かない)
	}
	cases := []tc{
		{"他人に届く書き込みだけ", "user:71", "192.0.2.201", 1, func(u string) {
			switched("192.0.2.201", "198.51.100.7", 1)
			putAfter(m, d, u, map[string]float64{"writes": 1, "outbound": 1, "email_change": 0})
		}, Medium, "sensitive_after=weak", "yes", true, nil},
		{"再設定と同じまとまりからのメールの変更", "user:72", "192.0.2.202", 2, func(u string) {
			switched("192.0.2.202", "198.51.100.7", 2)
			putAfter(m, d, u, map[string]float64{"writes": 1, "outbound": 0, "email_change": 1})
			putAfterGroup(m, d, u, "email_change", "192.0.2.0/24", 1)
		}, Medium, "sensitive_after=weak", "yes", true, nil},
		// 別のまとまり (リンクを開いたまとまり) からのアカウントの変更は強いまま (ADR 0115 の例外)
		{"リンクのまとまりからのメールの変更", "user:73", "192.0.2.203", 3, func(u string) {
			switched("192.0.2.203", "198.51.100.7", 3)
			putAfter(m, d, u, map[string]float64{"writes": 1, "outbound": 0, "email_change": 1})
			putAfterGroup(m, d, u, "email_change", "198.51.100.0/24", 1)
		}, High, "sensitive_after=strong", "yes", true, nil},
		// 強い X は本人の形で弱い X に下がる
		{"強い X", "user:74", "192.0.2.150", 4, func(u string) {
			switched("192.0.2.150", "198.51.100.7", 4)
		}, Medium, "x=weak", "yes", true, nil},
		// 申し込みがリンクのまとまりから: 救う
		{"申し込みがリンクのまとまりから", "user:75", "192.0.2.205", 5, func(u string) {
			putStep(m, "request", "198.51.100.8", at(5, 0), 1)
			putStep(m, "link", "198.51.100.7", at(5, 1), 1)
			putStep(m, "update", "192.0.2.205", at(5, 2), 1)
			putStep(m, "update", "192.0.2.205", at(5, 3), 1)
			putAfter(m, d, u, map[string]float64{"writes": 1, "outbound": 1, "email_change": 0})
		}, Medium, "sensitive_after=weak", "yes", true, nil},
		// 近さの外 (最初の更新の 3 分前): 今のまま no_link。候補のリンクが無いので理由も書かない
		{"近さの外", "user:76", "192.0.2.206", 6, func(u string) {
			putStep(m, "request", "192.0.2.206", at(5, 58), 1)
			putStep(m, "link", "198.51.100.7", at(5, 59), 1)
			putStep(m, "update", "192.0.2.206", at(6, 2), 1)
			putStep(m, "update", "192.0.2.206", at(6, 3), 1)
		}, High, "no_link=strong", "no", false, nil},
		// リンクのまとまりから、その後に更新がある: リンクはそのまとまりの人の流れのもの
		{"横取り", "user:77", "192.0.2.207", 7, func(u string) {
			switched("192.0.2.207", "198.51.100.7", 7)
			putStep(m, "update", "198.51.100.9", at(7, 4), 1)
		}, High, "no_link=strong", "no", false, "claimed"},
		// 申し込みが、更新のまとまりからもリンクのまとまりからも無い
		{"申し込みが無い", "user:78", "192.0.2.208", 8, func(u string) {
			putStep(m, "request", "203.0.113.9", at(8, 0), 1)
			putStep(m, "link", "198.51.100.7", at(8, 1), 1)
			putStep(m, "update", "192.0.2.208", at(8, 3), 1)
		}, High, "no_link=strong", "no", false, "no_request"},
		// 申し込みがリンクの後: 申し込みが無いのと同じ
		{"申し込みがリンクの後", "user:79", "192.0.2.209", 9, func(u string) {
			putStep(m, "link", "198.51.100.7", at(9, 1), 1)
			putStep(m, "request", "192.0.2.209", at(9, 2), 1)
			putStep(m, "update", "192.0.2.209", at(9, 3), 1)
		}, High, "no_link=strong", "no", false, "no_request"},
		// 近くに、リンクの無い更新の別のまとまりがある: 空いたリンク 1 つに、救う先が 2 つ
		{"混み (別のまとまり)", "user:80", "192.0.2.210", 10, func(u string) {
			switched("192.0.2.210", "198.51.100.7", 10)
			putStep(m, "update", "2001:db8:a::5", at(10, 4), 1)
		}, High, "no_link=strong", "no", false, "crowded"},
		// リンクが中継の出口: 同じ事業者の更新があるので横取り (誤報が残る向き)
		{"リンクが中継の出口", "user:81", "192.0.2.211", 11, func(u string) {
			switched("192.0.2.211", "10.20.0.5", 11)
			putStep(m, "update", "10.30.0.6", at(11, 4), 1)
		}, High, "no_link=strong", "no", false, "claimed"},
		// 同じまとまりのリンクがあれば、今のまま (link_elsewhere を見ない)
		{"同じまとまりのリンク", "user:82", "192.0.2.212", 12, func(u string) {
			switched("192.0.2.212", "192.0.2.99", 12)
		}, "", "", "yes", false, nil},
		// 更新の繰り返しは救っても強いまま
		{"更新の繰り返し", "user:83", "192.0.2.213", 13, func(u string) {
			switched("192.0.2.213", "198.51.100.7", 13)
			putStep(m, "update", "192.0.2.213", at(13, 3), 4)
		}, High, "update_repeat=strong", "no", true, nil},
	}
	for _, c := range cases {
		putCand(m, d, c.user, "R", at(c.h, 3), "", "reset", c.ip, "use", c.ip)
		c.setup(c.user)
	}
	// 1 つのリンクを 2 人の再設定 (同じまとまり) が使う: どちらも救わない
	putCand(m, d, "user:84", "R", at(14, 3), "", "reset", "192.0.2.214", "use", "192.0.2.214")
	putCand(m, d, "user:85", "R", at(14, 3), "", "reset", "192.0.2.215", "use", "192.0.2.215")
	switched("192.0.2.214", "198.51.100.7", 14)
	putStep(m, "update", "192.0.2.215", at(14, 3), 1)
	// ほかの印の無い本人: 報告しない
	putCand(m, d, "user:86", "R", at(15, 3), "", "reset", "192.0.2.216", "use", "192.0.2.216")
	switched("192.0.2.216", "198.51.100.7", 15)

	ck := flowCheck(t, st, d)
	ck.Config.Flow.LinkNear = "2m"
	obs, notes, err := ck.EvaluateWithNotes(t.Context(), st, flowWindow, strengthAllowlist(t))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Observation{}
	for _, o := range obs {
		got[o.Key] = o
	}
	check := func(c tc) {
		t.Helper()
		o, ok := got[c.user+"|"+d]
		if c.sev == "" {
			if ok {
				t.Errorf("%s: want no finding, got %v %s", c.name, o.Severity, marksOf(o))
			}
			return
		}
		if !ok || o.Severity != c.sev || marksOf(o) != c.marks || o.Data["owner_shape"] != c.owner {
			t.Errorf("%s: %v %s %v, want %v %s %s\n%s", c.name, o.Severity, marksOf(o), o.Data["owner_shape"], c.sev, c.marks, c.owner, o.Summary)
			return
		}
		f, _ := o.Data["flow"].(map[string]any)
		if (f["link_elsewhere"] == true) != c.rescued || f["link_elsewhere_rejected"] != c.rejected {
			t.Errorf("%s: flow %#v", c.name, f)
		}
		if c.rescued && f["link_elsewhere_lag_seconds"] != 60.0 {
			t.Errorf("%s: lag %#v", c.name, f["link_elsewhere_lag_seconds"])
		}
		if !c.rescued && f["link_elsewhere_lag_seconds"] != nil {
			t.Errorf("%s: 救わないのに lag %#v", c.name, f)
		}
		if strings.Contains(o.Summary, "198.51.100") {
			t.Errorf("%s: リンクの送り元を書かない: %s", c.name, o.Summary)
		}
	}
	for _, c := range cases {
		check(c)
	}
	for _, u := range []string{"user:84", "user:85"} {
		check(tc{name: "2 人で 1 つのリンク " + u, user: u, sev: High, marks: "no_link=strong", owner: "no", rejected: "crowded"})
	}
	if _, ok := got["user:86|"+d]; ok {
		t.Errorf("ほかの印の無い本人: 報告しない")
	}
	// 救った数 (報告しないものを含む) を注記に出す
	if !containsNote(notes, "別のまとまりのリンク (link_elsewhere) 7 人") {
		t.Errorf("notes: %v", notes)
	}

	// link_near を書かない: 今のまま (no_link。data に link_elsewhere の項目を書かない。注記にも出さない)
	ck.Config.Flow.LinkNear = ""
	obs, notes, err = ck.EvaluateWithNotes(t.Context(), st, flowWindow, strengthAllowlist(t))
	if err != nil {
		t.Fatal(err)
	}
	got = map[string]Observation{}
	for _, o := range obs {
		got[o.Key] = o
	}
	for _, u := range []string{"user:71", "user:74", "user:86"} {
		o := got[u+"|"+d]
		if o.Severity != High || !strings.Contains(marksOf(o), "no_link=strong") || o.Data["owner_shape"] != "no" {
			t.Errorf("link_near なし %s: %v %s %v", u, o.Severity, marksOf(o), o.Data["owner_shape"])
		}
		f, _ := o.Data["flow"].(map[string]any)
		for k := range f {
			if strings.HasPrefix(k, "link_elsewhere") {
				t.Errorf("link_near なし %s: %s を書いた", u, k)
			}
		}
	}
	if containsNote(notes, "別のまとまりのリンク") {
		t.Errorf("link_near なし: notes %v", notes)
	}
}

// 材料が欠けたら救わない (ADR 0125): 日の上限で捨てた行のある日 (dropped)、再設定の時を読んでいない (unread)。値は架空。
func TestResetFlowLinkElsewhereIncomplete(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	at := func(d, h, mi int) time.Time { return time.Date(2026, 10, d, h, mi, 0, 0, time.UTC) }
	switched := func(ip string, d, h, mi int) {
		putStep(m, "request", ip, at(d, h, mi-3), 1)
		putStep(m, "link", "198.51.100.7", at(d, h, mi-2), 1)
		putStep(m, "update", ip, at(d, h, mi-1), 1)
	}
	m.put("2026-10-20", "app", cwlogs.MetricResetFlowHours, "", 24)
	m.put("2026-10-21", "app", cwlogs.MetricResetFlowHours, "", 24)
	m.put("2026-10-21", "app", cwlogs.MetricResetFlowDropped, "", 3)
	m.put("2026-10-22", "app", cwlogs.MetricResetFlowHours, "", 10) // 10:00 までしか読んでいない
	putCand(m, "2026-10-21", "user:91", "R", at(21, 3, 3), "", "reset", "192.0.2.221", "use", "192.0.2.221")
	switched("192.0.2.221", 21, 3, 3)
	putCand(m, "2026-10-22", "user:92", "R", at(22, 10, 3), "", "reset", "192.0.2.222", "use", "192.0.2.222")
	switched("192.0.2.222", 22, 10, 3)
	putCand(m, "2026-10-22", "user:93", "R", at(22, 3, 3), "", "reset", "192.0.2.223", "use", "192.0.2.223")
	switched("192.0.2.223", 22, 3, 3)

	ck := flowCheck(t, st, "2026-10-21")
	ck.Config.Flow.LinkNear = "2m"
	obs, _, err := ck.EvaluateWithNotes(t.Context(), st, flowWindow, strengthAllowlist(t))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Observation{}
	for _, o := range obs {
		got[o.Key] = o
	}
	for _, c := range []struct{ key, reason string }{{"user:91|2026-10-21", "dropped"}, {"user:92|2026-10-22", "unread"}} {
		o := got[c.key]
		f, _ := o.Data["flow"].(map[string]any)
		if o.Severity != High || marksOf(o) != "no_link=strong" || f["link_elsewhere_rejected"] != c.reason {
			t.Errorf("%s: %v %s %#v", c.key, o.Severity, marksOf(o), f)
		}
	}
	// 読んだ時の中で、窓の後ろまで読んでいれば救う (報告しない)
	if o, ok := got["user:93|2026-10-22"]; ok {
		t.Errorf("user:93: %v %s %#v", o.Severity, marksOf(o), o.Data["flow"])
	}
}

// link_near を書かなければ、reset_flow_dropped を読まない (読むものも今のまま。ADR 0014)。
func TestResetFlowLinkNearReads(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	m.put("2026-10-21", "app", cwlogs.MetricResetFlowHours, "", 24)
	ck := flowCheck(t, st, "2026-10-21")
	for _, near := range []string{"", "2m"} {
		ck.Config.Flow.LinkNear = near
		q := &metricSpy{Query: st}
		if _, _, err := ck.EvaluateWithNotes(t.Context(), q, flowWindow, strengthAllowlist(t)); err != nil {
			t.Fatal(err)
		}
		if read := q.read[cwlogs.MetricResetFlowDropped]; read != (near != "") {
			t.Errorf("link_near %q: reset_flow_dropped を読んだ = %v", near, read)
		}
	}
}

// metricSpy は読んだ日の値の名前を残す。
type metricSpy struct {
	store.Query
	read map[string]bool
}

func (s *metricSpy) Metrics(ctx context.Context, f store.MetricFilter) ([]record.Metric, error) {
	if s.read == nil {
		s.read = map[string]bool{}
	}
	s.read[f.Metric] = true
	return s.Query.Metrics(ctx, f)
}

// linkElsewhereCandidate の規則 (ADR 0125・0041)。段はストアの値 (ログ由来) から作る。
// 規則: link_near が 0 なら何もしない。使えるリンクは、再設定と別のまとまり・起点の直前 link_near の中・その前に U か L の申し込み・その後 window に L の更新が無い。
// 救ったら理由は空で、間隔は 0 以上 link_near 以下。リンクのまとまりに更新を足しても、混む更新を足しても、救わない形が救う形に変わらない。
// 段の並び順で結果が変わらない。救ったかで update_repeat は変わらない。
// 読み途中 (ADR 0125 の追記): 再設定の時を読んでいなければ救わない。partial は後ろの窓を読めている所まで縮めたときだけ。読めていない所の段は結果を変えない。
func FuzzLinkElsewhere(f *testing.F) {
	f.Add([]byte{33, 10, 0, 32, 200, 1, 31, 10, 2, 30, 10, 2}, uint8(2), uint8(24))
	f.Add([]byte{33, 10, 0, 32, 200, 1, 31, 201, 2, 30, 10, 2}, uint8(1), uint8(4))
	f.Add([]byte{35, 255, 0, 32, 17, 1, 30, 3, 2}, uint8(0), uint8(24))
	f.Add([]byte{33, 0, 0, 32, 1, 1, 31, 4, 2}, uint8(2), uint8(24))          // 救う形: 申し込み U、リンク L、更新 U
	f.Add([]byte{33, 0, 0, 32, 1, 1, 31, 4, 2, 38, 5, 2}, uint8(2), uint8(4)) // 読み途中: 後ろの窓の読めていない所に L の更新
	ranges := strengthTable(f)
	f.Fuzz(func(t *testing.T, raw []byte, nearRaw, hoursRaw uint8) {
		near := time.Duration(nearRaw%11) * time.Minute
		window, linkWindow := 15*time.Minute, 30*time.Minute
		at := time.Date(2026, 10, 21, 3, 50, 0, 0, time.UTC)
		hours := float64(hoursRaw % 25)
		mk := func() *flowInput {
			return &flowInput{known: map[string]bool{"2026-10-20": true, "2026-10-21": true}, hours: map[string]float64{"2026-10-20": 24, "2026-10-21": hours}, dropped: map[string]bool{}}
		}
		in := mk()
		ip := netip.MustParseAddr("192.0.2.200")
		// 送り元: b%4 が 0 は再設定のまとまり (192.0.2.x)、ほかは別のまとまり (198.51.100.0/24・2001:db8:b::/64・中継の出口)
		addr := func(b byte) netip.Addr {
			switch b % 4 {
			case 0:
				return netip.AddrFrom4([4]byte{192, 0, 2, b})
			case 1:
				return netip.AddrFrom4([4]byte{198, 51, 100, b})
			case 2:
				return netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, b, 15: 1})
			}
			return netip.AddrFrom4([4]byte{10, 9, 0, b})
		}
		for i := 0; i+2 < len(raw); i += 3 {
			// 再設定の分の 30 分前から 9 分後まで (後ろの窓の段も作る)
			in.hits = append(in.hits, flowHit{t: at.Add(time.Duration(int(raw[i]%40)-30) * time.Minute), ip: addr(raw[i+1]), step: config.FlowSteps[int(raw[i+2])%3], n: 1})
		}
		eval := func(in *flowInput) (flowResult, linkCandidate, linkOutcome) {
			r := in.evalFlow(ip, at, window, linkWindow, ranges)
			c := in.linkElsewhereCandidate(r, at, window, linkWindow, near, ranges)
			return r, c, resolveLinkElsewhere(map[string]linkCandidate{"u": c})["u"]
		}
		r, c, o := eval(in)
		if near == 0 && c.applies {
			t.Fatalf("link_near 0 で候補")
		}
		until := time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC).Add(time.Duration(hours) * time.Hour)
		if !until.After(at) && (o.rescued || c.applies && c.rejected != linkRejectUnread) {
			t.Fatalf("再設定の時を読んでいないのに救った: %+v %+v", c, o)
		}
		end := c.anchor.Add(window)
		if c.partial != (c.applies && len(c.usable) > 0 && !end.Before(until)) && c.rejected == "" {
			t.Fatalf("partial %v: anchor %v until %v", c.partial, c.anchor, until)
		}
		if c.partial {
			end = until.Add(-time.Minute)
		}
		if c.applies && r.link > 0 {
			t.Fatalf("同じまとまりのリンクがあるのに候補")
		}
		for _, k := range c.usable {
			lg := flowGroup(k.ip, ranges)
			if lg == r.group || k.t.Before(c.anchor.Add(-near)) || k.t.After(c.anchor) {
				t.Fatalf("使えないリンク: %+v anchor %v", k, c.anchor)
			}
			req := false
			for _, h := range in.hits {
				g := flowGroup(h.ip, ranges)
				if h.step == "request" && !h.t.After(k.t) && (g == r.group || g == lg) {
					req = true
				}
				if h.step == "update" && g == lg && !h.t.Before(k.t) && !h.t.After(minTime(k.t.Add(window), end)) {
					t.Fatalf("横取りされたリンクを使った: %+v", k)
				}
			}
			if !req {
				t.Fatalf("申し込みの無いリンクを使った: %+v", k)
			}
		}
		if o.rescued && (o.rejected != "" || o.lag < 0 || o.lag > near.Seconds() || len(c.usable) == 0) {
			t.Fatalf("救った形: %+v %+v", o, c)
		}
		if c.applies && !o.rescued && o.rejected == "" {
			t.Fatalf("救わない理由が無い: %+v", c)
		}
		// 並び順で変わらない
		rev := mk()
		for i := len(in.hits) - 1; i >= 0; i-- {
			rev.hits = append(rev.hits, in.hits[i])
		}
		if _, _, o2 := eval(rev); o2 != o {
			t.Fatalf("並び順で変わった: %+v %+v", o, o2)
		}
		// 単調: リンクのまとまりの更新、リンクの無い別のまとまりの更新を足しても、救わない形は救う形にならない
		more := mk()
		more.hits = append(more.hits, in.hits...)
		for _, k := range c.usable {
			more.hits = append(more.hits, flowHit{t: k.t, ip: k.ip, step: "update", n: 1})
		}
		more.hits = append(more.hits, flowHit{t: c.anchor, ip: netip.MustParseAddr("2001:db8:fa::1"), step: "update", n: 1})
		if _, _, o3 := eval(more); o3.rescued && !o.rescued {
			t.Fatalf("足して救う形になった")
		}
		if len(c.usable) > 0 {
			if _, _, o3 := eval(more); o3.rescued {
				t.Fatalf("リンクのまとまりの更新を足しても救った")
			}
		}
		// 読めていない所 (until 以後) の段は結果を変えない
		if hours < 24 {
			late := mk()
			late.hits = append(late.hits, in.hits...)
			for _, k := range c.usable {
				late.hits = append(late.hits, flowHit{t: until, ip: k.ip, step: "update", n: 1})
			}
			late.hits = append(late.hits, flowHit{t: until, ip: netip.MustParseAddr("2001:db8:fb::1"), step: "update", n: 1})
			if _, _, o4 := eval(late); o4 != o {
				t.Fatalf("読めていない所の段で変わった: %+v %+v", o, o4)
			}
		}
		// 救ったかで update_repeat は変わらない
		r.linkElsewhere = false
		before := flowMarks(r, 5)[markUpdateRepeat]
		r.linkElsewhere = o.rescued
		if flowMarks(r, 5)[markUpdateRepeat] != before {
			t.Fatalf("update_repeat が変わった")
		}
	})
}

// 毎時の実行は、時の終わりの再設定を、後ろの窓 (横取りと混み具合を見る分) が読み途中のまま評価する (ADR 0125 の追記)。
// 再設定の時まで読めていれば、後ろの窓は読めている所までで見て救い、data に link_elsewhere_partial を残す。
// 読めている所の横取りは claimed のまま。再設定の時を読んでいない、または後ろの窓が日をまたいで次の日を読んでいなければ unread。
// 後の実行が読み直すと、読めていなかった所の横取りで claimed (high) になる。値は架空。
func TestResetFlowLinkElsewherePartial(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	at := func(d, h, mi int) time.Time { return time.Date(2026, 10, d, h, mi, 0, 0, time.UTC) }
	m.put("2026-10-20", "app", cwlogs.MetricResetFlowHours, "", 24)
	m.put("2026-10-21", "app", cwlogs.MetricResetFlowHours, "", 24)
	m.put("2026-10-22", "app", cwlogs.MetricResetFlowHours, "", 12) // 0〜11 時を読み終えた毎時の実行
	// switched は、申し込み・リンク (別のまとまり)・最初の更新を、再設定の分の 3・2・1 分前に置く
	switched := func(ip, linkIP string, r time.Time) {
		putStep(m, "request", ip, r.Add(-3*time.Minute), 1)
		putStep(m, "link", linkIP, r.Add(-2*time.Minute), 1)
		putStep(m, "update", ip, r.Add(-time.Minute), 1)
	}
	cand := func(user, ip string, r time.Time) {
		putCand(m, r.Format("2006-01-02"), user, "R", r, "", "reset", ip, "use", ip)
		putAfter(m, r.Format("2006-01-02"), user, map[string]float64{"writes": 1, "outbound": 1, "email_change": 0})
	}
	// 時の終わりの再設定 (11:56)。後ろの窓の終わり (12:10) は読んでいない: 救い、partial
	cand("user:101", "192.0.2.201", at(22, 11, 56))
	switched("192.0.2.201", "198.51.100.7", at(22, 11, 56))
	// 読めている所 (11:58) に、リンクのまとまりからの更新: claimed のまま
	cand("user:102", "192.0.2.202", at(22, 10, 56))
	switched("192.0.2.202", "198.51.100.17", at(22, 10, 56))
	putStep(m, "update", "198.51.100.18", at(22, 10, 58), 1)
	// 後ろの窓を全部読めている (9:10): 救い、partial にしない
	cand("user:103", "192.0.2.203", at(22, 9, 10))
	switched("192.0.2.203", "198.51.100.27", at(22, 9, 10))
	// 日の境 (10-21 の 23:56)。後ろの窓は 10-22 の 0:10 までで、10-22 の 0 時は読んである: 救う
	cand("user:104", "192.0.2.204", at(21, 23, 56))
	switched("192.0.2.204", "198.51.100.37", at(21, 23, 56))

	ck := flowCheck(t, st, "2026-10-21")
	ck.Config.Flow.LinkNear = "2m"
	eval := func() map[string]Observation {
		t.Helper()
		obs, _, err := ck.EvaluateWithNotes(t.Context(), st, flowWindow, strengthAllowlist(t))
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]Observation{}
		for _, o := range obs {
			got[o.Key] = o
		}
		return got
	}
	got := eval()
	_, notes0, _ := ck.EvaluateWithNotes(t.Context(), st, flowWindow, strengthAllowlist(t))
	type want struct {
		key     string
		sev     Severity
		marks   string
		partial any
		reject  any
	}
	check := func(got map[string]Observation, ws []want) {
		t.Helper()
		for _, w := range ws {
			o := got[w.key]
			f, _ := o.Data["flow"].(map[string]any)
			if o.Severity != w.sev || marksOf(o) != w.marks || f["link_elsewhere_partial"] != w.partial || f["link_elsewhere_rejected"] != w.reject {
				t.Errorf("%s: %v %s %#v", w.key, o.Severity, marksOf(o), f)
			}
		}
	}
	check(got, []want{
		{"user:101|2026-10-22", Medium, "sensitive_after=weak", true, nil},
		{"user:102|2026-10-22", High, "no_link=strong,sensitive_after=strong", nil, "claimed"},
		{"user:103|2026-10-22", Medium, "sensitive_after=weak", nil, nil},
		{"user:104|2026-10-21", Medium, "sensitive_after=weak", nil, nil},
	})

	if !containsNote(notes0, "別のまとまりのリンク (link_elsewhere) 3 人") || !containsNote(notes0, "そのうち後ろの窓が読み途中 (link_elsewhere_partial) 1 人") {
		t.Errorf("notes: %v", notes0)
	}
	// 後の実行: 12 時を読み、読めていなかった所 (12:05) にリンクのまとまりからの更新があった。同じ Key が claimed の high になる
	m.put("2026-10-22", "app", cwlogs.MetricResetFlowHours, "", 13)
	putStep(m, "update", "198.51.100.8", at(22, 12, 5), 1)
	check(eval(), []want{{"user:101|2026-10-22", High, "no_link=strong,sensitive_after=strong", nil, "claimed"}})
}

// 再設定の時そのものを読んでいない、または後ろの窓が日をまたいで次の日を読んでいなければ、unread で救わない。値は架空。
func TestResetFlowLinkElsewhereUnread(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	at := func(d, h, mi int) time.Time { return time.Date(2026, 10, d, h, mi, 0, 0, time.UTC) }
	m.put("2026-10-20", "app", cwlogs.MetricResetFlowHours, "", 24)
	m.put("2026-10-21", "app", cwlogs.MetricResetFlowHours, "", 24)
	m.put("2026-10-22", "app", cwlogs.MetricResetFlowHours, "", 11) // 11 時を読んでいない
	for _, c := range []struct {
		user, ip string
		r        time.Time
	}{
		{"user:111", "192.0.2.211", at(22, 11, 56)}, // 再設定の時 (11 時) を読んでいない
		{"user:112", "192.0.2.212", at(21, 23, 56)}, // 後ろの窓は 10-22 の 0:10 まで。10-22 は 11 時まで読んであるので救う
	} {
		putCand(m, c.r.Format("2006-01-02"), c.user, "R", c.r, "", "reset", c.ip, "use", c.ip)
		putStep(m, "request", c.ip, c.r.Add(-3*time.Minute), 1)
		putStep(m, "link", "198.51.100.7", c.r.Add(-2*time.Minute), 1)
		putStep(m, "update", c.ip, c.r.Add(-time.Minute), 1)
	}
	ck := flowCheck(t, st, "2026-10-21")
	ck.Config.Flow.LinkNear = "2m"
	got := evaluate2(t, ck, st)
	if o := got["user:111|2026-10-22"]; o.Severity != High || o.Data["flow"].(map[string]any)["link_elsewhere_rejected"] != "unread" {
		t.Errorf("user:111: %v %s %#v", o.Severity, marksOf(o), o.Data["flow"])
	}
	if o, ok := got["user:112|2026-10-21"]; ok {
		t.Errorf("user:112: %v %s %#v", o.Severity, marksOf(o), o.Data["flow"])
	}
	// 次の日を読んでいない (10-22 の日の値が無い)、または 0 時だけ (15 分の部品なら読み途中でありうる): 日の境の再設定は unread
	for _, next := range []float64{0, 1} {
		st2 := newStore(t)
		m2 := metricSeed{st2, t}
		m2.put("2026-10-20", "app", cwlogs.MetricResetFlowHours, "", 24)
		m2.put("2026-10-21", "app", cwlogs.MetricResetFlowHours, "", 24)
		if next > 0 {
			m2.put("2026-10-22", "app", cwlogs.MetricResetFlowHours, "", next)
		}
		r := at(21, 23, 56)
		putCand(m2, "2026-10-21", "user:113", "R", r, "", "reset", "192.0.2.213", "use", "192.0.2.213")
		putStep(m2, "request", "192.0.2.213", r.Add(-3*time.Minute), 1)
		putStep(m2, "link", "198.51.100.7", r.Add(-2*time.Minute), 1)
		putStep(m2, "update", "192.0.2.213", r.Add(-time.Minute), 1)
		ck2 := flowCheck(t, st2, "2026-10-21")
		ck2.Config.Flow.LinkNear = "2m"
		if o := evaluate2(t, ck2, st2)["user:113|2026-10-21"]; o.Severity != High || o.Data["flow"].(map[string]any)["link_elsewhere_rejected"] != "unread" {
			t.Errorf("user:113 (次の日 %v 時): %v %s %#v", next, o.Severity, marksOf(o), o.Data["flow"])
		}
	}
}

func evaluate2(t *testing.T, ck UserInactiveAccess, st *store.Dir) map[string]Observation {
	t.Helper()
	obs, _, err := ck.EvaluateWithNotes(t.Context(), st, flowWindow, strengthAllowlist(t))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Observation{}
	for _, o := range obs {
		got[o.Key] = o
	}
	return got
}
