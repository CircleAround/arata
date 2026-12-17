package checks

import (
	"slices"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/hosting"
	"github.com/CircleAround/arata/internal/iporgs"
)

// ホスティングの事業者の IP で high に残す判定 (high_hosting。ADR 0130)。会社の番号と IP は multi_origin_test.go の表 (架空)。
// 一覧は、会社 3 (AS 64503) がホスティング、会社 4 (AS 64504) が中継。

func hostingList(t testing.TB) *hosting.List {
	t.Helper()
	const end = "\tExample\tnote\thttps://example.com/as\thttps://example.com/\t2026-12-17\n"
	l, err := hosting.Parse("ASN,Entity\n64503,Example Org 03\n64504,Example Org 04\n", "", "", "64504"+end)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func hostingCheck(t testing.TB) UserMultiSource {
	u := originCheck(t)
	u.Config.HighHosting, u.Hosting = true, hostingList(t)
	return u
}

func TestHostingSeverity(t *testing.T) {
	for _, c := range []struct {
		name string
		ips  []string
		want Severity
		by   string
		asns []uint32
	}{
		{name: "ホスティング 1 つ", ips: orgIPs(0, 1, 2, 3, 5), want: High, by: "hosting", asns: []uint32{64503}},
		{name: "ホスティング無し", ips: orgIPs(0, 1, 2, 5, 6), want: Medium, asns: []uint32{}},
		{name: "中継だけ", ips: orgIPs(0, 1, 2, 4, 5), want: Medium, asns: []uint32{}},
		{name: "ホスティングと中継", ips: orgIPs(0, 1, 2, 3, 4), want: High, by: "hosting", asns: []uint32{64503}},
		{name: "広い送り元 4 は報告しない", ips: orgIPs(0, 1, 2, 3)},
		{name: "ほかの条件と重なる", ips: append(orgIPs(0, 1, 2, 3), "192.168.0.1"), want: High, by: "cloud,hosting", asns: []uint32{64503}},
	} {
		st := newStore(t)
		putOrigin(t, st, originDay, "app", "user:1", false, originWin{originAt(2), c.ips})
		o, ok := evaluate(t, hostingCheck(t), st, nil)["user:1|"+originDay]
		if ok != (c.want != "") {
			t.Errorf("%s: %+v", c.name, o)
		}
		if !ok {
			continue
		}
		g := originOf(t, o)
		if o.Severity != c.want || strings.Join(g["decided_by"].([]string), ",") != c.by || g["hosting"] != (len(c.asns) > 0) || !slices.Equal(g["hosting_asns"].([]uint32), c.asns) {
			t.Errorf("%s: %s %+v", c.name, o.Severity, g)
		}
		if strings.Contains(o.Summary, "ホスティングの IP を含む") != (len(c.asns) > 0) {
			t.Errorf("%s: 見出し %s", c.name, o.Summary)
		}
	}
}

// 会社名が同じでも、一覧に無い番号は当たらない (AS 64600 は会社 0 = AS 64500 と同じ会社名)。
func TestHostingMatchesNumberOnly(t *testing.T) {
	u := hostingCheck(t)
	l, err := hosting.Parse("ASN,Entity\n64500,Example Org 00\n", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	u.Hosting = l
	for ip, want := range map[string]Severity{"10.0.0.1": High, "10.16.0.1": Medium} {
		st := newStore(t)
		putOrigin(t, st, originDay, "app", "user:1", false, originWin{originAt(2), append(orgIPs(1, 2, 5, 6), ip)})
		if o := evaluate(t, u, st, nil)["user:1|"+originDay]; o.Severity != want {
			t.Errorf("%s: %s", ip, o.Severity)
		}
	}
}

// 埋め込んだ一覧で、国内の VPS の番号は high、中継の番号と Google・Microsoft の番号は medium。
// Google・Microsoft の番号でも、ip_ranges の GCP・Azure の範囲の IP は、今までどおりクラウドとして high。
func TestHostingEmbeddedList(t *testing.T) {
	l, err := hosting.Load()
	if err != nil {
		t.Fatal(err)
	}
	sha := strings.Repeat("a", 64)
	body := iporgs.Header + "\n# " + iporgs.Attribution + "\n"
	for _, d := range []string{iporgs.DatasetASN, iporgs.DatasetCountry} {
		body += "#source\t" + d + "\t2026-10\t" + d + "-2026-10.csv.gz\t" + sha + "\n"
	}
	body += "#names\n8075\tExample Cloud M\n9371\tExample VPS\n13335\tExample Relay\n15169\tExample Cloud G\n64500\tExample Telecom\n#ipv4\n10.0.0.0\t64500\tJP\n10.8.0.0\t9371\tJP\n10.9.0.0\t13335\tJP\n10.10.0.0\t15169\tJP\n10.11.0.0\t8075\tJP\n10.12.0.0\t\t\n198.51.100.0\t8075\tJP\n198.51.100.128\t\t\n203.0.113.0\t15169\tJP\n203.0.113.128\t\t\n#ipv6\n2001:db8::\t64500\tJP\n"
	tb, err := iporgs.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	u := hostingCheck(t)
	u.Hosting, u.Orgs = l, tb
	for ip, by := range map[string]string{"10.8.0.1": "hosting", "10.9.0.1": "", "10.10.0.1": "", "10.11.0.1": "", "198.51.100.1": "cloud", "203.0.113.1": "cloud"} {
		st := newStore(t)
		putOrigin(t, st, originDay, "app", "user:1", false, originWin{originAt(2), append(orgIPs(0, 1, 2, 3), ip)})
		want := Medium
		if by != "" {
			want = High
		}
		o := evaluate(t, u, st, nil)["user:1|"+originDay]
		if o.Severity != want || strings.Join(originOf(t, o)["decided_by"].([]string), ",") != by {
			t.Errorf("%s: %s %+v", ip, o.Severity, o.Data["origin"])
		}
	}
}

// 一覧が読めなければ high のまま、理由を data・見出し・coverage.notes に出す。使わない設定なら影響しない。
func TestHostingUnreadable(t *testing.T) {
	st := newStore(t)
	putOrigin(t, st, originDay, "app", "user:1", false, originWin{originAt(2), orgIPs(0, 1, 2, 5, 6)})
	u := hostingCheck(t)
	u.Hosting = nil
	list, notes, err := u.EvaluateWithNotes(t.Context(), st, appWindow, nil)
	if err != nil || len(list) != 1 {
		t.Fatalf("%+v (%v)", list, err)
	}
	g, label := originOf(t, list[0]), originFallbackLabels["hosting_unreadable"]
	if list[0].Severity != High || !slices.Equal(g["fallback"].([]string), []string{"hosting_unreadable"}) || !slices.Equal(g["decided_by"].([]string), []string{"fallback"}) {
		t.Errorf("%s %+v", list[0].Severity, g)
	}
	if _, ok := g["hosting"]; ok {
		t.Errorf("引けていないのに hosting がある: %+v", g)
	}
	if label == "" || !strings.Contains(list[0].Summary, label) || !slices.ContainsFunc(notes, func(n string) bool { return strings.Contains(n, label) && strings.Contains(n, "hosting_unreadable") }) {
		t.Errorf("理由が無い: %s %q", list[0].Summary, notes)
	}
	u.Config.HighHosting = false
	if o := evaluate(t, u, st, nil)["user:1|"+originDay]; o.Severity != Medium {
		t.Errorf("%+v", o)
	}
}

// 設定を書かなければ、判定も data も前の版と同じ。印があれば、設定の有無によらず critical。
func TestHostingOffAndCritical(t *testing.T) {
	st := newStore(t)
	putOrigin(t, st, originDay, "app", "user:1", false, originWin{originAt(2), orgIPs(0, 1, 2, 3, 5)})
	putOrigin(t, st, originDay, "app", "user:2", false, originWin{originAt(2), orgIPs(0, 1, 2, 3)})
	metricSeed{st, t}.put(originDay, "app", "multi_source_marks", "user:2|state", 1)
	on := hostingCheck(t)
	off := on
	off.Config.HighHosting = false
	a, b, before := evaluate(t, on, st, nil), evaluate(t, off, st, nil), evaluate(t, originCheck(t), st, nil)
	if o, p := b["user:1|"+originDay], before["user:1|"+originDay]; o.Severity != Medium || o.Summary != p.Summary || o.Fingerprint != p.Fingerprint {
		t.Errorf("%+v\n%+v", o, p)
	}
	g := originOf(t, b["user:1|"+originDay])
	for _, k := range []string{"hosting", "hosting_asns"} {
		if _, ok := g[k]; ok {
			t.Errorf("設定が無いのに %s がある", k)
		}
	}
	if x, y := a["user:2|"+originDay], b["user:2|"+originDay]; x.Severity != Critical || y.Severity != Critical || x.Summary != y.Summary || x.Fingerprint != y.Fingerprint {
		t.Errorf("%+v\n%+v", x, y)
	}
}

// 自分たちの固定の出口を allowlist の source_ips に書けば、広い送り元にもホスティングにも数えない。
func TestHostingAllowlist(t *testing.T) {
	al, err := allowlist.Parse([]byte("source_ips:\n  - cidr: 10.3.0.1/32\n    note: 架空の VPN の出口\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		ips  []string
		want Severity // 空なら報告しない
	}{
		{orgIPs(0, 1, 2, 3, 5, 6), Medium},
		{orgIPs(0, 1, 2, 3, 5), ""},
	} {
		st := newStore(t)
		putOrigin(t, st, originDay, "app", "user:1", false, originWin{originAt(2), c.ips})
		if o := evaluate(t, hostingCheck(t), st, nil)["user:1|"+originDay]; o.Severity != High {
			t.Errorf("allowlist なしで %s", o.Severity)
		}
		o, ok := evaluate(t, hostingCheck(t), st, al)["user:1|"+originDay]
		if o.Severity != c.want || ok != (c.want != "") {
			t.Errorf("%v: %+v", c.ips, o)
		}
		if ok && originOf(t, o)["hosting"] != false {
			t.Errorf("%+v", o.Data["origin"])
		}
	}
}
