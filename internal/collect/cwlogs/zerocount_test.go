package cwlogs

import (
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
)

// Insights は count(<項目>) が 0 の組・値のある行の無い sum を、"0" でなく列なしで返す (2026-12-10 に確かめた)。
// 列なしを足し算に使うと順位も値なしになり、行の上限で残す順が壊れる。値はすべて架空。

func TestSimZeroCount(t *testing.T) {
	ev := []cwlogstest.Event{
		{Time: day21(1, 0, 0), Fields: map[string]string{"g": "a", "z": "x", "n": "0"}},
		{Time: day21(1, 0, 1), Fields: map[string]string{"g": "b"}},
	}
	q := "stats count(*) as all, count(z) as c, sum(n) as s by g\n| stats sum(c) as c2, max(c) as m2, count(c) as k2, sum(s) as s2 by g"
	by := map[string]map[string]string{}
	for _, r := range (&cwlogstest.Sim{Events: ev}).Rows(q, day21(0, 0, 0), day21(2, 0, 0), nil) {
		by[r["g"]] = r
	}
	if a := by["a"]; a["c2"] != "1" || a["m2"] != "1" || a["k2"] != "1" || a["s2"] != "0" {
		t.Errorf("a: %v", a)
	}
	if b := by["b"]; len(b) != 1 {
		t.Errorf("b は列なし: %v", b)
	}
}

// 拒否の 1 件も無い利用者も、型の数で並ぶ。
func TestUserSummaryRankWithoutDenied(t *testing.T) {
	src := userSource(actorRegex, "")
	src.PathIDs = pathRules(t)
	c := checksCfg()
	c.UserDenied.Statuses = []int{403}
	col, err := New(src, c, &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	var ev []cwlogstest.Event
	n := 0
	add := func(id, uri string, status int) {
		n++
		ev = append(ev, userReq(day21(1, 0, n), rid(n), "GET", uri, "192.0.2.10", status, "actor kind=user id="+id)...)
	}
	add("41", "/a", c.UserDenied.Statuses[0])
	for _, p := range []string{"/a", "/b", "/c", "/d", "/e"} {
		add("42", p, 200)
	}
	rows := (&cwlogstest.Sim{Events: ev}).Rows(UserSummaryQuery(col.prof, c, true), day21(0, 0, 0), day21(2, 0, 0), nil)
	if len(rows) != 2 || rows[0]["user_id"] != "42" || rows[0]["u_rank"] != "5" || rows[1]["u_rank"] != "2" {
		t.Fatalf("%v", rows)
	}
}

// 登録と束の両方を数える B では、登録の無い行 (s_mark が列なし) も件数の順に並ぶ。
func TestBQueryRankWithoutSignup(t *testing.T) {
	c := deniedChecks(true)
	p, err := ProfileFor(nginxSource())
	if err != nil {
		t.Fatal(err)
	}
	q, err := BQuery(p, "web", c)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, l := range strings.Split(q.Query, "\n") {
		if strings.HasPrefix(l, "| fields coalesce("+signupMark) || strings.HasPrefix(l, "| sort ") {
			lines = append(lines, l)
		}
	}
	// 並べ替えの 2 行だけを、数の決まった組に当てる
	sim := "stats count(s_m) as " + signupMark + ", count(*) as " + signupHits + " by ip\n" + strings.Join(lines, "\n")
	var ev []cwlogstest.Event
	for ip, n := range map[string]int{"192.0.2.1": 1, "192.0.2.2": 3, "192.0.2.3": 2} {
		f := map[string]string{"ip": ip}
		if ip == "192.0.2.1" {
			f["s_m"] = "POST"
		}
		ev = append(ev, cwlogstest.Event{Time: day21(1, 0, 0), Fields: f, N: n})
	}
	var got []string
	for _, r := range (&cwlogstest.Sim{Events: ev}).Rows(sim, day21(0, 0, 0), day21(2, 0, 0), nil) {
		got = append(got, r["ip"]+"="+r[signupRank])
	}
	if want := "192.0.2.1=1000000001 192.0.2.2=3 192.0.2.3=2"; strings.Join(got, " ") != want {
		t.Fatalf("%v, want %s", got, want)
	}
}
