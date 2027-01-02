package cwlogs

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/store"
)

// 登録の集まり (signup_cluster。ADR 0175) の材料。値はすべて架空。

func newAccClusterChecks(within time.Duration, window string) config.Checks {
	c := newAccChecks(within, 5)
	c.NewAccountActivity.SignupCluster = &config.NewAccountCluster{Window: window, MinSignups: 3}
	c.NewAccountActivity.Rows[0].ClusterMin = 2
	return c
}

func newAccFrom(ip string, row map[string]string) map[string]string {
	row["ip"] = ip
	return row
}

// newAccClusterHits は、日の値を「利用者 登録の日 届いた時刻 (集まりの人数)」で並べる。
func newAccClusterHits(m map[string]float64) string {
	var out []string
	for _, d := range []int{21, 22} {
		day, ms := day21(0, 0, 0).AddDate(0, 0, d-21), map[string]float64{}
		for k, v := range m {
			if rest, ok := strings.CutPrefix(k, day.Format("2006-01-02")+"|"+MetricNewAccountHit+"|"); ok {
				ms[rest] = v
			}
		}
		for u := 40; u < 60; u++ {
			if h, ok := NewAccountHits(day, ms)[NewAccountKey{"payout", "ab12", fmt.Sprintf("user:%d", u)}]; ok {
				at, cluster := h.Effective()
				out = append(out, fmt.Sprintf("%d:%d %s %v(%d)", u, d, time.UnixMilli(at).UTC().Format("02T15:04"), cluster, h.GroupN))
			}
		}
	}
	return strings.Join(out, ", ")
}

// 日をまたぐ集まり: 前の日の 2 人と次の日の 1 人が、どちらの日の値でも同じ集まりになる。片方の日だけを作り直しても、答えは変わらない。
func TestNewAccountClusterAcrossMidnight(t *testing.T) {
	mid := day21(0, 0, 0).AddDate(0, 0, 1)
	m := func(i int) time.Time { return mid.Add(time.Duration(i) * time.Minute) }
	night := newAccPart(mid.Add(-time.Hour), newAccSignupRow("41", m(-10)), newAccSignupRow("42", m(-9)), newAccOpRow("41", m(-8), m(-7), 2))
	next := newAccPart(mid, newAccSignupRow("43", m(10)), newAccOpRow("43", m(15), m(20), 2))
	c := contentionCollector(t, newAccClusterChecks(15*time.Minute, "60m")) // window が within より長い
	c.Parts = &memParts{}
	if got := newAccClusterHits(newAccEmit(t, c, day21(0, 0, 0), mid, night)); got != "" {
		t.Errorf("3 人目の前に出た: %s", got)
	}
	both := newAccClusterHits(newAccEmit(t, c, day21(0, 0, 0), mid.Add(time.Hour), night, next))
	if both != "41:21 22T00:10 true(3), 43:22 22T00:20 true(3)" {
		t.Fatalf("両方の日を読んだ値: %s", both)
	}
	for _, p := range []store.PartSpan{night, next} {
		if err := c.Parts.PutPart(t.Context(), "web", ActivityPartsQuery, p.Start, p.Length, p.Rows, 3); err != nil {
			t.Fatal(err)
		}
	}
	a := newAccClusterHits(newAccEmit(t, c, day21(0, 0, 0), mid, night))
	b := newAccClusterHits(newAccEmit(t, c, mid, mid.Add(time.Hour), next))
	if a+", "+b != both {
		t.Errorf("片方の日だけを作り直した値: %s / %s", a, b)
	}
}

// 先まで読む長さは window も含む: 2 時間後に来た 3 人目も、過ぎた日だけの作り直しで見える。
func TestNewAccountClusterReadsAheadForTheWindow(t *testing.T) {
	mid := day21(0, 0, 0).AddDate(0, 0, 1)
	c := contentionCollector(t, newAccClusterChecks(15*time.Minute, "3h"))
	c.Parts = &memParts{}
	late := newAccPart(mid.Add(2*time.Hour), newAccSignupRow("43", mid.Add(2*time.Hour+5*time.Minute)))
	if err := c.Parts.PutPart(t.Context(), "web", ActivityPartsQuery, late.Start, late.Length, late.Rows, 3); err != nil {
		t.Fatal(err)
	}
	night := newAccPart(mid.Add(-time.Hour), newAccSignupRow("41", mid.Add(-10*time.Minute)), newAccSignupRow("42", mid.Add(-9*time.Minute)), newAccOpRow("41", mid.Add(-8*time.Minute), mid.Add(-7*time.Minute), 2))
	if got := newAccClusterHits(newAccEmit(t, c, day21(0, 0, 0), mid, night)); got != "41:21 22T02:05 true(3)" {
		t.Errorf("%s", got)
	}
}

// 送り元の見方: IPv4 は 1 つの番地、IPv6 は /64。線を下げない行では、集まりでも何も変わらない。
func TestNewAccountClusterSources(t *testing.T) {
	m := func(i int) time.Time { return day21(5, i, 0) }
	var rows []map[string]string
	for i, ip := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3", "2001:db8:0:1::1", "2001:db8:0:1:ffff::2", "2001:db8:0:1::3", "2001:db8:0:2::1", "", "", ""} {
		u := fmt.Sprint(41 + i)
		rows = append(rows, newAccFrom(ip, newAccSignupRow(u, m(i))), newAccOpRow(u, m(20), m(21), 2))
	}
	checks := newAccClusterChecks(time.Hour, "60m")
	run := func() string {
		c := contentionCollector(t, checks)
		c.Parts = &memParts{}
		return newAccClusterHits(newAccEmit(t, c, day21(0, 0, 0), day21(6, 0, 0), newAccPart(day21(5, 0, 0), rows...)))
	}
	if got := run(); got != "44:21 21T05:21 true(3), 45:21 21T05:21 true(3), 46:21 21T05:21 true(3)" {
		t.Errorf("集まり: %s", got)
	}
	checks.NewAccountActivity.Rows[0].ClusterMin = 0
	if got := run(); got != "" {
		t.Errorf("線を下げない行で出た: %s", got)
	}
}

// 乱数の登録で、集まりの成り立つ時刻は「その時刻までの登録だけを見て、本人を含むどこかの窓に 3 人そろう、いちばん早い時刻」と同じ。
// その時刻までの登録だけで決まるので、後の登録が増えても、前に成り立った時刻は変わらない。
func TestGroupSignupsMatchesBruteForce(t *testing.T) {
	const w = int64(60)
	made := 0
	for seed := int64(1); seed <= 500; seed++ {
		r := rand.New(rand.NewSource(seed))
		need := 2 + r.Intn(3)
		all := map[newAccountDay]newAccountSignup{}
		for i := 0; i < r.Intn(20); i++ {
			at := 1000 + r.Int63n(300)
			all[newAccountDay{fmt.Sprintf("user:%d", r.Intn(12)), fmt.Sprint(r.Intn(2))}] = newAccountSignup{ip: []string{"203.0.113.1", "203.0.113.2"}[r.Intn(2)], at: SurgeSpan{at, at}}
		}
		got := groupSignups(all, w, need)
		for k, x := range all {
			want := int64(0)
			for now := x.at.From; now < x.at.From+w && want == 0; now++ {
				for s := x.at.From - w + 1; s <= x.at.From; s++ {
					who := map[string]bool{}
					for o, y := range all {
						if y.ip == x.ip && y.at.From >= s && y.at.From < s+w && y.at.From <= now {
							who[o.user] = true
						}
					}
					if len(who) >= need {
						want = now
						break
					}
				}
			}
			g := got[k]
			if g.at != want || (g.n >= need) != (want > 0) {
				t.Fatalf("seed %d %v: %+v, want %d (need %d)\n%v", seed, k, g, want, need, all)
			}
			if want > 0 {
				made++
			}
		}
	}
	if made < 200 {
		t.Errorf("集まりが %d 件しか試せていない", made)
	}
}

func TestNewAccountEffective(t *testing.T) {
	for _, x := range []struct {
		reached, low, group, at int64
		cluster                 bool
	}{
		{0, 0, 0, 0, false}, {9, 0, 0, 9, false}, {0, 5, 0, 0, false}, {0, 0, 5, 0, false},
		{0, 5, 7, 7, true}, {0, 7, 5, 7, true}, {9, 5, 7, 7, true}, {6, 5, 7, 6, false}, {7, 5, 7, 7, false},
	} {
		at, cluster := NewAccountHit{Reached: x.reached, Low: x.low, Group: x.group}.Effective()
		if at != x.at || cluster != x.cluster {
			t.Errorf("%+v: %d %v", x, at, cluster)
		}
	}
}

// 残す数の上限でも、集まりになって届いた人は、操作が早くても、成り立った時刻の順で並ぶ (先に届いていた人を押し出さない)。
func TestNewAccountClusterStoreOrder(t *testing.T) {
	m := func(min, sec int) time.Time { return day21(5, min, sec) }
	rows := []map[string]string{newAccSignupRow("41", m(0, 0)), newAccSignupRow("42", m(0, 1)), newAccOpRow("41", m(1, 0), m(1, 1), 2), newAccSignupRow("43", m(58, 0))}
	for i, u := range []string{"44", "45", "46"} { // 早く集まりになり、操作は遅い (届くのは 41 より先)
		rows = append(rows, newAccFrom("203.0.113.2", newAccSignupRow(u, m(0, 2+i))))
	}
	rows = append(rows, newAccOpRow("44", m(50, 0), m(50, 1), 2))
	for i := 0; i < newAccountStoreTop-1; i++ {
		u, at := fmt.Sprint(10000+i), m(2, 0).Add(time.Duration(i)*100*time.Millisecond)
		rows = append(rows, newAccFrom(fmt.Sprintf("10.9.%d.%d", i/250, i%250), newAccSignupRow(u, at)), newAccOpRow(u, at.Add(time.Second), at.Add(2*time.Second), 5))
	}
	c := contentionCollector(t, newAccClusterChecks(time.Hour, "60m"))
	c.Parts = &memParts{}
	got := newAccEmit(t, c, day21(0, 0, 0), day21(6, 0, 0), newAccPart(day21(5, 0, 0), rows...))
	if s := newAccClusterHits(got); s != "44:21 21T05:50 true(3)" || got["2026-10-21|"+MetricNewAccountCut+"|payout|ab12|2026-10-21"] != 1 {
		t.Errorf("押し出した: %s", s)
	}
}
