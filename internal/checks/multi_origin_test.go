package checks

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/iporgs"
	"github.com/CircleAround/arata/internal/ipranges"
	"github.com/CircleAround/arata/internal/store"
)

// 送り元の組織と国で high を絞る判定 (ADR 0129)。値はすべて架空 (範囲は私用の範囲を借りる)。
//
//	10.<n>.0.0/16  (n = 0..15)  会社 n (AS 64500+n)。国は n<12 なら JP、12 = US、13 = FR、14 = DE、15 は国が分からない
//	10.16.0.0/16   AS 64600 (会社 0 と同じ会社名)、JP
//	10.17.0.0/16   会社が分からない、JP
//	192.168.0.0/16 クラウド (aws)、会社 0・JP
//	172.16.0.0/12  中継の出口。会社 0・US
//	10.11.9.0/24   Tor の出口。会社 11・JP
//	10.64.0.0/10  Tor の出口で中継の出口でもある

func originTable(t testing.TB, month string) *iporgs.Table {
	t.Helper()
	sha := strings.Repeat("a", 64)
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n# %s\n", iporgs.Header, iporgs.Attribution)
	for _, d := range []string{iporgs.DatasetASN, iporgs.DatasetCountry} {
		fmt.Fprintf(&b, "#source\t%s\t%s\t%s-%s.csv.gz\t%s\n", d, month, d, month, sha)
	}
	b.WriteString("#names\n")
	for n := 0; n < 16; n++ {
		fmt.Fprintf(&b, "%d\tExample Org %02d\n", 64500+n, n)
	}
	b.WriteString("64600\tExample Org 00\n#ipv4\n")
	cc := map[int]string{12: "US", 13: "FR", 14: "DE", 15: ""}
	for n := 0; n < 16; n++ {
		c, ok := cc[n]
		if !ok {
			c = "JP"
		}
		fmt.Fprintf(&b, "10.%d.0.0\t%d\t%s\n", n, 64500+n, c)
	}
	b.WriteString("10.16.0.0\t64600\tJP\n10.17.0.0\t\tJP\n10.18.0.0\t\t\n10.64.0.0\t64500\tUS\n10.128.0.0\t\t\n172.16.0.0\t64500\tUS\n172.31.0.0\t\t\n192.168.0.0\t64500\tJP\n192.168.255.0\t\t\n#ipv6\n2001:db8::\t64500\tJP\n2001:db9::\t\t\n")
	tb, err := iporgs.Parse(strings.NewReader(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	return tb
}

func originRanges(t testing.TB, torDate string, skip ...string) *ipranges.Table {
	t.Helper()
	sha := strings.Repeat("a", 64)
	src, rows := "", ""
	for _, p := range [][4]string{
		{"aws", "syncToken=1", "ip-ranges.json", "aws\tap-northeast-1\t192.168.0.0/16\n"},
		{"azure", "changeNumber=1", "ServiceTags_Public_20261001.json", "azure\t\t198.51.100.0/24\n"},
		{"gcp", "syncToken=1", "cloud.json", "gcp\t\t203.0.113.0/25\n"},
		{"icloud_relay", "fetched=2026-10-01", "egress-ip-ranges.csv", "icloud_relay\tJP\t10.64.0.0/10\nicloud_relay\tUS\t172.16.0.0/12\n"},
		{"oci", "last_updated_timestamp=2026-10-01T00:00:00", "public_ip_ranges.json", "oci\t\t203.0.113.128/25\n"},
		{"tor_exit", "fetched=" + torDate, "torbulkexitlist", "tor_exit\t\t10.11.9.0/24\ntor_exit\t\t10.64.0.0/10\n"},
	} {
		if slices.Contains(skip, p[0]) {
			continue
		}
		date := "2026-10-01"
		if p[0] == "tor_exit" {
			date = torDate
		}
		src += "#source\t" + p[0] + "\t" + p[1] + "\t" + date + "\t" + p[2] + "\t" + sha + "\n"
		rows += p[3]
	}
	tb, err := ipranges.Parse(strings.NewReader(ipranges.Header + "\n" + src + rows))
	if err != nil {
		t.Fatal(err)
	}
	return tb
}

func originCheck(t testing.TB) UserMultiSource {
	t.Helper()
	cfg := multiConfig("app", "app2")
	cfg.HighCountries, cfg.HighOrgs, cfg.OriginMaxAge = 3, 8, "62d"
	return UserMultiSource{Config: cfg, Ranges: originRanges(t, "2026-10-01"), Orgs: originTable(t, "2026-10")}
}

// originWin は窓 1 つ (multi_select_test.go)。
type originWin = multiWin

// orgIPs は会社の番号ごとの IP (10.<n>.0.1)。
func orgIPs(ns ...int) []string {
	var out []string
	for _, n := range ns {
		out = append(out, fmt.Sprintf("10.%d.0.1", n))
	}
	return out
}

// bestWin は日の値に残る窓 (広い送り元の最も多い窓)。
func bestWin(wins []originWin) originWin {
	best := wins[0]
	for _, w := range wins {
		if wideOf(w.ips) > wideOf(best.ips) {
			best = w
		}
	}
	return best
}

func windowRow(user string, cut bool, wins []originWin) store.MultiWindowUser {
	u := store.MultiWindowUser{User: user, Cut: cut}
	bits := map[string]uint64{}
	for i, w := range wins {
		u.Starts = append(u.Starts, w.at)
		for _, ip := range w.ips {
			bits[ip] |= 1 << i
		}
	}
	for _, ip := range sortedMapKeys(bits) {
		u.IPs = append(u.IPs, store.MultiWindowIP{IP: ip, Windows: bits[ip]})
	}
	return u
}

// originMemory は user:1 の 1 日の材料。収集と同じく、広い送り元が 3 つ以上の窓だけを残し、日の値の窓は収集と同じ関数で選ぶ。
func originMemory(u UserMultiSource, wins []originWin, cut, state bool, created time.Time) memQuery {
	wins = slices.DeleteFunc(slices.Clone(wins), func(w originWin) bool { return wideOf(w.ips) < config.MultiSourceStoreMin })
	if len(wins) == 0 {
		return memQuery{}
	}
	q := memQuery{metrics: multiMetrics(u, nil, "app", wins, state, created), windows: []store.MultiWindowUser{windowRow("user:1", cut, wins)}}
	q.windows[0].Date, q.windows[0].Source = originDay, "app"
	return q
}

// putOrigin は日の値 (広い送り元の最も多い窓) と、窓の表の行を入れる。
func putOrigin(t testing.TB, st *store.Dir, date, source, user string, cut bool, wins ...originWin) {
	t.Helper()
	m := metricSeed{st, t}
	best := bestWin(wins)
	putMulti(m, date, source, user, multiSeed{wide: float64(wideOf(best.ips)), hour: best.at, ips: best.ips})
	rows, err := st.MultiWindows(t.Context(), date, date)
	if err != nil {
		t.Fatal(err)
	}
	u := windowRow(user, cut, wins)
	keep := []store.MultiWindowUser{u}
	for _, r := range rows {
		if r.Source == source && r.User != user {
			keep = append(keep, r)
		}
	}
	if err := st.ReplaceMultiWindows(t.Context(), source, date, keep, ""); err != nil {
		t.Fatal(err)
	}
}

const originDay = "2026-10-21"

func originAt(h int) time.Time { return time.Date(2026, 10, 21, h, 0, 0, 0, time.UTC) }

func originOf(t testing.TB, o Observation) map[string]any {
	t.Helper()
	m, ok := o.Data["origin"].(map[string]any)
	if !ok {
		t.Fatalf("origin が無い: %+v", o.Data)
	}
	return m
}

func TestOriginSeverity(t *testing.T) {
	five := orgIPs(0, 1, 2, 3, 4)
	for _, c := range []struct {
		name  string
		ips   []string
		want  Severity // 空なら報告しない
		by    string
		check func(*UserMultiSource)
	}{
		{name: "国内の 5 社", ips: five, want: Medium},
		{name: "組織 4 (会社名が同じなら 1 つ)", ips: []string{"10.0.0.1", "10.16.0.1", "10.1.0.1", "10.2.0.1", "10.3.0.1"}, want: Medium},
		{name: "組織 7", ips: orgIPs(0, 1, 2, 3, 4, 5, 6), want: Medium},
		{name: "組織 8", ips: orgIPs(0, 1, 2, 3, 4, 5, 6, 7), want: High, by: "orgs"},
		{name: "国 2", ips: orgIPs(0, 1, 2, 3, 12), want: Medium},
		{name: "国 3", ips: orgIPs(0, 1, 2, 12, 13), want: High, by: "countries"},
		{name: "クラウド 1", ips: append(orgIPs(0, 1, 2, 3), "192.168.0.1"), want: High, by: "cloud"},
		{name: "Tor 1", ips: append(orgIPs(0, 1, 2, 3), "10.11.9.1"), want: High, by: "tor"},
		{name: "中継は 1 組織で国に数えない", ips: append(orgIPs(0, 1, 13), "172.16.0.1", "172.17.0.1", "172.18.0.1"), want: Medium},
		{name: "中継でも Tor なら Tor", ips: append(orgIPs(0, 1, 2, 3), "10.64.0.1"), want: High, by: "tor"},
		{name: "送り元 4 で 3 か国は報告しない", ips: orgIPs(0, 12, 13, 14)},
		{name: "閾値を上げる", ips: orgIPs(0, 1, 2, 12, 13), want: Medium, check: func(u *UserMultiSource) { u.Config.HighCountries = 4 }},
	} {
		st := newStore(t)
		putOrigin(t, st, originDay, "app", "user:1", false, originWin{originAt(2), c.ips})
		u := originCheck(t)
		if c.check != nil {
			c.check(&u)
		}
		obs := evaluate(t, u, st, nil)
		o, ok := obs["user:1|"+originDay]
		if !ok || c.want == "" {
			if ok || c.want != "" {
				t.Errorf("%s: %+v, want %q", c.name, obs, c.want)
			}
			continue
		}
		g := originOf(t, o)
		if o.Severity != c.want || strings.Join(g["decided_by"].([]string), ",") != c.by || len(g["fallback"].([]string)) != 0 {
			t.Errorf("%s: %s %+v", c.name, o.Severity, g)
		}
		if !strings.Contains(o.Summary, "(DB-IP.com)") || strings.Contains(o.Summary, "Example Org") {
			t.Errorf("%s: 見出し %s", c.name, o.Summary)
		}
	}
}

// 組織が high_orgs 以上なら、広い送り元が high_wide 未満でも high (同じ /16 に多くの会社がいる形)。
func TestOriginManyOrgsFewWide(t *testing.T) {
	st := newStore(t)
	putOrigin(t, st, originDay, "app", "user:1", false, originWin{originAt(2), orgIPs(0, 1, 2, 3, 4, 5, 6, 7)})
	u := originCheck(t)
	u.Config.HighWide = 9
	o := evaluate(t, u, st, nil)["user:1|"+originDay]
	if o.Severity != High || strings.Join(originOf(t, o)["decided_by"].([]string), ",") != "orgs" {
		t.Fatalf("%+v", o)
	}
	// 表が使えなければ組織を数えないので、今までどおり報告しない
	u.Orgs = nil
	if obs := evaluate(t, u, st, nil); len(obs) != 0 {
		t.Fatalf("%+v", obs)
	}
}

// 材料が欠けたら今までの判定 (high) に倒し、理由を data・見出し・coverage.notes に出す (ADR 0129 の 2 節)。
func TestOriginFallback(t *testing.T) {
	five := orgIPs(0, 1, 2, 3, 4)
	for _, c := range []struct {
		code string
		ips  []string
		cut  bool
		set  func(*UserMultiSource)
		seed func(*store.Dir)
	}{
		{code: "orgs_missing", set: func(u *UserMultiSource) { u.Orgs = nil }},
		{code: "orgs_unreadable", set: func(u *UserMultiSource) { u.Orgs, u.OrgsUnreadable = nil, true }},
		{code: "orgs_stale", set: func(u *UserMultiSource) { u.Orgs = originTable(t, "2026-08") }},
		{code: "ip_unresolved", ips: orgIPs(0, 1, 2, 3, 15)},
		{code: "ip_unresolved", ips: orgIPs(0, 1, 2, 3, 17)},
		{code: "ranges_missing", set: func(u *UserMultiSource) { u.Ranges = nil }},
		{code: "ranges_incomplete", set: func(u *UserMultiSource) { u.Ranges = originRanges(t, "2026-10-01", "oci") }},
		{code: "ranges_incomplete", set: func(u *UserMultiSource) { u.Ranges = originRanges(t, "2026-10-01", "tor_exit") }},
		{code: "ranges_stale", set: func(u *UserMultiSource) { u.Ranges = originRanges(t, "2026-08-01") }},
		{code: "ips_cut", cut: true},
		{code: "windows_missing", seed: func(st *store.Dir) {
			if err := st.ClearMultiWindows(t.Context()); err != nil {
				t.Fatal(err)
			}
		}},
		{code: "rows_truncated", seed: func(st *store.Dir) {
			metricSeed{st, t}.put(originDay, "app", cwlogs.MetricActivityTruncated, "", 1)
		}},
	} {
		st := newStore(t)
		if c.ips == nil {
			c.ips = five
		}
		putOrigin(t, st, originDay, "app", "user:1", c.cut, originWin{originAt(2), c.ips})
		if c.seed != nil {
			c.seed(st)
		}
		u := originCheck(t)
		if c.set != nil {
			c.set(&u)
		}
		list, notes, err := u.EvaluateWithNotes(t.Context(), st, appWindow, nil)
		if err != nil || len(list) != 1 {
			t.Fatalf("%s: %+v (%v)", c.code, list, err)
		}
		g := originOf(t, list[0])
		if list[0].Severity != High || strings.Join(g["fallback"].([]string), ",") != c.code || strings.Join(g["decided_by"].([]string), ",") != "fallback" {
			t.Errorf("%s: %s %+v", c.code, list[0].Severity, g)
		}
		label := originFallbackLabels[c.code]
		if label == "" || !strings.Contains(list[0].Summary, label) {
			t.Errorf("%s: 見出しに理由が無い: %s", c.code, list[0].Summary)
		}
		if !slices.ContainsFunc(notes, func(n string) bool { return strings.Contains(n, label) && strings.Contains(n, "1 人") }) {
			t.Errorf("%s: coverage.notes に理由が無い: %q", c.code, notes)
		}
	}
}

// 期限は 62 日目まで使え、45 日を過ぎたら先に知らせる。
func TestOriginExpiry(t *testing.T) {
	month := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		days  int
		stale bool
		warn  bool
	}{{45, false, false}, {46, false, true}, {62, false, true}, {63, true, false}} {
		d := month.AddDate(0, 0, c.days)
		st := newStore(t)
		at := d.Add(-2 * time.Hour)
		date := at.Format("2006-01-02")
		putOrigin(t, st, date, "app", "user:1", false, originWin{at, orgIPs(0, 1, 2, 3, 4)})
		u := originCheck(t)
		u.Ranges = originRanges(t, date)
		w := appWindow
		w.From, w.To = d.Add(-24*time.Hour), d
		list, notes, err := u.EvaluateWithNotes(t.Context(), st, w, nil)
		if err != nil || len(list) != 1 {
			t.Fatalf("%d: %+v (%v)", c.days, list, err)
		}
		if got := list[0].Severity == High; got != c.stale {
			t.Errorf("%d 日: %s %+v", c.days, list[0].Severity, originOf(t, list[0]))
		}
		if got := slices.ContainsFunc(notes, func(n string) bool { return strings.Contains(n, fmt.Sprintf("あと %d 日", 62-c.days)) }); got != c.warn {
			t.Errorf("%d 日: 先の知らせ %v %q", c.days, got, notes)
		}
	}
}

// 隠れた時間: 最も多い窓が国内だけでも、ほかの窓が high なら high。もう 1 つのソースの窓も見る。証拠には high を決めた窓が入る。
func TestOriginHiddenWindow(t *testing.T) {
	st := newStore(t)
	seven := orgIPs(0, 1, 2, 3, 4, 5, 6)
	abroad := orgIPs(0, 1, 12, 13, 14)
	putOrigin(t, st, originDay, "app", "user:1", false, originWin{originAt(2), seven}, originWin{originAt(5), abroad})
	putOrigin(t, st, originDay, "app", "user:2", false, originWin{originAt(2), seven})
	putOrigin(t, st, originDay, "app2", "user:2", false, originWin{originAt(7), abroad})
	obs := evaluate(t, originCheck(t), st, nil)
	for user, at := range map[string]int{"user:1": 5, "user:2": 7} {
		o := obs[user+"|"+originDay]
		g := originOf(t, o)
		if o.Severity != High || g["hour"] != rfc3339(float64(originAt(at).Unix())) || g["countries"] != 4 || o.Data["wide_sources"] != 7 || g["wide_sources"] != 5 {
			t.Errorf("%s: %s %+v", user, o.Severity, o.Data)
		}
		if !strings.Contains(o.Summary, originAt(at).Format("15:04Z")) {
			t.Errorf("%s: 見出しに決めた窓が無い: %s", user, o.Summary)
		}
		e := EvidenceOf(o)
		if !slices.Contains(e.Sets["hours"], g["hour"].(string)) || !slices.Contains(e.Sets["sources"], "10.13.0.0/16") {
			t.Errorf("%s: 証拠 %+v", user, e.Sets)
		}
	}
}

// allowlist の source_ips の送り元は、組織・国・クラウドにも数えない。
func TestOriginAllowlist(t *testing.T) {
	al, err := allowlist.Parse([]byte("source_ips:\n  - cidr: 192.168.0.0/16\n    note: 架空の拠点\n"))
	if err != nil {
		t.Fatal(err)
	}
	st := newStore(t)
	putOrigin(t, st, originDay, "app", "user:1", false, originWin{originAt(2), append(orgIPs(0, 1, 2, 3, 4), "192.168.0.1")})
	if o := evaluate(t, originCheck(t), st, al)["user:1|"+originDay]; o.Severity != Medium {
		t.Fatalf("%+v", o)
	}
}

// critical の規則は、設定の有無で変わらない (見出しも)。設定を書かなければ data に origin を足さない。
func TestOriginKeepsCriticalAndDefault(t *testing.T) {
	st := newStore(t)
	putOrigin(t, st, originDay, "app", "user:1", false, originWin{originAt(2), orgIPs(0, 1, 2, 3)})
	putOrigin(t, st, originDay, "app", "user:2", false, originWin{originAt(2), orgIPs(0, 1, 2, 3, 4)})
	metricSeed{st, t}.put(originDay, "app", cwlogs.MetricMultiMarks, "user:1|state", 1)
	on := originCheck(t)
	off := on
	off.Config.HighCountries, off.Config.HighOrgs = 0, 0
	a, b := evaluate(t, on, st, nil), evaluate(t, off, st, nil)
	if x, y := a["user:1|"+originDay], b["user:1|"+originDay]; x.Severity != Critical || y.Severity != Critical || x.Summary != y.Summary || x.Fingerprint != y.Fingerprint {
		t.Fatalf("%+v\n%+v", x, y)
	}
	if o := b["user:2|"+originDay]; o.Severity != High || o.Data["origin"] != nil {
		t.Fatalf("%+v", o)
	}
	if _, notes, _ := off.EvaluateWithNotes(t.Context(), st, appWindow, nil); slices.ContainsFunc(notes, func(n string) bool { return strings.Contains(n, "ip_orgs") }) {
		t.Fatalf("%q", notes)
	}
}

// 判定 (ADR 0041)。1 バイトを IP 1 つ (下の 5 ビット) と窓 (上の 3 ビットのうち 2 つ) に割り当てる。守る規則:
//   - 今までの判定が critical なら critical のまま。high なら high か medium で、medium は材料が全部そろったときだけ
//     印 N があれば、critical は出どころの重なりでも増え、high より下がらない (ADR 0099 の追記)
//   - 材料を 1 つ欠くと、軽くならない (広い送り元が high_wide 以上なら high)
//   - IP を 1 つ足しても、軽くならない
//   - high_hosting を足しても軽くならず、その一覧を欠けば medium にしない (ADR 0130)
func FuzzOriginVerdict(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4}, byte(0), byte(5), false, byte(0))
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 64, 65, 76, 77, 78}, byte(3), byte(12), true, byte(30))
	f.Add([]byte{0, 1, 2, 3, 5}, byte(0x40), byte(6), false, byte(0)) // ホスティングを含む
	f.Add([]byte{0, 1, 2, 5, 6}, byte(0x40+1), byte(3), false, byte(0))
	// signup の上の 2 ビットは印 N (0x80) とアカウントの変更 (0x40)
	f.Add([]byte{0, 1, 2, 3, 4}, byte(0), byte(12), false, byte(0x80))
	f.Add([]byte{0, 1, 12, 13}, byte(1), byte(5), false, byte(0x80))
	f.Add([]byte{0, 1, 2, 3}, byte(2), byte(5), false, byte(0xc0))
	list := hostingList(f)
	rank := map[Severity]int{"": 0, Medium: 1, High: 2, Critical: 3}
	base := originCheck(f)
	pool := orgIPs(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17)
	pool = append(pool, "192.168.0.1", "172.16.0.1", "172.17.0.1", "10.11.9.1", "10.64.0.1", "2001:db8::1", "10.0.0.2", "10.1.0.2", "203.0.113.1", "198.51.100.1", "10.3.1.1", "10.4.1.1", "10.5.1.1", "10.6.1.1")
	f.Fuzz(func(t *testing.T, b []byte, drop, add byte, state bool, signup byte) {
		if len(b) == 0 || len(b) > 24 {
			return
		}
		markN, change := signup&0x80 != 0, signup&0x40 != 0
		signup &= 0x3f
		var created time.Time // 登録の時刻 (ゼロなら登録の行が無い)
		if signup != 0 {
			created = originAt(0).Add(-24*time.Hour + time.Duration(signup%36)*time.Hour)
		}
		runIn := func(u UserMultiSource, in []byte, cut bool, only int) Severity {
			wins := []originWin{{at: originAt(2)}, {at: originAt(5)}}
			for _, x := range in {
				ip := pool[int(x&31)]
				i := int(x >> 6 & 1)
				if only >= 0 && i != only {
					continue
				}
				if !slices.Contains(wins[i].ips, ip) {
					wins[i].ips = append(wins[i].ips, ip)
				}
			}
			wins = slices.DeleteFunc(wins, func(w originWin) bool { return len(w.ips) == 0 })
			q := originMemory(u, wins, cut, state, created)
			if len(q.metrics) > 0 {
				q.metrics = append(q.metrics, multiMarkMetrics(markN, change)...)
			}
			obs, err := u.Evaluate(t.Context(), q, appWindow, nil)
			if err != nil || len(obs) > 1 {
				t.Fatalf("%+v (%v)", obs, err)
			}
			if len(obs) == 0 {
				return ""
			}
			return obs[0].Severity
		}
		run := func(u UserMultiSource, in []byte, cut bool) Severity { return runIn(u, in, cut, -1) }
		base := base
		base.Config.RelayRanges = drop&0x80 != 0
		base.Config.HighHosting, base.Hosting = drop&0x40 != 0, list
		off := base
		off.Config.HighCountries, off.Config.HighOrgs, off.Config.HighHosting = 0, 0, false
		old, got := run(off, b, false), run(base, b, false)
		if old == Critical && got != Critical || old == High && rank[got] < rank[Medium] || got == Critical && old != Critical && !markN || markN && old != "" && rank[got] < rank[High] {
			t.Fatalf("今までの判定 %q が %q になった", old, got)
		}
		less, cut := base, false
		switch drop % 5 {
		case 0:
			less.Orgs = nil
		case 1:
			less.Ranges = nil
		case 2:
			cut = true
		case 3:
			less.Ranges = originRanges(t, "2026-10-01", "gcp")
		case 4:
			less.Orgs = originTable(t, "2026-07")
		}
		if s := run(less, b, cut); rank[s] < rank[old] || got == Medium && s != High {
			t.Fatalf("材料 %d を欠くと %q (そろえば %q、今までは %q)", drop%5, s, got, old)
		}
		if base.Config.HighHosting {
			// ホスティングの判定は、足しても軽くしない。一覧が読めなければ medium にしない
			u := base
			u.Config.HighHosting = false
			if s := run(u, b, false); rank[got] < rank[s] {
				t.Fatalf("high_hosting を足すと %q が %q になった", s, got)
			}
			u = base
			u.Hosting = nil
			if s := run(u, b, false); rank[s] < rank[old] || got == Medium && s != High {
				t.Fatalf("ホスティングの一覧を欠くと %q (そろえば %q、今までは %q)", s, got, old)
			}
		}
		more := append(slices.Clone(b), add)
		if s := run(base, more, false); rank[s] < rank[got] {
			t.Fatalf("IP を足すと %q が %q になった", got, s)
		}
		// どれか 1 つの窓だけを見たときより軽くならない (設定の有無の両方)
		for only := range 2 {
			if one := runIn(base, b, false, only); rank[got] < rank[one] {
				t.Fatalf("窓 %d だけなら %q、全部なら %q", only, one, got)
			}
			if one := runIn(off, b, false, only); rank[old] < rank[one] {
				t.Fatalf("設定なしで、窓 %d だけなら %q、全部なら %q", only, one, old)
			}
		}
	})
}
