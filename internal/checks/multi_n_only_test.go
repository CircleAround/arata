package checks

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/store"
)

// 乗っ取りの印が N だけのときの重大度 (ADR 0099 の追記 2026-12-23)。値はすべて架空。

func corroborationOf(o Observation) string {
	l, _ := o.Data["corroboration"].([]string)
	return strings.Join(l, ",")
}

// N に印が重なれば今までどおり critical。N だけなら high で、組織と国の判定が medium でも high より下げない。
func TestMultiSourceNOverlap(t *testing.T) {
	domestic := orgIPs(0, 1, 2, 3, 4)
	for _, c := range []struct {
		name  string
		ips   []string
		marks []string
		want  Severity
		over  string
		label string // 見出しに出る言葉
		check func(*UserMultiSource)
	}{
		{name: "N だけ (国内の 5 社。組織と国の判定は medium)", ips: domestic, want: High},
		{name: "N だけ (広い送り元 4)", ips: orgIPs(0, 1, 2, 3), want: High},
		{name: "N だけ (組織と国を書かない)", ips: domestic, want: High, check: func(u *UserMultiSource) { u.Config.HighCountries, u.Config.HighOrgs = 0, 0 }},
		{name: "N だけ (材料が欠けた fallback は重なりでない)", ips: domestic, want: High, check: func(u *UserMultiSource) { u.Orgs = nil }},
		{name: "critical_wide に届かなければ報告しない", ips: orgIPs(0, 1, 2), marks: []string{"email_change"}},
		{name: "N+R", ips: domestic, marks: []string{"R"}, want: Critical, over: "R"},
		{name: "N+D", ips: domestic, marks: []string{"D"}, want: Critical, over: "D"},
		{name: "N+state", ips: domestic, marks: []string{"state"}, want: Critical, over: "state"},
		{name: "N+new_id", ips: domestic, marks: []string{"new_id"}, want: Critical, over: "new_id"},
		{name: "N+国外", ips: orgIPs(0, 1, 2, 12, 13), want: Critical, over: "countries", label: "多くの国"},
		{name: "N+多くの会社", ips: orgIPs(0, 1, 2, 3, 4, 5, 6, 7), want: Critical, over: "orgs", label: "多くの会社"},
		{name: "N+クラウド", ips: append(orgIPs(0, 1, 2, 3), "192.168.0.1"), want: Critical, over: "cloud", label: "クラウド"},
		{name: "N+Tor", ips: append(orgIPs(0, 1, 2, 3), "10.11.9.1"), want: Critical, over: "tor", label: "Tor"},
		{name: "N+Tor (広い送り元 4)", ips: append(orgIPs(0, 1, 2), "10.11.9.1"), want: Critical, over: "tor"},
		{name: "N+国外 (広い送り元 4)", ips: orgIPs(0, 12, 13, 14), want: Critical, over: "countries"},
		{name: "N+email_change", ips: domestic, marks: []string{"email_change"}, want: Critical, over: "email_change", label: "メールの変更"},
		{name: "N+password_change", ips: domestic, marks: []string{"password_change"}, want: Critical, over: "password_change", label: "パスワードの変更"},
		{name: "N+link_change", ips: domestic, marks: []string{"link_change"}, want: Critical, over: "link_change", label: "連携の付け外し"},
		{name: "N+account_update", ips: domestic, marks: []string{"account_update"}, want: Critical, over: "account_update", label: "名前などの変更も含む"},
		{name: "N+変更 (組織と国を書かない・広い送り元 4)", ips: orgIPs(0, 1, 2, 3), marks: []string{"email_change"}, want: Critical, over: "email_change",
			check: func(u *UserMultiSource) { u.Config.HighCountries, u.Config.HighOrgs = 0, 0 }},
		{name: "いくつも重なる", ips: append(orgIPs(0, 1, 2, 3), "192.168.0.1"), marks: []string{"D", "email_change"}, want: Critical, over: "D,cloud,email_change"},
	} {
		st := newStore(t)
		m := metricSeed{st, t}
		putOrigin(t, st, originDay, "app", "user:1", false, originWin{originAt(2), c.ips})
		for _, k := range append([]string{"N"}, c.marks...) {
			v := 1.0
			if k == "new_id" {
				v = float64(originAt(1).Unix())
			}
			m.put(originDay, "app", cwlogs.MetricMultiMarks, "user:1|"+k, v)
		}
		u := originCheck(t)
		if c.check != nil {
			c.check(&u)
		}
		o, ok := evaluate(t, u, st, nil)["user:1|"+originDay]
		if !ok || c.want == "" {
			if ok || c.want != "" {
				t.Errorf("%s: %+v, want %q", c.name, o, c.want)
			}
			continue
		}
		if o.Severity != c.want || corroborationOf(o) != c.over || !strings.Contains(o.Summary, c.label) {
			t.Errorf("%s: %s %q %s", c.name, o.Severity, corroborationOf(o), o.Summary)
		}
		if l, ok := o.Data["corroboration"].([]string); !ok || l == nil {
			t.Errorf("%s: corroboration は無ければ空の並び: %#v", c.name, o.Data["corroboration"])
		}
		if c.want == High && (o.Data["reasons"] != nil || !strings.Contains(o.Summary, "N だけ")) {
			t.Errorf("%s: %+v", c.name, o)
		}
	}
}

// ホスティング (high_hosting を書いたときだけ)。
func TestMultiSourceNHosting(t *testing.T) {
	st := newStore(t)
	putOrigin(t, st, originDay, "app", "user:1", false, originWin{originAt(2), orgIPs(0, 1, 2, 3, 5)})
	metricSeed{st, t}.put(originDay, "app", cwlogs.MetricMultiMarks, "user:1|N", 1)
	u := originCheck(t)
	if o := evaluate(t, u, st, nil)["user:1|"+originDay]; o.Severity != High {
		t.Fatalf("設定に無いものは見ない: %+v", o)
	}
	u.Config.HighHosting, u.Hosting = true, hostingList(t)
	if o := evaluate(t, u, st, nil)["user:1|"+originDay]; o.Severity != Critical || corroborationOf(o) != "hosting" {
		t.Fatalf("%+v", o)
	}
}

// N の無い利用者は、変更があっても今までどおり (変更だけでは critical にしない。corroboration も出さない)。
func TestMultiSourceChangeWithoutN(t *testing.T) {
	st := newStore(t)
	putOrigin(t, st, originDay, "app", "user:1", false, originWin{originAt(2), orgIPs(0, 1, 2, 3, 4)})
	metricSeed{st, t}.put(originDay, "app", cwlogs.MetricMultiMarks, "user:1|email_change", 1)
	if o := evaluate(t, originCheck(t), st, nil)["user:1|"+originDay]; o.Severity != Medium || o.Data["corroboration"] != nil {
		t.Fatalf("%+v", o)
	}
}

// 重なりは、見出しの窓と別の窓・別のソースにあっても見る。N だけの high は、N の無いソースの多い窓に負けて medium に下がらない。
func TestMultiSourceNOtherWindowAndSource(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	n := func(user string) { m.put(originDay, "app", cwlogs.MetricMultiMarks, user+"|N", 1) }
	putOrigin(t, st, originDay, "app", "user:1", false, originWin{originAt(2), orgIPs(0, 1, 2, 3, 4, 5)}, originWin{originAt(7), append(orgIPs(0, 1, 2), "10.11.9.1")})
	n("user:1")
	putOrigin(t, st, originDay, "app", "user:2", false, originWin{originAt(2), orgIPs(0, 1, 2, 3)})
	putOrigin(t, st, originDay, "app2", "user:2", false, originWin{originAt(3), orgIPs(0, 1, 2, 3, 4, 5)})
	n("user:2")
	putOrigin(t, st, originDay, "app", "user:3", false, originWin{originAt(2), orgIPs(0, 1, 2, 3)})
	putOrigin(t, st, originDay, "app2", "user:3", false, originWin{originAt(3), orgIPs(0, 1, 2)})
	n("user:3")
	m.put(originDay, "app2", cwlogs.MetricMultiMarks, "user:3|password_change", 1)
	obs := evaluate(t, originCheck(t), st, nil)
	if o := obs["user:1|"+originDay]; o.Severity != Critical || corroborationOf(o) != "tor" {
		t.Errorf("別の窓: %+v", o)
	}
	if o := obs["user:2|"+originDay]; o.Severity != High || o.Data["source"] != "app" {
		t.Errorf("N の無いソース: %+v", o)
	}
	if o := obs["user:3|"+originDay]; o.Severity != Critical || corroborationOf(o) != "password_change" {
		t.Errorf("別のソースの変更: %+v", o)
	}
}

// 同じ日の後の run で変更が見えたら、同じ Key のまま critical に上がり、どの片付けの状態からでももう一度知らされる。
func TestMultiSourceNLaterChangeReported(t *testing.T) {
	for _, status := range []string{store.FindingOpen, store.FindingSnoozed, store.FindingResolved} {
		st := newStore(t)
		putOrigin(t, st, originDay, "app", "user:1", false, originWin{originAt(2), orgIPs(0, 1, 2, 3, 4)})
		m := metricSeed{st, t}
		m.put(originDay, "app", cwlogs.MetricMultiMarks, "user:1|N", 1)
		run := func(at time.Time) []Result {
			t.Helper()
			var obs []Observation
			for _, o := range evaluate(t, originCheck(t), st, nil) {
				obs = append(obs, o)
			}
			res, err := Diff(t.Context(), st, DiffParams{Check: userMultiSourceName, Mode: ModeEvent, Window: collect.Window{From: at.Add(-time.Hour), To: at}, Now: at, NewID: func() string { return "f1" }}, obs)
			if err != nil || len(res) != 1 {
				t.Fatalf("%+v (%v)", res, err)
			}
			return res
		}
		first := run(originAt(3))[0]
		if first.Class != ClassNew || first.Finding.Severity != string(High) {
			t.Fatalf("%+v", first)
		}
		f := first.Finding
		f.ReportedAt, f.Status = originAt(3), status
		switch status {
		case store.FindingSnoozed:
			f.SuppressedSeverity, f.SnoozeUntil = f.Severity, originAt(3).AddDate(0, 0, 7)
		case store.FindingResolved:
			f.SettledEvidence, f.SettledAt = f.Evidence, originAt(3)
		}
		if err := st.UpsertFinding(t.Context(), f); err != nil {
			t.Fatal(err)
		}
		if r := run(originAt(4))[0]; slices.Contains([]Class{ClassNew, ClassChanged, ClassRecurred}, r.Class) {
			t.Fatalf("%s: 変わらなければ知らせない: %s", status, r.Class)
		}
		m.put(originDay, "app", cwlogs.MetricMultiMarks, "user:1|email_change", 1)
		r := run(originAt(9))[0]
		want := ClassChanged
		if status == store.FindingResolved {
			want = ClassNew
		}
		if r.Class != want || r.Finding.Severity != string(Critical) || r.Finding.Key != first.Finding.Key {
			t.Errorf("%s: %s %+v", status, r.Class, r.Finding)
		}
	}
}

// 次の日の run (ADR 0099 の追記 2026-12-23、重なりを見る範囲): 収集が前の日の値に次の日の変更を書き足したら、前の日の Key
// (`<kind>:<id>|<前の日>`) のまま high から critical に上がり、どの片付けの状態からでももう一度知らされる。次の日の Key は作らない。
// hourly はいつも前の日も評価する (ADR 0147)。変わらない前の日の finding は知らせない (still_open・suppressed・settled)。
func TestMultiSourceNNextDayChange(t *testing.T) {
	next := func(h int) time.Time { return originAt(24 + h) }
	for _, status := range []string{store.FindingOpen, store.FindingSnoozed, store.FindingResolved} {
		st := newStore(t)
		m := metricSeed{st, t}
		putOrigin(t, st, originDay, "app", "user:1", false, originWin{originAt(23), orgIPs(0, 1, 2, 3, 4)})
		m.put(originDay, "app", cwlogs.MetricMultiMarks, "user:1|N", 1)
		putOrigin(t, st, originDay, "app", "user:2", false, originWin{originAt(2), orgIPs(0, 1, 2, 3, 4)}) // N だけのまま
		m.put(originDay, "app", cwlogs.MetricMultiMarks, "user:2|N", 1)
		putOrigin(t, st, originDay, "app", "user:3", false, originWin{originAt(2), orgIPs(0, 1, 2, 3, 4)}) // 変更でない印で critical
		m.put(originDay, "app", cwlogs.MetricMultiMarks, "user:3|R", 1)
		ids := 0
		run := func(at time.Time) []Result {
			t.Helper()
			w := collect.Window{From: at.Add(-time.Hour), To: at}
			obs, err := originCheck(t).Evaluate(t.Context(), st, w, nil)
			if err != nil {
				t.Fatal(err)
			}
			res, err := Diff(t.Context(), st, DiffParams{Check: userMultiSourceName, Mode: ModeEvent, Window: w, Now: at, NewID: func() string { ids++; return fmt.Sprint("f", ids) }}, obs)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range res { // 知らせた (engine が付ける印)
				if slices.Contains([]Class{ClassNew, ClassChanged, ClassRecurred}, r.Class) {
					f := r.Finding
					f.ReportedAt = at
					if err := st.UpsertFinding(t.Context(), f); err != nil {
						t.Fatal(err)
					}
				}
			}
			return res
		}
		notified := func(res []Result) []Result {
			var out []Result
			for _, r := range res {
				if slices.Contains([]Class{ClassNew, ClassChanged, ClassRecurred}, r.Class) {
					out = append(out, r)
				}
			}
			return out
		}
		first := run(originAt(23).Add(30 * time.Minute))
		if len(first) != 3 {
			t.Fatalf("%+v", first)
		}
		for _, r := range first {
			f := r.Finding
			f.ReportedAt, f.Status = originAt(23), status
			switch status {
			case store.FindingSnoozed:
				f.SuppressedSeverity, f.SnoozeUntil = f.Severity, originAt(23).AddDate(0, 0, 7)
			case store.FindingResolved:
				f.SettledEvidence, f.SettledAt = f.Evidence, originAt(23)
			}
			if err := st.UpsertFinding(t.Context(), f); err != nil {
				t.Fatal(err)
			}
		}
		if r := notified(run(next(5))); len(r) != 0 {
			t.Fatalf("%s: 変わらない前の日の finding は知らせない: %+v", status, r)
		}
		m.put(originDay, "app", cwlogs.MetricMultiMarks, "user:1|email_change", 1) // 次の日の変更 (収集が前の日の値に足した)
		m.put(originDay, "app", cwlogs.MetricMultiMarks, "user:3|email_change", 1)
		r := notified(run(next(6)))
		want := ClassChanged
		if status == store.FindingResolved {
			want = ClassNew
		}
		if len(r) != 1 || r[0].Class != want || r[0].Finding.Severity != string(Critical) || r[0].Finding.Key != "user:1|"+originDay ||
			!strings.Contains(fmt.Sprint(r[0].Finding.Data["corroboration"]), "email_change") {
			t.Fatalf("%s: %+v", status, r)
		}
		if r := notified(run(next(7))); len(r) != 0 {
			t.Fatalf("%s: 二重に知らせない: %+v", status, r)
		}
	}
}
