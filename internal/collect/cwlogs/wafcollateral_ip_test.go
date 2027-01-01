package cwlogs

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// session.signed_in を書いたときだけ、session の行に数えた送り元ごとの値を残す (ADR 0158)。流す文と、ほかの日の値は変わらない。
func TestWAFCollateralStoppedIPs(t *testing.T) {
	sess := collMsg("cookie", "a=1; _example_session=abc")
	solved := []string{"captchaResponse.solveTimestamp", "1792990000"}
	evs := []cwlogstest.Event{
		collEv(7, 1, "BLOCK", "rate-example", "GET", "/home", "198.51.100.1", sess, "JP", 4),
		collEv(7, 2, "BLOCK", "rate-example", "GET", "/list", "198.51.100.1", sess, "JP", 3),
		collEv(7, 3, "BLOCK", "rate-example", "GET", "/favicon.ico", "198.51.100.2", sess, "JP", 9), // 除くパス
		collEv(7, 4, "BLOCK", "rate-example", "GET", "/home", "198.51.100.3", sess, "US", 9),        // 国が当たらない
		collEv(7, 5, "CAPTCHA", "rate-example", "GET", "/home", "198.51.100.4", sess, "JP", 2),
		collEv(7, 6, "CAPTCHA", "rate-example", "GET", "/home", "198.51.100.5", sess, "JP", 2),
		collEv(7, 9, "ALLOW", "Default_Action", "GET", "/home", "198.51.100.5", "", "", 1, solved...), // 解いた
		collEv(8, 1, "CAPTCHA", "rate-example", "GET", "/home", "198.51.100.6", sess, "JP", 1),        // 次の時をまだ読み終えていない
		collEv(8, 2, "BLOCK", "rate-example", "GET", "/home", "198.51.100.6", sess, "JP", 1),
	}
	c := collateralChecks(true)
	c.WAFCollateral.Session.ExcludePaths = config.DefaultCollateralExcludePaths
	plain, f1 := runCollateralEvents(t, c, evs)
	c.WAFCollateral.Session.SignedIn = config.WAFCollateralSignedIn{Sources: []string{"app"}, LookbackDays: 1, Absent: "keep"}
	got, f2 := runCollateralEvents(t, c, evs)
	if !reflect.DeepEqual(f1.Queries(), f2.Queries()) {
		t.Error("signed_in で、流す文が変わった")
	}
	ips := map[string]float64{}
	for k, v := range got {
		if p := strings.SplitN(k, "|", 3); p[1] == MetricWAFCollateralStoppedIP || p[1] == MetricWAFCollateralUnsolvedIP {
			if !record.IsUserIPMetric(p[1]) {
				t.Errorf("%s は期限のある表に置く", p[1])
			}
			ips[p[1]+"|"+p[2]] = v
			delete(got, k)
		}
	}
	want := map[string]float64{
		MetricWAFCollateralStoppedIP + "|rate|07|198.51.100.1":  7,
		MetricWAFCollateralUnsolvedIP + "|rate|07|198.51.100.4": 1,
		MetricWAFCollateralStoppedIP + "|rate|08|198.51.100.6":  1,
	}
	if !reflect.DeepEqual(ips, want) {
		t.Errorf("%v\nwant %v", ips, want)
	}
	if !reflect.DeepEqual(got, plain) {
		t.Errorf("ほかの日の値が変わった:\n%s", strings.Join(diffMetrics(got, plain), "\n"))
	}
}

func TestChallengeSettled(t *testing.T) {
	day := map[string]float64{MetricWAFCollateralHoursRead + "\x0007": 0, MetricWAFCollateralHoursRead + "\x0023": 0}
	for h, want := range map[string]bool{"05": false, "06": true, "07": false, "22": true, "23": true, "x": false} {
		if got := challengeSettled(day, h); got != want {
			t.Errorf("%s: %v", h, got)
		}
	}
}

// 利用者を入れ終えた時の印は、1 時間の全部の部品がある時だけ。行の上限で切れた時は 1 (チェックは「分からない」とする)。
func TestEmitCollateralUsersRead(t *testing.T) {
	c := multiChecks(true)
	c.WAFCollateral.Session = config.WAFCollateralSession{Match: config.WAFCollateralCookieHeader, SignedIn: config.WAFCollateralSignedIn{Sources: []string{"web"}, LookbackDays: 1}}
	col, err := New(activitySource(), c, &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	parts := &memParts{}
	col.Parts, col.IPUsers = parts, &memIPUsers{}
	put := func(h, m int, length time.Duration, rows ...map[string]string) {
		if err := parts.PutPart(t.Context(), "web", ActivityPartsQuery, day21(h, m, 0), length, rows, 0); err != nil {
			t.Fatal(err)
		}
	}
	put(1, 0, time.Hour)
	put(2, 0, time.Hour, map[string]string{}, map[string]string{activityTrunc: "1"})
	for m := 0; m < 60; m += 15 {
		put(3, m, 15*time.Minute)
	}
	for m := 0; m < 45; m += 15 { // 04 時は 45 分まで
		put(4, m, 15*time.Minute)
	}
	got := map[string]float64{}
	if err := col.emitCollateralUsersRead(t.Context(), day21(0, 0, 0), func(day, name, key string, v float64) error {
		got[day+"|"+name+"|"+key] = v
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	p := "2026-10-21|" + MetricWAFCollateralUsersRead + "|"
	if want := map[string]float64{p + "01": 0, p + "02": 1, p + "03": 0}; !reflect.DeepEqual(got, want) {
		t.Errorf("%v\nwant %v", got, want)
	}
}
