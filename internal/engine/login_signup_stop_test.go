package engine

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/store"
)

var querySeconds = regexp.MustCompile(`"seconds":[0-9.e-]+,`)

// login_signup_stop の段 1 (ADR 0148): 部品ごとの成功の数を残すだけで、クエリも報告も変わらない。値はすべて架空。実 AWS には接続しない。
func TestLoginSignupStopKeepsCountsOnly(t *testing.T) {
	src := strings.Replace(activitySource, "      signup:\n", `      auth:
        regex: ' -- : \[[A-Za-z0-9_@-]{1,255}\] auth result=(?P<auth_result>success|failure) kind=(?P<auth_kind>[a-z_]{1,32}) id=(?P<auth_id>[A-Za-z0-9_-]{1,64})(?: via=(?P<auth_via>[a-z_]{1,32}))?$'
      signup:
`, 1)
	run := func(profiles, profile string) (queries []string, rep string, got map[string]float64) {
		h := newHarnessWith(t, src, profiles)
		h.logs.On("as lines_total", userRows(userRow("1000", "rl_kind_2", "1", "user_kind", "user", "rl_users", "1", "rl_user_lines", "1", "rl_kind_user", "1000")))
		h.logs.On("as a_n,", cwlogstest.Response{Rows: []map[string]string{
			cwlogstest.Rows("t", "2026-10-21 02:00:00.000", "a_t", ms(2, 10), "ip", "192.0.2.220", "a_n", "1", "a_mark", "1", "a_akind", "user", "a_aid", "70", "a_avia", "password"),
			cwlogstest.Rows("t", "2026-10-21 02:00:00.000", "a_t", ms(2, 40), "ip", "192.0.2.221", "a_n", "1", "a_mark", "1", "a_akind", "user", "a_aid", "71"),
			cwlogstest.Rows("t", "2026-10-21 04:00:00.000", "a_t", ms(4, 0), "ip", "203.0.113.7", "a_n", "1", "a_mark", "1", "a_skind", "user", "a_sid", "60", "signup_via", "form"),
			cwlogstest.Rows("t", "2026-10-21 05:00:00.000", "a_t", ms(5, 0), "ip", "198.51.100.7", "a_n", "2", "a_n_ok", "1", "a_mark", "2", "user_kind", "user", "user_id", "50", "user_state", "withdrawn"),
		}})
		e := h.open(t)
		r, err := e.Run(context.Background(), profile)
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(struct{ Findings, Coverage any }{r.Report.Findings, r.Report.Coverage})
		if err != nil {
			t.Fatal(err)
		}
		// クエリの所要時間 (実時間) だけは run ごとに揺れるので、そろえてから比べる
		b = querySeconds.ReplaceAll(b, []byte(`"seconds":0,`))
		got = map[string]float64{}
		for _, name := range []string{cwlogs.MetricLoginOKPart, cwlogs.MetricSignupOKPart} {
			list, err := e.Store().Metrics(context.Background(), store.MetricFilter{Metric: name, From: "2026-10-20", To: "2026-10-22"})
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range list {
				got[m.Date+"|"+name+"|"+m.Key] = m.Value
			}
		}
		return h.logs.Queries(), string(b), got
	}
	for _, profile := range []string{"sdaily", "hourly"} {
		qOff, repOff, off := run(activityProfiles, profile)
		qOn, repOn, on := run(activityProfiles+"  login_signup_stop:\n    login_sources: [web]\n    signup_sources: [web]\n    judge: false\n", profile)
		if len(off) != 0 {
			t.Fatalf("%s: 書いていないのに残した: %v", profile, off)
		}
		if !slices.Equal(qOff, qOn) || repOff != repOn {
			t.Errorf("%s: クエリか報告が変わった:\n%s\n→\n%s", profile, repOff, repOn)
		}
		const d = "2026-10-21|"
		for k, want := range map[string]float64{
			d + cwlogs.MetricLoginOKPart + "|*|02:00|60": 2, d + cwlogs.MetricLoginOKPart + "|password|02:00|60": 1, d + cwlogs.MetricLoginOKPart + "|-|02:00|60": 1,
			d + cwlogs.MetricLoginOKPart + "|*|03:00|60": 0, d + cwlogs.MetricSignupOKPart + "|*|04:00|60": 1, d + cwlogs.MetricSignupOKPart + "|form|04:00|60": 1,
		} {
			if v, ok := on[k]; !ok || v != want {
				t.Errorf("%s: %s = %v (ok %v), want %v", profile, k, v, ok, want)
			}
		}
	}
}
