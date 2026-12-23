package cwlogs

import (
	"context"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// doctorHTTPChecks・doctorWAFChecks は、ソース web・waf のクエリを変える設定を全部書いたもの (値はすべて架空)。
func doctorHTTPChecks() config.Checks {
	c := httpEquivChecks()
	c.RateLimitedIP.UserSources, c.RateLimitedIP.IPUsersStoreMin = []string{"web"}, 2
	c.UserDenied.Sources, c.UserIDEnumeration.Sources, c.UserPathBreadth.Sources = []string{"web"}, []string{"web"}, []string{"web"}
	c.SignupBurst = signupChecks().SignupBurst
	c.SignupBurst.Sources = []string{"web"}
	e := errorChecks(true, true)
	c.EndpointDeniedSpike, c.EndpointErrorSpike = e.EndpointDeniedSpike, e.EndpointErrorSpike
	c.UserInactiveAccess = afterChecks().UserInactiveAccess
	c.UserInactiveAccess.Flow = resetFlowChecks().UserInactiveAccess.Flow
	c.UserWatch = userWatch("1001")
	c.DestFanout = destChecks().DestFanout
	c.LogHygiene = hygieneCfg()
	c.LogHygiene.Sources = []string{"web", "app_prod"}
	return c
}

func doctorWAFChecks() config.Checks {
	c := collateralChecks(true)
	c.WAFManagedLabels = labelChecks().WAFManagedLabels
	c.ClientMismatch = clientChecks().ClientMismatch
	l := loginWAFChecks()
	c.SignupWAF, c.SignupWAFRisk, c.LoginWAFRisk, c.TrapHit = l.SignupWAF, l.SignupWAFRisk, l.LoginWAFRisk, l.TrapHit
	return c
}

// doctor が構文の検査に投げる文 (Queries) の集合は、収集が実際に StartQuery に渡す文の集合と同じ。
// 違うと、足した行や式を Insights が断っても doctor は ok になり、収集だけが失敗する。
// 偽の Insights は解釈率のほかに 0 行を返すので、結果の値から文を作るクエリ (client_ip・waf_listed) と、FORMAT_MISMATCH のときのサンプルは流れない。それらは対象の外。
func TestDoctorQueriesAreTheCollectedOnes(t *testing.T) {
	type kase struct {
		name   string
		src    config.Source
		checks config.Checks
	}
	noSignup, noErrors, onlySignup := doctorHTTPChecks(), doctorHTTPChecks(), doctorHTTPChecks()
	noSignup.SignupBurst.PathSources = nil
	noErrors.EndpointErrorSpike = config.EndpointErrorSpike{}
	onlySignup.EndpointDeniedSpike, onlySignup.EndpointErrorSpike = config.EndpointDeniedSpike{}, config.EndpointErrorSpike{}
	var cases []kase
	add := func(name string, src config.Source, c config.Checks) { cases = append(cases, kase{name, src, c}) }
	full := signalSource() // request_lines: 登録・actor・auth・宛先の行を全部書いたもの
	full.Request.Dest = destSource().Request.Dest
	full.PathIDs = probeSource(t).PathIDs
	srcs := append(streamTestSources(), full)
	hourly := full
	hourly.Collect = config.CollectHourlyMode
	srcs = append(srcs, hourly)
	for _, src := range srcs {
		name := src.ID + "/" + src.Format + "/" + src.Yields + "/" + src.Collect
		if src.Yields == config.YieldsWAFAction {
			src.ID = "waf"
			add(name, src, doctorWAFChecks())
			add(name+"/最小", src, wafChecks())
			continue
		}
		src.ID = "web"
		if src.Format == config.FormatRegex {
			src.Regex += ` (?P<status>\d{3})` // B は status が要る (設定の検査が、取り出さないソースを断る)
		}
		add(name, src, doctorHTTPChecks())
		add(name+"/登録なし", src, noSignup)
		add(name+"/5xx なし", src, noErrors)
		add(name+"/登録だけ", src, onlySignup)
		add(name+"/最小", src, checksCfg())
	}
	for _, c := range slices.Clone(cases) {
		if c.src.Format != config.FormatText {
			add(c.name+"/stream_prefix", streamPrefixed(c.src), c.checks)
		}
	}
	add("text", textSource(), hygieneChecks())

	all := map[record.Kind]bool{}
	for _, k := range []record.Kind{record.KindHTTPAccess, record.KindWAFAction, record.KindHTTPUser, record.KindHTTPSignup, record.KindHTTPDenied,
		record.KindHTTPUserActivity, record.KindWAFClient, record.KindWAFSignup, record.KindHTTPDest, record.KindLogHygiene} {
		all[k] = true
	}
	seen := map[string]bool{}
	at := time.Date(2026, 10, 21, 2, 3, 0, 0, time.UTC)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := &cwlogstest.Fake{}
			f.On("", cwlogstest.Response{})
			col, err := New(c.src, c.checks, f)
			if err != nil {
				t.Fatal(err)
			}
			if qs := col.queries(); len(qs) > 0 { // 解釈率の行が 0 だと、収集は残りのクエリを流さない
				f.On(qs[0].Query, cwlogstest.Response{Rows: []map[string]string{{"day": "2026-10-21 00:00:00.000", "t": "2026-10-21 00:00:00.000",
					MetricLinesTotal: "10", MetricLinesMatched: "10", StreamField: "web/"}}})
			}
			col.Sleep = func(context.Context, time.Duration) error { return nil }
			col.Now = func() time.Time { return at }
			col.Parts, col.LastSeenRetentionDays, col.DeniedSource = &memParts{}, 400, deniedSourceKey
			col.Select(all)
			if err := col.Collect(t.Context(), collect.Window{From: at.Add(-time.Hour), To: at}, &sinkRecorder{}); err != nil {
				t.Fatal(err)
			}
			doctor := map[string]string{} // 文 → 名前
			for n, q := range col.Queries() {
				doctor[q], seen[n] = n, true
			}
			sent := map[string]bool{}
			for _, q := range f.Queries() {
				sent[q] = true
				if doctor[q] == "" {
					t.Errorf("収集が流すのに doctor が検査しない文:\n%s", q)
				}
			}
			for q, n := range doctor {
				if !sent[q] {
					t.Errorf("doctor が検査するのに収集が流さない文 (%s):\n%s", n, q)
				}
			}
		})
	}
	// 表が、名前の付いたクエリを全部通っている
	for _, n := range []string{SignupPartsQuery, ActivityPartsQuery, ResetFlowPartsQuery, DestPartsQuery, WAFSignupPartsQuery, ClientPartsQuery,
		userSummaryQuery, userIDsQuery, UserProbeIPUsers, "waf_ip_rate", "log_hygiene"} {
		if !seen[n] {
			t.Errorf("表に無いクエリ: %s (通ったもの: %s)", n, strings.Join(slices.Sorted(maps.Keys(seen)), ", "))
		}
	}
}
