package engine

import (
	"context"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
)

// login_waf_risk (ADR 0140): signup_waf のクエリと A の部品の行だけで、印の付いたログインと後の動きを結ぶ (収集 → 日の値 → 判定)。
// クエリの本数は、このチェックを書かないときと同じ。値はすべて架空。実 AWS には接続しない。
func TestLoginWAFRiskEndToEnd(t *testing.T) {
	src := strings.Replace(activitySource, "      signup:\n", `      auth:
        regex: ' -- : \[[A-Za-z0-9_@-]{1,255}\] auth result=(?P<auth_result>success|failure) kind=(?P<auth_kind>[a-z_]{1,32}) id=(?P<auth_id>[A-Za-z0-9_-]{1,64})(?: via=(?P<auth_via>[a-z_]{1,32}))?$'
      signup:
`, 1) + wafSources
	base := withEndpoints(strings.ReplaceAll(activityProfiles, "user_inactive_access]", "user_inactive_access, login_waf_risk]"), "  signup: [{ methods: [POST], paths: [/users] }]\n") + `  signup_waf:
    sources: [waf]
    endpoints: [signup]
`
	run := func(profiles string) (map[string]string, int, *RunResult) {
		h := newHarnessWith(t, src, profiles)
		h.logs.On("as lines_total", userRows(userRow("1000", "rl_kind_2", "1", "user_kind", "user", "rl_users", "1", "rl_user_lines", "1", "rl_kind_user", "1000")))
		h.logs.On("as a_n,", cwlogstest.Response{Rows: []map[string]string{
			cwlogstest.Rows("t", "2026-10-21 02:00:00.000", "a_t", ms(2, 10), "a_t2", ms(2, 10), "ip", "192.0.2.220", "a_n", "1", "a_akind", "user", "a_aid", "70"),
			cwlogstest.Rows("t", "2026-10-21 02:00:00.000", "a_t", ms(2, 40), "a_t2", ms(2, 40), "ip", "192.0.2.221", "a_n", "1", "a_akind", "user", "a_aid", "71"),
		}})
		// rl_ac3b06c0309f は signal:credential_compromised の列 (名前のハッシュ)
		h.logs.On("(?<sw_create>", cwlogstest.Response{Rows: []map[string]string{
			cwlogstest.Rows("t", "2026-10-21 02:10:00.000", "ip", "192.0.2.220", "action", "ALLOW", "method", "POST", "cp", "0", "tp", "0", "lp", "1", "n", "1", "rl_ac3b06c0309f", "1"),
			cwlogstest.Rows("t", "2026-10-21 02:40:00.000", "ip", "192.0.2.221", "action", "ALLOW", "method", "POST", "cp", "0", "tp", "0", "lp", "1", "n", "1", "rl_ac3b06c0309f", "1"),
			cwlogstest.Rows("t", "2026-10-21 02:15:00.000", "ip", "192.0.2.220", "action", "ALLOW", "method", "POST", "cp", "0", "tp", "0", "lp", "0", "wc", "1", "n", "1"),
		}})
		r, err := h.open(t).Run(context.Background(), "sdaily")
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, f := range r.Report.Findings.New {
			if f.Check == "login_waf_risk" {
				got[f.Key] = f.Severity
			}
		}
		return got, len(h.logs.Queries()), r
	}
	// 比べる相手: signup_waf を signup_burst のためだけに書いた設定
	without, before, _ := run(base)
	if len(without) != 0 {
		t.Fatalf("設定に無いのに出た: %v", without)
	}
	got, after, r := run(withEndpoints(base, "  login: [{ methods: [POST], paths: [/login] }]\n  bank_account: [{ methods: [POST], paths: [/settings/bank_account] }]\n") + `  login_waf_risk:
    endpoints: [login]
    labels: ["awswaf:managed:aws:atp:signal:credential_compromised"]
    account_update_severity: medium
    waf_paths:
      account_change: [bank_account]
`)
	if len(got) != 2 || got["user:70|2026-10-21"] != "high" || got["user:71|2026-10-21"] != "low" {
		t.Fatalf("%v\n%+v", got, r.Report.Coverage)
	}
	if after != before {
		t.Fatalf("クエリの本数が変わった: %d → %d", before, after)
	}
}
