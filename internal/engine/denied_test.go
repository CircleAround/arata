package engine

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// endpoint_denied_spike の材料のつなぎ (ADR 0112)。値はすべて架空。

func TestDeniedPartKinds(t *testing.T) {
	src := config.Source{ID: "web", Kind: config.KindCloudWatchLogs, Format: config.FormatNginxAccess, Yields: config.YieldsHTTPAccess}
	cfg := &config.Config{Sources: []config.Source{src}}
	if has(partKindsOf(cfg, src), record.KindHTTPDenied) {
		t.Fatal("束を書かないソースは http_denied を出さない")
	}
	cfg.Checks.EndpointDeniedSpike = config.EndpointDeniedSpike{Sources: []string{"web"}, Statuses: []int{401},
		Groups: []config.DeniedGroup{{Name: "login", Paths: []string{"/users/sign_in"}}}}
	if !has(partKindsOf(cfg, src), record.KindHTTPDenied) || !has(kindsOf(cfg, src), record.KindHTTPDenied) {
		t.Fatal("束を書いたソースは B を時の部品で読み、http_denied を出す")
	}
}

func has(l []record.Kind, k record.Kind) bool {
	for _, x := range l {
		if x == k {
			return true
		}
	}
	return false
}

func TestDeniedSourceKey(t *testing.T) {
	al, err := allowlist.Parse([]byte("source_ips:\n  - cidr: 192.0.2.0/25\n    note: office\nshared_sources:\n  - cidr: 198.51.100.0/24\n    note: carrier\n    approved_by: alice\n    approved_at: 2026-10-01\n"))
	if err != nil {
		t.Fatal(err)
	}
	f := deniedSourceKey(al)
	at := time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC)
	for ip, want := range map[string]string{"192.0.2.10": "", "198.51.100.7": "198.51.100.0/24", "203.0.113.5": "203.0.113.5"} {
		got, ok := f(ip, at)
		if ok != (want != "") || got != want {
			t.Errorf("%s: %q %v", ip, got, ok)
		}
	}
	if deniedSourceKey(nil) != nil {
		t.Fatal("allowlist が無ければ IP そのもの (nil)")
	}
}

const deniedProfiles = `  fast:
    window: 1h
    min_severity: high
    checks: [endpoint_denied_spike]
  sdaily:
    window: 24h
    checks: [default-daily]
endpoints:
  login: [{ methods: [POST], paths: [/users/sign_in] }]
checks:
  endpoint_denied_spike:
    sources: [web]
    statuses: [401, 422]
    endpoints: [login]
`

// doctor: endpoint_denied_spike だけのソースは B を新しく読む (endpoint_denied_cost に読むプロファイルと 1 日分を出す)。
// signup_burst の path_sources にもあるソースは、B に行が足されるだけでクエリは増えない (ADR 0112 の 3 節)。
func TestDoctorEndpointDeniedCost(t *testing.T) {
	doctorRows := func(profiles string) map[string]DoctorRow {
		h := newHarnessWith(t, nginxSource, profiles)
		h.logs.LogGroups = []string{"/app/nginx"}
		h.logs.On("ispresent", cwlogstest.Response{Rows: []map[string]string{cwlogstest.Rows("@message", "x", "arata_matched", "1")}})
		res := Doctor(context.Background(), h.cfg, h.deps, time.Hour)
		rows := map[string]DoctorRow{}
		for _, r := range res.Rows {
			rows[r.Source+"/"+r.Item] = r
		}
		return rows
	}
	rows := doctorRows(deniedProfiles)
	r := rows["web/endpoint_denied_cost"]
	for _, want := range []string{"endpoint_denied_spike", "fast", "1 時間ずつ", "1 日分", "max_scan_gb が未設定"} {
		if !strings.Contains(r.Detail, want) {
			t.Errorf("endpoint_denied_cost lacks %q: %+v", want, r)
		}
	}
	if r.Status != DoctorWarn || strings.Contains(r.Detail, "sdaily") {
		t.Fatalf("endpoint_denied_cost: %+v", r) // sdaily は endpoint_denied_spike を入れていない
	}
	if _, ok := rows["web/signup_cost"]; ok {
		t.Fatal("signup_burst を使わないソースに signup_cost は出さない")
	}

	rows = doctorRows(withEndpoints(deniedProfiles, "  signup: [{ methods: [POST], paths: [/users] }]\n") + "  signup_burst: { path_sources: [web], endpoints: [signup], success_statuses: [201] }\n")
	r = rows["web/endpoint_denied_cost"]
	if r.Status != DoctorOK || !strings.Contains(r.Detail, "signup_burst と同じクエリ") || !strings.Contains(r.Detail, "増えない") {
		t.Fatalf("endpoint_denied_cost with signup_burst: %+v", r)
	}

	// endpoint_error_spike の 5xx の行も同じクエリ (ADR 0145)
	rows = doctorRows(deniedProfiles + "  endpoint_error_spike: { error_statuses: [500] }\n")
	if r = rows["web/endpoint_denied_cost"]; !strings.Contains(r.Detail, "endpoint_error_spike (クエリ B") {
		t.Fatalf("endpoint_denied_cost with endpoint_error_spike: %+v", r)
	}
}
