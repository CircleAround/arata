package cwlogs

import (
	"regexp"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/config"
)

// alb_access の parse がターゲットのステータスを app_status に取り出す (ADR 0112 の 3 節)。行は架空。
func TestALBParseAppStatus(t *testing.T) {
	re := regexp.MustCompile(strings.TrimSuffix(strings.TrimPrefix(albParse, "parse @message /"), "/"))
	for _, c := range []struct{ line, status, app, path string }{
		{`https 2026-12-01T10:00:00.000000Z app/prod-alb/abc 203.0.113.10:51234 10.0.1.5:80 0.001 0.020 0.000 422 422 512 128 "POST https://app.example.com:443/users/sign_in HTTP/2.0" "Mozilla/5.0" ECDHE TLSv1.2 arn:aws:elasticloadbalancing:x "Root=1-x" "app.example.com" "arn:x" 0 2026-12-01T10:00:00.000000Z "forward" "-" "-" "10.0.1.5:80" "422" "-" "-"`, "422", "422", "/users/sign_in"},
		{`https 2026-12-01T10:00:00.000000Z app/prod-alb/abc [2001:db8::1]:51234 - -1 -1 -1 403 - 512 128 "POST https://app.example.com:443/users/sign_in?x=1 HTTP/2.0" "curl/8" ECDHE TLSv1.2 arn:x "Root=1-x" "app.example.com" "arn:x" 0 2026-12-01T10:00:00.000000Z "waf" "-" "-" "-" "-" "-" "-"`, "403", "-", "/users/sign_in"},
		{`http 2026-12-01T10:00:00.000000Z app/prod-alb/abc 203.0.113.11:1 - -1 -1 -1 400 - 0 0 "- http://app.example.com:80- -" "-" - - - "-" "-" "-" - 2026-12-01T10:00:00.000000Z "-" "-" "-" "-" "-" "-" "-"`, "", "", ""},
	} {
		m := re.FindStringSubmatch(c.line)
		got := map[string]string{}
		if m != nil {
			for i, n := range re.SubexpNames() {
				if n != "" {
					got[n] = m[i]
				}
			}
		}
		if got["status"] != c.status || got["app_status"] != c.app || got["path"] != c.path {
			t.Fatalf("%s: %v", c.line[:60], got)
		}
	}
	p, err := ProfileFor(config.Source{ID: "alb", Format: config.FormatALBAccess, Yields: "http_access"})
	if err != nil || !p.Has("app_status") {
		t.Fatalf("alb_access は app_status を作る: %v %v", p.fields, err)
	}
	if n, _ := ProfileFor(config.Source{ID: "web", Format: config.FormatNginxAccess, Yields: "http_access"}); n.Has("app_status") {
		t.Fatal("nginx_access に app_status は無い")
	}
}
