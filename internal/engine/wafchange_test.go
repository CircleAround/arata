package engine

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cloudtrail/cloudtrailtest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/store"
)

// WAF の中身の変更 (ADR 0180): 収集の取り出しから保存・判定までを通す。書いた監査だけが残し、知らせる。
func TestRunWAFChange(t *testing.T) {
	for name, tt := range map[string]struct {
		waf, want string
		kept      int
	}{
		"書かない":   {"", "", 0},
		"弱めた物だけ": {"checks:\n  defense_evasion:\n    waf: { weakened: high }\n", "wafv2:weakened high", 3},
		"全部":     {"checks:\n  defense_evasion:\n    waf: { detached: medium, weakened: high, changed: low, ip_sets: low }\n", "wafv2:changed low;wafv2:detached medium;wafv2:ip_sets low;wafv2:weakened high", 5},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarnessWith(t, "", "  security:\n    window: 24h\n    checks: [defense_evasion]\n"+tt.waf)
			ctx := context.Background()
			alice := cloudtrailtest.User(acct, "alice")
			at := h.now.Add(-5 * time.Hour)
			ev := func(id, op string, after time.Duration, rp, resp map[string]any) {
				e := cloudtrailtest.Event(id, at.Add(after), alice, "wafv2.amazonaws.com", op, "ap-northeast-1", "198.51.100.1", false, rp)
				if resp != nil {
					e = withResponse(t, e, resp)
				}
				h.fake.Add(e)
			}
			acl := func(action, lock string) map[string]any {
				return map[string]any{"name": "app", "scope": "REGIONAL", "defaultAction": map[string]any{"allow": map[string]any{}}, "lockToken": lock,
					"rules": []any{map[string]any{"name": "deny", "priority": 1, "action": map[string]any{action: map[string]any{}}, "statement": map[string]any{"geoMatchStatement": map[string]any{"countryCodes": []any{"XX"}}}}}}
			}
			ev("w1", "CreateWebACL", 0, acl("block", ""), map[string]any{"summary": map[string]any{"lockToken": "a"}})
			ev("w2", "UpdateWebACL", time.Minute, acl("count", "a"), map[string]any{"nextLockToken": "b"})
			ev("w3", "DisassociateWebACL", 2*time.Minute, map[string]any{"resourceArn": "arn:aws:elasticloadbalancing:ap-northeast-1:" + acct + ":loadbalancer/app/web/1"}, nil)
			ev("w4", "UpdateIPSet", 3*time.Minute, map[string]any{"name": "deny-ips", "scope": "REGIONAL", "addresses": []any{"203.0.113.0/24"}}, nil)
			ev("w5", "UpdateRegexPatternSet", 4*time.Minute, map[string]any{"name": "bad-paths", "scope": "REGIONAL", "regularExpressionList": []any{map[string]any{"regexString": "x"}}}, nil)
			e := h.open(t)
			r, err := e.Run(ctx, "security")
			if err != nil {
				t.Fatal(err)
			}
			var found []string
			for _, f := range r.Report.Findings.New {
				found = append(found, fmt.Sprintf("%s %s", strings.SplitN(f.Key, "|", 2)[0], f.Severity))
			}
			sort.Strings(found)
			if got := strings.Join(found, ";"); got != tt.want {
				t.Fatalf("got %s\nwant %s", got, tt.want)
			}
			evs, err := e.Store().Events(ctx, at.Add(-time.Hour), h.now, store.EventFilter{EventSources: []string{"wafv2.amazonaws.com"}})
			if err != nil || len(evs) != tt.kept {
				t.Fatalf("kept %d events, want %d (%v)", len(evs), tt.kept, err)
			}
			r2, err := e.Run(ctx, "security")
			if err != nil || len(r2.Report.Findings.New) != 0 {
				t.Fatalf("second run: %v %+v", err, r2.Report.Findings.New)
			}
		})
	}
}

// weakened を書いて changed を書かない設定だけを知らせる。
func TestWAFChangeNotice(t *testing.T) {
	for _, tt := range []struct {
		w    config.DefenseEvasionWAF
		want bool
	}{
		{config.DefenseEvasionWAF{}, false},
		{config.DefenseEvasionWAF{Detached: "high"}, false},
		{config.DefenseEvasionWAF{Weakened: "high"}, true},
		{config.DefenseEvasionWAF{Weakened: "high", Changed: "low"}, false},
	} {
		cfg := &config.Config{}
		cfg.Checks.DefenseEvasion.WAF = tt.w
		if got := WAFChangeNotice(cfg); (got != "") != tt.want {
			t.Errorf("%+v: %q", tt.w, got)
		}
	}
}

// CloudFront の配信から WebACL が外れた事 (ADR 0184): 収集の取り出しから保存・判定までを通す。書いた監査だけが残し、知らせる。
func TestRunCloudFrontWAF(t *testing.T) {
	for name, tt := range map[string]struct {
		waf, want string
		kept      int
	}{
		"書かない":        {"", "", 0},
		"弱めた物だけ":      {"checks:\n  defense_evasion:\n    waf: { weakened: high }\n", "", 0},
		"外した物だけ":      {"checks:\n  defense_evasion:\n    waf: { detached: high }\n", "wafv2:detached high", 3},
		"外した物と付け替えた物": {"checks:\n  defense_evasion:\n    waf: { detached: high, changed: low }\n", "wafv2:changed low;wafv2:detached high", 3},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarnessWith(t, "", "  security:\n    window: 24h\n    checks: [defense_evasion]\n"+tt.waf)
			ctx := context.Background()
			at := h.now.Add(-5 * time.Hour)
			up := func(id string, after time.Duration, acl, ifMatch, etag string) {
				conf := map[string]any{"comment": "HIDDEN_DUE_TO_SECURITY_REASONS", "webACLId": acl}
				h.fake.Add(withResponse(t, cloudtrailtest.Event(id, at.Add(after), cloudtrailtest.User(acct, "alice"), "cloudfront.amazonaws.com", "UpdateDistribution", "us-east-1", "198.51.100.1", false,
					map[string]any{"id": "E1", "ifMatch": ifMatch, "distributionConfig": conf}), map[string]any{"distribution": map[string]any{"id": "E1", "distributionConfig": conf}, "eTag": etag}))
			}
			acl := "arn:aws:wafv2:us-east-1:" + acct + ":global/webacl/"
			up("c1", 0, acl+"app/1", "V0", "V1")
			up("c2", time.Minute, acl+"loose/2", "V1", "V2")
			up("c3", 2*time.Minute, "", "V2", "V3")
			e := h.open(t)
			r, err := e.Run(ctx, "security")
			if err != nil {
				t.Fatal(err)
			}
			var found []string
			for _, f := range r.Report.Findings.New {
				found = append(found, fmt.Sprintf("%s %s", strings.SplitN(f.Key, "|", 2)[0], f.Severity))
			}
			sort.Strings(found)
			if got := strings.Join(found, ";"); got != tt.want {
				t.Fatalf("got %s\nwant %s", got, tt.want)
			}
			evs, err := e.Store().Events(ctx, at.Add(-time.Hour), h.now, store.EventFilter{EventSources: []string{"cloudfront.amazonaws.com"}})
			if err != nil || len(evs) != tt.kept {
				t.Fatalf("kept %d events, want %d (%v)", len(evs), tt.kept, err)
			}
			if r2, err := e.Run(ctx, "security"); err != nil || len(r2.Report.Findings.New) != 0 {
				t.Fatalf("second run: %v %+v", err, r2.Report.Findings.New)
			}
		})
	}
}
