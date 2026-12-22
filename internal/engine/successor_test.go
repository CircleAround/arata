package engine

import (
	"strings"
	"testing"
)

// 名前が似ている = 最後の区間を除いた接頭辞で始まり、残りが 1 つの区間か、元の最後の区間で始まる (ADR 0138)。名前はすべて架空。
func TestSimilarSuccessor(t *testing.T) {
	for _, c := range []struct {
		group, name string
		want        bool
	}{
		{"prod-app", "prod-app-v2", true},
		{"prod-app", "prod-app2", true},
		{"prod-app", "prod-spare", true},
		{"/app/prod/api", "/app/prod/api-new", true},
		{"/app/prod/api", "/app/prod/web", true},
		{"prod-app", "prod-app", false},    // 自分
		{"prod-app", "prod-web-x", false},  // 残りが 2 区間で、app で始まらない
		{"prod-app", "staging-app", false}, // 接頭辞が違う
		{"app", "app-v2", false},           // 区切りが無い名前は探さない
		{"/app", "/web", false},            // 接頭辞が区切りだけ
		{"prod-app-", "prod-app-x", false}, // 最後が区切り
		{"/aws/ecs/prod", "/aws/ecs/other", true},
	} {
		if got := similarSuccessor(c.group, c.name); got != c.want {
			t.Errorf("similarSuccessor(%q, %q) = %v, want %v", c.group, c.name, got, c.want)
		}
	}
}

// 守る規則: 似ているなら、名前は元と違い、元の最後の区間を除いた接頭辞 (区切りでない文字を含む) で始まる。
func FuzzSimilarSuccessor(f *testing.F) {
	for _, s := range [][2]string{{"prod-app", "prod-app-v2"}, {"/a/b", "/a/c"}, {"a", "b"}, {"-", "--"}, {"x.y", "x.y.z"}} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, group, name string) {
		if !similarSuccessor(group, name) {
			return
		}
		prefix, _, ok := successorPrefix(group)
		if !ok || name == group || !strings.HasPrefix(name, prefix) || len(name) == len(prefix) || strings.Trim(prefix, successorSeparators) == "" {
			t.Fatalf("similarSuccessor(%q, %q) broke the rule (prefix %q)", group, name, prefix)
		}
	})
}
