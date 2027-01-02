package checks

import (
	"fmt"
	"testing"
)

// 写すのは印の語彙だけ。語彙に無い値・別の形の marks は落とす。値はすべて架空。
func TestLoginMarkNames(t *testing.T) {
	for _, x := range []struct {
		name string
		data map[string]any
		want string
	}{
		{"組の指摘", map[string]any{"marks": []string{"foreign", "leaked"}, "alone": []string{"foreign+leaked"}, "ip": "203.0.113.7"}, "[foreign leaked] [foreign+leaked]"},
		{"ストアから読み戻した形", map[string]any{"marks": []any{"leaked", 3}, "alone": []any{"leaked+dormant"}}, "[leaked] [leaked+dormant]"},
		{"語彙に無い値", map[string]any{"marks": []string{"203.0.113.7", "leaked", ""}, "alone": []string{"leaked+203.0.113.7", "", "leaked+", "user:42"}}, "[leaked] []"},
		{"別の形の marks (user_inactive_access)", map[string]any{"marks": []map[string]string{{"name": "leaked", "ip": "203.0.113.7"}}}, "[] []"},
		{"印が無い", map[string]any{"count": 3.0}, "[] []"},
		{"data が無い", nil, "[] []"},
	} {
		marks, alone := LoginMarkNames(Observation{Data: x.data})
		if got := fmt.Sprint(marks, alone); got != x.want {
			t.Errorf("%s: %s, want %s", x.name, got, x.want)
		}
		if len(marks) == 0 && marks != nil || len(alone) == 0 && alone != nil {
			t.Errorf("%s: 空なら nil (report.json に項目を出さない)", x.name)
		}
	}
}
