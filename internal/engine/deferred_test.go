package engine

import (
	"encoding/json"
	"testing"

	"github.com/CircleAround/arata/internal/checks"
)

// 数 (values) は試しの行だけに付く。下限より下の行は、同じ観測でも 1 バイトも変わらない (#437)。
func TestDeferredItemValues(t *testing.T) {
	o := checks.Observation{Check: "action_surge", Key: "app|account_close|2026-10-21", Severity: checks.High, Data: map[string]any{"users_min": 7, "line": 3, "users": []string{"user:42"}}}
	for trial, want := range map[bool]string{
		true:  `{"check":"action_surge","severity":"high","key":"app|account_close|2026-10-21","trial":true,"values":{"line":3,"users_min":7}}`,
		false: `{"check":"action_surge","severity":"high","key":"app|account_close|2026-10-21"}`,
	} {
		if b, err := json.Marshal(deferredItem("action_surge", o, trial)); err != nil || string(b) != want {
			t.Errorf("trial %v: %s (%v)", trial, b, err)
		}
	}
}
