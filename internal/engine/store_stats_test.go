package engine

import (
	"testing"

	"github.com/CircleAround/arata/internal/store"
)

func TestStoreLargeWarning(t *testing.T) {
	if storeLargeBytes != store.MaxDatabaseBytes/2 {
		t.Fatalf("警告の線 %d が、上限の半分でない", storeLargeBytes)
	}
	old := storeLargeBytes
	defer func() { storeLargeBytes = old }()
	ctx := t.Context()

	h := newHarness(t)
	useS3(t, h)
	run := func() []string {
		t.Helper()
		h.stderr.Reset()
		e := h.open(t)
		defer e.Close()
		if _, err := e.Run(ctx, "daily"); err != nil {
			t.Fatal(err)
		}
		return h.logCodes(t)
	}
	if c := run(); hasCode(c, CodeStoreLarge) {
		t.Fatalf("小さいストアで警告した: %v", c)
	}
	storeLargeBytes = 1
	if c := run(); !hasCode(c, CodeStoreLarge) {
		t.Fatalf("警告しない: %v", c)
	}
	if l := h.logLine(t, CodeStoreLarge); l["level"] != "WARN" || l["database_bytes"].(float64) <= 1 || l["limit_bytes"].(float64) != float64(store.MaxDatabaseBytes) {
		t.Fatalf("%v", l)
	}
}
