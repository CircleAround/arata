package notify

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/report/schema"
)

// 下限より下で捨てた観測の一覧 (deferred_items。Key に利用者の ID や IP が入る) は、LLM に渡さない (ADR 0163 の 5 節)。数は残す。
func TestLLMInputDropsDeferredItems(t *testing.T) {
	r := &schema.Report{MinSeverity: "high", Summary: schema.Summary{Deferred: 1}, DeferredItemsDropped: 2,
		DeferredItems: []schema.DeferredItem{{Check: "user_watch", Severity: "medium", Key: "app|user:42"}}}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	out := string(llmInput(b, r))
	if strings.Contains(out, "user:42") || strings.Contains(out, "deferred_items") || !strings.Contains(out, `"deferred":1`) {
		t.Fatalf("%s", out)
	}
}
