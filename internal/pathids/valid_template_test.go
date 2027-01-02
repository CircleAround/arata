package pathids

import "testing"

func TestValidTemplate(t *testing.T) {
	for s, want := range map[string]bool{
		"/orders/:id": true, "/orders/:id/items": true, "/:id": true, "/a/:any/:id": true,
		"": false, "/": false, "/orders": false, "orders/:id": false, "/orders/:id|x": false, "/orders/:id?a=1": false, "/orders/:id\n": false, "/orders/taro@example.com/:id": false,
	} {
		if got := ValidTemplate(s); got != want {
			t.Errorf("%q: %v", s, got)
		}
	}
}
