package allowlist

import "testing"

// キーが null の行は読み込みが黙って捨てる。止めずに List.Ignored に残す (ADR 0139)。値は架空。
func TestParseKeepsNullKeys(t *testing.T) {
	l, err := Parse([]byte("principals:\n  - arn: arn:aws:iam::123456789012:role/Deploy\n    ~: x\n    note: deploy\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Ignored) != 1 || l.Ignored[0].Line != 3 || l.Ignored[0].Path != "principals[0].~" {
		t.Fatalf("ignored: %+v", l.Ignored)
	}
	if l, err := Parse(nil); err != nil || len(l.Ignored) != 0 {
		t.Fatalf("empty: %v %+v", err, l)
	}
}
