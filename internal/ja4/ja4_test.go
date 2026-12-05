package ja4

import (
	"strings"
	"testing"
)

// JA4 (TLS のクライアントの指紋。FoxIO の仕様、BSD 3-Clause) の形と a 部の読み (ADR 0100 の 1 節・3 節)。値はすべて架空 (b・c 部を同じ文字で埋めたもの)。

func TestValid(t *testing.T) {
	for _, s := range []string{"t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb", "q13i0310h3_cccccccccccc_dddddddddddd", "t12d311100_000000000000_ffffffffffff"} {
		if !Valid(s) {
			t.Errorf("%q", s)
		}
	}
	for _, s := range []string{"", "t13d1516h2_aaaaaaaaaaaa", "x13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb", "t13d1516h2_AAAAAAAAAAAA_bbbbbbbbbbbb",
		"t13x1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb", "t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb ", "t13d15a6h2_aaaaaaaaaaaa_bbbbbbbbbbbb", "t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbbb"} {
		if Valid(s) {
			t.Errorf("must be invalid: %q", s)
		}
	}
}

func TestParse(t *testing.T) {
	f, ok := Parse("t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb")
	if !ok || f.Proto != "tcp" || f.TLS != "13" || !f.SNI || f.Ciphers != 15 || f.Extensions != 16 || f.ALPN != "h2" || f.AB != "t13d1516h2_aaaaaaaaaaaa" {
		t.Fatalf("%+v", f)
	}
	f, ok = Parse("q13i031000_cccccccccccc_dddddddddddd")
	if !ok || f.Proto != "quic" || f.SNI || f.Ciphers != 3 || f.Extensions != 10 || f.ALPN != "00" {
		t.Fatalf("%+v", f)
	}
	if _, ok := Parse("not-ja4"); ok {
		t.Fatal("invalid")
	}
}

// ブラウザの名乗りで道具の印になる ALPN (ADR 0100 の 3 節の B): 00 (送らない) と h1 (http/1.1)。
func TestToolALPN(t *testing.T) {
	for s, want := range map[string]bool{
		"t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb": false,
		"t13d1516h1_aaaaaaaaaaaa_bbbbbbbbbbbb": true,
		"t13d151600_aaaaaaaaaaaa_bbbbbbbbbbbb": true,
		"q13d0310h3_aaaaaaaaaaaa_bbbbbbbbbbbb": false,
	} {
		f, _ := Parse(s)
		if f.ToolALPN() != want {
			t.Errorf("%s: %v", s, !want)
		}
	}
}

// 守る規則: パニックしない。Valid と Parse は一致する。読めた値は形のとおり (proto は 3 つ、数は 0〜99、AB は元の頭の 23 文字)。
func FuzzParse(f *testing.F) {
	f.Add("t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb")
	f.Add("d12i990000_0123456789ab_cdef01234567")
	f.Add("t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb\n")
	f.Fuzz(func(t *testing.T, s string) {
		p, ok := Parse(s)
		if ok != Valid(s) {
			t.Fatalf("Parse %v Valid %v: %q", ok, Valid(s), s)
		}
		if !ok {
			return
		}
		if p.Proto != "tcp" && p.Proto != "quic" && p.Proto != "dtls" || p.Ciphers < 0 || p.Ciphers > 99 || p.Extensions < 0 || p.Extensions > 99 ||
			len(p.ALPN) != 2 || !strings.HasPrefix(s, p.AB+"_") || len(p.AB) != 23 || len(s) != 36 {
			t.Fatalf("%+v from %q", p, s)
		}
	})
}
