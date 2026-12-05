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

// 本物のアプリの一覧の書き方 (ADR 0100 の追記): JA4 の全体 (完全一致)、a 部と b 部 (`<a>_<b>`)、b 部だけ (`*_<b>`)。
func TestPattern(t *testing.T) {
	for _, s := range []string{"t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb", "t13d1516h2_aaaaaaaaaaaa", "*_aaaaaaaaaaaa"} {
		if !ValidPattern(s) {
			t.Errorf("%q", s)
		}
	}
	for _, s := range []string{"", "*", "*_AAAAAAAAAAAA", "*_aaaaaaaaaaaa_bbbbbbbbbbbb", "t13d1516h2_*", "t13d1516h2", "*_aaaaaaaaaaa", "?_aaaaaaaaaaaa", "t13d1516h2_aaaaaaaaaaaa_"} {
		if ValidPattern(s) {
			t.Errorf("must be invalid: %q", s)
		}
	}
	for _, c := range []struct {
		pattern, fp string
		want        bool
	}{
		{"t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb", "t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb", true},
		{"t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb", "t13d1516h2_aaaaaaaaaaaa_cccccccccccc", false},
		{"t13d1516h2_aaaaaaaaaaaa", "t13d1516h2_aaaaaaaaaaaa_cccccccccccc", true},
		{"t13d1516h2_aaaaaaaaaaaa", "t13d1517h2_aaaaaaaaaaaa_cccccccccccc", false},
		{"*_aaaaaaaaaaaa", "t13d1517h2_aaaaaaaaaaaa_cccccccccccc", true},
		{"*_aaaaaaaaaaaa", "q13i0310h3_aaaaaaaaaaaa_dddddddddddd", true},
		{"*_aaaaaaaaaaaa", "t13d1516h2_bbbbbbbbbbbb_aaaaaaaaaaaa", false}, // c 部に同じ値があっても当たらない
		{"*_aaaaaaaaaaaa", "not-ja4_aaaaaaaaaaaa_x", false},
		{"bad", "t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb", false},
	} {
		if got := MatchPattern(c.pattern, c.fp); got != c.want {
			t.Errorf("%s ~ %s: %v", c.pattern, c.fp, got)
		}
	}
}

// 守る規則: パニックしない。当たるのは、形の正しい JA4 と書き方だけ。全体は完全一致、a 部と b 部は頭の 23 文字、b 部だけは 12〜23 文字目の一致。
func FuzzMatchPattern(f *testing.F) {
	f.Add("*_aaaaaaaaaaaa", "t13d1517h2_aaaaaaaaaaaa_cccccccccccc")
	f.Add("t13d1516h2_aaaaaaaaaaaa", "t13d1516h2_aaaaaaaaaaaa_cccccccccccc")
	f.Add("t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb", "t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb")
	f.Add("*", "t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb")
	f.Fuzz(func(t *testing.T, pattern, fp string) {
		if !MatchPattern(pattern, fp) {
			return
		}
		if !ValidPattern(pattern) || !Valid(fp) {
			t.Fatalf("%q ~ %q", pattern, fp)
		}
		switch len(pattern) {
		case 36:
			if pattern != fp {
				t.Fatalf("%q ~ %q", pattern, fp)
			}
		case 23:
			if fp[:23] != pattern {
				t.Fatalf("%q ~ %q", pattern, fp)
			}
		case 14:
			if fp[11:23] != pattern[2:] {
				t.Fatalf("%q ~ %q", pattern, fp)
			}
		default:
			t.Fatalf("%q ~ %q", pattern, fp)
		}
	})
}
