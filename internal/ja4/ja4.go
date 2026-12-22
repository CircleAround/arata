// Package ja4 は JA4 (TLS のクライアントの指紋) の値の形を確かめ、a 部を読む (ADR 0100)。
//
// 決定 (ADR 0100 の 6 節): arata が使うのは、AWS WAF がログに書いた JA4 の値と、公開の仕様 (JA4 は FoxIO の仕様で BSD 3-Clause。
// https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md) の a 部の読み方だけ。JA4 の計算の実装は持たない。
// JA4+ のほかの指紋 (JA4H・JA4S・JA4T など。FoxIO License 1.1) は使わない。
package ja4

import (
	"regexp"
	"strconv"
)

// pattern は JA4 の形 (a 部 10 文字・b 部と c 部は 16 進の 12 文字)。ログ由来の値なので、この形に合うものだけを key・クエリの文に置く (ADR 0037)。
var pattern = regexp.MustCompile(`^[tqd][0-9a-z]{2}[di][0-9]{4}[0-9a-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$`)

// Valid は s が JA4 の形か。
func Valid(s string) bool { return pattern.MatchString(s) }

// Fingerprint は JA4 の a 部の読み。
type Fingerprint struct {
	Proto      string // tcp・quic・dtls
	TLS        string // TLS の版 (13・12 など)
	SNI        bool   // SNI がある (d)
	Ciphers    int    // 暗号スイートの数 (GREASE を除く)
	Extensions int    // 拡張の数 (GREASE を除く)
	ALPN       string // ALPN の最初の値の最初と最後の英数字 (h2・h1・00 は送らない)
	AB         string // a 部と b 部 (ADR 0100 の 3 節の B の束ね方)
}

var protos = map[byte]string{'t': "tcp", 'q': "quic", 'd': "dtls"}

// Parse は JA4 の a 部を読む。形に合わなければ ok = false。
func Parse(s string) (Fingerprint, bool) {
	if !Valid(s) {
		return Fingerprint{}, false
	}
	c, _ := strconv.Atoi(s[4:6])
	e, _ := strconv.Atoi(s[6:8])
	return Fingerprint{Proto: protos[s[0]], TLS: s[1:3], SNI: s[3] == 'd', Ciphers: c, Extensions: e, ALPN: s[8:10], AB: s[:23]}, true
}

// ToolALPN は ALPN が、今のブラウザが送らない値か (00 は送らない、h1 は http/1.1。ADR 0100 の 3 節の B)。
func (f Fingerprint) ToolALPN() bool { return f.ALPN == "00" || f.ALPN == "h1" }

// 一覧の書き方 (ADR 0100 の追記): JA4 の全体 (完全一致)、a 部と b 部 (`<a>_<b>`)、b 部だけ (`*_<b>`)。
// b 部 (暗号スイートの並びのハッシュ) は、同じアプリなら版や端末が変わっても変わりにくい。a 部 (暗号・拡張の数) と c 部は分かれる。
var (
	abPattern = regexp.MustCompile(`^[tqd][0-9a-z]{2}[di][0-9]{4}[0-9a-z]{2}_[0-9a-f]{12}$`)
	bPattern  = regexp.MustCompile(`^\*_[0-9a-f]{12}$`)
)

// ListPattern は一覧の書き方の 3 つを合わせた形 (検証と、既知リストのスキーマが使う)。
const ListPattern = `^([tqd][0-9a-z]{2}[di][0-9]{4}[0-9a-z]{2}_[0-9a-f]{12}(_[0-9a-f]{12})?|\*_[0-9a-f]{12})$`

var listPattern = regexp.MustCompile(ListPattern)

// ValidPattern は s が一覧の書き方のどれかか。
func ValidPattern(s string) bool {
	return listPattern.MatchString(s)
}

// MatchPattern は JA4 の fp が一覧の書き方 pattern に当たるか。どちらかの形が違えば当たらない。
func MatchPattern(pattern, fp string) bool {
	if !Valid(fp) {
		return false
	}
	switch {
	case Valid(pattern):
		return pattern == fp
	case abPattern.MatchString(pattern):
		return fp[:23] == pattern
	case bPattern.MatchString(pattern):
		return fp[11:23] == pattern[2:]
	}
	return false
}
