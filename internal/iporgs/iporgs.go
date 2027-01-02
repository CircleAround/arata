// Package iporgs は IP の組織 (AS の会社名) と国の表 (ADR 0129) を扱う。利用者が手元に取った DB-IP Lite の CSV (ASN と国) を 1 つのファイルにまとめ (Build・Write)、
// そのファイルを読み (Parse)、IP の組織と国を引く (Lookup)。arata は表を同梱せず、取りにも行かない。
//
// まとめたファイルの形 (UTF-8、行は LF):
//
//	# arata ip_orgs 1
//	# <出どころの表示 (Attribution)>
//	#source<TAB>dbip-asn-lite<TAB><YYYY-MM><TAB><元のファイルの名前><TAB><元のファイルの SHA-256>
//	#source<TAB>dbip-country-lite<TAB><YYYY-MM><TAB><元のファイルの名前><TAB><元のファイルの SHA-256>
//	#names
//	<AS 番号><TAB><会社名>
//	#ipv4
//	<範囲の始点><TAB><AS 番号か空><TAB><国か空>
//	#ipv6
//	<範囲の始点><TAB><AS 番号か空><TAB><国か空>
//
// 決定 (ADR 0129 の 5 節・6 節):
//   - 範囲は始点だけを書き、次の行の始点の前まで。最初の行より前は分からない範囲。隣り合う同じ値は 1 行にする
//   - 範囲の行は会社名でなく AS 番号を指す (名前の並びの番号だと、名前が 1 つ増えるだけで全部の行が変わり、毎月の git の増え方が大きくなる)
//   - 始点は絶対の値で書く (前の行との差で書くと、1 行壊れただけで後ろの全部がずれる)
//   - 会社名は外から来る文字列。CleanName の形だけを書き、読む側も同じ形かを確かめる (Slack・Markdown・端末に出しても崩れない)
package iporgs

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Header はまとめたファイルの 1 行目 (形の版)。
const Header = "# arata ip_orgs 1"

// Attribution は出どころの表示 (CC BY 4.0 の 3(a) と DB-IP の頁の条件。ADR 0129 の 8 節)。ファイルの 2 行目と finding の data に書く。
const Attribution = "IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/), modified by arata"

// 元の一覧の名前。
const (
	DatasetASN     = "dbip-asn-lite"
	DatasetCountry = "dbip-country-lite"
)

// 読むファイルの上限 (2026 年 12 月版で 25MB・113 万行)。
const (
	MaxBytes = 64 << 20
	MaxRows  = 3_000_000
)

const (
	maxNameRunes = 100 // CleanName が切る長さ
	maxNameTotal = 120 // 区別の印 " (AS<番号>)" を付けた後の長さ
	monthLayout  = "2006-01"
)

var (
	fileRe    = regexp.MustCompile(`^(dbip-(?:asn|country)-lite)-([0-9]{4}-[0-9]{2})\.csv\.gz$`)
	shaRe     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	countryRe = regexp.MustCompile(`^[A-Z]{2}$`)
)

// Source は元の一覧の版。
type Source struct{ Dataset, Month, File, SHA256 string }

type row4 struct {
	start uint32
	asn   uint32
	cc    [2]byte
}

type row6 struct {
	hi, lo uint64
	asn    uint32
	cc     [2]byte
}

// Table は組織と国の表。nil の Table では何も引けない。
type Table struct {
	sources []Source // ASN、国の順
	names   map[uint32]string
	v4      []row4
	v6      []row6
}

// Sources は元の一覧の版 (ASN、国の順)。
func (t *Table) Sources() []Source {
	if t == nil {
		return nil
	}
	return slices.Clone(t.sources)
}

// Month は表の月の 1 日 (UTC の 0 時)。期限はこの日から数える。
func (t *Table) Month() time.Time {
	if t == nil || len(t.sources) == 0 {
		return time.Time{}
	}
	m, _ := time.Parse(monthLayout, t.sources[0].Month)
	return m
}

// Lookup は ip の組織 (会社名) と国。分からなければ空。IPv4 に写した IPv6 は IPv4 として引く。ゾーン付きの IP は引けない。
func (t *Table) Lookup(ip netip.Addr) (org, country string) {
	_, org, country = t.LookupASN(ip)
	return org, country
}

// LookupASN は Lookup に AS 番号 (分からなければ 0) を添える。
func (t *Table) LookupASN(ip netip.Addr) (asn uint32, org, country string) {
	if t == nil || !ip.IsValid() || ip.Zone() != "" {
		return 0, "", ""
	}
	ip = ip.Unmap()
	var cc [2]byte
	if ip.Is4() {
		x := num4(ip)
		i, ok := slices.BinarySearchFunc(t.v4, x, func(r row4, x uint32) int { return cmp.Compare(r.start, x) })
		if !ok {
			i--
		}
		if i < 0 {
			return 0, "", ""
		}
		asn, cc = t.v4[i].asn, t.v4[i].cc
	} else {
		hi, lo := num6(ip)
		i, ok := slices.BinarySearchFunc(t.v6, row6{hi: hi, lo: lo}, compare6)
		if !ok {
			i--
		}
		if i < 0 {
			return 0, "", ""
		}
		asn, cc = t.v6[i].asn, t.v6[i].cc
	}
	if cc != [2]byte{} {
		country = string(cc[:])
	}
	return asn, t.names[asn], country
}

func num4(a netip.Addr) uint32 { b := a.As4(); return binary.BigEndian.Uint32(b[:]) }

func num6(a netip.Addr) (hi, lo uint64) {
	b := a.As16()
	return binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])
}

func compare6(a, b row6) int {
	if c := cmp.Compare(a.hi, b.hi); c != 0 {
		return c
	}
	return cmp.Compare(a.lo, b.lo)
}

func (r row4) addr() netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], r.start)
	return netip.AddrFrom4(b)
}

func (r row6) addr() netip.Addr {
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], r.hi)
	binary.BigEndian.PutUint64(b[8:], r.lo)
	return netip.AddrFrom16(b)
}

// Counts は表の大きさ (build の増減の確かめと、人向けの行)。
type Counts struct {
	Names, Orgs, Countries, IPv4, IPv6 int
}

// Counts は AS の数・異なる会社名の数・国の数・範囲の行の数を返す。
func (t *Table) Counts() Counts {
	if t == nil {
		return Counts{}
	}
	orgs, ccs := map[string]bool{}, map[[2]byte]bool{}
	for _, n := range t.names {
		orgs[n] = true
	}
	for _, r := range t.v4 {
		ccs[r.cc] = true
	}
	for _, r := range t.v6 {
		ccs[r.cc] = true
	}
	delete(ccs, [2]byte{})
	return Counts{Names: len(t.names), Orgs: len(orgs), Countries: len(ccs), IPv4: len(t.v4), IPv6: len(t.v6)}
}

// allowedNameRune は会社名に残す文字か。Slack の装飾・言及、Markdown、HTML、URL の頭、端末の制御に使える文字 (< > @ # * _ ~ ` | [ ] : \ と制御・書式の文字) は残さない。
func allowedNameRune(r rune) bool {
	return r == ' ' || strings.ContainsRune(".,&'()/+-", r) || unicode.IsLetter(r) || unicode.IsMark(r) || unicode.IsDigit(r)
}

// CleanName は会社名を、残す文字だけにする (ほかは空白にして詰める)。長すぎれば切る。残る文字が無ければ空。
func CleanName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !allowedNameRune(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > maxNameRunes {
		s = strings.TrimSpace(string(r[:maxNameRunes]))
	}
	return s
}

// validName は表に書かれた会社名が、Build の書く形か。
func validName(s string) bool {
	if s == "" || !utf8.ValidString(s) || utf8.RuneCountInString(s) > maxNameTotal || strings.Join(strings.Fields(s), " ") != s {
		return false
	}
	for _, r := range s {
		if !allowedNameRune(r) {
			return false
		}
	}
	return true
}

// Write はまとめたファイルを書く (同じ表からは同じバイト。build の時刻は書かない)。
func (t *Table) Write(w io.Writer) error {
	bw := bufio.NewWriterSize(w, 1<<16)
	fmt.Fprintf(bw, "%s\n# %s\n", Header, Attribution)
	for _, s := range t.sources {
		fmt.Fprintf(bw, "#source\t%s\t%s\t%s\t%s\n", s.Dataset, s.Month, s.File, s.SHA256)
	}
	fmt.Fprintln(bw, "#names")
	ids := make([]uint32, 0, len(t.names))
	for n := range t.names {
		ids = append(ids, n)
	}
	slices.Sort(ids)
	for _, n := range ids {
		fmt.Fprintf(bw, "%d\t%s\n", n, t.names[n])
	}
	var b []byte
	row := func(a netip.Addr, asn uint32, cc [2]byte) {
		b = append(a.AppendTo(b[:0]), '\t')
		if asn != 0 {
			b = strconv.AppendUint(b, uint64(asn), 10)
		}
		b = append(b, '\t')
		if cc != [2]byte{} {
			b = append(b, cc[:]...)
		}
		_, _ = bw.Write(append(b, '\n')) // 失敗は Flush が返す
	}
	fmt.Fprintln(bw, "#ipv4")
	for _, r := range t.v4 {
		row(r.addr(), r.asn, r.cc)
	}
	fmt.Fprintln(bw, "#ipv6")
	for _, r := range t.v6 {
		row(r.addr(), r.asn, r.cc)
	}
	return bw.Flush()
}

func validSource(s Source, dataset string) error {
	m := fileRe.FindStringSubmatch(s.File)
	if s.Dataset != dataset || m == nil || m[1] != dataset || m[2] != s.Month || !shaRe.MatchString(s.SHA256) {
		return fmt.Errorf("want the source line of %s (dataset, month, file name as distributed, sha256)", dataset)
	}
	if _, err := time.Parse(monthLayout, s.Month); err != nil {
		return errors.New("month must be YYYY-MM")
	}
	return nil
}

// Parse はまとめたファイルを読む。形が違えば行の番号を付けたエラーを返す (値は写さない)。
func Parse(r io.Reader) (*Table, error) {
	sc := bufio.NewScanner(io.LimitReader(r, MaxBytes+1))
	sc.Buffer(make([]byte, 0, 1<<16), 1024)
	sc.Split(splitLF)
	t := &Table{names: map[uint32]string{}}
	var n, rows, read int
	var last uint32
	section := ""
	bad := func(msg string) (*Table, error) { return nil, fmt.Errorf("ip_orgs: line %d: %s", n, msg) }
	for sc.Scan() {
		n++
		line := sc.Text()
		if read += len(line) + 1; read > MaxBytes {
			return nil, fmt.Errorf("ip_orgs: larger than %d bytes", MaxBytes)
		}
		switch n {
		case 1:
			if line != Header {
				return bad(fmt.Sprintf("want %q (a file written by arata iporgs build)", Header))
			}
			continue
		case 2:
			if line != "# "+Attribution {
				return bad("want the attribution line that arata iporgs build writes")
			}
			continue
		case 3, 4:
			dataset := []string{DatasetASN, DatasetCountry}[n-3]
			f := strings.Split(line, "\t")
			if len(f) != 5 || f[0] != "#source" {
				return bad("want a source line with 5 tab-separated fields")
			}
			s := Source{Dataset: f[1], Month: f[2], File: f[3], SHA256: f[4]}
			if err := validSource(s, dataset); err != nil {
				return bad(err.Error())
			}
			if n == 4 && s.Month != t.sources[0].Month {
				return bad("the two sources must be of the same month")
			}
			t.sources = append(t.sources, s)
			continue
		}
		if strings.HasPrefix(line, "#") {
			want := map[string]string{"": "#names", "#names": "#ipv4", "#ipv4": "#ipv6"}[section]
			if want == "" || line != want {
				return bad("unexpected section line")
			}
			section = line
			continue
		}
		if rows++; rows > MaxRows {
			return nil, fmt.Errorf("ip_orgs: more than %d rows", MaxRows)
		}
		a, rest, ok := strings.Cut(line, "\t")
		if !ok {
			return bad("want tab-separated fields")
		}
		if section == "" {
			return bad("want #names")
		}
		if section == "#names" {
			id, ok := parseASN(a)
			if !ok || id <= last {
				return bad("AS numbers must be positive and ascending")
			}
			if !validName(rest) {
				return bad("the company name has a form that arata iporgs build does not write")
			}
			last = id
			t.names[id] = strings.Clone(rest)
			continue
		}
		as, cs, ok := strings.Cut(rest, "\t")
		if !ok {
			return bad("want <first IP><TAB><AS number><TAB><country>")
		}
		var asn uint32
		var cc [2]byte
		if as != "" {
			if asn, ok = parseASN(as); !ok || t.names[asn] == "" {
				return bad("the AS number has no name line")
			}
		}
		if cs != "" {
			if !countryRe.MatchString(cs) || cs == unknownCountry {
				return bad("the country must be two uppercase letters, or empty when unknown")
			}
			copy(cc[:], cs)
		}
		ip, err := netip.ParseAddr(a)
		if err != nil || ip.String() != a || ip.Is4In6() || ip.Zone() != "" || ip.Is4() != (section == "#ipv4") {
			return bad("not a canonical IP address of this section")
		}
		if ip.Is4() {
			r := row4{num4(ip), asn, cc}
			if k := len(t.v4); k > 0 && t.v4[k-1].start >= r.start {
				return bad("the ranges must be ascending")
			}
			t.v4 = append(t.v4, r)
			continue
		}
		hi, lo := num6(ip)
		r6 := row6{hi, lo, asn, cc}
		if k := len(t.v6); k > 0 && compare6(t.v6[k-1], r6) >= 0 {
			return bad("the ranges must be ascending")
		}
		t.v6 = append(t.v6, r6)
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, fmt.Errorf("ip_orgs: line %d: too long", n+1)
		}
		return nil, fmt.Errorf("ip_orgs: %w", err)
	}
	if section != "#ipv6" || len(t.names) == 0 || len(t.v4) == 0 || len(t.v6) == 0 {
		return nil, errors.New("ip_orgs: the file ends early (want #names, #ipv4 and #ipv6 with rows)")
	}
	return t, nil
}

// splitLF は LF だけで行を分ける (bufio.ScanLines は行の終わりの CR を黙って落とすので、書いた形と違うファイルを読めてしまう)。
func splitLF(data []byte, atEOF bool) (int, []byte, error) {
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		return i + 1, data[:i], nil
	}
	if atEOF && len(data) > 0 {
		return len(data), data, nil
	}
	return 0, nil, nil
}

// parseASN は正の AS 番号 (頭に 0 や符号の無い 10 進数)。
func parseASN(s string) (uint32, bool) {
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || n == 0 || s[0] == '0' || s[0] == '+' {
		return 0, false
	}
	return uint32(n), true
}

// SourceKey は、送り元 ip を「回線の会社」の単位にまとめた鍵 (ADR 0163 の 2 節)。AS の分かる送り元は "as<番号>"、分からない送り元は
// 塊 (IPv4 は /16、IPv6 は /32) の "net:<塊>"。引けない IP (ゾーン付きなど) と表の無いときは空。IP そのものは返さない。
func (t *Table) SourceKey(ip netip.Addr) string {
	if t == nil || !ip.IsValid() || ip.Zone() != "" {
		return ""
	}
	ip = ip.Unmap()
	if asn, _, _ := t.LookupASN(ip); asn != 0 {
		return "as" + strconv.FormatUint(uint64(asn), 10)
	}
	bits := 32
	if ip.Is4() {
		bits = 16
	}
	p, err := ip.Prefix(bits)
	if err != nil {
		return ""
	}
	return "net:" + p.String()
}
