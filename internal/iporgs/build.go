package iporgs

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path"
	"slices"
	"strings"
)

// 元の一覧の上限 (2026 年 12 月版で、圧縮 7MB・展開 31MB・71 万行)。
const (
	MaxInputBytes    = 32 << 20
	maxExpandedBytes = 128 << 20
)

// unknownCountry は DB-IP が「分からない」範囲に書く国の符号。表には空で書く。
const unknownCountry = "ZZ"

// Input は手元に取った一覧 1 つ (配布のままの名前の .csv.gz)。
type Input struct {
	Name string // ファイルの名前 (月を取る)
	Data []byte
}

// span は元の一覧の 1 行 (範囲と値)。
type span[V comparable] struct {
	first, last netip.Addr
	v           V
}

// Build は ASN と国の一覧をまとめる。形 (順番・重なり・始点と終点の逆転・国の符号・2 つの月のずれ) が違えばエラー (値は写さない)。
func Build(asn, country Input) (*Table, error) {
	t := &Table{}
	asnSrc, asnRows, err := readInput(asn, DatasetASN, 4)
	if err != nil {
		return nil, err
	}
	ccSrc, ccRows, err := readInput(country, DatasetCountry, 3)
	if err != nil {
		return nil, err
	}
	if asnSrc.Month != ccSrc.Month {
		return nil, fmt.Errorf("iporgs: the two files are of different months (%s and %s)", asnSrc.Month, ccSrc.Month)
	}
	t.sources = []Source{asnSrc, ccSrc}

	raw := map[uint32]string{}
	asns, err := spans(DatasetASN, asnRows, func(f []string) (uint32, error) {
		if f[2] == "0" { // AS0 (RFC 7607) はどの組織でもない
			return 0, nil
		}
		n, ok := parseASN(f[2])
		if !ok {
			return 0, errors.New("the AS number is not a number")
		}
		if old, ok := raw[n]; ok && old != f[3] {
			return 0, errors.New("the same AS number has two company names")
		}
		raw[n] = f[3]
		return n, nil
	})
	if err != nil {
		return nil, err
	}
	ccs, err := spans(DatasetCountry, ccRows, func(f []string) ([2]byte, error) {
		var cc [2]byte
		if !countryRe.MatchString(f[2]) {
			return cc, errors.New("the country is not two uppercase letters")
		}
		if f[2] != unknownCountry {
			copy(cc[:], f[2])
		}
		return cc, nil
	})
	if err != nil {
		return nil, err
	}
	if t.names, err = cleanNames(raw); err != nil {
		return nil, err
	}
	for _, v4 := range []bool{true, false} {
		fuse(asns[v4], ccs[v4], func(a netip.Addr, asn uint32, cc [2]byte) {
			if v4 {
				t.v4 = append(t.v4, row4{num4(a), asn, cc})
				return
			}
			hi, lo := num6(a)
			t.v6 = append(t.v6, row6{hi, lo, asn, cc})
		})
	}
	if len(t.v4) == 0 || len(t.v6) == 0 || len(t.names) == 0 {
		return nil, errors.New("iporgs: the files have no IPv4 ranges, no IPv6 ranges, or no companies")
	}
	if n := len(t.v4) + len(t.v6) + len(t.names); n > MaxRows {
		return nil, fmt.Errorf("iporgs: the merged table has more than %d rows", MaxRows)
	}
	return t, nil
}

// readInput は一覧を展開して CSV の行にする。
func readInput(in Input, dataset string, fields int) (Source, [][]string, error) {
	name := path.Base(strings.ReplaceAll(in.Name, `\`, "/"))
	m := fileRe.FindStringSubmatch(name)
	if m == nil || m[1] != dataset {
		return Source{}, nil, fmt.Errorf("iporgs: the file name must be %s-YYYY-MM.csv.gz, as distributed (the month is taken from it)", dataset)
	}
	sum := sha256.Sum256(in.Data)
	src := Source{Dataset: dataset, Month: m[2], File: name, SHA256: hex.EncodeToString(sum[:])}
	if err := validSource(src, dataset); err != nil {
		return Source{}, nil, fmt.Errorf("iporgs: %s: %w", dataset, err)
	}
	if len(in.Data) > MaxInputBytes {
		return Source{}, nil, fmt.Errorf("iporgs: %s: larger than %d bytes", dataset, MaxInputBytes)
	}
	z, err := gzip.NewReader(bytes.NewReader(in.Data))
	if err != nil {
		return Source{}, nil, fmt.Errorf("iporgs: %s: not a gzip file: %w", dataset, err)
	}
	lr := &io.LimitedReader{R: z, N: maxExpandedBytes + 1}
	r := csv.NewReader(lr)
	r.FieldsPerRecord = fields
	var rows [][]string
	for {
		f, err := r.Read()
		if lr.N <= 0 {
			return Source{}, nil, fmt.Errorf("iporgs: %s: larger than %d bytes when expanded", dataset, maxExpandedBytes)
		}
		if errors.Is(err, io.EOF) {
			return src, rows, nil
		}
		if err != nil {
			line := 0
			var pe *csv.ParseError
			if errors.As(err, &pe) {
				line, err = pe.Line, pe.Err
			}
			return Source{}, nil, fmt.Errorf("iporgs: %s: line %d: %w", dataset, line, err)
		}
		if len(rows) == MaxRows {
			return Source{}, nil, fmt.Errorf("iporgs: %s: more than %d rows", dataset, MaxRows)
		}
		rows = append(rows, f)
	}
}

// spans は行を IPv4 (true) と IPv6 (false) の範囲にする。それぞれの中で、昇順で重ならないことを確かめる。
func spans[V comparable](dataset string, rows [][]string, value func([]string) (V, error)) (map[bool][]span[V], error) {
	out := map[bool][]span[V]{}
	for i, f := range rows {
		bad := func(msg string) error { return fmt.Errorf("iporgs: %s: row %d: %s", dataset, i+1, msg) }
		a, err1 := netip.ParseAddr(f[0])
		b, err2 := netip.ParseAddr(f[1])
		if err1 != nil || err2 != nil || a.Is4() != b.Is4() || a.Zone() != "" || b.Zone() != "" || a.Is4In6() || b.Is4In6() {
			return nil, bad("the first two fields must be IP addresses of the same family")
		}
		if b.Less(a) {
			return nil, bad("the last IP is before the first IP")
		}
		l := out[a.Is4()]
		if len(l) > 0 && !l[len(l)-1].last.Less(a) {
			return nil, bad("the ranges overlap or are not ascending")
		}
		v, err := value(f)
		if err != nil {
			return nil, bad(err.Error())
		}
		out[a.Is4()] = append(l, span[V]{a, b, v})
	}
	return out, nil
}

// edge は値の変わる始点。
type edge[V comparable] struct {
	at netip.Addr
	v  V
}

// edges は範囲を、値の変わる始点の並びにする (範囲の間の隙間は V のゼロ値 = 分からない)。
func edges[V comparable](l []span[V]) []edge[V] {
	var out []edge[V]
	var zero, cur V
	put := func(a netip.Addr, v V) {
		if v != cur {
			out, cur = append(out, edge[V]{a, v}), v
		}
	}
	var next netip.Addr // 前の範囲の次の IP (最後の IP まで行けば無効)
	for _, s := range l {
		if next.IsValid() && next.Less(s.first) {
			put(next, zero)
		}
		put(s.first, s.v)
		next = s.last.Next()
	}
	if next.IsValid() {
		put(next, zero)
	}
	return out
}

// fuse は組織と国の範囲を 1 本にまとめ、どちらかが変わる始点ごとに row を呼ぶ。
func fuse(asns []span[uint32], ccs []span[[2]byte], row func(netip.Addr, uint32, [2]byte)) {
	x, y := edges(asns), edges(ccs)
	var asn uint32
	var cc [2]byte
	for len(x) > 0 || len(y) > 0 {
		var at netip.Addr
		if len(y) == 0 || len(x) > 0 && !y[0].at.Less(x[0].at) {
			at = x[0].at
		} else {
			at = y[0].at
		}
		if len(x) > 0 && x[0].at == at {
			asn, x = x[0].v, x[1:]
		}
		if len(y) > 0 && y[0].at == at {
			cc, y = y[0].v, y[1:]
		}
		row(at, asn, cc)
	}
}

// cleanNames は AS ごとの会社名を CleanName の形にする。違う名前が同じ形になったら、区別の印 " (AS<番号>)" を付ける (組織を少なく数えない)。
func cleanNames(raw map[uint32]string) (map[uint32]string, error) {
	ids := make([]uint32, 0, len(raw))
	for n := range raw {
		ids = append(ids, n)
	}
	slices.Sort(ids)
	final := map[string]string{} // 元の名前 → 書く名前
	owner := map[string]string{} // 書く名前 → 元の名前
	// 直さなくてよい名前を先に決める (直した名前が、ほかの会社の本当の名前を取らない)
	for _, pass := range []bool{true, false} {
		for _, n := range ids {
			s := raw[n]
			c := CleanName(s)
			if _, done := final[s]; done || (c == s) != pass {
				continue
			}
			if c == "" {
				c = fmt.Sprintf("AS%d", n)
			}
			if _, taken := owner[c]; taken {
				c = fmt.Sprintf("%s (AS%d)", c, n)
			}
			if _, taken := owner[c]; taken || !validName(c) {
				return nil, fmt.Errorf("iporgs: cannot give AS%d a distinct company name", n)
			}
			final[s], owner[c] = c, s
		}
	}
	out := make(map[uint32]string, len(raw))
	for n, s := range raw {
		out[n] = final[s]
	}
	return out, nil
}
