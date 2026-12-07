// Package ipranges はクラウドの事業者の IP の範囲 (ADR 0095) と中継の出口 (ADR 0104) と匿名のネットワークの出口 (ADR 0107) を扱う。
// 利用者が手元に取った事業者の一覧 (AWS・Google Cloud・Azure・OCI、iCloud プライベートリレー) を 1 つのファイルにまとめ (Build・Write)、
// そのファイルを読み (Parse)、IP を最も狭く当たる範囲で引く (クラウドは Lookup、中継は LookupRelay、匿名は LookupAnonymous)。arata はどの一覧も同梱せず、取りにも行かない。
//
// まとめたファイルの形 (UTF-8、行は LF):
//
//	# arata ip_ranges 1
//	#source<TAB><事業者><TAB><元の版><TAB><元の版の日 YYYY-MM-DD><TAB><元のファイルの名前><TAB><元のファイルの SHA-256>
//	<事業者><TAB><リージョン><TAB><CIDR>
//
// 決定 (ADR 0095 の 2 節の実装):
//   - 範囲は (事業者, リージョン) ごとにまとめる (含まれる範囲を落とし、隣り合う範囲を 1 つにする)。リージョンが違えばまとめない
//   - 行は事業者・リージョン・範囲の順に並べる。build の時刻は書かない (同じ一覧からは同じバイト列になり、取り直しで差分が無ければ PR が要らない)
//   - 読むファイルは利用者のリポジトリの物 (信用できない入力)。CIDR は正規の形 (netip の String と同じ、ホスト部が 0) だけを受け、
//     事業者は Providers・RelayProviders・AnonymousProviders のどれか、リージョンは英数字と . _ - だけ。形が違えば読まない (config check の error)
//   - 中継の出口 (ADR 0104) は同じファイルに、同じ行の形で入れる (事業者の名前で種類が分かる)。引くときはクラウドと中継を分ける:
//     クラウドの範囲を引く所 (rate_limited_ip の cloud など) に中継の出口が混ざらず、中継の出口を引く所にクラウドが混ざらない
//   - 匿名のネットワークの出口 (ADR 0107。Tor の出口) も同じファイルに同じ行の形で入れ、種類ごとの索引で別に引く (クラウド・中継とも混ざらない)
package ipranges

import (
	"bufio"
	"cmp"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
)

// 事業者の名前 (data の cloud.provider)。
const (
	AWS   = "aws"
	GCP   = "gcp"
	Azure = "azure"
	OCI   = "oci"
)

// ICloudRelay は iCloud プライベートリレーの出口 (ADR 0104。data の relay.provider)。
const ICloudRelay = "icloud_relay"

// TorExit は Tor の出口 (ADR 0107。data の anonymous.provider)。
const TorExit = "tor_exit"

// Providers は受け付けるクラウドの事業者 (名前の順)。
var Providers = []string{AWS, Azure, GCP, OCI}

// RelayProviders は受け付ける中継の事業者 (名前の順。ADR 0104)。
var RelayProviders = []string{ICloudRelay}

// AnonymousProviders は受け付ける匿名のネットワークの事業者 (名前の順。ADR 0107)。
var AnonymousProviders = []string{TorExit}

// IsRelay は p が中継の事業者か。
func IsRelay(p string) bool { return slices.Contains(RelayProviders, p) }

// IsAnonymous は p が匿名のネットワークの事業者か。
func IsAnonymous(p string) bool { return slices.Contains(AnonymousProviders, p) }

// isCloud は p がクラウドの事業者か。
func isCloud(p string) bool { return slices.Contains(Providers, p) }

func allProviders() string {
	return strings.Join(append(append(slices.Clone(Providers), RelayProviders...), AnonymousProviders...), ", ")
}

// Header はまとめたファイルの 1 行目 (形の版)。
const Header = "# arata ip_ranges 1"

const sourcePrefix = "#source\t"

// MaxBytes は読むファイルの大きさの上限 (取った版で 1 万 6 千行・約 600KB。その 50 倍)。
const MaxBytes = 32 << 20

var (
	regionRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	versionRe = regexp.MustCompile(`^[\x21-\x7e]+( [\x21-\x7e]+)*$`)
	fileRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	shaRe     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Range は 1 つの範囲。
type Range struct {
	Provider string
	Region   string // 空はリージョンが分からない範囲 (Azure で AzureCloud.<region> に無いもの)
	Prefix   netip.Prefix
}

// Source は事業者ごとの元の一覧の版。
type Source struct {
	Provider string
	// Version は元の一覧の版 (AWS は syncToken と createDate、Google Cloud は syncToken と creationTime、Azure は changeNumber、
	// OCI は last_updated_timestamp。key=value を空白で区切る)。
	Version string
	// Date は元の一覧の版の日 (UTC、YYYY-MM-DD。Azure はファイルの名前の日付)。doctor が古さを見る。
	Date   string
	File   string
	SHA256 string
}

// Table はまとめた範囲の一覧。nil の Table は何にも当たらない。
type Table struct {
	sources []Source
	ranges  []Range
	// cloud はクラウドの事業者の範囲の索引、relay は中継の出口の索引 (ADR 0104)、anon は匿名のネットワークの出口の索引 (ADR 0107)
	cloud, relay, anon *index
}

// index は引くための索引。byBits は範囲の長さごとの、ホスト部を 0 にした範囲 → その範囲の行 (事業者の名前の順)。lens は長さの降順 (IPv4 と IPv6 で別)
type index struct {
	byBits       map[netip.Prefix][]Range
	lens4, lens6 []int
}

// Sources は事業者ごとの版 (事業者の名前の順)。
func (t *Table) Sources() []Source {
	if t == nil {
		return nil
	}
	return slices.Clone(t.sources)
}

// Ranges は範囲の全部 (事業者・リージョン・範囲の順)。
func (t *Table) Ranges() []Range {
	if t == nil {
		return nil
	}
	return slices.Clone(t.ranges)
}

func validProvider(p string) bool { return isCloud(p) || IsRelay(p) || IsAnonymous(p) }

// ValidRegion はリージョンの形 (空か、英数字で始まり英数字と . _ - の 64 文字まで)。
func ValidRegion(r string) bool { return r == "" || regionRe.MatchString(r) }

func compareRange(a, b Range) int {
	if c := cmp.Compare(a.Provider, b.Provider); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Region, b.Region); c != 0 {
		return c
	}
	return comparePrefix(a.Prefix, b.Prefix)
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return cmp.Compare(a.Bits(), b.Bits())
}

// newTable は並べ替えて引くための索引を作る。sources と ranges は検査済みのもの。
func newTable(sources []Source, ranges []Range) *Table {
	slices.SortFunc(sources, func(a, b Source) int { return cmp.Compare(a.Provider, b.Provider) })
	slices.SortFunc(ranges, compareRange)
	ranges = slices.CompactFunc(ranges, func(a, b Range) bool { return compareRange(a, b) == 0 })
	var cloud, relay, anon []Range
	for _, r := range ranges {
		switch {
		case IsRelay(r.Provider):
			relay = append(relay, r)
		case IsAnonymous(r.Provider):
			anon = append(anon, r)
		default:
			cloud = append(cloud, r)
		}
	}
	return &Table{sources: sources, ranges: ranges, cloud: newIndex(cloud), relay: newIndex(relay), anon: newIndex(anon)}
}

func newIndex(ranges []Range) *index {
	x := &index{byBits: map[netip.Prefix][]Range{}}
	seen4, seen6 := map[int]bool{}, map[int]bool{}
	for _, r := range ranges {
		x.byBits[r.Prefix] = append(x.byBits[r.Prefix], r)
		if r.Prefix.Addr().Is4() {
			if !seen4[r.Prefix.Bits()] {
				seen4[r.Prefix.Bits()] = true
				x.lens4 = append(x.lens4, r.Prefix.Bits())
			}
		} else if !seen6[r.Prefix.Bits()] {
			seen6[r.Prefix.Bits()] = true
			x.lens6 = append(x.lens6, r.Prefix.Bits())
		}
	}
	desc := func(a, b int) int { return cmp.Compare(b, a) }
	slices.SortFunc(x.lens4, desc)
	slices.SortFunc(x.lens6, desc)
	return x
}

// Lookup は ip を含むクラウドの事業者の範囲のうち最も狭いものを返す (中継の出口は見ない。LookupRelay)。
// 同じ広さなら事業者の名前の順で先のもの (同じ事業者ならリージョンの順)。IPv4 に写した IPv6 は IPv4 として引く。ゾーン付きの IP は当たらない。
func (t *Table) Lookup(ip netip.Addr) (Range, bool) {
	if t == nil {
		return Range{}, false
	}
	return t.cloud.lookup(ip)
}

// LookupString は Lookup の文字列版 (読めない IP は当たらない)。
func (t *Table) LookupString(ip string) (Range, bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return Range{}, false
	}
	return t.Lookup(a)
}

// LookupRelay は ip を含む中継の出口の範囲 (ADR 0104) のうち最も狭いものを返す (クラウドの範囲は見ない)。規則は Lookup と同じ。
func (t *Table) LookupRelay(ip netip.Addr) (Range, bool) {
	if t == nil {
		return Range{}, false
	}
	return t.relay.lookup(ip)
}

// LookupRelayString は LookupRelay の文字列版 (読めない IP は当たらない)。
func (t *Table) LookupRelayString(ip string) (Range, bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return Range{}, false
	}
	return t.LookupRelay(a)
}

// LookupAnonymous は ip を含む匿名のネットワークの出口の範囲 (ADR 0107) のうち最も狭いものを返す (クラウド・中継の範囲は見ない)。規則は Lookup と同じ。
func (t *Table) LookupAnonymous(ip netip.Addr) (Range, bool) {
	if t == nil {
		return Range{}, false
	}
	return t.anon.lookup(ip)
}

// LookupAnonymousString は LookupAnonymous の文字列版 (読めない IP は当たらない)。
func (t *Table) LookupAnonymousString(ip string) (Range, bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return Range{}, false
	}
	return t.LookupAnonymous(a)
}

// HasAnonymous は匿名のネットワークの出口の一覧を持つか (持たないなら、X の anonymous は使えない。coverage.notes に出す)。
func (t *Table) HasAnonymous() bool {
	if t == nil {
		return false
	}
	for _, s := range t.sources {
		if IsAnonymous(s.Provider) {
			return true
		}
	}
	return false
}

// HasRelay は中継の出口の一覧を持つか (持たないなら、中継をまとめる設定は何もしない。coverage.notes に出す)。
func (t *Table) HasRelay() bool {
	if t == nil {
		return false
	}
	for _, s := range t.sources {
		if IsRelay(s.Provider) {
			return true
		}
	}
	return false
}

func (x *index) lookup(ip netip.Addr) (Range, bool) {
	if x == nil || !ip.IsValid() || ip.Zone() != "" {
		return Range{}, false
	}
	ip = ip.Unmap()
	lens := x.lens6
	if ip.Is4() {
		lens = x.lens4
	}
	for _, bits := range lens {
		p, err := ip.Prefix(bits)
		if err != nil {
			continue
		}
		if rs := x.byBits[p]; len(rs) > 0 {
			return rs[0], true
		}
	}
	return Range{}, false
}

// Overlapping は p と重なるクラウドの事業者の範囲 (p を含むものと p に含まれるもの) を、事業者・リージョン・範囲の順で返す。
// 中継の出口は返さない (shared_sources に中継の出口を書くのは、人の多い送信元として筋が通る。ADR 0104)。匿名のネットワークの出口も返さない (ADR 0107)。
func (t *Table) Overlapping(p netip.Prefix) []Range {
	if t == nil || !p.IsValid() {
		return nil
	}
	p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked()
	if !p.IsValid() {
		return nil
	}
	var out []Range
	for _, r := range t.ranges {
		if isCloud(r.Provider) && r.Prefix.Overlaps(p) {
			out = append(out, r)
		}
	}
	return out
}

// Oldest は版の日が最も古い事業者と、その日 (UTC の 0 時)。版が無ければゼロ値。
func (t *Table) Oldest() (Source, time.Time) {
	var best Source
	var at time.Time
	if t == nil {
		return best, at
	}
	for _, s := range t.sources {
		d, err := time.Parse(time.DateOnly, s.Date)
		if err != nil {
			continue
		}
		if at.IsZero() || d.Before(at) {
			best, at = s, d
		}
	}
	return best, at
}

// Write はまとめたファイルを書く。
func (t *Table) Write(w io.Writer) error {
	bw := bufio.NewWriter(w)
	fmt.Fprintln(bw, Header)
	for _, s := range t.sources {
		fmt.Fprintf(bw, "%s%s\t%s\t%s\t%s\t%s\n", sourcePrefix, s.Provider, s.Version, s.Date, s.File, s.SHA256)
	}
	for _, r := range t.ranges {
		fmt.Fprintf(bw, "%s\t%s\t%s\n", r.Provider, r.Region, r.Prefix)
	}
	return bw.Flush()
}

func validSource(s Source) error {
	switch {
	case !validProvider(s.Provider):
		return fmt.Errorf("unknown provider (want one of %s)", allProviders())
	case !versionRe.MatchString(s.Version) || len(s.Version) > 256:
		return errors.New("version must be printable ASCII without tabs (256 bytes at most)")
	case !validDate(s.Date):
		return errors.New("date must be YYYY-MM-DD")
	case !fileRe.MatchString(s.File):
		return errors.New("file name must be letters, digits, '.', '_' and '-'")
	case !shaRe.MatchString(s.SHA256):
		return errors.New("sha256 must be 64 lowercase hex digits")
	}
	return nil
}

func validDate(d string) bool {
	_, err := time.Parse(time.DateOnly, d)
	return err == nil
}

// Parse はまとめたファイルを読む。形が違えば行の番号を付けたエラーを返す (値は写さない)。
func Parse(r io.Reader) (*Table, error) {
	sc := bufio.NewScanner(io.LimitReader(r, MaxBytes+1))
	sc.Buffer(make([]byte, 0, 4096), 4096)
	var (
		sources []Source
		ranges  []Range
		seen    = map[string]bool{}
		n       int
		read    int
	)
	for sc.Scan() {
		n++
		line := sc.Text()
		read += len(line) + 1
		if read > MaxBytes {
			return nil, fmt.Errorf("ip_ranges: larger than %d bytes", MaxBytes)
		}
		if n == 1 {
			if line != Header {
				return nil, fmt.Errorf("ip_ranges: line 1: want %q (a file written by arata ipranges build)", Header)
			}
			continue
		}
		if strings.HasPrefix(line, "#") {
			rest, ok := strings.CutPrefix(line, sourcePrefix)
			if !ok {
				return nil, fmt.Errorf("ip_ranges: line %d: unknown comment line", n)
			}
			f := strings.Split(rest, "\t")
			if len(f) != 5 {
				return nil, fmt.Errorf("ip_ranges: line %d: a source line has 6 tab-separated fields", n)
			}
			s := Source{Provider: f[0], Version: f[1], Date: f[2], File: f[3], SHA256: f[4]}
			if err := validSource(s); err != nil {
				return nil, fmt.Errorf("ip_ranges: line %d: %w", n, err)
			}
			if seen[s.Provider] {
				return nil, fmt.Errorf("ip_ranges: line %d: provider %s has two source lines", n, s.Provider)
			}
			seen[s.Provider] = true
			sources = append(sources, s)
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 3 {
			return nil, fmt.Errorf("ip_ranges: line %d: want <provider><TAB><region><TAB><cidr>", n)
		}
		if !validProvider(f[0]) {
			return nil, fmt.Errorf("ip_ranges: line %d: unknown provider (want one of %s)", n, allProviders())
		}
		if !seen[f[0]] {
			return nil, fmt.Errorf("ip_ranges: line %d: provider %s has no source line before it", n, f[0])
		}
		if !ValidRegion(f[1]) {
			return nil, fmt.Errorf("ip_ranges: line %d: region must be letters, digits, '.', '_' and '-'", n)
		}
		p, err := netip.ParsePrefix(f[2])
		if err != nil || p != p.Masked() || p.String() != f[2] || p.Addr().Is4In6() {
			return nil, fmt.Errorf("ip_ranges: line %d: not a canonical CIDR (host bits zero, lowercase, as arata ipranges build writes)", n)
		}
		ranges = append(ranges, Range{Provider: f[0], Region: f[1], Prefix: p})
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, fmt.Errorf("ip_ranges: line %d: too long", n+1)
		}
		return nil, fmt.Errorf("ip_ranges: %w", err)
	}
	if n == 0 {
		return nil, errors.New("ip_ranges: empty file")
	}
	if len(sources) == 0 {
		return nil, errors.New("ip_ranges: no source lines (a file written by arata ipranges build has one per provider)")
	}
	return newTable(sources, ranges), nil
}
