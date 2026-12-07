package ipranges

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// MaxInputBytes は事業者の一覧 1 つの大きさの上限 (Azure の取った版で約 5MB。その 12 倍ほど)。
const MaxInputBytes = 64 << 20

// Input は利用者が手元に取った事業者の一覧 1 つ。Name は元のファイルの名前 (Azure は版の日付をここから取る)。
// Fetched は一覧を取った日 (YYYY-MM-DD)。版も日付も持たない一覧 (iCloud プライベートリレー。ADR 0104。Tor の出口。ADR 0107) にだけ要り、ほかの一覧に渡すとエラー。
type Input struct {
	Provider string
	Name     string
	Data     []byte
	Fetched  string
}

var azureNameRe = regexp.MustCompile(`^ServiceTags_Public_([0-9]{8})\.json$`)

// Build は一覧を読み、事業者ごとに取り出す範囲 (ADR 0095 の 1 節) を (事業者, リージョン) ごとにまとめた Table を作る。
// 同じ事業者を 2 つ渡すとエラー。読めない一覧が 1 つでもあれば、何も作らずにエラーを返す (取れない事業者を黙って落とさない)。
func Build(inputs []Input) (*Table, error) {
	if len(inputs) == 0 {
		return nil, errors.New("ipranges: no input (give at least one of --aws, --gcp, --azure, --oci, --icloud-relay, --tor-exit)")
	}
	var sources []Source
	var ranges []Range
	seen := map[string]bool{}
	for _, in := range inputs {
		if seen[in.Provider] {
			return nil, fmt.Errorf("ipranges: %s is given twice", in.Provider)
		}
		seen[in.Provider] = true
		s, rs, err := parseInput(in)
		if err != nil {
			return nil, fmt.Errorf("ipranges: %s (%s): %w", in.Provider, filepath.Base(in.Name), err)
		}
		if len(rs) == 0 {
			return nil, fmt.Errorf("ipranges: %s (%s): no ranges to take", in.Provider, filepath.Base(in.Name))
		}
		sum := sha256.Sum256(in.Data)
		s.Provider, s.File, s.SHA256 = in.Provider, filepath.Base(in.Name), hex.EncodeToString(sum[:])
		if err := validSource(s); err != nil {
			return nil, fmt.Errorf("ipranges: %s: %w", in.Provider, err)
		}
		sources = append(sources, s)
		ranges = append(ranges, mergeByRegion(in.Provider, rs)...)
	}
	return newTable(sources, ranges), nil
}

func parseInput(in Input) (Source, []Range, error) {
	if len(in.Data) > MaxInputBytes {
		return Source{}, nil, fmt.Errorf("larger than %d bytes", MaxInputBytes)
	}
	if in.Fetched != "" && in.Provider != ICloudRelay && in.Provider != TorExit {
		return Source{}, nil, errors.New("the fetched date is only for a list without a version (icloud_relay, tor_exit)")
	}
	switch in.Provider {
	case ICloudRelay:
		return parseICloudRelay(in.Fetched, in.Data)
	case TorExit:
		return parseTorExit(in.Fetched, in.Data)
	case AWS:
		return parseAWS(in.Data)
	case GCP:
		return parseGCP(in.Data)
	case Azure:
		return parseAzure(filepath.Base(in.Name), in.Data)
	case OCI:
		return parseOCI(in.Data)
	}
	return Source{}, nil, fmt.Errorf("unknown provider (want one of %s)", allProviders())
}

func decode(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(v); err != nil {
		return errors.New("not the JSON of the published list (was the download an error page?)")
	}
	return nil
}

// prefixOf は一覧の CIDR を読む (ホスト部は 0 にする)。ゾーン付き・IPv4 に写した IPv6 は読まない。
func prefixOf(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Addr().Is4In6() {
		return netip.Prefix{}, errors.New("a range is not a CIDR")
	}
	return p.Masked(), nil
}

func regionOf(s string) (string, error) {
	if !ValidRegion(s) {
		return "", errors.New("a region is not letters, digits, '.', '_' and '-'")
	}
	return s, nil
}

func dateOf(layouts []string, s string) (string, error) {
	for _, l := range layouts {
		if t, err := time.Parse(l, s); err == nil {
			return t.UTC().Format(time.DateOnly), nil
		}
	}
	return "", errors.New("the version time is not in the published format")
}

// parseAWS: service が AMAZON の行 (ほかのサービスの行は AMAZON に含まれる)。リージョンは region (GLOBAL はそのまま)。
func parseAWS(b []byte) (Source, []Range, error) {
	var v struct {
		SyncToken  string `json:"syncToken"`
		CreateDate string `json:"createDate"`
		Prefixes   []struct {
			IPPrefix string `json:"ip_prefix"`
			Region   string `json:"region"`
			Service  string `json:"service"`
		} `json:"prefixes"`
		IPv6Prefixes []struct {
			IPv6Prefix string `json:"ipv6_prefix"`
			Region     string `json:"region"`
			Service    string `json:"service"`
		} `json:"ipv6_prefixes"`
	}
	if err := decode(b, &v); err != nil {
		return Source{}, nil, err
	}
	date, err := dateOf([]string{"2006-01-02-15-04-05"}, v.CreateDate)
	if err != nil {
		return Source{}, nil, err
	}
	var rs []Range
	add := func(cidr, region, service string) error {
		if service != "AMAZON" {
			return nil
		}
		p, err := prefixOf(cidr)
		if err != nil {
			return err
		}
		r, err := regionOf(region)
		if err != nil {
			return err
		}
		rs = append(rs, Range{Provider: AWS, Region: r, Prefix: p})
		return nil
	}
	for _, x := range v.Prefixes {
		if err := add(x.IPPrefix, x.Region, x.Service); err != nil {
			return Source{}, nil, err
		}
	}
	for _, x := range v.IPv6Prefixes {
		if err := add(x.IPv6Prefix, x.Region, x.Service); err != nil {
			return Source{}, nil, err
		}
	}
	return Source{Version: "syncToken=" + v.SyncToken + " createDate=" + v.CreateDate, Date: date}, rs, nil
}

var fractionLayouts = []string{"2006-01-02T15:04:05.999999999", "2006-01-02T15:04:05", time.RFC3339Nano}

// parseGCP: cloud.json の全部。リージョンは scope。
func parseGCP(b []byte) (Source, []Range, error) {
	var v struct {
		SyncToken    string `json:"syncToken"`
		CreationTime string `json:"creationTime"`
		Prefixes     []struct {
			IPv4  string `json:"ipv4Prefix"`
			IPv6  string `json:"ipv6Prefix"`
			Scope string `json:"scope"`
		} `json:"prefixes"`
	}
	if err := decode(b, &v); err != nil {
		return Source{}, nil, err
	}
	date, err := dateOf(fractionLayouts, v.CreationTime)
	if err != nil {
		return Source{}, nil, err
	}
	var rs []Range
	for _, x := range v.Prefixes {
		cidr := x.IPv4
		if cidr == "" {
			cidr = x.IPv6
		}
		p, err := prefixOf(cidr)
		if err != nil {
			return Source{}, nil, err
		}
		r, err := regionOf(x.Scope)
		if err != nil {
			return Source{}, nil, err
		}
		rs = append(rs, Range{Provider: GCP, Region: r, Prefix: p})
	}
	return Source{Version: "syncToken=" + v.SyncToken + " creationTime=" + v.CreationTime, Date: date}, rs, nil
}

// parseAzure: AzureCloud の範囲。リージョンは、その範囲を含む AzureCloud.<region> のうち最も狭いものの properties.region (無ければ空)。
// 版の日は、ファイルの名前 ServiceTags_Public_YYYYMMDD.json の日付 (一覧の中に日付が無い。名前が違えばエラー)。
func parseAzure(name string, b []byte) (Source, []Range, error) {
	m := azureNameRe.FindStringSubmatch(name)
	if m == nil {
		return Source{}, nil, errors.New("the file name must be the published one, ServiceTags_Public_YYYYMMDD.json (the version date is taken from it)")
	}
	date, err := dateOf([]string{"20060102"}, m[1])
	if err != nil {
		return Source{}, nil, errors.New("the date in the file name ServiceTags_Public_YYYYMMDD.json is not a date")
	}
	var v struct {
		ChangeNumber json.Number `json:"changeNumber"`
		Values       []struct {
			Name       string `json:"name"`
			Properties struct {
				Region          string   `json:"region"`
				AddressPrefixes []string `json:"addressPrefixes"`
			} `json:"properties"`
		} `json:"values"`
	}
	if err := decode(b, &v); err != nil {
		return Source{}, nil, err
	}
	if _, err := strconv.ParseUint(string(v.ChangeNumber), 10, 64); err != nil {
		return Source{}, nil, errors.New("changeNumber is not a number")
	}
	var cloud []netip.Prefix
	var regional []Range
	found := false
	for _, x := range v.Values {
		switch {
		case x.Name == "AzureCloud":
			found = true
			for _, c := range x.Properties.AddressPrefixes {
				p, err := prefixOf(c)
				if err != nil {
					return Source{}, nil, err
				}
				cloud = append(cloud, p)
			}
		case len(x.Name) > len("AzureCloud.") && x.Name[:len("AzureCloud.")] == "AzureCloud.":
			r, err := regionOf(x.Properties.Region)
			if err != nil {
				return Source{}, nil, err
			}
			for _, c := range x.Properties.AddressPrefixes {
				p, err := prefixOf(c)
				if err != nil {
					return Source{}, nil, err
				}
				regional = append(regional, Range{Provider: Azure, Region: r, Prefix: p})
			}
		}
	}
	if !found {
		return Source{}, nil, errors.New("no AzureCloud service tag")
	}
	idx := newTable(nil, regional)
	rs := make([]Range, 0, len(cloud))
	for _, p := range cloud {
		region := ""
		if r, ok := idx.containing(p); ok {
			region = r.Region
		}
		rs = append(rs, Range{Provider: Azure, Region: region, Prefix: p})
	}
	return Source{Version: "changeNumber=" + string(v.ChangeNumber), Date: date}, rs, nil
}

// containing は p を含むクラウドの範囲 (p と同じか広い) のうち最も狭いもの。
func (t *Table) containing(p netip.Prefix) (Range, bool) {
	x := t.cloud
	lens := x.lens6
	if p.Addr().Is4() {
		lens = x.lens4
	}
	for _, bits := range lens {
		if bits > p.Bits() {
			continue
		}
		q, err := p.Addr().Prefix(bits)
		if err != nil {
			continue
		}
		if rs := x.byBits[q]; len(rs) > 0 {
			return rs[0], true
		}
	}
	return Range{}, false
}

// parseICloudRelay: iCloud プライベートリレーの出口の一覧 (egress-ip-ranges.csv。ADR 0104)。行は <CIDR>,<国>,<地域>,<都市>, の CSV で、見出しの行は無い。
// リージョンは国 (2 文字の符号。空もある)。地域と都市は使わない (同じ国の隣り合う範囲はまとめる)。
// 一覧の中に版も日付も無いので、版は取った日 (fetched=YYYY-MM-DD)、版の日も取った日 (doctor が古さを見る)。取った日は利用者が渡す。
func parseICloudRelay(fetched string, b []byte) (Source, []Range, error) {
	if !validDate(fetched) {
		return Source{}, nil, errors.New("give the date the list was fetched (YYYY-MM-DD; the list has no version or date in it)")
	}
	r := csv.NewReader(bytes.NewReader(b))
	r.FieldsPerRecord = -1
	r.ReuseRecord = true
	var rs []Range
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil || len(rec) < 2 {
			return Source{}, nil, errors.New("not the CSV of the published list (<cidr>,<country>,<region>,<city>,)")
		}
		p, err := prefixOf(strings.TrimSpace(rec[0]))
		if err != nil {
			return Source{}, nil, err
		}
		region, err := regionOf(strings.TrimSpace(rec[1]))
		if err != nil {
			return Source{}, nil, err
		}
		rs = append(rs, Range{Provider: ICloudRelay, Region: region, Prefix: p})
	}
	return Source{Version: "fetched=" + fetched, Date: fetched}, rs, nil
}

// parseTorExit: Tor の出口の一覧 (Tor Project の TorDNSEL の torbulkexitlist。ADR 0107)。1 行に 1 つの IP で、見出しも時刻も無い。
// IP は /32 (IPv6 は /128) の範囲にする (隣り合う出口は mergeByRegion がまとめる)。空の行は読み飛ばす。CIDR・ゾーン付き・IPv4 に写した IPv6 は読まない
// (公開の一覧の形と違う。取り違えた一覧を黙って読まない)。版は取った日 (fetched=YYYY-MM-DD)。出口は入れ替わるので、取り直しは中継と同じワークフローで行う。
func parseTorExit(fetched string, b []byte) (Source, []Range, error) {
	if !validDate(fetched) {
		return Source{}, nil, errors.New("give the date the list was fetched (YYYY-MM-DD; the list has no version or date in it)")
	}
	var rs []Range
	for i, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		a, err := netip.ParseAddr(line)
		if err != nil || a.Zone() != "" || a.Is4In6() {
			return Source{}, nil, fmt.Errorf("line %d: not the published list (one IP address per line)", i+1)
		}
		rs = append(rs, Range{Provider: TorExit, Prefix: netip.PrefixFrom(a, a.BitLen())})
	}
	return Source{Version: "fetched=" + fetched, Date: fetched}, rs, nil
}

// parseOCI: タグ OCI (利用者の VCN) の範囲だけ。リージョンは region。
func parseOCI(b []byte) (Source, []Range, error) {
	type cidr struct {
		CIDR string   `json:"cidr"`
		Tags []string `json:"tags"`
	}
	var v struct {
		LastUpdated string `json:"last_updated_timestamp"`
		Regions     []struct {
			Region    string `json:"region"`
			CIDRs     []cidr `json:"cidrs"`
			IPv6CIDRs []cidr `json:"ipv6_cidrs"`
		} `json:"regions"`
	}
	if err := decode(b, &v); err != nil {
		return Source{}, nil, err
	}
	date, err := dateOf(fractionLayouts, v.LastUpdated)
	if err != nil {
		return Source{}, nil, err
	}
	var rs []Range
	for _, reg := range v.Regions {
		r, err := regionOf(reg.Region)
		if err != nil {
			return Source{}, nil, err
		}
		for _, c := range append(slices.Clone(reg.CIDRs), reg.IPv6CIDRs...) {
			if !slices.Contains(c.Tags, "OCI") {
				continue
			}
			p, err := prefixOf(c.CIDR)
			if err != nil {
				return Source{}, nil, err
			}
			rs = append(rs, Range{Provider: OCI, Region: r, Prefix: p})
		}
	}
	return Source{Version: "last_updated_timestamp=" + v.LastUpdated, Date: date}, rs, nil
}

// mergeByRegion は 1 つの事業者の範囲を、リージョンごとにまとめる。
func mergeByRegion(provider string, rs []Range) []Range {
	byRegion := map[string][]netip.Prefix{}
	for _, r := range rs {
		byRegion[r.Region] = append(byRegion[r.Region], r.Prefix)
	}
	var out []Range
	for region, ps := range byRegion {
		for _, p := range merge(ps) {
			out = append(out, Range{Provider: provider, Region: region, Prefix: p})
		}
	}
	return out
}

// merge は範囲の集まりを、同じアドレスの集合を表す最も少ない CIDR にする (含まれる範囲を落とし、隣り合う同じ長さの範囲を 1 つにする)。
func merge(ps []netip.Prefix) []netip.Prefix {
	ps = slices.Clone(ps)
	for i := range ps {
		ps[i] = ps[i].Masked()
	}
	slices.SortFunc(ps, comparePrefix)
	var st []netip.Prefix
	for _, p := range ps {
		if n := len(st); n > 0 && st[n-1].Bits() <= p.Bits() && st[n-1].Contains(p.Addr()) {
			continue
		}
		st = append(st, p)
		for len(st) >= 2 {
			a, b := st[len(st)-2], st[len(st)-1]
			parent, ok := siblings(a, b)
			if !ok {
				break
			}
			st = append(st[:len(st)-2], parent)
			// 親が直前の範囲に含まれることは無い (並びの順で、直前の範囲は親より前で終わる)
		}
	}
	return st
}

// siblings は a と b が同じ親の 2 つの半分 (a が前) なら、その親を返す。
func siblings(a, b netip.Prefix) (netip.Prefix, bool) {
	if a.Bits() != b.Bits() || a.Bits() == 0 || a.Addr().Is4() != b.Addr().Is4() {
		return netip.Prefix{}, false
	}
	pa, err := a.Addr().Prefix(a.Bits() - 1)
	if err != nil || pa.Addr() != a.Addr() {
		return netip.Prefix{}, false
	}
	pb, err := b.Addr().Prefix(b.Bits() - 1)
	if err != nil || pb != pa {
		return netip.Prefix{}, false
	}
	return pa, true
}
