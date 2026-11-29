package ipranges

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func readTestdata(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func allInputs(t *testing.T) []Input {
	t.Helper()
	return []Input{
		{Provider: AWS, Name: "ip-ranges.json", Data: readTestdata(t, "ip-ranges.json")},
		{Provider: GCP, Name: "cloud.json", Data: readTestdata(t, "cloud.json")},
		{Provider: Azure, Name: "ServiceTags_Public_20261116.json", Data: readTestdata(t, "ServiceTags_Public_20261116.json")},
		{Provider: OCI, Name: "public_ip_ranges.json", Data: readTestdata(t, "public_ip_ranges.json")},
	}
}

func lines(rs []Range) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.Provider + " " + r.Region + " " + r.Prefix.String()
	}
	return out
}

func TestBuildPerProvider(t *testing.T) {
	tb, err := Build(allInputs(t))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		// AWS: service AMAZON だけ。同じリージョンの隣り合う範囲はまとめる (192.0.2.0/25 + 192.0.2.128/25)。EC2・S3 の行は AMAZON に含まれるので読まない
		"aws GLOBAL 198.51.100.0/24",
		"aws ap-northeast-1 192.0.2.0/24",
		"aws ap-northeast-1 2001:db8:a::/48",
		"aws us-east-1 198.51.100.0/28",
		// Azure: AzureCloud の範囲。リージョンは含む AzureCloud.<region> (無ければ空)。隣り合っても、リージョンが違えばまとめない
		"azure  198.51.100.0/27",
		"azure  203.0.113.192/26",
		"azure japaneast 203.0.113.128/26",
		"azure japaneast 2001:db8:c::/48",
		// Google Cloud: cloud.json の全部。リージョンは scope
		"gcp asia-northeast1 203.0.113.64/26",
		"gcp us-central1 2001:db8:b::/48",
		// OCI: タグ OCI だけ (OSN・OBJECT_STORAGE は読まない)
		"oci ap-tokyo-1 192.0.2.0/27",
		"oci ap-tokyo-1 2001:db8:d::/48",
	}
	if got := lines(tb.Ranges()); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("ranges:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	src := map[string]Source{}
	for _, s := range tb.Sources() {
		src[s.Provider] = s
	}
	for p, w := range map[string]struct{ version, date, file string }{
		AWS:   {"syncToken=1700000001 createDate=2026-11-20-01-02-03", "2026-11-20", "ip-ranges.json"},
		GCP:   {"syncToken=1700000002000 creationTime=2026-11-21T04:05:06.123456", "2026-11-21", "cloud.json"},
		Azure: {"changeNumber=400", "2026-11-16", "ServiceTags_Public_20261116.json"},
		OCI:   {"last_updated_timestamp=2026-11-22T07:08:09.654321", "2026-11-22", "public_ip_ranges.json"},
	} {
		s := src[p]
		if s.Version != w.version || s.Date != w.date || s.File != w.file || len(s.SHA256) != 64 {
			t.Errorf("%s: source %+v, want %+v", p, s, w)
		}
	}
}

func TestBuildSomeProviders(t *testing.T) {
	in := allInputs(t)
	tb, err := Build([]Input{in[1]})
	if err != nil {
		t.Fatal(err)
	}
	if len(tb.Sources()) != 1 || tb.Sources()[0].Provider != GCP {
		t.Fatalf("sources %+v", tb.Sources())
	}
	if _, err := Build(nil); err == nil {
		t.Fatal("no inputs must fail")
	}
	if _, err := Build([]Input{in[0], in[0]}); err == nil {
		t.Fatal("the same provider twice must fail")
	}
}

func TestBuildRejects(t *testing.T) {
	az := readTestdata(t, "ServiceTags_Public_20261116.json")
	for name, in := range map[string]Input{
		"azure file name without the date": {Provider: Azure, Name: "azure.json", Data: az},
		"azure file name with a bad date":  {Provider: Azure, Name: "ServiceTags_Public_20261345.json", Data: az},
		"not json":                         {Provider: AWS, Name: "ip-ranges.json", Data: []byte("<html>302 Found</html>")},
		"aws without prefixes":             {Provider: AWS, Name: "ip-ranges.json", Data: []byte(`{"syncToken":"1","createDate":"2026-11-20-01-02-03"}`)},
		"aws bad prefix":                   {Provider: AWS, Name: "ip-ranges.json", Data: []byte(`{"syncToken":"1","createDate":"2026-11-20-01-02-03","prefixes":[{"ip_prefix":"192.0.2.0/33","region":"x","service":"AMAZON"}]}`)},
		"aws bad region":                   {Provider: AWS, Name: "ip-ranges.json", Data: []byte(`{"syncToken":"1","createDate":"2026-11-20-01-02-03","prefixes":[{"ip_prefix":"192.0.2.0/24","region":"a\tb","service":"AMAZON"}]}`)},
		"aws bad date":                     {Provider: AWS, Name: "ip-ranges.json", Data: []byte(`{"syncToken":"1","createDate":"yesterday","prefixes":[{"ip_prefix":"192.0.2.0/24","region":"x","service":"AMAZON"}]}`)},
		"gcp no ranges":                    {Provider: GCP, Name: "cloud.json", Data: []byte(`{"syncToken":"1","creationTime":"2026-11-21T04:05:06","prefixes":[]}`)},
		"azure without AzureCloud":         {Provider: Azure, Name: "ServiceTags_Public_20261116.json", Data: []byte(`{"changeNumber":1,"values":[]}`)},
		"oci bad timestamp":                {Provider: OCI, Name: "x.json", Data: []byte(`{"last_updated_timestamp":"","regions":[{"region":"r","cidrs":[{"cidr":"192.0.2.0/24","tags":["OCI"]}]}]}`)},
		"unknown provider":                 {Provider: "cdn", Name: "x.json", Data: []byte(`{}`)},
		"version with a tab":               {Provider: AWS, Name: "ip-ranges.json", Data: []byte(`{"syncToken":"1\t2","createDate":"2026-11-20-01-02-03","prefixes":[{"ip_prefix":"192.0.2.0/24","region":"x","service":"AMAZON"}]}`)},
	} {
		if _, err := Build([]Input{in}); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestWriteParseRoundTrip(t *testing.T) {
	tb, err := Build(allInputs(t))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := tb.Write(&buf); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(buf.String(), Header+"\n") {
		t.Fatalf("header: %q", buf.String()[:40])
	}
	got, err := Parse(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	var again bytes.Buffer
	if err := got.Write(&again); err != nil {
		t.Fatal(err)
	}
	if again.String() != buf.String() {
		t.Fatalf("round trip differs:\n%s\n---\n%s", buf.String(), again.String())
	}
	// 同じ入力からは同じバイト列 (取り直しで差分が出なければ PR を作らない)
	tb2, _ := Build(allInputs(t))
	var buf2 bytes.Buffer
	_ = tb2.Write(&buf2)
	if buf2.String() != buf.String() {
		t.Fatal("build is not deterministic")
	}
}

func TestParseRejects(t *testing.T) {
	sha := strings.Repeat("a", 64)
	src := "#source\taws\tsyncToken=1\t2026-11-20\tip-ranges.json\t" + sha + "\n"
	for name, body := range map[string]string{
		"empty":                   "",
		"no header":               src + "aws\tx\t192.0.2.0/24\n",
		"other version":           "# arata ip_ranges 2\n" + src,
		"unknown provider":        Header + "\n" + src + "cdn\tx\t192.0.2.0/24\n",
		"provider without source": Header + "\n" + src + "gcp\tx\t192.0.2.0/24\n",
		"not masked":              Header + "\n" + src + "aws\tx\t192.0.2.1/24\n",
		"not canonical":           Header + "\n" + src + "aws\tx\t2001:DB8::/32\n",
		"bad prefix":              Header + "\n" + src + "aws\tx\t192.0.2.0\n",
		"bad region":              Header + "\n" + src + "aws\tx y\t192.0.2.0/24\n",
		"two columns":             Header + "\n" + src + "aws\t192.0.2.0/24\n",
		"source twice":            Header + "\n" + src + src,
		"bad sha":                 Header + "\n#source\taws\tsyncToken=1\t2026-11-20\tip-ranges.json\tzz\n",
		"bad date":                Header + "\n#source\taws\tsyncToken=1\t2026-13-20\tip-ranges.json\t" + sha + "\n",
		"no sources":              Header + "\n",
		"unknown comment":         Header + "\n" + src + "#other\n",
	} {
		if _, err := Parse(strings.NewReader(body)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	if _, err := Parse(strings.NewReader(Header + "\n" + src + "aws\t\t192.0.2.0/24\n")); err != nil {
		t.Fatalf("an empty region is allowed: %v", err)
	}
}

func TestLookupNarrowest(t *testing.T) {
	tb, err := Build(allInputs(t))
	if err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]string{
		"192.0.2.10":         "oci ap-tokyo-1 192.0.2.0/27",     // OCI の /27 が AWS の /24 より狭い
		"192.0.2.200":        "aws ap-northeast-1 192.0.2.0/24", //
		"198.51.100.5":       "aws us-east-1 198.51.100.0/28",   // /28 (AWS) < /27 (Azure) < /24 (AWS GLOBAL)
		"198.51.100.20":      "azure  198.51.100.0/27",          //
		"198.51.100.200":     "aws GLOBAL 198.51.100.0/24",      //
		"::ffff:192.0.2.200": "aws ap-northeast-1 192.0.2.0/24", // IPv4 に写した IPv6 は IPv4 として引く
		"2001:db8:c::1":      "azure japaneast 2001:db8:c::/48", //
		"203.0.113.70":       "gcp asia-northeast1 203.0.113.64/26",
	} {
		r, ok := tb.Lookup(netip.MustParseAddr(ip))
		if !ok || lines([]Range{r})[0] != want {
			t.Errorf("%s: got %v %v, want %s", ip, r, ok, want)
		}
	}
	for _, ip := range []string{"10.0.0.1", "203.0.113.1", "2001:db8:f::1"} {
		if r, ok := tb.Lookup(netip.MustParseAddr(ip)); ok {
			t.Errorf("%s: want no match, got %v", ip, r)
		}
	}
	var nilTable *Table
	if _, ok := nilTable.Lookup(netip.MustParseAddr("192.0.2.1")); ok {
		t.Fatal("nil table must not match")
	}
}

func TestLookupSameWidthByProviderName(t *testing.T) {
	sha := strings.Repeat("0", 64)
	body := Header + "\n" +
		"#source\toci\tlast_updated_timestamp=x\t2026-11-20\ta.json\t" + sha + "\n" +
		"#source\tgcp\tsyncToken=1\t2026-11-20\tb.json\t" + sha + "\n" +
		"oci\tr1\t192.0.2.0/24\n" +
		"gcp\tr2\t192.0.2.0/24\n"
	tb, err := Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r, ok := tb.Lookup(netip.MustParseAddr("192.0.2.1"))
	if !ok || r.Provider != GCP {
		t.Fatalf("got %+v", r)
	}
}

func TestOverlapping(t *testing.T) {
	tb, err := Build(allInputs(t))
	if err != nil {
		t.Fatal(err)
	}
	got := lines(tb.Overlapping(netip.MustParsePrefix("192.0.2.0/28")))
	if strings.Join(got, ",") != "aws ap-northeast-1 192.0.2.0/24,oci ap-tokyo-1 192.0.2.0/27" {
		t.Fatalf("got %v", got)
	}
	if got := tb.Overlapping(netip.MustParsePrefix("10.0.0.0/8")); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
	// 一覧の範囲を含む広い範囲も重なる
	if got := tb.Overlapping(netip.MustParsePrefix("203.0.113.0/24")); len(got) != 3 {
		t.Fatalf("got %v", lines(got))
	}
}

func TestOldest(t *testing.T) {
	tb, err := Build(allInputs(t))
	if err != nil {
		t.Fatal(err)
	}
	s, at := tb.Oldest()
	if s.Provider != Azure || !at.Equal(time.Date(2026, 11, 16, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("oldest %+v %v", s, at)
	}
}

func TestMerge(t *testing.T) {
	p := netip.MustParsePrefix
	in := []netip.Prefix{p("192.0.2.0/26"), p("192.0.2.64/26"), p("192.0.2.128/25"), p("192.0.2.5/32"), p("198.51.100.0/25"), p("198.51.100.128/26"), p("2001:db8::/33"), p("2001:db8:8000::/33")}
	got := merge(in)
	var s []string
	for _, x := range got {
		s = append(s, x.String())
	}
	if strings.Join(s, ",") != "192.0.2.0/24,198.51.100.0/25,198.51.100.128/26,2001:db8::/32" {
		t.Fatalf("got %v", s)
	}
}
