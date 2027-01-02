package iporgs

import (
	"bytes"
	"compress/gzip"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// 組織と国の表 (ADR 0129)。値はすべて架空 (DB-IP の実データは入れない)。

func gz(t testing.TB, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	if _, err := z.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

const (
	asnName = "dbip-asn-lite-2026-12.csv.gz"
	ccName  = "dbip-country-lite-2026-12.csv.gz"
	asnCSV  = `192.0.2.0,192.0.2.127,64500,"Example Telecom, Inc."
192.0.2.128,192.0.2.255,64501,"Example Telecom, Inc."
198.51.100.0,198.51.100.255,64502,"Evil <!here> *Net* | x"
2001:db8::,2001:db8:0:ffff:ffff:ffff:ffff:ffff,64503,例の通信
`
	ccCSV = `10.0.0.0,10.0.0.255,ZZ
192.0.2.0,192.0.2.255,JP
192.168.0.0,198.51.100.127,US
198.51.100.128,198.51.100.255,FR
2001:db8::,2001:db8:0:7fff:ffff:ffff:ffff:ffff,JP
`
)

func build(t testing.TB, asn, cc string) (*Table, error) {
	t.Helper()
	return Build(Input{"x/" + asnName, gz(t, asn)}, Input{ccName, gz(t, cc)})
}

func TestBuildAndLookup(t *testing.T) {
	tb, err := build(t, asnCSV, ccCSV)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ ip, org, cc string }{
		{"10.0.0.1", "", ""}, // ZZ は分からない
		{"192.0.2.0", "Example Telecom, Inc.", "JP"},
		{"192.0.2.255", "Example Telecom, Inc.", "JP"}, // AS が違っても同じ会社名
		{"192.168.0.0", "", "US"},
		{"198.51.100.127", "Evil here Net x", "US"},
		{"198.51.100.128", "Evil here Net x", "FR"},
		{"203.0.113.0", "", ""},
		{"::ffff:192.0.2.1", "Example Telecom, Inc.", "JP"},
		{"2001:db8::1", "例の通信", "JP"},
		{"2001:db8:0:8000::", "例の通信", ""},
		{"2001:db7::", "", ""},
		{"2001:db8:1::", "", ""},
		{"fe80::1%eth0", "", ""},
	} {
		if org, cc := tb.Lookup(netip.MustParseAddr(c.ip)); org != c.org || cc != c.cc {
			t.Errorf("%s: %q %q, want %q %q", c.ip, org, cc, c.org, c.cc)
		}
	}
	if org, cc := (*Table)(nil).Lookup(netip.MustParseAddr("192.0.2.1")); org != "" || cc != "" {
		t.Error("nil の表")
	}
	if !tb.Month().Equal(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("month %v", tb.Month())
	}
	if c := tb.Counts(); c != (Counts{Names: 4, Orgs: 3, Countries: 3, IPv4: 7, IPv6: 3}) {
		t.Errorf("%+v", c)
	}
	// 同じ入力から同じバイト。読み直して書いても同じ。出どころの表示が入る
	var a, b bytes.Buffer
	if err := tb.Write(&a); err != nil {
		t.Fatal(err)
	}
	re, err := Parse(bytes.NewReader(a.Bytes()))
	if err != nil {
		t.Fatalf("%v\n%s", err, a.String())
	}
	if err := re.Write(&b); err != nil || a.String() != b.String() {
		t.Fatalf("%v\n%s", err, b.String())
	}
	for _, want := range []string{"https://db-ip.com", "https://creativecommons.org/licenses/by/4.0/", "modified", "#source\tdbip-asn-lite\t2026-12\t" + asnName + "\t"} {
		if !strings.Contains(a.String(), want) {
			t.Errorf("%q が無い\n%s", want, a.String())
		}
	}
}

func TestBuildRejects(t *testing.T) {
	for _, c := range []struct{ name, asn, cc, want string }{
		{"重なり", "192.0.2.0,192.0.2.9,1,a\n192.0.2.9,192.0.2.20,2,b\n", ccCSV, "overlap"},
		{"順番", "192.0.2.0,192.0.2.9,1,a\n10.0.1.0,10.0.1.20,2,b\n", ccCSV, "ascending"},
		{"逆転", "192.0.2.9,192.0.2.0,1,a\n", ccCSV, "before"},
		{"種類の違う組", "192.0.2.0,2001:db8::,1,a\n", ccCSV, "same family"},
		{"AS 番号", "192.0.2.0,192.0.2.9,x,a\n", ccCSV, "AS number"},
		{"1 つの AS に 2 つの名前", "192.0.2.0,192.0.2.9,1,a\n192.0.2.10,192.0.2.11,1,b\n", ccCSV, "two company names"},
		{"欄の数", "192.0.2.0,192.0.2.9,1\n", ccCSV, "fields"},
		{"国の小文字", asnCSV, "192.0.2.0,192.0.2.9,jp\n", "uppercase"},
		{"国の 3 字", asnCSV, "192.0.2.0,192.0.2.9,JPN\n", "uppercase"},
		{"空", "", "", "no IPv4"},
		{"IPv6 が無い", "192.0.2.0,192.0.2.9,1,a\n", "192.0.2.0,192.0.2.9,JP\n", "no IPv6"},
	} {
		if _, err := build(t, c.asn, c.cc); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v (want %q)", c.name, err, c.want)
		}
	}
	a, c := gz(t, asnCSV), gz(t, ccCSV)
	for _, x := range []struct {
		name    string
		asn, cc Input
		want    string
	}{
		{"月が違う", Input{"dbip-asn-lite-2026-11.csv.gz", a}, Input{ccName, c}, "different months"},
		{"名前を変えた", Input{"asn.csv.gz", a}, Input{ccName, c}, "file name"},
		{"取り違え", Input{ccName, a}, Input{ccName, c}, "file name"},
		{"無い月", Input{"dbip-asn-lite-2026-13.csv.gz", a}, Input{ccName, c}, "month"},
		{"gzip でない", Input{asnName, []byte(asnCSV)}, Input{ccName, c}, "gzip"},
		{"途中で切れた", Input{asnName, a[:len(a)-9]}, Input{ccName, c}, "EOF"},
	} {
		if _, err := Build(x.asn, x.cc); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: %v (want %q)", x.name, err, x.want)
		}
	}
}

// 直した名前が同じになった違う会社は、区別の印で分ける (組織を少なく数えない)。印は元の名前ごとに 1 つ。
func TestCleanNamesKeepsCompaniesApart(t *testing.T) {
	got, err := cleanNames(map[uint32]string{64500: "Foo*Bar", 64501: "Foo Bar", 64502: "Foo_Bar", 64503: "Foo*Bar", 64504: "***", 64505: "Foo Bar"})
	if err != nil {
		t.Fatal(err)
	}
	want := map[uint32]string{64500: "Foo Bar (AS64500)", 64501: "Foo Bar", 64502: "Foo Bar (AS64502)", 64503: "Foo Bar (AS64500)", 64504: "AS64504", 64505: "Foo Bar"}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("AS%d: %q, want %q", k, got[k], w)
		}
	}
}

func TestParseRejects(t *testing.T) {
	tb, err := build(t, asnCSV, ccCSV)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := tb.Write(&b); err != nil {
		t.Fatal(err)
	}
	ok := b.String()
	for _, c := range []struct{ name, old, new string }{
		{"形の版", "ip_orgs 1", "ip_orgs 2"},
		{"出どころの表示を消す", "# " + Attribution + "\n", ""},
		{"月のずれ", "dbip-country-lite\t2026-12\tdbip-country-lite-2026-12", "dbip-country-lite\t2026-11\tdbip-country-lite-2026-11"},
		{"名前の無い AS", "64503\t例の通信\n", ""},
		{"AS の順", "64501\t", "64499\t"},
		{"危ない会社名", "Evil here", "Evil <!here>"},
		{"制御文字", "Evil here", "Evil\x1b[31m here"},
		{"国", "\tFR", "\tfr"},
		{"ZZ", "\tFR", "\tZZ"},
		{"範囲の順", "192.0.2.128\t", "10.0.1.128\t"},
		{"正規でない IP", "192.0.2.128\t", "192.0.2.0128\t"},
		{"節が無い", "#ipv6\n", ""},
		{"途中で終わる", ok[strings.Index(ok, "#ipv6"):], ""},
	} {
		s := strings.Replace(ok, c.old, c.new, 1)
		if s == ok {
			t.Fatalf("%s: 置き換わらない", c.name)
		}
		if _, err := Parse(strings.NewReader(s)); err == nil {
			t.Errorf("%s: 読めてしまう", c.name)
		}
	}
	if _, err := Parse(strings.NewReader("")); err == nil {
		t.Error("空のファイル")
	}
}

func TestChecks(t *testing.T) {
	tb, err := build(t, asnCSV, ccCSV)
	if err != nil {
		t.Fatal(err)
	}
	known := []KnownAnswer{{"192.0.2.1", 64500, "JP", "a"}, {"192.0.2.1", 64500, "US", "b"}, {"2001:db8::1", 64503, "", "c"}, {"198.51.100.1", 64500, "", "d"}}
	var got []bool
	for _, c := range tb.CheckKnown(known) {
		got = append(got, c.OK)
	}
	if len(got) != 4 || !got[0] || got[1] || !got[2] || got[3] {
		t.Fatalf("%v", got)
	}
	for _, c := range tb.CheckChange(tb) {
		if !c.OK {
			t.Errorf("同じ表: %s", c.Detail)
		}
	}
	// 会社が 1 つに減った表 (4 → 1 の AS) は外れる
	one, err := build(t, "192.0.2.0,192.0.2.127,64500,x\n2001:db8::,2001:db8::1,64500,x\n", ccCSV)
	if err != nil {
		t.Fatal(err)
	}
	if c := one.CheckChange(tb); c[0].OK || c[1].OK || !c[2].OK {
		t.Fatalf("%+v", c)
	}
	if c := tb.CheckChange(&Table{}); c[0].OK {
		t.Fatal("空の表からの変化")
	}
	for _, k := range KnownAnswers {
		if a, err := netip.ParseAddr(k.IP); err != nil || a.String() != k.IP || k.ASN == 0 {
			t.Errorf("%+v", k)
		}
	}
}

// まとめたファイル (利用者のリポジトリの物。信用できない入力) の読み取り (ADR 0041)。守る規則:
//   - パニックしない。読めた表は、書き直すと 1 バイトも違わない
//   - 会社名に、Slack・Markdown・端末で意味を持つ文字が無い。国は空か英大文字 2 字
func FuzzParse(f *testing.F) {
	tb, err := build(f, asnCSV, ccCSV)
	if err != nil {
		f.Fatal(err)
	}
	var b bytes.Buffer
	_ = tb.Write(&b)
	f.Add(b.String())
	f.Add(strings.Replace(b.String(), "\tFR", "\t", 1))
	f.Fuzz(func(t *testing.T, s string) {
		tb, err := Parse(strings.NewReader(s))
		if err != nil {
			return
		}
		var b bytes.Buffer
		if err := tb.Write(&b); err != nil {
			t.Fatal(err)
		}
		if b.String() != s && b.String() != s+"\n" {
			t.Fatalf("書き直すと違う:\n%q\n%q", s, b.String())
		}
		for _, n := range tb.names {
			if strings.ContainsAny(n, "<>@#*_~`|[]:\\\t\n\r\x1b") {
				t.Fatalf("会社名 %q", n)
			}
		}
	})
}

// 配布の CSV (外から来る) のまとめ (ADR 0041)。守る規則:
//   - パニックしない。まとめた表は、書いて読み直せて、同じバイトになる
//   - 元の行の最初と最後の IP を引くと、その行の AS と国になる (範囲をずらさない)
//   - 違う会社名は、直した後も違う
func FuzzBuild(f *testing.F) {
	f.Add(asnCSV, ccCSV)
	f.Add("0.0.0.0,255.255.255.255,1,a\n::,ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,2,\"b\"\"\"\n", "0.0.0.0,255.255.255.255,JP\n::,::1,ZZ\n")
	f.Fuzz(func(t *testing.T, asn, cc string) {
		in1, in2 := Input{asnName, gz(t, asn)}, Input{ccName, gz(t, cc)}
		tb, err := Build(in1, in2)
		if err != nil {
			return
		}
		var a, b bytes.Buffer
		if err := tb.Write(&a); err != nil {
			t.Fatal(err)
		}
		re, err := Parse(bytes.NewReader(a.Bytes()))
		if err != nil {
			t.Fatalf("読み直せない: %v\n%q", err, a.String())
		}
		if _ = re.Write(&b); a.String() != b.String() {
			t.Fatal("書き直すと違う")
		}
		_, rows, _ := readInput(in1, DatasetASN, 4)
		names := map[string]string{}
		for _, r := range rows {
			for _, ip := range r[:2] {
				n, org, _ := re.LookupASN(netip.MustParseAddr(ip))
				if r[2] == "0" {
					continue
				}
				if w, _ := parseASN(r[2]); n != w {
					t.Fatalf("%s: AS%d, want %s", ip, n, r[2])
				}
				if old, ok := names[org]; ok && old != r[3] {
					t.Fatalf("違う会社 %q と %q が同じ %q", old, r[3], org)
				}
				names[org] = r[3]
			}
		}
		_, rows, _ = readInput(in2, DatasetCountry, 3)
		for _, r := range rows {
			for _, ip := range r[:2] {
				if _, got := re.Lookup(netip.MustParseAddr(ip)); got != strings.TrimSuffix(r[2], "ZZ") {
					t.Fatalf("%s: %q, want %q", ip, got, r[2])
				}
			}
		}
	})
}

// SourceKey は送り元を回線の会社の単位にまとめる (ADR 0163 の 2 節)。IP そのものは返さない。
func TestSourceKey(t *testing.T) {
	tb, err := Parse(strings.NewReader(Header + "\n# " + Attribution + "\n" +
		"#source\t" + DatasetASN + "\t2026-10\t" + DatasetASN + "-2026-10.csv.gz\t" + strings.Repeat("a", 64) + "\n" +
		"#source\t" + DatasetCountry + "\t2026-10\t" + DatasetCountry + "-2026-10.csv.gz\t" + strings.Repeat("a", 64) + "\n" +
		"#names\n64500\tExample Net A\n#ipv4\n198.51.100.0\t64500\tJP\n198.51.100.255\t\t\n#ipv6\n2001:db8::\t64500\tJP\n2001:db9::\t\t\n"))
	if err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{
		"198.51.100.7":        "as64500",
		"198.51.100.200":      "as64500",
		"::ffff:198.51.100.7": "as64500",
		"10.1.2.3":            "net:10.1.0.0/16",
		"10.1.200.1":          "net:10.1.0.0/16",
		"2001:db8::1":         "as64500",
		"2001:dba:1:2::3":     "net:2001:dba::/32",
		"fe80::1%eth0":        "",
	} {
		if got := tb.SourceKey(netip.MustParseAddr(in)); got != want {
			t.Errorf("SourceKey(%s) = %q, want %q", in, got, want)
		}
	}
	var none *Table
	if none.SourceKey(netip.MustParseAddr("198.51.100.7")) != "" || tb.SourceKey(netip.Addr{}) != "" {
		t.Fatal("表の無い時・引けない IP は空")
	}
}
