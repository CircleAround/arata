package ipranges

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
)

// checkTable は読めた・作れた Table が守る規則を確かめる。
//   - 事業者はクラウドか中継のどれかで、版の行がある。リージョンは決まった字だけ。範囲は正規の形 (ホスト部 0、IPv4 に写した IPv6 でない)
//   - 書き出したものを読み直すと、同じバイト列に戻る (config check が通るファイルだけを書く)
//   - 範囲の先頭のアドレスを、その種類 (クラウド・中継 (ADR 0104)・匿名 (ADR 0107)) で引くと、その範囲と同じか狭い同じ種類の範囲で、引いた IP を含むものが返る
func checkTable(t *testing.T, tb *Table) {
	t.Helper()
	providers := map[string]bool{}
	for _, s := range tb.Sources() {
		if err := validSource(s); err != nil {
			t.Fatalf("source %+v: %v", s, err)
		}
		providers[s.Provider] = true
	}
	for _, r := range tb.Ranges() {
		if !providers[r.Provider] || !ValidRegion(r.Region) || r.Prefix != r.Prefix.Masked() || r.Prefix.Addr().Is4In6() || strings.ContainsAny(r.Region, "\t\n\r") {
			t.Fatalf("range %+v", r)
		}
		lookup := tb.Lookup
		switch {
		case IsRelay(r.Provider):
			lookup = tb.LookupRelay
		case IsAnonymous(r.Provider):
			lookup = tb.LookupAnonymous
		}
		got, ok := lookup(r.Prefix.Addr())
		if !ok || !got.Prefix.Contains(r.Prefix.Addr()) || got.Prefix.Bits() < r.Prefix.Bits() || kindOf(got.Provider) != kindOf(r.Provider) {
			t.Fatalf("lookup %s: %+v %v", r.Prefix.Addr(), got, ok)
		}
	}
	var buf bytes.Buffer
	if err := tb.Write(&buf); err != nil {
		t.Fatal(err)
	}
	again, err := Parse(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("written file does not parse: %v\n%s", err, buf.String())
	}
	var buf2 bytes.Buffer
	_ = again.Write(&buf2)
	if buf2.String() != buf.String() {
		t.Fatalf("round trip differs")
	}
}

// kindOf は事業者の種類 (クラウド・中継・匿名のどれか 1 つ)。
func kindOf(p string) string {
	switch {
	case IsRelay(p):
		return "relay"
	case IsAnonymous(p):
		return "anonymous"
	}
	return "cloud"
}

// FuzzParse: まとめたファイルは利用者のリポジトリの物 (信用できない入力。ADR 0041)。守る規則は checkTable と、
// 任意の IP を引いた結果がその IP を含むこと。
func FuzzParse(f *testing.F) {
	sha := strings.Repeat("a", 64)
	f.Add(Header+"\n#source\taws\tsyncToken=1\t2026-11-20\tip-ranges.json\t"+sha+"\naws\tap-northeast-1\t192.0.2.0/24\naws\t\t2001:db8::/32\n", "192.0.2.9")
	f.Add(Header+"\n#source\tgcp\tsyncToken=1\t2026-11-20\tcloud.json\t"+sha+"\ngcp\tus-central1\t0.0.0.0/0\n", "::ffff:198.51.100.1")
	f.Add(Header+"\n#source\toci\tx\t2026-11-20\tx.json\t"+sha+"\noci\tr\t::/0\n", "fe80::1%eth0")
	f.Add(Header+"\n#source\ticloud_relay\tfetched=2026-12-01\t2026-12-01\tegress-ip-ranges.csv\t"+sha+"\n#source\taws\tx\t2026-11-20\tx.json\t"+sha+
		"\naws\tr\t192.0.2.0/24\nicloud_relay\tJP\t192.0.2.0/28\nicloud_relay\t\t2001:db8::/64\n", "192.0.2.1")
	f.Add(Header+"\n#source\ttor_exit\tfetched=2026-12-07\t2026-12-07\ttorbulkexitlist\t"+sha+"\n#source\taws\tx\t2026-11-20\tx.json\t"+sha+
		"\naws\tr\t192.0.2.0/24\ntor_exit\t\t192.0.2.77/32\ntor_exit\t\t2001:db8:7::1/128\n", "192.0.2.77")
	f.Add("", "")
	f.Fuzz(func(t *testing.T, body, ip string) {
		tb, err := Parse(strings.NewReader(body))
		if err != nil {
			if tb != nil {
				t.Fatal("error with a table")
			}
			return
		}
		checkTable(t, tb)
		if a, err := netip.ParseAddr(ip); err == nil {
			if r, ok := tb.Lookup(a); ok && (!r.Prefix.Contains(a.Unmap()) || kindOf(r.Provider) != "cloud") {
				t.Fatalf("lookup %s returned %v", ip, r)
			}
			if r, ok := tb.LookupRelay(a); ok && (!r.Prefix.Contains(a.Unmap()) || kindOf(r.Provider) != "relay") {
				t.Fatalf("relay lookup %s returned %v", ip, r)
			}
			if r, ok := tb.LookupAnonymous(a); ok && (!r.Prefix.Contains(a.Unmap()) || kindOf(r.Provider) != "anonymous") {
				t.Fatalf("anonymous lookup %s returned %v", ip, r)
			}
		}
	})
}

// FuzzBuild: 事業者の一覧は利用者が取ったファイル (信用できない入力)。守る規則は checkTable と、
// まとめた範囲が同じ事業者・同じリージョンの中で重ならず、隣り合う同じ長さの組 (まとめられる組) が残らないこと。
// 中継の一覧 (ADR 0104) と Tor の出口の一覧 (ADR 0107) は取った日が要るので、決まった日を渡す。
func FuzzBuild(f *testing.F) {
	f.Add(AWS, "ip-ranges.json", `{"syncToken":"1","createDate":"2026-11-20-01-02-03","prefixes":[{"ip_prefix":"192.0.2.0/25","region":"x","service":"AMAZON"},{"ip_prefix":"192.0.2.128/25","region":"x","service":"AMAZON"}]}`)
	f.Add(GCP, "cloud.json", `{"syncToken":"1","creationTime":"2026-11-21T04:05:06.1","prefixes":[{"ipv6Prefix":"2001:db8::/33","scope":"a"},{"ipv6Prefix":"2001:db8:8000::/33","scope":"a"}]}`)
	f.Add(Azure, "ServiceTags_Public_20261116.json", `{"changeNumber":1,"values":[{"name":"AzureCloud","properties":{"addressPrefixes":["192.0.2.0/24"]}},{"name":"AzureCloud.r","properties":{"region":"r","addressPrefixes":["192.0.2.0/23"]}}]}`)
	f.Add(OCI, "x.json", `{"last_updated_timestamp":"2026-11-22T07:08:09","regions":[{"region":"r","cidrs":[{"cidr":"192.0.2.1/24","tags":["OCI"]}]}]}`)
	f.Add(ICloudRelay, "egress-ip-ranges.csv", "192.0.2.0/29,JP,JP-13,Tokyo,\n192.0.2.8/29,JP,JP-27,Osaka,\n\"2001:db8::/64\",US,\"US-CA\",\"A, B\",\n")
	f.Add(TorExit, "torbulkexitlist", "198.51.100.6\n198.51.100.7\n\n2001:db8:7::1\n")
	f.Fuzz(func(t *testing.T, provider, name, data string) {
		in := Input{Provider: provider, Name: name, Data: []byte(data)}
		if provider == ICloudRelay || provider == TorExit {
			in.Fetched = "2026-12-01"
		}
		tb, err := Build([]Input{in})
		if err != nil {
			return
		}
		checkTable(t, tb)
		byRegion := map[string][]netip.Prefix{}
		for _, r := range tb.Ranges() {
			if r.Provider != provider {
				t.Fatalf("provider %q, want %q", r.Provider, provider)
			}
			byRegion[r.Region] = append(byRegion[r.Region], r.Prefix)
		}
		for _, ps := range byRegion {
			for i := range ps {
				for j := i + 1; j < len(ps); j++ {
					if ps[i].Overlaps(ps[j]) {
						t.Fatalf("overlap %s %s", ps[i], ps[j])
					}
					if _, ok := siblings(ps[i], ps[j]); ok {
						t.Fatalf("not merged %s %s", ps[i], ps[j])
					}
				}
			}
		}
	})
}
