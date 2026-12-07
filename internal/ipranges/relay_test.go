package ipranges

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
)

// 中継の出口 (ADR 0104): iCloud プライベートリレーの egress-ip-ranges.csv を読み、国ごとにまとめる。
// クラウドの範囲とは別に引く (Lookup はクラウドだけ、LookupRelay は中継だけ)。

func relayInput(t *testing.T) Input {
	t.Helper()
	return Input{Provider: ICloudRelay, Name: "egress-ip-ranges.csv", Data: readTestdata(t, "egress-ip-ranges.csv"), Fetched: "2026-12-01"}
}

func TestBuildICloudRelay(t *testing.T) {
	tb, err := Build([]Input{relayInput(t)})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		// 国が空の行は、空のリージョンにまとめる
		"icloud_relay  198.51.100.240/28",
		// 同じ国の隣り合う範囲は、都市が違ってもまとめる
		"icloud_relay JP 192.0.2.0/28",
		"icloud_relay JP 2001:db8:e::/63",
		"icloud_relay US 203.0.113.0/28",
	}
	if got := lines(tb.Ranges()); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("ranges:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	s := tb.Sources()
	if len(s) != 1 || s[0].Provider != ICloudRelay || s[0].Version != "fetched=2026-12-01" || s[0].Date != "2026-12-01" || s[0].File != "egress-ip-ranges.csv" || len(s[0].SHA256) != 64 {
		t.Fatalf("source %+v", s)
	}
	checkTable(t, tb)
}

func TestBuildICloudRelayRejects(t *testing.T) {
	for name, in := range map[string]Input{
		"no fetched date":   {Provider: ICloudRelay, Name: "egress-ip-ranges.csv", Data: []byte("192.0.2.0/24,JP,JP-13,Tokyo,\n")},
		"bad fetched date":  {Provider: ICloudRelay, Name: "egress-ip-ranges.csv", Data: []byte("192.0.2.0/24,JP,JP-13,Tokyo,\n"), Fetched: "2026-13-01"},
		"html":              {Provider: ICloudRelay, Name: "egress-ip-ranges.csv", Data: []byte("<html>302 Found</html>\n"), Fetched: "2026-12-01"},
		"bad prefix":        {Provider: ICloudRelay, Name: "egress-ip-ranges.csv", Data: []byte("192.0.2.0/33,JP,JP-13,Tokyo,\n"), Fetched: "2026-12-01"},
		"bad country":       {Provider: ICloudRelay, Name: "egress-ip-ranges.csv", Data: []byte("192.0.2.0/24,J\tP,JP-13,Tokyo,\n"), Fetched: "2026-12-01"},
		"empty":             {Provider: ICloudRelay, Name: "egress-ip-ranges.csv", Data: []byte(""), Fetched: "2026-12-01"},
		"fetched for cloud": {Provider: AWS, Name: "ip-ranges.json", Data: readTestdata(t, "ip-ranges.json"), Fetched: "2026-12-01"},
	} {
		if _, err := Build([]Input{in}); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestLookupCloudAndRelaySeparately(t *testing.T) {
	tb, err := Build(append(allInputs(t), relayInput(t)))
	if err != nil {
		t.Fatal(err)
	}
	// 192.0.2.1 は中継の /28 にも、クラウド (OCI の /27・AWS の /24) にも当たる。クラウドの引き方は中継を見ない
	if r, ok := tb.Lookup(netip.MustParseAddr("192.0.2.1")); !ok || r.Provider != OCI {
		t.Fatalf("cloud lookup: %+v %v", r, ok)
	}
	if r, ok := tb.LookupRelay(netip.MustParseAddr("192.0.2.1")); !ok || r.Provider != ICloudRelay || r.Region != "JP" {
		t.Fatalf("relay lookup: %+v %v", r, ok)
	}
	if r, ok := tb.LookupRelayString("203.0.113.5"); !ok || r.Region != "US" {
		t.Fatalf("relay lookup: %+v %v", r, ok)
	}
	// 中継にだけある範囲は、クラウドとしては当たらない
	if r, ok := tb.Lookup(netip.MustParseAddr("2001:db8:e::1")); ok {
		t.Fatalf("relay range must not be cloud: %+v", r)
	}
	// クラウドにだけある範囲は、中継としては当たらない
	if r, ok := tb.LookupRelayString("203.0.113.70"); ok {
		t.Fatalf("cloud range must not be relay: %+v", r)
	}
	// shared_sources の重なり (config check) はクラウドだけを見る
	for _, r := range tb.Overlapping(netip.MustParsePrefix("192.0.2.0/28")) {
		if IsRelay(r.Provider) {
			t.Fatalf("overlapping must be cloud only: %+v", r)
		}
	}
	var nilTable *Table
	if _, ok := nilTable.LookupRelayString("192.0.2.1"); ok {
		t.Fatal("nil table must not match")
	}
	if !tb.HasRelay() || nilTable.HasRelay() {
		t.Fatal("HasRelay")
	}
	cloudOnly, _ := Build(allInputs(t))
	if cloudOnly.HasRelay() {
		t.Fatal("cloud only table has no relay")
	}
}

func TestRelayRoundTrip(t *testing.T) {
	tb, err := Build(append(allInputs(t), relayInput(t)))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := tb.Write(&buf); err != nil {
		t.Fatal(err)
	}
	got, err := Parse(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if r, ok := got.LookupRelayString("192.0.2.9"); !ok || r.Provider != ICloudRelay {
		t.Fatalf("relay after parse: %+v %v", r, ok)
	}
	if !strings.Contains(buf.String(), "#source\ticloud_relay\tfetched=2026-12-01\t2026-12-01\tegress-ip-ranges.csv\t") {
		t.Fatalf("source line:\n%s", buf.String())
	}
}
