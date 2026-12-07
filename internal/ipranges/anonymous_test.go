package ipranges

import (
	"net/netip"
	"strings"
	"testing"
)

// 匿名のネットワークの出口 (ADR 0107 の 2 節): Tor の出口の一覧 (torbulkexitlist。1 行に 1 つの IP) を読み、/32・/128 の範囲にする。
// クラウド・中継とは別に引く (LookupAnonymous は匿名だけ。Lookup・LookupRelay は匿名を見ない)。値はすべて文書用の範囲。

func torInput(t *testing.T) Input {
	t.Helper()
	return Input{Provider: TorExit, Name: "torbulkexitlist", Data: readTestdata(t, "torbulkexitlist"), Fetched: "2026-12-07"}
}

func TestBuildTorExit(t *testing.T) {
	tb, err := Build([]Input{torInput(t)})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"tor_exit  192.0.2.77/32",
		// 隣り合う出口はまとめる (リージョンは無い)
		"tor_exit  198.51.100.6/31",
		"tor_exit  2001:db8:7::1/128",
	}
	if got := lines(tb.Ranges()); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("ranges:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	s := tb.Sources()
	if len(s) != 1 || s[0].Provider != TorExit || s[0].Version != "fetched=2026-12-07" || s[0].Date != "2026-12-07" || s[0].File != "torbulkexitlist" || len(s[0].SHA256) != 64 {
		t.Fatalf("source %+v", s)
	}
	if !tb.HasAnonymous() || tb.HasRelay() {
		t.Fatalf("HasAnonymous %v HasRelay %v", tb.HasAnonymous(), tb.HasRelay())
	}
	checkTable(t, tb)
}

func TestBuildTorExitRejects(t *testing.T) {
	for name, in := range map[string]Input{
		"no fetched date": {Provider: TorExit, Name: "torbulkexitlist", Data: []byte("192.0.2.1\n")},
		"html":            {Provider: TorExit, Name: "torbulkexitlist", Data: []byte("<html>502</html>\n"), Fetched: "2026-12-07"},
		"cidr":            {Provider: TorExit, Name: "torbulkexitlist", Data: []byte("192.0.2.0/24\n"), Fetched: "2026-12-07"},
		"zone":            {Provider: TorExit, Name: "torbulkexitlist", Data: []byte("fe80::1%eth0\n"), Fetched: "2026-12-07"},
		"mapped":          {Provider: TorExit, Name: "torbulkexitlist", Data: []byte("::ffff:192.0.2.1\n"), Fetched: "2026-12-07"},
		"empty":           {Provider: TorExit, Name: "torbulkexitlist", Data: []byte("\n"), Fetched: "2026-12-07"},
	} {
		if _, err := Build([]Input{in}); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestLookupAnonymousSeparately(t *testing.T) {
	tb, err := Build(append(allInputs(t), relayInput(t), torInput(t)))
	if err != nil {
		t.Fatal(err)
	}
	// 192.0.2.77 は Tor の出口で、クラウド (AWS の /24) にも当たる。種類ごとに引くので混ざらない
	if r, ok := tb.LookupAnonymous(netip.MustParseAddr("192.0.2.77")); !ok || r.Provider != TorExit {
		t.Fatalf("anonymous lookup: %+v %v", r, ok)
	}
	if r, ok := tb.Lookup(netip.MustParseAddr("192.0.2.77")); !ok || IsAnonymous(r.Provider) {
		t.Fatalf("cloud lookup: %+v %v", r, ok)
	}
	if r, ok := tb.LookupRelay(netip.MustParseAddr("198.51.100.7")); ok {
		t.Fatalf("anonymous must not be relay: %+v", r)
	}
	if r, ok := tb.LookupAnonymousString("2001:db8:7::1"); !ok || r.Prefix.Bits() != 128 {
		t.Fatalf("anonymous lookup v6: %+v %v", r, ok)
	}
	if _, ok := tb.LookupAnonymousString("192.0.2.78"); ok {
		t.Fatal("192.0.2.78 is not an exit")
	}
	if _, ok := tb.LookupAnonymousString("not an ip"); ok {
		t.Fatal("bad ip")
	}
	// shared_sources の重なり (config check) はクラウドだけを見る
	for _, r := range tb.Overlapping(netip.MustParsePrefix("198.51.100.0/24")) {
		if IsAnonymous(r.Provider) {
			t.Fatalf("Overlapping returned an anonymous range: %+v", r)
		}
	}
	var nilTable *Table
	if _, ok := nilTable.LookupAnonymousString("192.0.2.77"); ok || nilTable.HasAnonymous() {
		t.Fatal("nil table")
	}
}
