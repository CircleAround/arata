package hosting

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

// 元の一覧は、固定したコミットの物とバイト単位で同じ (手で直さない。直す分は added.tsv・removed.tsv・relay.tsv に書く)。
func TestBaseIsThePinnedFile(t *testing.T) {
	for name, want := range map[string]string{
		"bad-asn-list.csv":     "0af8e58dc07ba070a10c9083a1a9f5c9fc76be35fab32bb6d144e72caa20a252",
		"bad-asn-list.LICENSE": "67690d0688b2b17b2fb74446e0bf58132a389b2e543d9ba0c4c44a60fedd4e67",
	} {
		b, err := files.ReadFile("data/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != want {
			t.Errorf("%s が元の物と違う", name)
		}
	}
}

// 埋め込んだ一覧の形: どの行にも番号・名前・理由・https の頁が 2 つ・日付があり、重ならない (Parse が確かめる)。
func TestEmbeddedLists(t *testing.T) {
	l, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"added.tsv", "removed.tsv", "relay.tsv"} {
		b, _ := files.ReadFile("data/" + name)
		es, err := parseEntries(name, string(b))
		if err != nil || len(es) == 0 {
			t.Fatalf("%s: %d %v", name, len(es), err)
		}
		if !slices.IsSortedFunc(es, func(a, b Entry) int { return int(a.ASN) - int(b.ASN) }) {
			t.Errorf("%s: 番号の順でない", name)
		}
		for _, e := range es {
			for _, u := range []string{e.Registry, e.Operator} {
				if p, err := url.Parse(u); err != nil || p.Scheme != "https" || p.Host == "" {
					t.Errorf("%s: AS%d の頁が https の URL でない: %q", name, e.ASN, u)
				}
			}
			if d, err := time.Parse(time.DateOnly, e.Checked); err != nil || d.Before(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)) {
				t.Errorf("%s: AS%d の日付 %q", name, e.ASN, e.Checked)
			}
			if got := l.Has(e.ASN); got != (name == "added.tsv") {
				t.Errorf("%s: AS%d Has = %v", name, e.ASN, got)
			}
			if got := l.IsRelay(e.ASN); got != (name == "relay.tsv") {
				t.Errorf("%s: AS%d IsRelay = %v", name, e.ASN, got)
			}
		}
	}
	for asn, want := range map[uint32]bool{
		9370: true, 9371: true, 131965: true, 132203: true, // 国内の VPS と Tencent
		9009: true, 212238: true, 60068: true, // サーバーも貸し、VPN の出口にも使われる番号は残す (ADR 0130)
		13335: false, 42465: false, // 中継を優先
		15169: false, 36492: false, // Google (VPN by Google の出口。GCP は ip_ranges で見る)
		8075:  false,             // Microsoft (Azure は ip_ranges で見る)
		16509: true, 14618: true, // Amazon は残す
		29465: false,              // 通信会社
		0:     false, 4713: false, // 分からない番号・一覧に無い番号
	} {
		if l.Has(asn) != want {
			t.Errorf("AS%d: want %v", asn, want)
		}
	}
	// 国内の主な家庭・携帯の回線 (NTT・KDDI・ソフトバンク・JCOM など) を巻き込まない
	for _, asn := range []uint32{2497, 2514, 2516, 2518, 2519, 2527, 4685, 4713, 9605, 9824, 17506, 17511, 17676, 138384} {
		if l.Has(asn) {
			t.Errorf("通信会社の AS%d が入っている", asn)
		}
	}
	if l.Len() < 700 {
		t.Errorf("番号が少なすぎる: %d", l.Len())
	}
}

func TestNilList(t *testing.T) {
	var l *List
	if l.Has(1) || l.IsRelay(1) || l.Len() != 0 {
		t.Fatal("nil の一覧で引けた")
	}
}

const (
	testBase = "ASN,Entity\n64500,\"Example Hosting, Inc.\"\n64501,Example Carrier\n64502,Example Relay\n64500,Example Hosting\n"
	entryEnd = "\tExample\tnote\thttps://example.com/as\thttps://example.com/\t2026-12-17\n"
)

func TestParse(t *testing.T) {
	l, err := Parse(testBase, "64510"+entryEnd, "64501"+entryEnd, "# 説明\n64502"+entryEnd+"64511"+entryEnd)
	if err != nil {
		t.Fatal(err)
	}
	if !l.Has(64500) || !l.Has(64510) || l.Has(64501) || l.Has(64502) || l.Has(64511) || !l.IsRelay(64502) || !l.IsRelay(64511) || l.Len() != 2 {
		t.Fatalf("%+v", l)
	}
	for _, c := range []struct{ name, base, added, removed, relay, want string }{
		{"空", "", "", "", "", "header"},
		{"見出しだけ", "ASN,Entity\n", "", "", "", "empty"},
		{"全部外れた", "ASN,Entity\n64501,x\n", "", "64501" + entryEnd, "", "empty"},
		{"欄が多い", "ASN,Entity\n1,a,b\n", "", "", "", "fields"},
		{"0", "ASN,Entity\n0,a\n", "", "", "", "positive"},
		{"負", "ASN,Entity\n-1,a\n", "", "", "", "positive"},
		{"頭の 0", "ASN,Entity\n01,a\n", "", "", "", "positive"},
		{"32 ビットを超える", "ASN,Entity\n4294967296,a\n", "", "", "", "positive"},
		{"名前が無い", "ASN,Entity\n1,\n", "", "", "", "name"},
		{"足す番号の重なり", testBase, "64510" + entryEnd + "64510" + entryEnd, "", "", "twice"},
		{"元にある番号を足す", testBase, "64500" + entryEnd, "", "", "already"},
		{"元に無い番号を外す", testBase, "", "64599" + entryEnd, "", "not in"},
		{"足して中継にもある", testBase, "64510" + entryEnd, "", "64510" + entryEnd, "twice"},
		{"外して中継にもある", testBase, "", "64501" + entryEnd, "64501" + entryEnd, "twice"},
		{"URL が無い", testBase, "64510\tExample\tnote\t\thttps://example.com/\t2026-12-17\n", "", "", "https"},
		{"http の URL", testBase, "64510\tExample\tnote\thttp://example.com/\thttps://example.com/\t2026-12-17\n", "", "", "https"},
		{"日付が違う", testBase, "64510\tExample\tnote\thttps://example.com/\thttps://example.com/\t2026-13-01\n", "", "", "date"},
		{"欄が足りない", testBase, "64510\tExample\n", "", "", "fields"},
		{"理由が無い", testBase, "64510\tExample\t\thttps://example.com/\thttps://example.com/\t2026-12-17\n", "", "", "note"},
	} {
		if l, err := Parse(c.base, c.added, c.removed, c.relay); err == nil || l != nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// 守る規則: 読めた一覧は空でない。0 は当たらない。中継の番号と外した番号は当たらず、足した番号は当たる。
func FuzzParse(f *testing.F) {
	f.Add(testBase, "64510"+entryEnd, "64501"+entryEnd, "64502"+entryEnd)
	f.Add("ASN,Entity\r\n1,a\r\n", "", "", "# x\n\n")
	f.Add("ASN,Entity\n1,\"a\nb\"\n", "2"+entryEnd, "", "")
	f.Fuzz(func(t *testing.T, base, added, removed, relay string) {
		l, err := Parse(base, added, removed, relay)
		if err != nil {
			if l != nil {
				t.Fatal("エラーなのに一覧がある")
			}
			return
		}
		if l.Len() == 0 || l.Has(0) || l.IsRelay(0) {
			t.Fatalf("%+v", l)
		}
		for name, s := range map[string]string{"added": added, "removed": removed, "relay": relay} {
			es, err := parseEntries(name, s)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range es {
				if l.Has(e.ASN) != (name == "added") || l.IsRelay(e.ASN) != (name == "relay") {
					t.Fatalf("%s: AS%d", name, e.ASN)
				}
			}
		}
	})
}
