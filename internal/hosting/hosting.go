// Package hosting は、サーバーを貸す事業者 (ホスティング・VPS・クラウド) の AS 番号の一覧 (ADR 0130)。バイナリに埋め込み、実行中も CI でも取りに行かない。
//
// 一覧は data/ の 4 つのファイルから作る: 元 + 足す − 外す − 中継。
//   - bad-asn-list.csv: <https://github.com/brianhama/bad-asn-list> (MIT。著作権とライセンスの文は bad-asn-list.LICENSE)
//     のコミット b825d2e0e09684842599b75881fc76cb42f0e8c6 の物をそのまま置く (手で直さない)
//   - added.tsv: arata が足した番号 (おもに国内の事業者)。removed.tsv: 元の一覧から外す番号 (家庭・携帯の回線を持つ通信会社と、ip_ranges で別に見える Microsoft)
//   - relay.tsv: 中継・検査の出口の事業者。ホスティングの一覧にもあれば、こちらを優先して外す
//
// 決定 (ADR 0130): 照合は AS 番号だけ。会社名には広げない (同じ会社が家庭の回線も持つことがある)。
package hosting

import (
	"embed"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed data
var files embed.FS

const baseHeader = "ASN,Entity"

// Entry は added.tsv・removed.tsv・relay.tsv の 1 行。
type Entry struct {
	ASN      uint32
	Name     string
	Note     string // 足す・外す・中継とみなす理由
	Registry string // 番号の持ち主を確かめた頁
	Operator string // 事業を確かめた頁
	Checked  string // 確かめた日 (YYYY-MM-DD)
}

// List は使う一覧。nil の List には何も当たらない。
type List struct{ hosting, relay map[uint32]bool }

// Has は asn がホスティングの事業者の番号か (中継の番号は当たらない)。
func (l *List) Has(asn uint32) bool { return l != nil && l.hosting[asn] }

// IsRelay は asn が中継・検査の出口の事業者の番号か。
func (l *List) IsRelay(asn uint32) bool { return l != nil && l.relay[asn] }

// Len はホスティングの番号の数。
func (l *List) Len() int {
	if l == nil {
		return 0
	}
	return len(l.hosting)
}

// Load は埋め込んだ一覧を読む (1 度だけ)。読めない・空ならエラー。
var Load = sync.OnceValues(func() (*List, error) {
	var s [4]string
	for i, name := range []string{"bad-asn-list.csv", "added.tsv", "removed.tsv", "relay.tsv"} {
		b, err := files.ReadFile("data/" + name)
		if err != nil {
			return nil, fmt.Errorf("hosting: %w", err)
		}
		s[i] = string(b)
	}
	return Parse(s[0], s[1], s[2], s[3])
})

// Parse は 4 つのファイルの中身から一覧を作る。形が違う・番号がファイルの間で食い違う・使う番号が残らないならエラー。
func Parse(base, added, removed, relay string) (*List, error) {
	l := &List{relay: map[uint32]bool{}}
	var err error
	if l.hosting, err = parseBase(base); err != nil {
		return nil, err
	}
	// 元の一覧との食い違いは、外す前の番号で見る
	inBase := make(map[uint32]bool, len(l.hosting))
	for n := range l.hosting {
		inBase[n] = true
	}
	seen := map[uint32]bool{}
	for _, f := range []struct {
		name, body string
		apply      func(uint32) error
	}{
		{"added.tsv", added, func(n uint32) error {
			if inBase[n] {
				return errors.New("is already in the base list")
			}
			l.hosting[n] = true
			return nil
		}},
		{"removed.tsv", removed, func(n uint32) error {
			if !inBase[n] {
				return errors.New("is not in the base list")
			}
			delete(l.hosting, n)
			return nil
		}},
		{"relay.tsv", relay, func(n uint32) error {
			l.relay[n] = true
			delete(l.hosting, n)
			return nil
		}},
	} {
		es, err := parseEntries(f.name, f.body)
		if err != nil {
			return nil, err
		}
		for _, e := range es {
			if seen[e.ASN] {
				return nil, fmt.Errorf("hosting: %s: AS%d is written twice", f.name, e.ASN)
			}
			seen[e.ASN] = true
			if err := f.apply(e.ASN); err != nil {
				return nil, fmt.Errorf("hosting: %s: AS%d %w", f.name, e.ASN, err)
			}
		}
	}
	if len(l.hosting) == 0 {
		return nil, errors.New("hosting: the list is empty")
	}
	return l, nil
}

// parseBase は元の一覧 (見出しと、番号・名前の CSV)。同じ番号が 2 度出る (名前の表記が違う) のは、元の物のままなので許す。
func parseBase(s string) (map[uint32]bool, error) {
	r := csv.NewReader(strings.NewReader(s))
	r.FieldsPerRecord = 2
	head, err := r.Read()
	if err != nil || strings.Join(head, ",") != baseHeader {
		return nil, fmt.Errorf("hosting: the base list must start with the header %q", baseHeader)
	}
	out := map[uint32]bool{}
	for {
		f, err := r.Read()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("hosting: the base list: %w", err)
		}
		line, _ := r.FieldPos(0)
		n, ok := parseASN(f[0])
		if !ok {
			return nil, fmt.Errorf("hosting: the base list: line %d: the AS number must be a positive integer", line)
		}
		if strings.TrimSpace(f[1]) == "" {
			return nil, fmt.Errorf("hosting: the base list: line %d: no name", line)
		}
		out[n] = true
	}
}

// parseEntries は arata の側の一覧 (タブ区切りの 6 欄。# の行と空の行は読まない)。
func parseEntries(name, s string) ([]Entry, error) {
	var out []Entry
	for i, line := range strings.Split(s, "\n") {
		if line == "" || line[0] == '#' {
			continue
		}
		bad := func(msg string) ([]Entry, error) {
			return nil, fmt.Errorf("hosting: %s: line %d: %s", name, i+1, msg)
		}
		f := strings.Split(line, "\t")
		if len(f) != 6 {
			return bad("want 6 tab-separated fields")
		}
		n, ok := parseASN(f[0])
		if !ok {
			return bad("the AS number must be a positive integer")
		}
		if strings.TrimSpace(f[1]) == "" || strings.TrimSpace(f[2]) == "" {
			return bad("want a name and a note")
		}
		for _, u := range f[3:5] {
			if p, err := url.Parse(u); err != nil || p.Scheme != "https" || p.Host == "" {
				return bad("want two https URLs")
			}
		}
		if _, err := time.Parse(time.DateOnly, f[5]); err != nil {
			return bad("the date must be YYYY-MM-DD")
		}
		out = append(out, Entry{n, f[1], f[2], f[3], f[4], f[5]})
	}
	return out, nil
}

// parseASN は正の AS 番号 (頭に 0 や符号の無い 10 進数)。
func parseASN(s string) (uint32, bool) {
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || n == 0 || s[0] == '0' {
		return 0, false
	}
	return uint32(n), true
}
