package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/CircleAround/arata/internal/iporgs"
	"github.com/CircleAround/arata/internal/subcmd"
)

// ipOrgsKnown は build が確かめる、答えの分かっている IP (テストで差し替える)。
var ipOrgsKnown = iporgs.KnownAnswers

func newIPOrgsCmd(d *Deps) *subcmd.Command {
	cmd := &subcmd.Command{
		Use:   "iporgs",
		Short: "IP の組織 (AS の会社名) と国の表 (ip_orgs) を、手元に取った DB-IP Lite の一覧からまとめる (iporgs build)",
	}
	cmd.AddCommand(newIPOrgsBuildCmd(d))
	return cmd
}

func newIPOrgsBuildCmd(d *Deps) *subcmd.Command {
	var asnPath, countryPath, out string
	var force bool
	cmd := &subcmd.Command{
		Use:   "build",
		Short: "手元に取った DB-IP Lite の 2 つの一覧 (ASN と国。配布のままの .csv.gz) を読み、設定の ip_orgs が読む 1 つのファイルにまとめる",
		Long: `利用者が手元に取った DB-IP Lite の ASN と国の一覧を読み、組織と国の表にまとめて --out に書く (ADR 0129)。
arata は一覧を取りに行かない (取り方は arata help ai ip_orgs)。ファイルの名前は配布のまま (dbip-asn-lite-YYYY-MM.csv.gz と
dbip-country-lite-YYYY-MM.csv.gz)。月を名前から取り、2 つの月が違えば止まる。同じ一覧からは同じファイルになる (build の時刻は書かない)。
次のどれかに外れたら、何も書かずに止める (--out の前のファイルはそのまま):
  - 形: 範囲の重なり・順番・始点と終点の逆転、AS 番号、国の符号
  - 答えの分かっている IP (公開の DNS と NIST の時刻サーバー) の AS 番号と国
  - 前の --out からの変わり方: AS・会社名・国・範囲の数のどれかが 20% を超えて変わった
--force は後ろの 2 つだけを通す (正しい変化だと人が確かめたとき)。形の誤りは通さない。`,
		Run: func(_ context.Context, _ []string) error {
			if asnPath == "" || countryPath == "" || out == "" {
				return configErr(d, errors.New("--asn, --country and --out are required"))
			}
			a, err := readLimited(asnPath, iporgs.MaxInputBytes)
			if err != nil {
				return configErr(d, fmt.Errorf("iporgs: asn: %w", err))
			}
			c, err := readLimited(countryPath, iporgs.MaxInputBytes)
			if err != nil {
				return configErr(d, fmt.Errorf("iporgs: country: %w", err))
			}
			tb, err := iporgs.Build(iporgs.Input{Name: asnPath, Data: a}, iporgs.Input{Name: countryPath, Data: c})
			if err != nil {
				return configErr(d, err)
			}
			for _, s := range tb.Sources() {
				fmt.Fprintf(d.Stdout, "%s %s sha256 %s\n", s.Dataset, s.Month, s.SHA256)
			}
			fmt.Fprintln(d.Stdout, ipOrgsSummary(tb))
			bad := 0
			show := func(title string, checks []iporgs.Check) {
				fmt.Fprintln(d.Stdout, title)
				for _, x := range checks {
					mark := "ok"
					if !x.OK {
						mark = "NG"
						bad++
					}
					fmt.Fprintf(d.Stdout, "  %s  %s\n", mark, x.Detail)
				}
			}
			show("known answers:", tb.CheckKnown(ipOrgsKnown))
			old, err := readIPOrgs(out)
			switch {
			case errors.Is(err, fs.ErrNotExist):
				fmt.Fprintln(d.Stdout, "change from the previous file: no previous file")
			case err != nil:
				show("change from the previous file:", []iporgs.Check{{Detail: "cannot read the previous file: " + err.Error()}})
			default:
				show(fmt.Sprintf("change from the previous file (%s, limit %d%%):", old.Sources()[0].Month, iporgs.MaxChangePercent), tb.CheckChange(old))
			}
			if bad > 0 && !force {
				return configErr(d, fmt.Errorf("iporgs: %d checks failed; nothing was written (if a person confirmed that the change is right, add --force; see arata help ai ip_orgs)", bad))
			}
			var buf bytes.Buffer
			if err := tb.Write(&buf); err != nil {
				return err
			}
			if buf.Len() > iporgs.MaxBytes {
				return configErr(d, fmt.Errorf("iporgs: the table is larger than %d bytes", iporgs.MaxBytes))
			}
			if err := writeAtomic(out, buf.Bytes()); err != nil {
				return configErr(d, fmt.Errorf("iporgs: write %s: %w", out, err))
			}
			if bad > 0 {
				fmt.Fprintf(d.Stdout, "wrote %s (--force: %d failed checks were passed)\n", out, bad)
				return nil
			}
			fmt.Fprintf(d.Stdout, "wrote %s\n", out)
			return nil
		},
	}
	cmd.StringVar(&asnPath, "asn", "", "DB-IP Lite の ASN の一覧 (dbip-asn-lite-YYYY-MM.csv.gz。名前は配布のまま)")
	cmd.StringVar(&countryPath, "country", "", "DB-IP Lite の国の一覧 (dbip-country-lite-YYYY-MM.csv.gz。名前は配布のまま)")
	cmd.StringVar(&out, "out", "", "書き出すファイル (必須。設定の ip_orgs が指すもの)")
	cmd.BoolVar(&force, "force", false, "答えの分かっている IP と、前のファイルからの変わり方の確かめに外れても書く (人が確かめたときだけ。形の誤りは通さない)")
	return cmd
}

func readIPOrgs(path string) (*iporgs.Table, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return iporgs.Parse(f)
}

// ipOrgsSummary は表の月と大きさ (build と config check の人向けの行)。
func ipOrgsSummary(t *iporgs.Table) string {
	c := t.Counts()
	month := ""
	if s := t.Sources(); len(s) > 0 {
		month = strings.TrimSpace(s[0].Month)
	}
	return fmt.Sprintf("DB-IP Lite %s: %d AS, %d companies, %d countries, %d IPv4 ranges, %d IPv6 ranges", month, c.Names, c.Orgs, c.Countries, c.IPv4, c.IPv6)
}
