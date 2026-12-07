package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/CircleAround/arata/internal/ipranges"
	"github.com/CircleAround/arata/internal/subcmd"
)

func newIPRangesCmd(d *Deps) *subcmd.Command {
	cmd := &subcmd.Command{
		Use:   "ipranges",
		Short: "クラウドの事業者の IP の範囲と中継・匿名のネットワークの出口の一覧 (ip_ranges) を、手元に取った公開の一覧からまとめる (ipranges build)",
	}
	cmd.AddCommand(newIPRangesBuildCmd(d))
	return cmd
}

func newIPRangesBuildCmd(d *Deps) *subcmd.Command {
	var awsPath, gcpPath, azurePath, ociPath, relayPath, relayFetched, torPath, torFetched, out string
	cmd := &subcmd.Command{
		Use:   "build",
		Short: "手元に取った事業者の一覧 (AWS・Google Cloud・Azure・OCI・iCloud プライベートリレー・Tor の出口。どれも省略可) を読み、設定の ip_ranges が読む 1 つのファイルにまとめる",
		Long: `利用者が手元に取った公開の一覧を読み、事業者ごとに取り出す範囲を (事業者, リージョン) ごとにまとめて --out に書く (ADR 0095)。
arata は一覧を取りに行かない (取り方は arata help ai ip_ranges)。
  AWS: ip-ranges.json の service AMAZON / Google Cloud: cloud.json の全部 / Azure: ServiceTags_Public_YYYYMMDD.json の AzureCloud
  (ファイルの名前は配布のまま。版の日付を名前から取る) / OCI: public_ip_ranges.json のタグ OCI
  iCloud プライベートリレー: egress-ip-ranges.csv (中継の出口。ADR 0104)。一覧に版も日付も無いので、取った日を --icloud-relay-fetched に渡す
  Tor の出口: torbulkexitlist (匿名のネットワークの出口。ADR 0107。1 行に 1 つの IP)。一覧に版も日付も無いので、取った日を --tor-exit-fetched に渡す
ファイルの頭に、事業者ごとの元の版・版の日・ファイルの名前・SHA-256 を書く。build の時刻は書かない (同じ一覧からは同じファイル)。
読めない一覧が 1 つでもあれば、何も書かずに止める (--out の前のファイルはそのまま)。`,
		Run: func(_ context.Context, _ []string) error {
			if out == "" {
				return configErr(d, errors.New("--out is required (the file that ip_ranges in the config points to)"))
			}
			if (relayPath == "") != (relayFetched == "") {
				return configErr(d, errors.New("--icloud-relay and --icloud-relay-fetched go together (the list has no version, so give the date it was fetched, YYYY-MM-DD)"))
			}
			if (torPath == "") != (torFetched == "") {
				return configErr(d, errors.New("--tor-exit and --tor-exit-fetched go together (the list has no version, so give the date it was fetched, YYYY-MM-DD)"))
			}
			var inputs []ipranges.Input
			for _, x := range []struct{ provider, path, fetched string }{{ipranges.AWS, awsPath, ""}, {ipranges.GCP, gcpPath, ""}, {ipranges.Azure, azurePath, ""}, {ipranges.OCI, ociPath, ""},
				{ipranges.ICloudRelay, relayPath, relayFetched}, {ipranges.TorExit, torPath, torFetched}} {
				if x.path == "" {
					continue
				}
				b, err := readLimited(x.path, ipranges.MaxInputBytes)
				if err != nil {
					return configErr(d, fmt.Errorf("ipranges: %s: %w", x.provider, err))
				}
				inputs = append(inputs, ipranges.Input{Provider: x.provider, Name: x.path, Data: b, Fetched: x.fetched})
			}
			tb, err := ipranges.Build(inputs)
			if err != nil {
				return configErr(d, err)
			}
			var buf bytes.Buffer
			if err := tb.Write(&buf); err != nil {
				return err
			}
			if err := writeAtomic(out, buf.Bytes()); err != nil {
				return configErr(d, fmt.Errorf("ipranges: write %s: %w", out, err))
			}
			counts := map[string]int{}
			for _, r := range tb.Ranges() {
				counts[r.Provider]++
			}
			fmt.Fprintf(d.Stdout, "wrote %s\n", out)
			for _, s := range tb.Sources() {
				fmt.Fprintf(d.Stdout, "  %-12s %6d ranges  %s  %s (%s)\n", s.Provider, counts[s.Provider], s.Date, s.File, s.Version)
			}
			return nil
		},
	}
	cmd.StringVar(&awsPath, "aws", "", "AWS の ip-ranges.json")
	cmd.StringVar(&gcpPath, "gcp", "", "Google Cloud の cloud.json")
	cmd.StringVar(&azurePath, "azure", "", "Azure の ServiceTags_Public_YYYYMMDD.json (名前は配布のまま)")
	cmd.StringVar(&ociPath, "oci", "", "OCI の public_ip_ranges.json")
	cmd.StringVar(&relayPath, "icloud-relay", "", "iCloud プライベートリレーの egress-ip-ranges.csv (中継の出口。ADR 0104)")
	cmd.StringVar(&relayFetched, "icloud-relay-fetched", "", "--icloud-relay の一覧を取った日 (YYYY-MM-DD。一覧に版が無いので、これを版にする)")
	cmd.StringVar(&torPath, "tor-exit", "", "Tor の出口の一覧 torbulkexitlist (匿名のネットワークの出口。ADR 0107)")
	cmd.StringVar(&torFetched, "tor-exit-fetched", "", "--tor-exit の一覧を取った日 (YYYY-MM-DD。一覧に版が無いので、これを版にする)")
	cmd.StringVar(&out, "out", "", "書き出すファイル (必須。設定の ip_ranges が指すもの)")
	return cmd
}

func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("larger than %d bytes", limit)
	}
	return b, nil
}

// writeAtomic は同じディレクトリの一時ファイルに書いてから入れ替える (途中で止まっても前のファイルが残る)。
func writeAtomic(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// ipRangesSummary は一覧の事業者ごとの版の日と範囲の数 (config check・doctor の人向けの行)。
func ipRangesSummary(t *ipranges.Table) string {
	counts := map[string]int{}
	for _, r := range t.Ranges() {
		counts[r.Provider]++
	}
	var parts []string
	for _, s := range t.Sources() {
		parts = append(parts, fmt.Sprintf("%s %s (%d ranges)", s.Provider, s.Date, counts[s.Provider]))
	}
	return strings.Join(parts, ", ")
}
