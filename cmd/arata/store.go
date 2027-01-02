package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/CircleAround/arata/internal/engine"
	"github.com/CircleAround/arata/internal/store"
	"github.com/CircleAround/arata/internal/subcmd"
)

// store stats --format json のスキーマの名前と版 (ADR 0054)。
const (
	storeStatsSchema        = "store-stats"
	storeStatsSchemaVersion = 1
)

// storeStatsOutput は store stats の結果。行の中身 (key・利用者の ID・IP・ソースの名前) は持たない。
type storeStatsOutput struct {
	Schema        string `json:"schema" jsonschema:"const=store-stats"`
	SchemaVersion int    `json:"schema_version" jsonschema:"const=1"`
	// DatabaseBytes は SQLite の大きさ (S3 のストアでは展開後)、FreeBytes はそのうち空いている分。
	DatabaseBytes int64 `json:"database_bytes"`
	FreeBytes     int64 `json:"free_bytes"`
	// LimitBytes は開ける大きさの上限 (S3 のストアだけ)。
	LimitBytes int64             `json:"limit_bytes,omitempty"`
	Tables     []storeStatsTable `json:"tables"`
}

// storeStatsTable は表 1 つ分 (大きい順)。Bytes は索引を含む。
type storeStatsTable struct {
	Name  string `json:"name"`
	Rows  int64  `json:"rows"`
	Bytes int64  `json:"bytes"`
	// Names は値の名前ごとの内訳 (metrics の metric、metric_parts のクエリ)。分けない表には無い。
	Names []storeStatsName `json:"names,omitempty"`
}

type storeStatsName struct {
	Name string `json:"name"`
	Rows int64  `json:"rows"`
	// ApproxBytes は、表の大きさを行の文字の量で分けた概算。
	ApproxBytes int64 `json:"approx_bytes"`
	// Oldest は最も古い日 (YYYY-MM-DD)。
	Oldest string `json:"oldest,omitempty"`
}

func newStoreCmd(d *Deps, g *globalFlags) *subcmd.Command {
	cmd := &subcmd.Command{
		Use:   "store",
		Short: "ストアの大きさを、表と値の名前ごとに出す (store stats。読むだけ)",
	}
	cmd.AddCommand(newStoreStatsCmd(d, g))
	return cmd
}

func newStoreStatsCmd(d *Deps, g *globalFlags) *subcmd.Command {
	var format string
	cmd := &subcmd.Command{
		Use:   "stats",
		Short: "ストアの SQLite の行の数と大きさを、表と値の名前ごとに、大きい順に出す",
		Long: `ストアの SQLite を複製して開き、表と値の名前ごとの行の数・大きさ・最も古い日を出す。ストアには何も書かず、ログも読まない。
行の中身 (利用者の ID・IP・パス・ソースの名前) は出さない。値の名前ごとの大きさは概算。
S3 のストアは、展開後の大きさが上限を超えると開けなくなる (半分を超えたら run が STORE_LARGE を警告する)。`,
		Run: func(ctx context.Context, _ []string) error {
			if format != "text" && format != "json" {
				return formatErr(format, "text|json")
			}
			cfg, err := loadConfig(d, g)
			if err != nil {
				return err
			}
			st, err := engine.StoreStats(ctx, cfg, d.Engine)
			if err != nil {
				return err
			}
			out := storeStatsOutput{Schema: storeStatsSchema, SchemaVersion: storeStatsSchemaVersion, DatabaseBytes: st.DatabaseBytes, FreeBytes: st.FreeBytes, Tables: []storeStatsTable{}}
			if cfg.Store.Scheme == "s3" {
				out.LimitBytes = store.MaxDatabaseBytes
			}
			for _, t := range st.Tables {
				x := storeStatsTable{Name: t.Name, Rows: t.Rows, Bytes: t.Bytes}
				for _, n := range t.Names {
					x.Names = append(x.Names, storeStatsName{Name: n.Name, Rows: n.Rows, ApproxBytes: n.Bytes, Oldest: n.Oldest})
				}
				out.Tables = append(out.Tables, x)
			}
			return writeStoreStats(d, format, out)
		},
	}
	cmd.StringVar(&format, "format", "text", "出力形式 (text|json)")
	return cmd
}

func writeStoreStats(d *Deps, format string, out storeStatsOutput) error {
	if format == "json" {
		b, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			return err
		}
		_, err = d.Stdout.Write(append(b, '\n'))
		return err
	}
	mb := func(n int64) string { return fmt.Sprintf("%.1f MB", float64(n)/1e6) }
	var w strings.Builder
	fmt.Fprintf(&w, "SQLite: %s (うち空き %s)", mb(out.DatabaseBytes), mb(out.FreeBytes))
	if out.LimitBytes > 0 {
		fmt.Fprintf(&w, "、上限 %s の %.1f%%", mb(out.LimitBytes), 100*float64(out.DatabaseBytes)/float64(out.LimitBytes))
	}
	w.WriteString("\n")
	for _, t := range out.Tables {
		fmt.Fprintf(&w, "%s: %d 行、%s\n", t.Name, t.Rows, mb(t.Bytes))
		for _, n := range t.Names {
			fmt.Fprintf(&w, "  %-40s %10d 行  約 %10s  %s\n", n.Name, n.Rows, mb(n.ApproxBytes), n.Oldest)
		}
	}
	_, err := d.Stdout.Write([]byte(w.String()))
	return err
}
