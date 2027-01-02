package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/subcmd"
)

// newConfigShowCmd は、設定を読んだ結果を見せる config show コマンド (サブコマンド endpoints)。
func newConfigShowCmd(d *Deps, g *globalFlags) *subcmd.Command {
	cmd := &subcmd.Command{
		Use:   "show",
		Short: "設定を読んだ結果 (名前を開いた後の、実際に効く値) を出す (config show endpoints)",
	}
	cmd.AddCommand(newConfigShowEndpointsCmd(d, g))
	return cmd
}

func newConfigShowEndpointsCmd(d *Deps, g *globalFlags) *subcmd.Command {
	var format string
	cmd := &subcmd.Command{
		Use:   "endpoints",
		Short: "名前付きの口 (endpoints・endpoint_groups) と、検査ごとの行・最終の値・値を書いた場所を出す (AWS にもストアにも繋がない)",
		Long: `設定 (-c、省略時は ARATA_CONFIG か ./arata.yaml) の名前付きの口と束、口の行を書いた検査ごとに、行と最終の値を出す (ADR 0153)。

  - 値を継ぐ層は 2 つだけ: 検査の値 (checks: に書いた値か、既定値) → その検査の行 ({ use: 名前, 上書き… })。周期 (プロファイル) では変わらない
  - 値ごとに、書いた場所を出す: endpoint (口の名前を書いた行)、group (束の名前を書いた行)、checks (検査の値)、default (既定値)
  - 1 つの要求は、上から最初に当たった 1 行だけ。上の行で使った口は、下の束から除いて出す (members)
  - どの行にも書いていない口の扱いも出す: write_repeat は検査の値で数え (check_values)、ほかの検査は数えない (not_counted)。
    名前は書いていなくても、パスが広い行 (全部に当たる口など) に丸ごと入る口は、その行に出す (covers)

平常帯についての注意 (endpoint_abuse・endpoint_denied_spike・endpoint_error_spike): 貯めた値の鍵は、行に書いた名前。
行の名前を変える・口を束にまとめる・束から口を行に出すと、その名前の平常帯は 0 から始まる (前の名前の値は引き継がない)。
平常帯が貯まるまで (baseline の日数) は、絶対の線 (min_count など) だけで判定する。分ける前に、線を確かめる。

  arata config show endpoints                  人向けの一覧
  arata config show endpoints --format json    機械が読む形 (スキーマは arata schema arata-config-endpoints)

text の出力は人向けで、文言は版をまたいで変わるので、機械で読まない。`,
		Args: subcmd.NoArgs,
		Run: func(context.Context, []string) error {
			if format != "text" && format != "json" {
				return configErr(d, fmt.Errorf("unknown format %q (text|json)", format))
			}
			path, err := configPath(d, g)
			if err != nil {
				return err
			}
			cfg, err := config.Load(path)
			if err != nil {
				return configErr(d, err)
			}
			v := cfg.EndpointsView()
			if format == "json" {
				return writeJSON(d, v)
			}
			return writeEndpointsText(d, v)
		},
	}
	cmd.StringVar(&format, "format", "text", "出力形式 (text|json)。json は機械が読む形 (arata schema arata-config-endpoints)")
	return cmd
}

// writeEndpointsText は人向けの一覧を書く。
func writeEndpointsText(d *Deps, v config.EndpointsView) error {
	var b strings.Builder
	if len(v.Endpoints) == 0 {
		b.WriteString("名前付きの口 (endpoints:) はありません。\n")
	}
	vals := func(vs []config.RowValue) string {
		if len(vs) == 0 {
			return ""
		}
		parts := make([]string, len(vs))
		for i, x := range vs {
			parts[i] = fmt.Sprintf("%s=%v (%s)", x.Key, x.Value, x.Origin)
		}
		return "  " + strings.Join(parts, "、")
	}
	if len(v.Endpoints) > 0 {
		b.WriteString("口 (endpoints)\n")
	}
	for _, e := range v.Endpoints {
		fmt.Fprintf(&b, "  %s", e.Name)
		if len(e.Groups) > 0 {
			fmt.Fprintf(&b, "  (束: %s)", strings.Join(e.Groups, ", "))
		}
		b.WriteString("\n")
		for _, def := range e.Defs {
			m := "全部のメソッド"
			if len(def.Methods) > 0 {
				m = strings.Join(def.Methods, ",")
			}
			if len(def.FrontMethods) > 0 {
				m += " (手前のログでは " + strings.Join(def.FrontMethods, ",") + " も)"
			}
			ext := ""
			if def.AnyExtension {
				ext = "  (拡張子つきも)"
			}
			fmt.Fprintf(&b, "    %s  %s%s\n", m, strings.Join(def.Paths, " "), ext)
		}
		for _, u := range e.Uses {
			row := ""
			if u.ByPath {
				row = " (パスが " + u.Row + " の行に入る)"
			} else if u.Row != e.Name {
				row = " (束 " + u.Row + " の行)"
			}
			fmt.Fprintf(&b, "    → %s%s%s\n", u.Where, row, vals(u.Values))
		}
	}
	if len(v.Groups) > 0 {
		b.WriteString("束 (endpoint_groups)\n")
	}
	for _, g := range v.Groups {
		fmt.Fprintf(&b, "  %s: %s\n", g.Name, strings.Join(g.Members, ", "))
	}
	if len(v.Checks) > 0 {
		b.WriteString("検査の行 (1 つの要求は、上から最初に当たった 1 行だけ)\n")
	}
	for _, c := range v.Checks {
		fmt.Fprintf(&b, "  %s\n", c.Where)
		for i, r := range c.Rows {
			kind := ""
			if r.Kind == config.OriginGroupRow {
				kind = " [束: " + strings.Join(r.Members, ", ") + "]"
			}
			if len(r.Covers) > 0 {
				kind += " [パスが入る口: " + strings.Join(r.Covers, ", ") + "]"
			}
			fmt.Fprintf(&b, "    %d. %s%s%s\n", i+1, r.Name, kind, vals(r.Values))
		}
		rest := "数えない"
		if c.Unlisted == config.UnlistedCheckValues {
			rest = "検査の値で数える"
		}
		names := "なし"
		if len(c.UnlistedEndpoints) > 0 {
			names = strings.Join(c.UnlistedEndpoints, ", ")
		}
		fmt.Fprintf(&b, "    行に無い口: %s (%s)\n", rest, names)
	}
	if len(v.CheckSources) > 0 {
		b.WriteString("検査が読むソース (ソースは出す種類だけを書き、どのソースを読むかは検査が決める)\n")
	}
	for _, c := range v.CheckSources {
		parts := make([]string, len(c.Sources))
		for i, s := range c.Sources {
			y := strings.Join(s.Yields, "・")
			if len(s.Yields) == 1 {
				y += " だけ"
			}
			parts[i] = fmt.Sprintf("%s (%s)", s.ID, y)
		}
		how := "sources"
		if c.Auto {
			how = "sources (書いていないので自動)"
		}
		fmt.Fprintf(&b, "  %s  %s: %s\n", c.Check, how, strings.Join(parts, ", "))
	}
	_, err := d.Stdout.Write([]byte(b.String()))
	return err
}
