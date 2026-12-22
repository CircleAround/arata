package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/CircleAround/arata/docs/ai"
	"github.com/CircleAround/arata/internal/subcmd"
	"github.com/CircleAround/arata/schemas"
)

// rootLong はルートのヘルプ。「とりあえず叩けば何をすればよいか分かる」ように、人向けの手順と AI 向けの入口を最初に出す。
const rootLong = `arata は AWS のログと設定を定期的に改め、前回から新しく発生したもの (新規の主体・送信元・設定変更) を報せる監査エンジン。
収集・保存・差分判定・レポート生成 (report.json / report.md) までを行う。通知と要約は組み込み側の仕事。

はじめての手順:
  1. arata config init                             推奨設定の雛形を ./arata.yaml に書き出す (name / store / sources を編集する)
  2. arata doctor                                  権限・ロググループ・ログ形式の解釈率を確かめる (記録の出し方は arata help ai logs)
  3. arata init                                    ベースラインを収集する (findings は出さない)
  4. arata run --profile daily --out out/          差分を判定し out/report.md と report.json を出す
  5. arata review                                  最初の run の指摘を、通知を始める前に 1 件ずつ片付ける (流れは arata help ai onboarding)

設定ファイルは -c で指定する。省略時は環境変数 ARATA_CONFIG、無ければカレントディレクトリの ./arata.yaml を読む。
実行されるのは設定の profiles に書いたチェックだけ (暗黙の既定は無い)。効いている中身は arata profiles、
新しい版との差分は arata config init --diff で確かめる。設定と allowlist.yaml の形だけなら arata config check (AWS に繋がない)。

出力を機械 (スクリプト・CI) で読むときは --format json と report.json を読む。読んでよい項目は arata schema (JSON Schema) にある。
表や文 (table / text / md、ログの msg) は人向けで、版をまたいで変わるので機械で読まない。

AI (LLM) から使う場合は ` + "`arata help ai`" + ` を最初に読んでください (report の読み方は ` + "`arata help ai report`" + `、承認判断は ` + "`arata help ai approve`" + `、
チェックごとの対処手順は ` + "`arata help ai playbook <check>`" + `、GitHub Actions で動かす環境を作る・見直すときは ` + "`arata help ai runtime`" + `、導入の流れは ` + "`arata help ai onboarding`" + `、
どの記録があればどのチェックが動くかとログの出し方は ` + "`arata help ai logs`" + `、設定の項目の一覧は ` + "`arata help ai config`" + `)。`

// newAICmd は AI 向けの文書を出すトップレベルのコマンド。`arata help ai [topic]` も同じものを出す。
// 決定: help の下に置くとコマンド一覧に出ないので、トップレベルの ai として一覧に見せる。
func newAICmd(d *Deps) *subcmd.Command {
	var format string
	cmd := &subcmd.Command{
		Use:   "ai [report|approve|runtime|onboarding|logs|request_lines|config [節]|allowlist|aratam-config|playbook [check]|threats [id]]",
		Short: "AI (LLM) 向けの使い方 (arata help ai と同じ。最初に読む)",
		Long:  "AI (LLM) 向けの使い方を出す。トピック: (なし) 全体像 / report report.json の読み方と要約の手順 / approve 承認判断の基準 /\nruntime GitHub Actions で動かす利用者の環境 (リポジトリの設定・OIDC の信頼・context_file の下書き) のチェックリスト /\nonboarding 導入の流れ (init の後の最初の run を通知の前に片付ける手順と、ack / snooze / resolve の使い分け) /\nlogs 記録の集め方 (どの記録があればどのチェックが動くか、ALB・WAF・nginx・アプリのログの出し方、doctor の読み方) /\nrequest_lines 1 リクエストが複数行のアプリのログ (Rails の既定のログなど) を format: request_lines で読む設定の書き方と確かめ方 /\nconfig 設定ファイル (arata.yaml) の項目の読み方と節の一覧 (config <節> で、その節の項目・型と範囲・書かないとき・説明) /\nallowlist 既知リスト (allowlist.yaml) の項目 / aratam-config aratam の設定 (aratam.yaml) の項目 /\nplaybook チェックごとの対処手順の一覧 (playbook <check> で本文) /\nthreats 公開された攻撃の事例と、arata のどのチェックで何が見えるか・見えないかの対応表 (threats <id> で本文)。\n--format json で {topic, title, sections: [{title, body}]} を返す。",
		Args:  subcmd.MaximumNArgs(2),
		Run: func(ctx context.Context, args []string) error {
			return writeAIDoc(d.Stdout, strings.Join(args, " "), format)
		},
	}
	cmd.StringVar(&format, "format", "md", "出力形式 (md|json)")
	return cmd
}

func writeAIDoc(w io.Writer, sub, format string) error {
	t, err := ai.Lookup(sub)
	if err != nil {
		return err // Execute が CONFIG_INVALID としてログに出し、終了コード 2
	}
	switch format {
	case "md":
		_, err = io.WriteString(w, t.Markdown())
		return err
	case "json":
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		return enc.Encode(t.Parse())
	}
	return fmt.Errorf("unknown format %q (md|json)", format)
}

// newSchemaCmd は `arata schema [名前]`。機械が読む出力の JSON Schema を出す (ADR 0054)。`arata help schema [名前]` も同じものを出す。
// aratam schema と同じファイルを出す (どちらのコマンドも全部のスキーマを持つ)。
func newSchemaCmd(d *Deps) *subcmd.Command {
	return &subcmd.Command{
		Use:   "schema [名前]",
		Short: "機械が読む出力 (--format json、report.json) の JSON Schema を出す (引数なしで名前の一覧)",
		Long:  schemas.Long,
		Args:  subcmd.MaximumNArgs(1),
		Run: func(_ context.Context, args []string) error {
			return writeSchema(d, args)
		},
	}
}

func writeSchema(d *Deps, args []string) error {
	name := ""
	switch len(args) {
	case 0:
	case 1:
		name = args[0]
	default:
		return configErr(d, errors.New("usage: arata schema [名前]"))
	}
	if _, ok := schemas.Lookup(name); name != "" && !ok {
		return configErr(d, fmt.Errorf("no schema named %q (%s)", name, strings.Join(schemas.Names(), ", ")))
	}
	return schemas.Write(d.Stdout, name)
}

// newHelpCmd は `arata help [command]`。`arata help ai [topic]` は ai コマンドと同じものを出す。それ以外はそのコマンドのヘルプ (見つからなければルート)。
func newHelpCmd(d *Deps, root *subcmd.Command) *subcmd.Command {
	var format string
	cmd := &subcmd.Command{
		Use:   "help [command]",
		Short: "コマンドのヘルプ (arata help ai で AI 向けの使い方、arata help schema で出力の JSON Schema)",
		Run: func(ctx context.Context, args []string) error {
			if len(args) > 0 && args[0] == "ai" {
				if len(args) > 3 {
					return errors.New("usage: arata help ai [report|approve|runtime|onboarding|logs|request_lines|config [節]|allowlist|aratam-config|playbook [check]|threats [id]]")
				}
				return writeAIDoc(d.Stdout, strings.Join(args[1:], " "), format)
			}
			if len(args) > 0 && args[0] == "schema" {
				return writeSchema(d, args[1:])
			}
			target := root.FindPath(args)
			if target == nil {
				target = root
			}
			target.WriteHelp(d.Stdout)
			return nil
		},
	}
	cmd.StringVar(&format, "format", "md", "help ai の出力形式 (md|json)")
	return cmd
}
