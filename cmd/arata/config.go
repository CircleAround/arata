package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/CircleAround/arata/internal/yamlkeys"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/checks"
	"github.com/CircleAround/arata/internal/codes"
	"github.com/CircleAround/arata/internal/collect/cwmetrics"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/engine"
	"github.com/CircleAround/arata/internal/ipranges"
	"github.com/CircleAround/arata/internal/scaffold"
	"github.com/CircleAround/arata/internal/subcmd"
)

// newConfigCmd は設定の雛形と検査を扱う config コマンド (サブコマンド init / check)。
func newConfigCmd(d *Deps, g *globalFlags) *subcmd.Command {
	cmd := &subcmd.Command{
		Use:   "config",
		Short: "設定の雛形を書き出す / 雛形と比べる (config init)、設定と allowlist をオフラインで検査する (config check)、読み取り専用ロールに渡す値を出す (config role-params)、名前付きの口と検査ごとの最終の値を出す (config show endpoints)",
	}
	cmd.AddCommand(newConfigInitCmd(d, g), newConfigCheckCmd(d, g), newConfigRoleParamsCmd(d, g), newConfigShowCmd(d, g))
	return cmd
}

func newConfigInitCmd(d *Deps, g *globalFlags) *subcmd.Command {
	var out, format, auditAccount, by string
	var force, diff bool
	cmd := &subcmd.Command{
		Use:   "init",
		Short: "推奨設定の雛形 (全プロファイル・全チェック・既定パラメータを明示) を書き出す",
		Long: `推奨設定の雛形を YAML で書き出す。全プロファイル (hourly / daily / weekly)、全チェック、各チェックの既定パラメータを
コメント付きで明示する (default-* の省略記法は使わない)。arata は実行時に暗黙の既定を持たず、設定に書いたチェックだけを実行する。

監査する側のアカウントを --audit-account で必ず選ぶ (既定は無い。選ばなければエラー)。選んだ結果は設定の audit_account に残る:

  --audit-account <12 桁の ID>  別のアカウントのロールが、監査対象の読み取り専用ロールを引き受けて監査する
                                (deploy/github-actions/runner.yaml を別のアカウントに置く構成など)。そのアカウントを既知リスト
                                (--out と同じ場所の allowlist.yaml) に account: で書く。書かないと、監査そのものの AssumeRole を
                                unknown_assume_role が high で報告する。既知リストが既にあれば末尾に足す (ほかの行は変えない)
  --audit-account none          外から監査しない (監査対象と同じアカウントの中で動かす・手元の認証で直接動かす)。既知リストには書かない。
                                監査対象のアカウント自身の ID を書いてはいけない (account: がそのアカウントの全主体を承認してしまう。
                                arata doctor が確かめる)。同じアカウントの中の実行用ロールが読み取り専用ロールを引き受けるなら、
                                その実行用ロールを arn: で既知リストに書く

  arata config init --audit-account none                  雛形を ./arata.yaml に書き出す (既存ファイルは --force が無ければ上書きしない)
  arata config init --audit-account 111122223333          ./arata.yaml と ./allowlist.yaml (監査する側のアカウントの項目)
  arata config init --audit-account none --out -          雛形を標準出力に出す (ID を選んでも既知リストは書かず、足す項目を標準エラーに出す)
  arata config init --diff           今の設定 (-c、省略時は ARATA_CONFIG か ./arata.yaml) とこの版の雛形の差分
                                     (どのプロファイルにも入っていないチェック、既定値と違うパラメータ、未知のキー、
                                     エディタ用の行が指す別の版のスキーマ) を表示する

書き出すファイルの 1 行目は、エディタ (yaml-language-server) が補完と検査に使うスキーマの URL (この版のタグのファイル)。
コメントなので run には影響しない。要らなければ消してよい。既にあるファイルには足さない`,
		Args: subcmd.NoArgs,
		Run: func(ctx context.Context, _ []string) error {
			reg := checks.NewRegistry()
			if diff {
				return configDiff(d, g, reg, format)
			}
			id, none, err := config.ParseAuditAccount(auditAccount)
			if err != nil {
				reason := "--audit-account is required"
				if auditAccount != "" {
					reason = "--" + err.Error()
				}
				return configErr(d, fmt.Errorf("%s. Choose who runs the audit of this target (there is no default): "+
					"--audit-account <12-digit AWS account ID> = a role in another account assumes this target's read-only role (for example the GitHub Actions runner role in a separate account); "+
					"init writes audit_account to the config and the account to the allowlist (account:), so that unknown_assume_role does not report the audit itself as high. "+
					"--audit-account none = the audit runs inside the target account or directly with your own credentials; nothing is written to the allowlist", reason))
			}
			body := scaffold.GenerateWith(reg, scaffold.Options{AuditAccount: auditAccount, Version: version})
			now := time.Now
			if d.Engine.Now != nil {
				now = d.Engine.Now
			}
			if out == "-" {
				if !none {
					_, entry, err := scaffold.AuditAllowlist(nil, id, by, now(), version)
					if err != nil {
						return configErr(d, err)
					}
					// 決定 (ADR 0054): これは打った人への案内で、運用で拾うログではない。ログの行 (JSON) にせず、標準エラーに文で出す
					// (標準出力は雛形そのものなので、案内は混ぜない)
					fmt.Fprintf(d.Stderr, "--out - は既知リスト (allowlist.yaml) を書きません。監査する側のアカウント %s の次の項目を、allowlist.yaml の principals に足してください (arata config check が確かめます):\n%s\n", id, entry)
				}
				_, err := d.Stdout.Write(body)
				return err
			}
			cfgFlag := "" // 既定の場所なら -c を付けずに案内する
			if out != defaultConfigFile && out != "./"+defaultConfigFile {
				cfgFlag = " -c " + out
			}
			if _, err := os.Stat(out); err == nil && !force {
				return configErr(d, fmt.Errorf("%s already exists; use --force to overwrite, or --diff%s to compare", out, cfgFlag))
			} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			// 既知リストは雛形の allowlist: allowlist.yaml (設定と同じ場所)。設定を書く前に中身を作り、既知リストを直せないなら何も書かない
			alPath := filepath.Join(filepath.Dir(out), "allowlist.yaml")
			var alBody []byte
			alMsg := "監査する側のアカウントは none (外から監査しない) です。既知リストには何も書いていません。" +
				"同じアカウントの中の実行用ロールが読み取り専用ロールを引き受けるなら、その実行用ロールを arn: で既知リストに書いてください。"
			if !none {
				src, err := os.ReadFile(alPath)
				if err != nil && !errors.Is(err, fs.ErrNotExist) {
					return configErr(d, err)
				}
				alBody, _, err = scaffold.AuditAllowlist(src, id, by, now(), version)
				switch {
				case errors.Is(err, allowlist.ErrAlreadyListed):
					alBody = nil
					alMsg = fmt.Sprintf("%s には監査する側のアカウント %s が既に書いてあります (変更していません)。", alPath, id)
				case err != nil:
					return configErr(d, fmt.Errorf("%s: %w", alPath, err))
				default:
					alMsg = fmt.Sprintf("%s に監査する側のアカウント %s を書きました (account:。監査そのものの AssumeRole を unknown_assume_role が報告しないように)。", alPath, id)
				}
			}
			if err := os.MkdirAll(filepath.Dir(out), 0o750); err != nil {
				return err
			}
			if err := os.WriteFile(out, body, 0o640); err != nil {
				return err
			}
			if alBody != nil {
				if err := allowlist.Write(alPath, alBody); err != nil {
					return err
				}
			}
			fmt.Fprintf(d.Stdout, "%s を書き出しました。name / store / sources を編集してから arata doctor%s を実行してください。\n%s\n", out, cfgFlag, alMsg)
			return nil
		},
	}
	cmd.StringVar(&out, "out", defaultConfigFile, "書き出すファイル (- で標準出力)")
	cmd.StringVar(&auditAccount, "audit-account", "", "監査する側のアカウント (必須): 別のアカウントから監査するならその 12 桁の ID、外から監査しないなら none")
	cmd.StringVar(&by, "by", "", "既知リストの項目の approved_by (省略時は書かない。--audit-account に ID を選んだときだけ)")
	cmd.BoolVar(&force, "force", false, "既存の設定ファイルを上書きする (既知リストは上書きせず、無ければ末尾に足す)")
	cmd.BoolVar(&diff, "diff", false, "設定 (-c、省略時は "+envConfig+" か ./"+defaultConfigFile+") とこの版の雛形の差分を表示する")
	cmd.StringVar(&format, "format", "text", "--diff の出力形式 (text|json)")
	return cmd
}

func configDiff(d *Deps, g *globalFlags, reg *checks.Registry, format string) error {
	path, err := configPath(d, g)
	if err != nil {
		return err
	}
	// 決定: 未知のキーがあると Load は失敗するので、差分は設定ファイルを直接読む (読み込めない設定の直し方を探す用途を含む)
	b, err := os.ReadFile(path)
	if err != nil {
		return configErr(d, err)
	}
	items, err := scaffold.Diff(b, reg)
	if err != nil {
		return configErr(d, err)
	}
	items = append(items, scaffold.DiffEditorLine(b, version)...)
	switch format {
	case "text":
		return scaffold.WriteDiff(d.Stdout, items)
	case "json":
		return writeJSON(d, items)
	}
	return configErr(d, fmt.Errorf("unknown format %q (text|json)", format))
}

// config check --format json のスキーマの名前と版 (ADR 0054)。名前は `arata schema <名前>` の名前。
const (
	configCheckSchema        = "arata-config-check"
	configCheckSchemaVersion = 1
)

// configCheckOutput は config check --format json の出力。行は text の出力の行と同じ内容。
type configCheckOutput struct {
	Schema        string           `json:"schema" jsonschema:"const=arata-config-check"`
	SchemaVersion int              `json:"schema_version" jsonschema:"const=1"`
	OK            bool             `json:"ok" desc:"ng の行が無い (終了コード 0)。warn だけなら true"`
	Rows          []configCheckRow `json:"rows"`
}

type configCheckRow struct {
	Status   string   `json:"status" jsonschema:"enum=ok|warn|ng|skip" desc:"ng が 1 つでもあれば終了コード 2"`
	Item     string   `json:"item" desc:"検査した項目 (config = 設定ファイル、allowlist = 既知リスト、audit_account = 監査する側のアカウントと既知リストの食い違い、ip_ranges = クラウドの事業者の範囲の一覧、ip_orgs = IP の組織と国の表、retention = 保持の期間、check = プロファイルのチェック、source = 設定のソース)。開いた語彙"`
	Path     string   `json:"path,omitempty" desc:"その行が指すファイル (カレントディレクトリの下なら相対パス)。検査していない行 (skip) には無い"`
	Line     int      `json:"line,omitempty" desc:"ファイルの中の行 (分かるときだけ)"`
	Message  string   `json:"message" desc:"人向けの文。文言は固定しない (機械で読まない)"`
	Code     string   `json:"code,omitempty" desc:"機械が読む種類 (分かる行だけ。CHECK_IDLE = プロファイルに入っているが設定のせいで何も見ないチェック。ADR 0118。CONFIG_IGNORED = 書いてあるが読み込みが使わない行 (ADR 0139)。VOLUME_UNJUDGED = source_volume_drop が量を判定できないソース、SOURCE_UNREAD = どのチェックも読まないソース。ADR 0135)。開いた語彙"`
	Check    string   `json:"check,omitempty" desc:"item が check の行の、チェックの名前。item が source の行では、そのソースを判定できないチェック (VOLUME_UNJUDGED)"`
	Source   string   `json:"source,omitempty" desc:"item が source の行の、ソースの id"`
	Profiles []string `json:"profiles,omitempty" desc:"item が check の行の、そのチェックが入っているプロファイル (名前の順)"`
	Key      string   `json:"key,omitempty" desc:"code が CONFIG_IGNORED の行の、読み込みが使わない項目の場所 (例 sources[0].format。キーが null なら ~)"`
}

// ignoredRows は、読み込みが使わない行を 1 つずつ warn の行にする (code CONFIG_IGNORED。ADR 0139)。
func ignoredRows(out *configCheckOutput, item, path string, ig []yamlkeys.Ignored) {
	for _, i := range ig {
		out.Rows = append(out.Rows, configCheckRow{Status: "warn", Item: item, Path: path, Line: i.Line, Code: engine.CodeConfigIgnored, Key: i.Path, Message: i.String()})
	}
}

func newConfigCheckCmd(d *Deps, g *globalFlags) *subcmd.Command {
	var format string
	cmd := &subcmd.Command{
		Use:   "check",
		Short: "設定と allowlist.yaml の形をオフラインで検査する (AWS にもストアにも繋がない。問題があれば終了コード 2)",
		Long: `設定 (-c、省略時は ARATA_CONFIG か ./arata.yaml) と、それが指す allowlist.yaml の形を検査する。
AWS にもストアにも繋がず、認証も要らない。PR の CI で allowlist.yaml の書き間違いをマージの前に止めるのに使う。

  - 設定      未知のキー、型、必須項目、値の範囲、profiles に書いたチェックの名前 (run / doctor が起動時にする検証と同じ規則)
  - audit_account  監査する側のアカウント (config init --audit-account の選択)。12 桁の ID を書いたのに、期限内の account: の項目が
              allowlist に無ければ ng (監査そのものの AssumeRole を unknown_assume_role が high で報告する)。書いていない設定は読めない (ADR 0188)
  - allowlist 未知のキー、主体の指定 (arn / account / arn_pattern のどれか 1 つ)、expires の日付、expected_denied の書式など
              (run / doctor と同じ規則)。同じ主体の項目の重複は warn (run は受け付けるが、expires や tags は片方しか使われない)
              secrets_access の主体 (principal / principal_pattern のどれか 1 つ。principal_pattern はロールの ARN で、
              ワイルドカードは CloudFormation が付ける末尾の乱数の分の、末尾の -* だけ。ADR 0079)、
              bulk: exempt の項目の note・ロールの主体・secrets の glob の広さ (ADR 0073)
              shared_sources の範囲がクラウドの事業者の範囲 (ip_ranges) と重なれば warn (学校・会場の回線ではありえない。ADR 0095)
  - ip_ranges クラウドの事業者の範囲の一覧 (arata ipranges build の出力) の形と、事業者ごとの版。書いたのに読めなければ ng (run も止まる)

行ごとに ok / warn / ng / skip を出す。分かるときは「ファイル:行」を添える。ng が 1 つでもあれば終了コード 2 (warn だけなら 0)。
権限・ロググループ・ログの形式は見ない (arata doctor)。雛形との差分は見ない (arata config init --diff)。

機械で読むときは --format json (スキーマは arata schema arata-config-check)。行は同じ内容で、ファイルと行は path / line に分かれる。
text の出力は人向けで、文言と並びは版をまたいで変わるので、機械で読まない。`,
		Args: subcmd.NoArgs,
		Run: func(context.Context, []string) error {
			if format != "text" && format != "json" {
				return configErr(d, fmt.Errorf("unknown format %q (text|json)", format))
			}
			path, err := configPath(d, g)
			if err != nil {
				return err
			}
			out := configCheckOutput{Schema: configCheckSchema, SchemaVersion: configCheckSchemaVersion, OK: true, Rows: []configCheckRow{}}
			// where は人向けの行の頭と、ログの path (「ファイル:行」。ファイルの無い行は項目の名前)
			where := func(r configCheckRow) string {
				switch {
				case r.Path == "":
					return r.Item
				case r.Line > 0:
					return fmt.Sprintf("%s:%d", r.Path, r.Line)
				}
				return r.Path
			}
			row := func(status, item, file string, line int, msg string) {
				r := configCheckRow{Status: status, Item: item, Path: file, Line: line, Message: msg}
				out.Rows = append(out.Rows, r)
				if status == "ng" {
					out.OK = false
					d.Engine.Logger.Error(msg, "code", engine.CodeConfigInvalid, "path", where(r))
				}
			}
			// finish は結果を書き出す。ng が 1 つでもあれば終了コード 2
			finish := func() error {
				if format == "json" {
					if err := writeJSON(d, out); err != nil {
						return err
					}
				} else {
					for _, r := range out.Rows {
						// 複数行の文言 (YAML の型の誤りの一覧) は字下げして続ける
						fmt.Fprintf(d.Stdout, "%-4s  %s: %s\n", r.Status, where(r), strings.ReplaceAll(r.Message, "\n", "\n      "))
					}
				}
				if !out.OK {
					return &engine.ExitError{Exit: engine.ExitConfig, Err: errors.New("config check found problems")}
				}
				return nil
			}
			abs, err := filepath.Abs(path)
			if err != nil {
				return err
			}
			abs = displayPath(abs)
			cfg, err := config.Load(path)
			if err != nil {
				row("ng", "config", abs, 0, err.Error())
				// 設定が読めなければ allowlist の場所 (allowlist:) が決まらない
				row("skip", "allowlist", "", 0, "設定を読めないので検査していません (設定を直してからもう一度)")
				return finish()
			}
			// 決定 (ADR 0139): 書いてあるが読み込みが使わない行は warn (段 A。ng にしない。今通っている設定を急に止めない)
			ignoredRows(&out, "config", abs, cfg.Ignored)
			reg := checks.NewRegistryFor(cfg.Checks)
			// 決定 (ADR 0082): 重大度の下限を書いたプロファイルの state 型のチェックも、run が止まる誤りなので同じ行で出す
			// 利用者ごとのチェックのクエリの長さも、AWS に繋がずに決まる誤り (ADR 0087 の実装)
			if unknown := slices.Concat(engine.UnknownChecks(cfg, reg), engine.MinSeverityStateChecks(cfg, reg), engine.TrialProblems(cfg, reg), engine.WatchlistProblems(cfg, reg), engine.LongQueries(cfg)); len(unknown) > 0 {
				for _, u := range unknown {
					row("ng", "config", abs, 0, u)
				}
			} else {
				row("ok", "config", abs, 0, fmt.Sprintf("name %s, sources %d, profiles %d", cfg.Name, len(cfg.Sources), len(cfg.Profiles)))
				// 決定 (ADR 0118): プロファイルに入っているが、設定のせいで何も見ないチェック (設定が空・要る記録を出すソースが無い) は warn。
				// 動かないこと自体は誤りではない (雛形のまま置いている設定もある) ので ng にしない。判定は run・doctor と同じ
				for _, ic := range engine.IdleChecks(cfg, reg) {
					out.Rows = append(out.Rows, configCheckRow{Status: "warn", Item: "check", Path: abs, Code: engine.CodeCheckIdle, Check: ic.Check, Profiles: ic.Profiles,
						Message: fmt.Sprintf("%s watches nothing (reports 0 findings without looking): %s (profile %s)", ic.Check, ic.Reason, strings.Join(ic.Profiles, ", "))})
				}
				// 決定 (ADR 0136): 日の行の数が残らないソースは、run が CloudWatch の IncomingLogEvents で量を見る。権限 (cloudwatch:GetMetricData) は
				// AWS に繋がないと分からないので、ここでは ok の行で知らせるだけ (読めなければ run が VOLUME_UNJUDGED を出す。確かめるのは doctor)
				for _, u := range engine.VolumeUnjudgedSources(cfg, reg) {
					out.Rows = append(out.Rows, configCheckRow{Status: "ok", Item: "source", Path: abs, Check: "source_volume_drop", Source: u.Source,
						Message: fmt.Sprintf("source_volume_drop judges %s from CloudWatch IncomingLogEvents (%s); the read-only role needs %s (arata doctor checks it)", u.Source, u.Reason, cwmetrics.ActionGetMetricData)})
				}
				// 決定 (ADR 0154): 同じロググループを別のソースが見るなら、指標を読むのも知らせるのも 1 つだけ
				for _, u := range engine.VolumeSameGroupSources(cfg, reg) {
					out.Rows = append(out.Rows, configCheckRow{Status: "ok", Item: "source", Path: abs, Check: "source_volume_drop", Source: u.Source,
						Message: fmt.Sprintf("source_volume_drop judges %s with %s (same log group; %s is the one that reports)", u.Source, u.SameAs, u.SameAs)})
				}
				// 決定 (ADR 0162): source_hour_gap が判定できないソース (sources: all が外した、日に 1 度だけ読むソース) と、比べるソースが無い設定
				// (続く減りが high にならない) は、ok の行で知らせる (誤りではない)
				for _, n := range engine.HourGapNotes(cfg, reg) {
					out.Rows = append(out.Rows, configCheckRow{Status: "ok", Item: "source", Path: abs, Check: "source_hour_gap", Source: n.Source, Message: n.Message})
				}
				// 決定 (ADR 0135 の 2 節): どのチェックも読まないソースは warn (ng にしない。CHECK_IDLE と同じ考え)
				for _, id := range engine.UnreadSources(cfg, reg) {
					out.Rows = append(out.Rows, configCheckRow{Status: "warn", Item: "source", Path: abs, Code: engine.CodeSourceUnread, Source: id,
						Message: fmt.Sprintf("no check in any profile reads source %s (run never collects it): add it to a check's sources, or remove it", id)})
				}
			}
			if s := engine.UserIDHourNotice(cfg, reg); s != "" {
				row("warn", "check", abs, 0, s) // ADR 0164
			}
			for _, s := range engine.QueryIDNotices(cfg, reg) {
				row("warn", "check", abs, 0, s) // ADR 0169
			}
			if s := engine.WAFChangeNotice(cfg); s != "" {
				row("warn", "check", abs, 0, s) // ADR 0180
			}
			if s := engine.PaymentProbeNotice(cfg); s != "" {
				row("warn", "check", abs, 0, s) // ADR 0165
			}
			if s := engine.UserIPDaysNotice(cfg); s != "" {
				row("warn", "retention", abs, 0, s) // 黙って延ばさない (ADR 0131)
			}
			// 決定 (ADR 0095 の 2 節): ip_ranges は書いたときだけ見る (書かなければ行も出さない。引かないのが既定)
			var ranges *ipranges.Table
			if cfg.IPRanges != "" {
				rp := displayPath(cfg.IPRanges)
				if t, err := engine.LoadIPRanges(cfg); err != nil {
					row("ng", "ip_ranges", rp, 0, err.Error())
				} else {
					ranges = t
					row("ok", "ip_ranges", rp, 0, ipRangesSummary(t))
				}
			}
			if s := engine.UserWatchNoOrgs(cfg); s != "" {
				row("warn", "ip_orgs", abs, 0, s) // 国外を判定できないまま黙って動かさない (ADR 0144)
			}
			// 組織と国の表 (ADR 0129)。run は読めなくても止まらない (user_multi_source が今までの判定に戻る) が、書いた物が読めないのは設定の誤りなので ng
			if cfg.IPOrgs != "" {
				rp, orgsNow := displayPath(cfg.IPOrgs), time.Now
				if d.Engine.Now != nil {
					orgsNow = d.Engine.Now
				}
				if t, err := engine.LoadIPOrgs(cfg, orgsNow()); err != nil {
					row("ng", "ip_orgs", rp, 0, err.Error())
				} else {
					row("ok", "ip_orgs", rp, 0, ipOrgsSummary(t))
				}
			}
			b, err := os.ReadFile(cfg.Allowlist)
			alPath := displayPath(cfg.Allowlist)
			var list *allowlist.List // 読めた既知リスト (無ければ空として audit_account と突き合わせる)
			alOK := true
			switch {
			case errors.Is(err, fs.ErrNotExist):
				// run は allowlist が無ければ空として動く (init の直後を許す) ので、エラーにはしない
				row("warn", "allowlist", alPath, 0, "file not found (arata treats it as an empty allowlist)")
			case err != nil:
				alOK = false
				row("ng", "allowlist", alPath, 0, err.Error())
			default:
				checkNow := time.Now
				if d.Engine.Now != nil {
					checkNow = d.Engine.Now
				}
				l, problems := allowlist.Check(b, checkNow())
				for _, p := range problems {
					status := "ng"
					if p.Warn {
						status = "warn"
					}
					row(status, "allowlist", alPath, p.Line, p.Msg)
				}
				if l != nil {
					ignoredRows(&out, "allowlist", alPath, l.Ignored)
				}
				list, alOK = l, l != nil
				if l != nil && ranges != nil {
					// 決定 (ADR 0095 の 5 節): 人の多い送信元として登録した範囲が、実はクラウドの範囲だった、に気づけるように warn (VPN・プロキシの出口はありうるので ng にしない)
					lines := allowlist.SharedSourceLines(b)
					for i, e := range l.SharedSources {
						p, err := netip.ParsePrefix(e.CIDR)
						if err != nil {
							continue
						}
						if over := ranges.Overlapping(p.Masked()); len(over) > 0 {
							row("warn", "allowlist", alPath, lines[i], fmt.Sprintf("shared_sources[%d]: %s overlaps a cloud provider's range (%s): a school or venue network is rarely there; keep it only if it is a VPN or proxy exit you checked", i, e.CIDR, engine.CloudOverlapText(over)))
						}
					}
				}
				if l != nil {
					row("ok", "allowlist", alPath, 0, fmt.Sprintf("principals %d, source_ips %d, admin_users %d, secrets_access %d, assume_destinations %d, assume_pairs %d, oidc_subjects %d, shared_sources %d", len(l.Principals), len(l.SourceIPs), len(l.AdminUsers), len(l.SecretsAccess), len(l.AssumeDestinations), len(l.AssumePairs), len(l.OIDCSubjects), len(l.SharedSources)))
				}
			}
			// 決定 (ADR 0045): 監査する側のアカウント (audit_account) と既知リストの食い違い。既知リストが読めないときは上の ng に任せる
			if alOK {
				now := time.Now
				if d.Engine.Now != nil {
					now = d.Engine.Now
				}
				if status, msg := engine.CheckAuditAccount(cfg, list, now()); status != "" {
					row(status, "audit_account", abs, 0, msg)
				}
			}
			return finish()
		},
	}
	cmd.StringVar(&format, "format", "text", "出力形式 (text|json)。json は機械が読む形 (arata schema arata-config-check)")
	return cmd
}

// config role-params --format json のスキーマの名前と版 (ADR 0054・0062)。
const (
	roleParamsSchema        = "arata-role-params"
	roleParamsSchemaVersion = 1
)

// roleParamsOutput は config role-params --format json の出力。
type roleParamsOutput struct {
	Schema        string               `json:"schema" jsonschema:"const=arata-role-params"`
	SchemaVersion int                  `json:"schema_version" jsonschema:"const=1"`
	Parameters    roleParamsParameters `json:"parameters" desc:"deploy/iam/readonly-role.yaml に渡すパラメータ。キーはテンプレートのパラメータの名前"`
	LogGroups     []string             `json:"log_groups" desc:"cloudwatch-logs のソースの log_group (重複を除き、設定の順)。AllowedLogGroupNames はこれをカンマでつないだもの"`
}

type roleParamsParameters struct {
	AllowedLogGroupNames   string `json:"AllowedLogGroupNames" desc:"ログの中身を読ませるロググループの名前のカンマ区切り。cloudwatch-logs のソースが無ければ none (どのロググループも読ませない。ADR 0062)。--parameter-overrides AllowedLogGroupNames=<この値> で渡す"`
	CloudTrailBucketName   string `json:"CloudTrailBucketName" desc:"cloudtrail-s3 のソースの bucket (trail の配信先のバケット)。ソースが無ければ空 (S3 を読ませない。ADR 0063)"`
	CloudTrailBucketPrefix string `json:"CloudTrailBucketPrefix" desc:"cloudtrail-s3 のソースの prefix から前後の / を外したもの。無ければ空。CloudTrailKmsKeyArn (SSE-KMS の鍵) は設定から分からないので出さない"`
}

func newConfigRoleParamsCmd(d *Deps, g *globalFlags) *subcmd.Command {
	var format string
	cmd := &subcmd.Command{
		Use:   "role-params",
		Short: "設定から、読み取り専用ロール (deploy/iam/readonly-role.yaml) に渡すパラメータ (AllowedLogGroupNames・CloudTrailBucketName など) を出す (AWS にもストアにも繋がない)",
		Long: `設定 (-c、省略時は ARATA_CONFIG か ./arata.yaml) の cloudwatch-logs のソースの log_group を並べ、読み取り専用ロールの
AllowedLogGroupNames に渡す値を出す (ADR 0062)。ロールは、この一覧のロググループの中身だけを読める。
ソースを足した・変えたら、この値でロールのスタックを更新する (しないと、そのソースは run で ACCESS_DENIED になる)。

  - 一覧に入れる前に、そのロググループの中身の種類を確かめる (利用者の操作のログ・個人情報が混ざっていないか。arata には判断できない)
  - 全部のロググループを読ませる (AllowedLogGroupNames='*') かどうかは利用者が決める。このコマンドは '*' を出さない
  - cloudwatch-logs のソースが無ければ none (どのロググループも読ませない) を出す
  - ロールが受け付けない名前 (none という名前を含む) がある・値が CloudFormation の上限 (4,096 バイト) を超えるときは、出さずに終了コード 2
  - ロールのインラインポリシーの上限 (10,240 文字) に近ければ、出したうえで警告する
  - cloudtrail-s3 のソースがあれば、CloudTrailBucketName と CloudTrailBucketPrefix も出す (ADR 0063)。
    trail のファイルが SSE-KMS なら、CloudTrailKmsKeyArn (鍵の ARN) は利用者が足す (arata は鍵を知らない)

  aws cloudformation deploy --stack-name arata-readonly --template-file readonly-role.yaml --capabilities CAPABILITY_NAMED_IAM \
    --parameter-overrides AllowedLogGroupNames="$(arata config role-params --format json | jq -r .parameters.AllowedLogGroupNames)"

機械で読むときは --format json (スキーマは arata schema arata-role-params)。text の出力は人向けで、文言は版をまたいで変わるので、機械で読まない。`,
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
			p, err := engine.BuildRoleParams(cfg)
			if err != nil {
				return configErr(d, err)
			}
			for _, w := range p.Warnings {
				d.Engine.Logger.Warn(w, "code", codes.RolePolicyLarge)
			}
			if format == "json" {
				return writeJSON(d, roleParamsOutput{Schema: roleParamsSchema, SchemaVersion: roleParamsSchemaVersion,
					Parameters: roleParamsParameters{AllowedLogGroupNames: p.AllowedLogGroupNames, CloudTrailBucketName: p.CloudTrailBucketName,
						CloudTrailBucketPrefix: p.CloudTrailBucketPrefix}, LogGroups: p.LogGroups})
			}
			if len(p.LogGroups) == 0 {
				fmt.Fprintln(d.Stdout, "cloudwatch-logs のソースが無いので、どのロググループも読ませない (AllowedLogGroupNames=none)")
			} else {
				fmt.Fprintf(d.Stdout, "読み取り専用ロールに読ませるロググループ (%d 個): %s\n", len(p.LogGroups), strings.Join(p.LogGroups, ", "))
			}
			overrides := "AllowedLogGroupNames=" + p.AllowedLogGroupNames
			if p.CloudTrailBucketName != "" {
				fmt.Fprintf(d.Stdout, "trail の配信先のバケット (cloudtrail-s3): %s。SSE-KMS なら CloudTrailKmsKeyArn=<鍵の ARN> も足す\n", p.CloudTrailBucketName)
				overrides += " CloudTrailBucketName=" + p.CloudTrailBucketName
				if p.CloudTrailBucketPrefix != "" {
					overrides += " CloudTrailBucketPrefix=" + p.CloudTrailBucketPrefix
				}
			}
			fmt.Fprintf(d.Stdout, "--parameter-overrides %s\n", overrides)
			return nil
		},
	}
	cmd.StringVar(&format, "format", "text", "出力形式 (text|json)。json は機械が読む形 (arata schema arata-role-params)")
	return cmd
}

// displayPath は検査の出力に書くパス。カレントディレクトリの下なら相対にする (CI のログで「aws/prod/allowlist.yaml:12」と読める)。
func displayPath(abs string) string {
	wd, err := os.Getwd()
	if err != nil {
		return abs
	}
	if rel, err := filepath.Rel(wd, abs); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return rel
	}
	return abs
}

func newProfilesCmd(d *Deps, g *globalFlags) *subcmd.Command {
	var format string
	cmd := &subcmd.Command{
		Use:   "profiles",
		Short: "プロファイルごとに実際に効いているチェックとパラメータ (由来: checks: / 既定値。値はどのプロファイルでも同じ) を表示する",
		Args:  subcmd.NoArgs,
		Run: func(ctx context.Context, _ []string) error {
			cfg, err := loadConfig(d, g)
			if err != nil {
				return err
			}
			v := engine.Profiles(cfg, checks.NewRegistryFor(cfg.Checks))
			switch format {
			case "table":
				return v.WriteTable(d.Stdout)
			case "json":
				return writeJSON(d, v)
			}
			return configErr(d, fmt.Errorf("unknown format %q (table|json)", format))
		},
	}
	cmd.StringVar(&format, "format", "table", "出力形式 (table|json)")
	return cmd
}

func configErr(d *Deps, err error) error {
	d.Engine.Logger.Error(err.Error(), "code", engine.CodeConfigInvalid)
	return &engine.ExitError{Code: engine.CodeConfigInvalid, Exit: engine.ExitConfig, Err: err}
}

func writeJSON(d *Deps, v any) error {
	enc := json.NewEncoder(d.Stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
