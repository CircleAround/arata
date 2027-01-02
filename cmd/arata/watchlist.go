package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/checks"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/engine"
	"github.com/CircleAround/arata/internal/subcmd"
	"github.com/CircleAround/arata/internal/watchlist"
)

const (
	watchlistCheckSchema        = "arata-watchlist-check"
	watchlistCheckSchemaVersion = 1
)

// watchlistCheckOutput は watchlist check --format json の出力。対象と ref の値は出さない。
type watchlistCheckOutput struct {
	Schema        string `json:"schema" jsonschema:"const=arata-watchlist-check"`
	SchemaVersion int    `json:"schema_version" jsonschema:"const=1"`
	OK            bool   `json:"ok" desc:"誤りが無い (終了コード 0)。--against の違いは ok に効かない"`
	Path          string `json:"path"`
	// ConfigChecked は、設定の語彙 (口の名前) と材料のソースまで確かめたか。
	ConfigChecked bool              `json:"config_checked" desc:"設定を読み、any_of の名前と、材料を出すソースが在るかまで確かめた。false なら形だけ"`
	Reason        string            `json:"reason,omitempty" desc:"ファイル全体の誤りの種類 (この時は 1 行も使わない)。開いた語彙"`
	Rows          int               `json:"rows" desc:"正しい行の数"`
	Excepts       int               `json:"excepts" desc:"正しい例外 (except) の行の数"`
	Problems      []watchProblemRow `json:"problems" desc:"誤りの行 (行の順)"`
	Unchecked     []string          `json:"unchecked_operations,omitempty" desc:"設定が無いので確かめていない any_of の語"`
	Against       *watchAgainst     `json:"against,omitempty" desc:"--against を付けた時だけ"`
}

type watchProblemRow struct {
	Line   int    `json:"line"`
	Reason string `json:"reason" desc:"誤りの種類。開いた語彙"`
}

// watchAgainst は今のファイルとの違い。行は id で、変わった所は項目の名前だけで表す。
type watchAgainst struct {
	Path          string           `json:"path"`
	Reason        string           `json:"reason,omitempty" desc:"今のファイルの全体の誤りの種類。この時は比べていない"`
	BadRows       int              `json:"bad_rows" desc:"今のファイルの誤りの行の数 (比べていない)"`
	Added         []string         `json:"added" desc:"足した行の id"`
	Removed       []string         `json:"removed" desc:"外した行の id (期限を過ぎていた物)"`
	RemovedActive []string         `json:"removed_active" desc:"期限の前に消える行の id。誤って正しくない行になった物も入る"`
	Changed       []watchChangeRow `json:"changed"`
	// 例外の違いは、見張りと分けて出す (足すと知らせが減る)。
	ExceptsAdded   []string         `json:"excepts_added" desc:"足した例外の id。その操作は知らせなくなる"`
	ExceptsRemoved []string         `json:"excepts_removed" desc:"外した例外の id"`
	ExceptsChanged []watchChangeRow `json:"excepts_changed"`
}

type watchChangeRow struct {
	ID     string   `json:"id"`
	Fields []string `json:"fields" desc:"変わった項目の名前 (target・type・operations・severity・from・expires・ref。例外では type の代わりに check・use)。値は出さない"`
}

func newWatchlistCmd(d *Deps, g *globalFlags) *subcmd.Command {
	cmd := &subcmd.Command{
		Use:   "watchlist",
		Short: "見張りの一覧 (設定の watchlist が指すファイル) を、置く前に確かめる (watchlist check)",
	}
	cmd.AddCommand(newWatchlistCheckCmd(d, g))
	return cmd
}

func newWatchlistCheckCmd(d *Deps, g *globalFlags) *subcmd.Command {
	var format, against string
	cmd := &subcmd.Command{
		Use:   "check <ファイル>",
		Short: "見張りの一覧の形をオフラインで検査する (AWS にもストアにも繋がない。誤りがあれば終了コード 2)",
		Long: `手元の見張りの一覧 (watchlist.yaml。ADR 0166) を、run と同じ規則で読む。AWS にもストアにも繋がず、どこにも置かない。

設定 (-c、ARATA_CONFIG、./arata.yaml) が在れば、any_of に書いた口の名前と、材料を出すソースが在るかまで確かめる。どれも無ければ形だけを確かめ、
確かめていない語を並べる。指した設定が無い・設定が壊れている時は誤り (終了コード 2)。

--against <今のファイル> を付けると、足した・外した・変わった行の数と id を出す。意図しない行の消えを、置く前に見るため。
期限の前の見張りが消える時は、別の行に分けて出す。違いがあっても終了コードは変わらない。

出すのは行の番号・id・誤りの種類・変わった項目の名前だけ。対象と ref の値は出さない。
機械で読むときは --format json (スキーマは arata schema arata-watchlist-check)。`,
		Args: subcmd.ExactArgs(1),
		Run: func(_ context.Context, args []string) error {
			if format != "text" && format != "json" {
				return configErr(d, fmt.Errorf("unknown format %q (text|json)", format))
			}
			var cfg *config.Config
			vocab := watchlist.Vocabulary{Operations: config.AfterResetKinds, Marks: config.LoginFollowupMarks, Open: true}
			// 設定の無い手元でも形は確かめられる。指した設定が無い・壊れている時は誤り (黙って形だけにしない)
			if !noConfig(d, g) {
				var err error
				if cfg, err = loadConfig(d, g); err != nil {
					return err
				}
				vocab = cfg.WatchVocabulary()
			}
			read := func(path string) (watchlist.File, error) {
				b, err := readLimited(path, watchlist.MaxBytes)
				if err != nil {
					return watchlist.File{}, configErr(d, fmt.Errorf("watchlist: %w", err))
				}
				return watchlist.Parse(b, vocab), nil
			}
			file, err := read(args[0])
			if err != nil {
				return err
			}
			if cfg != nil {
				file.Rows = slices.DeleteFunc(file.Rows, func(r watchlist.Row) bool {
					if engine.WatchRowHasMaterial(cfg, r) {
						return false
					}
					file.Problems = append(file.Problems, watchlist.Problem{Line: r.Line, Reason: watchlist.ReasonNoMaterial})
					return true
				})
				file.Excepts = slices.DeleteFunc(file.Excepts, func(x watchlist.Except) bool {
					if engine.ExceptCheckRuns(cfg, checks.NewRegistryFor(cfg.Checks), x) {
						return false
					}
					file.Problems = append(file.Problems, watchlist.Problem{Line: x.Line, Reason: watchlist.ReasonCheckNotRun})
					return true
				})
				slices.SortStableFunc(file.Problems, func(a, b watchlist.Problem) int { return a.Line - b.Line })
			}
			out := watchlistCheckOutput{Schema: watchlistCheckSchema, SchemaVersion: watchlistCheckSchemaVersion, Path: displayPath(args[0]), ConfigChecked: cfg != nil,
				Reason: file.Reason, Rows: len(file.Rows), Excepts: len(file.Excepts), Problems: []watchProblemRow{}, Unchecked: file.Unchecked, OK: file.Reason == "" && len(file.Problems) == 0}
			for _, p := range file.Problems {
				out.Problems = append(out.Problems, watchProblemRow{p.Line, p.Reason})
			}
			if against != "" {
				old, err := read(against)
				if err != nil {
					return err
				}
				out.Against = compareWatch(displayPath(against), old, file, d.now())
			}
			if format == "json" {
				if err := writeJSON(d, out); err != nil {
					return err
				}
			} else {
				writeWatchCheck(d, out)
			}
			if !out.OK {
				return &engine.ExitError{Exit: engine.ExitConfig, Err: errors.New("watchlist check found problems")}
			}
			return nil
		},
	}
	cmd.StringVar(&format, "format", "text", "出力形式 (text|json)。json は機械が読む形 (arata schema arata-watchlist-check)")
	cmd.StringVar(&against, "against", "", "今置いてあるファイル。足した・外した・変わった行を、id と項目の名前で出す")
	return cmd
}

// now は今の時刻 (テストで差し替える)。
func (d *Deps) now() time.Time {
	if d.Engine.Now != nil {
		return d.Engine.Now()
	}
	return time.Now()
}

func compareWatch(path string, old, next watchlist.File, now time.Time) *watchAgainst {
	a := &watchAgainst{Path: path, Reason: old.Reason, BadRows: len(old.Problems), Added: []string{}, Removed: []string{}, RemovedActive: []string{}, Changed: []watchChangeRow{},
		ExceptsAdded: []string{}, ExceptsRemoved: []string{}, ExceptsChanged: []watchChangeRow{}}
	// 新しいファイルが全体の誤りなら、1 行も使わない。消えたとは言わない
	if old.Reason != "" || next.Reason != "" {
		return a
	}
	diff := watchlist.Compare(old, next, now)
	a.Added, a.Removed, a.RemovedActive = append(a.Added, diff.Added...), append(a.Removed, diff.Removed...), append(a.RemovedActive, diff.RemovedActive...)
	for _, c := range diff.Changed {
		a.Changed = append(a.Changed, watchChangeRow{c.ID, c.Fields})
	}
	a.ExceptsAdded, a.ExceptsRemoved = append(a.ExceptsAdded, diff.ExceptsAdded...), append(a.ExceptsRemoved, diff.ExceptsRemoved...)
	for _, c := range diff.ExceptsChanged {
		a.ExceptsChanged = append(a.ExceptsChanged, watchChangeRow{c.ID, c.Fields})
	}
	return a
}

func writeWatchCheck(d *Deps, out watchlistCheckOutput) {
	p := func(format string, args ...any) { fmt.Fprintf(d.Stdout, format+"\n", args...) }
	if out.Reason != "" {
		p("ng    %s: ファイル全体を使えない (%s)", out.Path, out.Reason)
	}
	for _, x := range out.Problems {
		p("ng    %s:%d: %s", out.Path, x.Line, x.Reason)
	}
	if out.OK {
		p("ok    %s: %d 行 (ほかに例外 %d)", out.Path, out.Rows, out.Excepts)
	} else if out.Reason == "" {
		p("      正しい行は %d (ほかに例外 %d)", out.Rows, out.Excepts)
	}
	if !out.ConfigChecked {
		p("skip  設定が無いので、形だけを確かめた (-c で設定を渡すと、口の名前と材料のソースも確かめる)")
	}
	if len(out.Unchecked) > 0 {
		p("skip  確かめていない語: %s", strings.Join(out.Unchecked, ", "))
	}
	a := out.Against
	if a == nil {
		return
	}
	if a.Reason != "" || out.Reason != "" {
		p("skip  %s と比べていない (読めないファイルがある)", a.Path)
		return
	}
	p("%s との違い:", a.Path)
	ids := func(label string, l []string) {
		if len(l) > 0 {
			p("  %s %d: %s", label, len(l), strings.Join(l, ", "))
		}
	}
	if len(a.Added)+len(a.Removed)+len(a.RemovedActive)+len(a.Changed)+len(a.ExceptsAdded)+len(a.ExceptsRemoved)+len(a.ExceptsChanged) == 0 {
		p("  なし")
	}
	ids("足した", a.Added)
	ids("外した (期限を過ぎていた)", a.Removed)
	ids("期限の前に消える", a.RemovedActive)
	if len(a.Changed) > 0 {
		p("  変わった %d:", len(a.Changed))
		for _, c := range a.Changed {
			p("    %s: %s", c.ID, strings.Join(c.Fields, ", "))
		}
	}
	ids("足した例外 (知らせが減る)", a.ExceptsAdded)
	ids("外した例外", a.ExceptsRemoved)
	if len(a.ExceptsChanged) > 0 {
		p("  変わった例外 %d:", len(a.ExceptsChanged))
		for _, c := range a.ExceptsChanged {
			p("    %s: %s", c.ID, strings.Join(c.Fields, ", "))
		}
	}
	if a.BadRows > 0 {
		p("  今のファイルの誤りの行 %d は比べていない", a.BadRows)
	}
}
