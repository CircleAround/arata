package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/CircleAround/arata/internal/codes"
	"github.com/CircleAround/arata/internal/engine"
	"github.com/CircleAround/arata/internal/store"
	"github.com/CircleAround/arata/internal/subcmd"
)

// purge-user-ip --format json のスキーマの名前と版 (ADR 0054・0131)。
const (
	purgeSchema        = "purge-user-ip"
	purgeSchemaVersion = 1
)

// purgeOutput は purge-user-ip の結果。利用者の ID・IP・指摘の Key は持たない。
type purgeOutput struct {
	Schema        string `json:"schema" jsonschema:"const=purge-user-ip"`
	SchemaVersion int    `json:"schema_version" jsonschema:"const=1"`
	Store         string `json:"store"`
	// Action は、count (数えて比べた)・purge (消した)・nothing (消すものが無い)・restore_check (戻せると確かめた)・restore (戻した)。
	Action string `json:"action" jsonschema:"enum=count|purge|nothing|restore_check|restore"`
	// Places は場所ごとの件数 (消す前)。戻すときは空。
	Places []purgePlace `json:"places"`
	// Comparison は消す前と後の判定の比較。消すものが metrics にも raw にも無ければ出さない。
	Comparison *purgeComparison `json:"comparison,omitempty"`
	// Backup は控え (dir:// のストアで、消したとき・戻すとき)。
	Backup *purgeBackup `json:"backup,omitempty"`
	// PreviousVersions は上書きした S3 のオブジェクトの、上書きの前の版。
	PreviousVersions []purgeVersion `json:"previous_versions,omitempty"`
	// RemovedRebuildBackup は audit.sqlite.bak を消したか。
	RemovedRebuildBackup bool `json:"removed_rebuild_backup"`
	// RestoredFiles は戻した (戻す) 原本のファイルの数、ReplacedDatabase は戻す直前の SQLite を残した場所。
	RestoredFiles    int    `json:"restored_files,omitempty"`
	ReplacedDatabase string `json:"replaced_database,omitempty"`
}

type purgePlace struct {
	// Place は、metrics (SQLite)・raw (原本)・rebuild_backup (rebuild の残した audit.sqlite.bak)。
	Place string `json:"place" jsonschema:"enum=metrics|raw|rebuild_backup"`
	// State は、counted (数えた)・absent (場所が無い)・unreadable (開けない。中身は分からない)。
	State string `json:"state" jsonschema:"enum=counted|absent|unreadable"`
	Rows  int    `json:"rows"`
	// Oldest は最も古い日 (YYYY-MM-DD)。0 件なら出さない。
	Oldest string `json:"oldest,omitempty"`
	// Files は組のある原本のファイルの数 (raw だけ)。
	Files   int           `json:"files,omitempty"`
	Metrics []purgeMetric `json:"metrics"`
}

type purgeMetric struct {
	Metric string `json:"metric"`
	Rows   int    `json:"rows"`
	Oldest string `json:"oldest,omitempty"`
}

type purgeComparison struct {
	Same         bool         `json:"same"`
	CoverageSame bool         `json:"coverage_same"`
	Profiles     []string     `json:"profiles"`
	Checks       []purgeCheck `json:"checks"`
}

type purgeCheck struct {
	Check     string `json:"check"`
	Same      int    `json:"same"`
	Different int    `json:"different"`
}

type purgeBackup struct {
	Path        string `json:"path"`
	DeleteAfter string `json:"delete_after"`
	Files       int    `json:"files"`
}

type purgeVersion struct {
	Object    string `json:"object"`
	VersionID string `json:"version_id"`
}

func newPurgeUserIPCmd(d *Deps, g *globalFlags) *subcmd.Command {
	var apply bool
	var restore, format string
	cmd := &subcmd.Command{
		Use:   "purge-user-ip",
		Short: "前の版が溜めた、利用者の ID と IP の組を数える (--apply で消す。--restore で控えから戻す)",
		Long: `前の版が metrics (SQLite) と原本 (raw) に書いた、利用者の ID と IP の組を消す (ADR 0131)。手順は docs/purge-user-ip.md。
今の版が書く組は、retention.user_ip_days で自動で消えるので、これは版を上げた後に 1 回だけ流す。

既定は数えるだけで、ストアには何も書かない。値の名前ごとの件数と最も古い日を、metrics・raw・audit.sqlite.bak に分けて出す。
ストアの複製の上で実際に消し、全部のプロファイルを評価して、消す前と後の指摘の数を比べる (AWS には問い合わせない)。利用者の ID と IP は出さない。

--apply は、同じ比較をしてから消す。判定が 1 つでも違えば何も消さない (USER_IP_PURGE_DIFFERS)。期限内の組は、先に新しい表に移して残す。
dir:// のストアでは、消す前のファイルをストアの下の user-ip-backup/ に控える。控えにも組が残るので、出力の日を過ぎたら人が消す。
s3:// のストアでは、バケットの前の版が控えになる。バージョニングが有効でなければ消さない。

--restore <控え> は、戻せるかを確かめるだけ。--apply を付けると戻す。消した後の run・片付け・承認の記録は失われる。`,
		Run: func(ctx context.Context, _ []string) error {
			if format != "text" && format != "json" {
				return formatErr(format, "text|json")
			}
			cfg, err := loadConfig(d, g)
			if err != nil {
				return err
			}
			out := purgeOutput{Schema: purgeSchema, SchemaVersion: purgeSchemaVersion, Store: cfg.Store.String(), Places: []purgePlace{}}
			if restore != "" {
				r, err := engine.RestoreUserIPs(ctx, cfg, d.Engine, restore, apply)
				if err != nil {
					return err
				}
				out.Action = "restore_check"
				if r.Applied {
					out.Action = "restore"
				}
				out.Backup = &purgeBackup{Path: r.Backup.Path, DeleteAfter: r.Backup.DeleteAfter, Files: r.Backup.Files}
				out.RestoredFiles, out.ReplacedDatabase = r.Files, r.Replaced
				return writePurge(d, format, out)
			}
			r, err := engine.PurgeUserIPs(ctx, cfg, d.Engine, apply)
			if err != nil {
				// 判定が違って止めたときは、どのチェックが違ったかを出す
				var xe *engine.ExitError
				if r == nil || !errors.As(err, &xe) || xe.Code != codes.UserIPPurgeDiffers {
					return err
				}
			}
			out.fill(r)
			if werr := writePurge(d, format, out); werr != nil && err == nil {
				return werr
			}
			if err == nil && r.Compare != nil && !r.Compare.Same() {
				d.Engine.Logger.Warn("the findings change when the old user ID x IP pairs are deleted; --apply would stop without deleting", "code", codes.UserIPPurgeDiffers)
			}
			return err
		},
	}
	cmd.BoolVar(&apply, "apply", false, "実際に消す (--restore では戻す)。付けなければ何も書かない")
	cmd.StringVar(&restore, "restore", "", "控え (user-ip-backup/ の下のディレクトリ) から戻す。dir:// のストアだけ")
	cmd.StringVar(&format, "format", "text", "出力形式 (text|json)")
	return cmd
}

func (o *purgeOutput) fill(r *engine.UserIPPurgeResult) {
	switch {
	case r.Applied:
		o.Action = "purge"
	case !r.Found():
		o.Action = "nothing"
	default:
		o.Action = "count"
	}
	for _, p := range []struct {
		name string
		store.UserIPPlace
	}{{"metrics", r.Metrics}, {"raw", r.Raw}, {"rebuild_backup", r.RebuildBackup}} {
		pl := purgePlace{Place: p.name, State: "counted", Rows: p.Rows(), Files: p.Files, Metrics: []purgeMetric{}}
		switch {
		case !p.Exists:
			pl.State = "absent"
		case p.Unreadable:
			pl.State = "unreadable"
		}
		for _, c := range p.Counts {
			pl.Metrics = append(pl.Metrics, purgeMetric{Metric: c.Metric, Rows: c.Rows, Oldest: c.Oldest})
			if c.Oldest != "" && (pl.Oldest == "" || c.Oldest < pl.Oldest) {
				pl.Oldest = c.Oldest
			}
		}
		o.Places = append(o.Places, pl)
	}
	if c := r.Compare; c != nil {
		o.Comparison = &purgeComparison{Same: c.Same(), CoverageSame: c.CoverageSame, Profiles: c.Profiles, Checks: []purgeCheck{}}
		for _, k := range c.Checks {
			o.Comparison.Checks = append(o.Comparison.Checks, purgeCheck{Check: k.Check, Same: k.Same, Different: k.Different})
		}
	}
	if b := r.Backup; b != nil {
		o.Backup = &purgeBackup{Path: b.Path, DeleteAfter: b.DeleteAfter, Files: b.Files}
	}
	for _, v := range r.Versions {
		o.PreviousVersions = append(o.PreviousVersions, purgeVersion{Object: v.URL, VersionID: v.VersionID})
	}
	o.RemovedRebuildBackup = r.RemovedRebuildBackup
}

func writePurge(d *Deps, format string, out purgeOutput) error {
	if format == "json" {
		b, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			return err
		}
		_, err = d.Stdout.Write(append(b, '\n'))
		return err
	}
	var w strings.Builder
	fmt.Fprintf(&w, "ストア: %s\n", out.Store)
	switch out.Action {
	case "restore_check":
		fmt.Fprintf(&w, "控え %s から戻せる (原本 %d ファイルと SQLite)。何も書いていない。戻すには --apply を付ける\n", out.Backup.Path, out.RestoredFiles)
		w.WriteString("戻すと、消した後の run・片付け・承認の記録は失われ、利用者の ID と IP の組も戻る\n")
	case "restore":
		fmt.Fprintf(&w, "控え %s から戻した (原本 %d ファイルと SQLite)。利用者の ID と IP の組も戻っている\n", out.Backup.Path, out.RestoredFiles)
		if out.ReplacedDatabase != "" {
			fmt.Fprintf(&w, "戻す直前の SQLite: %s\n", out.ReplacedDatabase)
		}
	default:
		out.writeCounts(&w)
	}
	_, err := d.Stdout.Write([]byte(w.String()))
	return err
}

func (o *purgeOutput) writeCounts(w *strings.Builder) {
	labels := map[string]string{"metrics": "metrics (SQLite)", "raw": "raw (原本)", "rebuild_backup": "audit.sqlite.bak"}
	for _, p := range o.Places {
		switch p.State {
		case "absent":
			fmt.Fprintf(w, "%s: 無い\n", labels[p.Place])
			continue
		case "unreadable":
			fmt.Fprintf(w, "%s: 開けない (--apply で消す)\n", labels[p.Place])
			continue
		}
		fmt.Fprintf(w, "%s: %d 行", labels[p.Place], p.Rows)
		if p.Files > 0 {
			fmt.Fprintf(w, " (%d ファイル)", p.Files)
		}
		if p.Oldest != "" {
			fmt.Fprintf(w, "、最も古い日 %s", p.Oldest)
		}
		w.WriteString("\n")
		for _, m := range p.Metrics {
			fmt.Fprintf(w, "  %-30s %8d  %s\n", m.Metric, m.Rows, m.Oldest)
		}
	}
	if c := o.Comparison; c != nil {
		fmt.Fprintf(w, "消す前と後の判定 (プロファイル: %s):\n", strings.Join(c.Profiles, ", "))
		for _, k := range c.Checks {
			fmt.Fprintf(w, "  %-30s 同じ %d、違う %d\n", k.Check, k.Same, k.Different)
		}
		if !c.CoverageSame {
			w.WriteString("  走ったチェック・注記 (coverage) が違う\n")
		}
		if c.Same {
			w.WriteString("  → 判定は変わらない\n")
		} else {
			w.WriteString("  → 判定が変わる。何も消していない\n")
		}
	}
	switch o.Action {
	case "nothing":
		w.WriteString("消すものは無い\n")
	case "count":
		w.WriteString("何も書いていない。消すには --apply を付ける (docs/purge-user-ip.md)\n")
	case "purge":
		w.WriteString("消した\n")
		if o.RemovedRebuildBackup {
			w.WriteString("audit.sqlite.bak も消した\n")
		}
		if b := o.Backup; b != nil {
			fmt.Fprintf(w, "控え: %s\n  組が残っている。%s を過ぎたら、このディレクトリを消す。戻すには arata purge-user-ip --restore %s --apply\n", b.Path, b.DeleteAfter, b.Path)
		}
		if n := len(o.PreviousVersions); n > 0 {
			fmt.Fprintf(w, "控え: バケットに残る上書きの前の版 (%d オブジェクト)\n", n)
			for _, v := range o.PreviousVersions {
				fmt.Fprintf(w, "  %s  %s\n", v.Object, v.VersionID)
			}
			w.WriteString("  組が残っている。noncurrent の期限で消える (期限はバケットの持ち主が付ける)\n")
		}
	}
}
