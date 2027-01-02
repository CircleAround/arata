// Package report は report.json (機械向け) と report.md (人向け) を生成する (設計書 8 章)。
package report

import (
	"sort"
	"time"

	"github.com/CircleAround/arata/internal/checks"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/report/schema"
	"github.com/CircleAround/arata/internal/store"
)

// report.json の型は、標準ライブラリだけに依存する schema パッケージに置く (aratam が SQLite や AWS SDK を持ち込まずに読めるように)。
// 決定 (ADR 0018): 既存の呼び出しを変えないよう、ここでは型エイリアスで同じ名前を出す。
type (
	Report         = schema.Report
	Window         = schema.Window
	Summary        = schema.Summary
	CollectError   = schema.CollectError
	SourceFailure  = schema.SourceFailure
	Findings       = schema.Findings
	Finding        = schema.Finding
	Coverage       = schema.Coverage
	Silenced       = schema.Silenced
	FormatCoverage = schema.FormatCoverage
	// RequestCoverage は request_lines 形式のリクエスト単位の集計。
	RequestCoverage    = schema.RequestCoverage
	WAFLabelCoverage   = schema.WAFLabelCoverage
	QueryCoverage      = schema.QueryCoverage
	TruncatedDay       = schema.TruncatedDay
	IngestLag          = schema.IngestLag
	SuspensionCoverage = schema.SuspensionCoverage
	SkippedCheck       = schema.SkippedCheck
	CheckInput         = schema.CheckInput
	SourceUnjudged     = schema.SourceUnjudged
)

// Input は Build への入力。
type Input struct {
	Profile       string
	Name          string
	RunID         string
	Window        collect.Window
	Now           time.Time
	Results       []checks.Result
	CollectErrors []CollectError
	SourcesOK     []string
	ChecksRun     []string
	ChecksSkipped []SkippedCheck
	// Inputs はチェックごとの材料の数 (ADR 0118 の 2 節)。空なら出さない。
	Inputs    []CheckInput
	Formats   []FormatCoverage
	Proposals []schema.Proposal
	// Silenced は「黙らせているもの」の節 (ADR 0068)。nil なら出さない。
	Silenced *schema.Silenced
	// Triage は finding の許す操作を返す (engine が片付けの表から作る。report は engine に依存しない)。nil なら triage を載せない。
	Triage func(store.Finding) schema.TriageInfo
	// DiffFrom は差分判定の境界 (ゼロなら Window.From)。試しの実行が定時の実行の境界に合わせるのに使う (ADR 0049)。
	DiffFrom time.Time
	// MinSeverity と Deferred はプロファイルの重大度の下限と、下限より下で次へ回した観測の数 (ADR 0082)。
	MinSeverity string
	Deferred    int
	// Trial と TrialChecks は試しの検査 (ADR 0168) の観測の数と、走った試しの検査。
	Trial       int
	TrialChecks []string
	// DeferredItems は捨てた観測の中身 (ADR 0163 の 5 節)。
	DeferredItems []schema.DeferredItem
}

// Build は差分判定の結果からレポートを組み立てる。
//
// 決定:
//   - severity=info の finding は new / changed でも `info` に入れ、summary のカウントと max_severity には含めない。
//   - still_open のうち first_seen が窓内 (始点より後) かつ既に reported_at があるものは、別プロファイル (hourly など) で報告済みとみなし `already_reported` に入れる。
//   - max_severity は new / changed / recurred の最大 (still_open を含めると毎回鳴るため)。
//   - suppressed (acked / snoozed) はレポートに出さない。
func Build(in Input) *Report {
	diffFrom := in.Window.From
	if !in.DiffFrom.IsZero() {
		diffFrom = in.DiffFrom
	}
	r := &Report{
		Profile:         in.Profile,
		Name:            in.Name,
		RunID:           in.RunID,
		GeneratedAt:     ts(in.Now),
		Window:          Window{From: ts(in.Window.From), To: ts(in.Window.To)},
		Summary:         Summary{CollectErrors: nonNil(in.CollectErrors)},
		Findings:        Findings{New: []Finding{}, Changed: []Finding{}, Recurred: []Finding{}, Resolved: []Finding{}, StillOpen: []Finding{}},
		AlreadyReported: []Finding{},
		Info:            []Finding{},
		Coverage: Coverage{
			SourcesOK:     nonNil(in.SourcesOK),
			SourcesFailed: failures(in.CollectErrors),
			ChecksRun:     nonNil(in.ChecksRun),
			ChecksSkipped: nonNil(in.ChecksSkipped),
			Formats:       nonNil(in.Formats),
			Inputs:        in.Inputs,
		},
		Proposals:   in.Proposals,
		Silenced:    in.Silenced,
		MinSeverity: in.MinSeverity,
	}
	r.Summary.Deferred = in.Deferred
	r.Summary.Trial, r.TrialChecks = in.Trial, in.TrialChecks
	r.DeferredItems, r.DeferredItemsDropped = deferredItems(in.DeferredItems)
	var sevs []checks.Severity
	for _, res := range in.Results {
		f := toFinding(res.Finding)
		if in.Triage != nil {
			t := in.Triage(res.Finding)
			f.Triage = &t
		}
		switch res.Class {
		case checks.ClassNew, checks.ClassChanged, checks.ClassRecurred:
			if f.Severity == string(checks.Info) {
				r.Info = append(r.Info, f)
				continue
			}
			sevs = append(sevs, checks.Severity(f.Severity))
			switch res.Class {
			case checks.ClassNew:
				r.Findings.New = append(r.Findings.New, f)
			case checks.ClassChanged:
				r.Findings.Changed = append(r.Findings.Changed, f)
			default:
				r.Findings.Recurred = append(r.Findings.Recurred, f)
			}
		case checks.ClassResolved:
			r.Findings.Resolved = append(r.Findings.Resolved, f)
		case checks.ClassSettled:
			r.Summary.SettledSeen++
			continue
		case checks.ClassStillOpen:
			f.EvidenceGrown = res.Grown
			if f.Severity == string(checks.Info) {
				r.Info = append(r.Info, f)
				continue
			}
			if !res.Finding.ReportedAt.IsZero() && res.Finding.FirstSeen.After(diffFrom) {
				r.AlreadyReported = append(r.AlreadyReported, f)
			} else {
				r.Findings.StillOpen = append(r.Findings.StillOpen, f)
			}
		}
	}
	for _, l := range [][]Finding{r.Findings.New, r.Findings.Changed, r.Findings.Recurred, r.Findings.Resolved, r.Findings.StillOpen, r.AlreadyReported, r.Info} {
		sortFindings(l)
	}
	r.Summary.New = len(r.Findings.New)
	r.Summary.Changed = len(r.Findings.Changed)
	r.Summary.Recurred = len(r.Findings.Recurred)
	r.Summary.Resolved = len(r.Findings.Resolved)
	r.Summary.StillOpen = len(r.Findings.StillOpen)
	r.Summary.MaxSeverity = string(checks.MaxSeverity(sevs))
	return r
}

// failures は collect_errors から sources_failed を作る (同じ値を 2 か所に出す)。
func failures(errs []CollectError) []SourceFailure {
	out := []SourceFailure{}
	for _, e := range errs {
		out = append(out, SourceFailure{Source: e.Source, Code: e.Code, Action: e.Action, Partial: e.Partial, CoveredFrom: e.CoveredFrom, CoveredUntil: e.CoveredUntil, EvaluatedUntil: e.EvaluatedUntil})
	}
	return out
}

// deferredItems は捨てた観測を、重い順 (同じなら検査・Key の順) に schema.MaxDeferredItems 件まで返す。Key のメール形式の値は finding と同じく伏せる。
func deferredItems(in []schema.DeferredItem) ([]schema.DeferredItem, int) {
	if len(in) == 0 {
		return nil, 0
	}
	out := make([]schema.DeferredItem, len(in))
	for i, d := range in {
		d.Key = record.MaskIdentity(d.Key)
		out[i] = d
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if x, y := checks.Severity(a.Severity).Rank(), checks.Severity(b.Severity).Rank(); x != y {
			return x > y
		}
		if a.Check != b.Check {
			return a.Check < b.Check
		}
		return a.Key < b.Key
	})
	n := min(len(out), schema.MaxDeferredItems)
	return out[:n:n], len(out) - n
}

func toFinding(f store.Finding) Finding {
	d := f.Data
	if d == nil {
		d = map[string]any{}
	}
	return Finding{
		ID: f.ID, Check: f.Check, Key: record.MaskIdentity(f.Key), Severity: f.Severity, Summary: record.MaskIdentity(f.Summary), Status: f.Status,
		FirstSeen: ts(f.FirstSeen), LastSeen: ts(f.LastSeen), LastChanged: ts(f.LastChanged), ReportedAt: tsOrEmpty(f.ReportedAt), Data: maskData(d),
		Evidence: evidenceOut(f.Evidence),
	}
}

// evidenceOut はストアの証拠を出力の形にする (値は data と同じく伏せる)。無い・読めないなら nil。
func evidenceOut(s string) *schema.Evidence {
	e, ok := checks.ParseEvidence(s)
	if !ok {
		return nil
	}
	out := &schema.Evidence{Severity: e.Sev, Levels: e.Levels, Truncated: e.Truncated}
	for name, l := range e.Sets {
		if out.Sets == nil {
			out.Sets = map[string][]string{}
		}
		vs := make([]string, len(l))
		for i, v := range l {
			vs[i] = record.MaskIdentity(v)
		}
		out.Sets[name] = vs
	}
	return out
}

// maskData は data の文字列から個人を特定できる値を伏せた複製を返す。
// 決定 (ADR 0037): メール形式の IAM ユーザー名は、approve の対象を引くためにストアには残し、レポートと通知には出さない。人が見るのは `arata review`。
func maskData(d map[string]any) map[string]any {
	out := make(map[string]any, len(d))
	for k, v := range d {
		out[k] = maskValue(v)
	}
	return out
}

func maskValue(v any) any {
	switch x := v.(type) {
	case string:
		return record.MaskIdentity(x)
	case []string:
		out := make([]string, len(x))
		for i, s := range x {
			out[i] = record.MaskIdentity(s)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = maskValue(e)
		}
		return out
	case map[string]any:
		return maskData(x)
	}
	return v
}

func sortFindings(l []Finding) {
	sort.SliceStable(l, func(i, j int) bool {
		ri, rj := checks.Severity(l[i].Severity).Rank(), checks.Severity(l[j].Severity).Rank()
		if ri != rj {
			return ri > rj
		}
		if l[i].Check != l[j].Check {
			return l[i].Check < l[j].Check
		}
		return l[i].Key < l[j].Key
	})
}

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func tsOrEmpty(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return ts(t)
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// Parse は JSON からレポートを復元する (report コマンドが保存済みレポートを読むため)。
func Parse(b []byte) (*Report, error) { return schema.Parse(b) }
