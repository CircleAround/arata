package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// Class は差分判定の結果。
type Class string

const (
	ClassNew        Class = "new"
	ClassChanged    Class = "changed"
	ClassResolved   Class = "resolved"
	ClassStillOpen  Class = "still_open"
	ClassRecurred   Class = "recurred"   // ModeEvent: 前の日に観測の無い日に、再び観測された
	ClassSuppressed Class = "suppressed" // acked / snoozed 中。レポートには出さない
	// ClassSettled は resolved (と期日後の snoozed) の finding に、片付け済みの証拠に覆われた観測が来た (ADR 0103 の 2 節)。
	// 状態・重大度・証拠は変えず (数だけは直すことがある。ADR 0185)、レポートには件数 (summary.settled_seen) だけを出す。
	ClassSettled Class = "settled"
)

// Result は finding 1 件の判定結果。
type Result struct {
	Class   Class
	Finding store.Finding
	// Grown は still_open のうち、同じ重大度のまま証拠が増えたもの (ADR 0103 の 4 節。通知しない)。
	Grown bool
}

// DiffParams は Diff の入力。
type DiffParams struct {
	Check  string
	Mode   Mode
	Window collect.Window
	Now    time.Time
	NewID  func() string // finding ID の生成 (テストで固定できる)
}

// Diff は 1 チェック分の観測を findings テーブルと突合し、更新して結果を返す (設計書 4-2、ADR 0103)。
//
// 観測ごとに証拠 (EvidenceOf) を作り、finding には観測した証拠の和 (Evidence) を持つ。
//
// 共通:
//   - 無ければ new (status open)。
//   - 一度も報告していない open は new のまま (ADR 0038。run が途中で止まった)。ID と初出は保つ
//   - acked、および期日前の snoozed は suppressed (再報告しない)。ただし観測の重大度が ack / snooze したときの重大度
//     (SuppressedSeverity。空なら今の Severity) より重ければ changed として再報告し、open に戻す。Data に escalated_from_suppressed /
//     suppressed_status / suppressed_severity を、Summary の先頭に印を付ける (ADR 0022)。
//
// ModeEvent (ADR 0103):
//   - resolved・期日を過ぎた snoozed: 片付け済みの証拠 (SettledEvidence) に覆われていれば settled (finding の状態・重大度・証拠を変えない。grow を持つ観測は見出しと data の数だけを直す。ADR 0185)。
//     覆われていなければ new として開き直し (ID は引き継ぐ)、Data に reopened と new_evidence (片付け済みの証拠に無かった部分) を足す。
//     片付け済みの証拠が無い (schema 12 より前・古い版の resolve) なら、今までどおり new
//   - open: 重大度が上がれば changed。証拠が覆われていなければ、記録の日が前の証拠の日 (とその前の日) に無いとき recurred、
//     それ以外は still_open (Grown)。覆われていれば still_open。同じ重大度の証拠の増加 (Fingerprint の変化) では changed にしない
//   - 観測されなくても resolved にしない (open のまま、結果にも出さない)
//   - 決定: recurred を「前回の窓より前が last_seen」で決めると、窓の短い hourly だけが同じ日に再発を出す。記録の日で決め、
//     間隔に依らせない。前の証拠に日が無い (移行の前の行) ときだけ、今までどおり last_seen と窓の始まりで決める (ADR 0013 の境界)
//
// ModeState (今までどおり): resolved・期日を過ぎた snoozed の再観測は new。open で Fingerprint (空なら Data) か Severity が変われば changed。
// 観測されなかった open / acked / snoozed は resolved (その時点の証拠を片付け済みの証拠に残す)。
//
// 決定: 時刻は now (実行時刻) を使う。
func Diff(ctx context.Context, st store.Store, p DiffParams, obs []Observation) ([]Result, error) {
	existing, err := st.Findings(ctx, p.Check, nil)
	if err != nil {
		return nil, err
	}
	byKey := make(map[string]store.Finding, len(existing))
	for _, f := range existing {
		byKey[f.Key] = f
	}
	event := p.Mode == ModeEvent
	var out []Result
	seen := map[string]bool{}
	for _, o := range obs {
		if seen[o.Key] {
			continue
		}
		seen[o.Key] = true
		ev := EvidenceOf(o)
		f, ok := byKey[o.Key]
		prior := findingEvidence(f)
		if ok {
			o = keepEarlier(f, o) // 証拠 (ev) を作った後に足す (ADR 0185)
		}
		var class Class
		var escalated *store.Finding
		grown := false
		reopened := map[string]any(nil)
		switch {
		case !ok, f.Status == store.FindingResolved,
			f.Status == store.FindingSnoozed && !f.SnoozeUntil.IsZero() && !p.Now.Before(f.SnoozeUntil):
			settled := settledEvidence(f)
			if ok && event && ev.CoveredBy(settled) {
				// 決定 (ADR 0185): 片付けた finding も、数 (見出しと data) だけは新しくする。状態・重大度・証拠は変えず、知らせない
				if o.grow != nil {
					f = growData(f, o)
					if err := st.UpsertFinding(ctx, f); err != nil {
						return nil, err
					}
				}
				out = append(out, Result{Class: ClassSettled, Finding: f})
				continue
			}
			if ok && event {
				reopened = ev.NewAgainst(settled)
			}
			id := f.ID
			if id == "" {
				id = p.NewID()
			}
			nf := store.Finding{ID: id, Check: p.Check, Key: o.Key, FirstSeen: p.Now, Status: store.FindingOpen}
			if settled != nil {
				nf.Evidence = settled.String()
			}
			f, prior = nf, settled
			class = ClassNew
		case f.Status == store.FindingOpen && f.ReportedAt.IsZero():
			class = ClassNew
		case (f.Status == store.FindingAcked || f.Status == store.FindingSnoozed) && escalates(o.Severity, f):
			prev := f
			escalated = &prev
			f.Status, f.SnoozeUntil, f.SuppressedSeverity, f.SettledEvidence, f.SettledAt = store.FindingOpen, time.Time{}, "", "", time.Time{}
			class = ClassChanged
		case f.Status == store.FindingAcked, f.Status == store.FindingSnoozed:
			class = ClassSuppressed
		case event:
			covered := ev.CoveredBy(prior)
			switch {
			case o.Severity.Rank() > Severity(f.Severity).Rank():
				class = ClassChanged
			// 日の分からない観測 (dates を持たない) は、覆いに関わらず今までどおり last_seen と窓で決める (ADR 0103 の追記)
			case (!covered || len(ev.Sets["dates"]) == 0) && recurs(ev, prior, f, p):
				class = ClassRecurred
			default:
				class, grown = ClassStillOpen, !covered
			}
		case string(o.Severity) != f.Severity || !sameObservation(o, f):
			class = ClassChanged
		default:
			class = ClassStillOpen
		}
		f.LastSeen = p.Now
		if class == ClassNew || class == ClassChanged || class == ClassRecurred {
			f.LastChanged = p.Now
		}
		// 決定: 証拠が増えた still_open は、Fingerprint が変わったとき (今までの changed) だけ data を書き直す。重大度は重い側を保つ。
		// still_open の data を書き直さない今までの振る舞い (同じ Fingerprint の観測) は変えない。
		// 決定 (ADR 0159・0161): 時ごとの数を持つ観測 (grow) の still_open は、data に無い時だけを足す。分類・重大度・last_changed は変えない
		switch {
		case class == ClassStillOpen && o.grow != nil:
			f = growData(f, o)
		case class != ClassStillOpen || grown && !sameObservation(o, f):
			sev := o.Severity
			if grown && Severity(f.Severity).Rank() > sev.Rank() {
				sev = Severity(f.Severity)
			}
			f.Severity, f.Summary, f.Fingerprint, f.Data = string(sev), o.Summary, o.Fingerprint, o.Data
		}
		if prior != nil {
			f.Evidence = prior.Union(ev).String()
		} else {
			f.Evidence = ev.String()
		}
		if reopened != nil {
			data := make(map[string]any, len(f.Data)+2)
			for k, v := range f.Data {
				data[k] = v
			}
			data["reopened"] = true
			data["new_evidence"] = reopened
			f.Data = data
		}
		if escalated != nil {
			from := suppressedSeverity(*escalated)
			data := make(map[string]any, len(o.Data)+3)
			for k, v := range o.Data {
				data[k] = v
			}
			data["escalated_from_suppressed"] = true
			data["suppressed_status"] = escalated.Status
			data["suppressed_severity"] = from
			f.Data = data
			label := "確認済み (ack) だった"
			if escalated.Status == store.FindingSnoozed {
				label = "snooze 中だった"
			}
			f.Summary = fmt.Sprintf("(%sが重大度が %s → %s に上昇) %s", label, from, o.Severity, o.Summary)
		}
		if err := st.UpsertFinding(ctx, f); err != nil {
			return nil, err
		}
		out = append(out, Result{Class: class, Finding: f, Grown: grown})
	}
	if p.Mode == ModeState {
		for _, f := range existing {
			if seen[f.Key] || f.Status == store.FindingResolved {
				continue
			}
			f.Status = store.FindingResolved
			f.LastChanged = p.Now
			f.SettledEvidence, f.SettledAt = f.Evidence, p.Now
			if err := st.UpsertFinding(ctx, f); err != nil {
				return nil, err
			}
			out = append(out, Result{Class: ClassResolved, Finding: f})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Finding.Key < out[j].Finding.Key })
	return out, nil
}

// findingEvidence は finding の証拠の和。ストアに無い (schema 12 より前の行) なら、残っている重大度・Fingerprint・data から作る
// (日は data の date だけ)。finding が無ければ nil。
func findingEvidence(f store.Finding) *Evidence {
	if f.ID == "" {
		return nil
	}
	if e, ok := ParseEvidence(f.Evidence); ok {
		return &e
	}
	e := EvidenceOf(Observation{Check: f.Check, Key: f.Key, Severity: Severity(f.Severity), Fingerprint: f.Fingerprint, Data: f.Data})
	return &e
}

// settledEvidence は片付け済みの証拠 (無ければ nil。何も覆わない)。
func settledEvidence(f store.Finding) *Evidence {
	if e, ok := ParseEvidence(f.SettledEvidence); ok {
		return &e
	}
	return nil
}

// recurs は、覆われていない観測が再発か。前の証拠に日があれば、観測の日のどれかが前の日にもその前の日にも無いとき。
// 無ければ (移行の前の行) 今までどおり、last_seen が今回の窓の始まりより前のとき (ADR 0013 の境界。ScanFrom ではない)。
func recurs(ev Evidence, prior *Evidence, f store.Finding, p DiffParams) bool {
	if prior == nil || len(prior.Sets["dates"]) == 0 || len(ev.Sets["dates"]) == 0 {
		return f.LastSeen.Before(p.Window.From)
	}
	for _, d := range ev.Sets["dates"] {
		t, err := time.Parse(record.DateLayout, d)
		if err != nil {
			continue
		}
		prev := t.AddDate(0, 0, -1).Format(record.DateLayout)
		if !slices.Contains(prior.Sets["dates"], d) && !slices.Contains(prior.Sets["dates"], prev) {
			return true
		}
	}
	return false
}

// suppressedSeverity は ack / snooze したときの重大度。記録が無ければ (移行し損ねた行) 今の重大度。
func suppressedSeverity(f store.Finding) string {
	if f.SuppressedSeverity != "" {
		return f.SuppressedSeverity
	}
	return f.Severity
}

// escalates は観測の重大度が ack / snooze したときより重いか。
func escalates(sev Severity, f store.Finding) bool {
	return sev.Rank() > Severity(suppressedSeverity(f)).Rank()
}

// sameObservation は Fingerprint があればそれを、無ければ Data を JSON 化して比較する。
func sameObservation(o Observation, f store.Finding) bool {
	if o.Fingerprint != "" || f.Fingerprint != "" {
		return o.Fingerprint == f.Fingerprint
	}
	ab, _ := json.Marshal(nonNilMap(o.Data))
	bb, _ := json.Marshal(nonNilMap(f.Data))
	return string(ab) == string(bb)
}

func nonNilMap(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return m
}
