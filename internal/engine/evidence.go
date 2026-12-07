package engine

import (
	"context"

	"github.com/CircleAround/arata/internal/checks"
	"github.com/CircleAround/arata/internal/store"
)

// reconcileEvidence は findings の証拠の列を整える (ADR 0103 の 9 節)。評価の初めに毎回呼ぶ。変わる行が無ければ何も書かない。
//
//   - 証拠の無い行 (schema 12 より前): 残っている重大度・Fingerprint・data から作る (日は data の date だけ)
//   - resolved・snoozed で片付け済みの証拠も、それを書いた時刻も無い行 (schema 12 より前の片付け): 上で作った証拠を片付け済みの証拠にする。
//     resolved の行の data は片付けた時点のまま残っている (差分判定は resolved の行を、覆われた観測で書き換えない)。時刻は last_changed
//   - 最後の resolve・snooze・approve の記録が片付け済みの証拠の時刻より後の行 (古い版で片付けた): 片付け済みの証拠を空にし (何も覆わない)、
//     時刻をその記録の時刻にする。古い版は証拠を書かないので、残っている片付け済みの証拠は前の片付けのもの
func (e *Engine) reconcileEvidence(ctx context.Context) error {
	fs, err := e.st.Findings(ctx, "", nil)
	if err != nil {
		return err
	}
	acts, err := e.st.LastFindingActions(ctx)
	if err != nil {
		return err
	}
	var ups []store.EvidenceUpdate
	built, settled, stale := 0, 0, 0
	for _, f := range fs {
		u := store.EvidenceUpdate{ID: f.ID, Evidence: f.Evidence, SettledEvidence: f.SettledEvidence, SettledAt: f.SettledAt}
		changed := false
		if f.Evidence == "" {
			u.Evidence = checks.EvidenceOf(checks.Observation{Check: f.Check, Key: f.Key, Severity: checks.Severity(f.Severity), Fingerprint: f.Fingerprint, Data: f.Data}, nil).String()
			changed = true
			built++
		}
		if f.Status == store.FindingResolved || f.Status == store.FindingSnoozed {
			a, hasAct := acts[f.ID]
			settles := hasAct && (a.Action == store.ActionResolve || a.Action == store.ActionSnooze || a.Action == store.ActionApprove)
			switch {
			case f.SettledEvidence == "" && f.SettledAt.IsZero():
				u.SettledEvidence, u.SettledAt = u.Evidence, f.LastChanged
				changed = true
				settled++
			case settles && a.At.After(f.SettledAt):
				u.SettledEvidence, u.SettledAt = "", a.At
				changed = true
				stale++
			}
		}
		if changed {
			ups = append(ups, u)
		}
	}
	if len(ups) == 0 {
		return nil
	}
	if err := e.st.SetFindingEvidence(ctx, ups); err != nil {
		return err
	}
	e.log.Info("finding evidence migrated", "built", built, "settled", settled, "stale_settled", stale)
	return nil
}
