package notify

import (
	"encoding/json"
	"fmt"

	"github.com/CircleAround/arata/internal/report/schema"
)

// silencedLine は「黙らせているもの」(report.json の silenced。ADR 0068 の 3 節) の件数の 1 行。LLM を通さず、規則で作る。
// 理由と操作した人は出さない (利用者が書いた文字列で、通知に要るのは「見直すべきものがある」ことだけ。ADR 0037)。
// highAck は high 以上を ack しているか (on_quiet: silent でも送る)。節が無い・全部 0 なら空。
func silencedLine(r *schema.Report) (line string, highAck bool) {
	if r == nil || r.Silenced == nil || r.Silenced.Summary.Empty() {
		return "", false
	}
	n := r.Silenced.Summary
	line = fmt.Sprintf("黙らせているもの: ack %d 件 (high 以上 %d、force %d)・snooze %d 件 (%d 日以内に期日 %d、期日を過ぎた %d)・allowlist の期限 %d 日以内 %d / 切れた %d (詳しくは report.md の「黙らせているもの」)",
		n.Acked, n.AckedHigh, n.Forced, n.Snoozed, schema.SnoozeExpiringDays, n.SnoozeExpiring, n.SnoozeExpired, schema.AllowlistExpiringDays, n.AllowlistExpiring, n.AllowlistExpired)
	if n.AckedHigh > 0 {
		line += "。high 以上の ack は、後で本物が起きても再報告されません。snooze か resolve に直せないか見直してください"
	}
	return line, n.AckedHigh > 0
}

// llmInput は LLM に渡す report.json を作る。次を除き、ほかは原文のまま:
//   - silenced (理由は利用者が書いた文字列。LLM の入力に入れない。ADR 0068 の 3 節)
//   - 各 finding の triage (許す操作)。同じ表は playbook の「片付け」の節として system に入っている。LLM の入力を、triage を足す前の大きさのままにする
//   - 各 finding の evidence (証拠の和。ADR 0103)。同じ値は data にある。LLM の入力を、証拠を足す前の大きさのままにする
//   - ecs_exec の finding の data.commands と commands_more (作業者が打った秘匿値が入りうる。攻撃者も書ける。ADR 0072 の 5 節)。分類 (command_kinds) は残す
//   - deferred_items (下限より下で捨てた観測。Key に利用者の ID と IP が入りうる。数は summary.deferred に残る。ADR 0163 の 5 節)
//
// どれも無ければ元のまま返す。読めなければ元のまま返す (読めない入力は ReadInput が先に止める)。
func llmInput(b []byte, r *schema.Report) []byte {
	if r == nil || (r.Silenced == nil && len(r.DeferredItems) == 0 && !hasTriage(r) && !hasExecCommands(r)) {
		return b
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return b
	}
	delete(m, "silenced")
	delete(m, "deferred_items")
	delete(m, "deferred_items_dropped")
	for _, k := range []string{"already_reported", "info"} {
		if v, ok := m[k]; ok {
			m[k] = withoutTriage(v)
		}
	}
	if v, ok := m["findings"]; ok {
		var fs map[string]json.RawMessage
		if err := json.Unmarshal(v, &fs); err == nil {
			for k, l := range fs {
				fs[k] = withoutTriage(l)
			}
			if nb, err := json.Marshal(fs); err == nil {
				m["findings"] = nb
			}
		}
	}
	out, err := json.Marshal(m)
	if err != nil {
		return b
	}
	return out
}

func hasTriage(r *schema.Report) bool {
	for _, l := range [][]schema.Finding{r.Findings.New, r.Findings.Changed, r.Findings.Recurred, r.Findings.Resolved, r.Findings.StillOpen, r.AlreadyReported, r.Info} {
		for _, f := range l {
			if f.Triage != nil || f.Evidence != nil {
				return true
			}
		}
	}
	return false
}

// execCheck は、LLM に data.commands を渡さないチェック (ADR 0072)。
const execCheck = "ecs_exec"

// execCommandKeys は ecs_exec の data から LLM の入力に入れないキー。
var execCommandKeys = []string{"commands", "commands_more"}

func hasExecCommands(r *schema.Report) bool {
	return execCommandsIn(r.Findings.New, r.Findings.Changed, r.Findings.Recurred, r.Findings.Resolved, r.Findings.StillOpen, r.AlreadyReported, r.Info)
}

// periodLLMInput は LLM に渡す期間レポートの report.json を作る。open の各 finding から、run と同じ規則で ecs_exec の data.commands を除く
// (ほかは原文のまま。読めなければ元のまま)。
func periodLLMInput(b []byte, r *schema.PeriodReport) []byte {
	if r == nil || !execCommandsIn(r.Open) {
		return b
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return b
	}
	if v, ok := m["open"]; ok {
		m["open"] = withoutTriage(v)
	}
	out, err := json.Marshal(m)
	if err != nil {
		return b
	}
	return out
}

func execCommandsIn(lists ...[]schema.Finding) bool {
	for _, l := range lists {
		for _, f := range l {
			if f.Check != execCheck {
				continue
			}
			for _, k := range execCommandKeys {
				if _, ok := f.Data[k]; ok {
					return true
				}
			}
		}
	}
	return false
}

// withoutTriage は finding の配列から triage・evidence と、ecs_exec の data.commands を除く (配列として読めなければ元のまま)。
func withoutTriage(v json.RawMessage) json.RawMessage {
	var l []map[string]json.RawMessage
	if err := json.Unmarshal(v, &l); err != nil {
		return v
	}
	for _, f := range l {
		delete(f, "triage")
		delete(f, "evidence")
		var check string
		if json.Unmarshal(f["check"], &check) != nil || check != execCheck {
			continue
		}
		var data map[string]json.RawMessage
		if json.Unmarshal(f["data"], &data) != nil {
			// data が object でなければ丸ごと除く (読めない値を LLM に渡さない)
			delete(f, "data")
			continue
		}
		for _, k := range execCommandKeys {
			delete(data, k)
		}
		if nb, err := json.Marshal(data); err == nil {
			f["data"] = nb
		}
	}
	out, err := json.Marshal(l)
	if err != nil {
		return v
	}
	return out
}
