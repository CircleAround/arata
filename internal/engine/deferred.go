package engine

import (
	"github.com/CircleAround/arata/internal/checks"
	"github.com/CircleAround/arata/internal/report/schema"
)

// deferredItem は、報告しない観測 o の deferred_items の行。data からは印の名前 (#416) と、試しの行なら線を決めるための数 (#437) だけを写す (送り元などの値は出さない)。
func deferredItem(check string, o checks.Observation, trial bool) schema.DeferredItem {
	marks, alone := checks.LoginMarkNames(o)
	d := schema.DeferredItem{Check: check, Severity: string(o.Severity), Key: o.Key, Trial: trial, Marks: marks, Alone: alone}
	if trial {
		d.Values = checks.TrialValues(o)
	}
	return d
}
