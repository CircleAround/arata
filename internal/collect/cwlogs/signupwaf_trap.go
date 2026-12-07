package cwlogs

import (
	"context"
	"math"
	"sort"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/record"
)

// 罠の入口のパスへの要求の JA4 の日の値 (trap_hit の related の材料。ADR 0106 の 1 節・追記)。signup_waf の部分の行から作る (クエリは変えない)。
//
// 決定:
//   - 罠の入口の印 (tp) のある行を、(送り元, 分, JA4) ごとに数える。メソッドは問わない (罠は GET でも踏まれる)。JA4 の無い・形の合わない行は残さない
//   - trap_hit はアプリのログの当たりの時刻 (trap_ip_first・trap_ip_last) の前後で、その送り元の JA4 を引き当てる。JA4 は related にだけ使い、Key にも重大度にも使わない
//   - 1 日に signupWAFTrapTop 組まで (数の多い順、同じなら key の順)。超えた数は signup_waf_trap_dropped に残す
const (
	MetricWAFSignupTrapJA4     = "signup_waf_trap_ja4"     // key = <送り元>|<分の頭の UNIX 秒>|<JA4>。罠の入口のパスへの要求の数
	MetricWAFSignupTrapDropped = "signup_waf_trap_dropped" // key なし。signupWAFTrapTop を超えて残さなかった組の数

	signupWAFTrapTop = 500
)

// signupWAFTrapJA4 は signup_waf の行から、日 → <送り元>|<分>|<JA4> → 罠の入口のパスへの要求の数を作る。
func signupWAFTrapJA4(rows []map[string]string) map[string]map[string]float64 {
	out := map[string]map[string]float64{}
	for _, raw := range rows {
		r, ok := readSignupWAFRow(raw)
		if !ok || !r.trap || r.ip == "" || r.ja4 == "" {
			continue
		}
		day := r.t.Format(record.DateLayout)
		if out[day] == nil {
			out[day] = map[string]float64{}
		}
		key := riskMinuteKey(r.ip, r.t) + "|" + r.ja4
		out[day][key] = math.Min(out[day][key]+r.n, maxRequestCount)
	}
	return out
}

// emitSignupWAFTrap は日 day の罠の入口の JA4 の日の値を出す。
func (c *Collector) emitSignupWAFTrap(ctx context.Context, day string, d map[string]float64, sink collect.RecordSink) error {
	emit := func(name, key string, v float64) error {
		return sink.Emit(ctx, record.Metric{Date: day, Source: c.src.ID, From: record.KindWAFSignup, Metric: name, Key: key, Value: v})
	}
	keys := make([]string, 0, len(d))
	for k := range d {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if d[keys[i]] != d[keys[j]] {
			return d[keys[i]] > d[keys[j]]
		}
		return keys[i] < keys[j]
	})
	if len(keys) > signupWAFTrapTop {
		if err := emit(MetricWAFSignupTrapDropped, "", float64(len(keys)-signupWAFTrapTop)); err != nil {
			return err
		}
		keys = keys[:signupWAFTrapTop]
	}
	for _, k := range keys {
		if err := emit(MetricWAFSignupTrapJA4, k, d[k]); err != nil {
			return err
		}
	}
	return nil
}
