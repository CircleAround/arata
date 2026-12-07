package cwlogs

import (
	"context"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// 罠の当たりの送り元ごとの日の値 (From は http_user_activity。ADR 0106 の 1 節)。A の行から作る (Insights を増やさない)。
//
// 決定 (ADR 0106 の 1 節の実装の 1 段目):
//   - 送り元は同じ request_id の最初の行の ip (A の軸)。skip (想定の当たり) は送り元ごとに数えない (日の値 trap_skip に数えるだけ)
//   - 日ごとに残す送り元は inactiveStoreTop まで (lock の多い順、当たりの多い順)。超えた数は trap_ip_dropped
//   - 罠の名前は日ごとに config.MaxTrapNames 個までで、超えた名前は other にまとめる (ログ由来の値で key を増やし続けない)
//   - 当たった利用者の ID は送り元ごとに signupIDsTop (20) まで (早い順)。none (利用者なし) は数えない
//   - 証拠の集合 (ADR 0106 の 6 節の names・kinds・results・ids) は、チェックがこの日の値から作る
const (
	MetricTrapIPHits    = "trap_ip_hits"    // key = <送り元>|<result>|<name>|<kind>。当たりの数 (result は lock・record・other)
	MetricTrapIPIDs     = "trap_ip_ids"     // key = <送り元>|<id>。当たった利用者の ID と最初の時刻 (UNIX 秒)
	MetricTrapIPFirst   = "trap_ip_first"   // key = 送り元。その日の最初の当たりの時刻 (UNIX 秒)
	MetricTrapIPLast    = "trap_ip_last"    // key = 送り元。その日の最後の当たりの時刻 (UNIX 秒)
	MetricTrapIPReasons = "trap_ip_reasons" // key = <送り元>|<reason>。理由の付いた当たり (record など) の数
	MetricTrapIPDropped = "trap_ip_dropped" // key なし。inactiveStoreTop を超えて残さなかった送り元の数
	MetricTrapIPHours   = "trap_ip_hours"   // key なし。その日のうち、A を読み終えた時の数 (0〜24)
	// MetricTrapIPNoSuspension は key = 送り元。lock なのに system の lock の凍結の行が無い当たりの数 (罠と凍結の両方の行を読むソースだけ。ADR 0106 の 2 節)。0 は書かない
	MetricTrapIPNoSuspension = "trap_ip_lock_without_suspension"
)

// trapIP は送り元 1 つの、ある日の罠の当たり。
type trapIP struct {
	hits        map[string]float64 // <result>|<name>|<kind> → 数
	ids         map[string]time.Time
	reasons     map[string]float64
	first, last time.Time
	lock, total float64
	noSusp      float64 // lock なのに凍結の行が無い数
}

// addTrapIP は A の行 r (罠の当たりのある行) を、日 day の送り元ごとの値に足す。
func addTrapIP(m map[string]map[string]*trapIP, day string, r activityRow) {
	tr := r.trap
	if tr.Result == TrapSkip || !r.ip.IsValid() {
		return
	}
	if m[day] == nil {
		m[day] = map[string]*trapIP{}
	}
	ip := r.ip.String()
	v := m[day][ip]
	if v == nil {
		v = &trapIP{hits: map[string]float64{}, ids: map[string]time.Time{}, reasons: map[string]float64{}}
		m[day][ip] = v
	}
	k := tr.Result + "|" + tr.Name + "|" + tr.Kind
	v.hits[k] = math.Min(v.hits[k]+r.n, maxRequestCount)
	v.total = math.Min(v.total+r.n, maxRequestCount)
	if tr.Result == TrapLock {
		v.lock = math.Min(v.lock+r.n, maxRequestCount)
	}
	if r.lockNoSusp {
		v.noSusp = math.Min(v.noSusp+r.n, maxRequestCount)
	}
	if tr.Reason != "" {
		addFloatKey(v.reasons, tr.Reason, r.n)
	}
	if tr.ID != "none" {
		if t, ok := v.ids[tr.ID]; !ok || r.t.Before(t) {
			v.ids[tr.ID] = r.t
		}
	}
	if v.first.IsZero() || r.t.Before(v.first) {
		v.first = r.t
	}
	if r.tLast.After(v.last) {
		v.last = r.tLast
	}
}

// emitTraps は、読んだ時のある日ごとに、罠の当たりの送り元ごとの日の値を出す。
func (c *Collector) emitTraps(ctx context.Context, from, to time.Time, traps map[string]map[string]*trapIP, sink collect.RecordSink) error {
	emit := func(day, name, key string, v float64) error {
		return sink.Emit(ctx, record.Metric{Date: day, Source: c.src.ID, From: record.KindHTTPUserActivity, Metric: name, Key: key, Value: v})
	}
	for d := DayStart(from); d.Before(to); d = d.AddDate(0, 0, 1) {
		_, hours, err := c.Parts.Parts(ctx, c.src.ID, ActivityPartsQuery, d, d.AddDate(0, 0, 1))
		if err != nil {
			return err
		}
		if hours == 0 {
			continue // 読んでいない日は値を出さない (0 と取り違えない)
		}
		day := d.Format(record.DateLayout)
		if err := emit(day, MetricTrapIPHours, "", float64(hours)); err != nil {
			return err
		}
		ips := sortedKeys(traps[day])
		sort.SliceStable(ips, func(i, j int) bool {
			a, b := traps[day][ips[i]], traps[day][ips[j]]
			if a.lock != b.lock {
				return a.lock > b.lock
			}
			return a.total > b.total
		})
		if len(ips) > inactiveStoreTop {
			if err := emit(day, MetricTrapIPDropped, "", float64(len(ips)-inactiveStoreTop)); err != nil {
				return err
			}
			ips = ips[:inactiveStoreTop]
		}
		names := map[string]bool{}
		for _, ip := range ips {
			if err := emitTrapIP(day, ip, traps[day][ip], names, emit); err != nil {
				return err
			}
		}
	}
	return nil
}

func emitTrapIP(day, ip string, v *trapIP, names map[string]bool, emit func(day, name, key string, v float64) error) error {
	hits := map[string]float64{}
	for _, k := range sortedKeys(v.hits) {
		res, rest, _ := strings.Cut(k, "|")
		name, kind, _ := strings.Cut(rest, "|")
		if !names[name] {
			if len(names) >= config.MaxTrapNames {
				name = otherKey
			} else {
				names[name] = true
			}
		}
		hits[res+"|"+name+"|"+kind] += v.hits[k]
	}
	for _, k := range sortedKeys(hits) {
		if err := emit(day, MetricTrapIPHits, ip+"|"+k, hits[k]); err != nil {
			return err
		}
	}
	ids := sortedKeys(v.ids)
	sort.SliceStable(ids, func(i, j int) bool { return v.ids[ids[i]].Before(v.ids[ids[j]]) })
	if len(ids) > signupIDsTop {
		ids = ids[:signupIDsTop]
	}
	for _, id := range ids {
		if err := emit(day, MetricTrapIPIDs, ip+"|"+id, float64(v.ids[id].Unix())); err != nil {
			return err
		}
	}
	for _, r := range sortedKeys(v.reasons) {
		if err := emit(day, MetricTrapIPReasons, ip+"|"+r, v.reasons[r]); err != nil {
			return err
		}
	}
	if v.noSusp > 0 {
		if err := emit(day, MetricTrapIPNoSuspension, ip, v.noSusp); err != nil {
			return err
		}
	}
	if err := emit(day, MetricTrapIPFirst, ip, float64(v.first.Unix())); err != nil {
		return err
	}
	return emit(day, MetricTrapIPLast, ip, float64(v.last.Unix()))
}
