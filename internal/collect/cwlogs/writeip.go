package cwlogs

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// 番号の無い書き込みを送り元で数える (write_repeat・long_activity の、送り元の単位。ADR 0154)。
//
// 決定 (ADR 0154):
//   - 送り元で数えるのは、利用者の番号 (actor の行の user_id) の無い書き込み (POST・PUT・PATCH・DELETE) だけ。番号のある要求は送り元では数えない
//     (同じ要求を 2 つの単位で知らせず、共有の回線にいるログイン済みの人を足し算しない)。auth・signup の行だけがある要求 (ログインや登録の要求) は、番号の無い側
//   - 材料は 2 つの形で、部品の行の形は同じ (t・ip・a_n・a_n_w・口の列):
//     (a) 利用者を読むソース: クエリ A の filter を「値がある、または書き込み」に広げる。問い合わせは増やさない。口の軸と列は write_repeat と共有する
//     (b) 利用者を読まないソース: 毎時の短い問い合わせを 1 本足す (WriteIPQuery)
//   - (a) で足した「番号も auth・signup・罠の行も無い行」は、今までの読み手 (user_inactive_access・user_multi_source・signup_burst・login_waf_risk・user_watch・trap_hit) に
//     渡す前に外す (stripAnonSpans)。A の並べ替えは変えない (文の長さの残りが少ない): 印のある行は今までどおり先に残るが、行の上限で切れた時は、
//     印の無いふつうの利用者の行と、番号の無い行が、同じ順位で残りを分け合う
//   - 送り元は netip の正規の形。IPv6 は /64 でまとめる (WriteIPSubject)。送り元を数えるか (allowlist の source_ips は数えない) は収集の側で当てる
//     (平常帯の値に IP を残さないので、後から外せない)
//   - 日の値: 平常帯の値 (口ごとの最大) には IP を残さない。線に届きうる (送り元, 口, 時) の組と、稼働した (送り元, 時) の組だけ、期限のある表
//     (record.IsUserIPMetric。retention.user_ip_days) に残す。利用者の番号と IP の組は作らない
//   - どの口を数えるか・どの線で見るかは、設定の型から読まずに WritePlan で受け取る (設定の形に依らない)
type WritePlan struct {
	// Repeat は write_repeat が送り元で数える口と線 (nil なら数えない)。
	Repeat *WriteRepeatIPPlan
	// Long は long_activity が送り元で数えるときの線と外す口 (nil なら数えない)。
	Long *LongActivityIPPlan
	// Counted は送り元 ip を時 at に数えるか (allowlist の source_ips なら false)。nil ならどれも数える。
	Counted func(ip netip.Addr, at time.Time) bool
}

// WriteRepeatIPPlan は write_repeat の送り元の単位の集計の条件。
type WriteRepeatIPPlan struct {
	// Counts は口 endpoint を送り元で数えるか。false の口は、判定しないだけでなく日の値にも残さない。nil ならどの口も数える。
	Counts func(endpoint string) bool
	// SubjectMin・StoreMin・CandidateMin は利用者の単位と同じ意味 (config.WriteRepeat の subject_min・store_min・CandidateMin)。
	SubjectMin, StoreMin int
	CandidateMin         float64
}

// LongActivityIPPlan は long_activity の送り元の単位の集計の条件。
type LongActivityIPPlan struct {
	// Excluded は口 endpoint を数えないか (外のサービスからの通知の受け口など)。nil なら外さない。
	Excluded func(endpoint string) bool
	// ActiveWrites は稼働した時とみなす、1 時間の通った書き込みの数の下限。
	ActiveWrites int
}

// WritePlanOf は、設定の検査の値から、ソース srcID の計画を作る (送り元の単位で数えないソースは nil。クエリの文も日の値も変わらない)。
// write_repeat は、検査の subjects か、どれかの行の subjects に ip があれば数える (数える口は、ip を選んだ口だけ)。
// long_activity は、subjects に ip があれば数える (endpoints の exclude の口を外す)。Counted (allowlist) は engine が後から入れる。
func WritePlanOf(checks config.Checks, srcID string) *WritePlan {
	var p WritePlan
	if w := checks.WriteRepeat; w.Covers(srcID) && w.Uses(config.WriteSubjectIP) {
		p.Repeat = &WriteRepeatIPPlan{Counts: func(ep string) bool { return w.Counts(config.WriteSubjectIP, ep) },
			SubjectMin: w.SubjectMin, StoreMin: w.StoreMin, CandidateMin: w.CandidateMin()}
	}
	if l := checks.LongActivity; l.Covers(srcID) && l.Uses(config.WriteSubjectIP) {
		p.Long = &LongActivityIPPlan{Excluded: l.Excluded, ActiveWrites: l.ActiveWrites}
	}
	if !p.enabled() {
		return nil
	}
	return &p
}

func (w *WritePlan) enabled() bool { return w != nil && (w.Repeat != nil || w.Long != nil) }

// 送り元の単位の日の値 (From は http_user_activity)。<送り元> は WriteIPSubject の形。
const (
	// MetricWriteRepeatIPPeak・…IPSubjects・…IPFloor・…IPHoursRead・…IPDropped は、利用者の単位の同じ名前の値と同じ形 (key に IP は無い)。平常帯は単位ごとに別に持つ。
	MetricWriteRepeatIPPeak      = "write_repeat_ip_peak"
	MetricWriteRepeatIPSubjects  = "write_repeat_ip_subjects"
	MetricWriteRepeatIPFloor     = "write_repeat_ip_floor"
	MetricWriteRepeatIPHoursRead = "write_repeat_ip_hours_read"
	MetricWriteRepeatIPDropped   = "write_repeat_ip_dropped"
	// MetricWriteRepeatIPHour は key = <送り元>|<時>|<n か paths か s4 か s5>|<口>。期限のある表に置く。
	MetricWriteRepeatIPHour = "write_repeat_ip_hour"
	// MetricLongActivityIPHour は key = <送り元>|<時>。値はその時の通った書き込みの数 (線以上の時だけ)。期限のある表に置く。
	MetricLongActivityIPHour      = "long_activity_ip_hour"
	MetricLongActivityIPHoursRead = "long_activity_ip_hours_read"
	MetricLongActivityIPDropped   = "long_activity_ip_dropped"
	// MetricLongActivityIPTop は key = <送り元>|<時>|<口>。利用者の単位の MetricLongActivityTop と同じ意味。期限のある表に置く。
	MetricLongActivityIPTop = "long_activity_ip_top"
)

const (
	// activityIPRead は、番号の無い書き込みも残す形で読んだ部品の印の行の列 (印の無い旧い部品は、送り元の単位では「読んでいない時」)。
	activityIPRead = "a_ip_read"
	// activityAnonCut は、番号の無い行を外した後に、行の上限で切れたことだけを残す行の列 (stripAnonSpans)。
	activityAnonCut = "a_anon_cut"
	// anonWriteCond は A の filter に足す条件 (文の長さの残りが少ないので、これより伸ばさない。ADR 0154)。
	anonWriteCond = ` or method in ["POST","PUT","PATCH","DELETE"]`
	// WriteIPPartsQuery は (b) の問い合わせの名前 (時の部品の名前)。
	WriteIPPartsQuery = "write_ip"
)

// WriteIPSubject は送り元の単位の値: IPv4 はアドレス、IPv6 は /64 (ホスト部を 0 にした正規の形)。IPv4 を写した IPv6 は IPv4 に戻す。
func WriteIPSubject(ip netip.Addr) (string, bool) {
	if !ip.IsValid() || ip.Zone() != "" {
		return "", false
	}
	ip = ip.Unmap()
	if ip.Is4() {
		return ip.String(), true
	}
	p, err := ip.Prefix(64)
	if err != nil {
		return "", false
	}
	return p.String(), true
}

// ValidWriteIPSubject は s が WriteIPSubject の返す形か (日の値の key はログ由来の値として読み直す)。
func ValidWriteIPSubject(s string) bool {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return err == nil && p.Bits() == 64 && p.Addr().Is6() && !p.Addr().Is4In6() && p.Addr().Zone() == "" && p.Masked() == p && p.String() == s
	}
	ip, err := netip.ParseAddr(s)
	return err == nil && ip.Is4() && ip.String() == s
}

// WriteIPQuery は (b) の問い合わせ: 利用者を読まない request_lines のソースの書き込みを、時・送り元・口ごとに数える。行の形は A の番号の無い行と同じ。
//
// 決定 (ADR 0154): 最後の行 (ステータス) の無い要求も件数 (a_n) に入れる (送った回数で数える。write_repeat)。通った書き込み (a_n_w。long_activity) は
// ステータスが 2xx・3xx の要求だけなので、最後の行の無い要求は数え落とす。
func WriteIPQuery(p Profile) (MergedQuery, error) {
	r := p.req
	if r == nil {
		return MergedQuery{}, errors.New("write_ip: the source is not request_lines")
	}
	for _, f := range []string{"ip", "method", "path", "status"} {
		if !p.Has(f) {
			return MergedQuery{}, fmt.Errorf("write_ip: the source does not extract %s", f)
		}
	}
	var b strings.Builder
	b.WriteString(p.head(p.partAxis(), "t", "", nil, false, false, false, noPaths))
	b.WriteString("\n| filter method in [\"" + strings.Join(config.WriteRepeatMethods, "\",\"") + "\"]")
	writes, rejectMark := writesPattern, ""
	if len(r.rejected) > 0 {
		b.WriteString("\n| parse path /" + rejectedRegex(p.StripPrefix, r.rejected) + "/")
		writes, rejectMark = writesRejectPattern, `, coalesce(a_rj, "")`
	}
	// 最後の行の無い要求はステータスが無い。欠けた項目の concat に頼らない
	b.WriteString("\n| fields concat(method, \" \", coalesce(status, \"\")" + rejectMark + ") as a_ms\n| parse a_ms /" + writes + "/")
	lines, cols, axis := writeKeyLines()
	b.WriteString(lines)
	aggs := append([]string{"count(*) as " + activityHits, "count(a_w) as " + activityWrites}, cols...)
	b.WriteString("\n| stats " + strings.Join(aggs, ", ") + " by t, ip, " + axis)
	b.WriteString("\n| sort " + activityHits + " desc\n| limit " + fmt.Sprint(MaxRows))
	return MergedQuery{Name: WriteIPPartsQuery, Query: b.String(), Metrics: []string{MetricWriteRepeatIPPeak, MetricLongActivityIPHour}, Bin: p.binName("t"),
		Stamp: map[string]string{activityWriteRead: "1", activityIPRead: "1"}}, nil
}

// anonCovered は、このソースの A の filter を広げて、番号の無い書き込みも読むか ((a)。A を流し、メソッド・パス・ステータスを読むソース)。
func (c *Collector) anonCovered() bool {
	return c.Write.enabled() && c.checks.ActivitySource(c.src.ID) && c.prof.req != nil && c.prof.req.hasUserField("user_state") &&
		c.prof.Has("method") && c.prof.Has("path") && c.prof.Has("status")
}

func (c *Collector) activityAnon() bool {
	return c.selected[record.KindHTTPUserActivity] && c.anonCovered()
}

// writeIPCovered は、このソースで (b) の問い合わせを流すか (利用者を読まない request_lines のソース)。
func (c *Collector) writeIPCovered() bool {
	return c.Write.enabled() && c.prof.req != nil && c.prof.req.userPrelude == ""
}

func (c *Collector) writeIPSelected() bool {
	// yields: http_user_activity のソースでは、この種類が形式の種類 (選ばなければ出す)
	only := c.selected == nil && c.prof.Yields == record.KindHTTPUserActivity
	return (c.selected[record.KindHTTPUserActivity] || only) && c.writeIPCovered()
}

// WriteIPTruncated は直近の Collect で、(b) の問い合わせが行数の上限に当たった時があったか。
func (c *Collector) WriteIPTruncated() bool { return c.writeIPTruncated }

// anonIDCols は、行に利用者・auth・signup・罠のどれかがあるかを見る列 (どれも無い行が、filter を広げて足した行)。a_id は旧い形の利用者の列。
var anonIDCols = []string{"user_id", "a_id", "a_aid", "a_fid", "a_sid", "trap_name"}

// pureAnonRow は、filter を広げたことで足された行か (利用者・auth・signup・罠のどれも無い、件数のある行)。
func pureAnonRow(r map[string]string) bool {
	if r[activityHits] == "" {
		return false
	}
	for _, k := range anonIDCols {
		if r[k] != "" {
			return false
		}
	}
	return true
}

// stripAnonSpans は、番号の無い書き込みのために足された行を外す (今までの読み手に渡す行を、filter を広げる前と同じにする)。足された行が無ければ spans をそのまま返す。
// 外した行にだけ「行の上限で切れた」印があった部品には、その印だけの行を残す (切れた時を、切れていない時と読ませない)。
func stripAnonSpans(spans []store.PartSpan) []store.PartSpan {
	found := false
	for _, p := range spans {
		for _, r := range p.Rows {
			if pureAnonRow(r) {
				found = true
				break
			}
		}
		if found {
			break
		}
	}
	if !found {
		return spans
	}
	out := make([]store.PartSpan, len(spans))
	for i, p := range spans {
		rows := make([]map[string]string, 0, len(p.Rows))
		cut, kept := false, false
		for _, r := range p.Rows {
			if pureAnonRow(r) {
				cut = cut || r[activityTrunc] == "1"
				continue
			}
			kept = kept || r[activityTrunc] == "1"
			rows = append(rows, r)
		}
		if cut && !kept {
			rows = append(rows, map[string]string{"t": p.Start.UTC().Format(partTimeLayout), activityTrunc: "1", activityAnonCut: "1"})
		}
		out[i] = store.PartSpan{Start: p.Start, Length: p.Length, Rows: rows}
	}
	return out
}

// ipWriteRow は部品の 1 行から読んだ、番号の無い書き込みの数。
type ipWriteRow struct {
	ip             netip.Addr
	subject        string
	endpoint, hash string
	hour           time.Time
	n, paths       float64
	s4, s5, passed float64
}

// readIPWriteRow は部品の行 raw を読む。利用者の番号のある行、送り元か口の読めない行は ok = false。数は件数を超えない (部品の行もログ由来の値として読む)。
func readIPWriteRow(raw map[string]string) (ipWriteRow, bool) {
	if raw["user_id"] != "" || raw["a_id"] != "" {
		return ipWriteRow{}, false
	}
	ep := raw[activityWriteKey]
	if ep == "" || !ValidWriteEndpoint(ep) {
		return ipWriteRow{}, false
	}
	t, ok := parseTime(raw["t"])
	n := math.Min(math.Floor(num(raw[activityHits])), maxRequestCount)
	if !ok || !(n >= 1) {
		return ipWriteRow{}, false
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(raw["ip"]))
	if err != nil {
		return ipWriteRow{}, false
	}
	subject, ok := WriteIPSubject(ip)
	if !ok {
		return ipWriteRow{}, false
	}
	out := ipWriteRow{ip: ip.Unmap(), subject: subject, endpoint: ep, hash: raw[activityWriteHash], hour: t.UTC().Truncate(time.Hour), n: n, paths: 1}
	if v := math.Floor(num(raw[activityWritePath])); v >= 1 {
		out.paths = math.Min(v, n)
	}
	if v := math.Floor(num(raw[activityWrite4xx])); v >= 1 {
		out.s4 = math.Min(v, n)
	}
	if v := math.Floor(num(raw[activityWrite5xx])); v >= 1 {
		out.s5 = math.Min(v, n-out.s4)
	}
	// 通った書き込みは、4xx・5xx でない数を超えない
	if v := math.Floor(num(raw[activityWrites])); v >= 1 {
		out.passed = math.Min(v, n-out.s4-out.s5)
	}
	return out, true
}

// emitWriteIP は [from, to) の部品 spans ((a) は A の足し戻す前の行、(b) は WriteIPQuery の行) から、送り元の単位の日の値を作る。
// 送り元の単位で読んだ印 (activityIPRead) と口の印の両方がある部品だけを、読んだ時にする。
func (c *Collector) emitWriteIP(ctx context.Context, from, to time.Time, spans []store.PartSpan, sink collect.RecordSink) error {
	plan := c.Write
	if !plan.enabled() {
		return nil
	}
	first := DayStart(from)
	read := map[time.Time]bool{} // 読んだ時 → 切れたか
	minutes := hourMinutes{}
	cells := map[writeSlot]*writeCount{}
	writes := map[longSlot]float64{}
	ops := map[writeSlot]float64{}
	for _, p := range spans {
		h := p.Start.UTC().Truncate(time.Hour)
		if h.Before(first) || !h.Before(to) {
			continue
		}
		stamped, cut := false, false
		for _, raw := range p.Rows {
			stamped = stamped || raw[activityIPRead] == "1" && raw[activityWriteRead] == "1"
			cut = cut || raw[activityTrunc] == "1"
		}
		if !stamped {
			continue // 番号の無い書き込みを読んでいない旧い部品
		}
		read[h] = read[h] || cut
		minutes.add(p)
		for _, raw := range p.Rows {
			r, ok := readIPWriteRow(raw)
			if !ok || !r.hour.Equal(h) || plan.Counted != nil && !plan.Counted(r.ip, h) {
				continue
			}
			if rp := plan.Repeat; rp != nil && (rp.Counts == nil || rp.Counts(r.endpoint)) {
				k := writeSlot{h, r.subject, r.endpoint}
				v := cells[k]
				if v == nil && len(cells) < maxActivityUsers {
					v = &writeCount{paths: map[string]float64{}}
					cells[k] = v
				}
				if v != nil {
					v.n, v.s4, v.s5 = math.Min(v.n+r.n, maxRequestCount), math.Min(v.s4+r.s4, maxRequestCount), math.Min(v.s5+r.s5, maxRequestCount)
					v.paths[r.hash] = math.Max(v.paths[r.hash], r.paths)
				}
			}
			if lp := plan.Long; lp != nil && r.passed >= 1 && (lp.Excluded == nil || !lp.Excluded(r.endpoint)) {
				k := longSlot{h, r.subject}
				if _, seen := writes[k]; seen || len(writes) < maxActivityUsers {
					writes[k] = math.Min(writes[k]+r.passed, maxRequestCount)
					addLongOp(ops, writeSlot{h, r.subject, r.endpoint}, r.passed)
				}
			}
		}
	}
	if rp := plan.Repeat; rp != nil {
		if err := c.emitWriteCells(ctx, sink, writeIPNames, writeLines{rp.SubjectMin, rp.StoreMin, rp.CandidateMin}, first, to, read, minutes, cells); err != nil {
			return err
		}
	}
	if lp := plan.Long; lp != nil {
		return c.emitLongHours(ctx, sink, longIPNames, lp.ActiveWrites, first, to, read, writes, ops)
	}
	return nil
}

// annotateWriteIP は (b) の行を部品に置く前に、口の形を整え、行の上限で切れた印を書き添える。
func annotateWriteIP(_ context.Context, _ time.Time, rows []map[string]string, truncated bool) error {
	normalizeWriteRows(rows)
	if truncated {
		for _, r := range rows {
			r[activityTrunc] = "1"
		}
	}
	return nil
}

// collectWriteIP は (b) の読んでいない時を 1 時間ずつ読んで部品に残し、読んだ日 (とその前の日) の日の値を作り直す。
func (c *Collector) collectWriteIP(ctx context.Context, w collect.Window, sink collect.RecordSink) error {
	c.writeIPTruncated = false
	if c.Parts == nil {
		return &collect.Error{Code: collect.CodeCollectFailed, Source: c.src.ID, Err: errors.New("write_ip: no store for the hourly parts")}
	}
	q, err := WriteIPQuery(c.prof)
	if err != nil {
		return &collect.Error{Code: collect.CodeCollectFailed, Source: c.src.ID, Err: err}
	}
	first, to, err := c.readPartHours(ctx, w, withIngestLag(q), &c.writeIPTruncated, annotateWriteIP)
	if err != nil || first.IsZero() {
		return err
	}
	from := DayStart(first).AddDate(0, 0, -1)
	spans, err := c.Parts.PartSpans(ctx, c.src.ID, WriteIPPartsQuery, from, to.UTC())
	if err != nil {
		return err
	}
	if err := c.emitWriteIP(ctx, from, to, spans, sink); err != nil {
		return err
	}
	// 期限のある表の値を記録し終えた印 (0 件の日にも出す。チェックは「0 件」と「期限などで無い」を見分ける。ADR 0131 と同じ)
	days := map[time.Time]bool{}
	for _, p := range spans {
		days[DayStart(p.Start.UTC())] = true
	}
	for d := DayStart(from); d.Before(to); d = d.AddDate(0, 0, 1) {
		if !days[d] {
			continue
		}
		if err := sink.Emit(ctx, record.Metric{Date: d.Format(record.DateLayout), Source: c.src.ID, From: record.KindHTTPUserActivity, Metric: record.MetricUserIPRecorded, Value: 1}); err != nil {
			return err
		}
	}
	return nil
}
