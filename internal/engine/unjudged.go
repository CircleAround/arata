package engine

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/checks"
	"github.com/CircleAround/arata/internal/collect/cwmetrics"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/report"
)

// VolumeDailyWindow は、量の日の値 (lines_total・lines_hours) を毎日残せるプロファイルの窓の上限 (ADR 0135 の 2 節)。
// 決定: 窓が 24h 以下のプロファイル (hourly・daily) が形式を読むソースだけが、source_volume_drop の評価する日 (前の日) を読み終えている。
// weekly (7d) だけが読むソースは、日の値が 7 日ごとにまとめて残り、daily の評価には間に合わない。
const VolumeDailyWindow = 24 * time.Hour

// UnjudgedSource は、チェックが見るはずなのに設定のせいで判定できないソース (ADR 0135)。
type UnjudgedSource struct {
	Source string
	Reason string
	// SameAs は、同じロググループ (同じリージョン) を先に見るソース (VolumeSameGroupSources だけが入れる)。
	SameAs string
}

// profileReads は、プロファイル pname が引く記録の種類 (設定で組んだチェックの CollectKinds と records。engine.neededKinds と同じ判定)。
// except は数えないチェック。
func profileReads(cfg *config.Config, reg *checks.Registry, pname string, except ...string) map[record.Kind]bool {
	out := map[record.Kind]bool{}
	r := configuredRegistry(cfg, pname)
	prof := cfg.Profiles[pname]
	for _, name := range prof.ExpandChecks(reg.Defaults()) {
		c, ok := r.Get(name)
		if !ok || slices.Contains(except, name) {
			continue
		}
		if d, ok := c.(checks.Disabler); ok && d.Disabled() != "" {
			continue
		}
		for _, k := range checks.CollectKinds(c) {
			out[k] = true
		}
	}
	for _, k := range prof.Records {
		out[record.Kind(k)] = true
	}
	return out
}

// volumeInProfile は、プロファイル pname で source_volume_drop が動くか (入っていて、sources が空でない)。
func volumeInProfile(cfg *config.Config, reg *checks.Registry, pname string) bool {
	prof, ok := cfg.Profiles[pname]
	if !ok || !slices.Contains(prof.ExpandChecks(reg.Defaults()), "source_volume_drop") {
		return false
	}
	c, ok := configuredRegistry(cfg, pname).Get("source_volume_drop")
	if !ok {
		return false
	}
	d, isD := c.(checks.Disabler)
	return !isD || d.Disabled() == ""
}

// volumeRuns は source_volume_drop が動く (どれかのプロファイルに入り、sources が空でない) か。
func volumeRuns(cfg *config.Config, reg *checks.Registry) bool {
	for pname := range cfg.Profiles {
		if volumeInProfile(cfg, reg, pname) {
			return true
		}
	}
	return false
}

// VolumeUnjudgedSources は、source_volume_drop の見るソースのうち、窓が 24h 以下のどのプロファイルも形式を読まないものを、
// 設定の順に返す (ADR 0135 の 2 節)。そのソースは日の行の数が残らず、量の急落を判定できない (止まっても知らせない)。
// source_volume_drop が動かないなら空。設定だけで決まり、AWS にもストアにも繋がない。config check・doctor・run が同じ判定を使う。
//
// 決定 (ADR 0154): 同じロググループ (同じリージョン) を IncomingLogEvents で見るソースが 2 つ以上あれば、設定の順で最初の 1 つだけを返す
// (同じ指標を 2 度読まず、同じ急落を 2 件にしない)。残りは VolumeSameGroupSources が返す。
func VolumeUnjudgedSources(cfg *config.Config, reg *checks.Registry) []UnjudgedSource {
	var out []UnjudgedSource
	for _, u := range volumeUnjudged(cfg, reg) {
		if u.SameAs == "" {
			out = append(out, u)
		}
	}
	return out
}

// VolumeSameGroupSources は、IncomingLogEvents で量を見るはずのソースのうち、同じロググループを先に見るソース (SameAs) があるので
// 見ないものを、設定の順に返す (ADR 0154)。量の急落は SameAs のソースの finding で知らせる。
func VolumeSameGroupSources(cfg *config.Config, reg *checks.Registry) []UnjudgedSource {
	var out []UnjudgedSource
	for _, u := range volumeUnjudged(cfg, reg) {
		if u.SameAs != "" {
			out = append(out, u)
		}
	}
	return out
}

func volumeUnjudged(cfg *config.Config, reg *checks.Registry) []UnjudgedSource {
	if !volumeRuns(cfg, reg) {
		return nil
	}
	daily := map[record.Kind]bool{}
	for pname, prof := range cfg.Profiles {
		if prof.Window > VolumeDailyWindow {
			continue
		}
		for k := range profileReads(cfg, reg, pname) {
			daily[k] = true
		}
	}
	var out []UnjudgedSource
	firstOf := map[string]string{} // リージョンとロググループ → 最初に見るソース
	for _, src := range cfg.Sources {
		if !cfg.Checks.SourceVolumeDrop.Covers(src.ID) || anyNeeded(formatKinds(src), daily) {
			continue
		}
		reason := fmt.Sprintf("no profile with a window of 24h or less reads source %s with its format, so its daily line count is not kept", src.ID)
		if len(formatKinds(src)) == 0 {
			reason = fmt.Sprintf("source %s has format text, so no check reads its lines with a format and its daily line count is not kept", src.ID)
		}
		if src.Yields == config.YieldsHTTPUserActivity {
			reason = fmt.Sprintf("source %s yields only http_user_activity (no format aggregates), so its daily line count is not kept", src.ID)
		}
		if cfg.Checks.LogHygiene.Covers(src.ID) {
			reason += " (log_hygiene reads it, but only for its own counts)"
		}
		u := UnjudgedSource{Source: src.ID, Reason: reason}
		if len(src.Regions) > 0 {
			group := src.Regions[0] + "|" + src.LogGroup
			if first, ok := firstOf[group]; ok {
				u.SameAs = first
			} else {
				firstOf[group] = src.ID
			}
		}
		out = append(out, u)
	}
	return out
}

// UnreadSources は、どのプロファイルのどのチェックも読まないソースの id を、設定の順に返す (ADR 0135 の 2 節の b)。
// そのソースは run で引かれず、指摘も量も見えない。設定の書き損じ (チェックの sources に書き忘れた) か、使わなくなったソース。
func UnreadSources(cfg *config.Config, reg *checks.Registry) []string {
	all := map[record.Kind]bool{}
	for pname := range cfg.Profiles {
		for k := range profileReads(cfg, reg, pname) {
			all[k] = true
		}
	}
	var out []string
	for _, src := range cfg.Sources {
		if !anyNeeded(kindsOf(cfg, src), all) {
			out = append(out, src.ID)
		}
	}
	return out
}

// sourcesUnjudged は、この run で走ったチェックの判定できないソース (report.json の coverage.sources_unjudged)。
func (e *Engine) sourcesUnjudged(ran []string) []report.SourceUnjudged {
	if !slices.Contains(ran, "source_volume_drop") {
		return nil
	}
	// この run が IncomingLogEvents を読んだなら、読めなかったソースだけ (ADR 0136)。読んでいない (evaluate だけ) なら設定で決まる一覧
	if e.incoming != nil {
		return *e.incoming
	}
	var out []report.SourceUnjudged
	for _, u := range VolumeUnjudgedSources(e.cfg, e.deps.Registry) {
		out = append(out, report.SourceUnjudged{Check: "source_volume_drop", Source: u.Source, Reason: u.Reason})
	}
	return out
}

// warnVolumeUnjudged は、判定できないソースを WARN の 1 行 (VOLUME_UNJUDGED) にまとめる (ADR 0135)。終了コードは変えない。
func (e *Engine) warnVolumeUnjudged(profileName string, rows []report.SourceUnjudged) {
	if len(rows) == 0 {
		return
	}
	var names []string
	for _, r := range rows {
		names = append(names, r.Source)
	}
	attrs := []any{"code", CodeVolumeUnjudged, "profile", profileName, "sources", names,
		"hint", "see coverage.sources_unjudged in report.json; allow " + cwmetrics.ActionGetMetricData + " to the read-only role, or remove the sources from source_volume_drop.sources"}
	// 決定 (ADR 0136): 権限が無くて指標を読めなかったなら、足りない権限を機械が読める形で添える (ACCESS_DENIED と同じ action)
	for _, r := range rows {
		if strings.Contains(r.Reason, cwmetrics.ActionGetMetricData) {
			attrs = append(attrs, "action", cwmetrics.ActionGetMetricData)
			break
		}
	}
	e.log.Warn("source_volume_drop cannot judge some sources: they have no daily line count and their IncomingLogEvents could not be read", attrs...)
}

// HourGapNote は、source_hour_gap (ADR 0162) の設定について config check が知らせる 1 行。Source は、ソース 1 つの話のときだけ。
type HourGapNote struct {
	Source  string
	Message string
}

// HourGapNotes は、source_hour_gap がどれかのプロファイルで動く設定で、利用者が知っておく事を返す (設定だけで決まり、AWS にもストアにも繋がない):
//   - sources: all が外したソース (部品ごとの数が残らないので判定できない。日の単位は source_volume_drop)
//   - 見るソースが 1 つだけ (比べるソースが無いので、続く減りは high にならない。止まった時だけ high)
func HourGapNotes(cfg *config.Config, reg *checks.Registry) []HourGapNote {
	if len(cfg.Checks.SourceHourGap.Sources) == 0 {
		return nil
	}
	runs := false
	for _, prof := range cfg.Profiles {
		runs = runs || slices.Contains(prof.ExpandChecks(reg.Defaults()), "source_hour_gap")
	}
	if !runs {
		return nil
	}
	var out []HourGapNote
	for _, id := range cfg.HourGapNoMaterial() {
		out = append(out, HourGapNote{Source: id, Message: fmt.Sprintf("source_hour_gap does not judge %s (sources: all leaves it out: it is read once a day, so no per-hour counts remain; source_volume_drop judges its daily volume)", id)})
	}
	if s := cfg.Checks.SourceHourGap.Sources; len(s) == 1 {
		out = append(out, HourGapNote{Source: s[0], Message: fmt.Sprintf("source_hour_gap watches one source (%s): with no other source to compare, a continuing drop stays medium (only a stop of 60 minutes is high)", s[0])})
	}
	return out
}

// UserIDHourNotice は、user_id_enumeration の毎時の判定 (hourly・query_ids) を書いたのに、24 時間より短い窓のプロファイルに入っていない設定を知らせる文 (無ければ空)。
// 決定 (ADR 0164・0169): 周期は daily のまま (default-hourly に入らない)。書いただけでは翌朝まで鳴らないので、config check が出す。誤りではない。
func UserIDHourNotice(cfg *config.Config, reg *checks.Registry) string {
	ue := cfg.Checks.UserIDEnumeration
	if !ue.Hourly.Enabled() && !ue.CountsQueryIDs() || userIDInHourlyProfile(cfg, reg) {
		return ""
	}
	item, more := "hourly", ""
	if !ue.Hourly.Enabled() {
		item = "query_ids"
		if len(ue.Sources) > 0 {
			more = " (sources も書いているので、hourly も合わせて書く。書かないと、毎時の回が日次の集計を日の頭から読み直す)"
		}
	}
	return "checks.user_id_enumeration." + item + " を書いているが、窓が 24 時間より短いプロファイルの checks に user_id_enumeration が無い (日次の回まで知らせない)。毎時のプロファイルの checks にも書く" + more
}

// userIDInHourlyProfile は、窓が 24 時間より短いプロファイルに user_id_enumeration が入っているか。
func userIDInHourlyProfile(cfg *config.Config, reg *checks.Registry) bool {
	for _, prof := range cfg.Profiles {
		if prof.Window < 24*time.Hour && slices.Contains(prof.ExpandChecks(reg.Defaults()), "user_id_enumeration") {
			return true
		}
	}
	return false
}

// PaymentProbeNotice は、payment_probe (ADR 0165) の回数の幅が広くなるソースを知らせる文 (設定だけで決まる。誤りではない。無ければ空)。
// クエリ A が要求の最後の時刻の列を返すのは、ログインの行 (request.auth) か罠の行 (request.trap) を読むソースだけ。
func PaymentProbeNotice(cfg *config.Config) string {
	var wide []string
	for _, s := range cfg.Sources {
		if cfg.Checks.PaymentProbe.Covers(s.ID) && (s.Request == nil || s.Request.Auth == nil && s.Request.Trap == nil) {
			wide = append(wide, s.ID)
		}
	}
	if len(wide) == 0 {
		return ""
	}
	return "checks.payment_probe の回数の幅が広くなるソース: " + strings.Join(wide, ", ") +
		" (request.auth も request.trap も読まないので、クエリに最後の時刻の列が無い。部品の端まで続いたとみなすので、high になりにくく medium が増える)"
}

// WAFChangeNotice は、defense_evasion.waf の weakened だけを書き changed を書いていない設定を知らせる文 (ADR 0180)。空なら知らせない。
// 比べられない変更 (要求の内容が落ちた・前の変更の記録が無い) は changed に入るので、書いていなければ注記にしか出ない。
func WAFChangeNotice(cfg *config.Config) string {
	if w := cfg.Checks.DefenseEvasion.WAF; w.Weakened == "" || w.Changed != "" {
		return ""
	}
	return "checks.defense_evasion.waf に weakened はありますが changed がありません: 前と比べられない変更 (大きな WebACL で要求の内容が記録から落ちた・前の変更の記録が無い) は、報告の注記にしか出ません。changed: low を足すと指摘に出ます"
}

// QueryIDNotices は、user_id_enumeration.query_ids (ADR 0169) が読む量を増やす設定を知らせる文 (設定だけで決まる。誤りではない)。
//   - signup_waf を読む検査がほかに動いていない: WAF のログ 1 日分の読みが、query_ids のために始まる
//   - 毎時のプロファイルに入れ、sources を書き、hourly を書いていない: 毎時の回が、日次の集計を日の頭から読み直す
func QueryIDNotices(cfg *config.Config, reg *checks.Registry) []string {
	ue := cfg.Checks.UserIDEnumeration
	if !ue.CountsQueryIDs() {
		return nil
	}
	runs, others := false, false
	for pname := range cfg.Profiles {
		runs = runs || slices.Contains(cfg.Profiles[pname].ExpandChecks(reg.Defaults()), "user_id_enumeration")
		others = others || profileReads(cfg, reg, pname, "user_id_enumeration")[record.KindWAFSignup]
	}
	var out []string
	if runs && !others {
		out = append(out, "checks.user_id_enumeration.query_ids のために、クエリ signup_waf の読み (WAF のログ 1 日分) が始まる (このクエリを読む検査が、ほかにどのプロファイルでも動いていない)")
	}
	if len(ue.Sources) > 0 && !ue.Hourly.Enabled() && userIDInHourlyProfile(cfg, reg) {
		out = append(out, "窓が 24 時間より短いプロファイルに user_id_enumeration があり、checks.user_id_enumeration に sources と query_ids があって hourly が無い。毎時の回が、アプリのログの日次の集計を日の頭から読み直す (hourly も書けば、時の部品を 1 回ずつ読む)")
	}
	return out
}
