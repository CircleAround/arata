package checks

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// SecretAccess は秘匿値 (Secrets Manager のシークレット・SSM の SecureString) の読み取りの異常を主体ごとに報告する (ADR 0027)。
//
// 決定:
//   - 対象は成功した (errorCode なし) GetSecretValue / BatchGetSecretValue と、復号した (withDecryption=true) GetParameter /
//     GetParameters / GetParametersByPath。失敗は access_denied が扱う。サービス主体と root (root_usage が扱う) は除く
//   - 秘匿値は名前 / ARN で数える (値は CloudTrail に入らない)。GetParametersByPath は 1 回で多数を読むがパス単位で 1 と数え、
//     Data に recursive を残す。BatchGetSecretValue のフィルタ指定は名前が分からないので「(filters)」を 1 と数える
//   - 初出: 窓の前 baseline_days の間にその主体が読んでいない秘匿値を読んだ → low。その主体が秘匿値を読むこと自体が初めてなら medium。
//     履歴は日の区切りに依らず窓の直前まで見る。「その名前を読んだことがある」には復号しない読み取りも数える。
//     「秘匿値を読んだことがある」は復号した読み取りか、with_decryption の無い (以前の版で集めた) ssm の読み取り。
//     CloudTrail を収集し終えた過去日 (collectedDays。活動の有無ではない) が min_baseline_days 未満の間 (導入直後) は初出を報告しない
//   - 一括読み出し: 窓の異なる秘匿値の数が max(min_distinct, 中央値 × factor) を超える → high (持ち出しの兆候)。
//     平常帯は窓の始まりの日の前日から baseline_days 日のうち CloudTrail を収集した日 (収集し終えた日と記録のある日。ADR 0090) の、
//     その主体自身の日ごとの異なり数 (収集した日で読んでいない日は 0) の中央値。導入直後でも判定する
//   - allowlist の secrets_access に書いた秘匿値は初出に数えない (一括読み出しの数には数える)
//   - 主体ごとに 1 件 (重い方の重大度)。allowlist で承認済みでも下げない (承認は「居ること」を認めるもので、何でも読んでよいではない)
//   - 決定 (ADR 0073): secrets_access の bulk: exempt の項目に一致する秘匿値は、一括読み出しの数から外す (窓と平常帯の両側)。
//     外すのは、その主体が平常帯の始まりから窓の終わりまでに AWS のサービスに引き受けられたロール (serviceAssumedRoles。principal_new_source と同じ) のときだけ。
//     そうでなければ外さず、data に bulk_exempt_ignored: not_service_role を残す (人の SSO のロールなどを書き方次第で黙らせない。記録が無ければ鳴る側)。
//     外した結果、何も報告しない主体は info の行 (Key は BulkExemptKeyPrefix + 主体) に残す (黙って消さない。Fingerprint は固定)
//   - 決定 (ADR 0076): 窓の側で外すのは、ECS (ecs-tasks.amazonaws.com) の AssumeRole で発行された認証情報 (issued_key_hash と読み取りの
//     session_key_hash が一致し、role_arn が主体) が、発行の bulkExemptSkew 前から bulk_exempt_within 後までに使われた読み取りだけ。
//     秘匿値ごとに、窓のその主体の読み取りが全部外せるときだけ外す。発行の記録は窓に限らず保存済みのものから引く。記録が無い・遅れた・窓の外は外さない (鳴る側)。
//     平常帯の側は突き合わせによらず外す (外せない読み取りが平常帯に入って閾値を上げないため)。
//     外せない読み取りが 1 つでもあれば、閾値を超えなくても medium (Key は BulkExemptUnmatchedKeyPrefix + 主体。理由ごとの件数を data に)。
//     一括読み出しの high のときは medium を重ねず、high の data に同じ項目を載せる
//   - 決定 (ADR 0076 の追記、2026-12-05): 窓の終わりから TrailIngestDelay の内の読み取りで、外せない理由が no_issuance のものは、
//     その run では決めない (発行の記録が読み取りより遅れて届く)。数えず、medium も出さず、data の bulk_exempt_pending に件数を出す。
//     次の run は [From - TrailIngestDelay, From) の、前の評価の前に保存した読み取りのうち、前の run から見えた発行 (前の評価の前に保存し、
//     時刻が From + bulkExemptSkew より前) と突き合わせると no_issuance になるもの (= 前の run が待たせたもの) だけを突き合わせ直す。外せれば外し、外せなければ今の規則で数える
//     (理由は今の突き合わせのもの。data の bulk_exempt_rechecked に件数)。前の run で決めた読み取り (外せた・no_key・outside_window) は数え直さない。
//     待たせるのは高々 1 回の run (発行の無いまま次の run になれば鳴る)
type SecretAccess struct {
	Config config.SecretAccess
}

func (SecretAccess) Name() string     { return "secret_access" }
func (SecretAccess) Cadence() Cadence { return Daily }
func (SecretAccess) Mode() Mode       { return ModeEvent }
func (SecretAccess) Needs() []record.Kind {
	return []record.Kind{record.KindTrailEvent}
}

const (
	srcSecretsManager = "secretsmanager.amazonaws.com"
	srcSSM            = "ssm.amazonaws.com"
	maxSecretsShown   = 20
)

// BulkExemptKeyPrefix は、bulk: exempt で外した読み取りだけだった主体の info の行の Key の先頭 (後ろに主体の ARN。ADR 0073)。
const BulkExemptKeyPrefix = "bulk-exempt:"

// bulkExemptIgnoredNotServiceRole は、bulk: exempt の項目に一致したが外さなかった理由 (サービスに引き受けられたロールではない)。
const bulkExemptIgnoredNotServiceRole = "not_service_role"

// BulkExemptUnmatchedKeyPrefix は、bulk: exempt の組を、ECS が発行した認証情報の直後でない読み取りで読んだ主体の medium の Key の先頭 (ADR 0076)。
const BulkExemptUnmatchedKeyPrefix = "bulk-exempt-unmatched:"

const (
	// bulkExemptIgnoredSessionUnmatched は、外せない読み取り (ECS が発行した認証情報の直後でない) があった理由 (ADR 0076)。
	bulkExemptIgnoredSessionUnmatched = "session_unmatched"
	// 外せない読み取りの理由: 読み取りにキーの印が無い / 対になる ECS の発行が無い / 発行から窓の外
	unmatchedNoKey         = "no_key"
	unmatchedNoIssuance    = "no_issuance"
	unmatchedOutsideWindow = "outside_window"
	// bulkExemptSkew は発行より前に見える読み取りを許す幅 (記録の時刻は秒の単位で、STS と読み取りの記録の時刻は別に付く)。
	bulkExemptSkew  = 5 * time.Second
	ecsTasksService = "ecs-tasks.amazonaws.com"
	// bulkExemptLookback は、読み取りと突き合わせる発行の古さの上限 (STS の一時的な認証情報は最長 12 時間で切れる)。
	// 決定 (ADR 0076 の追記): 発行を引く範囲を読み取りごとに固定する。窓の最初の読み取りから引くと、同じ読み取りの理由
	// (outside_window / no_issuance) がほかの読み取りの有無で変わり、次の run の突き合わせ直しで二重に数えうるため
	bulkExemptLookback = 12 * time.Hour
)

// issuance は ECS が AssumeRole で発行した認証情報 1 つ (ADR 0076)。
type issuance struct {
	role      string
	at        time.Time
	collected time.Time // 保存した時刻 (前の評価の時点で保存済みだったかの判定。ADR 0076 の追記)
}

// issuedBefore は、前の run が突き合わせた発行だけを返す: collected_at が collectedBefore より前で、発行の時刻が prevTo + bulkExemptSkew より前
// (前の run は窓の終わりの後の発行を引かない)。
func issuedBefore(iss map[string][]issuance, collectedBefore, prevTo time.Time) map[string][]issuance {
	out := map[string][]issuance{}
	for h, l := range iss {
		for _, is := range l {
			if is.collected.Before(collectedBefore) && is.at.Before(prevTo.Add(bulkExemptSkew)) {
				out[h] = append(out[h], is)
			}
		}
	}
	return out
}

// ecsIssuances は [from, to) に ECS が発行した認証情報を、キーのハッシュごとに返す。
func ecsIssuances(ctx context.Context, q store.Query, from, to time.Time) (map[string][]issuance, error) {
	evs, err := q.Events(ctx, from, to, store.EventFilter{NamePrefixes: []string{"AssumeRole"}, PrincipalKinds: []record.PrincipalKind{record.PrincipalService}})
	if err != nil {
		return nil, err
	}
	out := map[string][]issuance{}
	for _, e := range evs {
		h, r := dataStr(e.Data, "issued_key_hash"), dataStr(e.Data, "role_arn")
		if e.Name != "AssumeRole" || e.EventSource != "sts.amazonaws.com" || e.ErrorCode != "" || e.PrincipalARN != ecsTasksService || h == "" || r == "" {
			continue
		}
		out[h] = append(out[h], issuance{role: r, at: e.Time, collected: e.CollectedAt})
	}
	return out, nil
}

// sessionMatch は読み取り e が、主体 arn に ECS が発行した認証情報の、発行の直後の利用か。外せなければ理由と (発行があれば) 発行からの遅れ。
func sessionMatch(e record.TrailEvent, arn string, iss map[string][]issuance, within time.Duration) (ok bool, reason string, hash string, delay time.Duration) {
	hash = dataStr(e.Data, "session_key_hash")
	if hash == "" {
		return false, unmatchedNoKey, "", 0
	}
	found := false
	var best time.Duration
	for _, is := range iss[hash] {
		if is.role != arn {
			continue
		}
		d := e.Time.Sub(is.at)
		if d > bulkExemptLookback {
			continue
		}
		if d >= -bulkExemptSkew && d <= within {
			return true, "", hash, max(d, 0)
		}
		if !found || absDur(d) < absDur(best) {
			best, found = d, true
		}
	}
	if !found {
		return false, unmatchedNoIssuance, hash, 0
	}
	return false, unmatchedOutsideWindow, hash, best
}

// bulkExemptHits は、読み取り e が読んだ (復号した) 秘匿値のうち、e の主体の bulk: exempt の項目に一致するもの。
func bulkExemptHits(al *allowlist.List, e record.TrailEvent) []string {
	var hit []string
	for _, r := range secretsOf(e, true) {
		if _, ok := al.SecretBulkExempt(e.PrincipalARN, secretName(r.key)); ok {
			hit = append(hit, r.key)
		}
	}
	return hit
}

// recheckedRead は、前の run が発行待ちにして、この run でも外せなかった読み取り (ADR 0076 の追記)。
type recheckedRead struct {
	e      record.TrailEvent
	reason string
	delay  time.Duration
	hit    []string // 一致した bulk: exempt の秘匿値
}

func absDur(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

var secretReadAPIs = concatAPIs(
	apisOf(srcSecretsManager, "GetSecretValue", "BatchGetSecretValue"),
	apisOf(srcSSM, "GetParameter", "GetParameters", "GetParametersByPath"),
)

// SecretReadAPIs は secret_access が見る操作 (cloudtrail collector のテストで、すべて注目イベントとして残ることを固定する)。
func SecretReadAPIs() []API { return append([]API(nil), secretReadAPIs...) }

// IsSecretRead は e が秘匿値の読み取りの操作か (成否・復号の有無を問わない)。run の stats の保存量に使う。
func IsSecretRead(e record.TrailEvent) bool {
	_, ok := findAPI(secretReadAPIs, e)
	return ok
}

// secretRef は読み取った秘匿値 1 つ。
type secretRef struct {
	key  string // "secretsmanager:<id>" / "ssm:<name>" / "ssm-path:<path>"
	path string // パス単位の読み取りなら表示 ("/example/ (recursive)")
}

// secretsOf は e が読んだ秘匿値。decrypted が false なら ssm の復号しない読み取りも含める (履歴用)。
func secretsOf(e record.TrailEvent, decrypted bool) []secretRef {
	d := e.Data
	var out []secretRef
	switch e.EventSource {
	case srcSecretsManager:
		switch e.Name {
		case "GetSecretValue":
			if id := dataStr(d, "secret_id"); id != "" {
				out = append(out, secretRef{key: "secretsmanager:" + id})
			}
		case "BatchGetSecretValue":
			for _, id := range dataStrings(d, "secret_ids") {
				out = append(out, secretRef{key: "secretsmanager:" + id})
			}
			if v, _ := dataBool(d, "secret_filters"); v {
				out = append(out, secretRef{key: "secretsmanager:(filters)"})
			}
		}
	case srcSSM:
		if v, _ := dataBool(d, "with_decryption"); decrypted && !v {
			return nil
		}
		switch e.Name {
		case "GetParameter":
			if n := dataStr(d, "name"); n != "" {
				out = append(out, secretRef{key: "ssm:" + n})
			}
		case "GetParameters":
			for _, n := range dataStrings(d, "names") {
				out = append(out, secretRef{key: "ssm:" + n})
			}
		case "GetParametersByPath":
			if p := dataStr(d, "path"); p != "" {
				shown := p
				if v, _ := dataBool(d, "recursive"); v {
					shown += " (recursive)"
				}
				out = append(out, secretRef{key: "ssm-path:" + p, path: shown})
			}
		}
	}
	return out
}

// decryptedOrLegacy は秘匿値を読んだとみなせる読み取りか: Secrets Manager は常に、ssm は復号したもの。
// with_decryption が無い ssm の読み取りは以前の版で集めたもので復号の有無が分からないので、読んだとみなす (初めての読み手として重くしない)。
func decryptedOrLegacy(e record.TrailEvent) bool {
	if e.EventSource != srcSSM {
		return true
	}
	v, ok := dataBool(e.Data, "with_decryption")
	return !ok || v
}

// secretName は secretRef.key から種類の接頭辞を落とした名前 / ARN / パス (allowlist の secrets_access と比べる)。
func secretName(key string) string {
	_, name, _ := strings.Cut(key, ":")
	return name
}

func secretTarget(e record.TrailEvent) bool {
	return e.ErrorCode == "" && e.PrincipalARN != "" && e.PrincipalKind != record.PrincipalService && e.PrincipalKind != record.PrincipalRoot
}

func (c SecretAccess) Evaluate(ctx context.Context, q store.Query, w collect.Window, al *allowlist.List) ([]Observation, error) {
	f := store.EventFilter{EventSources: apiSources(secretReadAPIs), Names: apiNames(secretReadAPIs)}
	evs, err := windowEvents(ctx, q, w, f)
	if err != nil {
		return nil, err
	}
	type cur struct {
		agg     *eventAgg
		kind    record.PrincipalKind
		secrets map[string]bool
		paths   map[string]bool
		reads   []record.TrailEvent // 窓の読み取り (bulk: exempt の突き合わせ。ADR 0076)
		// rechecked は、前の run が発行待ちにして、この run でも外せなかった読み取り (ADR 0076 の追記)
		rechecked []recheckedRead
	}
	var firstRead time.Time
	byP := map[string]*cur{}
	for _, e := range evs {
		if !secretTarget(e) {
			continue
		}
		refs := secretsOf(e, true)
		if len(refs) == 0 {
			continue
		}
		p, ok := byP[e.PrincipalARN]
		if !ok {
			p = &cur{agg: newEventAgg(), kind: e.PrincipalKind, secrets: map[string]bool{}, paths: map[string]bool{}}
			byP[e.PrincipalARN] = p
		}
		p.agg.add(e.Time, e.Name, e.IP)
		p.reads = append(p.reads, e)
		if firstRead.IsZero() || e.Time.Before(firstRead) {
			firstRead = e.Time
		}
		for _, r := range refs {
			p.secrets[r.key] = true
			if r.path != "" {
				p.paths[r.path] = true
			}
		}
	}
	b := c.Config
	day0 := dayOf(w.From)
	// 履歴: 一括読み出しの平常帯は [day0 - baseline_days, day0) の日ごと、初出は [From - baseline_days, From)
	histFrom := day0.AddDate(0, 0, -b.BaselineDays)
	if t := w.From.AddDate(0, 0, -b.BaselineDays); t.Before(histFrom) {
		histFrom = t
	}
	var serviceRoles map[string]bool
	var issued map[string][]issuance
	within := b.BulkExemptWithinDuration()
	// pendingFrom: 窓の終わりから TrailIngestDelay の内は、発行の記録がまだ届いていないことがある (ADR 0076 の追記)
	var pendingFrom time.Time
	if al.HasBulkExempt() {
		var prev []record.TrailEvent // 前の run の終わりの TrailIngestDelay の内の、前の評価の前に保存した読み取り
		if w.TrailIngestDelay > 0 && !w.LateSince().IsZero() {
			pendingFrom = w.To.Add(-w.TrailIngestDelay)
			pe, err := q.Events(ctx, w.From.Add(-w.TrailIngestDelay), w.From, f)
			if err != nil {
				return nil, err
			}
			for _, e := range pe {
				if secretTarget(e) && e.CollectedAt.Before(w.LateSince()) && len(bulkExemptHits(al, e)) > 0 {
					prev = append(prev, e)
					if firstRead.IsZero() || e.Time.Before(firstRead) {
						firstRead = e.Time
					}
				}
			}
		}
		if len(byP) > 0 || len(prev) > 0 {
			if serviceRoles, err = serviceAssumedRoles(ctx, q, histFrom, w.To); err != nil {
				return nil, err
			}
			// 発行の記録は窓に限らず引く (窓の始まりの前の発行と、窓の中の読み取りを組ませる)
			if issued, err = ecsIssuances(ctx, q, firstRead.Add(-bulkExemptLookback), w.To.Add(bulkExemptSkew)); err != nil {
				return nil, err
			}
		}
		if len(prev) > 0 {
			// 前の run が待たせた読み取り (前の評価の時点の発行で no_issuance) を突き合わせ直す。外せなければ今の規則で数える
			before := issuedBefore(issued, w.LateSince(), w.From)
			for _, e := range prev {
				arn := e.PrincipalARN
				if !serviceRoles[arn] {
					continue
				}
				hit := bulkExemptHits(al, e)
				if ok, reason, _, _ := sessionMatch(e, arn, before, within); ok || reason != unmatchedNoIssuance {
					continue // 前の run で決めた (外せた・no_key・outside_window)
				}
				ok, reason, _, d := sessionMatch(e, arn, issued, within)
				if ok {
					continue
				}
				p, has := byP[arn]
				if !has {
					p = &cur{agg: newEventAgg(), kind: e.PrincipalKind, secrets: map[string]bool{}, paths: map[string]bool{}}
					byP[arn] = p
				}
				p.agg.add(e.Time, e.Name, e.IP)
				for _, k := range hit {
					p.secrets[k] = true
				}
				p.rechecked = append(p.rechecked, recheckedRead{e: e, reason: reason, delay: d, hit: hit})
			}
		}
	}
	if len(byP) == 0 {
		return nil, nil
	}

	bds := baseDates(day0.Format(record.DateLayout), b.BaselineDays)
	withData, err := collectedDays(ctx, q, bds)
	if err != nil {
		return nil, err
	}
	past, err := q.Events(ctx, histFrom, w.From, f)
	if err != nil {
		return nil, err
	}
	firstFrom := w.From.AddDate(0, 0, -b.BaselineDays)
	readSecret := map[string]bool{}                  // 主体 → 秘匿値を読んだことがある (初めての読み手の判定)
	known := map[string]map[string]bool{}            // 主体 → 読んだ秘匿値 (初出の判定)
	daily := map[string]map[string]map[string]bool{} // 主体 → 日 → 秘匿値 (平常帯)
	for _, e := range past {
		if !secretTarget(e) || byP[e.PrincipalARN] == nil || lateInWindow(e, w) {
			continue
		}
		if !e.Time.Before(firstFrom) {
			for _, r := range secretsOf(e, false) {
				if known[e.PrincipalARN] == nil {
					known[e.PrincipalARN] = map[string]bool{}
				}
				known[e.PrincipalARN][r.key] = true
			}
			if decryptedOrLegacy(e) && len(secretsOf(e, false)) > 0 {
				readSecret[e.PrincipalARN] = true
			}
		}
		if e.Time.Before(day0) && !e.Time.Before(histFrom) {
			date := e.Time.UTC().Format(record.DateLayout)
			var refs []secretRef
			if decryptedOrLegacy(e) {
				refs = secretsOf(e, false)
			}
			for _, r := range refs {
				if daily[e.PrincipalARN] == nil {
					daily[e.PrincipalARN] = map[string]map[string]bool{}
				}
				if daily[e.PrincipalARN][date] == nil {
					daily[e.PrincipalARN][date] = map[string]bool{}
				}
				daily[e.PrincipalARN][date][r.key] = true
			}
		}
	}
	firstReads := withData >= b.MinBaselineDays
	// ADR 0090: 一括読み出しの平常帯は、収集した日 (収集し終えた日と記録のある日) だけで取る
	baseDays, err := trailBaselineDays(ctx, q, bds, past)
	if err != nil {
		return nil, err
	}
	// principal_pattern (ADR 0079 の 4 節): 主体ごとに一致した pattern と、同じ pattern に一致した窓の主体の数
	principalPats := map[string][]string{}
	for arn := range byP {
		if pats := al.SecretPrincipalPatterns(arn); len(pats) > 0 {
			principalPats[arn] = pats
		}
	}
	// patternData は finding と info の行の data に、一致した principal_pattern を足す。principal (完全一致) だけなら何も書かない。
	// 決定: Fingerprint には入れない (作り直しのたびに changed にしない)。重大度も変えない (作り直しの日に鳴らさない)
	patternData := func(d map[string]any, arn string) {
		pats := principalPats[arn]
		if len(pats) == 0 {
			return
		}
		d["secrets_access_principal_patterns"] = pats
		n := 0
		for other, ops := range principalPats {
			if other == arn || sharesAny(pats, ops) {
				n++
			}
		}
		if n >= 2 {
			d["principal_pattern_principals"] = n
		}
	}

	obs := map[string]Observation{}
	for arn, p := range byP {
		// bulk: exempt (ADR 0073): 窓で一致した秘匿値と glob。外すのはサービスに引き受けられたロールのときだけ
		exemptPats := map[string]bool{}
		patMatched := 0
		for s := range p.secrets {
			if pat, ok := al.SecretBulkExempt(arn, secretName(s)); ok {
				exemptPats[pat] = true
				patMatched++
			}
		}
		applyExempt := serviceRoles[arn]
		// ADR 0076: 一致した秘匿値の読み取りを、ECS が発行した認証情報と突き合わせる。1 回でも外せなければその秘匿値は数える
		unmatched := map[string]bool{} // 外せない読み取りのあった秘匿値
		reasons := map[string]int{}    // 外せない読み取りの数の理由ごとの内訳
		sessions := map[string]bool{}  // 突き合わせた発行 (キーのハッシュ)
		var maxDelay, maxLate time.Duration
		pending := 0 // 発行待ちの読み取りの数 (ADR 0076 の追記)
		unAgg := newEventAgg()
		if applyExempt && patMatched > 0 {
			for _, e := range p.reads {
				hit := bulkExemptHits(al, e)
				if len(hit) == 0 {
					continue
				}
				ok, reason, hash, d := sessionMatch(e, arn, issued, within)
				if ok {
					sessions[hash] = true
					maxDelay = max(maxDelay, d)
					continue
				}
				if reason == unmatchedNoIssuance && !pendingFrom.IsZero() && !e.Time.Before(pendingFrom) {
					pending++ // 発行の記録がまだ届いていないかもしれない。次の run で突き合わせ直す
					continue
				}
				reasons[reason]++
				if reason == unmatchedOutsideWindow {
					maxLate = max(maxLate, d)
				}
				unAgg.add(e.Time, e.Name, e.IP)
				for _, k := range hit {
					unmatched[k] = true
				}
			}
			for _, r := range p.rechecked {
				reasons[r.reason]++
				if r.reason == unmatchedOutsideWindow {
					maxLate = max(maxLate, r.delay)
				}
				unAgg.add(r.e.Time, r.e.Name, r.e.IP)
				for _, k := range r.hit {
					unmatched[k] = true
				}
			}
		}
		pendingData := func(d map[string]any) {
			if pending > 0 {
				d["bulk_exempt_pending"] = pending
			}
			if len(p.rechecked) > 0 {
				d["bulk_exempt_rechecked"] = len(p.rechecked)
			}
		}
		exempted := patMatched - len(unmatched)
		vals := collectedVals(bds, baseDays, func(bd string) float64 {
			n := 0
			for s := range daily[arn][bd] {
				if applyExempt {
					if _, ok := al.SecretBulkExempt(arn, secretName(s)); ok {
						continue
					}
				}
				n++
			}
			return float64(n)
		})
		med := median(vals)
		thr := med * b.Factor
		if thr < float64(b.MinDistinct) {
			thr = float64(b.MinDistinct)
		}
		distinct := len(p.secrets)
		counted := distinct
		if applyExempt {
			counted -= exempted
		}
		bulk := float64(counted) > thr
		unmatchedData := func(d map[string]any) {
			d["bulk_exempt_unmatched"] = reasons
			d["unmatched_secrets"] = len(unmatched)
			if reasons[unmatchedOutsideWindow] > 0 && maxLate > 0 {
				d["bulk_exempt_max_delay_seconds"] = int(maxLate / time.Second)
			}
		}
		if len(unmatched) > 0 && !bulk {
			// 決定 (ADR 0076 の 5 節): 外せない読み取りは「起動の外での利用」の強い手がかり。閾値を超えなくても medium で報告する
			k := BulkExemptUnmatchedKeyPrefix + arn
			unAgg.extra["principal"] = arn
			unAgg.extra["principal_kind"] = string(p.kind)
			unAgg.extra["bulk_exempt_patterns"] = sortedKeys(exemptPats)
			unAgg.extra["bulk_exempted"] = exempted
			unAgg.extra["bulk_counted"] = counted
			unmatchedData(unAgg.extra)
			pendingData(unAgg.extra)
			patternData(unAgg.extra, arn)
			markAccountOnly(unAgg.extra, "principal_identity", arn, p.kind)
			rs := make([]string, 0, len(reasons))
			for r := range reasons {
				rs = append(rs, r)
			}
			sort.Strings(rs)
			obs[k] = Observation{Check: c.Name(), Key: k, Severity: Medium,
				Summary: fmt.Sprintf("秘匿値の読み取り: %s が、一括読み出しから外すと書いた秘匿値 %d 個を、ECS が発行した認証情報の直後でない読み取りで読んだ (%s。起動の外での利用の疑い)",
					record.PrincipalLabel(arn, p.kind), len(unmatched), strings.Join(rs, ", ")),
				Data: unAgg.data(), Fingerprint: fingerprint(Medium, nil, "bulk-exempt-unmatched", strings.Join(rs, ","))}
		}
		var newSecrets []string
		matched := 0
		for s := range p.secrets {
			if al.SecretExpected(arn, secretName(s)) {
				matched++
			} else if firstReads && !known[arn][s] {
				newSecrets = append(newSecrets, s)
			}
		}
		sort.Strings(newSecrets)
		// secrets_access に書いた秘匿値を読む主体は、読むことが想定されているので「初めての読み手」として重くしない
		firstReader := !readSecret[arn] && matched == 0
		var sev Severity
		switch {
		case bulk:
			sev = High
		case len(newSecrets) > 0 && firstReader:
			sev = Medium
		case len(newSecrets) > 0:
			sev = Low
		default:
			if applyExempt && exempted > 0 && len(unmatched) == 0 {
				k := BulkExemptKeyPrefix + arn
				a := p.agg
				a.extra["bulk_exempt"] = true
				a.extra["principal"] = arn
				a.extra["principal_kind"] = string(p.kind)
				a.extra["bulk_exempted"] = exempted
				a.extra["bulk_counted"] = counted
				a.extra["bulk_exempt_patterns"] = sortedKeys(exemptPats)
				a.extra["bulk_exempt_sessions"] = len(sessions)
				a.extra["bulk_exempt_max_delay_seconds"] = int(maxDelay / time.Second)
				pendingData(a.extra)
				patternData(a.extra, arn)
				markAccountOnly(a.extra, "principal_identity", arn, p.kind)
				note := ""
				if pending > 0 {
					note = fmt.Sprintf("。窓の終わりの %d 件の読み取りは ECS の発行の記録が届いていないので、次の run で突き合わせる", pending)
				}
				// 決定: Fingerprint は固定 (読んだ顔ぶれや回数は起動のたびに変わるので、入れると毎回 changed になる)
				obs[k] = Observation{Check: c.Name(), Key: k, Severity: Info,
					Summary: fmt.Sprintf("秘匿値の読み取り: %s が、一括読み出しから外すと書いた秘匿値 %d 個を読んだ (allowlist の bulk: exempt。一括読み出しに数えていない%s)",
						record.PrincipalLabel(arn, p.kind), exempted, note),
					Data: a.data(), Fingerprint: fingerprint(Info, nil, "bulk-exempt")}
			}
			continue
		}

		_, status := al.Principal(arn, w.To)
		a := p.agg
		a.extra["principal"] = arn
		a.extra["principal_kind"] = string(p.kind)
		a.extra["allowlist_status"] = string(status)
		a.extra["distinct_secrets"] = distinct
		a.extra["secrets"] = capList(sortedKeys(p.secrets), maxSecretsShown)
		if len(p.paths) > 0 {
			a.extra["paths"] = sortedKeys(p.paths)
		}
		a.extra["bulk"] = bulk
		if matched > 0 {
			a.extra["secrets_access_matched"] = matched
		}
		if patMatched > 0 {
			a.extra["bulk_counted"] = counted
			if applyExempt {
				a.extra["bulk_exempted"] = exempted
				a.extra["bulk_exempt_patterns"] = sortedKeys(exemptPats)
				if len(unmatched) > 0 {
					a.extra["bulk_exempt_ignored"] = bulkExemptIgnoredSessionUnmatched
					unmatchedData(a.extra)
				}
				pendingData(a.extra)
			} else {
				a.extra["bulk_exempt_ignored"] = bulkExemptIgnoredNotServiceRole
			}
		}
		a.extra["threshold"] = thr
		a.extra["baseline_median_distinct"] = med
		a.extra["baseline_days_with_data"] = withData
		if firstReads {
			a.extra["new_secrets"] = capList(newSecrets, maxSecretsShown)
			a.extra["new_secret_count"] = len(newSecrets)
			a.extra["first_reader"] = firstReader
		}
		patternData(a.extra, arn)
		markAccountOnly(a.extra, "principal_identity", arn, p.kind)
		label := record.PrincipalLabel(arn, p.kind)
		var parts []string
		if bulk {
			if applyExempt && exempted > 0 {
				parts = append(parts, fmt.Sprintf("1 日に %d 個の秘匿値を一括で読み出し (bulk: exempt で外した %d 個を除く。閾値 %.0f 個。持ち出しの兆候)", counted, exempted, thr))
			} else {
				parts = append(parts, fmt.Sprintf("1 日に %d 個の秘匿値を一括で読み出し (閾値 %.0f 個。持ち出しの兆候)", distinct, thr))
			}
		}
		if len(newSecrets) > 0 {
			if firstReader {
				parts = append(parts, fmt.Sprintf("秘匿値の読み取りが初めて (%d 個)", len(newSecrets)))
			} else {
				parts = append(parts, fmt.Sprintf("初めて読む秘匿値 %d 個 (%s)", len(newSecrets), strings.Join(capList(newSecrets, 3), ", ")))
			}
		}
		summary := fmt.Sprintf("秘匿値の読み取り: %s が%s", label, strings.Join(parts, "。"))
		obs[arn] = Observation{Check: c.Name(), Key: arn, Severity: sev, Summary: summary, Data: a.data(),
			Fingerprint: fingerprint(sev, nil, bulk, strings.Join(newSecrets, ","))}
	}
	return sortedObs(obs), nil
}

// sharesAny は a と b に共通の値があるか。
func sharesAny(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return true
			}
		}
	}
	return false
}

// lateInWindow は e が再走査で遅れて届いたイベント (windowEvents が窓に含めるもの) か。履歴から除く (窓と二重に数えて初出を隠さない)。
func lateInWindow(e record.TrailEvent, w collect.Window) bool {
	return !w.ScanFrom.IsZero() && !w.LateSince().IsZero() && !e.Time.Before(w.ScanFrom) && e.Time.Before(w.From) && !e.CollectedAt.Before(w.LateSince())
}

// TrailCollectedStat は run の stats のキー。その run (init はその時点の done_until まで) で、主体の活動の日次集計を出す cloudtrail-lookup の
// ソースの収集が成功したことを示す (engine が付ける。ADR 0027)。
const TrailCollectedStat = "trail_collected"

// collectedDays は dates (UTC の日) のうち、arata が CloudTrail を収集し終えた日の数。導入直後の判定に使う (ADR 0027)。
//
// 決定: 「データ (日次集計) のある日」ではなく「収集し終えた日」で数える。操作の少ないアカウントでは活動の無い日が多く、
// データのある日で数えると、漏れたキーが使われると目立つはずのアカウントほどいつまでも判定しないため。収集済みで日次集計の無い日は「活動なし」。
// 収集し終えた範囲は、stats に TrailCollectedStat のある run の窓の和 (init は stats の done_until まで)。日の全体が覆われた日だけを数える。
// 印の無い run (CloudTrail を引かないプロファイル・CloudTrail の収集に失敗した run・日次集計を出す前の版の run) は数えない
// (版を上げた既存のストアで、日次集計の無い過去を「活動なし」とみなして全部の送信元を新しいとしないため)。
func collectedDays(ctx context.Context, q store.Query, dates []string) (int, error) {
	set, err := trailCollectedSet(ctx, q, dates)
	return len(set), err
}

// trailCollectedSet は dates のうち、arata が CloudTrail を収集し終えた日の集合 (数え方は collectedDays)。
// 平常帯の中央値に入れる日 (ADR 0090) は、これに記録のある日を足したもの (trailBaselineDays)。
func trailCollectedSet(ctx context.Context, q store.Query, dates []string) (map[string]bool, error) {
	set := map[string]bool{}
	if len(dates) == 0 {
		return set, nil
	}
	lo := dates[0]
	for _, d := range dates {
		lo = min(lo, d)
	}
	from, _ := time.Parse(record.DateLayout, lo)
	// 窓が from 以降を覆う run は from より後に始まっている (init も窓の終わりの時点で始まる)
	runs, err := q.Runs(ctx, from, from.AddDate(100, 0, 0))
	if err != nil {
		return nil, err
	}
	type span struct{ from, to time.Time }
	var spans []span
	for _, r := range runs {
		if v, _ := r.Stats[TrailCollectedStat].(bool); !v || r.Status == "failed" {
			continue
		}
		end := r.WindowTo
		if s, ok := r.Stats["done_until"].(string); ok {
			if t, err := time.Parse(time.RFC3339Nano, s); err == nil && t.Before(end) {
				end = t
			}
		}
		if end.After(r.WindowFrom) {
			spans = append(spans, span{r.WindowFrom, end})
		}
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].from.Before(spans[j].from) })
	var merged []span
	for _, sp := range spans {
		if n := len(merged); n > 0 && !sp.from.After(merged[n-1].to) {
			if sp.to.After(merged[n-1].to) {
				merged[n-1].to = sp.to
			}
			continue
		}
		merged = append(merged, sp)
	}
	for _, d := range dates {
		start, _ := time.Parse(record.DateLayout, d)
		end := start.AddDate(0, 0, 1)
		for _, sp := range merged {
			if !sp.from.After(start) && !sp.to.Before(end) {
				set[d] = true
				break
			}
		}
	}
	return set, nil
}

// trailBaselineDays は、平常帯の中央値に入れる日 (ADR 0090): dates のうち CloudTrail を収集し終えた日と、記録 (events の日) のある日。
// 決定: 記録のある日は収集した日として足す (日の一部だけを収集した日も、記録があれば入れる。以前はすべての日を入れていた)。
func trailBaselineDays(ctx context.Context, q store.Query, dates []string, events []record.TrailEvent) (map[string]bool, error) {
	set, err := trailCollectedSet(ctx, q, dates)
	if err != nil {
		return nil, err
	}
	in := map[string]bool{}
	for _, d := range dates {
		in[d] = true
	}
	for _, e := range events {
		if d := e.Time.UTC().Format(record.DateLayout); in[d] {
			set[d] = true
		}
	}
	return set, nil
}

func apiNames(apis []API) []string {
	set := map[string]bool{}
	for _, a := range apis {
		set[a.Name] = true
	}
	return sortedKeys(set)
}

func capList(l []string, n int) []string {
	if len(l) > n {
		return append([]string(nil), l[:n]...)
	}
	return l
}
