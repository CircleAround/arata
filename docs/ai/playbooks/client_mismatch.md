# client_mismatch: TLS の指紋 (JA4) と User-Agent の名乗りが食い違う

## この指摘の意味

WAF が通した要求 (`ALLOW`) のうち、User-Agent (UA) でアプリやブラウザを名乗るのに、TLS の指紋 (JA4) か UA の形が名乗りと合わないものがあった (hourly と daily)。
アプリやブラウザのふりをした道具 (スクレイパー・登録や乗っ取りの自動化) の疑いとして扱う。何をしたか (乗っ取り・登録・収集) は別のチェックが言う (ADR 0100)。

- **A (high)**: `kind: app` の系統を名乗り、UA の形が `shape` に合わない (`shape_mismatch`) か、JA4 が `ja4` の一覧に無い (`ja4_not_listed`)。
  一覧に当たるかは JA4 ごとに見て、一覧に当たらない JA4 か形の崩れた要求だけを数える。続いている束でも high
- **B (medium か low)**: `kind: browser` の系統を名乗り、JA4 の a 部の ALPN が `00` (送らない) か `h1` (http/1.1 だけ)。今のブラウザは `h2` を送る。
  TLS を終端し直す会社のプロキシや古い端末も `h1` になりうる。
  前の `baseline_days` (既定 14) 日に、束の 1 時間が `min_count` 以上の時が 1 度でもあった束は**常連**で low (`regular: true`)、無ければ**新顔**で medium (`regular: false`)。
  前の日の記録が `min_baseline_days` (既定 7) 日に満たない間は、新顔か分からないので low (`regular` なし) にし、coverage.notes に残りの日数を出す
- A も B も finding は (系統, JA4 の a 部と b 部, 日) ごとに 1 つに束ねる (同じアプリの版や端末の違い・c 部だけ違う JA4 を多く使う道具を 1 つの話にする)
- 判定の下限: 束の 1 時間の件数がどの時も `checks.client_mismatch.min_count` (仮 20) 未満なら報告しない (数は日の値に残る)
- どの系統も名乗らない要求 (自分の名前の UA を出す監視・webhook・バッチ) は判定しない。日の値 `client_mix_unclaimed` に残るだけ
- allowlist の `client_fingerprints` の (JA4 の書き方, 系統) に当たる JA4 は外す (束から外してから下限を見る)。`checks.waf_review.trusted_cidrs` の送り元は数えない
- B は、`checks.client_mismatch.exclude_waf_labels` (WAF のラベルの完全な名前) か `exclude_waf_rules` (要求を終わらせた規則の名前。`terminatingRuleId`) に当たる要求を数えない。
  WAF の Bot Control が検証済みのボットとして通した要求 (検索エンジンのクローラーなど) を外すため。外した数は消さず、日の値 `client_mix_excluded`・finding の `waf_excluded_requests`・coverage.notes に出す。
  A (アプリの名乗り) はこれで外さない。既定はどちらも空
- 見るのは `checks.client_mismatch.sources` に書いた wafv2 のソースで、`families` を書いたときだけ。既定はどちらも空で、書かなければ読まない (WAF のログのクエリが 1 本増える)
- Key は `<系統>|<JA4 の a 部と b 部>|<日>`。複数のソースに出た組は足す
- data: `mark` (`A`・`B`)、`family`、`date`、`requests` (その日の件数)、`ips` (時の異なり IP の最大。概数)、`hours` (時ごとの件数。`"02"` のような UTC の時)、`peak_hour_requests`、
  `ja4_a` (JA4 の a 部の読み: `proto`・`tls`・`sni`・`ciphers`・`extensions`・`alpn`)。
  `ja4_ab`・`ja4_count` (束ねた JA4 の数)・`ja4s` (JA4 ごとの `requests`・`ips`。件数の多い順に 20 まで)。
  A は `reasons`・`shapes` (UA の形の `ok`・`ng` ごとの件数)。B は `regular` と、外した要求があれば `waf_excluded_requests` (同じ束で `exclude_waf_labels`・`exclude_waf_rules` に当たり、数えなかった要求の数)。
  `block_hint` (止める案の材料。下の「対処の選択肢」の 1):
  - `rule`: `ja4_prefix` (束の a 部と b 部。頭の一致) と `ua_claim_family`。B で外す設定があれば、`except_labels` (このラベルの要求には当てない) と
    `after_rules` (この規則の後ろに置く。先に通された要求には当たらない)
  - `rule_matches_14d`: 評価する日の前の 14 日に、規則に当たったはずの要求の数。`days_with_data` はそのうち client_mix を読んだ日の数
  - `rule_legit_requests_14d`: そのうち本物に見える数 (A は形が `ok` で一覧に当たる JA4 の数。B は分からないので `null`)
  - `ip_lookup`: `done` (引いた)・`skipped` (1 日の `max_ip_lookups` を超えて引いていない)・`not_looked_up` (まだ引いていない)。`lookup_hour` は引いた時
  - `ips`: 引いた時の送り元の上位 20 (`ip` は /32・/128、`requests`、`other_users_14d` (前の 14 日に、その IP から通った要求をした利用者の数の日ごとの和。
    user_multi_source のソースの `ip_user_days` から。記録が無ければ `null`))。allowlist の `source_ips` の IP は出さない
  - 引いた IP が同じ日の signup_burst・user_multi_source の送り元にあれば `related` と `related_ips`
- UA の原文は arata に入らない (WAF のログの中で設定の正規表現に当てた結果だけを数える)。IP は、判定に届いた束について、その束の件数の最も多い時の 1 時間を収集が引き直したものだけ

JA4 は FoxIO の仕様 (BSD 3-Clause。<https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md>)。arata は AWS WAF がログに書いた値 (`ja4Fingerprint`) と、仕様の a 部の読み方だけを使う。
JA4+ のほかの指紋 (JA4H・JA4S など) は使わない。

## まず確かめること

1. A なら、アプリの新しい版が出た日かを確かめる。新しい版で TLS のライブラリや UA の形が変わると、本物のアプリが A に当たる。
   `shapes` の `ok` が多く、`ips` が普段のアプリの利用者と同じくらい多いなら、その疑いが強い (下の「設定の修正」)。
   一覧を b 部で書いていれば、版や端末の違い (a 部・c 部の違い) では当たらない。当たるのは暗号の並び (b 部) が変わったとき
2. `hours` を見る。限られた時に集中し、`ips` が少ないなら道具の形。1 日中まんべんなく、`ips` が多いなら正規の利用の可能性を考える
3. 送り元は `block_hint.ips` を見る。`ip_lookup` が `done` でないときや、ほかの時の送り元を知りたいときは、WAF のログを時間を絞って引く。例
   `fields @timestamp, httpRequest.clientIp, httpRequest.uri, httpRequest.httpMethod | filter ja4Fingerprint = "<JA4>" | sort @timestamp asc | limit 200`
   (finding の `hours` の 1 時間だけ。Insights はスキャン量で課金される)。`ja4s` の上位の JA4 で引く
4. `related` があれば、同じ日のそのチェックの finding を `arata review --format json` で見る (同じ送り元で、何をしたかがそちらに出る)。login_bruteforce・rate_limited_ip も同じ送り元で探す
5. B は、会社のプロキシ・古い端末かを考える。`ja4_count` が多い (c 部だけ違う JA4 を多く使う)・`ips` が少ない・`alpn` が `00` なら道具の形。
   medium (新顔) は、前の日に無かった束が現れたということ。low (常連) は毎日いる束で、続くなら下の「承認」で外す。
   WAF の Bot Control を使っているなら、WAF のログで束の JA4 の要求の `labels` を見る (例
   `fields @timestamp, terminatingRuleId, labels.0.name, labels.1.name, labels.2.name | filter ja4Fingerprint = "<JA4>" | limit 50`)。
   検証済みのボット (`awswaf:managed:aws:bot-control:bot:verified`) なら、下の「設定の修正」の `exclude_waf_labels` で外す

## 判断の分かれ目

- **要対応**: A で、`ja4_not_listed` かつ `shapes` の `ok` が多い (形を真似た道具)。A・B で、同じ日に登録・ログインの指摘が同じ送り元から出ている
- **正規の利用の可能性**: アプリの新しい版の日の A、表示の確かめの監視・社内の自動化がブラウザの UA を名乗る B、会社のプロキシの `h1`
- **数の見直し**: `min_count` は日の値 `client_mix_hour` (印の候補の組の時ごとの件数。束の値は a 部と b 部が同じ JA4 の和) の分布を見て決める (`arata metrics`)

## 対処の選択肢

緊急度の順。WAF の変更は**人が判断して実行する**。LLM は提案まで。

1. **封じ込め**: WAF のルールで `block_hint.rule` の組 (「JA4 の頭が束の a 部と b 部に一致、**かつ** UA がこの系統を名乗る」) を止める (JA4 は WAF のルールの一致の対象にできる)。
   JA4 だけで止めない (同じ JA4 の正直な道具を巻き込む)。巻き添えは `rule_legit_requests_14d` で見る。0 より大きければ、規則は本物のアプリにも当たる (一覧と形を先に直す)。
   `null` (B) は分からないので、まず COUNT で入れて当たる数を確かめてから BLOCK にする。
   `except_labels` があれば、規則に「そのラベルが無い」(ラベルの一致の否定) を足す。`after_rules` があれば、その規則より後ろ (優先度の数の大きい側) に置く。
   どちらも、arata が数えなかった検証済みのボットを止めないため (`rule_matches_14d` もそれらを数えていない)。
   IP で止めるなら `block_hint.ips` の **/32 (IPv6 は /128) だけ**。`other_users_14d` が 0 の IP から (多い IP は共有の出口)。範囲では止めない
2. **承認**: 正規の道具なら allowlist の `client_fingerprints` に `ja4`・`families`・`note`・`approved_by`・`approved_at`・`expires` を書く (人が書く。approve は書かない)。
   `ja4` は JA4 の全体 (完全一致)、a 部と b 部 (`t13d1516h2_aaaaaaaaaaaa`)、b 部だけ (`'*_aaaaaaaaaaaa'`。YAML では引用符で囲む) で書ける。
   finding は束なので、束ごと外すなら `ja4_ab` をそのまま書く
3. **expected_denied**: 対象外
4. **片付け**: 片付けは下の「片付け」の節
5. **設定の修正**: 本物のアプリの JA4 と形は `checks.client_mismatch.families` に書く。
   一覧の選び方: **b 部だけ (`'*_<b 部>'`) で書くのを先に勧める**。同じアプリでも、版や端末で a 部 (暗号・拡張の数) と c 部は何種類にも分かれるが、
   b 部 (暗号の並びのハッシュ) は変わりにくい。日の値 `client_mix` (key `<系統>|<JA4>|<形>`) で、形が `ok` で件数と `client_mix_ips` の多い JA4 を集め、
   その b 部 (JA4 の 12〜23 文字目) が 1〜2 個にまとまるならそれを書く。同じ b 部を使う道具が多い (`client_mix_unclaimed` に同じ b 部が多い) なら、
   a 部と b 部 (`<a 部>_<b 部>`) に絞る。JA4 の全体は、それでも分けられないときだけ (版や端末が変わるたびに一覧を直すことになる)。
   `min_count` は判定だけ (overrides で変えられる)。`sources`・`families` は全体の checks: でだけ変えられる。
   **WAF が検証済みのボットとして通した要求を B から外す**: `exclude_waf_labels` にラベルの完全な名前を書く (前方一致ではない)。
   AWS WAF の Bot Control (managed rule group `AWSManagedRulesBotControlRuleSet`) は、身元を確かめられたボットに `awswaf:managed:aws:bot-control:bot:verified` を付け、
   既定では止めない (<https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-bot.html>、2026-12-07 に確かめた)。
   同じ文書の `bot:user_triggered:verified`・`bot:developer_platform:verified` は、利用者が直接動かせるボットで、Bot Control も検証できないボットと同じに扱う。外すなら理由を確かめてから足す。
   `bot:unverified` (名乗るが確かめられない) は外さない (名乗りだけなら道具も真似られる)。
   検証済みのボットを自分の規則で ALLOW している (Bot Control の後ろで、ラベルを見て通す) なら、その規則の名前を `exclude_waf_rules` に書いてもよい (例 `allow-good-bots`)。
   規則で外すと、その規則が通した要求はラベルを問わず外れるので、ラベルだけを見て通す規則に限る。
   ラベルは WAF のログの `labels` (最初の 100 個) にある名前で、Bot Control を入れていなければ付かない。
   どちらも集計条件 (全体の checks: でだけ変えられる)。書くと WAF のログのクエリに `@message` の正規表現が 1〜2 行増える

## 片付け

| 重大度 | 上がる余地 | 許す操作 |
|---|---|---|
| high・medium・low | なし | snooze・resolve |

上がる余地は、同じ Key のまま、より重い重大度で観測されうるか。ack を許すのは余地のある行だけ (ack 中に出直すのは重大度が上がったときだけ)。このチェックは event 型 (観測されなくても解消にならない)。 証拠 (ADR 0103): 重大度・Fingerprint の部分・日。片付けの後は、片付けた時点に無い証拠でだけ新規として出直す。開いている間の同じ重大度での増加は通知しない。

- **続く正規の道具は、allowlist の `client_fingerprints` に書く** (上の 2。束ごとなら `ja4_ab` を書く)。Key に日が入るので、snooze・resolve は次の日の同じ道具に効かない
- B の low (常連) も同じ。毎日 low が並ぶなら、正規と確かめて `client_fingerprints` に書く。確かめられないものは残す (新顔の medium と見分けて読む)
- resolve: 確かめて片付いた (止めた、正規の利用と確かめた)。次の日の同じ組は新規として報告される
- 表で許さない ack は arata が止める (`ACK_REFUSED`)。どうしても ack するなら、人が `--force --reason "<理由>"` を付ける (記録に force が残り、週次の報告に出る)。LLM は `--force` を提案しない

## やってはいけないこと

- UA の原文・利用者のメールアドレス・氏名を要約や通知に書かない (arata は UA の原文を持たない。WAF のログから引いたときも書き写さない)
- JA4 だけで止める案を出さない (UA の名乗りとの組で止める)。IP の範囲 (/24・/16) を止める案を出さない
- IP や JA4 を外部の検索・評判のサービスに送らない
- WAF の変更を LLM が実行しない

## 関連する事例

対応する公開の事例はまだ無い (`arata help ai threats`)。
