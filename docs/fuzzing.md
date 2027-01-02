# ファズテスト

信用できない入力 (ログ由来の値・LLM の出力・利用者のファイル・外部の API の応答) を解釈する箇所を、Go 標準のファズテスト (`testing.F`) で確かめる。
目的は、パニック・無限ループと、規則で固定した守り (ADR 0037) の破れが無いことを機械で確かめること。判断は ADR 0041。

## 動かし方

```sh
go test ./...                              # seed (f.Add) と testdata/fuzz の入力だけを走らせる。ふだんの回帰テスト
tools/fuzz.sh                              # 全部の対象を 30 秒ずつ探索する (make fuzz も同じ)
tools/fuzz.sh 2m internal/notify           # 時間とパッケージを指定する
go test ./internal/notify -run '^$' -fuzz '^FuzzParseSummary$' -fuzztime 5m   # 1 つだけ長く回す
```

CI は `.github/workflows/fuzz.yml` が週 1 回と手動 (`workflow_dispatch`。時間を指定できる) で `tools/fuzz.sh` を回す。PR では回さない (必須チェックではない)。
テストは実 AWS・実 LLM・実 Slack に接続しない (偽の API と固定値だけ)。

## 失敗したとき

1. `go test -fuzz` は失敗した入力を、そのパッケージの `testdata/fuzz/<対象>/<ハッシュ>` に書く (CI では成果物 `fuzz-failures` に残る)。
   その入力に顧客の情報が無いことを確かめる (seed は架空の値だけなので、ふつうは入らない)
2. `go test ./<パッケージ> -run '<対象>/<ハッシュ>'` で再現する。本体の問題か、テストの性質が厳しすぎるのかを見分ける
3. 本体の問題なら、入力を `testdata/fuzz/` に残すか、意味の分かる seed (`f.Add`) に書き直してコミットし、本体を直す (TDD)。
   判断を変えたら `docs/design.md` / `docs/aratam.md` の「決定:」か ADR に残す
4. 性質の方が誤りなら、テストを直して入力は捨てる

## 対象と性質

| パッケージ | 対象 | 入力 | 確かめる性質 |
|---|---|---|---|
| `internal/notify` | `FuzzParseSummary` | LLM の出力 (text の要約) | 検査を通った文だけが残る。重大度の床・approve の提案の制限。欠落の補完。本文は 3,800 字以内で、緊急の finding の行と LLM の注記が残る。URL・メンション・`<` `>`・目に見えない文字が無い |
| | `FuzzParseBlockNotes` | LLM の出力 (blocks の要約と「→」) | 「まず対応」の id だけ・1 行・上限以内。Block Kit の上限。「まず対応」の finding が全部載る |
| | `FuzzNotifyTextByCheck` | report.json のチェック名・重大度 (通知用の text の内訳) | 1 行で、`<` `>`・コード・太字の記号が残らない。チェック名は英数字と `_ . / -` だけ。並ぶのは上限の種類まで。上限以内なら件数の合計は新規 (info を除く) の数 |
| | `FuzzLLMInput` | report.json (LLM に渡す前) | 読める JSON は読める JSON のまま。silenced と、finding の配列の各要素の triage・evidence (ADR 0103) が残らない。finding の数と id は変わらない |
| | `FuzzParseWriteups` | LLM の出力 (WAF の提案の書き起こし) | BLOCK に強める記述・Block の action・コードフェンスが残らない (目に見えない文字を挟んでも)。規則の行が残る。waf-proposals.md の見出しを増やせない |
| | `FuzzRankProposals` | report.json の proposals | 並べ替えと件数の行 (ADR 0128) がパニックしない。件数が保たれる。同じ入力で同じ順。種類の段と規模の数字の順。上位は 3 件を超えない。件数の行の合計が見出しの数と一致し、入力の文字列が出ない |
| | `FuzzRunWithReport` | report.json | 通知の流れ全体 (provider: none、text と blocks、timezone は UTC と夏時間のあるゾーン) がパニックしない。Slack の上限。`<` `>` のエスケープ |
| | `FuzzLogValuesStayInert` | ログ由来の値 (summary・key・data・path) | どの書式でも行を増やせない。目に見えない文字と `<` `>` が残らない (run と期間レポート) |
| | `FuzzOneLineAndEscape` | 任意の文字列 | `oneLine` と `Escape` の性質 (冪等、元に戻せる)、切り詰めの上限 |
| | `FuzzParseDuration` | 設定の長さ | 正の値。日数が桁あふれで別の長さにならない |
| | `FuzzZone` | 設定の timezone、ログ由来の時刻 | `Local` (実行環境のゾーン) にならない。時刻でない値は 1 文字も変えない。直した時刻は同じ瞬間を指す RFC 3339 で、数字と `T : - + . Z` だけ。書いたオフセットはそのゾーンのその瞬間のオフセットか UTC だけ (秒の端数のあるオフセットを丸めない)。文中の時刻の置き換えは時刻の形の外に触れない |
| | `FuzzSlackConfig` | aratam.yaml の slack 節 | 通った値は環境変数の名前・チャンネル ID の形。エラーに値を写さない |
| | `FuzzOldForms` | aratam.yaml の受けなくなった項目 | 誤りには行の番号が付く。誤りを出した設定は、読み込みも通らない (ADR 0188) |
| | `FuzzConfigSchema` | aratam.yaml | 読み込みが通す設定は、スキーマ (`schemas/aratam-config.schema.json`) にも合う (ADR 0137) |
| `internal/slack` | `FuzzParseResponse` | Slack の Web API の応答の本文 | 成功は JSON のオブジェクトで `ok` が `true` のときだけ。error コードは `[a-z0-9_]` で 64 字まで、ID は `[A-Z0-9]`。エラーの文は固定 |
| | `FuzzRetryAfter` `FuzzParseScopes` | `Retry-After`、`X-OAuth-Scopes` | 待ち時間は 0 以上 24 時間以下の秒。scope は決まった字だけ・100 個まで・重複なし |
| | `FuzzPostMessageResponse` | 状態コード・本文・`Retry-After` (偽の API) | 成功は 2xx で `ok: true` のときだけ。エラーの文は 1 行で、トークンも本文も含まない。呼び出しは 3 回まで |
| `internal/collect/cwlogs` | `FuzzNormalizePath` `FuzzMaskSample` `FuzzHistPercentiles` `FuzzBrokenDay` | パス、ログの行、レートの度数・解釈率の行 (Insights の結果) | クエリ・フラグメントとメールアドレスの形が残らない。冪等。サンプル行は伏せてから切り、制御文字を残さない。分位数は p50 ≤ p99 ≤ max で、どれも度数の値。日ごとの解釈率の判定は、閾値を下回った最初の日を返し、それより前の日の行だけを残す (ADR 0096) |
| | `FuzzPartTruncated` `FuzzWAFHourRows` | 時の部分の行 (Insights の結果。ADR 0132) | 切れた分数は 0 以上で部品の長さを超えない。WAF の行を 1 時間の部品にまとめても、日の値はまとめる前と同じ。部品の中身が壊れていても、値は JSON に書ける 0 以上の数 |
| | `FuzzSplitStream` `FuzzOutsideStreams` | 解釈率の行の印、ストリームの名前 (Insights の結果。ADR 0097) | 印が stream_prefix と同じ行だけが中 (印の列を除く)、印の無い行だけが外。行を増やさず、元の行を書き換えない。doctor が示す接頭辞は、形式に合う行があり、自分とほかのソースの接頭辞に当たらず、制御文字を含まず 140 文字以内 |
| `internal/checks` (user_multi_source) | `FuzzRelayWideCount` | 日の値の key の送り元の IP (ログ由来) | 中継の出口をまとめた広い送り元の数は、まとめる前の数を超えない。残した IP が全部なら、中継でない広い送り元の数 + 中継の事業者の数 (とまとめる前の数の小さい方) に等しい。relay_sources の ips の和は中継の出口の数 (ADR 0104) |
| `internal/checks` (user_multi_source) | `FuzzMultiSourceAnyWindow` | 窓ごとの送り元の IP・印・登録の時刻 (ログ由来)、`relay_ranges`・`source_ips` の有無 | 1 日のどれか 1 つの窓だけを渡したときの重大度より、全部の窓を渡したときの重大度は軽くならない (印 N とアカウントの変更の有無も。ADR 0099・0104 の追記) |
| `internal/checks` (証拠) | `FuzzEvidence` | finding の data・Fingerprint (ログ由来)、ストアの証拠の JSON | 切っていない証拠は自分を覆い、和は両方を覆う。重い重大度は軽い証拠に覆われない。JSON を往復しても変わらない。集合は 256 個・値は 200 バイト (正しい UTF-8) に収まり、切った証拠は何にも覆われない (ADR 0103) |
| `internal/checks` (principal_new_source) | `FuzzDeniedOrigin` | 拒否の送信元の IP (ログ由来) | 過去に無い送信元や読めない値が 1 つでも混ざれば「いつもの送信元」にしない。並び順に依らない |
| `internal/checks` (trap_hit) | `FuzzTrapHitJA4` | 罠の当たりと罠の入口の JA4 の日の値の key と値 (ログ由来) | JA4 は Key と重大度を変えない。ja4 は JA4 の形だけ。same_ja4_ips は自分を含まず、どれも報告した別の finding の送り元 |
| `internal/checks` (endpoint_denied_spike) | `FuzzDeniedWindowKey` | 日の値の窓の key (`<束>\|<HH:MM>`。束の拒否の行から作る。ADR 0112 の追記 4 節) | 受けるのは設定にある束と 00:00〜23:59 の時刻だけ。窓の始まりは key の日の中で、key の時刻と一致する |
| `internal/checks` (endpoint_error_spike) | `FuzzEndpointErrorSpike` | 日の値の窓と窓のステータスの key・値 (束の 5xx の行から作る。ADR 0145) | 設定に無い束・ステータス・時刻の key は観測を変えない。Key は設定の束か `*` と、評価する日かその前の日だけ。重大度は medium か high。窓のある観測には件数と送り元の数が必ず両方ある |
| `internal/checks` (dest_fanout) | `FuzzValidDestIP` | 日の値の key を送り元の IP として読む (ログ由来。ADR 0117) | 受けるのは netip で読め、ゾーンが無く、正規の形 (IPv4 に写した IPv6 は IPv4) で、読み直して同じ文字列になる値だけ。区切り (`\|`・`=`・`/`) を含まない |
| `internal/checks` (signup_waf_risk) | `FuzzSignupWAFRisk` | 危険な作成の POST・登録の成功・罠の当たりの日の値の key と値 (ログ由来) | Key は `<kind>:<id>\|<日>` で日は評価する日から follow_days − 1 日前まで。medium か high で、high なら later がある。ip は IP の正規の形、labels は設定したラベルだけ、ja4 は JA4 の形だけ。gap_seconds は join_window と 1 分の中 |
| `internal/checks` (login_waf_risk) | `FuzzLoginWAFRisk` | 印の付いたログインの POST・ログインの成功・後の書き込みの日の値の key と値 (ログ由来。ADR 0140) | Key は `<kind>:<id>\|<日>` で日は評価する日かその前の日。印が無ければ low、項目の分からないアカウントの変更だけなら設定の重大度、ほかの印があれば必ず high。ips は IP の正規の形、labels は設定したラベルだけ |
| `internal/checks` (user_watch) | `FuzzUserWatchActions` | 操作の数 (`user_watch_waf`)・見張る利用者の送り元 (`user_watch_ips`)・読んだ時の印の key と値 (ストアの値。ADR 0146) | Key は `<設定の利用者>\|<窓の日>\|action:<設定の種類>` か `*\|<窓の日>\|total:<max_total を書いた種類>` だけ。重大度は設定に書いた値のまま (共有の送り元でも下げない)。観測と注記に送り元の値を出さない。数は有限の 1 以上で、data は JSON に書ける |
| `internal/checks` (user_watch) | `FuzzUserWatch` | 見張る利用者の時の値と、読んだ時の印の key と値 (ストアの値。ADR 0144) | Key は `<設定に書いた利用者>\|<窓の日>\|<requests・writes・foreign>`。重大度は設定に書いた値だけ。閾値を超えた時・`countries` に無い国のある時だけを出し、国を引けない数だけでは出さない。国は 2 文字の英大文字だけで、ほかの文字列は写さない。data は JSON に書ける |
| `internal/checks` (write_repeat) | `FuzzWriteRepeatEvaluate` | 口のくり返しの時の値・口ごとの最大・残っていない口の値の key と値 (ストアの値。ADR 0151) | 重大度は low・medium・high だけ。Key は `one_subject\|<ソース>\|` か `many_subjects\|<ソース>\|` で始まる。件数が線に届かない組は知らせない。data は JSON にできる |
| `internal/checks` (long_activity) | `FuzzLongActivityEvaluate` | 稼働した時の値と、読んだ時の印の key と値 (ストアの値。ADR 0152) | 重大度は high だけ。Key は `<ソース>\|<種類>:<ID>\|<日T時>`。長さは `min_hours` 以上。時ごとの書き込みの数は線以上の有限の数。data は JSON にできる |
| `internal/checks` (source_hour_gap) | `FuzzSourceHourGapEvaluate` | 部品ごとの数と、切れた印の key と値 (ストアの値。ADR 0162) | Key は `<ソース>\|<15 分の刻みの時刻>`。重大度は medium か high。欠けた合計は 60 分以上。部品の数は上限までの有限の数で、割合は `drop_ratio` 以下。data は JSON にできる |
| `internal/checks` (user_id_enumeration) | `FuzzUserIDHours` | 部品の値・読んだ印・落とした数の key と値 (ストアの値。ADR 0164) | Key は `hourly\|<ソース>\|<種類>:<ID>\|<日>\|<型>`。下限は上限以下で、上限は線以上。high は下限・拒否・成功の条件を必ず満たす。data は JSON に書ける |
| `internal/checks` (user_id_enumeration) | `FuzzQueryIDsEvaluate` | query の番号の部品の値と読んだ印の key と値 (ストアの値。ADR 0169) | Key は `hourly\|<ソース>\|<IP>\|<日>\|<口>` で、口は設定に書いた物だけ。medium だけ。今の設定で読んだ印の無い部品の値は使わない。data は JSON に書ける |
| `internal/collect/cwlogs` (signup_waf) | `FuzzFoldQueryIDs` | `signup_waf` の結果の行 (WAF のログ由来の query の値。ADR 0169) | 値も値の列も、返す行に残らない。番号の行は数の列 `n` を持たない。異なりの数は行の数も要求の数も超えない。番号の印の無い行は消えない |
| `internal/checks` (login_followup) | `FuzzLoginFollowup` | ログイン・操作・失敗・前の活動の日・読んだ部品・端末の形の key と値 (ストアの値。ADR 0163) | 重大度は medium か high だけ。Key は `<種類>:<ID>\|<日>`。印は設定に書いた語だけ。表の行は形の正しい利用者・会社・端末の形で、このソースの行だけ |
| `internal/checks` (payment_probe) | `FuzzPaymentProbe` | 部品ごとの幅・確定・読んだ部品の key と値 (ストアの値。ADR 0165) | 重大度は medium か high だけ。Key は設定に書いた名前・形の正しい利用者・評価する日だけ。回数の下限は上限を超えず、上限は線を超えている |
| `internal/checks` (payment_probe の direct) | `FuzzPaymentDirect` | 送り元ごとの数と時刻・読んだ部品の key と値 (ストアの値。ADR 0165 の 6 節) | Key は設定に書いた名前・正しい形の送り元かまとめ・評価する日だけ。口ごと・日ごとに 5 件まで。断られただけの物は medium のまとめだけ |
| `internal/checks` (action_surge) | `FuzzActionSurgeRules` | 乱数の要求の列と、窓・線・人数 (ADR 0170) | 人数の下限 <= 本当の人数 <= 上限。同じ要求を重ねても人数は増えない。後の時刻の要求が増えても、前に出た Key は消えず、届いた時刻と線は変わらない。回の切り方を変えても、最後の Key と人数は同じ。上限で切れた日に、落とす前の行の確かな人数が線以上なら必ず Key が在る |
| `internal/checks` (new_account_activity) | `FuzzNewAccountRules` | 乱数の人の並びと、1 日の上限 (ADR 0174) | 後から人が増えても、前に出た Key は消えず、重大度も変わらない。1 日・重大度ごとの数は上限までで、超えた数は必ず出る |
| `internal/checks` (watchlist) | `FuzzWatchlistMetrics` | 見張りの対象の操作・ログイン・読んだ部品の key と値 (ストアの値。ADR 0166) | Key は一覧の行の id・書いた語・評価する日だけ。期間の外だけの物は出ない。見えていない所は期間の中で、逆転しない |
| `internal/checks` (例外) | `FuzzExceptions` | 4 つの検査の日の値と、見張りの一覧の例外の対象・名前・期間 (ADR 0166) | 例外を足しても、新しい Key は出ず、重大度も上がらない。対象でない人の指摘は変わらない。外した数は元の数を超えない。効かせない例外では何も変わらない |
| `internal/watchlist` | `FuzzParse` | 人が置く見張りの一覧のファイル (ADR 0166) | 全体が誤りなら 1 行も使わない。使う行は全部の規則を満たし、ストアの形に書いて読み直すと同じ。誤りは行の番号と決まった種類だけ |
| `internal/checks` (signup_burst) | `FuzzSignupBurstJA4` | JA4 の日の値の key と値 (ログ由来) | JA4 の finding の Key は `ja4=<JA4 の形>\|<日>` で日は窓の日、medium。data の送り元はどれも IP の形で 2 つ以上、窓の最大は ja4_min_count 以上、平常の割合は ja4_common_share 未満 |
| `internal/checks` (signup_burst) | `FuzzSignupBurstPrefix` | 束と方法の日の値の key と値 (ログ由来。ADR 0106 の 4 節) | Key は `prefix\|<正規の束>\|<日>` か `via=<方法>\|<日>` で日は窓の日。束の finding は窓の送り元が 2 つ以上で窓の最大が下限以上、data の送り元はどれも束の中。方法の finding の時は 00〜23 の 2 桁だけ |
| `internal/checks` (signup_burst の全体) | `FuzzSignupTotalRules` | 部品ごとの登録の数・散り具合・登録の ID と送り元の key と値 (ストアの値。ADR 0176・0179) | 指摘の Key は `total=<ソース>\|<日>`。どの時も数が下限以上で平常の倍率を超え、平常に 7 日以上を使い、送り元の「少なくとも」は「多くても」以下。国外の数は、数か理由のどちらか 1 つで、足せば窓の数以上、割合は 0〜1 (ADR 0179)。部品が増えても、前に超えた時は消えない |
| `internal/checks` (account_suspension) | `FuzzAccountSuspension` | 凍結の日の値の key と値 (時・操作者。ログ由来。ADR 0106 の 2 節) | Key は `spike\|<admin・api_key・system>\|<日>` か `api_key\|<ID の形>\|<日>` で日は窓の日。急増は medium、API の鍵は high。data の時は 00〜23 の 2 桁だけ。証拠の段 `count` は 1 以上 |
| `internal/checks` (waf_label_spike) | `FuzzWAFLabelSpike` | ラベルの時の値の key と値 (WebACL の名前は WAF の設定から。ADR 0106 の 3 節) | Key は `<labels のラベル>\|<日>` で日は窓の日、重大度は medium。data の時は 00〜23 の 2 桁だけで、by_hour の値はしきい値を超え、しきい値は min_count 以上 |
| `internal/checks` (unused_region_activity) | `FuzzServiceLinkedRead` | 主体の ARN・API の名前・エラー (ログ由来) と、設定の `service_linked_read_prefixes` の語 (ADR 0149) | 読み取りとみなすのは、サービスリンクロールの ARN で、エラーが無く、名前がその語で始まり語の途中で切れないときだけ。一覧が空・語が空なら、どれもみなさない |
| `internal/checks` (waf_rule_shift) | `FuzzWAFRuleShift` | 終了ルールの時の値と、読み終えた時の印の key と値 (WebACL・ルール・action の名前はログから。ADR 0141) | Key は `<rules に書いたルール>\|<日>\|<rise か drop>` で日は窓の日。重大度は、そのルールのその向きに書いた値だけ。data の時は 00〜23 の 2 桁だけで、増えはしきい値を超え、減りはしきい値以下で読み終えた時だけ。action の名前は英大文字と `_` だけ。data は JSON に書ける |
| `internal/checks` (waf_rule_expect) | `FuzzWAFRuleExpect` | 条件の時の値と、読み終えた印の key と値 (ADR 0178) | Key は設定に書いたルール・名前と評価する日だけ。数は線以上の有限の数。時は 00〜23。action は BLOCK・CAPTCHA・CHALLENGE だけ。data は JSON に書ける |
| `internal/checks` (waf_collateral) | `FuzzWAFCollateral` | 巻き添えの時の値・ラベルの action ごとの時の値・読み終えた時の印の key と値 (終了ルール・action・WebACL の名前はログから。ADR 0142) | Key は `<endpoint・label・session>\|<設定に書いた名前>\|<窓の日>`。重大度は、その名前に書いた値だけ。data の時は 00〜23 の 2 桁だけで、時の数は 1 以上の有限の数。終了ルールは名前の形 (合わなければ OTHER)。data は JSON に書ける |
| `internal/checks` (waf_collateral) | `FuzzWAFCollateralSignedIn` | 送り元ごとの止めた数・読み終えた時の印の key と値 (送り元はログから。ADR 0158) | ログイン中の人がいた送り元が止まった時があれば、重大度を下げない。いた・いない・分からない数は 0 以上で、いた・いない数は時の送り元の数を超えない。data は JSON に書ける |
| `internal/checks` (waf_collateral) | `FuzzWAFCollateralGrown` | ストアから読み戻した data の `by_hour` (終了ルールの名前はログから。ADR 0159) | 今回の観測の時は data に必ず在る。読める前の時の数は変わらない。重大度は変えない。data は JSON に書ける |
| `internal/checks` (時ごとの数) | `FuzzGrownHours` | ストアから読み戻した data の `by_hour` (`waf_rule_shift`・`waf_rule_expect`・`waf_label_spike`・`signup_burst`・`user_watch`・`write_repeat`。ADR 0161) | 今回の観測の時は data に必ず在る。時は 00〜23 の 2 桁、数は 0 以上の有限の数だけ。見出しにストアの文字をそのまま出さない。重大度は変えない。途中の時 (ADR 0187) の分は 60 未満で、今回読み終えた時は途中のまま残らない |
| `internal/checks` (数の置き換え) | `FuzzEarlierValues` | ストアから読み戻した data (ADR 0185) | `earlier_values` に残すのは決まった項目の、決まった形の文字だけで、項目ごとに 100 個まで。今の観測にある値は残さない。見出しにストアの文字を出さない |
| `internal/checks` (waf_review) | `FuzzLabelMatches` | WAF の設定のラベル・ルール名・LabelMatchStatement の鍵 | 前の名前空間を省いた鍵は、マネージドのグループのラベルにも WebACL の外のラベルにも一致しない (ADR 0070) |
| `internal/checks` (waf_review) | `FuzzIntendedBlockPath` | 設定の `intended_block_paths` の項目と、日の値の key のルール・メソッド・パス (ログ由来。ADR 0084 の追記) | 設定が空なら当たらない。当たるのは完全一致だけ (パスの前後に足す・削ると当たらない、別のルール・別のメソッドに当たらない)。グループの項目は中のルールに当たり、中のルールの項目はほかに当たらない。検証を通ったパスは候補のパスの形 (`NormalizePath` で変わらない) |
| `internal/checks` (probe_paths の hits) | `FuzzProbeHits` | 当たり・断り・読んだ日の印の key と値 (ストアの値。ADR 0181) | Key は設定の接頭辞と、窓の日かその前の日だけ。重大度は設定の値だけ。件数は有限の正の数。今の設定で数えた印の無い値は使わない。data は JSON に書ける |
| `internal/checks` (page_harvest) | `FuzzPageHarvestKeys` | 窓の数・時間の扱いの key と値 (送り元と JA4 はログから。ADR 0183) | 指摘は正規の形の送り元にだけ出る。数は線以上、重大度は medium まで。Key は設定のソースと窓の日だけ |
| `internal/checks` (defense_evasion の waf) | `FuzzCompareWAF` | 前と後の WAF の変更の要約 (ストアの値。ADR 0180) | 読めない側があれば「分からない」だけを返し、弱めたとも変えたとも言わない。同じ中身どうしは、弱めたと言わない |
| `internal/checks` (defense_evasion の CloudFront) | `FuzzCloudFrontHistory` | 乱数の変更の列 (記録の欠け・読めない記録・版の印の欠け・同じ時刻。ADR 0184) | 「外れた」と言うのは、本当に付いていない時だけ。「間の変更かもしれない」と添えない時は、その変更の直前に付いていた。付いた事が無い配信では言わない |
| `internal/checks` (defense_evasion) | `FuzzExpectedLogRetention` | 設定の `expected_log_retention` の項目と、CloudTrail の記録のロググループ・主体・日数 (ADR 0026 の追記) | 一覧が空なら判定は決まった規則のまま。監査対象のロググループは必ず critical。low になるのは群・主体・日数が全部合うときだけで、ほかの操作は一覧で変わらない。key の重大度は中の最も重い物 (順番によらない) で、日数・理由・印はその重大度の 1 件の物 |
| | `FuzzQueryLiterals` | 設定の glob・接頭辞・正規表現 | Insights の `/.../` と `"..."` を抜け出さない。Go の regexp でも同じ意味 |
| | `FuzzParseValues` | Insights の結果の値 | 時刻・日・件数 (有限で負でない)・IP の範囲 |
| | `FuzzListedQueries` | 怪しい IP の一覧の IP (ストアから読む値。count_rule_status の listed。ADR 0069) | 文は 10,000 文字以内で、IP の並びの外は固定の部品と同じ。並びの要素はすべて `"<正規の形の IP>"`。数えた IP の数と要素の数が同じ |
| | `FuzzCollectHTTPRows` `FuzzCollectWAFRows` `FuzzMismatchSamples` | Insights の結果の行 (偽の API) | 収集の全体がパニックしない。record を JSON にできる。メールアドレスと User-Agent の原文が残らない |
| | `FuzzPrefixCaptures` | 設定の `request.id`・`request.lines` の正規表現 (`request_lines`。ADR 0051) | キャプチャを `rl_` の名前に付け替えても RE2 で読め、数と順番が同じで、同じ文字列の同じ位置に一致する (エスケープ・文字クラスの中を書き換えない)。`/` が残らない |
| | `FuzzRequestRows` `FuzzCollectRequestRows` | `request_lines` の Insights の結果の行 | 件数は有限で負でない。最初の行のある数 ≤ request_id の数、使い回しの数 ≤ 最初の行のある数。数えるリクエストの数は最初の行のあるリクエストの数より減らない。鍵の数が最初の行の数の半分未満なら必ず止める。`FORMAT_MISMATCH` なら record を出さない |
| | `FuzzSingleUserExamples` | パスの型 (Insights の結果を Sanitize したもの。path_ids) | doctor の `path_ids` の行の例には、印・設定の `templates` の固定の区間・`<長さ>` だけが残る。2 人以上が触った型の同じ位置の値でも、ログ由来の値は出ない |
| | `FuzzUserProbeRows` | 利用者ごとの総当たりの U1・U2 の結果の行 (ADR 0071・0087) | 日の値の key は `<種類>:<ID>` (ストアの規則に合う利用者) と、`:id` を含み `?` `#` `|` を含まない型と、メソッドの固定の組だけ。値は 0 以上の有限の整数 |
| | `FuzzUserIDParts` `FuzzParseUserIDPartKey` | 時の部品の U2 の結果の行 (ログ由来) と、日の値の key (ストアの値。ADR 0164) | 書く key は必ず読み戻せ、利用者と型の形に合う。値は 0 以上の有限の数で、成功・拒否は異なる ID の数を超えず、最初と最後の時刻は部品の中で順番どおり。窓の下限は上限以下で、どの部品の値より小さくない。形の違う key は読まない |
| | `FuzzIPUsersRows` | 同じ IP からログインできた利用者の数 (U3) の結果の行 (ADR 0094) | `ip_users` の key は netip で読める正規の形の IP (ゾーンなし、IPv4 に写した IPv6 は IPv4) だけ。値は `ip_users_store_min` 以上の有限の整数。流した日の印は、IP を 1 つでも読めた日にだけ付く |
| | `FuzzSignupWindows` | 登録の成功の集中 (signup_burst の B) の結果の行 (ADR 0098) | 日の値の key は netip で読める正規の形の IP (ゾーンなし、IPv4 に写した IPv6 は IPv4) だけ。窓の最大と日の数は 1 以上の有限の値で上限で丸める。窓の始まりはその日 (UTC) の中 |
| | `FuzzActivityRows` | 有効でない利用者・ふつうの活動・signup の行の数 (user_activity の A) の結果の行と、書き添えた前の日・始まりの日 (ADR 0098) | 読んだ行の数は 1 以上の有限の値で上限で丸め、通った数は数を超えない。分は時の中。state のある身元は state が形に合い active でないときだけで、ふつうの活動 (D の材料) には数えない。書き添えの日は 2000 年以降の日付か、前の日の「記録なし」「分からない」だけ。印の組の key は決まった値だけ。日の値は有限で負でなく、key の各部分は ID・状態・IP の形 (ログ由来の任意の文字列が key にならない)。`inactive_first` の IP は netip の正規の形か空 |
| | `FuzzActivityMulti` | A の行から作る (時, 利用者) の送り元の数と、IP ごとの利用者 (ip_user_days の材料) (ADR 0099) | ip_user_days の材料の IP は netip の正規の形、利用者は形に合う key だけ。利用者の key は形に合う。広い送り元 ≦ 狭い送り元 ≦ IP の数 ≦ 上限 (256)、IPv4 と IPv6 の広い送り元の和は広い送り元の数。送り元は netip の正規の形 (IPv4 を写した IPv6・zone を残さない)。通った数は要求の数を超えず、要求の数は 1 以上で上限で丸める |
| | `FuzzMultiWrites` | A の部品の、足し戻す前の行から数えた利用者の書き込み (ADR 0186) | 書いた口でない通った書き込みか、通ったか分からない書き込みが 1 件でもあれば、下げる条件 (合計が合う・`unknown` が 0・`incomplete` が 0) はそろわない。数は負にならず、上限を超えない |
| | `FuzzActivitySignals` | A の auth の列 (成功の auth の相手・手段・最後の分) と、R・N・D の組み立て (ADR 0098 の 2 節) | 最後の分は最初の分より前にならず同じ時の中。auth の相手は形に合い `none` でないときだけ、手段は相手のあるときだけ。印の組の key は R・N・D の決まった並びだけ (X は付けない)。候補は R のある組か N+D だけ。送り元は netip の正規の形。再設定の多い送り元の数は 2 以上。値は有限で負でない |
| | `FuzzWAFManagedLabel` | 数える WAF のラベルの名前 (`checks.waf_managed_labels.labels`。ADR 0106 の 3 節) | 通った名前は `awswaf:` で始まり 200 文字の後ろまでで、引用符・逆斜線・空白・`\|`・`,` を含まない (クエリの文字列 `'…'` から抜け出せない) |
| | `FuzzWAFPath` | 作成のパス・罠の入口のパス (`checks.signup_waf.endpoints` が引く口のパス・`trap_hit.waf_paths`。ADR 0106 の 4 節) | 通ったパスは `/` で始まり 201 文字までで、英数字と `/_.~%:@*-` だけ (クエリの `/…/` と `'…'` から抜け出せない) |
| | `FuzzIntendedBlockPathValidate` | 意図した BLOCK のルールとパスの組 (`checks.waf_review.intended_block_paths`。ADR 0084 の追記) | 通った項目は、ルール名の形で、パスは `/` で始まり 512 バイト以内、glob (`*`)・クエリ・空白・制御文字・`\|`・ASCII でない文字を含まない。メソッドは空か大文字の英字 |
| | `FuzzExpectedLogRetentionValidate` | 想定済みの保持期間の項目 (`checks.defense_evasion.expected_log_retention`。ADR 0026 の追記) | 通った項目は、群が固定の部分 (英数字) を持つ 512 バイト以内の glob、主体が 12 桁のアカウントと名前の固定の部分を持つ ARN (セッションの ARN でない)、日数が 1 以上で下限より小さい。同じ項目 2 つは通らない |
| | `FuzzWAFLabelColumn` | 同じ名前を入れた waf_lines の列 (Sim で流す) | 文を Sim が読め、名前の項目 `"name":"<名前>"` のある要求だけを数え、要求の側の値 (JSON の中で `\"` になった同じ文字列) は数えない。件数は行の数を超えない |
| | `FuzzSignupWAFPathRegex` | 作成のパス (`checks.signup_waf.endpoints` が引く口のパス。ADR 0106 の追記) | クエリの正規表現は Go でも読める。`*` と `:id` の無いパスはそれ自身と問い合わせ付きに当たり、`**` の無いパスは後ろに区間を足したもの (`<パス>/zz`) に当たらない (前方一致にしない) |
| | `FuzzMatchGlob` | 設定の glob とログの要求のパス (endpoint_abuse・signup_burst・signup_waf・trap_hit・passed_exempt など。ADR 0112 の追記 2 節) | Go の照合 (`MatchGlob`) と、クエリに入れる 4 つの正規表現 (`EndpointPathRegex`・印の `flagRegex` と短い形の `flagRegexShort`・signup_waf の選択) が同じ答え。末尾の `**` を除いた最後の区間が空になれない glob では、`/` で始まるパスとその末尾に `/` を 1 つ足したものは同じ答えで、`/` を 2 つ足したものには当たらない |
| | `FuzzRejectedPassed` | 弾いたパス (`request.rejected_paths`) と要求のメソッド・ステータス・パス (ADR 0122) | 弾いたパスの正規表現は `MatchGlob` と同じ答え。当たった 3xx だけが通った印と書き込みの印から外れ、2xx とほかのパスの答えは変わらない |
| | `FuzzRelogin` | クエリ A の auth・有効でない利用者・連携の変更の行 (ADR 0123) | 入り直しの後と数えるのは、書いた状態で、同じ IP の `oauth` の成功が、行の中の通った要求の最初の分 (読めない・行の外なら行の最初の分。ADR 0160) 以前・行の最後の分から窓の中にあり、前の 24h に連携の変更が無い (無いと言える) ときだけ。数は通った数から除外の数を引いた残りを超えない |
| | `FuzzWatchedEndpoint` | 見張る入口 (`any_extension`) の glob と要求のパス (ADR 0124) | 印の 2 つの形の正規表現と Go の照合は同じ答え。落とさない入口が当たるパスには必ず当たり、増えるのは拡張子 1 つ (と末尾の `/`) の付いた形だけ。弾いたパスとの重なりの検査は、当たるパスを見落とさない |
| | `FuzzDeniedGroup` | 入口の束の名前とパス (`checks.endpoint_denied_spike.endpoints` の行の名前と、その口のパス。ADR 0112 の 7 節) | 通った名前は `[a-z0-9_]{1,32}` だけ (key と印の名前に入る)。通ったパスは `/` で始まり、クエリの `/…/` と `'…'` から抜け出せない |
| | `FuzzDeniedMarks` | クエリ B の束の印と登録の印の正規表現 (ADR 0112 の 2 節) | 束の印は、束のパスの glob のどれかに `MatchGlob` で当たるときだけ `/` を捕獲する。登録の印は、メソッド・ステータス・パスが登録の条件に合うときだけ捕獲する |
| | `FuzzDeniedRows` | クエリ B の束の拒否の行 (ADR 0112 の 5 節) | 束の値の key は設定した束の名前 (と数えるステータス・`HH:MM` の窓) だけで、IP や任意の文字列を含まない。値は有限で負でなく、送り元の数 ≤ 件数、窓の 1 つの送り元の最大 ≤ 窓の件数 |
| | `FuzzErrorRows` | クエリ B の束の 5xx の行 (ADR 0145 の 2 節) | 数えるのは `error_statuses` と、`alb_own_errors` のときのターゲットに届いていない 502・503・504 だけ。同じ行を拒否と 5xx の両方に数えない。窓のステータスごとの和は窓の件数、送り元の数 ≤ 件数 |
| | `FuzzDestRows` | クエリ D の行 (時刻・送り元・入口・宛先の値・行の数。ADR 0117) | 時刻は分の頭、数は 1 以上の有限の整数で上限で丸める。送り元は netip の正規の形 (ゾーンなし、IPv4 に写した IPv6 は IPv4)。数える行は `ops` の入口と 16 進の小文字 4 桁の値だけ、`ops` に無い入口は形に合うときだけ別に数え、形の合わない行と 2 行の要求には値を残さない。日の値の key は送り元・`/24`・`/64` の正規の形と `ops` の入口だけで、宛先の値を含まない |
| | `FuzzSignupWAFDays` | signup_waf の行 (時刻・送り元・JA4・メソッド・印・数。ADR 0106 の 4 節) | JA4 の key は JA4 の形だけで、束ねる JA4 の送り元はどれも IP の形で 2 つ以上。窓の最大は 1 以上でその日の数以下、窓の始まりはその日。合計は JA4 ごとの数の和以上 |
| | `FuzzSignupWAFRiskMinutes` | signup_waf の行の危険のラベルの列 (ADR 0106 の 3 節の 3 段目) | key の送り元は IP の正規の形、分は分の頭でその日の中。危険な数は 1 以上でその分の作成の POST の数以下。ラベルは設定した名前だけで、どれも危険な数以下。JA4 は JA4 の形だけ |
| | `FuzzSignupWAFTrapJA4` | signup_waf の行の罠の入口の印 (ADR 0106 の 1 節) | key は `<IP の正規の形>\|<分の頭でその日の中>\|<JA4 の形>`、値は 1 以上 |
| | `FuzzLoginRows` | クエリ A の行と signup_waf の行 (login_waf_risk の材料。ADR 0140) | key の利用者・送り元・種類・分・action・パスの利用者の ID は決まった形だけ。最後の分は最初の分より前にならず、同じ日。値は有限で 1 以上 |
| | `FuzzLoginWAFPathRegex` | `login_waf_risk.waf_paths` のパス (ADR 0140) | クエリの正規表現は Go でも読める。書いたメソッドだけに当たり、`MatchGlob` が当たるパスには必ず当たる |
| | `FuzzUserWatchMark` | 設定の `user_watch.users` の ID (クエリ A の印。ADR 0144) | ID の形に合うものだけが文に入り、印の行の `/.../` から抜け出さない。改行で命令を足さない。捕捉は 1 つだけで、書いた ID そのものにだけ当たる |
| | `FuzzUserWatchRows` | クエリ A の行 (user_watch の材料。ADR 0144) | key は `<見張る利用者>\|<時>\|<requests・writes・2 文字の国・unknown>` だけで、送り元の値はどこにも出ない。書き込みは要求の数を超えない |
| | `FuzzWriteEndpoint` | アクセスログのメソッドとパス (口の値。ADR 0151) | 作る口は形に合う: 数字・空白・日の値の区切り・パスに使わない文字を含まず、長さに上限がある。数字をクエリが落とした後の値からも、落とす前の値からも、同じ口になる |
| | `FuzzWriteRepeatRows` | クエリ A の行 (write_repeat の材料。ADR 0151) | 足し戻しは件数の和を変えず、口の列を残さない。日の値は形に合う key だけで、値は 0 以上の有限の数。異なる実パスの数・4xx・5xx は件数を超えない。IP を残さない |
| | `FuzzLongActivityRows` | クエリ A の行 (long_activity の材料。ADR 0152) | 日の値は形に合う key だけ (`<種類>:<ID>\|<時>` か `<時>`)。値は有限の数で、線に届かない時を残さない。IP を残さない |
| | `FuzzActivityPartCounts` | クエリ A の部品の行 (source_hour_gap の材料。ADR 0162) | 日の値の key は `<HH:MM>\|<60 か 15>` だけ。値は上限までの有限の数。切れた部品は数を出さず印だけ。利用者の番号の無い行・時の軸の読めない行を数えない |
| | `FuzzEarlyParts` | 先に読んだ 15 分の部品の印の行 (ADR 0190) | 使うのは今の文の印のある部品だけ。切れた長さは 0〜15 分。印の行は数える行に混ざらない |
| | `FuzzIngestLag` | Insights の結果の遅れの列と、日の値 `ingest_lag_max` の key・値 | 遅れは 0 以上・14 日以下の有限の値だけ。列は行に残らない。出した値は読み直せて同じになる。形の違う key は読まない (ADR 0189) |
| | `FuzzFollowupRows` | クエリ A の行と signup_waf の行 (login_followup の材料。ADR 0163) | 日の値は形に合う key だけ (利用者・10 桁の秒・設定に書いた操作の名前)。利用者と IP の両方を持つ key は期限のある表の名前だけ。表に当てる行は利用者と会社の鍵だけで IP を持たない。端末の形は 16 桁の要約だけ (JA4 を残さない) |
| | `FuzzPaymentRows` | クエリ A の行 (payment_probe の材料。ADR 0165) | 最初と最後は部品の中で、逆転しない。1 <= 下限 <= 上限 <= 件数。確定が必ず在る範囲は、在りうる範囲の中で、通った要求が 1 つ以上の時だけ在る |
| | `FuzzDirectRows` | クエリ A の番号の無い行 (payment_probe の direct の材料。ADR 0165) | 数えた数と除いた数の和は行の件数を超えない。番号のある行は数えない。時刻は部品の中で、逆転しない |
| | `FuzzSurgeRows` | クエリ A の行と、ストアの key (action_surge の材料。ADR 0170) | 幅は部品の中で、逆転しない。確かな幅は 2 つまでで、在りうる幅の中に在り、通った要求が 1 つ以上の時だけ在る。書いた key は同じ物に読める |
| | `FuzzNewAccountHit` | ストアの key と値 (new_account_activity の材料。ADR 0174・0175) | 登録の時刻はその日の中、届いた時刻と集まりの時刻は登録から 24 時間の中。上限は下限以上。書いた key は同じ物に読める |
| | `FuzzReadHarvestResult`・`FuzzHarvestBound`・`FuzzHarvestPeaks` | 引き直しの結果の行・度数の部品の行・隣り合う 2 つの時間の数 (page_harvest の材料。ADR 0183) | 5 分ごとの件数は 0 以上の整数で、和は全部の件数と同じ。部品に書いて読み直すと同じ物になる。ふるいの上限は、どの行の件数も下回らない。確かな数は本当の窓の最大を超えず、在りうる数は下回らない |
| | `FuzzWatchRows` | クエリ A の行 (watchlist の材料。ADR 0166) | 出るのは一覧の対象だけで、操作は書いた語だけ。数は 1 以上で有限。時刻は部品の中で逆転しない。key は読み直すと同じ |
| | `FuzzUserWatchWAFRows` | signup_waf の行 (user_watch.waf_actions の材料。ADR 0146) | key は `<正規の形の送り元>\|<分の頭の UNIX 秒>\|<設定の種類>` か `<時>` だけ。ALLOW でない行は数えない。値は有限の 0 以上で、行の数を超えない |
| | `FuzzSignupPrefixWindows` | 登録の行 (B と A。時刻・送り元・数・方法。ADR 0106 の 4 節) | 束の key は IPv4 の /24 か IPv6 の /48 の正規の形で、その日の送り元はどれも束の中にあり 2 つ以上。窓の最大は 1 以上で窓の始まりはその日、窓の送り元は 1 以上。方法の key は方法の形だけ |
| | `FuzzSuspensionRow` | 解釈率のクエリの結果の凍結の列 (行の数・時刻・ID の列の有無。ADR 0106 の 2 節) | 時ごと・操作者ごとの key は区切りを余計に含まず、時は 00〜23、操作者は種類 (知っている値か other) と ID の形。時ごとの数の和は凍結の数を、操作者の数は lock の数を超えない。表の材料の ID は ID の形、種類は知っている値か other で、最初の lock は最後の lock より後にならない |
| | `FuzzSuspensionTuple` | 凍結の行の値 (A と解釈率のクエリの結果の行。ADR 0106 の 2 節) | Go の判定 (`ParseSuspension`) が受ける組は、クエリの中で組にする形に全体一致するものと同じ。action は lock・release か other、by の種類は admin・api_key・system か other で、寄せたときだけ unknown。値に区切り (`\|`・空白・`:`) を含まない。罠の lock に凍結の行が無い数は、罠の結果が lock の行だけで、system の lock の凍結があれば数えない |
| | `FuzzTrapTuple` | 罠の当たりの行の値 (A と解釈率のクエリの結果の行。ADR 0106 の 1 節) | Go の判定 (`ParseTrap`) が受ける組は、クエリの中で組にする形に全体一致するものと同じ。result・kind は知っている値か other で、寄せたときだけ unknown。値に区切り (`\|`・空白) を含まず、理由の `-` は空に読む。A の行からも同じ値を読む。送り元ごとの値は skip を数えず、ID に `none` を置かず、数は件数を超えない |
| | `FuzzClientRegexLiteral` | 設定の `client_mismatch.families` の `claim`・`shape` (ADR 0100) | `config check` を通った正規表現は、クエリの `/.../` から抜け出さない (区切りの `/` は閉じの 1 つだけ)。改行を含まない |
| | `FuzzWAFCollateralMark` | 設定の `waf_collateral.session` の `cookie`・`countries` (ADR 0142 の 4 節) | `config check` を通った名前と国は、印の行の `/.../` から抜け出さない (区切りの `/` は閉じの 1 つだけ)。改行で命令を足さない。捕捉は Cookie の名前か国の 1 つだけ (値を捕捉しない)。Cookie の名前は文字どおりに当たる (`.` が任意の文字に当たらない) |
| | `FuzzWAFExpect` | 設定の検証を通った `waf_rule_expect` の条件と、要求の値 (国・JA4・メソッド・パス・UA・ラベル。ADR 0178) | 印の数は、条件を 1 つずつ Go で当てた答えと同じ (ほかの条件を一緒に書いても変わらない)。要求の値は結果に出ない |
| | `FuzzReadClientIPRow` | 止める案の IP を知るクエリ (client_ip) の結果の行 (ADR 0100 の 5 節) | IP は netip の正規の形 (ゾーンなし、IPv4 に写した IPv6 は IPv4) だけ。件数は 1 以上の有限の整数で上限で丸める |
| | `FuzzReadClientRow` | client_mix の結果の行 (JA4・系統の当たり・件数。ADR 0100) | 件数は 1 以上の有限の整数で上限で丸め、異なり IP は件数を超えない。key に置く JA4 は形に合うものだけ、系統は設定の名前、形は `ok`・`ng`・`-` だけ |
| | `FuzzRequestCollect` | ログの行 (リクエストごとの request_id の割り当て。偽の Insights が 2 段の `stats` を解釈する) | 同じ request_id を何度使っても、数えた件数は request_id の付いた最初の行の数とちょうど同じ。通らないときは `FORMAT_MISMATCH` で record を 1 つも出さない。最初の角括弧を鍵にする設定は必ず止まる |
| | `FuzzUserValues` | アプリのログから取り出した値 (種類・ID・auth の結果・手段・理由、state・signup の結果と経路。ADR 0052・0098) | Go の判定は、クエリの中で突き合わせる正規表現と同じものを受ける (state として数える値は `active` を除く並びの正規表現と同じ)。形に合った種類と ID は `:`・`\|`・`@`・空白を含まない (主体の key を一意に分けられる)。手段の key は 9 つと `other` だけ |
| | `FuzzUserActorPair` | 1 つの要求の 2 つの actor の行 (任意の値) | 1 段目の後の利用者と by は、種類と ID の両方が形に合った最後の行の組と同じ (無ければ空)。別の行の種類と ID を混ぜない |
| | `FuzzUserRows` | 解釈率のクエリの結果の、ユーザー ID・auth・state・signup の列 | 形に合わない値は集計の key にも結果にも現れず、捨てた数に入る。ID の付いた数 ≤ 数えたリクエストの数、by の数 ≤ ID の付いた数、種類・手段・理由・経路ごとの和が合計と合う。state の key は state として数える値だけ。知らない手段の数 ≤ `other` の数。key は 32 個 + `other` まで |
| | `FuzzUserCollect` | ログの行 (種類・ID・auth の結果が任意の文字列。設定の正規表現は緩い。偽の Insights) | 形に合った種類と ID のリクエストだけが ID つきに、合わないものは捨てた数に、ちょうど入る。合わない値は record に残らない。段 0 の数は変わらない。ID が 0 件なら `http_user` は「取れない」になる |
| | `FuzzHygieneQuery` `FuzzNotPrecededBy` | 設定の項目名・`stream_prefix` (log_hygiene。ADR 0050) | どんな値でもクエリの段の数と並び (`fields` と `stats`) が変わらない。`/.../` を抜け出さない。一時フィールドの名前は全部異なり決まった字だけ。正規表現は Go の regexp でも読め、`=>` と `:`・空白の有無の 4 つの書き方に一致し、`[FILTERED]`・空の値・別の鍵に一致しない。検査を通らない項目名はクエリに入らない。「直前が〜でない」の表現が素直な判定と同じ意味 |
| | `FuzzHygieneURLParam` | 設定の `url_param_fields` の名前と、ログに残った値 (log_hygiene の `url_param`。ADR 0114) | 検査を通らない名前はクエリに入らない。`?<名前>=<値>`・`&<名前>=<値>` への一致は値の 1 字目だけで決まり (空・`&`・`#`・`"`・空白・`[` 始まりは数えない)、別の名前 (前後に字が付いたもの)・`?` も `&` も前に無い形・`[FILTERED]` に一致しない |
| | `FuzzHygieneRows` | Insights の結果の行 (偽の API。log_hygiene) | 受け取るのは有限で負でない整数だけ (別の方法で読んだ値と一致)。それ以外は収集の失敗で、0 件にしない・何も出さない。record とエラーの文に結果の文字列が残らない。`url_param` の `fields` は名前と行数だけ |
| `internal/pathids` | `FuzzQueryMatchesNormalize` `FuzzTemplateAny` | ログ由来のパス (path_ids。ADR 0071・0087) | Insights の中の組み立て (偽の Insights) と Go の正規化が同じ型・同じ対象 ID になる。型は印・伏せた区間・置いてよい区間だけで、`:id` の数と対象 ID の数が同じ。`:any` の位置の値は型にも対象 ID にも現れない。拡張子は一覧のものだけを最後の区間の末尾から外し、`/` を足さない・消さない |
| | `FuzzSanitize` | Insights の結果の型 | 置いてよい形 (印・`:x`・32 バイト以下で個人に結び付かない区間) にしかならない。区間の数は `max_segments` まで。`/` で始まらない値は空 |
| | `FuzzCompile` | 設定の `segments`・`templates`・`formats` | 検証を通れば、組み立てた文の段の数は規則の数だけで決まり (`/.../` と `"..."` を抜け出さない)、Go の正規化と同じ結果になる |
| `internal/collect/cloudtrail` | `FuzzNormalizeEvent` `FuzzWAFLoggingDetail` `FuzzWAFChange` `FuzzRoleARNFromSession` `FuzzReadTrailFile` | イベントの本文 (JSON)、ARN、trail の S3 のファイル (gzip の JSON) | 取り出す値の型と上限。WAF のログの設定は鍵の綴り (小文字始まり・大文字始まり) で結果が変わらず、フィルタの中身を残さない。WAF の変更の要約は、名前と ARN が決まった形だけで、ルールは全部読めたか 1 つも無いか (ADR 0180)。セッション名を主体に残さない。キーのハッシュは決まった記録 (発行の 3 種類と AssumedRole の記録) にだけ付き、キーそのものは残さない (ADR 0076・0081)。ファイルの誤りは中身の誤りだけで、解いた大きさの上限を超えて読まず、管理イベント以外を管理イベントにしない |
| `internal/collect/cloudtrail` (CloudFront) | `FuzzCloudFrontWAF` | 配信の変更の要求と返事 (JSON。ADR 0184) | ID と WebACL は決まった形だけで、Key の区切りを含まない。更新の操作で「付いていない」と言うのは、中身のある配信の設定を読めた時だけ |
| | `FuzzPublicStatements` | バケットポリシー、CIDR | 公開の判定が見逃す側に倒れない (条件を外す・公開のステートメントを足す・広い CIDR・否定の演算子) |
| `internal/record` `internal/report` | `FuzzMask` `FuzzFindingMasksIdentity` | 任意の文字列の間に置いたメールアドレス・セッション名 | レポートに元の形で残らない。冪等 |
| `internal/record` | `FuzzSourceWidePrefix` | 平常帯の送信元 (ストアの集計のキー。元はログの IP) とログの IP (signin_session の `near_prefix`。ADR 0126) | 通すのは `SourcePrefix` の形 (端数の無い /24・/48) だけ。出す帯は /16・/32 で元の範囲を含み、それより広げない。IP として読める値は必ず広い帯にでき、その IP を含む |
| `internal/report/schema` | `FuzzParse` `FuzzMarkdownLogValues` | report.json、ログ由来の値 | 読めたものは書き直しても同じ。report.md の行を増やせない (run と期間レポート) |
| `internal/ja4` | `FuzzParse` | WAF のログの JA4 (`ja4Fingerprint`。ADR 0100) | 形に合う値だけを読む (`Valid` と一致)。読んだ値の proto は 3 つ、数は 0〜99、ALPN は 2 文字、a 部と b 部は元の頭の 23 文字 |
| | `FuzzMatchPattern` | 設定の `client_mismatch.families[].ja4`・allowlist の `client_fingerprints` の書き方と、WAF のログの JA4 (ADR 0100 の追記) | 当たるのは、形の正しい JA4 と書き方 (`ValidPattern`) だけ。全体は完全一致、a 部と b 部は頭の 23 文字、b 部だけは 12〜23 文字目の一致 (c 部の同じ値では当たらない) |
| `internal/allowlist` | `FuzzParse` `FuzzMatchPattern` | allowlist.yaml、glob | 主体の指定は 1 つ・arn_pattern はアカウントを固定。書いていないアカウントの主体を承認しない。行き先 (`assume_destinations`) のアカウントは 12 桁の数字だけ・note 必須で、呼び出し元の承認と行き先の既知が互いに効かない。自アカウントの中の組 (`assume_pairs`) は呼び出し元が 1 つでアカウントを固定し root を含まない・roles・require_mfa・note が必須で、当たるのは書いた呼び出し元とロールで期限内・MFA の条件を満たすものだけ (呼び出し元を承認しない)。内向きの組 (`caller_account`。ADR 0121) は 12 桁の数字だけで、内部の向きの照合に当たらず、当たるのは書いたアカウントとロールで期限内・MFA の条件を満たすものだけ (外部アカウントを承認しない)。人の多い送信元 (`shared_sources`) は note 必須で、当たるのは期限内・範囲内・`source_ips` に無い IP だけ。ブラウザ・アプリを名乗る道具 (`client_fingerprints`) は JA4 の形と note が必須で、外すのは期限内・同じ JA4・書いた系統 (省けば全部) だけ。通った既知リストは、スキーマ (`schemas/allowlist.schema.json`) にも合う (ADR 0137) |
| | `FuzzAppendDestination` | `approve --destination` が書く行き先 (アカウントは finding の data、ロールと note は人の入力) | 書けたなら読め、行き先がちょうど 1 件増え、ほかの節と元の行は変わらない。12 桁の数字でないアカウント・空の note は書かない |
| | `FuzzAppendShared` | `approve --shared` が書く人の多い送信元 (範囲は finding の IP か人の入力、note は人の入力) | 書けたなら読め、`shared_sources` がちょうど 1 件増え、範囲は渡したネットワークの形そのもの。ほかの節と元の行は変わらない。広すぎる範囲・空の note・`source_ips` と重なる範囲は書かない |
| | `FuzzCheck` | allowlist.yaml (`config check`) | エラーの有無が `Parse` と一致する (check が通したものは run でも読める)。エラーは 1 件まで、警告は重複した主体・重なる行き先・期限切れの行き先・人の多い送信元の `source_ips` との重なり・広すぎる範囲・期限切れの数と一致。行番号がファイルの行数を超えない |
| `internal/checks` | `FuzzKnownDestination` | 呼び出し元・ロールの ARN、受け取ったアカウント、MFA の値 (ログ由来) | 行き先が既知になるのは、外向きで、ロールの ARN のアカウントが既知リストに書いた 12 桁と文字どおり同じときだけ。finding の data からの判定は、それに加えて `mfa` が文字どおり `true` のときだけ |
| `internal/checks` | `FuzzKnownPair` | 呼び出し元・ロールの ARN、受け取ったアカウント、MFA の値 (ログ由来) | 組に当たるのは、向きが内部 (呼び出し元とロールが同じ 12 桁のアカウント) で、呼び出し元とロールの名前が期限内の項目に一致するときだけ。root の呼び出し元は当たらない。`require_mfa` の項目は `mfa` が文字どおり `true` のときだけ。finding の data からの判定は、`caller_account`・`role_account` が ARN と食い違えば当たらない |
| `internal/checks` | `FuzzKnownInboundPair` | 呼び出し元・ロールの ARN、受け取ったアカウント、MFA の値 (ログ由来) | `caller_account` の組 (ADR 0121) に当たるのは、向きが内向き (呼び出し元とロールが別の 12 桁のアカウント) で、呼び出し元のアカウントとロールの名前が期限内の項目に一致するときだけ。`caller` / `caller_pattern` の組は内向きに当たらず、`caller_account` の組は内部に当たらない。`require_mfa` の項目は `mfa` が文字どおり `true` のときだけ。finding の data からの判定はチェックと同じ答えで、`caller_account`・`role_account` が ARN と食い違えば当たらない |
| | `FuzzOriginTrace` | 保存済みの発行 (AssumeRole*) の種類・キーのハッシュ・時刻の任意の組 | 必ず止まる。たどれたら段数は 1〜4、根は AssumeRoleWithWebIdentity で、1 段目までの時刻の差は寿命の和 (12 時間 + 1 時間 × 段数 - 1) を超えない。たどれなければ 1 段目の値を返さない (ADR 0081) |
| | `FuzzSessionMatch` | 秘匿値の読み取りのキーのハッシュ・ECS の発行の時刻とロールの任意の組 | 外せるのは同じキー・同じロールの発行の 5 秒前から `bulk_exempt_within` 後までだけ。`no_issuance` は読み取りの 12 時間前より新しい発行が無いときだけ。それより古い発行・別のロール・別のキーの発行を足しても結果が変わらない (ADR 0076 の追記) |
| | `FuzzALBsWithoutWAF` | posture_item の `without_waf` (ストアから戻した JSON。ALB の名前は利用者が決める) | 返す名前は空でなく、finding の key の区切り (`\|`) を含まない |
| | `FuzzLogHygieneSnapshot` | log_hygiene のスナップショットの項目 (ストアから戻した値) | key は設定のソース id と種類、重大度は種類で決まる。行数は 1 以上の整数、`retention` は決まった 3 つ、`fields` は設定の項目名だけ (`unfiltered_param` は `param_fields`、`url_param` は `url_param_fields`)。項目の中の文字列が finding に残らない |
| `schemas` | `FuzzEditorRef` | 設定の 1 行目の、エディタ用のスキーマの URL (`config init --diff` が読む) | 返す版は英数字と `._-` だけで 100 字以内。書いた行は、どの版の文字列でも 1 行のコメントで、読み戻せる |
| `internal/config` | `FuzzLogHygieneParamField` | `checks.log_hygiene.param_fields`・`url_param_fields` の項目名 | 検査を通った名前は 1〜64 字の英数字・`_`・`-` だけ。2 つの設定で受け入れが同じ |
| `internal/config` | `FuzzWriteRepeatOverride` | `checks.write_repeat.endpoints` が引く口の glob とメソッド、当てる口 (ADR 0151) | 検査を通った glob は、口の形でない値 (メソッドとパスに分かれない、`/` で始まらない) に当たらない。どんな glob・口でも落ちない |
| `internal/config` | `FuzzEndpointRows` | 設定の口の定義 (`endpoints`)・束 (`endpoint_groups`)・検査の行 (ADR 0153) | 読めた設定では、行が指す口はどれも定義があり、1 つの口は 1 つの場所で 1 行にしか入らず (上の行で使った口は下の束から除く)、どの行にも当てる口があり、定義した口と束はどれかの行が使っていて、内部の形は行の順のまま |
| `internal/config` | `FuzzPartStar` | 区間の一部に `*` のある glob の区間と、ログ由来の口の区間の照合 (ADR 0153) | 伏せた区間 (`:id`・`:x`) と空の区間には当たらない。当たるなら `*` の前後の文字で始まり終わる。`*` を埋めて作った区間には必ず当たる (見落とさない) |
| `internal/config` | `FuzzUserExempt` | `exempt_users` (write_repeat・long_activity) の利用者・理由・期限 (ADR 0151・0152) | 検査を通った除外は、形に合う利用者 (日の値の key の区切りを含まない)・空でない理由・日付の期限を持つ。期限の後の日には効かない |
| `internal/engine` | `FuzzBuildRoleParams` | 設定の `log_group` の並び | 出す `AllowedLogGroupNames` は読み取り専用ロールの AllowedPattern に合い (空・`*` にならない)、4,096 バイト以内。カンマで分けると重複を除いた設定の順に戻る。受け付けない名前があれば値を出さない (ADR 0062) |
| `internal/engine` | `FuzzValidateTriageInput` | 片付けの `--by` と `--reason` (ワークフローの入力・実行した人を含む) | 受け付けた `--by` は空でなく 64 バイト以内の ASCII で、`@`・空白・改行を含まない。受け付けた `--reason` は正しい UTF-8・300 文字以内で、制御文字 (Cc)・書式の文字 (Cf)・行と段落の区切りを含まない (ADR 0068) |
| `internal/engine` | `FuzzParseFindingIDs` | ack / snooze / resolve の ID の並び (ワークフローの入力をそのまま渡すこともある) | 受け付けた並びは 1〜100 件で、どれも 12 桁の小文字の 16 進・重複なし・入力に現れた順。書き直して読み直しても同じ。止めたときの文は 1 行で、上限の長さ以内 (ADR 0080) |
| `internal/report/schema` | `FuzzSilencedReasonStaysInCode` | 「黙らせているもの」の節に出す片付けの理由 | report.md で理由は 1 つのコードの中に収まり (バッククォートで閉じさせない)、改行で行を増やさない (ADR 0068) |
| `internal/hosting` | `FuzzParse` | ホスティングの事業者の AS 番号の一覧 (埋め込む 4 つのファイル。ADR 0130) | 読めた一覧は空でない。AS 0・外した番号・中継の番号は当たらず、足した番号は当たる |
| `internal/iporgs` | `FuzzParse` `FuzzBuild` | まとめた組織と国の表 (設定の `ip_orgs`)、DB-IP Lite の CSV (利用者が取ったファイル。ADR 0129) | 読めた表は書き直すと同じバイト列で、会社名に Slack・Markdown・端末で意味を持つ文字が無い。元の行の最初と最後の IP を引くとその行の AS と国になり、違う会社名は直した後も違う |
| `internal/ipranges` | `FuzzParse` `FuzzBuild` | まとめたクラウドの事業者の範囲と中継の出口の一覧 (設定の `ip_ranges`)、事業者の公開の一覧 (利用者が取ったファイル。ADR 0095・0104) | 読めた・作れた一覧の事業者はクラウドの 4 つか中継のどれかで版の行があり、クラウドの引き方は中継を、中継の引き方はクラウドを返さず、リージョンは決まった字だけ、範囲は正規の形 (ホスト部 0、IPv4 に写した IPv6 でない)。書き出して読み直すと同じバイト列。引いた範囲は引いた IP を含み、範囲の先頭を引くとその範囲以下の広さが返る。まとめた範囲は同じ事業者・同じリージョンで重ならず、まとめられる隣どうしが残らない |
| `internal/iplist` | `FuzzBuild` | 日の値の key (ログ由来の IP。怪しい IP の一覧。ADR 0069) | 一覧の行の IP はすべて正規の形 (`netip.Addr.String()` で読み直した値と同じ) で、既知の送信元を含まない。理由は 3 つのどれか、件数は正、日とソースは渡したもの (後で Logs Insights の問い合わせの文に入れる値) |
| `internal/config` | `FuzzParseDuration` `FuzzParseStore` `FuzzLoad` | 設定の値、arata.yaml | 受け入れた値は書いたとおりの意味。source の id と profile 名にパスの区切りが無い。`path_ids` を受け入れたソースは検証した規則を持ち、組み立てた文が長さの上限に収まる。ソースの `parts` は `15m` か `1h` だけで、cloudwatch-logs だけ。受け入れた設定・長さは、設定のスキーマ (ADR 0137) とその期間の形にも合う |
| | `FuzzOldForms` | arata.yaml の受けなくなった書き方 | 壊れた YAML でも止まらない。行の番号は本文の中で、小さい順 (ADR 0153・0188) |
| | `FuzzRequestValidate` | 設定の `request:` (`request_lines`。LLM が書く) | 受け付けた設定は、鍵のキャプチャが `request_id` だけ、行のキャプチャが決まった名前だけで、どれも RE2 で読め、ip と path が同じ行にあり、同じ項目を 2 つの行が取り出さず、`set` は 100〜599 の status だけ |
| | `FuzzRequestUserValidate` | 設定の `request.user_id`・`request.auth`・`request.signup` の正規表現 (ADR 0052・0098) | 受け付けた正規表現は RE2 で読め、決まった名前のキャプチャだけを持ち (必須のものがある。by は 2 つとも)、どの入力に対しても一致が入力の終わりで終わる (行の途中の同じ並びを読まない) |
| `internal/collect/account` | `FuzzParseCredentialReport` | 認証情報レポートの CSV | 行の形 (日時は RFC 3339 の UTC か空、キーは 2 本まで) |
| | `FuzzWAFStatementBasis` | WAF のルールの文 (And・Or・Not の木。利用者が決める) | 前提の葉 (国・IP セット・Host 名) を含む木だけが前提か前提の一部になる。パスの葉だけの木はパス。Not を 2 つ重ねても変わらない (ADR 0084) |
| `internal/store` | `FuzzFilterUserIPs` | 原本 (raw) の行 (途中で切れた行を含む) | `purge-user-ip` が、組と読める行を 1 つも残さず、組でないと読める行を 1 バイトも変えず、同じ順で残す。除いた数と残した数の和は元の行の数。2 度かけても同じ (ADR 0131) |
| `internal/repoinit` | `FuzzFiles` | `arata repo init` の引数 (YAML・HCL・シェル・Markdown に入る。チャンネル ID の引数を含む) | 形を通らない引数では 1 つも書かない。形を通れば、ワークフローは YAML として読め、参照する秘密は決まった 3 つだけで、値は決まった場所にだけ入る。チャンネル ID が足りなければ、空で書き出さずに足りない引数を返す (ADR 0059・0060) |
| | `FuzzLineDiff` | 今ある一式のファイル (利用者のもの) | 行の差分に、制御文字と不正な UTF-8 が残らない |
| | `FuzzWorkflowSecrets` | ワークフローの YAML (利用者のリポジトリ) | 返す秘密の名前は、形の合うものだけ・重複なし・名前の順で、入力に現れるものだけ (ADR 0060) |
| | `FuzzAratamSlack` | aratam.yaml の slack 節 (利用者が育てるファイル) | 受けなくなった項目 (ADR 0188) があると答えるのは、その名前が本文にあるときだけ。エラーに中身を写さない |
| | `FuzzGitHubSecretList` | GitHub の API の応答 (秘密の名前の一覧。偽の API) | 出力とコマンドに運ぶ名前は、秘密の名前の形だけ。出すコマンドは `gh secret set` / `gh secret delete` の決まった形だけ。読めない一覧を「足りない秘密」にしない。応答の本文と鍵を出さない |

新しく信用できない入力を解釈する関数を足したら、ここにファズテストも足す。性質は「パニックしない」だけにせず、その関数が守る規則を書く。
