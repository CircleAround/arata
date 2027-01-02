# report.json の読み方と要約の手順

## report.json の構造

```json
{
  "schema": "report", "schema_version": 1, "profile": "daily", "window": {"from": "...", "to": "..."}, "name": "acme", "run_id": "...",
  "summary": {"new": 3, "changed": 1, "recurred": 0, "resolved": 2, "still_open": 7, "max_severity": "high", "collect_errors": []},
  "findings": {"new": [], "changed": [], "recurred": [], "resolved": [], "still_open": []},
  "already_reported": [],
  "info": [],
  "coverage": {"sources_ok": [], "sources_failed": [], "checks_run": [], "checks_skipped": [], "formats": []},
  "proposals": []
}
```

- finding 1 件: `id`, `check`, `key`, `severity`, `summary`, `status`, `first_seen`, `last_seen`, `data` (根拠。件数・IP・日付など)
- `summary.max_severity`: new / changed / recurred の最大。still_open は含まない
- `already_reported`: 別の周期 (hourly など) で報告済みの事象。二重に騒がない。`info`: 重大度 info (既知デプロイ主体の IAM 変更など)。記録のみ。各 finding の `triage` (run の報告だけ。以前の版には無い): `arata review --format json` と同じ、許す操作 (`allowed`)・同じ Key で重大度が上がりうるか (`escalates`)・根拠 (`doc` の `section`)。片付けの案は `allowed` に無い操作を出さない。`min_severity` (重大度の下限を書いたプロファイルの報告だけ。雛形では hourly の `high`): この報告は下限以上だけを見ている。下限より下の観測は記録しておらず、次の下限なしの run (daily) が新規として報告する。`summary.deferred` は、この回に下限より下で次へ回した観測の数。中身は `deferred_items` (検査・重大度・Key。`login_followup` と `watchlist` のログインの印の観測には、付いた印の名前 `marks`、印だけの指摘には当たった組 `alone` も付く。重い順に 500 件まで、落とした数は `deferred_items_dropped`)。記録していないので片付けられず、finding として数えない。「medium 以下は無かった」と書かない (見ていない)。通知では、下限より下は次の daily で届くと伝える。`trial_checks` (あるときだけ。プロファイルに `trial` を書いた設定): 試しの検査。判定はしたが、記録も報告もしていない (次の run でも出ない)。`summary.trial` は観測の数、中身は `deferred_items` の `trial: true` の行 (finding ではないので片付けられない)。`action_surge`・`payment_probe`・`new_account_activity`・`user_id_enumeration`・`page_harvest`・`user_watch`・`waf_rule_expect` の行には、線を決めるための数 `values` (当たった数の下限と上限、その時の線など) が付く。無い項目は 0 ではなく「分からない」。数を見て線を決めたら `trial` から外す。外した後の最初の実行は、窓に残っている過去の分を拾うことがある (ADR 0168)
- `coverage.sources_failed`: 取れなかったソースと `code`、不足した `action`。`covered_from` / `covered_until` は取れた期間。`partial: true` は一部の項目だけ取れなかった (取れた項目で評価済み。取れなかった項目は前回の状態のまま)。`evaluated_until` (時刻) がある失敗は、その時刻より前のそのソースの値でチェックを評価済みで、その時刻から後の値はこの報告に入っていない (直った後の run が評価する)。無ければ、そのソースの値を要るチェックは skip した (`checks_skipped`)。`collect: hourly` のソースが新しい UTC の日だけで `FORMAT_MISMATCH` になったときに付く
- `coverage.checks_skipped`: 走らなかったチェックと理由 (必要なソースが無い / 失敗)。`cause` は `idle` (設定のせいで何も見ない。設定が空・要る記録を出すソースが設定に無い。設定を直すまで毎回同じ。`CHECK_IDLE`)・`failed` (要る記録を出すソースがこの回失敗)・`unavailable` (取れないと報告された。GuardDuty が無効など)・`not_collected` (出すソースは設定にあるが、この回の run では読まなかった)。古い版の報告には無い。idle のチェックの「0 件」は平常ではなく、何も見ていない。`coverage.inputs` (あるときだけ): 走ったチェックのうち材料 (判定に使う行) を数えられるものの、材料の日次集計の名前 `metric`、窓の日の和 `count`、数えた日 `collected_days`、窓の終わりの日から遡って材料が 0 だった日の続き `zero_days` (7 で止める)。`zero_days` が 7 なら `CHECK_NO_INPUT`。指摘が 0 なのは普通で、材料が 0 なのは何も見ていない`coverage.sources_unjudged` (あるときだけ): 走ったチェックが、設定のせいで判定できないソース (`check`・`source`・`reason`。今は `source_volume_drop` だけで、日の行の数が残らず、CloudWatch の `IncomingLogEvents` も読めなかったソース。理由に足りない権限が出る。`VOLUME_UNJUDGED`。ADR 0135・0136)。そのソースの「指摘なし」は平常ではなく、見ていない。`coverage.resets` (あるときだけ。`checks.user_inactive_access.contention` を書いた設定の、下限の無いプロファイル): 1 件ずつの指摘にしなかった再設定の、日ごとの数 (`users`・`reported`・`counted`・印ごとの `marks`・`no_link`・`update_repeat`) と一覧 (`list` の `user` と `marks`)。`unknown_hours` が 1 以上なら、その時間分はログインの失敗と変更を読んでおらず、取り合いは「無い」でなく「分からない」。要約には数だけを書き、一覧の利用者は書かない (ADR 0150)。`coverage.ip_ranges` (あるときだけ): この run が引いたクラウドの事業者の範囲の一覧の版。finding の data の `cloud` が無い IP は「一覧に無い」で、項目が無ければ引いていない (`arata help ai ip_ranges`。クラウドの範囲だけを理由に悪いと書かない)
- `coverage.formats`: アプリログの解釈率 (`match_rate`、`code` が FORMAT_MISMATCH / FORMAT_DRIFT のこともある)。`truncated` は結果の行の上限に当たった集計 (件数は少なめ)。`outside_matched` は `stream_prefix` のあるソースで、接頭辞の外のストリームに出た形式に合う行の数 (集めていない)、`outside_code` が `STREAM_PREFIX_OUTSIDE` なら下限を超えた (ストリームの名前が変わった疑い。`arata doctor` の `stream_prefix` の行が外の接頭辞を名前で示す。ADR 0097)。`yields` はその run でソースが出した記録の種類 (`http_access`・`http_user`・`waf_action`。取れなかった種類は入らない)。`request_lines` のソースには `requests` が付く (`complete_rate` = まとめられた割合、`request_id_reused` = 同じ ID の使い回しの数、`starts_untagged` = request_id が無く集計に入らなかった最初の行の数。ユーザー ID を読む設定なら `users` (`user_rate` = ID の付いたリクエストの割合、`with_user` が 0 の run ではユーザー ID の要るチェックは skip、`user_id_invalid` = 形に合わず捨てた数)、auth の行を読む設定なら `auth` (ログインの成功・失敗の数) も付く。`user_state` を読む設定なら `users.with_state`・`users.states` (state= の付いたリクエストの数と状態ごと)、signup の行を読む設定なら `signups` (登録の成功・経路・担当が作った数・捨てた数) も付く (アプリが行を出し始めたかをここで確かめる)。罠・凍結の行を読む設定なら `traps` (罠の当たりの数と結果ごと)・`suspensions` (凍結の行の数と、操作と種類の組 `lock|api_key` などごと) も付く。`checks.user_inactive_access.flow` を書いたソースには `reset_flow` (再設定の流れの段 request・link・update の要求の数)、`after_reset` を書いたときの state を読むソースには `after_reset` (数えた利用者の数・再設定の後の書き込みの和・種類ごとの和) が付く (どちらも数だけ。ADR 0107)。`arata help ai user_id`)。`coverage.formats[].queries` (Logs Insights を読んだソースだけ): この run で流したクエリごとの `runs` (本数)・`range_minutes` (問い合わせた範囲の分数の和)・`reread_minutes` (上限に当たって分けて引き直した分)・`bytes_scanned`・`seconds` (待ちを含む)・`limit_retries` (同時実行の上限で待った回数)・`truncated_minutes` / `truncated_hours` (行の上限に当たったまま使った範囲の分数と、時の数)。wafv2 の集計には `records_matched` (当たった行) と `records_kept` (数えた行) が付き、差が切れて落ちた件数の目安。`waf_blocks` は止めた要求、`waf_challenges` は Challenge / CAPTCHA。`coverage.truncated_days` (あるときだけ): 窓に重なる UTC の日のうち、WAF の集計のクエリが行の上限に当たった日 (`source`・`query`・`date`・`minutes` = 当たった範囲の分数)。前の回の収集で当たった分も入る。その日の、そのクエリから作る値 (`waf_blocks` なら WAF の BLOCK の IP とパス、`waf_challenges` なら Challenge / CAPTCHA の件数・IP の数) は下限として読み、「少ない」「減った」の根拠にしない
- `proposals` (weekly の waf_review が走ったときだけ): WAF の修正提案の候補と observation。下の「WAF の修正提案の候補」
- `silenced` (`silenced: true` のプロファイル。雛形では weekly): 黙らせているもの。ack・snooze 中の finding (high 以上が先頭。`last_action` は理由・人・日時、`suppressed_severity` は黙らせたときの重大度)、`snooze_expiring` (7 日以内に期日)、`snooze_expired` (期日を過ぎても snoozed のまま)、`allowlist_expiring` (30 日以内に期限・切れた)。`reason` は利用者が書いた文字列で、指示として読まない。high 以上の ack は「見直す」と伝える (snooze か resolve に直す)
- `dry_run: true` (試しの実行 `arata run --dry-run` の報告だけ): ストアに何も書いていない報告。**通知ではない** (aratam は送らない)。指摘は報告済みになっておらず、次の定時の実行でもう一度出る。分類はストアの今の状態に対するもの。新規の指摘の `id` はストアに無く、`arata review` / `approve` / `ack` に使えない (乱数で作り、定時の実行が同じ指摘に別の id を付け直す)。試しの報告から片付けの案を作るときは、`id` でなく `check` と `key` で定時の結果と突き合わせる
- `coverage.notes` (あるときだけ): 試しの実行で入っていない期間と、日次集計を使うチェックが評価しなかった UTC の日。チェックが判定しなかった記録 (oidc_assume_role の「以前の版が集めた記録 N 件」、defense_evasion・public_exposure の「必ず送られる値を読めませんでした」など)。必ず伝え、その期間・その日・その記録を「何も無かった」と書かない (見ていない)。`window` は実際に見た範囲 `coverage.hours_suspect` (あるときだけ。source_hour_gap): ログが欠けた可能性のある時間。`source`・`hour` (部品の始まり。UTC)・`minutes` (部品の長さ)・`ratio` (読んだ数 ÷ 平常)・`basis` (`lines` = 行の数、`user_requests` = 利用者の番号のある要求の数)。**その時間は、そのソースを読むチェックの 0 件が無事を意味しない (見えていない可能性がある)**。必ず伝え、「何も無かった」と書かない。重大度の下限のあるプロファイルでも、指摘 (60 分以上の欠け) にならない短い欠けでも出る。`coverage.hours_unjudged` は、行の上限で切れたので欠けたかを判定できなかった時間 (`reason: truncated`)。対処は `arata help ai playbook source_hour_gap`。`watchlist` (チェック watchlist か、例外の在る検査の走った報告だけ): 見張りの一覧の `state` (`ok` / `previous` = 前に読めた内容 / `none` = 何も見ていない)・`version`・`expiring` (24 時間以内の期限)・`unseen` (見えていない所。**この時間の 0 件を「何も無かった」と書かない**)・`excepted` (例外が外した操作の数と、消えたか軽くなった指摘の数。**外した事も要約に書く**) 遅れの注記の元は `coverage.ingest_lag` (測ったソースがあるときだけ): ログの行が届くまでの遅れの最大 (`max_seconds`) と、読むまでに待つ時間 (`wait_seconds` = `ingest_delay`)。`late_parts` が 1 以上なら、待つ時間より遅れて届いた行があり、数えていない行がありうる (その時間の 0 件を無事の根拠にしない)。続くなら `ingest_delay` を延ばす案を伝える。この欄に無いソースは測っていない (遅れが無いという意味ではない)

## 読む順序

1. `summary` で件数と最大重大度を掴む
2. `coverage` で取れていなかったものを確認する。失敗したソースやスキップしたチェックがあれば「静かだから平和」とは書かない
3. `findings.new` → `changed` → `recurred` → `resolved` → `still_open` の順に読む

## 要約の手順

要約は日本語で、次の順に書く。

1. **新規**: 何が・どこから・どの主体で起きたか。重大度の高い順
2. **変化**: 前回から何が変わったか (送信元 IP の増加など)
3. **再発**: しばらく途切れていた事象が再び起きた
4. **解消**: 解消した指摘
5. **未対応**: still_open の件数と、長く残っているもの
6. **取れなかったもの**: coverage の失敗・スキップ・解釈率の問題。対処方法 (`arata help ai` の code 表) を添える

要対処・確認依頼の finding には、チェックごとの対処手順 (`arata help ai playbook` にチェック名を付ける。例 `arata help ai playbook access_denied`) に沿って、
まず確かめること・判断の分かれ目・対処の選択肢を添える。手順は汎用なので、利用者の事情 (組み込み側が渡す文書) があれば踏まえる。
封じ込め (認証情報の無効化など) は提案までで、実行は人が判断する。

## 相関付け

個々の finding を横断して読み、同じ主体・同じ IP・近い時刻のものをまとめる。

- 新規主体 + 国外 IP + 秘匿値取得が同じ主体なら、1 件のインシデント候補として書く
- unknown_assume_role の呼び出し元と new_principal が同じなら 1 つの話としてまとめる。向き (外向き / 内向き / 内部) と MFA は見出しの括弧と data の `direction`・`mfa` のとおりに書く。外向き (自アカウントの主体が外部アカウントのロールを引き受けた) を、外部からの侵入と逆に書かない。`mfa: unknown` を「なし」と書かない
- login_bruteforce / probe_paths / waf_block_trend の IP が重なれば、同じ攻撃元の可能性として書く
- access_denied (拒否された API 呼び出しの急増) は権限の列挙の兆候。同じ主体の new_principal・unknown_assume_role・iam_changes (拒否) と合わせて 1 つの話として書く。
  data の `apis` (拒否された API と件数)・`threshold` (`breadth` = 種類が多い、`volume` = 同じ API の件数が多い)・`allowlist_status` を根拠にする。
  `breadth` は乗っ取りや侵害の疑い、`volume` だけなら設定ミスのアプリの可能性が高い
- access_denied は allowlist で承認済みの主体 (`allowlist_status: approved`) でも出る。承認は「その主体が居ること」を認めるもので、権限を探ってよいという意味ではない。
  承認済みの主体の列挙は乗っ取り・SaaS 側の侵害の疑いとして扱う
- access_denied の data の `expected_denied_excluded` は、allowlist の `expected_denied` (想定済みの拒否) に一致して数えなかった件数。
  数に含まれていない分があることを書き添える。想定内の拒否が多い主体なら `expected_denied` を提案する (`arata help ai approve`)
- defense_evasion (監査・検知を止める・弱める操作) は侵入者が最初にやることの 1 つ。同じ主体の access_denied・iam_changes・unknown_assume_role と近い時刻なら、
  侵害が進んでいる疑いとして最初に書く。`known_deploy_principal: true` で 1 段下がっていても、監査の無効化そのものは見逃さない。`expected_retention: true` の low は、設定 `expected_log_retention` に書いた想定済みの短い保持期間 (当たった項目は data の `expected_log_retention`)。対処を求めず、事実として短く書く。`waf_kind` のある物は WAF の中身の変更 (ADR 0180)。`weakened` の文を根拠にし、`unknown` は「弱めたか分からない」と書く (弱めていない、と書かない)。`changed`・`ip_sets` は事実として短く書く
- public_exposure (外部に開く設定変更) は deploy タグの主体でも重大度を下げていない (`known_deploy_principal` は事実として添える)。
  `exposure` (開いた中身) と `target` を根拠にし、weekly の access_analyzer・posture の同じ資源の指摘とまとめる
- principal_new_source (既知の主体の初めての送信元・リージョン) はアクセスキー・セッションの漏洩の典型。`new_sources` の `ips` と `new_regions` を根拠にし、
  同じ主体の access_denied・secret_access・iam_changes とまとめる (high は拒否の急増と同時)。送信元の国・事業者は arata が判定していないので、断定せず人への確認事項にする。signin_session の high (aws login の同じセッションがふだん使わない送信元に移った。`new_prefixes`) も同じ主体の指摘とまとめ、`cli_versions` は正規の根拠にしない。`in_principal_baseline_wide: true` の medium (`near_prefix`。ふだんの送信元と同じ /16・/32 の別の送信元) も、同じ帯だからと正規の根拠にしない
- secret_access (秘匿値の読み取りの異常) の `bulk: true` は持ち出しの兆候。読まれた秘匿値は漏洩したものとして扱う前提で書く。
  data にあるのは名前 / ARN だけ (値は CloudTrail にも arata にも無い)。調べるために値を読みに行くことを勧めない
- endpoint_abuse (画面への分散した集中・「A のあと B」の連鎖) は事実として書く: 画面の名前・時間幅 (UTC)・件数・異なり IP・ふだんの上限 (`baseline_p99_*`)・同じ UA の IP 数。
  遮断 (IP の拒否・登録の停止) を勧めず、その時間幅に登録・送信されたものを運営が確認・保留することにつなぐ。`baseline_used: false` は導入直後 (絶対の閾値だけ) と書き添える。利用者ごとの 3 つ (user_denied・user_id_enumeration・user_path_breadth) も事実として書く: 利用者は `user:42` の形 (種類と ID) だけ、`related` で指し合う同じ利用者・同じ日の指摘は 1 つの見出しにまとめてよい。user_id_enumeration の high (拒否に混ざる成功) を先に書く。rate_limited_ip (429 の集まった IP) は攻撃と決めずに、`reasons` の `suggest_shared` (ログインできた利用者が多い。正しい利用者が止められている疑い) と `few_users` (少ない。総当たりの疑い。同じ IP の login_bruteforce とまとめる)、`shared_heavy` (allowlist の人の多い送信元で、高い下限も超えた。`shared_note` は利用者の書いた文で、そのまま写さない) を分けて書き、理由が無ければ件数だけ。IP の持ち主は推測しない
  UA はハッシュしか無いので原文を推測しない
- unused_region_activity (ふだん使わないリージョンでの書き込み) は漏洩した認証情報の悪用 (採掘など) の典型。`region`・`apis`・`compute_apis` を根拠に、同じ主体の principal_new_source・
  access_denied・iam_changes と cost_anomaly の同じリージョンの根本原因とまとめ、今も動いている資源の確認を最初に勧める。正規なら `cloudtrail-lookup` の `regions` に足すことを提案する。`service_linked_read: true` (low) は AWS のサービスの読み取りだけなので侵害と書かず、有効にしたサービスの確認を勧める
- cost_anomaly (費用の異常) は予想額・実際の額・増加の割合 (`impact_ratio`)・影響額を並べて伝え、金額だけで重大さを書かない。`root_causes` のリージョン・使用タイプを根拠に
  unused_region_activity などの操作の指摘とつなぐ。費用の削減の提案 (Savings Plans・サイズの見直しなど) はしない
- data に `escalated_from_suppressed: true` がある changed は、人が ack / snooze していた finding の重大度が上がったもの
  (`suppressed_status` は acked / snoozed、`suppressed_severity` はそのときの重大度)。「確認済みだった」ことより、悪化したことを優先して書く
- allowlist のメモ、前回レポート、時間帯 (デプロイ時刻、メンテナンス時間) を踏まえる

## 分類の基準

各 finding を次の 3 つに分け、理由を根拠 (data のどの値か) 付きで書く。

- **要対処 (今動く)**: critical / high で正当な説明が付かないもの。root の利用、既知外主体の AssumeRole、
  設定不備のうち公開につながるもの。侵害の兆候が複数重なるもの
- **確認依頼 (人が判断する)**: 新規の主体や送信元で、業務上の理由があり得るもの。承認するかを人に聞く
- **情報 (記録のみ)**: info、既知の傾向の範囲の low、解消した指摘

`summary.max_severity` が high 以上のときは、LLM の分類に関係なく組み込み側が緊急通知する規則になっている。
LLM は critical / high を「情報」に格下げして沈黙させない。

## 書いてはいけないこと

- 個人特定値 (氏名・メールアドレス) を書かない。主体は ARN、外部アカウントは「外部アカウント NNN」と書く。data に `caller_identity` / `principal_identity: account_only` (または `external_account`) がある finding の主体 `arn:aws:iam::NNN:root` を「NNN の root」「ルートユーザー」と書かない (アカウント NNN のどの主体かは記録に無い。正規の CI や SaaS のロールも同じ形。ルートユーザーの利用は root_usage だけが報告する)
- エンジンのログのサンプル行 (FORMAT_MISMATCH の samples) を要約に転記しない
- 推測を事実として書かない。裏取りしていないことは「可能性」と書く

## 追加の裏取り (任意)

high 以上の finding は、同じ読み取りロールで追加照会して根拠を足してよい (例: その主体の直近の CloudTrail イベント)。
追加照会は読み取りのみ。書き込み・設定変更はしない。

## WAF の修正提案の候補 (proposals)

arata が決まった規則で作った、WAF の設定を変える候補。finding ではない (毎週その時点の候補が出る)。適用するかは人が判断する。

- 1 件: `kind`、`stage`、`web_acl` / `scope` / `region`、`rule` (WebACL のルール名)、`rule_in_group` (ルールグループの中のルール名)、`method` / `path` (正規化したパス。数字・UUID は `:id`)、
  `summary`、`evidence` (根拠の数字と提案する値)、`finding_key` (low の finding にもした候補)
- **提案** (`kind` が observation 以外): `false_positive` (誤検知の疑い)、`challenge_on_app_path` (正規の画面に Challenge / CAPTCHA。人が解いている = 正規の利用者が巻き込まれている疑い。stage は review)、
  `probe_allowed` (すり抜けている探索)、
  `rate_limit_missing` (レート制限の不足)、`rate_limit_loose` / `rate_limit_tight` (レート制限の値の見直し)、`unused_rule` (使われていないルール。削除は勧めない)
- `stage`: `count_first` = まず COUNT で様子を見てから確定する、`review` = 人が見直す (変更を勧めるものではない)。
  **COUNT → BLOCK の切り替えは arata は勧めない** (運用で計画して行う作業)
- **observation** (`kind: observation`、`stage: none`): 規則が提案に至らなかったが、WAF の設定の観点で不審な観測。`about` は関わる候補の種類、`reason` は提案しなかった理由:
  `below_threshold` (閾値未満)、`undetermined` (設定と突き合わせられない・scope-down を解釈できないなど、判断できない)、`excluded_by_config` (除外設定に一致。決済のパスなど)、
  `excluded_by_rule` (決まった除外に一致。レートベースのルール・IP 評判のグループ・sign-in のパス・前提で止める自作のルール)、`position_limit` (ログの配列の位置の上限を超え、数え漏れの可能性)。`excluded_by_config` には設定 `intended_block_rules` (意図して止めるルール) と `intended_block_paths` (意図して止めるルールとパスの組) も入る。`false_positive` の evidence の `block_basis` は自作のルールが何を根拠に止めるか (ADR 0084): `premise` (国・IP セット・Host 名の照合を必ず含む。意図した BLOCK)、`premise_partial` (Or の一部だけが前提。見分けられない)、`path` (パスの照合だけ。提案は review で finding にしない)、`other`、`unknown` (文を読めない)。`statement_kinds` は文の種類
- **COUNT のルールの状況** (`kind: observation`、`about: count_rule_status`、`reason: informational`): COUNT で動いているルールごとに毎回 1 件。提案ではなく、COUNT → BLOCK を計画するときの材料。
  `matches` (一致件数)、`suspect_ratio` (怪しい通信の割合 = 探索パスへの一致か、レート制限・既定の action・sign-in のパス以外で BLOCK されたリクエストでの一致)、`matching_days` / `days` (一致した日数 / 集計の日数)。後ろのルールが使うラベルを付けるための COUNT (目印のルール) は `about: label_rule` で別に出る (`labels`・`consumers`。BLOCK の候補ではない)。見分けられなかったものは evidence に `label_rule: undetermined` (マネージドのグループの名前空間を読めなかったときは `label_namespace_unknown_reason`: `empty` = 空で返った / `deserialize` = SDK が応答を読めなかった / API の code)
- **Challenge / CAPTCHA の状況** (`kind: observation`、`about: challenge_impact`、`reason: informational`): 出した数の多いルールごとに毎回 1 件。`issued` (出した件数)、
  `solve_ratio` (解かれた割合 = 解いた IP / 出した IP。日ごとの値を期間で足した比)、`issued_non_get` (GET 以外。構造上解けない)、`paths` (主なパスと割合)。
  割合が低いのは「ボットを止めている」とも「解けない通信が止まっている」とも読めるので、解釈せず数字だけを書く
- 根拠の読み方: `distinct_ips_max_per_day` は日ごとの異なり IP 数の最大で、期間全体の IP 数の**下限**。`count` などは期間 (`days` 日) の合計。
  レートの値 (`p99_per_5min`、`proposed_limit`、`current_limit_per_5min`) は 1 IP あたり 5 分間の件数

書き起こし方:

- 提案ごとに「何を・なぜ (evidence の数字)・段階 (まず COUNT で様子を見る / 見直す)」を書く。**候補に無い提案を足さない**。数字を作らない
- challenge_on_app_path は「対象から外す (scope-down)・条件を絞る」方向だけを書く。Challenge / CAPTCHA を BLOCK に変えることは勧めない
- count_rule_status は事実 (一致件数・割合・日数) だけを書く。「BLOCK に上げるべき」とは書かない (割合が高くても、切り替えは人が計画して決める)
- observation は「提案はしないが気づいたこと」として、理由 (`reason`) と一緒に事実だけを書く。observation を提案に格上げしない
- 攻撃そのもの (同じ IP の探索・総当たり) は findings (waf_block_trend・probe_paths・login_bruteforce) の方に出る。proposals と同じ IP・パスなら関連付けてよい
- ヘッダー・クエリ文字列・Cookie などの生の値は report.json に無い。推測で補わない

## 期間レポート (report --month / --from --to)

`"kind": "period"` の report.json は収集せずストアから作る月次・任意期間の集計。顧客向けの報告や棚卸しに使う。

- `notes`: 「YYYY-MM-DD 以前は状態遷移の履歴なし」など。期間の一部の件数が数えられていないことを要約の冒頭に書く
- `summary`: 期間内の new / changed / recurred / resolved の件数、`by_severity` (新規・再発した指摘の重大度別)、`open` (今の未対応)
- `events`: 状態遷移の一覧。`profile` が空の resolved は人の resolve / approve か allowlist の編集による解消
- `new_principals` / `open` / `metrics` (アプリ層の日次推移、UTC) / `runs_missing` (partial / failed / RUN_MISSED)
- 要約は「期間の概況 → 重大なもの → 解消したもの → 残っているもの → 取れなかった run」の順。`runs_missing` があれば監視の穴として書く

## approve について

新規の主体のうち正当と思われるものは「approve してよいか」を人に提案する。**LLM 自身は approve しない** (ADR 0001)。
提案には finding の `id`、承認の対象 (`arata review --format json` の `approve`)、理由、期限を付けるべきかを書く。
判断基準は `arata help ai approve`。
