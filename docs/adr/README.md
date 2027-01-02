# ADR (Architecture Decision Records)

設計上の重要な判断を、背景・選択肢・理由とともに残す。`docs/design.md` は「現在の仕様」、ADR は「なぜそうなったか」。

- 1 ファイル 1 決定。番号は連番、ファイル名は `NNNN-短い題名.md`
- 状態は `提案` / `採用` / `保留` / `廃止` / `置換 (→ NNNN)`。`保留` は、決めるのを後に回したもの (理由を状態の下に書く)。採用済みの ADR は書き換えず、変更は新しい ADR で置き換える
- 書く基準: 後から「なぜこうした?」と聞かれそうな判断、却下した案があった判断、外部 (顧客・運用) に影響する判断。実装の細部は設計書の「決定:」注記で足りる

## テンプレート

```markdown
# NNNN. 題名

- 日付: YYYY-MM-DD
- 状態: 採用

## 背景
## 決定
## 検討した選択肢
## 結果 (良い点・引き受けるコスト)
```

## 一覧

| 番号 | 題名 | 状態 |
|---|---|---|
| [0001](0001-engine-boundary.md) | エンジンの責務は収集・保存・差分判定・レポート生成まで | 採用 |
| [0002](0002-go-single-binary.md) | Go 製の単一静的バイナリ | 採用 |
| [0003](0003-two-layer-store.md) | JSONL 原本 + SQLite 派生の二層ストア | 採用 |
| [0004](0004-new-signal-and-baselines.md) | 「新規」の判定は既知リスト (git 管理) と前回状態の二層で行う | 採用 |
| [0005](0005-event-vs-state-checks.md) | チェックをイベント型と状態型に分け、差分判定の挙動を変える | 採用 |
| [0006](0006-format-profiles.md) | ロググループと形式プロファイルの紐付け、Logs Insights での集計取得 | 採用 |
| [0007](0007-baseline-principals.md) | init のベースライン収集で初出した主体は `baseline` 状態にし、new_principal の対象外にする | 採用 |
| [0008](0008-deploy-tag-in-allowlist.md) | 既知デプロイ主体は allowlist の principals に `tags: [deploy]` で表す | 採用 (下げない変更は 0056 で置き換え) |
| [0009](0009-insights-query-templates.md) | Logs Insights のクエリテンプレートは前処理・集計・後処理の 3 層で組み、UTC 日次の集計を置き換えで保存する | 採用 |
| [0010](0010-approve-text-insertion.md) | approve は allowlist.yaml を構造として書き直さず、principals の末尾に行を差し込む | 採用 |
| [0011](0011-init-daily-chunks.md) | init のベースライン収集は UTC の 1 日単位に分け、進捗を runs に記録して再開できるようにする | 採用 |
| [0012](0012-help-ai-embedded-docs.md) | LLM 向けの使い方は skill として配らず、`arata help ai` としてバイナリに埋め込む | 採用 |
| [0013](0013-ingest-delay-rescan.md) | 記録の遅延は窓の終わりをずらさず、各ソースが `ingest_delay` だけ前を再走査して拾う | 採用 |
| [0014](0014-explicit-config-scaffold.md) | 既定のプロファイルを実行時に暗黙で効かせず、推奨設定を雛形として書き出す | 採用 |
| [0015](0015-weekly-snapshot-state-checks.md) | 週次チェックはアカウントの状態をスナップショットとして取り、成功したときだけ丸ごと置き換えて state 型で比べる | 採用 |
| [0016](0016-period-report-from-store.md) | 期間レポートは収集せずストアだけから作り、そのために finding の状態遷移を履歴として残す | 採用 |
| [0017](0017-supply-chain-hardening.md) | サプライチェーン対策は Actions の SHA 固定・依存の 7 日待機 (2 段構え)・来歴証明で行う | 採用 |
| [0018](0018-aratam-output-coupling.md) | LLM 要約と通知は aratam が担い、arata とは出力リソースだけで連携する | 採用 |
| [0019](0019-reduce-dependencies.md) | 標準ライブラリで無理なく書ける依存は持たない (cobra と x/time を外す。SQLite は残す) | 採用 |
| [0020](0020-sandbox-cdk.md) | 試験環境 (sandbox) は開発用の AWS アカウントに CDK (TypeScript) で作り、配布用のロールは素の CloudFormation のまま取り込む | 採用 |
| [0021](0021-access-denied-check.md) | 拒否された API 呼び出しを events に残し、主体ごとの種類と件数を平常帯と比べる `access_denied` チェックを足す | 採用 |
| [0022](0022-expected-denied-and-escalation.md) | 想定済みの拒否は allowlist の `expected_denied` で主体 × API の単位で除き、ack / snooze 中でも重大度が上がれば再報告する | 採用 |
| [0023](0023-waf-review-proposals.md) | WAF の修正提案の候補は arata が規則で作り、report.json の `proposals` に出す (WebACL の設定は `waf-config` のスナップショット) | 採用 |
| [0024](0024-aratam-waf-proposals.md) | aratam は WAF の修正提案の候補を 2 通目として通常用に送り、LLM には候補だけを渡して書き起こさせる (アプリの事情は `llm.context_file`) | 採用 |
| [0025](0025-check-playbooks.md) | チェックごとの対処手順 (playbook) を `docs/ai/playbooks/<check>.md` としてバイナリに埋め込み、全チェックに必須にする | 採用 |
| [0026](0026-defense-evasion-public-exposure.md) | 監査・検知の無効化 (`defense_evasion`) と公開設定の変更 (`public_exposure`) を、CloudTrail の注目イベントと要求の内容だけで判定する | 採用 (2026-12-17 の追記: 想定済みの短い保持期間 `expected_log_retention`) |
| [0027](0027-principal-new-source-secret-access.md) | 既知の主体の初めての送信元・リージョン (`principal_new_source`) と秘匿値の読み取りの異常 (`secret_access`) を、CloudTrail の主体の活動の日次集計と注目イベントで判定する | 採用 |
| [0028](0028-waf-resources-challenge-cost.md) | WAF の分析を資源で絞り、Challenge / CAPTCHA の影響を「解かれた割合」で評価し、Insights の費用を doctor で見積もる | 採用 |
| [0029](0029-aratam-block-kit.md) | aratam の Slack 通知を Block Kit にし、同じチェックの指摘は規則でまとめ、LLM は要約と「→ 何をするか」だけを書く | 採用 |
| [0030](0030-endpoint-abuse.md) | 画面への分散した集中と「A のあと B」の連鎖 (`endpoint_abuse`) を、画面ごとの時間幅の集計とふだんの p99 で判定する | 採用 (集計の本数は 0031 で置き換え) |
| [0031](0031-merge-insights-queries.md) | Logs Insights の集計クエリをソースごとに数本にまとめ、振り分けを Go で行う (読み取り量を約半分〜5 分の 2 に) | 採用 |
| [0032](0032-unused-region-activity-cost-anomaly.md) | ふだん使わないリージョンでの書き込み (`unused_region_activity`) を専用のソースで引き、費用の急増 (`cost_anomaly`) は AWS Cost Anomaly Detection の結果を予想に対する割合で読む | 採用 |
| [0033](0033-rebuild-from-raw.md) | `arata rebuild` は raw から作れる表だけを作り直し、作れないものは既存の SQLite から引き継ぐ。raw には rebuild に要る印を足す | 採用 |
| [0034](0034-s3-store.md) | S3 ストアは実行のたびに作業用の複製を出し入れし、確定は明示の Commit と条件付き書き込みで行う | 採用 |
| [0035](0035-supply-chain-ci.md) | サプライチェーンの検査を CI で常に行い、Actions の 7 日待機を強制し、release を権限で分ける | 採用 |
| [0036](0036-sensitive-info-scan.md) | 公開できない情報の検査は、一般的な秘密を gitleaks、禁止語を secrets の一覧と `tools/wordscan` で行い、CI で常に回す | 採用 (gitleaks がすべての実行で全履歴を読む点は 0088 で置き換え) |
| [0037](0037-sast-and-untrusted-log-values.md) | 静的解析を CI で常に回し、ログ由来の値と LLM の出力を信用しない前提で通知を組み立てる | 採用 |
| [0038](0038-source-catchup-and-reported-after-staging.md) | 失敗したソースはソースごとの位置から追いつき、報告済みの印は出力の準備の後に付ける | 採用 |
| [0039](0039-actions-lock-with-sha-pins.md) | Actions のロックファイルを、uses の SHA 固定と併用して `--no-narrow` で作る | 採用 |
| [0040](0040-github-actions-runner-template.md) | GitHub Actions の実行の仕組みは素の CloudFormation で配り、信頼は `sub` の完全一致に絞る | 採用 (environment の扱いは 0057 で置き換え) |
| [0041](0041-fuzz-untrusted-input.md) | 信用できない入力を解釈する箇所を、Go 標準のファズテストで確かめる | 採用 |
| [0042](0042-offline-config-check-and-triage-workflow.md) | 設定と allowlist の形はオフラインの `config check` で PR の時点に確かめ、finding の片付けは Actions の手動実行で行う | 採用 |
| [0043](0043-vulnerability-fix-exempt-from-cooldown.md) | 脆弱性の修正版は、条件を満たせば 7 日の待機の対象外にする | 採用 |
| [0044](0044-aratam-secrets-via-environment.md) | aratam は秘密を環境変数で受け取り、置き場所と取り出し方は実行環境に任せる | 採用 |
| [0045](0045-init-requires-audit-account.md) | `config init` は監査する側のアカウントを必ず選ばせ、選んだ結果を設定と既知リストに残す | 採用 (「無くても止めない」は → 0188) |
| [0046](0046-alb-access-logs.md) | ALB のアクセスログは CloudWatch Logs への配信 (plain) を既存の `alb_access` で読み、S3 を直接読む案は次の段にする (Athena・S3 Select との比較) | 提案 |
| [0047](0047-known-assume-destinations.md) | 外向きの引き受けは、行き先として既知のアカウントへの MFA ありのものだけ報告しない (`assume_destinations`) | 採用 |
| [0048](0048-posture-alb-waf.md) | posture は、インターネット向けの ALB に WAFv2 の WebACL が付いていないことを報告する (読み取りの権限を 2 つ足す) | 採用 |
| [0049](0049-run-dry-run.md) | 試しの実行 (`run --dry-run`) はストアの複製の上で評価し、複製を捨てる (ストアに何も書かず、aratam は送らない) | 採用 |
| [0050](0050-log-hygiene.md) | アプリのログに残った「載せるべきでない値」を、種類ごとの件数だけで週次に報告する (`log_hygiene`。値は取り出さない) | 採用 |
| [0051](0051-request-records-and-field-tiers.md) | 複数行のアプリのログは request_id でリクエスト単位にまとめて集計し、取れる項目の段ごとに動かせるチェックを決める | 採用 (段 0 とユーザー ID の読み取りまで実装) |
| [0052](0052-actor-and-auth-lines.md) | アプリに足してもらう行は actor と auth の 2 種類にし、行末まで固定した正規表現で読んで、値の形を規則で絞る | 採用 (1 節の行の形と 4 節の値の表は 0098 で置き換え) |
| [0053](0053-readonly-role-denied-log-groups.md) | 読み取り専用ロールに、読ませないロググループの名前を受けるパラメータを足し、中身を読む操作を明示の Deny で止める | 採用 |
| [0054](0054-machine-readable-output-schemas.md) | 機械が読む出力は `--format json` で出し、Go の型から作った JSON Schema とテストで固定する (人向けの出力を機械で読ませない) | 採用 |
| [0055](0055-oidc-assume-role.md) | OIDC でのロールの引き受けを、(プロバイダ, sub, ロール) の組で既知リストと比べる (`oidc_assume_role`) | 採用 |
| [0056](0056-deploy-principal-not-lowered.md) | 既知デプロイ主体でも、アクセスキーの作成と、信頼ポリシーを外へ広げる変更は下げない。ロールの作成も信頼ポリシーを読んで報告する (`iam_changes`) | 採用 |
| [0057](0057-runner-github-environment.md) | 実行の仕組みを GitHub の environment に対応させ、見本は秘密を environment に置く (`sub` は environment、ブランチは `ref` で絞る) | 採用 (environment を使わない形と移行の期間は 0191 で置き換え) |
| [0058](0058-threat-coverage-table.md) | 公開された攻撃の事例ごとに、arata で見える段階と見えない段階を、出典の URL 付きの対応表として持つ | 採用 |
| [0059](0059-repo-init.md) | 監査を回すリポジトリの一式を `arata repo init` で書き出し、見本はその出力から作る (GitHub の設定は Terraform。秘密の箱は、既にある秘密を取り込んでから作る) | 採用 (秘密の箱と送り方の判別は 0060 で、fork の禁止の宣言は 0111 で置き換え) |
| [0060](0060-repo-check-no-secret-boxes.md) | 秘密の箱をやめ、一式の送り方は bot だけにして、足りない秘密は `arata repo check` が登録のコマンドと一緒に出す | 採用 |
| [0061](0061-slack-bot-only-webhook-deprecated.md) | Slack への送り方を bot にそろえ、aratam の Webhook の方式は非推奨にする (当面は動くまま残す) | 採用 (「動くまま残す」は → 0188) |
| [0062](0062-readonly-role-allowed-log-groups.md) | 読み取り専用ロールに、読ませるロググループの名前を受けるパラメータを足し、ログの中身を読む Allow をそのロググループだけに絞る | 採用 |
| [0063](0063-cloudtrail-s3-source.md) | CloudTrail を trail の S3 への配信から読むソースの種類 (`cloudtrail-s3`) を足す | 採用 |
| [0064](0064-incremental-collect-and-store-evaluation.md) | 集めることと判定することを分ける (ソースごとの位置から続きだけを集め、日単位の判定はストアから組み立てる) | 採用 |
| [0065](0065-insights-hourly-parts.md) | Logs Insights を時の単位で続きだけ読み、時ごとの部分の行を残して日の値を Go で組み立てる。集計のクエリは確かめてから 1 本にまとめる | 採用 |
| [0066](0066-volume-spike-flash.md) | 量の急変を、時間帯ごとの平常帯と比べて速報する (`access_denied_spike`・`sign_in_failure_spike`。LLM を通さない短い通知) | 採用 |
| [0067](0067-waf-query-regroup.md) | WAF の集計クエリを、行の多い種類ごとに組み替える (本数は 4 本のまま。BLOCK 側とカウントの一致の合計を上限から守る) | 採用 |
| [0068](0068-triage-guard.md) | 片付けの守り: 理由と操作した人をストアに残し、high 以上の ack を止め (`--force` は理由が必須)、黙らせているものを週次に出し、許す操作を review に載せる | 採用 |
| [0069](0069-ip-list.md) | 怪しい IP の一覧をストアに持ち、チェックをまたいで使う (判定に使う期間と保持の期間を分ける。最初の使い道は count_rule_status の suspect) | 採用 |
| [0070](0070-waf-label-rules.md) | 目印 (ラベル) を付けるための COUNT のルールを、BLOCK にするかの材料から分けて出す | 採用 |
| [0071](0071-user-authz-probe.md) | ログインした利用者の、パスや ID の総当たり (認可の抜け漏れの探り) を、利用者ごとの時の部品で見る (`user_denied`・`user_id_enumeration`・`user_path_breadth`) | 採用 (6 節の U1 の持ち主・時の部品・異なりの延べは 0087 で置き換え。2 節の型の規則と拒否のステータスに 0087 で足す) |
| [0072](0072-ecs-exec.md) | 本番のコンテナでシェルを開く操作 (ECS Exec の `ExecuteCommand`) を、誰が・どこに・何を、で毎回報告する (`ecs_exec`) | 採用 |
| [0073](0073-secret-access-bulk-exempt.md) | 起動のたびに決まった秘匿値をまとめて読むロールは、`secrets_access` の項目に `bulk: exempt` を明示して、その秘匿値だけを一括読み出しの数から外す | 採用 |
| [0075](0075-request-lines-yields-http-user.md) | request_lines のソースに `yields: http_user` を明示して http_access を出さないようにし、プロファイルの `records` で、要るチェックが無くても引かせる | 採用 |
| [0076](0076-bulk-exempt-ecs-issued-session.md) | `bulk: exempt` で外すのを、ECS の `AssumeRole` で発行された認証情報が直後に使われた読み取りだけにする | 採用 (5 節の ack の扱いは 0077、7 節の session_key_hash の範囲のファズの規則は 0081 で置き換え。2026-12-05 の追記: 窓の終わりの発行待ち) |
| [0077](0077-bulk-exempt-unmatched-no-ack.md) | `bulk-exempt-unmatched:` の medium は ack を止め、片付けの表に Key の接頭辞の行を足す (0076 の 5 節の ack の扱いを置き換え) | 採用 |
| [0078](0078-repo-init-collect-workflow.md) | `arata repo init --collect-every <間隔>` で取得だけのワークフローを書き出す (監査と同じ group で順に待たせ、失敗は知らせずに daily に追いつかせる) | 採用 |
| [0079](0079-secrets-access-principal-pattern.md) | `secrets_access` の主体を、CloudFormation が付ける末尾の乱数だけを除いた形 (`principal_pattern`) でも書けるようにする | 採用 (4 節に実装の追記) |
| [0080](0080-triage-many-ids.md) | ack / snooze / resolve に複数の finding ID (100 件まで) を渡し、全部を確かめてから 1 回で書く (1 件でも通らなければ何も書かない) | 採用 |
| [0081](0081-oidc-chained-assume-origin.md) | OIDC で入ったセッションから先の引き受けと操作の finding に、1 段目の GitHub の実行の手がかりを、発行されたキーのハッシュの突き合わせで付ける (判定には使わない) | 採用 |
| [0082](0082-hourly-urgent-notify.md) | 取得の回に `hourly` を重大度の下限 (`min_severity: high`) 付きで判定し、high 以上だけを通知する (`arata repo init --flash`。下限より下は記録せず daily に残す) | 採用 |
| [0083](0083-service-role-runtime-writes.md) | サービスが引き受けるロールでは、実行環境の下回りの書き込み (`logs:CreateLogGroup`・`logs:CreateLogStream` の固定の一覧) を `principal_new_source` の新しい送信元の書き込みに数えない | 採用 |
| [0084](0084-waf-intended-block-rules.md) | 前提で止めるルール (国・IP セット・Host 名・レートベース・IP の評判) の BLOCK を誤検知の候補から外し、意図して止めるルールを `intended_block_rules` で書けるようにする。パスだけで止める自作のルールは review | 採用 (2026-12-14 の追記: ルール + パスで書く `intended_block_paths`) |
| [0085](0085-ecs-workload-changes.md) | ECS の負荷を変える操作 (タスク定義の登録・タスクの起動・サービスの更新) を、デプロイする主体の外からのものと、ロール・秘匿値の参照の変化で報告する (`ecs_workload_changes`) | 提案 |
| [0086](0086-public-access-block-prior-state.md) | Public Access Block の変更を前の状態 (posture の snapshot か前の Put / Delete の記録) と比べ、開けた (high)・締めた (info)・前が分からない (medium) に分ける。何も変わらない変更は報告しない | 採用 |
| [0087](0087-user-checks-daily-first.md) | ログインした利用者の総当たりのチェック (ADR 0071) を、利用者ごとのチェックの土台より先に、日の単位のクエリで実装する。U1・U2 は 0071 の実装が持ち、土台の後も判定と日の値の key・意味 (異なりは日の正確な値) を変えない。パスの型に `:any` と末尾の拡張子の一覧 (`formats`) を足し、`denied_statuses` に GET の 3xx を書けるようにする | 採用 |
| [0088](0088-gitleaks-pr-range.md) | CI の gitleaks は、PR ではその PR のコミットだけを読み、全部の枝の履歴は main への push・定期実行・手動で読む。手元では push の前に送るコミットを読み、誤検知は `.gitleaksignore` で外す | 採用 (禁止語の範囲を変えない点は 0108 で置き換え) |
| [0089](0089-user-kind-mismatch.md) | ログインしている種類の組のどれもふだん使わない (ほかの種類がふだん使う) パスの型への要求を報告する (`user_kind_mismatch`。成功は high)。actor の行はログインしている scope ごとに 1 行で、0071 の利用者は最後の行の組のまま | 採用 |
| [0090](0090-baseline-collected-days.md) | 平常帯の中央値は、そのソースを収集した日 (CloudTrail は収集し終えた日、アクセスログは `lines_total` のある日。どちらも値のある日を足す) だけで取る。収集していない日は数えず、収集した日で値の無い日は 0。導入直後の扱いは各チェックのまま | 採用 |
| [0091](0091-ecs-exec-usual-shape.md) | ECS Exec (`ecs_exec`) は、その主体の「いつもの形」(クラスター × コンテナ・1 日の回数・MFA・送信元の種類) に収まり、同じ日にほかの普通でない指摘が無いときだけ low に下げる (AWS の IP の範囲は一覧を加工して同梱する) | 提案 |
| [0092](0092-signin-session.md) | `aws login` の出し直し (`CreateOAuth2Token`) を残し、同じログインのセッションの出し直しが、そのセッションでも主体の平常帯でも知らない /24 から来たら high (`signin_session`)。セッションの数・失敗は low。サインインの長さの変更は iam_changes で medium (デプロイの主体でも下げない) | 採用 |
| [0093](0093-slack-thread-details.md) | aratam は 1 通目に一番伝えたいこと (まず対応・取れていないもの・件数) と確認推奨の概要を、1 通目のスレッドへの返信 (3 通まで) に詳細を送る (`slack.details: thread`。bot の方式だけ。書かなければ今の 1 通)。`ts` は同じ run の中だけで使い、run をまたぐ状態は持たない | 採用 (「書かなければ inline」は → 0188) |
| [0094](0094-shared-sources-rate-limited.md) | 人の多い送信元 (学校・会場の NAT) を allowlist の `shared_sources` に置き、丸ごと外さず別のしきい値で見る。429 の集まった IP を、同じ IP からログインできた利用者の数を添えて low で報告する (`rate_limited_ip`)。IP の素性はクラウドの事業者 → 国・AS の順に同梱のデータで引き、逆引きは既定で引かない | 採用 |
| [0095](0095-cloud-provider-ranges.md) | クラウドの事業者の IP の範囲 (AWS・Google Cloud・Azure・OCI) は、利用者が公開の一覧を取り、`arata ipranges build` でまとめたファイルを監査のリポジトリに置いて `ip_ranges` で読ませる (arata には同梱しない。実行中に取らない)。`rate_limited_ip`・`login_bruteforce` の data に事業者とリージョンを添える。重大度は変えない。取り直しは監査のリポジトリのワークフローが月に 1 度、枝と Issue で知らせる (PR は人が作る) | 採用 |
| [0096](0096-hourly-match-rate-per-day.md) | 時の単位で読むソースの解釈率は日ごとに判定し、新しい日だけが崩れたときは前の日の値でチェックを評価する | 採用 |
| [0097](0097-stream-prefix-outside.md) | `stream_prefix` のあるソースは、解釈率のクエリだけ filter をやめて接頭辞の行に印を付け、外のストリームに出た形式の行を数える (本数も読む量も変えない)。日ごとに下限を超えたら `STREAM_PREFIX_OUTSIDE` (WARN・report.json・aratam)。doctor は外の接頭辞を名前で示す | 採用 |
| [0098](0098-account-takeover-signals.md) | 有効でない利用者の要求・パスワードの再設定の後の利用・登録の集中を見る (`user_inactive_access`・`signup_burst`)。actor の `state=`・`via` の 7 つの値・`signup` の行を足し、利用者の最後の活動の日を持ち、この 2 つのクエリだけを時の単位で続きから読む | 採用 |
| [0099](0099-user-multi-source.md) | 同じ利用者が 1 時間に多数の広い送り元 (IPv4 の /16・IPv6 の /32) から使われたことを、クエリ A の (時, 送り元, 利用者) の行から数える (`user_multi_source`。クエリを足さない)。5 以上で high、4 以上で id に印 (state・作ってから 1 日以内・0098 の R/N/D) があれば critical。止める案は /32 だけで、IP ごとのほかの利用者の数 (`ip_user_days`、15 日) を添える。0051 の「1 日のふだん超え」を置き換え、0098 の X に `multi_source` を足す | 採用 |
| [0100](0100-tls-fingerprint-ua-mismatch.md) | wafv2 のソースに、許可した要求の (時, JA4, UA の系統, 形) を数えるクエリを 1 本足し (UA の原文は Insights の外に出さない)、TLS の指紋と UA の名乗りの食い違いを見る (`client_mismatch`)。本物のアプリの UA の形と JA4 を設定に持ち、外れれば high。ブラウザを名乗り ALPN が `00`・`h1` なら、a 部と b 部で束ねて medium。系統ごとの平常の JA4 からの外れは見送り。JA4+ のほかの指紋は使わない | 採用 |
| [0101](0101-fifteen-minute-runs.md) | 時の部品を 15 分の部品にでき (ソースの `parts: 15m`)、`user_multi_source` は 15 分の格子の上の 60 分の滑る窓で数える。`fast` のプロファイル (`min_severity: high`。`signup_burst`・`user_inactive_access`・`user_multi_source`・`client_mismatch`) を 15 分ごとに判定する。最初は GitHub Actions の定時で試し、AWS のスケジューラは 0102。0103 (finding の一生) を前提にする | 採用 |
| [0102](0102-aws-scheduler.md) | 定時の実行を AWS に置けるようにする: EventBridge Scheduler が CodeBuild (Lambda の計算の種類、Arm) を起こし、GitHub Actions と同じ手順を回す。設定とバイナリは GitHub Actions がストアのバケットへ置き、秘密は SSM。配備は利用者の側の素の CloudFormation | 保留のまま 0156 で置き換え |
| [0103](0103-finding-lifecycle-interval-independent.md) | finding の一生を実行の間隔に依らせない。同じ (チェック, Key) の「証拠」(重大度・集合・段) の和を持ち、覆われている観測では新規にも再通知にもしない。resolve と snooze は「この証拠までは片付け済み」を覚え、新しい証拠のときだけ new で開き直す。開いている間に同じ重大度で増えた証拠は知らせない。resolved への ack・snooze は `FINDING_RESOLVED` で拒む (resolve は冪等) | 採用 |
| [0104](0104-relay-egress-ranges.md) | 中継の出口 (iCloud プライベートリレー) の範囲を `ip_ranges` に足し (種類「中継」。クラウドとは別に引く)、`user_multi_source` は同じ中継の事業者の出口を 1 つの広い送り元として数え、0098 の X は中継の出口を `ip_list`・`cloud` の理由にしない (`relay_ranges`。雛形が書く)。Cloudflare WARP は公式の出口の一覧が無いので足さない | 採用 |
| [0105](0105-inactive-passed-exempt.md) | user_inactive_access に、状態と入口 (メソッドと glob のパス、全体一致) で passed に数えない除外 (`passed_exempt`) を書けるようにする。除外に当たって通った要求はクエリ A の中で数え (`a_n_ex`)、data に残す。除外の分しか通っていない組は medium | 採用 |
| [0106](0106-app-defense-signals.md) | アプリと WAF に入る新しい守りを読んで合図にする: 罠の当たり (`trap_hit`。送り元と日で束ね、lock は high・record は medium)、凍結の見張り (`account_suspension`。急増・API の鍵・解除されない凍結)、WAF の ATP と ACFP のラベル (1 本目のクエリに列を足して日と時で記録し、急増を medium、危険のラベルの付いた登録を後の動きで high)、`signup_burst` に送り元の束 (/24・/48)・JA4・登録の方法の偏り。ASN の表は足さない。罠の行と凍結の行はクエリ A に混ぜ、1 本目のクエリだけを過去の日に流す `arata backfill` を足す | 採用 |
| [0107](0107-reset-takeover-severity.md) | 再設定の後の利用 (R) の重さを印の強さで決める。怪しい送り元 (X) を強い・弱いに分け (中継・共有の送り元が一覧に当たっただけは弱い)、再設定の流れの形 (申し込み → メールのリンク → 更新) を要求のパスで見て、本人の形なら X を 1 段下げる。high は R と強い印 1 つか、R と弱い印 2 つ。R と弱い印 1 つは medium。再設定の後の書き込みの件数を data と通知に出す (0098 の 2 節の R+X・R+D・N+D+X の重大度と、0104 の「中継の出口は X にしない」を弱い X に置き換え。匿名のネットワークの範囲は 0104 の仕組みに足す) | 採用 |
| [0108](0108-wordscan-pr-range.md) | 禁止語の検査 (`words`) も、PR ではその PR のコミット (`wordscan -range base..head`) と枝の名前だけを読み、main への push・定期実行・手動は全履歴。手元の `make scan-sensitive-push` も送るコミットの禁止語を読む | 採用 |
| [0109](0109-source-volume-drop.md) | ソースの日の量の急落を知らせる (`source_volume_drop`)。cloudwatch-logs のソースの日の行の数を、同じ曜日 (4 週) と直近 14 日の、読み終えた日の中央値の小さいほうと比べ、減るほうだけ (30% 以下で medium、5% 以下で high)。行の無い日を見分けるため、読み終えた時の数 (`lines_hours`) を日の値に残す。state モード、daily | 採用 |
| [0111](0111-repo-init-forking-check.md) | `arata repo init` の Terraform は fork の禁止 (`allow_forking`) を宣言から外し、`check` ブロックと `arata repo check --github` で確かめる。非公開の fork を禁じた組織では、作成の後に値を送ると 422 で止まるため。0059 の宣言の表の一部を置き換える | 採用 |
| [0112](0112-endpoint-denied-spike.md) | 入口の束 (ログイン・登録・再設定・API など) ごとの拒否 (400・401・403・422) の件数と異なる送り元の数を、時間帯ごとの平常帯と 60 分の滑る窓で比べる (`endpoint_denied_spike`。送り元も増えたら high)。クエリ B に列を足して部品で続きから読み (B のあるソースは読む量が増えない)、ALB はターゲットのステータスで数える。S3 だけの ALB のログは後の段。glob の全体一致は末尾の `/` を 1 つ無視する (全チェックでそろえる) | 採用 |
| [0113](0113-flow-link-window.md) | 再設定の流れの窓を分ける。申し込みとリンクは `flow.link_window` (window〜24h。アプリの再設定トークンの有効時間に合わせる。書かなければ window と同じ) で遡り、更新の数 (`update_repeat`) は `flow.window` のまま。有効時間より前のリンクは同じトークンではあり得ない。Insights の読む範囲は変わらない。リンクの直後にまとまりが変わる誤報は残る (0107 の 3 節の一部の置き換え) | 採用 |
| [0114](0114-log-hygiene-url-param.md) | log_hygiene に種類 `url_param` を足す: 設定の `url_param_fields` に書いた名前が URL のクエリ (`?` / `&` の後ろ) に値付きで残っている行を数える (medium)。既定は空。値・例の行・パスは引かず、数と名前だけ。同じソースなら費用は増えない。ログから消す直しは利用者の側 (0050 への追加) | 採用 |
| [0115](0115-reset-owner-shape-sensitive-after.md) | 本人の形の再設定では、再設定の後の危ない書き込み (`sensitive_after`) を弱い印にし、本人の形の条件 4 から外す。アカウントの変更 (メール・パスワード・連携) が再設定と別のまとまりから来たら強いまま。書き込みの送り元はまとまりの日の値 (`inactive_signal_after_group`。IP は持たない) で見て、無ければ利用の送り元で安全側に見る。`after_reset` の窓を分の単位にするのは次の段 (0107 の 3 節・4 節の一部の置き換え) | 採用 |
| [0117](0117-distinct-destinations-per-source.md) | 送り元ごとの、短い時間の異なる宛先 (メールアドレス) の数を見る (`dest_fanout`。仮の名前)。再設定の申し込み・確認メールの再送・ログインの失敗の宛先を、アプリが鍵付きのハッシュの先頭 16 ビットにして `dest` の行で出し、60 分の滑る窓で IP と /24・/64 ごとに数える。arata はメールアドレスを持たない。回数 (宛先を見ない数) は判定に入れない | 採用 |
| [0118](0118-idle-checks.md) | 設定上は動くことになっているが何も見ていないチェック (idle: 設定が空・要る記録を出すソースが無い) を、config check・doctor・run の WARN (`CHECK_IDLE`)・report の `checks_skipped[].cause` で知らせる。材料が 7 日続けて 0 のチェックは別の PR で WARN。aratam は idle を週次の報告だけ 1 行 | 採用 |
| [0119](0119-request-elsewhere-relay.md) | 再設定の送り元が中継の出口 (iCloud プライベートリレー) なら、別の送り元からの申し込み (`request_elsewhere`) を印にしない。data には残し、本人の形の条件 2 と中継の弱い X は今のまま。relay は iCloud プライベートリレーだけ (`user_inactive_access`。0107 の 3 節の一部の置き換え) | 採用 |
| [0120](0120-known-assume-pairs.md) | 自アカウントの中の引き受け (内部の向き) は、既知リストの `assume_pairs` (呼び出し元 × ロールの名前の glob × `require_mfa`) に期限内で当たるものだけ `unknown_assume_role` が報告しない (呼び出し元ごとに info で 1 行)。呼び出し元を主体として承認しない。外向き・内向きには効かせない。approve は書かない (人が書く) | 採用 |
| [0121](0121-known-inbound-assume-pairs.md) | 内向きの引き受け (外部アカウントが自アカウントのロールを引き受ける) も、`assume_pairs` の `caller_account` (外部アカウント × ロールの名前の glob × `require_mfa`) に期限内で当たるものだけ `unknown_assume_role` が報告しない (外部アカウントごとに info で 1 行)。外部アカウントを主体として承認しない。MFA は記録から決め、信頼ポリシーでは確かめない | 採用 |
| [0122](0122-rejected-paths.md) | アプリが弾いた要求の行に書くパス (Devise の `/unauthenticated` など) をソースの `request.rejected_paths` に書くと、当たった 3xx だけを「通った」に数えない (2xx は通ったまま)。クエリ A の「通った」を使う数のすべて (`user_inactive_access`・`user_multi_source`) に効く。書いたときだけ A を短い形にし、長さの上限に近い設定にも入れる | 採用 |
| [0123](0123-relogin-after-lock.md) | 自動でロックされた本人が、ロック中に外部の ID の連携 (`via=oauth`) で入り直した後の通った要求を、`user_inactive_access.relogin` に書いた状態だけ critical から medium に下げる。同じ利用者・同じ IP・窓の中で、前の 24h に連携の変更が無いときだけ。材料が欠けたら下げない。クエリ A は変えない | 採用 |
| [0124](0124-watched-endpoints.md) | 見張る入口 (`user_inactive_access` の `after_reset` と `flow.update`) の行に、複数のメソッド (`methods: [PUT, PATCH]`) と、拡張子 1 つを落とす照合 (`any_extension: true`。`/account.json` など) を書けるようにする。書いた行だけに効き、書かなければクエリは変わらない。当たると軽くなる側 (`passed_exempt`・`flow.request`・`flow.link`・`rejected_paths`) は全体一致のまま | 採用 |
| [0126](0126-signin-near-prefix.md) | `signin_session` の新しい送信元が、主体の平常帯に無くても、平常帯の送信元と同じ広い帯 (IPv4 は /16、IPv6 は /32) の中なら、`near_prefix: true` を書いた設定だけ high でなく medium にする (`in_principal_baseline_wide`)。書かなければ変わらない。幅は設定にしない (/12・ASN は却下)。同じ /16 からの悪用は medium になり、`min_severity: high` の回には出ない。片付けの表は変えない | 採用 |
| [0128](0128-short-waf-proposals.md) | WAF の改善提案の通知は、規則で決めた優先の順の上位 3 件だけを今の形で載せ (書き起こすのも 3 件だけ)、残りの提案と観察は件数の 1 行ずつにする。全部は waf-proposals.md に載せる | 採用 |
| [0129](0129-source-orgs-and-countries.md) | `user_multi_source` の high を、`high_countries`・`high_orgs` を書いた設定だけ、送り元の組織 (AS の会社名) と国で絞る (クラウド・Tor・3 か国・8 組織のどれにも当たらなければ medium)。表は DB-IP Lite から利用者が `arata iporgs build` で作って監査のリポジトリに置く。材料が 1 つでも欠けたら high のまま理由を出す | 採用 |
| [0130](0130-hosting-asn.md) | `user_multi_source` で、`high_hosting` を書いた設定だけ、ホスティングの事業者 (VPS・レンタルサーバー) の IP を 1 つでも含む窓を medium に下げず high に残す。事業者は AS 番号だけで見分け、一覧 (公開の一覧に、確かめた国内の番号を足し、通信会社と中継を外した物) を arata に埋め込む。一覧が読めなければ high のまま | 採用 |
| [0131](0131-user-ip-retention.md) | 利用者の ID と IP の組を持つ日の値を、`metrics` と raw でなく期限のある表 `user_ip_metrics` に置き、`retention.user_ip_days` (既定 15 日。判定に要る日数より短くできない) で消す。組の無い日は「分からない」と出す。前の版で溜まった組は、数・判定の比較・控えを見てから、人が `arata purge-user-ip` で消す | 採用 |
| [0132](0132-waf-subhour-queries.md) | WAF の行の多いクエリ (`waf_blocks`・`waf_challenges`) は、前の時の行数で選んだ幅で時の中を分けて読み、1 時間の部品にまとめて保存する (0065 の「割らない」をこの 2 本だけ置き換える)。クエリごとの費用と、行の上限で切れた量を `coverage.formats[].queries[]`・`coverage.truncated_days[]` に出す | 採用 |
| [0134](0134-flow-link-elsewhere.md) | 再設定と同じまとまりにメールのリンクが無くても、`flow.link_elsewhere_window` (1m〜15m。書かなければ見ない) の中に、別のまとまりの申し込み → リンクの対があれば、`no_link` (強い) でなく `link_elsewhere` (弱い。R だけなら medium) にする。本人の形は no のまま、ほかの印が重なれば high。指摘の文に秒を出し、別の送り元は出さない。材料は今の日の値だけ (`user_inactive_access`。0107 の 3 節・0113 の一部の置き換え) | 採用 |
| [0135](0135-volume-unjudged-sources.md) | `source_volume_drop` の `sources` に `all` (設定の cloudwatch-logs のソースを全部。雛形が書く) を足し、窓が 24h 以下のどのプロファイルも形式を読まず量を判定できないソース (`VOLUME_UNJUDGED`) と、どのチェックも読まないソース (`SOURCE_UNREAD`) を `config check` と run の warn で知らせる。理由は report.json の `coverage.sources_unjudged`。ログの量の見張りの 1 段目 (0109 の追補) | 採用 |
| [0136](0136-volume-incoming-log-events.md) | 日の行の数が残らないソースは、CloudWatch の `IncomingLogEvents` (ロググループに届いた行の数) を日の値 `incoming_events` に書いて、同じ規則で量を判定する。読み取りのロールに `cloudwatch:GetMetricData` (絞れない。数だけ) を足す。権限が無ければそのソースを「分からない」として `VOLUME_UNJUDGED` で知らせ、監査は止めない (`source_volume_drop`。0135 の 2 段目) | 採用 |
| [0137](0137-config-schema.md) | 設定ファイル (arata.yaml) の JSON Schema (`schemas/config.schema.json`、`arata schema config`) を設定の型のタグから作り、雛形のコメントも同じ説明から作る。閉じた形。`default` は本当に効く値だけに付け、書かないときの動きは `x-arata-unset`、雛形の値は `x-arata-template` に置く。`config check` が通る設定はスキーマにも合う (例外は 3 つ) | 採用 |
| [0138](0138-volume-rise-and-successors.md) | ソースの量の急増を medium で知らせる (`rise_ratio`。直近と同じ曜日の中央値の大きいほうの倍率以上。既定なし、雛形は 5。Key は `rise:<ソース>`)。止まった (high) のソースには、名前が似ていて平常帯の始まりより後に作られたロググループを `successor_candidates` に添える (規則だけで選ぶ。重大度は変えない) (`source_volume_drop`。0135 の 3 段目) | 採用 |
| [0139](0139-config-ignored-lines.md) | 設定に書いてあるが読み込みが使わない行 (キーが null の行、ソースの kind が読まない項目) を、`config check` (行ごと) と run (1 行) の warn (`CONFIG_IGNORED`) で知らせる。読み込みは止めない (段 A)。誤りに上げるかは各社の設定を確かめてから別に決める。kind と項目の対応は型のタグ `kinds` に書く | 採用 |
| [0140](0140-login-waf-risk.md) | WAF の ATP が漏れたパスワードの印を付けたログインの POST を、同じ送り元・近い時刻のアプリのログインの成功と結ぶ (`login_waf_risk`、毎時)。結べただけ・パスワードの変更だけは low。後 60 分の中にメール・連携・口座の変更、送信の重なり、別の送り元からの変更、アカウントの変更の後の確かめのリンクがあれば high (アカウントの変更だけの重大度は設定)。退会は件数だけで、要求の数か窓の中の同じ送り元のほかの利用者で high。材料は今の `signup_waf` のクエリとクエリ A の部品の行で、Logs Insights の読みは増やさない | 採用 |
| [0141](0141-waf-rule-shift.md) | WAF の終了ルールごとの時の数を、同じ UTC の時の中央値と比べる (`waf_rule_shift`、毎時)。増え・減り・両方の向きと重大度はルールごとに設定で書く (同じルールを向きを変えて 2 行書ける。`since` で平常を数え直せる)。減りは読み終えた時の 0 も数え、行数の上限で切れた時は判定しない。材料は今の `waf_lines` の時の部品の行で、Logs Insights の読みは増やさない | 採用 |
| [0142](0142-waf-collateral.md) | WAF の巻き添えを数える (`waf_collateral`、毎時): 止めてはいけない入口 (メソッドとパス)・ラベル (確かめ済みのクローラーなど)・セッションの Cookie を持つ要求が、BLOCK・CAPTCHA・Challenge に当たった数。CAPTCHA・Challenge は同じ日に解けなかった送り元で数える (ラベルは出した数)。ログイン中は Cookie の名前かヘッダーの有無だけで推定し (国で絞れる)、値は出さない。材料は今のクエリの時の部品の行で、Logs Insights の読みは増やさない | 採用 |
| [0144](0144-user-watch.md) | 決めた利用者 (運営の人) の要求を時ごとに見張る (`user_watch`、毎時)。国外の送り元 (国を引けない送り元は分からないとして分ける) と、利用者ごとの閾値を超えた要求の数を知らせる。通った書き込みは閾値を書いたときだけ。材料はクエリ A の部品の行で、読みも権限も増やさない。退会・削除・書き出しをパスで分けるのは今はしない | 採用 |
| [0145](0145-endpoint-error-spike.md) | 大事な入口の束の 5xx の急増を数える (`endpoint_error_spike`)。`endpoint_denied_spike` と同じソースと束・同じ窓と平常帯で、拒否とは別の系列。知らせには件数と送り元の数を両方。束ごとに min_count と重大度を上書きでき、新しいステータスは平常帯がそろってから。多くの束の 5xx は 1 つにまとめる。材料は今のクエリ B で、5xx の行は並びの最後にし、読みは増やさない | 採用 |
| [0146](0146-user-watch-waf-actions.md) | 見張る利用者の操作 (退会・削除・書き出しなど、名前を付けた種類) を、WAF のログの入口の数と同じ時・同じ送り元で結んで数える (`user_watch.waf_actions`)。材料は今の `signup_waf` のクエリで、権限も読みも A の字数も増やさない。共有の送り元は印を出し、重大度は下げない。`max_total` で入口の全体の数でも鳴らせる。0144 の「送り元を残さない」を、書いたときだけ期限つきで変える | 採用 |
| [0147](0147-hourly-evaluates-previous-day.md) | 日の値を読む hourly のチェックは、いつも前の日も評価する (`hourlyDates`)。前の日の終わりの時は次の日の run が収集するため。部品の読みも前の日の欠けた時を埋める。二重に知らせないのは差分判定、前の日の注記は出さない。24 時間を超える遅れは日次が知らせる | 採用 |
| [0148](0148-login-signup-stop.md) | ログイン・登録の成功が止まった・急に減ったことを知らせる (`login_signup_stop`、毎時)。クエリ A・B の部品の行から時ごと・手段ごとの成功の数を残し、同じ時刻と同じ曜日の中央値の小さいほうと比べる。少ない時刻は、平常の合計が下限に届くまで窓を延ばして比べる。Logs Insights の読みも権限も増やさない。まず値を残すだけで始め、誤報を数えてから、止まり・急減の順に判定を有効にする | 採用 (段 1 から) |
| [0149](0149-service-linked-read-low.md) | `unused_region_activity` で、AWS のサービスリンクロールの成功した読み取り (API の名前が設定の `service_linked_read_prefixes` の語で始まる) だけなら high でなく low にする。既定は持たず、雛形に List・Describe・Get を書く。人と普通のロール、ほかの名前、計算資源の作成は下げない。後から来た書き込みは high で出直す (証拠に `write_through` を足す) | 採用 |
| [0150](0150-reset-contention.md) | 再設定の後の乗っ取りを、印の強弱でなく「アカウントの取り合い」(別の場所からのログインの失敗か別の再設定) と「別の場所からのアカウントの変更」で見る (`user_inactive_access.contention`)。取り合いと変更・退会、別の場所からの変更は high、取り合いと送信だけは medium、ほかは日次の件数と一覧にし、`no_link`・`update_repeat` は急増だけ知らせる。匿名の出口と `reset_many` は今のまま。書かない設定は変わらない。Logs Insights の読みは増やさない | 採用 |
| [0151](0151-write-repeat.md) | ログインした利用者の、同じ書き込みの口 (メソッド + 形を整えたパス) のくり返しを、口を先に書かずに拾う (`write_repeat`)。クエリ A の結果に口の軸と 3 つの列を足すだけで、問い合わせを足さない。1 人のくり返し (`one_subject`) は件数の線と口ごとの平常帯で medium・high、対象が散っていれば low。多くの利用者のくり返し (`many_subjects`) は high (散っていても下げない)。線を超えた日は平常帯から外し、半分以上の日で超えた口は新しいふだんにする。`sources` を書かなければ動かない | 採用 |
| [0152](0152-long-activity.md) | 1 人の利用者の書き込みが、人には続けられない長さで続く動きを拾う (`long_activity`)。1 時間 (UTC) に `active_writes` (20) 回以上の通った書き込みが `min_hours` (6) 以上続いたら high。クエリ A が今も数えている通った書き込みを使い、問い合わせも文も変えない。Key は利用者と連続の始まりで、伸びても変わらない。読んでいない時・切れた時は連続を切り、注記する。`sources` を書かなければ動かない | 採用 |
| [0153](0153-named-endpoints.md) | アプリの口 (メソッドとパス) を最上位の `endpoints`・`endpoint_groups` に名前を付けて 1 回だけ書き、検査は行 (名前だけか `{ use, 上書き }`) で引く。値を継ぐ層は「検査の値 → 検査の行」の 2 つだけにし、周期ごとの上書き (`profiles.<周期>.overrides`) を無くす。1 つの要求は上から最初に当たった 1 行だけ。手前のログで見えるメソッドは `front_methods` に書く。sign-in の口に既定を持たない。読み込みの段で名前を内部の形に開き、クエリの文は変えない。`arata config show endpoints` で効いている値と書いた場所を出す。古い書き方は誤りにし、設定と `profiles` のスキーマの版を 2 に上げる | 採用 |
| [0154](0154-write-subjects.md) | `write_repeat`・`long_activity` を、送り元 (IP) の単位でも数える (`subjects`。既定 `[user]` で、書かなければ何も変わらない)。`ip` は利用者の番号の無い書き込みだけを数え、IP はそのまま出す (IPv6 は /64。利用者の番号と IP の組は作らない)。利用者を読むソースはクエリ A の filter を広げるだけ、利用者を読まない `request_lines` のソースは毎時の短い問い合わせを 1 本足す (`yields: http_user_activity` なら、その 1 本だけ)。同じロググループを `IncomingLogEvents` で見るソースは、量の急落を 1 つだけ知らせる | 採用 |
| [0155](0155-part-mark-definition.md) | 口の設定の並びを変えた後に、貯めた時の部品を別の口に数えない (`endpoint_denied_spike`・`endpoint_error_spike`・`endpoint_abuse`)。部品に印の定義を残し、違う・無い部品は数えずに読み直す (多くて前の日の頭から)。読み直した日は、値の無い窓に 0 を書く。1 回の読み直しは 2 GB までで、超えるなら止めて `PARTS_REREAD_LIMITED` を出し、残りは次の回が読む | 採用 |
| [0156](0156-ecs-scheduled-task.md) | 定時の実行を、AWS の中の ECS (Fargate) の「時刻ごとに立ち上がって終わる、専用のロールのタスク」で動かすひな形を配る (`deploy/ecs`)。arata・aratam は変えず、シェルが順に流す。報告は実行の番号ごとに別の置き場へ写し、合図 (SQS) には件数と重さだけを入れる。止まったことには GitHub Actions が外から気づく。0102 の CodeBuild を置き換える | 採用 |
| [0157](0157-collateral-session-noise.md) | `waf_collateral` の session の誤報を減らす: 画面ではない自動の要求 (`session.exclude_paths`。既定はアイコンと `/.well-known/*`) を数えず、CAPTCHA・Challenge は別のパスで解いた送り元も解けたとみなす。除いた数は報告と注記に残す。0142 の 2 節の一部を置き換える | 採用 |
| [0158](0158-collateral-signed-in-users.md) | `waf_collateral` の session で、止めた送り元にログイン中の人がいたかを、すでにある `ip_user_days` から数えて知らせに添える (`session.signed_in`)。いなかった分を除くと線を超えない時に重大度を 1 段下げるかは、設定で選ぶ (`absent`。既定は下げない)。分からない時は下げない | 採用 |
| [0159](0159-collateral-grown-hours.md) | 未対応の `waf_collateral` に同じ日の別の時が増えたら、その時の数を data の `by_hour` に足す。前から在る時の数・分類・重大度は変えず、知らせは増やさない。0103 の still_open の data の決まりに例外を足す | 採用 |
| [0160](0160-relogin-first-passed.md) | `relogin` の「入り直しの後」を、行の最初の要求でなく、通った要求の最初の時刻で決める。ロック中に古い token で一度拒まれてから入り直した本人が critical に残る誤報を無くす。クエリ A に列を 1 つ足す (`relogin` を書いたソースだけ)。0123 の一部を置き換える | 採用 |
| [0161](0161-grown-hours-other-checks.md) | 未対応の指摘に同じ日の別の時の数を足す決まり (0159) を、`waf_rule_shift`・`waf_label_spike`・`user_watch`・`write_repeat` と `signup_burst` の方法の偏りに広げる。足し方は観測が持ち、見出しは最初の知らせと同じ関数で作る | 採用 |
| [0162](0162-source-hour-gap.md) | ログの一部が欠けた時間を、その回の報告で「見えていない」と出す (`source_hour_gap`。hourly、event 型)。読んだ部品 (1 時間か 15 分) の数を、同じ時刻の平常 (直近 14 日と同じ曜日 4 週の中央値の小さいほう) と比べ、30% 以下を欠けた部品、5% 以下を止まった部品とする。欠けた部品は重大度の下限に関係なく `coverage.hours_suspect` に出し、判定は止めない。合わせて 60 分以上の欠けを指摘にし (Key はソースと欠けの始まり)、止まった 60 分か、ほかのソースが平常なのに 2 時間続く減りで high。ログを引かず、今ある部品の行から作る日の値だけを読む (問い合わせは増えない)。部品は読み直さないので、遅れて届いた行では指摘を消さない |
| [0163](0163-login-followup.md) | 怪しいログインの後に重い操作が続いた事を知らせる (`login_followup`)。印 (強・中・弱) と操作の組で重さを決め、中の印 1 つでは high にしない。「いつもの送り元」は利用者 × 回線の会社 × 端末の形の表 (`user_sources`) で覚え、指摘にしたログインの会社は止める。クエリ A の文も本数も変えない。あわせて、下限より下で捨てた観測を報告の `deferred_items` に載せる | 採用 |
| [0164](0164-hourly-id-enumeration.md) | 番号を替えた読みを毎時に判定する (`user_id_enumeration.hourly`)。時の部品の異なりの数を、下限 (最大) と上限 (和) で見る。query の番号は、設定に書いた口の、書いた名前の値だけを数え、値は保存も報告もしない | 採用 (3 節の `query_ids` は 0169 で置き換え) |
| [0165](0165-payment-probe.md) | カード・支払いの試しを、確定へ進まないくり返しで見る (`payment_probe`)。短い窓の件数は、部品の最初と最後の時刻から下限と上限で出す。確定の有無が決まるまでは保留する。読みは増やさない | 採用 |
| [0166](0166-watchlist.md) | 「型 + 対象 + 期限」の見張りと例外を、ストアの隣の 1 つのファイルで渡す (`watchlist`)。読めない時は、見張りは前の内容を期限まで使い、例外は効かせず、high で知らせる | 採用 |
| [0167](0167-ecs-overlap-and-base.md) | ECS のタスクは、先に始まった同じ family の回が残っていれば、待たずに飛ばす (`createdAt`、同時刻なら ARN の順。調べられなければ流す)。続けて飛んだ回数を残し、決めた回数ごとに失敗として知らせる。クラスター・ECR・セキュリティグループの土台のテンプレートを任意で配り、外からの見張りは hourly の印も見る。0156 に足す | 採用 |
| [0168](0168-trial-checks.md) | 新しい検査を「試し」で始められるようにする (`profiles.<名前>.trial`)。判定と表の育ちはふだんどおりで、指摘の記録・報告・通知をせず、報告に数と Key だけを出す。event 型だけ。外すのは人 | 採用 |
| [0169](0169-query-ids.md) | query の番号は、設定に書いた口の、書いた名前の値だけを `signup_waf` で読み、部品に置く前に送り元ごとの異なりの数にして捨てる (`user_id_enumeration.query_ids`)。重大度は medium だけ。「クエリ文字列は引かない」の例外 | 採用 |
| [0170](0170-action-surge.md) | 同じ重い操作をした異なる利用者の数を、窓ごとに数えて平常帯と比べる (`action_surge`)。人数は下限と上限で出し、下限が線に届いた時だけ知らせる。何日も続く時は、まだ数えていない人だけで届いた日に 2 件目を出す。読みは増やさない | 採用 |
| [0171](0171-login-alone.md) | 印の重なったログインを、操作が無くても知らせる (`login_followup.alone`)。組は設定に 1 行ずつ書き、既定は無い。操作との組とは別の Key にして、後で操作が始まればもう 1 件で知らせる。読みは増やさない | 採用 |
| [0172](0172-login-reset.md) | パスワードの再設定の成功も、怪しいログインと同じに起点にする (`login_followup.reset`)。忘れただけの本人に付く印は数えず、再設定の要求そのものは操作に数えない。Key は別で、止めた会社を再設定では外さない。既定は書かない | 採用 |
| [0173](0173-action-surge-marked-users.md) | `action_surge` の指摘に、数えた人のうち怪しいログインの印のある人・無い人・分からない人の数を添える。印は `login_followup` の判定で決め、重大度・Key・線は変えない。数えられない時は理由を出す | 採用 |
| [0174](0174-new-account-activity.md) | 登録したての利用者が、出金・送信・カードの登録などを早すぎる時期にした事を知らせる (`new_account_activity`)。時間と回数は操作ごとに書き、既定は無い。1 日に開く数は重大度ごとに上限を置き、high が超えた分は 1 件にまとめて出す。読みは増やさない | 採用 |
| [0175](0175-new-account-cluster.md) | 同じ送り元 (IPv4 は番地、IPv6 は /64) から短い間に何人も登録した集まりでは、`new_account_activity` の線を、操作ごとに書いた回数 (`cluster_min_count`) まで下げる。届いた時刻は、集まりが成り立った時刻と、下げた線に届いた時刻の遅いほう。中継の出口・`shared_sources`・`source_ips` では使わない | 採用 |
| [0176](0176-signup-total-surge.md) | 登録の全体の急な増えを知らせる (`signup_burst.total_surge`)。窓の数を、同じ時刻の 14 日と同じ曜日の 4 週の中央値の大きいほうと比べる。medium だけで、既定は無い |
| [0177](0177-login-proxy-label.md) | WAF のラベルの踏み台の回線の印を、怪しいログインの弱い印にする (`login_followup` の `proxy_label`)。ラベルは完全一致か `:` 止めの前の部分の一致で、広すぎる行は誤り。再設定は口を書いた時だけ。既定は無い | 採用 |
| [0178](0178-waf-rule-expect.md) | WAF のルールが、想定と違う物を止めた・止めるはずの物を通した事を知らせる (`waf_rule_expect`)。止めてよい形と、通ってはいけない形を人が書く。全行を読むクエリに数の列を足すだけで、本数と読む量は増えない。既定は無い | 採用 |
| [0179](0179-signup-total-foreign-share.md) | 登録の全体の急な増えに、国外からの登録の数と割合を添える (`signup_burst.total_surge.countries`)。知らせるかどうかは変えない。すでに残してある登録の送り元だけを使い、ほかは「分からない」と出す | 採用 |
| [0180](0180-waf-change.md) | WAF の中身の変更を知らせる (`defense_evasion.waf`)。外した・弱めた・変えた・IP の一覧の 4 つに分け、重大度は人が書く。前の変更は lockToken で探して比べ、比べられなければ「分からない」と出す。既定は無く、書いた監査だけが記録を残す | 採用 |
| [0181](0181-probe-hits.md) | 機密のパスを探す要求に、アプリが成功の応答を返した事を知らせる (`probe_paths.hits`)。今のクエリが返して捨てていた行を使うので、クエリも読む量も増えない。1 件でも知らせ、切れた日は「分からない」と出す。既定は無い | 採用 |
| [0182](0182-unread-required-detail.md) | CloudTrail の記録で、API が必ず送らせる値を読めなかった時に、操作ごとの件数を注記に出す。表に入れるのは文書で必須の値だけ。通知はしない | 採用 |
| [0183](0183-page-harvest.md) | 1 つの送り元が公開の画面を短い間に大量に読んだ事を知らせる (`page_harvest`)。毎時のクエリは足さず、今ある度数の部品で線に届きうる時間だけを、1 日の上限まで引き直す。medium まで。引けなかった時間は「分からない」と出す。既定は無い | 採用 |
| [0184](0184-cloudfront-waf-detached.md) | CloudFront の配信から WebACL が外れた事・替わった事を知らせる (`defense_evasion.waf`)。`UpdateDistribution` は前の変更と比べ、版の印 (eTag) でつながらなければ 90 日の最後の記録と比べる。読めない・順が決まらない時は「分からない」と出す。読む量も権限も増えない | 採用 |
| [0185](0185-refresh-finding-numbers.md) | 後の窓のほうが重い時、指摘の数を新しくする (`endpoint_denied_spike`・`user_multi_source`・`signup_burst`・`long_activity` など)。無くなった印は `earlier_values` に残す。片付けた指摘の数も直す。知らせは増えない | 採用 |
| [0186](0186-benign-writes.md) | 正規の一括の作業と言える critical を high に下げる (`user_multi_source.benign_writes`)。印が N だけ・重なりが会社の数だけで、通った書き込みが設定に書いた口だけのとき。1 つでも外れるか分からなければ critical のまま | 採用 |
| [0187](0187-partial-hours.md) | 途中まで読んだ時の数に印 (`partial`) を付け、読み終えるまで新しくする (`write_repeat`・`user_watch`・`signup_burst` の方法)。15 分の部品で読んだ時だけで、1 時間の部品では何も変わらない | 採用 |
| [0188](0188-drop-old-config-forms.md) | 古い設定の書き方を受けない (Incoming Webhook・ソースの `region`・`slack.details`・`audit_account` の書き忘れ)。空の行でも誤りにし、消す行と書く行を出す。設定の形を変える時は、今ある監査に当て終えるまでを 1 つの仕事にする | 採用 |
| [0189](0189-ingest-lag.md) | ログの行が届くまでの遅れの最大を、時の部品ごとに 1 列で測る (`ingest_lag_max`)。報告の `coverage.ingest_lag` に出し、待つ時間 (`ingest_delay`) の半分以上なら注記を書く。拾い直しはしない。読み終えた部品は読み直さない | 採用 |
| [0190](0190-early-waf-quarters.md) | `parts: 15m` の wafv2 のソースで、終わっていない時の `waf_lines` と (`waf_collateral` に入口か session がある時の) `waf_blocks` を 15 分ずつ先に読む。時が終わったら 1 時間の部品にまとめる。減りと CAPTCHA・Challenge は読み終えるまで待つ | 採用 |
| [0191](0191-runner-environment-only.md) | 実行用ロールのひな形は GitHub の environment だけを受ける。`GitHubEnvironment` は必須にし、ブランチの `sub` と `KeepBranchSubject` を消す | 採用 |
| [0192](0192-new-source-denied-origin.md) | `principal_new_source` は、拒否が新しい送信元から出た時だけ high にする。全部いつもの送信元からなら上げず、送信元が分からなければ high のまま | 採用 |
