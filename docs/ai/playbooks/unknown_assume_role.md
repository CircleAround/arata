# unknown_assume_role: 既知リストに無い主体の AssumeRole

## この指摘の意味

allowlist に無い主体 (呼び出し元) が IAM ロールを引き受けた、または引き受けようとした (hourly、high。同じ組の引き受けが全部断られたときは medium)。
AWS のサービス主体 (EC2・Lambda などのインスタンスロール) は対象外。OIDC での引き受け (`AssumeRoleWithWebIdentity`。CI など) も対象外で、oidc_assume_role が見る。

### 呼び出し元がアカウントしか分からないとき (`caller_identity: account_only`)

引き受けられた側 (ロールのあるアカウント) の CloudTrail には、呼び出し元のアカウント ID しか残らない。相手のどの主体 (IAM ユーザー・ロール・CI) かは記録に無い。

- 見出しは「既知リストに無い外部アカウント 111122223333 (呼び出した主体は記録に無い) が自アカウントのロール Admin を 3 回引き受け (内向き、MFA 不明)」
- `caller` と Key の `arn:aws:iam::111122223333:root` は**アカウントそのもの**を指す ARN (承認・ack との一致のため変えていない)。
  **相手のルートユーザーが使われたことを表さない**。正規の CI や SaaS のロールの引き受けも同じ形になる
- 「外部アカウント 111122223333」と書く。「111122223333 の root」「ルートユーザーから」と書かず、ルートユーザーの利用を理由に緊急度を上げない
- どの主体だったかは相手のアカウントの CloudTrail にある。相手の管理者に時刻 (`first_time`〜`last_time`) とロール (`role_arn`) を伝えて確かめてもらう

断られた AssumeRole の記録には引き受け先の項目が無い (`role_identity`)。`error_message`: 引き受け先は記録のエラーの文から arata が取った (呼び出した側が指定した値で、実在するとは限らない)。`not_recorded`: 引き受け先は記録に無い (`role_arn` は空、`direction` は無い)。**`caller` は呼び出し元で、引き受け先ではない**。「外部アカウントのロール」と書かず、引き受け先は CloudTrail の記録の `errorMessage` を人に読んでもらう

見出しの末尾の括弧に、引き受けの**向き**と **MFA** が規則で書かれる。向きを自分で推測しない・書き換えない。

- **外向き** (`direction: outbound`): 監査対象のアカウント (自アカウント) の主体が、**別のアカウントのロール**を引き受けた。
  例「既知リストに無い自アカウントの user/alice が外部アカウント 111122223333 のロール partner-admin を 1 回引き受け (外向き、MFA あり)」。
  外部の主体が自アカウントに入ったのではない。危ないのは「自アカウントの主体 (の認証情報) が、知らない外部アカウントで使われた」こと
- **内向き** (`direction: inbound`): 別のアカウントの主体が、**自アカウントのロール**を引き受けた。自アカウントのロールの権限が外部に渡っている
- **内部** (`direction: internal`): 呼び出し元もロールも自アカウント
- 向きが書かれていない (`direction` が無い): 記録から決められなかった。`caller` と `role_arn` のアカウント ID を読み、どちらが自アカウントかを人に確かめる。推測で向きを書かない
- **MFA** (`mfa`): `true` (あり)・`false` (なし)・`unknown` (不明。記録に MFA の項目が無い。**「なし」ではない**)・`mixed` (イベントによって違う)
- **既知の行き先** (allowlist の `assume_destinations`): 外向き・行き先が既知・MFA ありの引き受けは high にならず、行き先ごとの info の行(Key `known-destination:<アカウント>`) に件数が残る。通常業務の記録で、対応は要らない
- `destination_status` がある finding は、行き先は既知だが MFA ありと確かめられない (`approved`) か期限切れ (`expired`)。「既知だから問題ない」と書かない
- **既知の組** (allowlist の `assume_pairs`。ADR 0120): 内部で呼び出し元とロールが組に当たる引き受け (MFA を求める組なら MFA あり) は high にならず、呼び出し元ごとの info の行 (Key `known-pair:<呼び出し元の ARN>`。data の `pair_caller`・`roles`・`count`) に件数が残る (対応は要らない)。組は呼び出し元を承認しないので、その人のほかのロールとほかのチェックは今までどおり出る。内向きは `caller_account` の組 (ADR 0121。行は `known-inbound-pair:<アカウント>`)。`pair_status` がある finding は、組は既知だが MFA ありと確かめられない (`mfa_required`) か期限切れ (`expired`)。「既知だから問題ない」と書かない

- Key は `<呼び出し元 ARN>-><引き受けたロール ARN>`
- data: `caller`、`caller_kind`、`caller_identity` (`account_only` のときだけ)、`role_arn` (引き受け先が記録に無いときは空)、`role_identity` (`error_message` / `not_recorded`。引き受け先を記録の roleArn・resources から取れなかったときだけ)、`direction`・`caller_account`・`role_account` (向きが決まったとき)、`mfa`、`external_account` (そのときのアカウント ID)、`allowlist_status` (unknown / expired)、`count`、`ips`、`event_names` (AssumeRole / AssumeRoleWithSAML など)、
  `has_errors` (失敗した引き受けを含む)、`invoked_by` (送信元の IP が無く、AWS のサービス経由のとき。コンソールのスイッチロールなど)、`destination_status` / `pair_status` (行き先・組が既知リストにあるのに報告したときだけ。上)
- `ips` が無いのは、記録の送信元が AWS のサービス名で IP が無いとき (収集で落としているのではない)
- GitHub の OIDC から来たセッション (`oidc_origins`。ADR 0081): 呼び出し側のセッションを 1 段目の `AssumeRoleWithWebIdentity` までキーの一致でたどれたら、1 段目の `repo`・`ref` / `environment`・`run_id`・`assumed_at`・`chain_depth` が付く (たどれない理由は `oidc_origin_unmatched`)。
  **手がかりであって証拠ではない**。`run_id` はふつう無い (今の configure-aws-credentials は userAgent に入れない)。実行は `repo` の Actions の一覧から `environment` / `ref` と `assumed_at` で人に探してもらう。読み方は `arata help ai playbook oidc_assume_role`

## まず確かめること

1. `arata review --format json` で、同じ呼び出し元の new_principal・access_denied・iam_changes を探す。同じ呼び出し元ならまとめて 1 つの話として書く
2. 呼び出し元が何者か: 自アカウントの IAM ユーザー / ロール、外部アカウント (SaaS 連携・自社の別アカウント)、SAML
3. 引き受けたロールの信頼ポリシー: `aws iam get-role --role-name <ロール名> --query Role.AssumeRolePolicyDocument` (コンソールは IAM > ロール > 対象 > 信頼関係)。Principal に何が書かれているか、`sts:ExternalId` などの条件があるか
4. `allowlist_status: expired` なら、以前承認した主体の期限切れ。期限の延長でよいかを確かめる
5. `has_errors` があれば引き受けは失敗している (信頼ポリシーで拒否)。全部が断られたなら medium、成功が混ざれば high。どれが成功したかは CloudTrail で確かめる:
   `aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=AssumeRole --start-time <first_time> --end-time <last_time>`
6. 引き受けた後の操作: AssumeRole のイベントの `responseElements.credentials.accessKeyId` (一時キー) で
   `aws cloudtrail lookup-events --lookup-attributes AttributeKey=AccessKeyId,AttributeValue=<一時キー>` を引く
7. 外部アカウントなら、その ID が SaaS の公式ドキュメントに載っている ID か、自社の別アカウントかを確かめる

### 外向き (outbound) のとき

1. 引き受けたのは外部アカウントのロール。自アカウントから `aws iam get-role` で信頼ポリシーは見られない。相手のアカウント ID (`role_account`) が何者か(自社の別アカウント、委託先、SaaS) を人に確かめる。知らないアカウントなら要対応
2. 呼び出し元 (`caller`) に `sts:AssumeRole` を許しているポリシーを確かめる: `aws iam list-attached-user-policies --user-name <名前>` / `aws iam list-user-policies --user-name <名前>` (ロールなら `list-attached-role-policies` / `list-role-policies`)。Resource が `*` なら、どのアカウントのロールでも引き受けられる
3. 引き受けた後の操作は**相手のアカウントの CloudTrail** に記録される。自アカウントの記録には出ない。相手のアカウントの管理者に確かめてもらう
4. `mfa` が `false` / `unknown` で、送信元 (`ips`) が業務の場所と合わないなら、呼び出し元のアクセスキー・パスワードの漏えいを疑う:
   `aws iam list-access-keys --user-name <名前>` と、同じ呼び出し元の他の finding (new_principal・principal_new_source・access_denied)

### 内部 (internal) のとき

1. 呼び出し元もロールも自アカウント。ロールの信頼ポリシー (上の 3) の Principal がアカウント全体 (`arn:aws:iam::<自アカウント>:root`) なら、`sts:AssumeRole` を持つ自アカウントの主体は誰でも引き受けられる
2. 決まった人が決まったロールを繰り返し引き受ける形か (同じ `caller` の過去の finding は `arata review --status open,acked,resolved --format json`。CDK の bootstrap のロール `cdk-hnb659fds-*-role-<アカウント>-<リージョン>` は `cdk deploy` のたびに引き受けられる)。そうなら下の「対処の選択肢」の 4

### 内向き (inbound) のとき

1. 引き受けられたのは自アカウントのロール。信頼ポリシー (上の 3) の Principal に相手のアカウント (`caller_account` / `external_account`) が書かれているか、`sts:ExternalId` や `aws:MultiFactorAuthPresent` の条件があるか
2. 相手のアカウント ID が SaaS の公式ドキュメントに載っている ID か、自社の別アカウントかを確かめる (上の 7)
3. 引き受けた後の操作は**自アカウントの CloudTrail** に記録される (上の 6 の一時キーで引く)。ロールに付いた権限: `aws iam list-attached-role-policies --role-name <ロール名>`
4. `mfa` はロール側の記録では `unknown` になりやすい (呼び出し元のセッションの情報が載らない)。MFA を必須にしたいなら信頼ポリシーの条件で守る

## 判断の分かれ目

- **正規の可能性が高い**: 社員の switch role、委託先・SaaS の公開されたアカウント ID からの引き受けで、操作が役割と合う
- **要対応**: 知らない外部アカウント、信頼ポリシーが広い (Principal が `*` やアカウント全体で条件が無い)、引き受けた後に IAM の変更・秘匿値の読み取り・大量の拒否がある、送信元が業務の場所と合わない
- 失敗だけ (`has_errors` で成功なし) は、引き受けられてはいないが、誰かが信頼関係を探っている兆候。信頼ポリシーの確認を勧める

## 対処の選択肢

緊急度の順。封じ込めと設定の変更は**人が判断して実行する**。LLM は提案まで。

1. **封じ込め** (侵害の疑い): ロールの信頼ポリシーから不審な主体を外す。発行済みのセッションは IAM > ロール > 対象の `Revoke sessions` で失効できる(`AWSRevokeOlderSessions` のインラインポリシーが付き、それより前に発行されたセッションを拒否する)
   外向きのときは、自アカウントで止められるのは呼び出し元だけ (呼び出し元のアクセスキーの無効化、`sts:AssumeRole` の権限を絞る)。外部アカウントのロールのセッションは相手の管理者が失効する
2. **承認**: 正規なら `arata approve <id> --note "<理由>"` を人に提案する。`caller_identity: account_only` の finding は `account:` で承認される。期限付きの委託は `--expires`。基準は `arata help ai approve`
3. **行き先を既知にする**: 外向きで `mfa: true`、受託先などへの通常業務なら `arata approve <id> --destination --note "<理由>"` を人に提案する(呼び出し元は承認されない。基準は `arata help ai approve`)。expected_denied は対象外
4. **組を既知にする**: 内部で決まった人が決まったロールを繰り返し引き受ける通常業務なら、allowlist.yaml の `assume_pairs` に組を書く PR を人に提案する (`arata approve` は組を書かない。呼び出し元は承認されず、ほかのロールは high のまま。基準は `arata help ai approve`)。CDK の例: `{ caller: "arn:aws:iam::123456789012:user/alice", roles: ["cdk-hnb659fds-deploy-role-123456789012-*", "cdk-hnb659fds-file-publishing-role-123456789012-*", "cdk-hnb659fds-lookup-role-123456789012-*"], require_mfa: false, note: cdk deploy のたびに bootstrap のロールを引き受ける }` (長期のアクセスキーでの `cdk deploy` は `mfa: unknown` になるので `require_mfa: false`。MFA が記録に残る使い方なら true)。内向きで決まったロールへのスイッチロールなら、`account:` でなく `caller_account: "111122223333"` の組 (ロール側の記録に MFA は残らないので `require_mfa: false`。MFA は信頼ポリシーで求める)
5. **片付け**: 片付けは下の「片付け」の節。承認したくないが当面続くもの (移行期間など) は、期日を決めて snooze。ack はできない
6. **設定の修正**: SaaS 連携の信頼ポリシーに `sts:ExternalId` の条件を付ける、Principal をアカウント全体ではなく特定のロールにする

## 片付け

| 重大度 | 上がる余地 | 許す操作 |
|---|---|---|
| high・info | なし | approve・snooze・resolve |
| medium | あり | approve・snooze・resolve |

上がる余地は、同じ Key のまま、より重い重大度で観測されうるか。ack を許すのは余地のある行だけ (ack 中に出直すのは重大度が上がったときだけ)。このチェックは event 型 (観測されなくても解消にならない)。 証拠 (ADR 0103): 重大度・Fingerprint の部分・最後の記録の時刻 (`through`)・日。片付けの後は、片付けた時点に無い証拠でだけ新規として出直す。開いている間の同じ重大度での増加は通知しない。

- approve: 正規の呼び出し元なら approve (外向きで MFA ありの通常業務なら `--destination`。内部・内向きの決まった組なら approve ではなく `assume_pairs` を書く PR)。基準は `arata help ai approve`。info の行 (`known-destination:`・`known-pair:`・`known-inbound-pair:`) は approve できない (resolve か、そのまま。行き先・組が既知リストから外れれば arata が解消する)
- snooze: 承認したくないが当面続くもの (移行期間など) は、期日を決めて
- resolve: 終わった 1 回の引き受け (調べて説明がついたもの)。同じ組がまた起きれば新規として報告される。medium は全部が断られた引き受けで、断られた試行だと確かめたら resolve でよい (同じ組の成功が加われば high で出直す)
- 表で許さない ack は arata が止める (`ACK_REFUSED`)。終わった出来事だと確かめたうえでどうしても ack するなら、人が `--force --reason "<理由>"` を付ける (記録に force が残り、週次の報告に出る)。LLM は `--force` を提案しない

## やってはいけないこと

- 外部アカウント ID を確かめずに `account:` で承認を提案しない (そのアカウントの全主体を通すことになる)
- 信頼ポリシーの変更やセッションの失効を LLM が実行しない
- 「外部アカウント NNN」を自アカウントのルートユーザーの利用 (root_usage) と混同しない
- `caller_identity: account_only` の呼び出し元を「NNN の root」「ルートユーザー」と書かない (その証拠は記録に無い)
- 向きを逆に書かない。外向き (自アカウントの主体が外部のロールを引き受けた) を「外部の主体が自アカウントのロールを引き受けた」と要約しない。見出しの括弧と `direction` のとおりに書く
- `mfa: unknown` を「MFA なし」と書かない
- 内部の決まった組を止めるために呼び出し元を承認しない (その人のすべての引き受けと、new_principal・iam_changes などまで止まる)。組は `assume_pairs` に書く。`roles` を `*` にしない (書けない)
- 外向きを止めるために呼び出し元を承認しない (知らないアカウントへの引き受けまで止まる)。行き先が何者か確かめずに `--destination` を提案しない
- `oidc_origins` があることや、既知のリポジトリ・environment から来たことだけを理由に、片付けたり「CI の正規の操作」と書いたりしない (`run_id` は呼ぶ側が書ける。ADR 0081)

## 関連する事例

公開の事例で、このチェックが当たる段階 (一覧と読み方は `arata help ai threats`)。指摘がその攻撃だと断定する材料ではない。

- `arata help ai threats wfx-loot-2026-11`: CI のロールから別のロールへ乗り移る段階と、開かれたロールを外のアカウントから引き受ける段階 (前者は出典がスクリプトの機能として書く。呼び出し元が承認済みなら出ない)
