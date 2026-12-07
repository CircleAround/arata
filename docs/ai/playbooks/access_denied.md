# access_denied: 拒否された API 呼び出しの急増

## この指摘の意味

主体ごとの拒否された API 呼び出しが、その主体自身の平常帯を超えた (daily。種類が多い `breadth` は medium、さらに多ければ high。件数の多い `volume` は medium)。
`breadth` は権限の列挙 (盗んだ認証情報で何ができるかを探る) の兆候、`volume` は権限の足りないアプリの繰り返しのことが多い。
allowlist で承認済みの主体でも出る (承認は「居ること」を認めるもので、権限を探ってよいという意味ではない)。

- Key は主体の ARN。サービス主体とルートは対象外
- サービスリンクロール (ARN が `:role/aws-service-role/` を含む) は数えない (AWS が権限を決める仕様由来のノイズで、利用者は直せないため)
- data: `principal`、`principal_kind`、`allowlist_status`、`external_account`・`principal_identity` (`account_only`。主体がアカウントしか分からない。ルートユーザーの利用ではない)、`threshold` (`breadth` / `volume`)、`distinct_apis`、`count`、
  `apis` (件数の多い順に最大 10。`iam:ListUsers × 3`)、`error_codes`、`ips`、`baseline_median_count` / `baseline_median_distinct` (CloudTrail を収集した日だけの中央値。ADR 0090)、`baseline_days_collected`、
  `expected_denied_excluded` (想定済みとして数えなかった件数)、`escalated_from_suppressed` (ack / snooze 中に重大度が上がった)

## まず確かめること

1. `threshold` と `apis` を見る。`iam:List*`・`iam:Get*`・`sts:GetCallerIdentity` に続いて多数のサービスの `List*` / `Describe*` が並ぶのは列挙の典型。
   同じ 1〜2 個の API だけが多いのは設定ミスのアプリの典型
2. `arata review --format json` で同じ主体の new_principal・unknown_assume_role・iam_changes (`denied` を含む) を探す
3. `ips` が業務の場所・CI・SaaS と整合するか。ふだんの送信元と違うなら認証情報の持ち出しの疑い
4. CloudTrail で拒否の中身を見る: 拒否されたイベントの `accessKeyId` で
   `aws cloudtrail lookup-events --lookup-attributes AttributeKey=AccessKeyId,AttributeValue=<キー>` を引き、成功した操作も含めて並べる (成功した書き込みがあれば重い)。
   IAM ユーザーなら `AttributeKey=Username,AttributeValue=<ユーザー名>` でもよい
5. 主体の権限 (`aws iam list-attached-role-policies` など) と、拒否された API が業務で必要なものかを照らす
6. `expected_denied_excluded` が多い主体は、想定内の拒否が既に除かれている (数に入っていない分があると書き添える)

## 判断の分かれ目

- **正規の可能性が高い**: `volume` で同じ API の繰り返し、デプロイ・アプリの変更の直後、送信元がいつもと同じ。
  IAM の Deny を意図して入れている主体 (監査・AI 用の調査ロールなど) の想定内の拒否
- **要対応**: `breadth`、特に high。送信元がいつもと違う、成功した書き込み・秘匿値の読み取りが混ざる、承認済みの SaaS の主体が列挙している (SaaS 側の侵害の疑い)

## 対処の選択肢

緊急度の順。封じ込めと設定の変更は**人が判断して実行する**。LLM は提案まで。

1. **封じ込め** (列挙で説明が付かない): IAM ユーザーならアクセスキーを無効化 (`aws iam update-access-key ... --status Inactive`)、ロールなら `Revoke sessions` と信頼ポリシーの見直し。
   外部アカウントの主体なら、そのアカウントを信頼しているロールの信頼ポリシーから外すことを検討する
2. **承認**: 主体の承認では止まらない。`--expected-denied` を付けない approve は拒否される
3. **expected_denied**: 想定内の拒否なら、主体 × API の単位で `arata approve <id> --expected-denied '<サービス:操作>' --note "<なぜ想定内か>"` を人に提案する。
   広い glob (`*:*`、`iam:*`) は列挙を隠すので勧めない。詳しくは `arata help ai approve` の「access_denied が鳴ったとき」
4. **片付け**: 片付けは下の「片付け」の節。権限の足りないバッチの修正待ちなどは snooze (medium なら ack も使える)
5. **設定の修正**: アプリに必要な権限を足す、不要な呼び出しをやめる (アプリ側の修正)

## 片付け

| 重大度 | 上がる余地 | 許す操作 |
|---|---|---|
| high | なし | approve・snooze・resolve |
| medium | あり | approve・ack・snooze・resolve |

上がる余地は、同じ Key のまま、より重い重大度で観測されうるか。ack を許すのは余地のある行だけ (ack 中に出直すのは重大度が上がったときだけ)。このチェックは event 型 (観測されなくても解消にならない)。 証拠 (ADR 0103): 重大度・Fingerprint の部分・最後の記録の時刻 (`through`)・日。片付けの後は、片付けた時点に無い証拠でだけ新規として出直す。開いている間の同じ重大度での増加は通知しない。

- approve: 想定内の拒否は `--expected-denied` で (上の 3)
- ack: medium だけ。権限の足りないバッチの修正待ちなど。拒否の種類が増えれば high で出直す
- snooze: 修正の予定が決まっていれば、その日まで
- resolve: 直した (権限を足した・呼び出しをやめた)。また拒否が増えれば新規として報告される
- 表で許さない ack は arata が止める (`ACK_REFUSED`)。終わった出来事だと確かめたうえでどうしても ack するなら、人が `--force --reason "<理由>"` を付ける (記録に force が残り、週次の報告に出る)。LLM は `--force` を提案しない

## やってはいけないこと

- 承認済みの主体 (`allowlist_status: approved`) だからと軽く扱わない
- 拒否されたので被害は無いと断定しない。拒否の前後の成功した操作を確かめる
- 列挙を隠すほど広い `expected_denied` を提案しない。LLM が approve / ack を実行しない

## 関連する事例

公開の事例で、このチェックが当たる段階 (一覧と読み方は `arata help ai threats`)。指摘がその攻撃だと断定する材料ではない。

- `arata help ai threats artex-2026-10`: エージェントが盗んだ IAM ユーザーの権限を `DryRun` で試す段階 (拒否された分だけ)
- `arata help ai threats ghostaction-2026-10`: 盗んだアクセスキーで権限を列挙する段階 (出典には無い想定)
- `arata help ai threats env-extortion-2024-08`: EC2 での採掘の準備が拒否された段階
- `arata help ai threats scarleteel-2023-02`: 永続化の試行と、別アカウントへの移動が拒否された段階
