# 0167. ECS のタスクは、先に始まった回が残っていれば飛ばす。土台のテンプレートと、毎時の印の見張りを足す

- 日付: 2027-01-02
- 状態: 採用 (2027-01-02、開発リードの判断)

関係する判断: ADR 0156 (ECS の定時のタスク。この ADR は 2 節・7 節・9 節に足す)・0034 (S3 ストア。`STORE_CONFLICT`)・0014 (暗黙の既定を持たない)・0037 (信用しない入力)。

## 背景

0156 のひな形は 1 時間ごとを前提にし、前の回が終わったかを見ない (Issue #388)。重なると、後に書いたほうが `STORE_CONFLICT` でやり直し、読んだ費用と時間が無駄になる。間隔を縮めるほど起きやすい。

外からの見張りは日次の印だけを見るので、毎時の回が止まっても最大 1 日気づかない。設定を読めずに止まった回は aratam まで進まず、Slack に何も届かない。

クラスターや ECR を持たない利用者は、ひな形の外でそれらを用意する必要があった。

## 決定

1. **待たずに飛ばす。** タスクの初めに、同じクラスター・同じ family の、残る予定 (`desiredStatus` が `RUNNING`) のタスクを調べ、自分より先の物があれば、設定もストアも読まずに終了コード 0 で終わる。飛んだ分は次の回が続きから読む
2. **先の 1 つを、`createdAt`、同時刻なら ARN の順で決める。** どのタスクから見ても順が同じなので、全部が飛ぶことは無い。
   起動待ち (`PENDING`) も数える。ECS は `PENDING` を `desiredStatus` に使わず、起動待ちのタスクも `RUNNING` の一覧に入る。`startedAt` は起動待ちには無いので使わない
3. **調べられなければ、飛ばさずに流す。** メタデータ・一覧・詳細のどれかが取れない、自分が見つからない、`createdAt` を比べられないタスクが混じる、のどれでも。監査が止まるより、重なるほうがよい。最後の守りは、今ある `STORE_CONFLICT` のやり直し
4. **続けて飛んだ回数を `status/skipped.json` に残す。** 飛んだ回が 1 足し、流せた回が 0 に戻す (0 なら書かない)。決めた回数 (`SkipAlertCount`。既定なし) に達するたびに、失敗の記録と合図 (`stage: skipped`) を残す。この記録を読み書きできなくても、監査は止めない
5. **権限は、クラスターまで絞る。** `ecs:ListTasks` はリソースの種類が `container-instance` だけなので、`*` に条件 `ecs:cluster` を付ける (公式の例と同じ形)。`ecs:DescribeTasks` は `task/<クラスター名>/*` と同じ条件。
   どちらにも family の条件キーは無い。同じクラスターのほかのタスクの詳細 (上書きした環境変数を含む) が読めるので、専用のクラスターを勧める
6. **土台を `base.yaml` として任意で配る。** クラスター・ECR (タグの上書き禁止、push のときの検査、数での片付け)・セキュリティグループ (受け口なし、出るのは 443 だけ)。VPC は作らず、渡してもらう。既定の値は持たない
7. **見張りは hourly の印も見る。** 決めた時間 (`HOURLY_MAX_AGE_MINUTES`) を超えた・読めない・通知が届いていないなら知らせる。hourly を使わない利用者は `none`。
   日次の回は両方、間の回は hourly だけを見る。見本の間隔は 3 時間

## 検討した選択肢

- **前の回を待つ**: 遅れた回が溜まり、追いつけなくなる。却下
- **数だけを見て、2 つ以上なら飛ばす** (#388 の最初の案): 同時に始まると両方が飛ぶ。却下
- **S3 に鍵のファイルを置く**: タスクが途中で落ちると鍵が残り、期限と片付けが要る。ECS 自身が知っている状態を読むほうが確か。却下
- **飛ぶたびに、別の名前の記録を置く**: パラメータは減るが、続いたことを読む側が数えることになる。却下
- **見張りを毎時にする**: 早く気づくが、GitHub Actions の実行時間が月に約 720 分になる (3 時間ごとなら約 240 分)。見本は 3 時間にし、利用者が選ぶ

## 結果 (良い点・引き受けるコスト)

- 間隔を 15 分まで縮めても、長い回 (daily・weekly) の間に来た回が飛ぶだけで済む。1 回の時間の上限を、間隔より短くしなくてよい
- 引き受けるコスト: タスクのロールに、ECS の読み取りが 2 つ増える。手で流した試しも先の回に数えるので、その間の定時の回は飛ぶ
- 限界: ECS の一覧に出るのが遅れると、重なりを見落とすことがある (その時は 3 の守りに落ちる)。別のクラスターで動く同じ family は見えない
- 確かめたこと: 偽の ECS・S3・arata・aratam で、シェルと workflow を通しで流した。テンプレートは cfn-lint を通した。
  イメージを組み立て、ネットワークを切ったコンテナの中で、本物の `aws`・`curl` を偽の応答に向け、先の回がいれば飛び、後の回だけなら流れること
- 確かめていないこと: 実際の ECS での動き (メタデータの応答、権限)。手順書の「試しの実行」のログで確かめる

出典 (2027-01-02 に読んだ):

- 操作ごとのリソースの種類と条件キー: <https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonelasticcontainerservice.html>
- クラスターの条件で絞る例: <https://docs.aws.amazon.com/AmazonECS/latest/developerguide/security_iam_id-based-policy-examples.html>
- `desiredStatus` と `PENDING`、止まった直後のタスクが一覧に出ること: <https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ListTasks.html>
- `createdAt`・`startedAt` の意味: <https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_Task.html>
- タスクのメタデータ: <https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-metadata-endpoint-v4-fargate-response.html>
- セキュリティグループが DNS とメタデータの通信を絞らないこと: <https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html>
