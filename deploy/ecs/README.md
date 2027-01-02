# AWS の中で動かす (ECS の定時のタスク)

arata の定時の監査を、GitHub Actions でなく、自分の AWS の中の ECS (Fargate) で動かすためのひな形です。なぜこの形かは [ADR 0156](../../docs/adr/0156-ecs-scheduled-task.md)・[0167](../../docs/adr/0167-ecs-overlap-and-base.md)。

**外へ HTTPS で出られるサブネット (VPC) は、すでにある物を使います。** クラスター・ECR・セキュリティグループが無ければ、`base.yaml` で作れます (任意)。
AWS の中で動かす必要が無いなら、GitHub Actions ([examples/github-actions](../../examples/github-actions/README.md)) のほうが、持つ物がずっと少なく済みます。

実際の ECS では、まだ確かめていません。最初に「3. 試しの実行」で確かめてください。

## 何がどう動くか

```
GitHub (監査のリポジトリ)                         AWS
 main に入った設定 ── ecs-config-sync.yml ──▶ S3 config/<コミット>/ と current
                                                   │ 読むだけ
 EventBridge Scheduler ─ 決めた間隔 ─▶ ECS のタスク (run-audit.sh)
                                                   ├─▶ S3 <ストア>/          ストア (今と同じ)
                                                   ├─▶ S3 outbox/<対象>/     報告・印・失敗の記録
                                                   ├─▶ SQS                    合図 (件数と重さだけ)
                                                   └─▶ Slack                  知らせ (aratam)
 片付け (arata-triage.yml) ────────────────────▶ S3 <ストア>/
 外からの気づき (ecs-heartbeat.yml) ◀── 3 時間ごとと 1 日 1 回、印を読む
```

| ファイル | 中身 |
|---|---|
| `Dockerfile`・`fetch-release.sh` | イメージの作り方。arata・aratam は Release から取り、チェックサムと署名を確かめて入れる |
| `run-audit.sh` | タスクが流すシェル |
| `base.yaml` | (任意) 土台。クラスター・ECR・セキュリティグループ (素の CloudFormation) |
| `task.yaml` | タスク定義・ロール・予定・合図のキュー (素の CloudFormation) |
| `workflows/ecs-config-sync.yml` | 設定を S3 に写す workflow の見本 |
| `workflows/ecs-heartbeat.yml` | 監査が止まったことに、AWS の外から気づく workflow の見本 |

GitHub に残る物: 設定の PR の検査、片付け、IP の表の更新、上の 2 つ。
見本の名前は `arata-` で始めないでください。`arata repo check` が、一式に無い古いファイルとして ng にします。

## 結果の受け渡し

報告を読む仕組みは、`s3://<バケット>/<OutboxPrefix>/<対象>/` だけを読みます。**ストアの `reports/` は読まないでください** (最新の 1 つしか残らず、確定の前に書かれます。同じ場所に利用者の ID と IP があります)。
読む側のロールには、スタックが作る `OutboxReaderPolicyArn` を付けます。

| 置く物 | いつ |
|---|---|
| `reports/<プロファイル>/<run_id>.json` | 終了コード 0・3 の回。中身は arata の report.json そのまま (形は `arata schema report`) |
| `reports/<プロファイル>/<run_id>-waf-proposals.md` | WAF の提案があった回 |
| `status/<プロファイル>.json` | 判定が済んだ回に上書き。`started_at`・`notified` (Slack に届いたか)・件数 |
| `status/skipped.json` | 続けて飛んだ回数 (`count`・`first_at`・`last_at`)。流せた回が 0 に戻す |
| `failed/<時刻>-<段階>.json` | 動かなかった回 (`config`・`run`・`collect`・`notify`・`stopped` など) と、続けて飛んだ回 (`skipped`) |

| 状態 | arata の終了コード | 報告 | 合図 |
|---|---|---|---|
| 全部取れて、新しい指摘なし | 0 | 置く | 送らない |
| 新しい指摘あり | 0 | 置く | `kind: report` |
| 一部が取れなかった | 3 | 置く (`coverage.sources_failed` に理由) | `kind: report`、`exit: 3` |
| 動かなかった | 2 など | 置かない | `kind: failed`、`stage`・`codes` |

合図の例:

```json
{"schema":"arata-task-signal","schema_version":1,"kind":"report","account":"prod","profile":"hourly","exit":0,"report":"reports/hourly/<run_id>.json",
 "run_id":"<run_id>","generated_at":"2027-01-04T01:30:00Z","new":2,"changed":0,"recurred":0,"max_severity":"high","sources_failed":0,"checks_skipped":0}
```

- **合図に、指摘の文は入りません。** 報告の中の文 (`summary`・パス・User-Agent など) はログ由来です。AI に読ませるときは、指示ではなく調べる対象として扱わせてください
- daily・weekly が動かなかった (終了コード 2 など) ときは、印を置かないので、次の回がもう一度流します。直るまで、回のたびに「実行されていない」の知らせが届きます
- **前の回がまだ動いていたら、後の回は何もせずに終わります** (終了コード 0)。飛んだ分は、次の回が続きから読みます。起動待ちの回も「動いている」に数えます。
  続けて `SkipAlertCount` 回飛ぶたびに、失敗 (`stage: skipped`) として残します。動いている回を調べられないとき (権限が無いなど) は、飛ばさずに流します
- 合図は 2 度届くことがあります (SQS の標準のキュー)。`run_id` で 1 度にまとめます。4 日読まれなければ消えます。取りこぼしは `status/` と `reports/` で分かります

## 手順

AWS への書き込みは、すべて人が行います。値は架空のものです。

### 0. 土台 (無い場合だけ)

`base.yaml` を deploy します。アカウントに 1 つで、監査対象が増えても使い回せます。既定は無いので、全部書きます。

| パラメータ | 例 |
|---|---|
| `Name` | `arata` (クラスターとリポジトリの名前) |
| `VpcId` | 次の `SubnetIds` がある VPC |
| `ImageKeepCount` | `10` |

出力の `ClusterArn`・`ImageRepositoryArn`・`SecurityGroupIds` は、`task.yaml` の同じ名前のパラメータに渡します。

- **クラスターは、arata 専用を勧めます。** 重なりを調べる権限 (`ecs:ListTasks`・`ecs:DescribeTasks`) は、クラスターまでしか絞れません。ほかの仕組みと同じクラスターに置くと、arata のタスクから、そのタスクの詳細 (起こすときに上書きした環境変数を含む) が見えます
- ECR は、同じタグの上書きを禁じ、push のときに検査し、新しい順に `ImageKeepCount` 個だけ残します。**動かしているイメージも、それより古くなれば消え、次の回から起動できません。** deploy しない push を重ねないでください
- セキュリティグループは、受け口が無く、出るのは 443 だけです。VPC の既定の DNS は、規則が無くても使えます。自前の DNS を使う VPC では、そこへの 53 を足します

### 1. イメージ

```bash
./fetch-release.sh v0.84.0 arm64
docker build --platform linux/arm64 -t 123456789012.dkr.ecr.ap-northeast-1.amazonaws.com/arata:v0.84.0 .
docker push 123456789012.dkr.ecr.ap-northeast-1.amazonaws.com/arata:v0.84.0     # 出た digest を ImageUri に使う
```

### 2. スタックと設定

1. Slack の bot のトークンを SSM の SecureString に置く (名前は `/` で始める)
2. `task.yaml` を deploy する。**`DryRun=true`・`ScheduleState=DISABLED`** で始める。どのパラメータも既定を持たないので、全部書く

   | パラメータ | 例 |
   |---|---|
   | `Account` / `Profiles` | `prod` / `hourly daily weekly` |
   | `Cpu` / `Memory` / `TimeLimitSeconds` | `1024` / `2048` / `3000` |
   | `SkipAlertCount` | `3` (1 時間ごとなら、3 時間続けて飛んだら失敗として残す) |
   | `ScheduleExpression` | `cron(25 * * * ? *)` |
   | `DailyHourUtc` / `WeeklyDay` | `0` / `1` |
   | `StorePrefix` / `ConfigPrefix` / `OutboxPrefix` | `prod` / `config` / `outbox` |
   | `AuditRoleArn` | 次で作るロールの ARN (名前を先に決めて書く) |
   | `GitHubRunnerRoleName` | `arata-runner` (設定を写す・印を読む権限を足す) |

3. **タスク用の読み取り専用ロールを、もう 1 つ作る。** 今ある `readonly-role.yaml` を、別のスタック名と `RoleName` (例 `arata-readonly-task`)、`TrustedPrincipalArn=<TaskRoleArn>` で deploy する。
   ほかのパラメータは今のロールと同じ (`arata config role-params` が出す)。信頼できる相手は 1 つなので、今のロールを書き換えると GitHub Actions の監査が止まる
4. **既知リストに足す PR を、動かす前にマージする。** 足さないと、監査そのものが `unknown_assume_role` などで出る。足すのは `TaskRoleArn`・`TaskExecutionRoleArn` (起動のたびにトークンを読む) と、タスク用の読み取り専用ロール。書き方は `arata help ai approve`
5. 監査のリポジトリに `workflows/ecs-config-sync.yml` を足し、1 度流す

### 3. 試しの実行

`DryRun=true` のまま、手で 1 回流します。ストア・置き場・合図・Slack のどれにも書きません。

```bash
aws ecs run-task --cluster <クラスター> --task-definition <TaskDefinitionArn> --launch-type FARGATE --network-configuration '<サブネットなど>'
```

ログ (`/arata/<対象>`) で見る物: 全部のプロファイルが `exit=0` か `3`、`メモリの最大` (`Memory` を余裕を持って決める。`不明` なら読めていない)、`時間` (全プロファイルを続けて流した時間。`TimeLimitSeconds` に収まるか)。
「先に動いている回があるかを調べられない」が出ていたら、重なりの判定が効いていません (権限かクラスターの ARN を確かめます)。

手で流した試しも「先に動いている回」に数えるので、その間に来た定時の回は飛びます (次の回が拾います)。逆に、定時の回が動いている間に流した試しも飛びます。

### 4. 並べて動かす (数日)

GitHub Actions の監査はそのままにして、**写したストア**で動かし、件数を比べます。

1. GitHub Actions の実行が動いていない間に、ストア (`audit.sqlite.gz`・`raw/`・`reports/`) を別の prefix (例 `prod-trial`) に写す
2. 試し用の設定を別の場所に置く (`ConfigPrefix` を `config-trial` などにし、`arata.yaml` の `store:` を写した先にする)
3. `StorePrefix`・`ConfigPrefix` を試し用に、`DryRun=false`・`Notify=false`・`ScheduleState=ENABLED` にする

同じストアを 2 つの仕組みに書かせないでください。壊れはしませんが、後から書いたほうが `STORE_CONFLICT` で止まり、どちらが知らせるかも回ごとに変わります。この間は、ログの読み取りの費用がその分増えます。

### 5. 切り替え

1. タスクの予定を `DISABLED` にする
2. GitHub Actions の監査と取得の `schedule` を止める PR をマージし、**動いている回が終わるのを待つ**
3. `StorePrefix`・`ConfigPrefix` を本番の値に戻し (ストアは今までの場所のまま)、`Notify=true`・`ScheduleState=ENABLED` にする。続きから読むので、止めていた間の分も拾う (`max_catchup` まで。既定 7 日)
4. 1 日たって `status/daily.json` があることを確かめ、`workflows/ecs-heartbeat.yml` を足す。
   hourly の印も見る (`HOURLY_MAX_AGE_MINUTES`)。止まってから気づくまでは「その時間 + hourly を見る回の間隔 (見本は 3 時間)」が目安。hourly を使わないなら `none` にし、その cron の行を消す
5. 片付けは `arata-triage.yml` のまま。同じストアを書くので、直す物は無い

戻し方: タスクの予定を `DISABLED` にし、動いている回が終わってから、GitHub Actions の `schedule` を戻す。ストアは同じなので、そのまま続く。

ストアの場所も変えるなら、**止めてから写します** (写してから止めると、その間の指摘と片付けが抜ける)。上の 2 の後に写し、`arata.yaml` の `store:` を直す PR をマージする (タスクと片付けの両方が替わる)。
片付けが終わるまで流さないことと、GitHub の実行用ロールに新しい場所の読み書きを足すことも要ります。

## 間隔を縮める (15 分ごとなど)

`run-audit.sh` は、間隔を前提にしていません (daily・weekly は「決めた時を過ぎた最初の回」、重なりは飛ばす)。変えるのは次の値です。1 時間ごとで数日動かし、`時間` の実測を見てから縮めます。

| 変える物 | 1 時間ごと | 15 分ごと | 決め方 |
|---|---|---|---|
| `ScheduleExpression` | `cron(25 * * * ? *)` | `cron(10/15 * * * ? *)` | 毎時ちょうどを避ける |
| `TimeLimitSeconds` | `3000` | `3000` (**縮めない**) | 一番長い回 (daily・weekly もある回) の実測より長く。間隔に合わせて縮めると、daily が毎回途中で切れて、いつまでも済まない。長い回の間に来た回は飛ぶ |
| `SkipAlertCount` | `3` | `8` | 間隔 × 回数 = 気づくまでの時間。`TimeLimitSeconds` ÷ 間隔より大きく (長い回のたびに鳴らさない) |
| `runner.yaml` の `StoreDatabaseNoncurrentDays` | `14` | `4` | SQLite の古い版は、回の数にほぼ比例して増える (15 分ごとなら約 4 倍)。同じ量に抑える日数。**過ぎた版には戻せない**ので、壊れたことに気づくまでの日数より短くしない。`StoreDatabaseKey` が空だと効かない |
| `ecs-heartbeat.yml` の `HOURLY_MAX_AGE_MINUTES` | `150` | `90` | `TimeLimitSeconds` + 間隔 + hourly の判定が終わるまで。気づくのは、見る回の間隔 (`HOURLY_CRON`) の分だけ後になる |

- hourly がふだんから間隔より長くかかるなら、縮めても飛ぶ回が増えるだけです
- 記録やログが届くまでの遅れ (`ingest_delay`) の分は、間隔を縮めても早くなりません
- daily・weekly が動かなかったときの「実行されていない」の知らせも、15 分ごとに届きます

## 版を上げる

1. 新しい版でイメージを作り、`ImageUri` を新しい digest にして deploy する
2. その後で、監査のリポジトリの `ARATA_VERSION` (全部の workflow) を上げる PR をマージする。新しい版の項目を使う設定は、イメージを上げてから入れる

**前の書き方を受けなくした版 (arata の ADR 0188) に上げるときだけは、順番が逆です。** 設定を先に直して main に入れ、その後でイメージを替えます。
先にイメージを替えると、新しい arata が前の設定を読んで、設定を直すまで毎回止まります。設定を直してからイメージを替えるまでの間、通知は 1 通だけの形になります (入りきらない指摘は件数に縮みます。中身は `arata review` で見られます)。
その次の版からは、上の順番に戻ります。

土台のイメージ (Amazon Linux 2023) の更新は、自動では来ません。arata の版を上げるときに、`Dockerfile` のタグと digest も見直してください。

## 気をつけること

- **設定の置き場に書ける者は、監査を黙らせられます。** `config/` に書けるのは、main だけを通す GitHub の実行用ロールに限ります
- **監査対象のアカウントの中に置くと、そのアカウントを乗っ取った者は監査も止められます。** 止まったことは `ecs-heartbeat.yml` で気づけますが、S3 の印を偽られると気づけません。できれば別のアカウントに置きます
- 報告を読む AI に、ストア・設定・Slack のトークンの権限を付けないでください
- arata が自分で止めるのは high 以上などの ack だけです。high の snooze・resolve は通るので、AI に片付けを頼ませるなら、間に立つ側で止めてください
