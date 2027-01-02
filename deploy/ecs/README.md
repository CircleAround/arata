# AWS の中で動かす (ECS の定時のタスク)

arata の定時の監査を、GitHub Actions でなく、自分の AWS の中の ECS (Fargate) で動かすためのひな形です。なぜこの形かは [ADR 0156](../../docs/adr/0156-ecs-scheduled-task.md)。

**コンテナの基盤 (クラスター、外へ出られるサブネット、ECR) をすでに持っている場合向けです。** 無ければ、GitHub Actions ([examples/github-actions](../../examples/github-actions/README.md)) のほうが、持つ物がずっと少なく済みます。

実際の ECS では、まだ確かめていません。最初に「3. 試しの実行」で確かめてください。

## 何がどう動くか

```
GitHub (監査のリポジトリ)                         AWS
 main に入った設定 ── ecs-config-sync.yml ──▶ S3 config/<コミット>/ と current
                                                   │ 読むだけ
 EventBridge Scheduler ─ 1 時間ごと ─▶ ECS のタスク (run-audit.sh)
                                                   ├─▶ S3 <ストア>/          ストア (今と同じ)
                                                   ├─▶ S3 outbox/<対象>/     報告・印・失敗の記録
                                                   ├─▶ SQS                    合図 (件数と重さだけ)
                                                   └─▶ Slack                  知らせ (aratam)
 片付け (arata-triage.yml) ────────────────────▶ S3 <ストア>/
 外からの気づき (ecs-heartbeat.yml) ◀── 1 日 1 回、印を読む
```

| ファイル | 中身 |
|---|---|
| `Dockerfile`・`fetch-release.sh` | イメージの作り方。arata・aratam は Release から取り、チェックサムと署名を確かめて入れる |
| `run-audit.sh` | タスクが流すシェル |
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
| `failed/<時刻>-<段階>.json` | 動かなかった回 (`config`・`run`・`collect`・`notify`・`stopped` など) |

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
- daily・weekly が動かなかった (終了コード 2 など) ときは、印を置かないので、次の回がもう一度流します。直るまで、毎時「実行されていない」の知らせが届きます
- 合図は 2 度届くことがあります (SQS の標準のキュー)。`run_id` で 1 度にまとめます。4 日読まれなければ消えます。取りこぼしは `status/` と `reports/` で分かります

## 手順

AWS への書き込みは、すべて人が行います。値は架空のものです。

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

ログ (`/arata/<対象>`) で見る物: 全部のプロファイルが `exit=0` か `3`、`メモリの最大` (`Memory` を余裕を持って決める)、`時間` (全プロファイルを続けて流した時間。`TimeLimitSeconds` に収まるか)。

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
4. 1 日たって `status/daily.json` があることを確かめ、`workflows/ecs-heartbeat.yml` を足す
5. 片付けは `arata-triage.yml` のまま。同じストアを書くので、直す物は無い

戻し方: タスクの予定を `DISABLED` にし、動いている回が終わってから、GitHub Actions の `schedule` を戻す。ストアは同じなので、そのまま続く。

ストアの場所も変えるなら、**止めてから写します** (写してから止めると、その間の指摘と片付けが抜ける)。上の 2 の後に写し、`arata.yaml` の `store:` を直す PR をマージする (タスクと片付けの両方が替わる)。
片付けが終わるまで流さないことと、GitHub の実行用ロールに新しい場所の読み書きを足すことも要ります。

## 版を上げる

1. 新しい版でイメージを作り、`ImageUri` を新しい digest にして deploy する
2. その後で、監査のリポジトリの `ARATA_VERSION` (全部の workflow) を上げる PR をマージする。新しい版の項目を使う設定は、イメージを上げてから入れる

土台のイメージ (Amazon Linux 2023) の更新は、自動では来ません。arata の版を上げるときに、`Dockerfile` のタグと digest も見直してください。

## 気をつけること

- **設定の置き場に書ける者は、監査を黙らせられます。** `config/` に書けるのは、main だけを通す GitHub の実行用ロールに限ります
- **監査対象のアカウントの中に置くと、そのアカウントを乗っ取った者は監査も止められます。** 止まったことは `ecs-heartbeat.yml` で気づけますが、S3 の印を偽られると気づけません。できれば別のアカウントに置きます
- 報告を読む AI に、ストア・設定・Slack のトークンの権限を付けないでください
- arata が自分で止めるのは high 以上などの ack だけです。high の snooze・resolve は通るので、AI に片付けを頼ませるなら、間に立つ側で止めてください
