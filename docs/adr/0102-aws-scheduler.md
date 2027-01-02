# 0102. 定時の実行を AWS に置けるようにする: EventBridge Scheduler が CodeBuild (Lambda の計算の種類、Arm) を起こし、GitHub Actions と同じ手順を回す。配備は利用者の側の素の CloudFormation で、arata は監査対象を読むだけのまま

- 日付: 2026-12-07
- 状態: 保留 (2026-12-07、オーナーの判断) のまま、ADR 0156 (ECS の定時のタスク) で置き換え (2027-01-01)
  - 保留の理由: 各社の AWS の中へ移すほかの仕組みの計画があり、それと合わせて移し方を決める。それまで 15 分の実行 (ADR 0101) は GitHub Actions で回す
- 関係する判断: ADR 0101 (15 分の実行。**この ADR の前提**。6 節で「常用の置き場所は 0102 で決める」とした)・0034 (S3 ストア)・0040 (GitHub Actions の実行の仕組みを素の CloudFormation で配る)・
  0059・0060 (`arata repo init`・`repo check`。秘密の箱を持たず、送り方は bot だけ)・0078 (取得のワークフロー)・0082 (`--flash`)・0103 (finding の一生)・
  0014 (暗黙の既定を持たない)・0017 と 0043 (依存と待機期間)・0020 (sandbox は CDK)

例の値はすべて架空 (アカウントは `123456789012`、バケットは `example-arata-store`、監査対象の名前は `prod`)。

## 背景

0101 で、アプリのチェックを 15 分ごとに判定できるようにした (`fast` のプロファイル)。試しの置き場所は GitHub Actions の定時 (`10,25,40,55 * * * *`) にした。15 分の間隔では、GitHub Actions に次の 2 つの弱さがある。

- **定時の遅れと飛び**: 0082 の実測で 3〜19 分の遅れがあった。15 分の間隔では、遅れが間隔に並ぶ。飛んだ回は次の回が追いつくので取りこぼさないが、知らせるまでの時間が延びる
- **分数の費用**: 1 回ごとに分へ切り上げる。1 アカウントで 1 日 96 回・30 日で 2,880 回。1 回が 1〜2 分なら 2,880〜5,760 分で、Linux 2 コアの単価 (0101 の 4 節) では 1 か月 17〜35 USD ほど。
  組織の無料枠は開発で使い切っている前提で見る

一方で、今の一式 (0059) は GitHub を中心に組んである: 設定と既知リストは監査のリポジトリの git にあり、PR で直す。片付け (`arata-triage.yml`) は人が GitHub から手で起こす。
秘密 (Slack の bot のトークン) は GitHub の secrets にある。AWS の側には、0040 の実行の仕組み (OIDC プロバイダ・ストアのバケット・実行用ロール) と、監査対象の読み取り専用ロールだけを置く。

この ADR は、**定時の実行だけ**を AWS に置ける形を決める。設定・片付け・PR の検査は GitHub に残す。

### 今の事実 (2026-12-07 の main)

- 1 回の定時の監査のジョブの手順 (`arata-audit.yml`): arata と aratam の Release を取得して SHA256SUMS で確かめる → OIDC で実行用ロールを引き受ける → 監査ロールのプロファイルを書く →
  `arata run` → `aratam notify` → WAF の提案の全文をストアへ置く → 通知を送れなかったら知らせる。取得 (`arata-collect.yml`) は `arata collect --incremental` と、`--flash` なら `arata run --profile hourly`
- ストアは S3 (0034)。開始時に SQLite を取り、成功したときだけ条件付きの書き込みで確定する。同時に 2 つの実行が確定しようとすると、後の方が `STORE_CONFLICT` (終了コード 2) で何も上書きしない。
  GitHub Actions では、同じ group (`queue: max`) で順に待たせて衝突を避けている
- Release には `linux-amd64` と `linux-arm64` の両方がある

## 決定

### 1. 形: EventBridge Scheduler → CodeBuild (Lambda の計算の種類、Arm)

- **EventBridge Scheduler** の schedule を、プロファイルの回ごとに 1 つ置く (`fast` は cron の 15 分、`daily`・`weekly` は今の時刻、取得は `--collect-every` の間隔)。
  的は **CodeBuild の `StartBuild`** (Scheduler の universal target)。schedule の入力で、どのプロファイルを回すかを環境変数として渡す
- **CodeBuild の計算の種類は Lambda (Arm、1 GB)**。手順は buildspec に、GitHub Actions のジョブと同じ順で書く (Release の取得と確かめ → `arata run` → `aratam notify` → 片付け)。
  arata・aratam のコードは変えない (CLI をそのまま呼ぶ)
- 決定: CodeBuild にするのは、(1) 手順がシェルのままで、今のワークフローの step をほぼそのまま移せる。(2) Lambda の計算の種類は秒単位の課金で、15 分ごとの短い実行に向く。
  (3) VPC もコンテナのイメージも要らず、配る物が CloudFormation 1 枚と buildspec だけになる。(4) 同時に動くビルドを 1 つにでき、`STORE_CONFLICT` を避けられる (下の 5 節)
- 長い実行 (`init`・`rebuild`) はスケジュールに入れない。今と同じく人が手元か GitHub Actions で回す

### 2. 配るもの: `deploy/aws-scheduler/scheduler.yaml` (素の CloudFormation)

0040 の `runner.yaml` と同じ考え (CDK にせず、利用者が AWS CLI だけで配る。Go のテストで守りを固定する)。1 回の `aws cloudformation deploy` で次を作る。

- CodeBuild のプロジェクト (Lambda の計算の種類、Arm、1 GB。buildspec はテンプレートに埋める。同時に動くビルドは 1 つ。Lambda の種類はタイムアウトを決められず、上限は 15 分。下の「時間の上限」)
- 実行用ロール (CodeBuild が引き受ける)。権限は 0040 の実行用ロールと同じ範囲に、次だけを足す:
  - ストアのバケットの `config/` と `bin/` の読み取り (3 節)
  - Slack の bot のトークンを置いた SSM のパラメータ 1 つの `ssm:GetParameter` (と、その鍵の `kms:Decrypt`)
  - 自分のビルドのログ (CloudWatch Logs) への書き込み
  - Bedrock は任意 (0040 と同じ `BedrockInferenceProfileArn` の条件の形)
- Scheduler が引き受けるロール (的のプロジェクトへの `codebuild:StartBuild` だけ)
- プロファイルごとの schedule (パラメータで cron を受ける。既定の時刻を持たない。ADR 0014)
- 決定: **書き込み系の物は、すべて利用者が自分のアカウントに配る**。arata のバイナリは監査対象に書き込まない (読み取り専用のまま。設計書 8 章)。
  ストアのバケットへの書き込みは 0034 の「動かす側が用意する別の物」のまま
- 0040 の `runner.yaml` (GitHub の OIDC・ストアのバケット・GitHub 用の実行用ロール) は残す。設定の同期 (3 節) と片付けが使う。バケットはそちらで作った物を `StoreBucket` で受ける

### 3. 設定・バイナリ・秘密の渡し方

- **設定は git が原本のまま**。監査のリポジトリの `main` に push されたら、GitHub Actions のワークフロー (`arata-config-sync.yml`) が `aws/<アカウント>/` を
  ストアのバケットの `config/<アカウント>/` へ置く。定時の実行はそこから読む。GitHub の実行用ロールに `config/` への `s3:PutObject` を足す
  - 決定: AWS の側から GitHub を読まない (CodeBuild のソースを GitHub にしない)。GitHub の資格を AWS に置かずに済み、GitHub が落ちていても定時の実行は止まらない
  - 置く前に `arata config check` を通す (今の `arata-check.yml` と同じ)。通らない設定は置かず、前の設定で回り続ける
- **バイナリも同じワークフローがバケットの `bin/<版>/` に置く**。Release の取得と SHA256SUMS の確かめは GitHub Actions の側で行い、SHA256SUMS も一緒に置く。
  buildspec はバケットから取り、もう一度 SHA256SUMS で確かめてから使う。版は `ARATA_VERSION` (0059) のまま、一式を書き出した版に固定する
  - 決定: 実行のたびに GitHub の Release から取らない。定時の実行が GitHub の取得の失敗 (今のワークフローが 4 回試すもの) に依らなくなる
- **秘密 (Slack の bot のトークン) は SSM の SecureString** に、利用者が手で置く (CloudFormation では SecureString を作れない)。テンプレートはパラメータの名前だけを受ける。
  buildspec は実行のたびに読み、aratam に環境変数で渡し、ログに出さない
  - Secrets Manager は 1 つ 1 か月の費用がかかり、トークン 1 つには要らない。却下 (検討した選択肢)

### 4. 時間の上限 (15 分) と、収まらない回

- CodeBuild の Lambda の種類は、15 分より長く動けず、タイムアウトを変えられない (https://docs.aws.amazon.com/codebuild/latest/userguide/lambda.html の
  「AWS Lambda doesn't support caching, custom build timeouts, queue timeout, ... or runtimes longer than 15 minutes.」。2026-12-07 に読んだ)。EC2 の種類は 5〜2,160 分 (同じ日に limits.html で読んだ)
- 1 回の時間の見積もり (実測):
  - sandbox (CloudTrail だけ、記録の少ないアカウント。2026-12-07 に手元で測った。GitHub Actions の準備の時間を含まない): `run --profile hourly` 4〜10 秒、`run --profile daily` 37〜53 秒、`init --window 20d` 17 分
  - 運用中の監査のリポジトリ 1 つ (GitHub Actions。直近の成功した 60 回、ジョブの作成から終わりまで。準備と Release の取得を含む): 定時の監査 39〜48 秒、取得 (`--collect-every`) 61〜84 秒
  - 定時の回は 15 分に十分収まる。Logs Insights の重いクエリを持つアカウントで daily がどこまで延びるかは、段 1 の前に、その監査のリポジトリの実行の時間 (GitHub の記録) で確かめる
- **収まらない回**: 初回の `init` (sandbox の 20 日分でも 17 分。LookupEvents の 1 秒 2 回の上限に縛られ、日数に比例する)、`rebuild`、定時が何日も止まった後の長い追いつき (`max_catchup` まで)
  - 決定: これらはスケジュールで回さない。**GitHub Actions の手動の実行 (今の `arata-audit.yml` の `workflow_dispatch`。6 時間まで) か、手元で 1 度だけ**回す。`init` は途中で止まっても `--resume` で続きから再開できる (0034 の init の確定)
  - 長い追いつきが 15 分を超えると、ビルドは `TIMED_OUT` で終わり、ストアは確定しない (0034。成功したときだけ確定)。次の回も同じ窓を読み直して同じく時間切れになり、**止まったまま**になる。
    次の 2 つで見つけて人が手で 1 度回す: 失敗を数えるアラーム (8 節) と、静かな日の 1 行が来ないこと。buildspec は arata の前に残りの時間を見て、取得の窓を区切ることはしない (arata に時間の予算の考えを足す別の判断になる)
  - 手順は `README.md` の「止まったとき」に書く (`arata repo init` が書き出す)

### 5. 同時に動かさない (ストアの衝突)

- 同時に動くビルドを **1 つ**にする。CodeBuild の Lambda の種類は、アカウントで同時に動かせるビルドの数の既定が、環境の種類ごと・リージョンごとに 1
  (https://docs.aws.amazon.com/codebuild/latest/userguide/limits.html の「Concurrently running builds for Linux Lambda/1GB environment | Each supported Region: 1」。Arm の種類も同じ。2026-12-07 に読んだ)。
  プロジェクトの `concurrentBuildLimit` が Lambda の種類に効くかは文書に書かれていないので、段 1 で確かめ、効くなら 1 を明示する
  - Lambda の種類は待ち行列を持たない (同じ頁の「builds aren't waiting in queue」、queue timeout は使えない)。前の回が動いている間の `StartBuild` は断られる見込みで、その回は飛ぶ。
    判定の窓は前の回の `window_to` から続く (0082) ので、次の回が追いつき、取りこぼさない
  - ただし daily・weekly の回が `fast` の回とぶつかって飛ぶと、その日の報告が 1 日遅れる。daily・weekly の schedule は `fast` と重ならない分にし (`fast` が 10・25・40・55 分なら daily は 0 時 5 分など)、
    Scheduler の再試行 (的の失敗を時間をおいて出し直す) を、`fast` は 0 回、daily・weekly は数回にする。Scheduler が `StartBuild` の拒否を再試行の対象にするかは段 1 で確かめる
  - 同じアカウントで複数の監査対象を回す (0059 の matrix) と、既定の 1 がアカウント全体の 1 になり、監査対象の回が互いに断られる。監査対象を順に回す 1 つのビルドにする (今のワークフローの matrix を buildspec の中の繰り返しにする) か、上限の引き上げを申請する。
    15 分の上限に収まる数か (下の「時間の上限」) と一緒に段 1 で決める
- GitHub Actions の片付け (`arata-triage.yml`) は、AWS の定時の実行と同じストアを書く。2 つの仕組みをまたいで順に待たせる手段は無いので、
  ぶつかったら後の方が `STORE_CONFLICT` で何も上書きしない (0034)。片付けは人が起こすので、出直せば済む。定時の実行がぶつかったら次の回が追いつく
- 決定: AWS に置くときは、**定時の実行をすべて AWS に移す** (fast だけでなく daily・weekly・取得も)。定時の仕組みが 2 つあると、互いに順に待てず、衝突が増えるため。
  `arata repo init` は、AWS を選んだ一式で GitHub Actions のワークフローに `schedule` を書かない

### 6. `arata repo init` との関係

- `arata repo init --scheduler aws|github` を足す (既定は無い。今の一式と同じにするなら `github`。ADR 0014)。`aws` のとき:
  - `arata-audit.yml`・`arata-collect.yml` に `schedule` を書かない (手動の実行は残す。試しと出し直しに使う)
  - `arata-config-sync.yml` を書き出す (3 節)
  - `aws/scheduler-params.json` に、`scheduler.yaml` に渡すパラメータの雛形を書く (プロファイルの cron は `arata.yaml` の profiles と `--collect-every` から)
  - `README.md` の「置く順番」に、`scheduler.yaml` の deploy と SSM のパラメータの登録を足す
- `arata repo check` は、AWS を選んだ一式で、`scheduler.yaml` のスタックがあるか・SSM のパラメータがあるか (名前と最終更新日だけ。値は読まない) を確かめる。GitHub を読むだけの今の形 (0060) は変えない
- `examples/audit-repo` は `--scheduler github` の出力のまま。`aws` の出力は別の例 (`examples/audit-repo-aws`) にし、`TestExampleIsTheOutput` で同じく固定する

### 7. 費用の見積もり (1 アカウント、15 分ごと + daily + 毎時の取得)

公開の価格 (2026-12-07 に読んだもの。東京の値は表から読めなかったので、us-east-1 の例の値で見る):

| 項目 | 単価 | 1 か月の見込み |
|---|---|---|
| CodeBuild (Lambda、Arm、1 GB) | 1 ビルド秒 0.00001 USD、秒単位で切り上げ、無料枠 1 か月 6,000 秒 (https://aws.amazon.com/codebuild/pricing/) | 1 回 60 秒 × 2,880 回 = 172,800 秒 → 約 1.7 USD。1 回 120 秒なら約 3.4 USD |
| EventBridge Scheduler | 1 か月 1,400 万回まで無料、その後 100 万回あたり 1.00 USD (https://aws.amazon.com/eventbridge/pricing/) | 約 3,000 回 → 0 USD |
| SSM のパラメータ (標準) | 標準のパラメータの読み取りは費用を見込まない (未確認。実装の前に価格の頁で確かめる) | 0 USD の見込み |
| CloudWatch Logs (ビルドのログ) | 取り込みの量による | 1 回数 KB の見込みで、1 USD 未満 |
| S3 (ストア・設定・バイナリ) | 今と同じ。`bin/` に版ごとに約 50 MB 増える | 0.1 USD 未満の増え |

- GitHub Actions の 15 分ごと (0101 の 4 節。1 か月 17〜35 USD) に比べて、1 桁小さい
- 費用の大部分は 1 回の時間で決まる。ストアの出し入れ (SQLite の gzip の取得と確定) が長ければ、それが費用の大部分になる。0101 の未確認の点 (1 回の時間) と一緒に測る

### 8. 失敗と、動いていないことの見張り

- GitHub Actions では失敗したジョブが GitHub の通知で届くが、CodeBuild の失敗は、何も置かなければ誰にも届かない。次の 2 つで見張る:
  - aratam の `on_quiet: short` にしておけば、新規の無い日も daily の回に「新規なし」の 1 行が出る (毎日の Slack の 1 行で死活を見る運用)。来なければ止まっている
  - テンプレートに、ビルドの失敗を数える CloudWatch のアラームを任意で置く (`AlarmTopicArn` を渡したときだけ。既定は置かない。ADR 0014)
- ジョブの中の失敗の知らせ (「定時の通知が送れなかったことを知らせる」) は、buildspec に同じ形で移す

### 9. 段

1. `deploy/aws-scheduler/scheduler.yaml` と buildspec、Go のテスト (信頼・権限・同時実行の上限・既定の cron が無いこと・SSM の値をログに出さないこと)。sandbox に人が deploy して、`fast` と `daily` を 1 日回す
2. `arata repo init --scheduler`、`arata-config-sync.yml`、`examples/audit-repo-aws`、`repo check` の AWS の項目
3. 0101 の `fast` を AWS で常用にする手順を文書に書く。GitHub Actions の `*/15` は「試し」の位置に戻す

#### 段 1 の sandbox での試しの粗い形

AI は読み取りだけで、AWS への書き込みはすべてユーザーが行う (書き込みは 4 つなので、ドライランの付いたスクリプトに 1 本にまとめ、中身を見てもらってから `--apply` で流す)。

| 順 | 書き込み (ユーザー) | 中身 |
|---|---|---|
| 1 | `aws ssm put-parameter --type SecureString` | Slack の bot のトークン (sandbox の試しの通知先) |
| 2 | `aws s3 cp` (2 回) | 設定 (`config/<名前>/`) とバイナリ (`bin/<版>/` と SHA256SUMS) を、sandbox の既存のストアのバケットへ。段 2 では `arata-config-sync.yml` が代わる |
| 3 | `aws cloudformation deploy` | `scheduler.yaml` (CodeBuild・2 つのロール・`fast` と `daily` の schedule・任意のアラーム) |

- 確かめ (AI。読むだけ): `codebuild list-builds-for-project`・`batch-get-builds` で回ごとの時間と結果、ビルドのログ、ストアの報告。1 日回して、回の数・時間・飛んだ回・`STORE_CONFLICT` の有無・通知の数を表にする。
  わざと daily を `fast` と同じ分に置く回を作り、飛び方と Scheduler の再試行を見る
- 片付け (ユーザー。3 つ): `aws cloudformation delete-stack` (schedule が先に消えるので、それ以上は起きない)、`aws ssm delete-parameter`、`aws s3 rm --recursive` で `config/<名前>/` と `bin/` を消す。
  ストアのバケットは 0040 のスタックの物なので残す。CodeBuild のログのロググループは、テンプレートで保持期間を付け、スタックの削除で一緒に消す

## 検討した選択肢

- **GitHub Actions のまま (0101 の 6 節)**: 置く物が増えない。15 分の間隔では、定時の遅れ (3〜19 分) と分数の費用 (1 か月 17〜35 USD / アカウント) が目立つ。試しの置き場所としては残し、常用はこの ADR の形を勧める
- **EventBridge Scheduler → Lambda の関数**: 最も安い (無料枠の 1 か月 40 万 GB 秒に収まる見込み)。ただし arata・aratam は CLI で、Lambda の実行の形 (Runtime API) に合わせる起動の仕組みを足す必要がある
  (シェルの `bootstrap` か、Go の小さな包み)。手順をシェルで書けず、今のワークフローから写せない。関数の時間の上限 (2026-12-07 に読んだ文書で 30 分) の中で、遅いソースの取得が収まるかも確かめが要る。
  費用の差 (1 か月 2 USD ほど) より、作りの増えが大きい。見送り (CodeBuild の Lambda の種類で足りなくなったら見直す)
- **EventBridge Scheduler → ECS の Fargate のタスク**: 時間の上限が無く、長い実行も置ける。VPC とサブネット (公開の IP か NAT。NAT は 1 か月の固定費が大きい)、コンテナのイメージ (ECR と、その版上げ) が要り、
  配る物が増える。1 分単位の最小課金 (https://aws.amazon.com/fargate/pricing/ の「1-minute minimum」)。15 分ごとの短い実行には重い。長い実行の置き場所が要るようになったら見直す
- **CodeBuild の EC2 の計算の種類 (`arm1.small` など)**: 分単位で切り上げで、15 分ごとの短い実行では Lambda の種類より高くなる。Lambda の種類の制約 (時間・ディスク) に当たったときの逃げ道にする
- **CodeBuild のソースを GitHub にする (設定を AWS から GitHub へ取りに行く)**: GitHub の接続 (CodeConnections) とその資格を AWS に置くことになり、GitHub の障害で定時の実行が止まる。却下 (3 節)
- **実行のたびに GitHub の Release から arata を取る (今のワークフローと同じ)**: 定時の実行が GitHub の取得に依る。却下 (3 節)
- **Slack のトークンを Secrets Manager に置く**: 1 つ 1 か月の費用がかかり、回転 (rotation) も要らない。SSM の SecureString で足りる。却下
- **`fast` だけを AWS に置き、daily・weekly は GitHub Actions に残す**: 定時の仕組みが 2 つになり、同じストアを順に待たずに書く。却下 (5 節)
- **Step Functions で手順を組む**: 手順ごとの再試行を細かく書けるが、手順はシェルの数行で、今のワークフローから離れる。費用と配る物が増える。却下
- **CDK で配る**: 配る先に `cdk bootstrap` が要る。0040 と同じ理由で却下

## 結果

- 良い点: 15 分ごとの実行の費用が 1 か月数 USD に下がる (GitHub Actions の 1 桁下)。定時の遅れが無くなる (Scheduler は 60 秒の精度。https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html)。
  arata・aratam のコードは変えず、arata は監査対象を読むだけのまま
- 引き受けるコスト: 利用者が配る物が 1 つ増える (`scheduler.yaml` と SSM のパラメータ)。定時の実行のログが GitHub ではなく CloudWatch Logs に出る。
  失敗が自然には届かず、静かな日の 1 行と任意のアラームで見張る。片付けと定時の実行が別の仕組みになり、まれに `STORE_CONFLICT` で片付けを出し直す
- 0101 の `fast` の常用はこの形を前提にする。0101 の段 (15 分の部品・`fast`) は、置き場所に依らずに進める

## 未確認の点 (段 1 で、sandbox と文書で確かめる)

- CodeBuild の Lambda の計算の種類の制約: 使えるディスク (`/tmp` だけに書ける。大きさは文書に書かれていない。SQLite の gzip を展開できるか)、
  用意されたイメージに `sha256sum`・`gzip` があるか (文書が挙げるのは AWS CLI v2・git・go・Python など)。無ければ go か Python で確かめるか、自前のイメージ (ECR) にする
- プロジェクトの `concurrentBuildLimit` が Lambda の種類に効くか。前の回が動いている間の `StartBuild` が、どのエラーで断られるか
- 断られた `StartBuild` を Scheduler が再試行するか (再試行の既定と、上限の設定)
- 1 回の時間 (ストアの出し入れを含む)。0101 の未確認の点と一緒に測る
- 東京の価格 (CodeBuild の Lambda の種類・SSM・CloudWatch Logs)。上の表は us-east-1 の例の値
