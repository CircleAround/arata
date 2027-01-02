# security-audit

AWS のログを [arata](https://github.com/CircleAround/arata) で定時に監査し、aratam で Slack に通知するリポジトリです。
この一式は `arata repo init` (arata v0.68.0) が書き出しました。

```sh
arata repo init --owner example-org --repo security-audit --accounts prod,staging --audit-account 111122223333 --store-bucket example-arata-store --region ap-northeast-1 --alert-channel C0123456782 --schedule --collect-every 1h --flash --out .
```

- 手順の理由と、設定の点検のしかたは、arata のリポジトリの [examples/github-actions/README.md](https://github.com/CircleAround/arata/blob/v0.68.0/examples/github-actions/README.md) (以下「説明書」) にあります
- AI (LLM) に手伝わせるときは、`arata help ai runtime` と `arata help ai onboarding` を読ませます

## 入っているもの

| 場所 | 中身 | 直し方 |
|---|---|---|
| `.github/workflows/` | 定時の監査、finding の片付け、試しの通知、PR の検査、クラウドの事業者の IP の範囲の取り直し (下の「クラウドの事業者の IP の範囲」。`--collect-every` を付けたときは、取得だけの定時も。下の 9) | 手で直さない (下の「版を上げる・アカウントを足す」) |
| `ip-ranges.tsv` | クラウドの事業者の IP の範囲の一覧 (`arata-ipranges.yml` が作る。最初は無い) | 手で直さない。取り直しの PR で入れる |
| `ip-orgs.tsv` | IP の組織 (会社名) と国の表 (`arata-iporgs.yml` が作る。最初は無い。約 25MB) | 同上 |
| `.gitattributes` | `ip-orgs.tsv` の差分を GitHub の画面で畳む | 自由に足す (`arata repo init` は、既にあるものを書き直さない) |
| `github/` | GitHub の設定の Terraform (非公開、main の保護、Actions の許可、environment `audit`。fork の禁止は確かめるだけ)。秘密には触れない | 同上 |
| `aws/<アカウント>/` | アカウントごとの `arata.yaml`・`allowlist.yaml`・`aratam.yaml` | **PR で育てる** (`arata repo init` は、既にあるものを書き直さない) |

監査するアカウント: `prod`、`staging`

この一式が揃っているか・秘密が足りているかは、いつでも `arata repo check` で確かめられます (読むだけです。下の 4)。

```sh
# ファイルだけを見る (PR の検査と同じ)
arata repo check --owner example-org --repo security-audit --accounts prod,staging --audit-account 111122223333 --store-bucket example-arata-store --region ap-northeast-1 --alert-channel C0123456782 --schedule --collect-every 1h --flash --out .

# GitHub の environment と、秘密の名前も見る
GITHUB_TOKEN="$(gh auth token)" arata repo check --owner example-org --repo security-audit --accounts prod,staging --audit-account 111122223333 --store-bucket example-arata-store --region ap-northeast-1 --alert-channel C0123456782 --schedule --collect-every 1h --flash --out . --github
```

## 置く順番

**先に契約を確かめます。** この一式は、秘密と実行用ロールを GitHub の environment で守ります。非公開のリポジトリで environment を使うには、**GitHub Team 以上 (個人のアカウントなら Pro) の契約**が要ります。
使えない契約では、この一式は使えません。代わりに、AWS の中の ECS (arata のリポジトリの `deploy/ecs`) か、手元のサーバーで動かします。

このリポジトリは、**1 つの会社 (監査を任される組織) のアカウントだけ**を監査する形を勧めます (1 の「会社ごとに、リポジトリと実行用ロールを分ける」)。

順番を守ってください。特に、**environment (3) はワークフロー (5) より先**に作ります。
無い environment を参照するワークフローが動くと、GitHub は同じ名前の environment を、制限なしで自動で作ります。

### 1. AWS のスタックと、Slack アプリ

arata のリポジトリの v0.68.0 のタグから、2 つのテンプレートを取得して置きます (説明書の「用意するもの」の 1 と 2)。

```sh
# 実行の仕組み (OIDC プロバイダ・ストアのバケット・実行用ロール)。arata を動かす側のアカウントに 1 つ
aws cloudformation deploy --stack-name arata-runner \
  --template-file deploy/github-actions/runner.yaml \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides \
    GitHubRepository=example-org/security-audit \
    GitHubEnvironment=audit \
    StoreBucketName=example-arata-store \
    AuditRoleArns=<読み取り専用ロールの ARN。アカウントの数だけ、カンマ区切り>

# 読み取り専用ロール。監査対象のアカウントごとに 1 つ
aws cloudformation deploy --stack-name arata-readonly \
  --template-file deploy/iam/readonly-role.yaml \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides TrustedPrincipalArn=<実行用ロールの ARN (上のスタックの出力 RunnerRoleArn)> \
    AllowedLogGroupNames="$(arata config role-params -c aws/<アカウント>/arata.yaml --format json | jq -r .parameters.AllowedLogGroupNames)"
```

- `AllowedLogGroupNames` は、読み取り専用ロールにログの中身を読ませるロググループの一覧です (arata の ADR 0062)。既定は無く、作るときも更新するときも必ず渡します。
  `aws/<アカウント>/arata.yaml` の `sources` にロググループがまだ無ければ、`arata config role-params` は `none` (どれも読ませない) を出します。
  ロググループのソースを足したら、**一覧に入れる前にそのロググループの中身の種類を確かめ** (利用者の操作のログ・個人情報が混ざっていないか。arata には判断できません)、
  同じコマンドでスタックを更新します。しないと、そのソースだけが `ACCESS_DENIED` になります。全部を読ませる (絞らない) なら `AllowedLogGroupNames='*'` です

- `GitHubRepository` は、OIDC トークンの `sub` の形に合わせます。2026-07-15 より後に作ったリポジトリは ID 入りの形です (説明書の 1 の注意)。
  リポジトリをこれから作るなら、3 の後に ID が決まるので、3 → 1 の順でもかまいません
- ストアのバケットは `example-arata-store` (ワークフローと `aws/<アカウント>/arata.yaml` に書いてある名前)、リージョンは `ap-northeast-1` です

通知は Slack の bot で送ります。Slack アプリを、arata のリポジトリの `deploy/slack/app-manifest.yaml` から作ってワークスペースに入れ (arata の README の「bot トークンで送る」)、
bot を、通知のチャンネル (通常用と、分けるなら緊急用) と、知らせのチャンネル (`C0123456782`。定時の通知が送れなかったときに、ここへ知らせます) に招待します (`/invite @<bot の名前>`)。
招待していないチャンネルには送れません。

### 会社ごとに、リポジトリと実行用ロールを分ける

監査のリポジトリは、**会社 (監査を任される組織) ごとに 1 つ**にすることを勧めます。実行用ロール・リポジトリ・秘密の 1 組が複数の会社に届いていると、
乗っ取りや取り違え (ある会社の指摘が、別の会社の Slack に届く) の被害が、全部の会社に及びます。
1 つのリポジトリで複数のアカウントを回す形 (`--accounts`) は、同じ会社のアカウント (prod と staging など) に使います。

会社ごとに、`arata repo init` を別のリポジトリに向けて流し、**実行用ロールも会社ごとに作ります**。同じ AWS アカウントに 2 つ目以降の実行の仕組みを置くときは、
スタックの名前を変え、次のパラメータを変えます (1 のコマンドとの違いだけ)。

```sh
aws cloudformation deploy --stack-name arata-runner-<会社の名前> \
  --template-file deploy/github-actions/runner.yaml \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides \
    RoleName=arata-runner-<会社の名前> \
    OIDCProviderArn=<1 つ目のスタックの出力 OIDCProviderArn> \
    GitHubRepository=<その会社のリポジトリ> \
    GitHubEnvironment=audit \
    AuditRoleArns=<その会社の読み取り専用ロールだけ>
```

| パラメータ | 2 つ目以降で変えること |
|---|---|
| スタックの名前、`RoleName` | 会社ごとに別の名前にする (ロールの名前は、アカウントの中で 1 つだけ)。既定の `arata-runner` は 1 つ目が使っている |
| `OIDCProviderArn` | 1 つ目のスタックの出力を渡す (GitHub の OIDC プロバイダは、アカウントに 1 つしか作れない。空のままだと、作ろうとして失敗する) |
| `GitHubRepository` | その会社のリポジトリ。信頼は 1 つのリポジトリの完全一致なので、ほかの会社のリポジトリからは引き受けられない |
| `AuditRoleArns` | その会社の読み取り専用ロールだけ。ほかの会社のロールを並べない |
| `StoreBucketName` | 空のままにするか、別の名前にする。**ストアのバケットは、スタックごとに別に作られる** (実行用ロールは、自分のスタックのバケットしか読み書きできない)。`--store-bucket` には、そのスタックの出力のバケットを書く |

- 読み取り専用ロール (`readonly-role.yaml`) の `TrustedPrincipalArn` には、その会社の実行用ロールを渡します。ほかの会社の実行用ロールは、信頼ポリシーに無いので引き受けられません
- 既知リストの「監査する側のアカウント」(`account:`) は、そのアカウントの全主体を承認します。実行用ロールを会社ごとに分けても、同じアカウントに置いていれば、arata はどの実行用ロールからの引き受けかを見分けません
  (監査対象の CloudTrail には、呼び出し元のアカウント ID しか残りません)。引き受けられる主体を絞るのは、読み取り専用ロールの信頼ポリシーです
- Slack の秘密は、リポジトリごとの environment に置きます。**bot トークンは、bot を招待したすべてのチャンネルに投稿できます** (読むことはできません)。同じトークンを複数の会社のリポジトリに置くと、
  1 つのリポジトリから読み出されたときに、ほかの会社のチャンネルにも投稿できます。**Slack アプリ (トークン) を会社ごとに作り**、bot を招待するのは通知に使うチャンネルだけにします
- 既に 1 つのリポジトリで複数の会社を回しているときは、会社ごとに新しいリポジトリを書き出し、`aws/<アカウント>/` の設定を移します。ストアは、新しいバケットへ写すか、新しく `arata init` します

ストアを新しいバケットへ写す手順です (`<アカウント>` はストアの prefix で、例は `example-account`。バケット名は `example-arata-store-old` と `example-arata-store-new`)。
S3 のストアは、実行の始めにオブジェクトの ETag を読み、書き込みの条件 (If-Match / If-None-Match) にするだけで、ETag やバケット名をストアの中に持ちません。だから、オブジェクトをそのまま写せば、新しい側で続けられます。

1. **古い側で、ストアに書くものを全部止めます。** 古いリポジトリの定時 (audit・collect) と片付け (triage) を止め、走っている実行が無いことを確かめます。新しい側もまだ動かしません。
   リポジトリをまたぐと Actions の concurrency の待ち合わせが効かないので、両方から同時に書かせてはいけません
2. 写します。prefix (アカウント名) は同じにします。**今の版だけが写ります** (古い版の履歴は写りません)

   ```sh
   aws s3 sync s3://example-arata-store-old/<アカウント> s3://example-arata-store-new/<アカウント>
   ```

3. 確かめます。
   - 両方の `aws s3api list-objects-v2 --prefix <アカウント>/` の Key と Size が一致する
   - `arata review --format json` の出力が両方で同じ
   - `arata run --dry-run` の件数と check・key が同じ (finding の ID は first_seen を含むので、新規の分は回ごとに違います)
4. 新しい側を動かします。取得は前の位置から続き、ack・snooze の状態も引き継がれます
5. 古いバケットの写した prefix は、新しい側が数日動いたのを確かめてから消します

### 2. この一式を手元に置く

もう済んでいます (この README がその結果です)。まだ push しません。

### 3. GitHub の設定を当てる

Terraform (1.7 以降) を使い、リポジトリの admin を持つ人が手元で当てます。認証は環境変数で渡し、ファイルに書きません。

```sh
export GITHUB_TOKEN="$(gh auth token)"
terraform -chdir=github init
terraform -chdir=github plan     # 何が変わるかを読む
terraform -chdir=github apply
```

- **リポジトリがまだ無いとき**: そのまま当てると、非公開のリポジトリを最初のコミット付きで作ります
- **リポジトリが既にあるとき**: 先に、今ある設定を取り込みます (下の「既にあるリポジトリを取り込む」)。取り込まずに当てると、「同じ名前がある」というエラーで止まるか、
  同じ役目のルールセットがもう 1 つできます
- 宣言に持つのは、セキュリティに効く項目だけです。説明やマージの方式などは、画面で自由に変えられます
- PR の承認を必須にするなら、`-var required_approving_review_count=1` を付けます (2 人以上で運用するときに勧めます)
- main の保護と environment は、非公開のリポジトリでは GitHub の有料プランが要ります
- Terraform の state は手元に残ります (`.gitignore` 済み)。別の人が当てるときは、上の `import` で取り込み直します
- **fork の禁止は、Terraform が値を送らず、確かめるだけです** (`check "private_forking_forbidden"`)。非公開の fork を禁じた組織では、GitHub が値の送信を断るためです。
  許しているなら、plan と apply の最後に警告が出て、`arata repo check --github` が ng になります。直し方は、組織の設定で非公開の fork を禁じる (勧めます) か、
  このリポジトリだけ禁じるかです (repo check が両方のコマンドを出します)
- **前の版の一式で作りかけのまま止まったとき** (`422 This organization does not allow private repository forking`): リポジトリは作られていて、
  state に tainted で残っています。この版の一式に上げてから、取り込みを解いて当て直します。plan でリポジトリが作り直しにならないことを確かめてから apply します:

  ```sh
  terraform -chdir=github untaint github_repository.audit
  terraform -chdir=github plan     # github_repository.audit が「作り直し」でないこと
  terraform -chdir=github apply
  ```
- Terraform に無い設定 (fork の PR へのワークフローの権限、OIDC の `sub` の形、組織の fork の設定、書き込み権限を持つ人) は、説明書の「実行するリポジトリと環境を堅くする」で点検します

### 4. 秘密を登録する

最初は、秘密は 1 つも登録されていません。`arata repo check` に `--github` を付けて流すと、足りない秘密の名前と、そのまま打てる登録のコマンドが出ます。

```sh
GITHUB_TOKEN="$(gh auth token)" arata repo check --owner example-org --repo security-audit --accounts prod,staging --audit-account 111122223333 --store-bucket example-arata-store --region ap-northeast-1 --alert-channel C0123456782 --schedule --collect-every 1h --flash --out . --github
```

出たコマンド (`gh secret set <名前> --env audit -R example-org/security-audit`) を、名前ごとに打ちます。`gh` が値を端末で聞くので、貼り付けます (値はシェルの履歴に残りません)。
登録したら、同じ `arata repo check … --github` をもう一度流し、`ng` が無くなることを確かめます。

| 名前 | 値の形 | 取得元 |
|---|---|---|
| `ARATA_RUNNER_ROLE_ARN` | `arn:aws:iam::123456789012:role/arata-runner` | 1 の実行の仕組みのスタックの出力 `RunnerRoleArn` |
| `ARATA_AUDIT_ROLE_ARNS` | 読み取り専用ロールの ARN を、アカウントの名前から引く JSON (例 `{"<アカウント>": "arn:aws:iam::123456789012:role/arata-readonly"}`) | 1 の読み取り専用ロールのスタックの出力 (アカウントごと) |
| `ARATAM_SLACK_BOT_TOKEN` | `xoxb-…` | 1 の Slack アプリの「OAuth & Permissions」の Bot User OAuth Token |

- 要る秘密は、この 3 つだけです。`arata repo check` は GitHub を読むだけで、秘密を登録しません。秘密の値も読みません (GitHub は、名前と更新日時しか返しません)
- `arata repo check --github` は、ほかに次も確かめます: environment `audit` があり、デプロイできるブランチが既定のブランチだけであること。
  この一式が使わない秘密が environment に残っていないこと (消すコマンドが出ます)。リポジトリの secrets (environment でないもの) に秘密が置かれていないこと
- リポジトリの secrets (Settings → Secrets and variables → Actions) には置きません。どのブランチのジョブにも渡ります
- 読むのに使う鍵 (`GITHUB_TOKEN`) には、リポジトリの admin の権限が要ります (3 で使ったものと同じ)。`arata` は鍵を保存しません

### 5. 最初の PR で一式を入れる

`aws/<アカウント>/` の設定 (`arata.yaml` の `sources` など) を自分の環境に合わせてから、ブランチを push して PR を作ります。
PR の検査 (`check`) が通ることを確かめてマージします。検査は、設定の形 (`config check`) と、この一式が揃っていること (`arata repo check`) を見ます。この時点では、定時の実行は入っていません。

### 6. 試しの通知と、試しの実行

Actions の画面から手動で実行します (どちらも main で)。

- `arata-notify-test`: Slack へ試験メッセージを 1 通送ります。送り先 (`route`) を変えて、通常用 (`normal`)・緊急用 (`urgent`)・知らせ (`alert`) を、アカウントごとに確かめます。
  bot がそのチャンネルに招待されていなければ、ここで分かります (`slack error=not_in_channel`)
- `arata-audit` を `dry_run` で: 監査と同じ認証・設定で流し、ストアに書かず、通知もしません。結果は件数だけがログに出ます

### 7. 導入の流れ

`arata help ai onboarding` の順番で、手元で行います: `arata doctor` → `arata init` (ベースラインの収集) → 通知をつながない最初の run → 出た指摘の片付け。
最初の run で、長く溜まっていたものが一度に出ます。これを片付けてから、定時の通知を始めます。

### 8. 定時を有効にする

同じ引数に `--schedule --force` を足して書き直し、PR で入れます (変わるのは `arata-audit.yml` の `schedule` だけです)。

### 9. 取得だけを短い間隔で回す (任意)

この一式は、取得だけを `1h` ごとに回しています (`.github/workflows/arata-collect.yml`。cron `25 * * * *`)。取得の前に `hourly` のプロファイルを判定し、重大度の下限 (`min_severity`) 以上だけを知らせます (`--flash`)。

取得 (`arata collect --incremental`) を daily と別に短い間隔で回すと、毎朝の daily は読み直さずに判定だけに近づき、
1 回の収集が上限 (`max_collect`) に当たって一部だけになることも減ります。入れるときは、同じ引数に `--collect-every 1h` (`1h`・`2h`・`3h`・`4h`・`6h`・`8h`・`12h`) を足し、
`--force` で書き直して PR で入れます (`--schedule` と一緒にだけ使えます)。やめるときは外して書き直し、残った `arata-collect.yml` を消します (`arata repo check` が「この版の一式に無い」と出します)。

- 集めるのは CloudTrail の種類と、`collect: hourly` を書いた cloudwatch-logs のソースだけです。日の頭から読み直すソースは daily が読みます
- `aws/<アカウント>/arata.yaml` のソースに `max_collect` を書いておくと、止まった後の追いつきでも 1 回の時間が認証の期限 (1 時間) に収まります
- 監査と同じ concurrency の group で動くので、daily とぶつかっても、どちらかが待ってから動きます (取り消さず、ストアの取り合いにもなりません)
- 取得は Slack に何も送りません。失敗しても集めるはずだったものは失われず、daily が続きを自分で集めます。失敗が続くと Actions の画面で赤になり、
  daily の時間が戻って `max_collect` に当たれば、daily の通知に「一部だけ」と出ます
- GitHub Actions の時間が増えます。1 回ごとに分へ切り上げるので、`1h` ならアカウントごとに 30 日で少なくとも 720 分です。抑えたいときは間隔を長くします
- `--flash` も足すと、取得の前に `hourly` のプロファイルを判定し、`aws/<アカウント>/arata.yaml` の `profiles.hourly` の `min_severity` (雛形では `high`) 以上だけを、
  次の朝を待たずに通知します (ルートの利用・知らない主体の ECS Exec・allowlist に無い呼び出し元の AssumeRole など)。下限より下 (既知の主体の ECS Exec、
  知らない主体の失敗した ECS Exec など) は、その回では記録せず、これまでどおり daily が新規として知らせます。新規が無い回は何も送りません。
  `min_severity` が無い `arata.yaml` は、PR の検査 (`arata repo check --flash`) が止めて、足す行を出します

## クラウドの事業者の IP の範囲

`rate_limited_ip`・`login_bruteforce` の指摘に、その IP がクラウドの事業者 (AWS・Google Cloud・Azure・OCI) の範囲かを添えられます (ADR 0095。重大度は変えません)。
arata は一覧を同梱しないので、このリポジトリの直下の `ip-ranges.tsv` に置き、`aws/<アカウント>/arata.yaml` の `ip_ranges: ../../ip-ranges.tsv` で読ませます。

- `arata-ipranges.yml` が毎月 1 日 (03:17 UTC) に 4 つの公開の一覧を取り、`arata ipranges build` でまとめます。差分があれば枝 `arata-ipranges/update` に push し、
  題「[arata-ipranges] IP の範囲の一覧の更新」・ラベル `arata-ipranges` の Issue に、PR を作る URL を書きます (開いていればコメントを足します)
- PR は人が作り、差分を見てマージします (Actions には PR を作らせません。人が作った PR では、必須のチェックも動きます)
- 開いている Issue は `gh issue list --label arata-ipranges --state open` で拾えます
- 取れない事業者が 1 つでもあれば、何も push せずに失敗します (Actions の画面で赤になります)。Azure の頁の形が変わったときも止まります
- 始めるときは、Actions の画面から `arata-ipranges` を手で動かし、できた PR をマージしてから、`arata.yaml` の `# ip_ranges:` の行のコメントを外して PR で入れます
- `arata doctor` は、一覧の一番古い版が 90 日より前なら warn にします。手順と一覧の意味は `arata help ai ip_ranges` にあります

## IP の組織と国の表

`user_multi_source` (同じ利用者が 1 時間に多数の送り元から使われた) の high を、送り元の会社と国で絞れます (ADR 0129)。クラウド・Tor・3 か国・8 社のどれにも当たらなければ medium になり、
毎時の通知に出ず、毎日の報告に残ります。表が無い・古い・引けないときは、絞らずに high のまま、理由を報告に出します。

表は [IP Geolocation by DB-IP](https://db-ip.com) の DB-IP Lite ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)) を、`arata iporgs build` でまとめ直したものです (元のデータから、形と会社名の表記を変えています)。
arata は表を同梱しないので、このリポジトリの直下の `ip-orgs.tsv` に置き、`aws/<アカウント>/arata.yaml` の `ip_orgs: ../../ip-orgs.tsv` で読ませます。

- `arata-iporgs.yml` が毎月 3 日と 10 日 (04:17 UTC) に ASN と国の一覧を取り、まとめて確かめます。差分があれば枝 `arata-iporgs/update` に push し、
  題「[arata-iporgs] IP の組織と国の表の更新」・ラベル `arata-iporgs` の Issue に、確かめの結果と PR を作る URL を書きます (開いていればコメントを足します)
- PR は人が作り、Issue の確かめの結果 (答えの分かっている IP・前の表からの増減) を見てマージします。差分は十数万行あり、人が中身を読む必要はありません
- その月の版がまだ無ければ、前の月の版を使って警告を出します。10 日以降は戻さずに失敗します。確かめに外れたときも、何も push せずに失敗します (Actions の画面で赤になります)
- 始めるときは、Actions の画面から `arata-iporgs` を手で動かし、できた PR をマージしてから、`arata.yaml` の `# ip_orgs:` の行のコメントを外して PR で入れます。`ip_ranges` (クラウドと Tor の一覧) も要ります
- 表は版の月の 1 日から 62 日で期限が切れ、今までの判定 (high) に戻ります。45 日を過ぎると、報告と `arata doctor` が先に知らせます
- リポジトリは年に約 7MB 増えます。前から `.gitattributes` があるリポジトリでは、`ip-orgs.tsv linguist-generated` の行を自分で足すと、差分が画面で畳まれます
- 手順と表の意味は `arata help ai ip_orgs` にあります

## チャンネルを変える

通知のチャンネル ID は、`aws/<アカウント>/aratam.yaml` だけが持っています (`arata repo init` は、既にある `aratam.yaml` を書き直しません)。

1. 新しいチャンネルに、bot を招待します (`/invite @<bot の名前>`)
2. `aws/<アカウント>/aratam.yaml` の `slack.channel` (緊急用なら `slack.urgent_channel`) の 1 行を、新しいチャンネル ID (`C0123456789` の形) に直します
3. PR を出します。PR の検査が、ID の形と、一式との組を確かめます
4. マージしたら、`arata-notify-test` で、新しいチャンネルに届くことを確かめます

- 秘密は変わりません (トークンは同じです)
- **知らせのチャンネル**は、ワークフローに書いてあります。変えるときは、上のコマンドの `--alert-channel` を直して `--force` を足して流し、PR で入れます (下の「版を上げる・アカウントを足す」)。
  `none` にすると、知らせの段階ごと無くなります
- 定時の通知が送れなかったことの知らせは、同じ bot トークンで送ります。**トークンそのものが使えないとき (未登録・失効) は、知らせも届きません**。
  トークンを入れ替えたときは、`arata-notify-test` を流して確かめます

## 既にあるリポジトリを取り込む

リポジトリや、その設定 (ルールセット、environment など) が既にあるときは、`github/` を当てる前に、今あるものを Terraform の state に取り込みます。
GitHub の設定の Terraform を手で作っていた場合も、同じ手順です。取り込みは読むだけで、GitHub の側は何も変わりません。

**1. 古い宣言と state をどける** (Terraform を手で作っていた場合)

- `github/` に残っている、この一式のものでない `.tf` と、`github/secrets/` (これまでの版の「秘密の箱」。この版では使いません) を消します。Terraform は同じディレクトリの `.tf` を全部当てるので、残すと宣言が二重になります。
  `arata repo check` が、残っている `.tf` を「この版の一式に無い」と出します
- **古い state (`terraform.tfstate`) は、`github/` の外へ移します** (消さずに取っておきます)。古い state のまま当てると、Terraform は「古い宣言のリソースを消して、新しい宣言のリソースを作る」と計画します。
  リポジトリそのものが「消す」に入り得ます。新しい state から始めて、下の 2 で取り込み直します

**2. 取り込む**。あるものだけを取り込みます (無いものは、当てたときに作られます)。ID は `gh api` で調べます (どれも読み取りです)。

```sh
export GITHUB_TOKEN="$(gh auth token)"
terraform -chdir=github init

# リポジトリ、Actions の許可、GITHUB_TOKEN の既定の権限 (ID はリポジトリの名前)
terraform -chdir=github import github_repository.audit security-audit
terraform -chdir=github import github_actions_repository_permissions.audit security-audit
terraform -chdir=github import github_workflow_repository_permissions.audit security-audit

# main のルールセット (ID は <リポジトリの名前>:<ルールセットの ID>)
gh api repos/example-org/security-audit/rulesets --jq '.[] | "\(.id)  \(.name)  \(.target)  \(.enforcement)"'
terraform -chdir=github import github_repository_ruleset.default_branch security-audit:<ルールセットの ID>

# environment と、デプロイできるブランチ (ID は <リポジトリの名前>:audit と、<リポジトリの名前>:audit:<ポリシーの ID>)
terraform -chdir=github import github_repository_environment.audit security-audit:audit
gh api repos/example-org/security-audit/environments/audit/deployment-branch-policies --jq '.branch_policies[] | "\(.id)  \(.name)  \(.type)"'
terraform -chdir=github import github_repository_environment_deployment_policy.audit_branch security-audit:audit:<main のポリシーの ID>
```

- main を守るルールセットが複数あるときは、PR 必須などを持つ 1 つを取り込みます。残りは、当てた後に画面で消すか、そのまま残します (ルールセットは重ねて効き、厳しいほうが勝ちます)。
  取り込まなかった場合は、`arata-default-branch` という名前のルールセットがもう 1 つできます
- デプロイできるブランチが「すべて」のまま (ポリシーが 1 つも無い) なら、最後の取り込みは要りません。当てると `main` だけになります
- 従来のブランチ保護 (ルールセットではないもの) は、この宣言の対象外です。あれば、そのまま残ります (`gh api repos/example-org/security-audit/branches/main/protection`)

**3. plan を読んでから当てる**

```sh
terraform -chdir=github plan
```

- **「destroy」が 0 であること**を確かめます (`Plan: … 0 to destroy`)。0 でなければ当てずに、1 の state と、取り込みの漏れを見直します
- 「change」に出るのは、この一式の宣言に揃える変更です。読んで、意図しない緩和が無いことを確かめます。よく出るもの:
  ルールセットの名前が `arata-default-branch` に変わる。迂回できる主体 (`bypass_actors`) が外れる。environment のレビュー担当と待ち時間が外れる (定時の実行が止まるため、付けません)。
  許可する action が、GitHub 製と `aws-actions/configure-aws-credentials` だけになる (ほかの action を使うワークフローがあれば、動かなくなります)
- 説明・トピック・マージの方式などは、変更に出ません (宣言に持たない項目です)。出たら、当てる前に arata の側に知らせてください
- 秘密は、Terraform の対象ではありません。既に登録してある秘密は、そのまま使われます。足りないもの・余っているものは `arata repo check … --github` が出します (4)
- Webhook で送っていた `aratam.yaml` を持ち込むと、`arata repo check` が、`slack` の節に書く行を出します (この一式のワークフローは、bot トークンだけを渡します)

## 版を上げる・アカウントを足す

新しい版の arata で、上のコマンドに `--force` を足して流します。アカウントを足すときは `--accounts` に名前を足します。

- 書き直すのは生成物 (`.github/`、`github/`、この README、`.gitignore`) だけです。`aws/<アカウント>/` は、無いものだけを作ります
- 書き直す前に、`--diff` で何が変わるかを見られます (`--format json` で機械向け。差があれば終了コード 1)
- 足したアカウントには、`--channel <アカウント>=<チャンネル ID>` と `--urgent-channel <アカウント>=<チャンネル ID>|same` も要ります (端末から打てば、聞かれます)。
  既にあるアカウントのチャンネルは、聞かれません
- 書き直した結果は PR にして、差分を確かめてからマージします
- **ワークフローは、上げた版の arata と同じ版の生成物に入れ替えます** (`--force` で書き直したものをそのまま使う)。古い版のワークフローには、新しい版の入力 (片付けの `force` など) がありません。
  arata の版だけを上げると、例えば表が許さない ack (high 以上など) は止まるのに、Actions から `force` で通す入力が無くなります
- **`aws/<アカウント>/arata.yaml` は書き直されません**。新しい版で雛形が足した設定は、`arata config init --diff -c aws/<アカウント>/arata.yaml` に `missing_key` として出るので、手で足します。
  例: weekly の `silenced: true` (週次の報告と通知に「黙らせているもの」を出す。ADR 0068)
- 同じ場所の `arata.yaml`・`allowlist.yaml`・`aratam.yaml` の 1 行目 (`# yaml-language-server: …`) は、エディタが補完と検査に使うスキーマの URL です。版を上げたら、URL の版も書き換えます
  (`arata.yaml` の行が古ければ、同じ `--diff` に `schema_url` として出ます)。コメントなので監査には影響せず、要らなければ消せます
- アカウントを足したら、1 の `AuditRoleArns`、4 の `ARATA_AUDIT_ROLE_ARNS` (同じ `gh secret set` で入れ直します)、足したアカウントの読み取り専用ロールと `arata init`、bot の招待も要ります
