# 0110. おとりの鍵 (canary): どこにも使わず権限も無い IAM のアクセスキーを置き、使われた瞬間を critical で hourly / fast に知らせる (`canary_key`。CloudTrail の主体と accessKeyId の一致)

- 日付: 2026-12-07
- 状態: 提案
- 関係する判断: ADR 0013 (記録の遅れの引き直し)・0014 (暗黙の既定を持たない)・0036 (リポジトリに顧客の情報を書かない)・0063 (cloudtrail-s3)・
  0076 (アクセスキーの ID をそのまま残さない)・0082 (hourly と `min_severity`)・0101 (fast)・0103 (finding の一生)

例の値はすべて架空 (アカウントは `123456789012`、鍵の ID は `AKIAIOSFODNN7EXAMPLE`、利用者は `canary-ci-deploy`)。

## 背景

arata が今見ている盗まれた鍵の合図は、どれも「鍵の持ち主のふつうの動きと違う」ことに頼る (知らない送り元・知らない主体・拒まれた呼び出しの急増)。
正規の鍵は毎日使われるので、盗んだ人がその鍵で慎重に動くと、ふつうの動きに紛れる。

おとりの鍵は逆の形にする: **使われるはずのない鍵**を置き、使われたら、それだけで盗まれたと分かる。誤報が少なく (使う人がいない)、閾値も平常帯も要らない。
置き場所 (開発者の手元の設定、CI の秘密、サーバーの環境変数、内部の文書) のどれから漏れたかも、鍵ごとに置き場所を分ければ分かる。

オーナーの OK (2026-12-07、監査の穴の振り分けの第 1 弾「おとりの鍵」)。この ADR は文書だけで、実装と試験のアカウントでの確かめは後の段で行う。

## 鍵が使われたときに CloudTrail に残るもの (公開の文書を 2026-12-07 に読んだ)

| 問い | 文書に書いてあること | 出典 |
|---|---|---|
| IAM と STS の呼び出しは記録されるか | 「All IAM and AWS STS actions are logged by CloudTrail」「CloudTrail logs all authenticated API requests to IAM and AWS STS API operations」 | [IAM ユーザーガイド: Logging IAM and AWS STS API calls with AWS CloudTrail](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html) |
| 記録されないことがある STS の呼び出し | 「some non-authenticated AWS STS requests might not be logged because they do not meet the minimum expectation of being sufficiently valid to be trusted as a legitimate request」 | 同上 |
| ほかのサービスの呼び出し | 「Authenticated requests to other AWS service API operations are logged by CloudTrail, and these log entries contain information about who generated the request」 | 同上 |
| 拒まれた引き受け | 「CloudTrail does not log denied AWS STS requests in the target account for cross-account role assumptions」(引き受け先のアカウントには残らない) | 同上 |
| `sts:GetCallerIdentity` は権限が無くても通るか | 権限は要らず、明示の Deny を付けても呼べる (「No permissions are required to perform this operation. If an administrator attaches a policy to your identity that explicitly denies access to the sts:GetCallerIdentity action, you can still perform this operation」) | [STS API リファレンス: GetCallerIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html) |
| `sts:GetAccessKeyInfo` | 鍵の ID から持ち主のアカウントを返す。鍵の状態 (有効・無効・削除) は返さない。**どのアカウントの CloudTrail に残るかは書いていない** | [STS API リファレンス: GetAccessKeyInfo](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetAccessKeyInfo.html) |
| 記録の中の鍵の ID | `userIdentity.accessKeyId` は「The access key ID that was used to sign the request」。ただし「For security reasons, accessKeyId might not be present, or might be displayed as an empty string」 | [CloudTrail ユーザーガイド: userIdentity element](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html) |

ここから言えること (文書のとおり):

- 盗んだ人が最初に打つことの多い `sts:GetCallerIdentity` は、IAM と STS の呼び出しとして記録の対象で、おとりの鍵に権限が無くても成功する
- 権限の無い鍵でほかのサービスを呼ぶと拒まれるが、認証された呼び出しなので記録の対象 (拒まれた記録は `errorCode` が付く)
- 記録の `userIdentity.accessKeyId` は空のことがある。**鍵の ID だけで一致させると取りこぼす**ので、主体 (IAM ユーザーの ARN) でも一致させる

**未確認 (文書に無い。試験のアカウントで確かめる)**:

1. `GetCallerIdentity` の記録が、鍵の持ち主のアカウントのどのリージョンに残るか (グローバルの端点では us-east-1、リージョンの端点ではそのリージョン、と見込む)。LookupEvents で読めるか
2. 権限の無い鍵で呼んだ、拒まれた呼び出し (例: `s3:ListBuckets`・`ec2:DescribeInstances`・`iam:ListUsers`) が、持ち主のアカウントに `errorCode: AccessDenied` (または `Client.UnauthorizedOperation`) で残るか。`userIdentity` の `type`・`arn`・`accessKeyId` がどうなるか
3. `GetAccessKeyInfo` を**別のアカウントから**おとりの鍵の ID で呼んだとき、持ち主のアカウントに何か残るか (残らないと見込む。残らなければ、盗んだ人は持ち主に知られずに持ち主のアカウントを調べられる。この ADR の限り)
4. 無効にした鍵 (`Inactive`) で呼んだときに何か残るか (下の「置き方」の、試験の後に無効にする案の前提)
5. 記録の遅れ (呼んでから LookupEvents に出るまで)。今の `ingest_delay` の既定 (15 分) に収まるか

## 決定

### 1. 判定: `canary_key` (新しいチェック)

- 材料は CloudTrail の管理イベント (今の `cloudtrail-lookup`・`cloudtrail-s3` のソースのまま。クエリもソースも増やさない)
- 一致: 記録の `userIdentity.arn` が設定のおとりの主体 (IAM ユーザーの ARN) と同じ、**または** `userIdentity.accessKeyId` が設定のおとりの鍵の ID と同じ。
  成功も拒まれた呼び出しも、どの操作でも数える (`GetCallerIdentity` だけでも出す)
- 重大度は **critical** (使われたことそのものが盗まれた合図。下げる条件を持たない)。event 型、周期は hourly (雛形の hourly・fast・daily に入る。`min_severity: high` の hourly / fast でも届く)
- Key は `<おとりの主体の ARN>|<日>`。data に、操作 (`eventName` の集合)・送り元の IP・`userAgent` (長さを切る)・リージョン・成否・最初と最後の時刻・置き場所のラベル (下の設定)
- 収集: CloudTrail の収集は今、全部の管理イベントを読み、注目イベントだけを残す。おとりの主体・鍵に一致した記録を注目イベントに足す (残すのは一致したものだけ。鍵の ID は ADR 0076 のとおりそのまま残さず、一致したかの印と、ハッシュにして残す)

### 2. 設定: 鍵の ID の置き場は `arata.yaml`。秘密は置かない

```yaml
checks:
  canary_key:
    keys:
      - principal: arn:aws:iam::123456789012:user/canary-ci-deploy   # おとりの IAM ユーザー
        access_key_id: AKIAIOSFODNN7EXAMPLE                         # 鍵の ID (秘密ではない。秘密のアクセスキーはどこにも書かない)
        placed: ci-secrets                                          # 置き場所のラベル (data と通知に出す。英数字と - _ だけ)
```

- 既定は空で、書かなければ動かない (ADR 0014)。雛形にはコメントで例を出す
- 鍵の ID と主体の ARN は秘密ではないが、**監査のリポジトリ (顧客側) にだけ書く**。arata のリポジトリの例は架空の値だけ (ADR 0036)
- 秘密のアクセスキー (`SecretAccessKey`) は、arata・監査のリポジトリ・ワークフローのどれにも置かない。置き場所 (おとり) にだけある
- `config check` は、主体が IAM ユーザーの ARN の形か、鍵の ID が `AKIA` で始まる 20 文字か、同じ鍵が 2 回書かれていないかを確かめる

### 3. 置き方 (利用者の手。arata は書き込まない)

IAM のユーザーと鍵の作成は書き込みなので、利用者が手元で行う (arata は読み取り専用。設計書 8 章)。手順の形:

1. 権限の無い IAM ユーザーを作る (名前は置き場所の分かる、ふつうに見える名前。`canary` と名前に入れると盗んだ人に見抜かれる)。
   念のため、全部の操作を拒む inline ポリシー (`"Effect": "Deny", "Action": "*", "Resource": "*"`) を付ける (後から誰かが権限を付けても使えないように)。
   `GetCallerIdentity` は Deny でも成功する (上の表)
2. アクセスキーを 1 つ作る。秘密のアクセスキーは、置き場所に置くときだけ使い、ほかに残さない
3. 鍵の ID と主体の ARN を、監査のリポジトリの `arata.yaml` の `checks.canary_key.keys` に書いて PR にする
4. 置き場所に置く (開発者の手元の `~/.aws/credentials` のふつうに見える名前のプロファイル、CI の秘密、サーバーの環境変数、内部の wiki など)。
   **公開の場所 (公開のリポジトリ、公開のバケット) には置かない** (公開の場所では無関係の人の走査で毎日のように使われ、おとりの意味が無くなる)
5. 確かめ (下の 4 節) をして、arata が critical を出すことを見る
6. 置き場所を替えるときは、鍵を作り直し (古い鍵は削除)、設定の鍵の ID も替える

手順の具体 (CLI のコマンド、ポリシーの JSON、CloudFormation にするか) は、試験のアカウントで確かめる段で書く (オーナーに伺ってから)。
`deploy/iam/readonly-role.yaml` (読み取り専用ロール) には入れない (書き込みの資源を配る形にしない)。

### 4. 誤報: 自分たちが確かめたとき

- 置いた直後の確かめ (鍵で `GetCallerIdentity` を 1 回呼ぶ) は、本物と同じ critical になる。**確かめは出ることを見るためなので、黙らせる仕組みを持たない**
  (時間の窓で黙らせると、その窓に盗まれたときに見落とす)
- 確かめの finding は、人が `resolve` に理由 (`置いたときの確かめ`) を付けて片付ける (ADR 0103 の証拠: 同じ証拠では出直さない。次の使用は新規の critical)
- 確かめは、いつ・誰が・どの鍵で行ったかを監査のリポジトリの PR (設定を足した PR) に書く。通知を受けた人が「確かめか本物か」を PR で引ける
- 確かめの送り元の IP を allowlist で除くことはしない (盗んだ人が同じネットワークにいる形を落とす)

### 5. 既にあるチェックとの重なり

| チェック | おとりの鍵が使われたとき | 扱い |
|---|---|---|
| `new_principal` | おとりの IAM ユーザーが初めて動いた主体として medium で出る | そのまま出す (同じ出来事の別の見方)。`canary_key` の data の `related` に入れる |
| `principal_new_source` | 知らない送り元から使われたと出る (主体が承認済みなら) | そのまま。`related` |
| `access_denied` | 拒まれた呼び出しが多ければ幅・量で出る | そのまま。`related` |
| `unknown_assume_role` | おとりの鍵で AssumeRole を試すと high | そのまま (権限が無いので失敗の medium が多い見込み)。`related` |
| `iam_changes` | **置くとき**の CreateUser・CreateAccessKey・PutUserPolicy が medium で出る | 置くときの 1 回。人が置いたことを PR と突き合わせて片付ける |
| `credential_hygiene` | おとりの鍵は使われないので、「未使用のキー 90 日超」で毎週 medium になる | **おとりの主体を除く** (設定の `canary_key.keys` の主体)。除いたことを data の数に出す |

- `canary_key` は重ならない合図 (使われたことそのもの) なので、ほかのチェックの結果で重大度を変えない
- おとりの主体は allowlist の `principals` に入れない (入れると承認済みの主体になり、`principal_new_source` など「既知の主体」として扱う経路に入る)

### 6. 見えないもの (この ADR の限り)

- **データイベント** (S3 の GetObject など) は、trail でデータイベントを有効にしていなければ記録されない。LookupEvents は管理イベントだけ。おとりの鍵には権限が無いので、データの読み出しは拒まれる (拒まれた記録が残るかは未確認の 2)
- **読むリージョンの外**: `cloudtrail-lookup` は `regions` (既定は aws.region と us-east-1) だけを読む。ほかのリージョンの拒まれた読み取りは、`trail_unused_regions` (書き込みだけ) でも見えない。
  全リージョンを記録する trail を `cloudtrail-s3` で読めば見える
- **持ち主に残らない呼び出し**: `GetAccessKeyInfo` を別のアカウントから呼ぶ形 (未確認の 3)。記録されない STS の呼び出し (上の表の「non-authenticated」)
- 記録の遅れの分だけ遅れる (最悪で `ingest_delay` + 取得の間隔。fast なら 15 分の格子)

## 検討した選択肢

- **鍵の ID だけで一致させる**: 文書が「accessKeyId は空のことがある」と書いているので、取りこぼす。主体の ARN と両方で一致させる
- **主体の ARN だけで一致させる**: 同じユーザーに鍵が 2 つあると、どの置き場所から漏れたか分からない。鍵の ID も書けるようにする (主体だけでも動く)
- **allowlist の `principals` に `tags: [canary]` で書く**: allowlist は「既知で許す」の一覧で、おとりは「使われたら必ず報告する」。意味が逆なので、チェックの設定に置く
- **arata がおとりのユーザーと鍵を作る**: 書き込み (arata は読み取り専用。例外は資格情報のレポートの生成だけ)。秘密のアクセスキーを arata が扱うことにもなる。却下
- **確かめの期間を設定で黙らせる**: 4 節のとおり、その期間に盗まれたら見落とす。却下
- **外部のおとりのサービス (おとりの鍵を配るサービス) を使う**: 鍵の持ち主のアカウントがそのサービスのものになり、盗んだ人が `GetAccessKeyInfo` で見抜ける。顧客のアカウントに置けば見抜けない。また外部のサービスに依存しない (ADR 0017 の考え)

## 結果

- 良い点: 盗まれた鍵が使われた瞬間 (最初の `GetCallerIdentity` を含む) を、閾値も平常帯も無しに critical で知らせる。誤報は自分たちの確かめだけ。置き場所ごとに鍵を分ければ、どこから漏れたかが分かる。収集のクエリは増えない
- 引き受けるコスト: 利用者が IAM のユーザーと鍵を作って置く手間。置き場所の管理 (替えるときに鍵を作り直す)。`credential_hygiene` に除く条件が 1 つ増える。
  文書に無い 5 つの点 (上の「未確認」) を試験のアカウントで確かめるまで、拒まれた呼び出しと別のアカウントからの調べが見えるかは分からない
- 次の段: (1) 試験のアカウントで未確認の 5 つを確かめる (IAM のユーザーとアクセスキーの作成なので、オーナーに伺ってから。手順はその段で書く)、(2) 結果でこの ADR を直して採用を伺う、(3) 実装 (チェック・設定・収集の印・`credential_hygiene` の除外・playbook・攻撃の事例の表)
