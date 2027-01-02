# 0191. 実行用ロールのひな形は、GitHub の environment だけを受ける

- 日付: 2027-01-03
- 状態: 採用
- 置き換える判断: ADR 0057 の「`GitHubEnvironment` の既定は空」「移行の期間は `KeepBranchSubject=true` で作る」「environment を使えない構成を残す」。0057 のほかの決定はそのまま

Issue #446。例の値はすべて架空。

## 背景

`deploy/github-actions/runner.yaml` は、信頼の形を 3 つ持っていた。

| 形 | `sub` | 弱い所 |
|---|---|---|
| environment | `repo:…:environment:audit` の 1 つ | なし |
| 移行の期間 (`KeepBranchSubject=true`) | environment とブランチの 2 つ | environment を参照しない main のワークフローからも引き受けられる。戻し忘れても気づかない |
| environment なし (既定) | `repo:…:ref:refs/heads/main` の 1 つ | 秘密をリポジトリの secrets に置くので、書き込み権限のある人が、別のブランチから読み出せる |

弱い形が既定だったので、`GitHubEnvironment` を書き忘れると、黙って弱い形になった。

## 決定

1. **`GitHubEnvironment` を必須にする。** 既定を消し、空も拒む。書き忘れと空は、スタックを作る前に止まる
2. **ブランチの `sub` を受ける形を消す。** `KeepBranchSubject` と、2 つの条件 (`UseEnvironment`・`AlsoAllowBranchSubject`) を消す。`sub` は environment の 1 つ、`ref` はいつも付ける
3. **environment を使えない契約では、GitHub Actions の形は使えない。** 非公開のリポジトリで environment を使うには、GitHub Team 以上 (個人なら Pro) が要る。
   文書の冒頭で先に知らせ、AWS の中の ECS (ADR 0156) か手元のサーバーを案内する
4. **ロールの説明文を 1 か所変える。** environment に移し終えたスタックでは、信頼も権限も変わらない。CloudFormation は、条件 (Conditions) だけの変更ではスタックを更新できず、
   「変更なし」になって前のひな形が残るおそれがある。説明文が変われば、新しいひな形が入る

## 既にあるスタックへの当て方

environment に移し終えたスタック (`GitHubEnvironment` に名前があり、`KeepBranchSubject` が `false`) では、変わるのはロールの説明文だけ。
**先に値を確かめる** (読むだけ)。名前が空か、`KeepBranchSubject` が `true` なら、下の「移し終えていないとき」へ。

```sh
aws cloudformation describe-stacks --stack-name arata-runner --query 'Stacks[0].Parameters'
```

1. 変更の中身を、流さずに作る

   ```sh
   aws cloudformation deploy --stack-name arata-runner \
     --template-file deploy/github-actions/runner.yaml \
     --capabilities CAPABILITY_NAMED_IAM --no-execute-changeset
   ```

2. 表示されたコマンド (`describe-change-set`) で、変わる物を 1 つずつ見る。
   この版で変わるのは、実行用ロールの説明文 (`RunnerRole` の `Description`) だけ。**スタックのひな形が古いと、途中の版の変更も一緒に出る。** どの版の何の変更か分かる物だけなら流し、分からない物か、`Replacement` が `True` の物があれば、流さずに調べる
3. `--no-execute-changeset` を外して流す。書かなかったパラメータは、前の値のまま
4. `aws cloudformation get-template-summary --stack-name arata-runner --query 'Parameters[].ParameterKey'` に `KeepBranchSubject` が無ければ、入っている

監査が複数あるなら、1 つ目に当てて定時の監査が通ったのを見てから、残りに当てる。

### 移し終えていないとき

`GitHubEnvironment` が空のスタックは、更新が止まる見込み (空を拒むため)。**先に、v0.106.0 の `runner.yaml` と `examples/github-actions/README.md` の「既に動いている監査を environment に移す」の手順で移し終える。**
今のひな形に `GitHubEnvironment=audit` を足していきなり流すか、`KeepBranchSubject=true` のまま流すと、ワークフローに `environment: audit` が無い間、監査が実行用ロールを引き受けられずに止まる。

## 検討した選択肢

- **説明文を変えず、条件とパラメータだけを消す**: 変わるリソースが無く、CloudFormation が「変更なし」として前のひな形を残すおそれがある。後で `KeepBranchSubject=true` を渡せてしまう。却下
- **既定を `audit` にする**: 書き忘れても強い形になる。ただ、GitHub の側に environment を作ったかを考えないまま進み、違う名前を使っていても気づかない。却下
- **environment を使わない形を、別のひな形で残す**: 弱い形を選べる場所が残り、テストと文書も 2 組になる。却下

## 結果

- 良い点: 実行用ロールの信頼の形が 1 つになり、書き忘れで弱くならない
- 引き受けるコスト: GitHub Free の非公開のリポジトリでは、GitHub Actions の形を使えない
- 確かめていないこと: 実際のスタックへの更新 (変更の中身の見え方、空の値が止まること)。最初の 1 つに当てる時に確かめる
