# 0111. `repo init` の Terraform は fork の禁止を宣言から外し、確かめる側に回す

- 日付: 2026-12-07
- 状態: 採用 (2026-12-07、開発リードの判断)

## 背景

`arata repo init` が書き出す `github/main.tf` は、ADR 0059 でリポジトリの fork の禁止 (`allow_forking = false`) を宣言していた。
非公開リポジトリの fork を組織の設定で禁じた組織で、リポジトリを新しく作ると、`terraform apply` が途中で止まった (Issue #169)。

```
Error: PATCH https://api.github.com/repos/<owner>/<repo>: 422 This organization does not allow private repository forking []
```

provider (`integrations/github` 6.13.0) のソースで流れを確かめた。

- 作成は、POST でリポジトリを作った後、PATCH で設定を当てる。新しいリポジトリでは visibility の PATCH に `allow_forking` を必ず入れ直す (`resourceGithubRepositoryUpdate`)
- 非公開の fork を禁じた組織では、GitHub は `allow_forking` を含む PATCH を、値が false でも 422 で断る
- リポジトリは作られ、fork も禁止になっている。ただし Terraform は `github_repository.audit` を tainted と記録し、ほかの資源は作られない。
  次の plan は作り直しになり、`prevent_destroy` で止まる
- 既にあるリポジトリを import する流れでは、`allow_forking` に差分が無く送られないので起きない

非公開の fork を禁じるのは、組織の設定のほうが強い守りである (組織の全部のリポジトリに効き、リポジトリの管理者が外せない)。
その守りがある組織で、Terraform が値を送る意味は無く、失敗の元になるだけである。

## 決定

1. `github_repository.audit` から `allow_forking` を外す。provider はこの項目を `Computed` で持つので、書かなければ送らず、読んだ値を state に持つ (plan に差分は出ない)
2. Terraform の `check` ブロック (`private_forking_forbidden`) で、`github_repository.audit.allow_forking == false` を確かめる。plan と apply のたびに評価し、違えば警告を出す (止めない。tainted にしない)
3. `arata repo check --github` が、リポジトリの応答の `allow_forking` を読む (項目 `forking`、code `REPO_FORKING_ALLOWED`)
   - `false` は ok、`true` は ng、無い・形が違うときは警告 (形の違う応答を「禁じている」と読まない。ファズテストで固定)
   - 直し方は、組織の設定で非公開の fork を禁じるコマンドを先に、このリポジトリだけ禁じるコマンドを次に出す (組織の設定のほうが強い守りなので)
   - 応答の値を文やコマンドに写さない
4. 前の版で作りかけのまま止まった利用者向けに、雛形の README に戻し方を書く (`untaint` → plan で作り直しでないことを確かめる → apply)

## 検討した選択肢

- **宣言を変数にする** (既定は今どおり `false`。禁じた組織は `-var` で外す): 見送り。強さは今と同じだが、手順を読まずに当てると今と同じ失敗をする
- **`data "github_organization"` で組織の設定を読み、禁じていれば送らない**: 見送り。個人のアカウントのリポジトリでは data source が使えない。
  組織の所有者でないと設定の値 (`members_can_fork_private_repositories`) が返らず、その場合に送らない側へ倒れる
- **README に回避の手順だけを書く**: 見送り。新しく作る利用者が毎回同じ失敗を踏む
- **`lifecycle` の `postcondition` で確かめる**: 見送り。apply を失敗で終わらせる仕組みで、fork を許す組織では、作った直後の apply がエラーで終わる (ほかの資源が後回しになりうる)。知らせるだけなら `check` で足りる

## 結果 (良い点・引き受けるコスト)

- 良い点: 非公開の fork を禁じた組織で、新しく作る流れが止まらない
- 良い点: fork の禁止を、宣言ではなくリポジトリの値で確かめる (組織の設定が強制していても、リポジトリの値で見える)
- 引き受けるコスト: 非公開の fork を許す組織では、新しいリポジトリが GitHub の既定 (組織の設定に従う) で作られ、Terraform は禁止に直さない。
  `check` の警告と `repo check --github` の ng で知らせ、人が直す
- 引き受けるコスト: 画面で `allow_forking` を true に変えても、Terraform は戻さない (同じく警告と ng で知らせる)
- 確かめていないこと: 実際の GitHub では当てていない (開発では実環境に書き込まない)。fmt・validate (`make test-terraform`) と、provider のソースを読んで確かめた
