# 導入の流れ (init の後、定時の通知を始めるまで)

## 流れ

導入の最初に担当が指摘を見て片付けておくほど、運用を始めてから届く通知の意味が増える。通知が雑音ばかりだと誰も読まなくなり、本物も見落とす。
だから通知を止めたまま記録し、分かっている指摘を片付け、設定の値を実データで確かめてから通知を始める。以後は、説明の付かないものだけが届く。

`arata init` は finding を出さない。その後の**最初の run で、長く溜まっていたものが一度に出る**。
これを通知 (aratam) に流さず、手元で 1 件ずつ片付けてから定時の実行に任せる。毎回この順番で行う。

1. `arata config init --audit-account <12 桁の ID>|none` で雛形を書き出し、name / store / sources を編集する。
   読み取り専用ロールの `AllowedLogGroupNames` (中身を読ませるロググループ) は `arata config role-params` の値で更新する。
   一覧に入れる前に、人がロググループの中身の種類を確かめる (利用者の操作のログ・個人情報が混ざっていないか。arata には判断できない)
2. `arata doctor` で権限・ロググループ・解釈率を確かめる (問題があれば終了コード 2。直してから進む。足りない記録の出し方は `arata help ai logs`)
3. `arata init` でベースラインを収集する (findings は出さない。止まったら `arata init --resume`)
4. **通知をつながずに**、設定に書いたプロファイルを 1 つずつ流す。`--out` は手元のディレクトリにする

   ```sh
   arata run --profile daily  --out /tmp/arata-first/daily
   arata run --profile weekly --out /tmp/arata-first/weekly
   ```

5. `arata review` で未対応の一覧を見る (`--format json` で機械向け。中身は `--out` の report.md / report.json)
6. 1 件ずつ片付ける (下の「1 件ずつ片付ける」)。終わったら `arata review` で残りを確かめる
7. 15 分以上置いてから、もう一度 `arata run --profile daily --out /tmp/arata-first/daily` を流し、導入作業そのものの記録を拾って同じように片付ける
8. 定時の実行と通知 (aratam) を始める

4 と 7 は `arata run --dry-run` (試しの実行) にしない。試しの実行はストアに何も書かないので、指摘が報告済みにならず、定時の通知にそのまま出る。
ここでの run は、溜まっていた指摘をストアに記録して報告済みにするための実行。

LLM がこの流れを手伝うときも、run と review を読んで材料を整えるところまで。approve は人が実行し、ack / snooze / resolve は人の指示があるときだけ実行する。

## 最初の run で出るもの

多くは侵害ではなく「今まで誰も見ていなかった通常の動作と、直していない設定」。ただし本物が紛れ得るので、まとめて消さずに 1 件ずつ見る。

| 出やすいもの | チェック | 典型的な片付け方 |
|---|---|---|
| アプリの起動時に、実行用のロールが秘匿値をまとめて読む (一括読み出し。high) | secret_access | 起動のたびに決まった組を読むサービスのロールなら `secrets_access` に `bulk: exempt` (下の注)。それ以外の正規の読み手は、平常帯がそろう日まで snooze。ack しない |
| 導入作業の IAM 変更 (読み取り専用ロールを作る・ポリシーを付ける) | iam_changes | 作業として確認できたら resolve (終わった出来事)。IaC のデプロイ主体なら approve (`--tag deploy`) |
| 監査の仕組みや社員によるロールの引き受け | unknown_assume_role / new_principal | 説明できる主体は approve。受託先などへのスイッチロールは行き先を `assume_destinations` に。`cdk deploy` のように決まった人が自アカウントの決まったロールを引き受けるものは組を `assume_pairs` に |
| 設定していない守り (証跡・GuardDuty・パスワードポリシー・ALB の WAF など) | posture | 直す日を決めて snooze。意図して外しているものも、理由を残して見直す日まで snooze |
| 古いアクセスキー・MFA の無いユーザー | credential_hygiene | 直す日を決めて snooze |
| アプリのログに残った秘密の値の形・署名付き URL・隠されていない送信項目 (設定に書いたロググループだけ) | log_hygiene | 秘密の値は先に無効化。出力元を直すと次の次の週に解消する。誤検知は確かめて、見直す日まで snooze (`arata help ai playbook log_hygiene`) |
| 監査の主体や調査用のロールの、想定内の拒否 | access_denied | 設定で直す (`expected_denied`) |

secret_access の一括読み出しの注: 閾値は `max(min_distinct, その主体の日ごとの数の中央値 × factor)`。中央値は過去 `baseline_days` (既定 14) 日のうち CloudTrail を収集した日で取り、収集した日で記録の無い日は 0 と数える (収集していない日は数えない。ADR 0090)。
導入直後は中央値が 0 (data の `baseline_median_distinct: 0`、`baseline_days_with_data` が小さい) で、絶対の閾値 `min_distinct` だけで判定されるので、
毎日同じ十数個を読むだけの正規のロールも high になる。

- 正規の読み手だと確かめたら、導入から `baseline_days` が過ぎる日まで `arata snooze <id> --until YYYY-MM-DD`。平常帯がそろえば出なくなる。期日の後も出るなら調べる
- **ack しない**。high は secret_access の最も重い重大度なので、ack すると本物の持ち出しが後で起きても報告されない (下の「使い分け」)。
  arata も high・critical の ack を止める (`ACK_REFUSED`)
- allowlist.yaml の `secrets_access` は初出 (low / medium) を止めるだけで、一括読み出しの数には数える。`bulk: exempt` を書いた項目の組だけは一括読み出しからも外れる
  (サービスに引き受けられるロールが、ECS が発行した認証情報の直後に読んだものだけ。外れなければ medium (`bulk-exempt-unmatched:`。ack できない。確かめて resolve)。デプロイが数日に 1 回だと中央値は 0 のまま。書き方は `arata help ai playbook secret_access` の「起動時の読み取り」。CDK でスタックを作り直すと名前の末尾の乱数が変わるロールは `principal_pattern`)

チェックごとの確かめ方は `arata help ai playbook <check>`、承認してよいかの基準は `arata help ai approve`。

## 1 件ずつ片付ける

finding の ID は `arata review` と report に出る。手段は 4 つで、上から順に当てはまるものを選ぶ。

1. **承認する**: 誰が・何のために使うかを説明できる主体は、人が `arata approve <id> --note "<理由>"` を実行する (allowlist.yaml に追記され、finding は解消する)。
   LLM は提案まで。approve できるのは主体の承認になるチェックだけで、`arata review` が対象を示す
2. **設定で直す**: 主体の承認ではない正常な動作は、allowlist.yaml の該当する節に人が書く
   (`secrets_access` / `source_ips` / `assume_destinations` / `assume_pairs` / `expected_denied`。形式は `arata help ai`)。編集したら `arata config check`。
   何が止まるかは節ごとに違う (`secrets_access` が止めるのは初出だけ。一括読み出しは `bulk: exempt` の項目の組だけが外れる)。既に出た finding が残ったら、下の選び方で snooze か resolve を選ぶ
3. **直す予定を決める**: 直すつもりのもの (設定していない守り、使っていないキーなど) は、期日を決めて `arata snooze <id> --until YYYY-MM-DD`
4. **確認して閉じる**: もう終わった出来事だと確かめたものは `arata resolve <id>`。ack は、そのチェックの playbook の「片付け」の表が許す重大度だけ

- 説明の付かないものは片付けない。playbook の「封じ込め」に進み、人が判断する
- critical / high を、数が多いことを理由に ack で流さない。1 件ずつ見て決めた後、同じ手段・理由のものは ID をまとめて流してよい (`arata resolve <id> <id>,<id> --reason "<理由>"`。100 件まで。1 件でも通らなければ何も書かない)。見ていない ID を並べない
- 何もしなかった finding は open のまま残る。一度レポートに出たものは、同じ内容のままなら次の run で再報告されないので、**定時の通知には出てこない** (`arata review` と週次の未対応にだけ残る)。
  だから通知を始める前に、ここで全部に目を通す

## ack・snooze・resolve の使い分け

| コマンド | 以後の動き | 使うとき |
|---|---|---|
| `ack` | 再報告しない (重大度が上がらない限り二度と報告されない)。`arata review` の未対応一覧には残る (acked) | 同じ指摘のまま重大度が上がる余地のあるもの (playbook の「片付け」の表が許す行) だけ |
| `snooze --until YYYY-MM-DD` | 期日まで沈黙する。期日以降に再び観測されたら新規として再報告する。直って観測されなくなれば解消になるのは state 型だけ (event 型は snoozed のまま残る) | 直すつもりのもの。期日は直す予定の日 |
| `resolve` | 解消にする。再び観測されたら新規として報告する | 対処が終わり、もう観測されないはずのもの |

どれも `--reason "<理由 1 行>"` と `--by <操作した人のハンドル>` (省略時は OS のユーザー名) を付けると、ストアに残り、`arata review` の最後の操作 (`last_action`) に出る。
理由には ARN・アカウント ID・メールアドレスを書かない。LLM が案を出すときも、理由の文案を添える

ack と snooze の選び方:

- **直すつもりなら snooze**。例: 証跡のログファイルの検証が無効、90 日使っていないアクセスキー。期日までに直せば解消になり、直っていなければ期日以降にまた報告される (忘れない)
- **終わった出来事は resolve**。例: 導入作業で読み取り専用ロールを作った IAM 変更。同じことがまた起きれば (片付けた時点に無かった証拠が来れば) 新規として報告される (ack と違って最後にならない)。
  意図して入れていない守りは、理由を記録して見直す日まで snooze
- **報告が来なくなると困るものを ack にしない**。「いつか直す」「後で調べる」を ack にすると、直さないまま誰にも報されなくなる。期日を決めて snooze にする
- ack / snooze 中でも、重大度がそのときより上がれば変化 (changed) として再報告される。ただし当てにできない場面がある:
  **そのチェックの最も重い重大度 (例: secret_access の high) で出た finding を ack すると、重大度が上がる余地が無いので、後で本物が起きても二度と報告されない**。
  同じ Key のまま重大度が上がらないチェック (root_usage・new_principal・posture など) も同じで、medium・low でも ack すると最後になる。
  **arata は、playbook の「片付け」の表が許さない ack を止める** (`ACK_REFUSED`。high・critical と、上がる余地の無い行)。止まったら案内のとおり approve / snooze / resolve を選ぶ。
  許す操作は `arata review --format json` の `triage.allowed` にも出る。
  終わった出来事だと確かめたものだけ、人が `--force --reason "<理由>"` で ack する (記録に force が残る)。LLM は `--force` を提案しない
- まだ観測され続けるもの (今の状態を見るチェックや、数日分を集計するチェック) を `resolve` すると、次の run で同じものが新規に戻る。直る前に `resolve` しない
- 状態型 (new_principal と週次のチェック) は、直して観測されなくなれば自動で解消になる。`resolve` を打たなくてよい
- 主体の承認は approve (allowlist.yaml に残る)。ack は承認ではなく、その finding を黙らせるだけ

## 導入作業の記録を拾う

導入作業 (読み取り専用ロールの作成、最初の `arata doctor` / `init` / `run` による引き受けや API 呼び出し) も CloudTrail に記録され、finding になり得る。
CloudTrail は記録まで最大 15 分ほど遅れるので、最初の run には作業の終わりの分が入らない。

- 最後の作業から 15 分以上置いて、`arata run --profile daily --out /tmp/arata-first/daily` をもう一度流す
  (run は前回の窓の終わりから続け、`ingest_delay` の分だけ前を引き直す。収集済みの出来事は再報告しない)
- 出たものは上と同じ手順で片付ける。自分たちの作業だと確認できたもの (終わった出来事) は resolve、監査の主体は approve か `audit_account` の設定で
- この run で新しい指摘が出ず、`arata review` に見ていないものが残っていなければ、片付けは終わり

## 定時の通知を始める

- 定時の実行 (`arata run --profile <名前> --out DIR` → `aratam notify --in DIR`) をつなぐ。以後は新しく起きたことだけが通知される
- aratam の設定と疎通 (`aratam doctor` / `aratam test-notify`) は先に済ませてよい。**止めておくのは最初の run の結果の送信だけ**。Bedrock の新しいモデル (Anthropic など) は、Marketplace の権限を持つ人がコンソールかプレイグラウンドで 1 回動かしておく (最初の呼び出しで Marketplace の手続きが要る。実行用のロールに aws-marketplace の権限は足さない。済んでいないと aratam は `LLM_FAILED` で要約せずに原文を送る)
  通知の文面を見たければ `aratam notify --in /tmp/arata-first/daily --dry-run` (送らない)
- allowlist.yaml の変更は git に commit する (approve の `--commit` か、人が行う)。PR で直す運用は `arata help ai approve`
- ack / snooze にしたものは `arata review` (`--status snoozed` で snooze 中も) でいつでも見直せる。誰が・なぜ・いつ黙らせたかは `LAST_ACTION` の欄と `--format json` の `last_action`。`last_action.summary` は片付けた時の見出しで、今の `summary` と違えば、片付けた後に増えている (古い記録には無い)。週次の報告 (`silenced: true`) の「黙らせているもの」にも出る
- 定時の通知を始めた後に、設定や allowlist.yaml を直した結果を定時の前に確かめたいときは、試しの実行を使う:
  `arata run --profile daily --dry-run --window 1h --out /tmp/arata-try`。ストアに何も書かないので、指摘は報告済みにならず、窓も進まない
  (次の定時の実行は、試さなかったときと同じ通知を出す)。`--window` で見る期間を短くすると、CloudTrail の読み取りの時間と Logs Insights の費用が減る。
  見た範囲が定時の実行より狭いときは、入っていない期間が report.md のカバレッジの「注意」に出る

## チェックやソースを後から足すとき

足した後の最初の run は、そのチェックにとっての「最初の run」で、溜まっていたものが一度に出る。最初の導入と同じ順で進める。

1. 手元の設定 (ブランチ) に書いて `arata config check` → `arata doctor` (権限・ロググループ・解釈率。記録の出し方は `arata help ai logs`)
2. `arata run --profile <名前> --dry-run --window 24h --out /tmp/arata-try` で、何が出るかを見る (ストアに書かない)。閾値や対象はここで直す。日次集計を使うチェックは、短い窓では前日を評価しない
3. 定時の実行が読む設定に入れる (PR ならマージする)
4. **通知をつながずに**、ふつうの run で記録する: `arata run --profile <名前> --out /tmp/arata-add` (`--dry-run` にしない。理由は「流れ」)
5. `arata review` で見て、1 件ずつ片付ける。この run は前回の定時からの分も報告済みにするので、足したチェック以外の指摘も読む
6. 定時の実行に任せる

- **落とし穴**: 3 の後の最初の実行が定時 (通知つき) だと、溜まっていた指摘がそのまま通知に出る。設定に入れるのは定時の実行の直後にして、次の定時までに 4 と 5 を済ませる
- GitHub Actions で動かす一式 (`arata repo init` が書き出す。手順は `examples/github-actions`) では、2 は監査のワークフローの手動の実行の入力 `dry_run` と `window` で行える (通知もしない。ログに出るのは件数と重大度だけ)。
  手動の実行でも `dry_run` を入れなければ通知するので、4 は手元で同じ設定と認証で流す。5 は `arata-triage.yml` でも行える。入力の名前は、リポジトリのワークフローで確かめる。
  定時の実行は、最初は入っていない (`arata repo init` は `--schedule` を付けたときだけ入れる)。上の流れが済んでから、人が同じ引数に `--schedule --force` を足して書き直し、PR で入れる

## 設定の値は、推測せずに実データとアプリのコードで決める

既定値や推測で書くと、1 件も数えない設定や、行を取り違えた集計が、静かに動き続ける。値は、実際の記録を見て決める。

- **`login_bruteforce` の `failure_statuses`**: ログインの失敗を 1 回起こし、その request_id の行を Logs Insights で全部見て、ブラウザや ALB のログに出る実際のステータスと見比べる。
  Rails / Devise では、ログの `Completed 401` と実際の応答が違うことがあり、書く値は場合によって変わる。場合分けは `arata help ai request_lines` (ステータスの行が複数あるリクエスト) と `arata help ai logs` (よく詰まる点)
- **`request_lines` の `request.id` の正規表現**: `arata doctor` の `requests` の行 (鍵の取り違えの検査) を必ず見る。ng のまま先へ進まない
- **`log_hygiene` の `param_fields`・`url_param_fields`**: 前者はアプリの `filter_parameters` と見比べ、隠しているはずの送信項目の名前を書く。後者は URL のクエリで受けるトークンの名前 (再設定・メールの確認のリンク) をアプリのコードで確かめて書き、アクセスログのソースも `sources` に足す (アクセスログに `filter_parameters` は効かない)
- ログの行の意味が分からないときは、アプリのコードを読んで確かめる (使っているライブラリの版も含む。版によって既定の動きが違う)
- 決めた値は、試しの実行で、起こした 1 件が数えられるところまで確かめる
