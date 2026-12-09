# 0120. 自アカウントの中の引き受けは、既知の「呼び出し元 × ロール」の組に当たるものだけ報告しない (`assume_pairs`)

- 日付: 2026-12-09
- 状態: 採用

関係する箇所: ADR 0047 (外向きの行き先 `assume_destinations`)・0010 (approve の差し込み)・0037 と 0041 (信用できない入力)・0054 (機械が読む出力の互換)・0068 (片付けの表)・0103 (finding の一生)。

例の値はすべて架空 (自アカウント `123456789012`、外部 `111122223333`、人は `alice`)。CDK の bootstrap のロールの名前 (`cdk-hnb659fds-…`) は CDK の公開の既定値。

## 背景

自アカウントの IAM ユーザー (例 `user/alice`) が `cdk deploy` を打つと、CDK の bootstrap のロール
(`cdk-hnb659fds-deploy-role-123456789012-<リージョン>`・`…-file-publishing-role-…`・`…-lookup-role-…` など) を毎回引き受ける。
`unknown_assume_role` はこれを内部の向きの引き受けとして、組 (呼び出し元 × ロール) ごとに high で報告し、人が毎回 resolve している
(event 型なので、resolve の後の新しい引き受けは新規として出直す。ADR 0103)。

運用者の判断は「この人がこの 4 つのロールを引き受けるのは既知」。ところが今の道具は判断より広い。

- `principals` にその人を書くと、その人の**すべての** AssumeRole と、new_principal・principal_new_source・iam_changes などのほかのチェックまで承認される
  (`PrincipalEntry` は主体を丸ごと承認する。`expected_denied` だけの項目でも主体を承認する)。この人の認証情報が漏れて管理者のロールを引き受けられても、報告されない
- `assume_destinations` (ADR 0047) は外向きの行き先のアカウントを既知にする節で、自アカウントの中 (内部の向き) には効かない
- ack は high を許さず (片付けの表。ADR 0068)、snooze は期日で切れる。毎回の resolve が残る

## 決定

**既知リストに、自アカウントの中の引き受けで「既知の呼び出し元 × 引き受け先のロール」の組を書く節 `assume_pairs` を足す。
`unknown_assume_role` は、次の全部を満たす引き受けだけを報告しない。**

1. 向き (`direction`) が内部 (internal。呼び出し元とロールが同じアカウント)
2. 呼び出し元とロールの名前が、`assume_pairs` の **期限内の** 項目に当たる
3. 項目が `require_mfa: true` なら、MFA が「あり」(`mfa: true`。その組の窓内の全イベントで)

それ以外 (組に無いロール、組に無い呼び出し元、MFA を求める組に MFA なし・不明・混在、期限切れ、外向き、内向き、向きが決まらない) は今までどおり high
(全部が断られた引き受けは medium。Issue #161 のまま)。

```yaml
assume_pairs:
  - caller: arn:aws:iam::123456789012:user/alice   # 呼び出し元。caller (完全一致) か caller_pattern (glob) のどちらか 1 つ
    roles:                                          # 必須。ロール名の glob (ARN の role/ より後ろ。assume_destinations の roles と同じ形)
      - "cdk-hnb659fds-deploy-role-123456789012-*"
      - "cdk-hnb659fds-file-publishing-role-123456789012-*"
      - "cdk-hnb659fds-lookup-role-123456789012-*"
    require_mfa: false                              # 必須。true なら MFA ありと確かめられた引き受けだけに当たる
    note: cdk deploy のたびに bootstrap のロールを引き受ける   # 必須
    approved_by: alice
    approved_at: 2026-12-09
    expires: 2027-03-31                             # 任意。期限日の終わりまで有効
```

細部:

1. **`principals` とは別の節にする。組は呼び出し元を主体として承認しない。** 組に書いた人の new_principal・principal_new_source・iam_changes などは今までどおり。
   効くのは `unknown_assume_role` の内部の向きだけ。逆に、`principals` で承認した主体は `unknown_assume_role` がそもそも見ないので、同じ主体を組にも書くと組は効かない
   (`config check` が warn にする。下の 7)
2. **呼び出し元**: `caller` (完全一致) か `caller_pattern` (glob。`*` は任意の文字列、`?` は 1 文字) のどちらか 1 つ。
   どちらも自アカウントの主体の形に限る: `arn:<パーティション>:iam::` か `:sts::` の後ろに **12 桁のアカウントを固定し**、種類 (`user/`・`role/`・`assumed-role/`・`federated-user/`) で始める。
   `caller_pattern` は種類の後ろに固定の文字が要る (`role/ops-*` は可、`user/*`・`*` は不可)。root (`…:root`) は書けず、どの項目にも当たらない
   (アカウントしか分からない記録 `caller_identity: account_only` を含む)。引き受けたロールのセッションの記録は、呼び出し元がロールの ARN (`role/<名前>`) になる (今の collector の正規化) ので、ロールからの引き受けは `role/` で書く
3. **`roles` は必須。** 書き方と検査は `assume_destinations` の `roles` と同じ (IAM がロールの名前とパスに許す文字と `*` `?`。ARN は書けない。先頭から末尾までの一致) で、
   加えて `*` `?` `/` だけの glob (全部のロール) は書けない。組の判断は「このロール」であり、呼び出し元の全ロールを既知にするなら呼び出し元の承認と変わらない
4. **`require_mfa` は必須 (true / false)。** MFA の要否は組ごとの判断で、書き忘れを既定で埋めない (ADR 0014 の「暗黙の既定を持たない」と同じ考え)。
   MFA の判定は今の `data.mfa` と同じ規則 (設計書 6 章)。`unknown` (記録に MFA の項目が無い)・`mixed` (イベントによって違う) は「MFA ありと確かめられない」として、
   `require_mfa: true` の項目に当てない。`cdk deploy` のような長期のアクセスキーでの呼び出しは `mfa: unknown` になるので、`require_mfa: false` で書く
5. **向きは内部だけ。** 外向きは `assume_destinations` (ADR 0047。行き先のアカウントを単位にし、MFA ありを求める) が扱い、組は効かせない。
   ADR 0047 は「人 × 行き先の組で書く」案を、社員が増えるたびに項目が増えるとして却下した。外向きにも組を効かせると、MFA を求めない外向きの承認の抜け道にもなる。
   内向き (外部アカウントの主体が自アカウントのロールを引き受ける) は、ロール側の記録に呼び出し元のアカウントしか残らない (主体を書いても当てられない) ので、今までどおり `principals` の `account:` (ADR 0045)
6. **報告しなかった分は info で残す。** 呼び出し元ごとに 1 行 (Key は `known-pair:<呼び出し元の ARN>`)。
   data は `known_pair: true`・`pair_caller`・`caller_account`・`direction: internal`・`mfa` (当たった引き受けの判定。揃わなければ `mixed`)・`roles` (20 件まで。総数は `roles_total`)・
   `allowlist_subjects`・`count`・`ips`・`has_errors`。info は件数にも通知にも数えない。Fingerprint は固定 (ロールの顔ぶれが毎時の窓で変わっても changed にしない)。
   `caller` / `caller_kind` / `role_arn` は持たせない (approve が主体として読む項目。この行を主体の承認の対象にしない)。`assume_destinations` の `known-destination:` の行と同じ形
7. **組が既知リストにあるのに報告するとき**は、data に `pair_status` (`mfa_required` / `expired`) を出し、見出しの括弧に理由を足す
   (「呼び出し元とロールの組は既知だが、MFA ありと確かめられないので報告」「呼び出し元とロールの組の承認は期限切れ」)。Key・重大度・Fingerprint は変えない
8. **既存の finding**: 組を足すと、次の evaluate の冒頭で、当たる finding (内部・その呼び出し元とロール・`require_mfa` なら finding の `mfa` が true) を resolved にする
   (`resolved_reason: known_pair`、`allowlist_subject`)。open・acked・snoozed のどれも同じ。finding の data (ストアから読み戻した値) の `caller` と `role_arn` が同じ 12 桁のアカウントの ARN として読め、
   `caller_account`・`role_account` と一致するときだけ当てる。組を消す・期限が切れると、次の引き受けは新規として報告され、info の行は resolved にする (`resolved_reason: pair_removed`)
9. **`arata approve` は組を書かない (この段では人が書く)。** 組の判断はロールの束 (CDK なら 3〜4 つのロールとリージョン) で、1 つの finding (1 つのロール) から glob を決められない。
   finding のロールの名前をそのまま書くと、リージョンやロールの違いで次の引き受けがまた high になる。info の行は approve できない (主体も組も書かない)。
   approve で書けるようにするかは、手で書く運用の様子を見て別の段で決める
10. **`arata config check`** (オフライン): 呼び出し元の指定が 0 個か 2 個・形の違う `caller` / `caller_pattern`・空や不正な `roles`・全部のロールの glob・`require_mfa` なし・`note` なし・`expires` の形・知らないキーは ng (run も同じ理由で止まる)。
    同じ組を書いた項目 (呼び出し元の指定が同じで、ロールの集合が同じ)・期限の切れた項目・`principals` で承認済みの `caller` (組が効かない) は warn。
    既知リストの件数の行に `assume_pairs N` を足す。`report.json` の `allowlist_expiring` (ADR 0068 の 3 節) にも期限のある項目が出る

## 検討した選択肢

- **呼び出し元を `principals` で承認する** — 今もできる。背景のとおり判断より広い (その人のすべての AssumeRole とほかのチェックまで止まる)
- **`principals` の項目に「この AssumeRole だけ」の条件 (`assume_roles: [...]` など) を足す** — 却下。`principals` の項目は主体を丸ごと承認するので、
  条件の付いた項目が主体を承認するのか (new_principal を止めるのか) が分かりにくい。`Principal` の照合は new_principal・iam_changes なども使い、条件がそこへ漏れる。
  ADR 0047 が `account:` に条件を足す案を却下したのと同じ理由
- **ロールの側だけを既知にする (「この CDK のロールは誰が引き受けてもよい」)** — 却下。知らない主体 (漏れた別の人の鍵) からの引き受けも黙る。
  CDK の bootstrap のロールは書き込みの権限を持つ (deploy-role は CloudFormation を動かせる)
- **`require_mfa` を省けるようにし、既定を true にする** — 却下。`cdk deploy` の多くは長期のアクセスキーで `mfa: unknown` になり、既定のままでは効かない項目になる。
  既定を false にすると、MFA を求めたい組で書き忘れたときに黙って広くなる。どちらの既定も書き忘れを隠すので、必須にする
- **報告しなかった分を何も残さない / data だけ** — 却下。ADR 0047 と同じ理由 (項目が効いているのか、引き受けが無かったのかを区別できない)。info の行は件数・通知に数えないので、人の手間は増えない
- **報告しなかった分を組ごと (項目ごと) に info で出す** — 却下。項目の並びは人が直すたびに変わり、Key が安定しない。呼び出し元ごとなら Key は ARN で決まる
- **外向き・内向きにも効かせる** — 却下 (決定の 5)
- **`arata approve --pair` を今入れる** — 後の段 (決定の 9)

## 結果 (良い点・引き受けるコスト)

- `cdk deploy` のような決まった組の引き受けが、毎回の high と resolve から、呼び出し元ごとの info の 1 行になる。その人のほかのロールへの引き受け・ほかのチェックは今までどおり見える
- 既知リストに節が 1 つ増える。`caller` / `roles` の書き方は `principals` の `arn_pattern` と `assume_destinations` の `roles` に寄せた
- **残るリスク**:
  - 組に書いた人の認証情報が漏れると、組のロールへの引き受けは本人のものと区別できず報告されない。CDK の bootstrap のロールは書き込みの権限を持つので、
    組のロールで何をしたかは iam_changes・principal_new_source などほかのチェックで見る (組は主体を承認しないので、これらは止まらない)。`require_mfa: true` にできる組はそうする
  - `caller_pattern` は複数の主体を含む。種類の後ろの固定の文字を求めるが、広い glob (`role/a*` など) は書ける。PR のレビューで見る
  - 監査対象と違うアカウントの `caller` を書いた項目は、内部の向きに当たらないので効かない (オフラインでは監査対象のアカウントが分からない。`doctor` の検査は、
    `assume_destinations` の誤り (ADR 0047) ほど起きやすい形ではないので、この段では足さない)
  - 項目が残り続ける: 担当が変わったら項目を消す。期限のある仕事なら `expires` を書く (`config check` が期限切れを warn にし、週次の報告が期限の近い項目を出す)
- `config check` の件数の行に `assume_pairs N` が増える (ゴールデン `config_check.txt` / `config_check.json` を更新)
- data に `pair_status` (報告した finding) と、info の行の項目 (`known_pair` など) が増える。項目の追加なので互換 (ADR 0054)

## 追記 (2026-12-09): 内向きの組 (ADR 0121)

決定の 5 は、内向き (外部アカウントの主体が自アカウントのロールを引き受ける) を「ロール側の記録に呼び出し元のアカウントしか残らないので、今までどおり `principals` の `account:`」とした。
`account:` はそのアカウントの全主体を承認して広すぎるため、ADR 0121 でこの節に `caller_account` (外部アカウントの 12 桁) の形を足し、内向きの組を書けるようにした。

- 向きで分ける: `caller` / `caller_pattern` の項目は内部の向きだけ、`caller_account` の項目は内向きだけに効く。外向きは ADR 0047 の `assume_destinations` だけ。1 つの引き受けに 2 つが効くことは無い
- 呼び出し元を主体として承認しないこと、`roles`・`require_mfa`・`note` が必須であること、MFA の判定の規則、approve が書かないことは、この ADR のまま
- 内向きの info の行は外部アカウントごとで、Key の先頭を `known-inbound-pair:` に分けた (この ADR の `known-pair:<呼び出し元>` の行は内部だけ)
