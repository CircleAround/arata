# 0121. 内向きの引き受けも、既知の「外部アカウント × 自アカウントのロール」の組に当たるものだけ報告しない (`assume_pairs` の `caller_account`)

- 日付: 2026-12-09
- 状態: 採用

関係する箇所: ADR 0120 (内部の向きの組 `assume_pairs`)・0047 (外向きの行き先 `assume_destinations`)・0045 (`principals` の `account:`)・0056 (信頼ポリシーの読み取り)・
0014 (暗黙の既定を持たない)・0037 と 0041 (信用できない入力)・0054 (機械が読む出力の互換)・0103 (finding の一生)。

例の値はすべて架空 (自アカウント `123456789012`、外部 `111122223333`、人は `alice`)。

## 背景

取引先の会社 (外部アカウント `111122223333`) の社員が、コンソールから MFA 付きで自アカウントのロール (例 `role/partner-developers`) にスイッチロールする。
そのロールの信頼ポリシーは、Principal が外部アカウントの root で、Condition に `aws:MultiFactorAuthPresent: true` がある。

自アカウントの CloudTrail (ロール側の記録) には「外部アカウント 111122223333 (呼び出した主体は記録に無い) が自アカウントのロール partner-developers を引き受け
(内向き、MFA 不明)」としか残らない。ロール側の記録の `userIdentity` は外部アカウントだけ (`type: AWSAccount`) で、呼び出した主体も、
セッションの MFA (`sessionContext.attributes.mfaAuthenticated`) も無い。`unknown_assume_role` は毎回 high を出し、人が resolve している。

運用者の判断は「この外部アカウントからこのロールへの引き受けは既知」。ところが今の道具は判断より広いか、効かない。

- `principals` に `account: "111122223333"` (ADR 0045) を書くと、その外部アカウントのすべての主体が承認される。そのアカウントからのほかのロールへの引き受けや、
  new_principal・principal_new_source などのほかのチェックまで止まる
- `assume_pairs` (ADR 0120) は内部の向きだけに効く。ADR 0120 は、内向きはロール側の記録に呼び出し元の主体が残らない (主体を書いても当てられない) として効かせなかった
- `assume_destinations` (ADR 0047) は外向き (行き先が外部アカウント) だけ

## 決定

**`assume_pairs` に、呼び出し元を外部アカウントで書く形 `caller_account` を足す。`unknown_assume_role` は、次の全部を満たす引き受けだけを報告しない。**

1. 向き (`direction`) が内向き (inbound。呼び出し元が別のアカウント、ロールが監査対象のアカウント)
2. 呼び出し元のアカウントとロールの名前が、`caller_account` の **期限内の** 項目に当たる
3. 項目が `require_mfa: true` なら、MFA が「あり」(`mfa: true`。その組の窓内の全イベントで)

それ以外は今までどおり high (全部が断られた引き受けは medium。Issue #161 のまま)。

```yaml
assume_pairs:
  - caller_account: "111122223333"            # 呼び出し元の外部アカウント (12 桁。引用符で囲む)。caller / caller_pattern / caller_account のどれか 1 つ
    roles: ["partner-developers"]              # 必須。自アカウントのロールの名前の glob (ADR 0120 と同じ形)
    require_mfa: false                         # 必須。コンソールのスイッチロールは記録に MFA が残らないので false (下の 3)
    note: 取引先の開発会社の社員がコンソールからスイッチロールする。信頼ポリシーで MFA を求めている
    approved_by: alice
    approved_at: 2026-12-09
    expires: 2027-03-31
```

細部:

1. **外部アカウントを主体として承認しない。** 効くのは `unknown_assume_role` の内向きだけ。その外部アカウントからのほかのロールへの引き受け、new_principal などのほかのチェックは今までどおり。
   `principals` の `account:` で承認したアカウントは `unknown_assume_role` がそもそも見ないので、同じアカウントを組に書いても効かない (`config check` が warn にする。下の 6)
2. **呼び出し元はアカウントで当てる。** ロール側の記録は呼び出した主体を持たない (呼び出し元の ARN は `arn:aws:iam::111122223333:root`) ので、主体では書けない。
   記録が主体の ARN を持つ内向き (受け取ったアカウントがロールのアカウントで、呼び出し元が外部の主体の ARN) も、そのアカウントの項目に当てる。
   書けるのは 12 桁の数字だけ (glob なし)。`caller_account` の項目は内部の向き (ADR 0120) には効かず、`caller` / `caller_pattern` の項目は内向きに効かない
3. **MFA は ADR 0120 と同じ規則で、記録から決める。信頼ポリシーからは決めない。** `require_mfa: true` の項目は、記録で MFA ありと確かめられた引き受け
   (`requestParameters.serialNumber` がある。設計書 6 章) だけに当たる。コンソールのスイッチロールのロール側の記録は「不明」なので、
   `require_mfa: true` の項目には当たらず、`pair_status: mfa_required` を付けて high のまま報告する (黙って当てない)。
   MFA を信頼ポリシーの Condition で求めているロールは、`require_mfa: false` で書き、MFA は AWS が引き受けのたびに強制する。
   信頼ポリシーを書き換えて Condition を外す操作 (`UpdateAssumeRolePolicy`) は、`iam_changes` が報告する (外のアカウントを含む信頼ポリシーは、既知デプロイ主体の変更でも medium。ADR 0056)
4. **`roles` は必須で、全部のロールの glob は書けない** (ADR 0120 と同じ)。外部アカウントの全ロールを既知にするなら、`principals` の `account:` と変わらない
5. **報告しなかった分は info で残す。** 外部アカウントごとに 1 行 (Key は `known-inbound-pair:<外部アカウント>`)。
   data は `known_pair: true`・`caller_account`・`direction: inbound`・`mfa` (当たった引き受けの判定。揃わなければ `mixed`)・`callers` (記録の呼び出し元の ARN。20 件まで。総数は `callers_total`)・
   `roles` (20 件まで。総数は `roles_total`)・`allowlist_subjects`・`count`・`ips`・`has_errors`。info は件数にも通知にも数えない。Fingerprint は固定。
   `caller` / `caller_kind` / `role_arn` は持たせない (approve が主体として読む項目)。内部の向きの行 (`known-pair:<呼び出し元>`) と Key の先頭を分ける
   (呼び出し元の ARN で分けると、外部アカウントの root の ARN が Key になり、内部の行と読み分けにくい)
6. **`arata config check`**: `caller_account` が 12 桁の数字でない・`caller` / `caller_pattern` と一緒に書いた項目は ng (run も同じ理由で止まる)。
   同じ組 (呼び出し元の指定が同じで、ロールの集合が同じ)・期限切れは warn (ADR 0120 と同じ)。`principals` の `account:` で承認済みのアカウントは、組が効かないので warn
7. **既存の finding**: 組を足すと、次の evaluate の冒頭で、当たる finding (内向き・そのアカウントとロール・`require_mfa` なら finding の `mfa` が true) を resolved にする
   (`resolved_reason: known_pair`。ADR 0120 と同じ理由の名前)。finding の data (ストアから読み戻した値) の `caller` と `role_arn` が 12 桁のアカウントの ARN として読め、
   `caller_account`・`role_account` と一致し、2 つのアカウントが違うときだけ当てる。組を消す・期限が切れると、次の引き受けは新規として報告され、info の行は resolved にする (`resolved_reason: pair_removed`)
8. **`arata approve` は組を書かない** (ADR 0120 の 9 と同じ)。内向きの finding を approve すると、今までどおり `principals` の `account:` (アカウント全体の承認) を書く。
   ロールを絞るなら、approve でなく組を手で書く (文書の approve の手順に書く)。info の行は approve できない
9. **外向き・内部との重なり**: 3 つは向きで分かれ、1 つの引き受けに 2 つが効くことはない。外向きは `assume_destinations`、内部は `caller` / `caller_pattern` の組、
   内向きは `caller_account` の組。チェックは `assume_destinations` → 組の順に見る (向きが違うので順は結果を変えない)

## 検討した選択肢

- **`principals` の `account:` で承認する** — 今もできる。背景のとおり判断より広い (そのアカウントのすべての主体と、ほかのチェックまで止まる)
- **`require_mfa: true` を、ロールの信頼ポリシーが `aws:MultiFactorAuthPresent` (または `aws:MultiFactorAuthAge`) を条件にしていることで確かめる** — 見送り。
  arata は今のロールの信頼ポリシーを持っていない。
  - 収集の器 (collector) は信頼ポリシーを `CreateRole` / `UpdateAssumeRolePolicy` の CloudTrail の記録からだけ読み、判定に要る値 (外の主体・`*`・Condition の有無) だけを残す (ADR 0056)。
    Condition の中身は残さない。記録が窓とストアの保存期間にあるロールしか分からず、arata を入れる前に作ったロールは確かめられない (背景の形のロールの多くはこれ)
  - 今の信頼ポリシーを読むには `iam:GetRole` (または `iam:GetAccountAuthorizationDetails`) の収集を足し、利用者に配る読み取り専用のロール (`deploy/iam/readonly-role.yaml`) の権限を広げる必要がある。
    配ったロールの更新を利用者に求める変更で、ロールの状態を持つ収集の形も新しく決めることになる。この ADR の範囲を超えるので、要るなら別の ADR で決める
  - 読めないときに当てない (安全側) にすると、ほとんどのロールで `require_mfa: true` が効かず、結局 `require_mfa: false` で書くことになる
- **内向きの項目は `require_mfa: true` を書けないことにする** — 却下。呼び出しに MFA デバイスを指定した記録 (`serialNumber`。CLI の `mfa_serial`) は、内向きでも「あり」と読める。
  向きで `require_mfa` の意味を変えず、ADR 0120 と同じ規則にする。確かめられないときは `pair_status: mfa_required` で見出しに理由を出すので、黙って当てないことは保たれる
- **内向きの項目を別の節 (`inbound_pairs` など) にする** — 却下。書く物 (呼び出し元 × ロール、`require_mfa`、`note`、`expires`) も検査も ADR 0120 の組と同じ。
  呼び出し元の書き方の違いは、`caller` / `caller_pattern` と同じ「どれか 1 つ」で表せる
- **ロールだけを既知にする (「このロールはどの外部アカウントから引き受けてもよい」)** — 却下。信頼ポリシーが広がったとき (ほかのアカウントが足された) も黙る
- **info の行を Key `known-pair:<呼び出し元の ARN>` (ADR 0120 の行) に混ぜる** — 却下 (決定の 5)

## 結果 (良い点・引き受けるコスト)

- 取引先の決まったロールへのスイッチロールが、毎回の high と resolve から、外部アカウントごとの info の 1 行になる。そのアカウントからのほかのロールへの引き受けは今までどおり high
- **残るリスク**:
  - 組は外部アカウントの中の誰が引き受けたかを区別しない (ロール側の記録に無い)。その外部アカウントの中で引き受けを許された主体なら、誰でも報告されない。
    誰に許すかは外部アカウントの管理者が決める。組のロールの権限は小さく保ち、ロールで何をしたかは new_principal・principal_new_source などで見る (組は主体を承認しないので、これらは止まらない)
  - `require_mfa: false` の項目は、MFA の強制を信頼ポリシーに任せる。信頼ポリシーから Condition を外すと、次の引き受けからは MFA が無くても報告されない。
    外す操作は `iam_changes` が報告する。arata を入れる前の変更・ストアに無い変更は見えない
  - 自アカウントの番号を `caller_account` に書いた項目は、内向きに当たらないので効かない (オフラインでは監査対象のアカウントが分からない。ADR 0120 の残るリスクと同じ)
- `assume_pairs` の項目の Subject は `assume_pair:account:<アカウント> roles:<ロール>` になる (`allowlist_subjects`・`allowlist_expiring` に出る)
- data に info の行の項目 (`known_pair`・`direction: inbound` など) が増える。項目の追加なので互換 (ADR 0054)
