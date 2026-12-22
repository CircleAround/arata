# 既知リスト (allowlist.yaml) の項目の一覧

<!-- 手で直さない。型のタグ → schemas/allowlist.schema.json から作る。
     作り直し: go test ./internal/allowlist -run TestAllowlistSchema -update の後に go test ./docs/ai -run TestFileDocsAreGenerated -update -->

同じ内容を、使っている版の arata から引ける (`arata help ai allowlist`)。エディタの補完には JSON Schema (`arata schema allowlist`) を使う。
書いた後は `arata config check` で確かめる。

- 人が承認したものだけを書く。承認の判断と `arata approve` の使い方は `arata help ai approve`。approve が書かない節 (assume_pairs・oidc_subjects など) は、人が直接書く

## 表の読み方

| 列 | 意味 |
|---|---|
| 項目 | `親.子` は入れ子、`親[].子` は並びの 1 つずつ、`親.<名前>.子` は自分で付ける名前ごと |
| 型と範囲 | 受け取る値。期間は `7d`・`24h`・`1h30m` の形 (取れる幅と、項目どうしの決まりは `arata config check` が確かめる) |
| 書かないとき | **必須**: 書かなければ誤り (入れ子の中なら、親を書いたとき)。既定: 書かなくても効く値。ほかの文: 既定の値は無く、書かないときの動き (見ない・skip する・ほかの項目から決まる、など) |
| 説明 | 何を決める項目か |

- 0・空文字・null を書くのは、多くの項目で「書かない」のと同じ

## 最上位の項目

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `principals` | 節の並び | 承認した主体なし | 承認した主体 (new_principal・iam_changes などが、呼び出し元として既知とみなす) |
| `source_ips` | 節の並び | 既知の送信元なし | 既知の送信元の範囲 (オフィスなど)。送信元を見るチェックが丸ごと外す |
| `admin_users` | 文字列の並び | 管理者なし | アプリの管理者の ID。今は使うチェックが無い |
| `secrets_access` | 節の並び | すべての組を、初めて読んだら報告する | 主体 × 読んでよい秘匿値の組 (secret_access。ADR 0027) |
| `assume_destinations` | 節の並び | 外向きの引き受けをすべて報告する | 外向きの引き受け (自アカウントの主体が、別のアカウントのロールを引き受ける) で、行き先として既知のアカウント。MFA ありの引き受けだけを報告しない。主体は承認しない (ADR 0047) |
| `assume_pairs` | 節の並び | 既知の組なし | 既知の、呼び出し元 × 自アカウントのロールの組 (unknown_assume_role。ADR 0120・0121)。呼び出し元は主体として承認しない |
| `oidc_subjects` | 節の並び | 既知の入り口なし。OIDC の引き受けをすべて報告する | OIDC でのロールの引き受け (GitHub Actions など) の、既知の入り口 (oidc_assume_role。ADR 0055)。主体の承認とは別 |
| `shared_sources` | 節の並び | どの送信元も普通の下限で見る | NAT の内側に多くの利用者がいる送信元 (学校・会場など。ADR 0094)。外さず、高い下限 (shared_min_count) で見る。source_ips とも当たる IP は source_ips が優先 |
| `client_fingerprints` | 節の並び | どの JA4 も外さない | ブラウザ・アプリの UA を名乗る正規の道具 (表示の監視など) の JA4。client_mismatch で外す (ADR 0100) |

## principals

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `principals[].arn` | 文字列 | account か arn_pattern に書く (どれか 1 つが必須) | 主体の ARN (完全一致)。arn・account・arn_pattern のどれか 1 つだけを書く |
| `principals[].account` | 文字列 (形 `^\d{12}$`) | arn か arn_pattern に書く (どれか 1 つが必須) | アカウント ID (12 桁。引用符で囲む)。そのアカウントの全主体を承認する。監視の SaaS などの外部アカウント用 |
| `principals[].arn_pattern` | 文字列 (形 `^arn:[^:]*:[^:]*:[^:]*:[0-9]{12}:`) | arn か account に書く (どれか 1 つが必須) | 主体の ARN の glob (\* は / や : も含む任意の文字列、? は 1 文字)。12 桁のアカウントは固定する (例 arn:aws:iam::123456789012:role/github-actions-\*) |
| `principals[].note` | 文字列 | 理由なし。expected_denied を書いたら誤り (必須) | 承認した理由 |
| `principals[].approved_by` | 文字列 | 記録しない | 承認した人 (短い名前。メールアドレスや氏名は書かない) |
| `principals[].approved_at` | 文字列 | 記録しない | 承認した日 (YYYY-MM-DD)。記録だけで、判定には使わない |
| `principals[].expires` | 文字列 (形 `^[0-9]{4}-[0-9]{2}-[0-9]{2}$`) | 期限なし | 承認の期限 (YYYY-MM-DD。UTC のその日の終わりまで有効)。過ぎたら expired として再び報告される |
| `principals[].tags` | 文字列の並び | タグなし | 任意のタグ。deploy なら iam_changes を info に下げる (下げない変更は ADR 0056) |
| `principals[].expected_denied` | 文字列 (形 `^[^:\s]+:[^:\s]+$`) の並び | この主体の拒否をすべて数える | access_denied で数えない、想定済みの拒否 (サービス:操作 の glob。例 [logs:StartQuery, logs:Get\*])。項目そのものは主体を承認する (ADR 0022) |
| `principals[].dynamic_source` | 真偽値 | 既定 `false` | 送信元が毎回変わる主体 (CI のランナーなど) か。true なら principal_new_source の low (新しい送信元だけ) を出さない。medium 以上は出す (ADR 0027) |

## source_ips

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `source_ips[].cidr` | 文字列 (形 `^[0-9A-Fa-f:.]+/[0-9]+$`) | **必須** | 送信元の範囲 (CIDR。例 203.0.113.0/24)。この範囲の IP は、送信元を見るチェックが丸ごと外す |
| `source_ips[].note` | 文字列 | 理由なし | 何の送信元か |

## secrets_access

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `secrets_access[].principal` | 文字列 | principal_pattern に書く (どちらかが必須) | 読む主体の ARN (完全一致)。principal_pattern とどちらか 1 つだけを書く |
| `secrets_access[].principal_pattern` | 文字列 (形 `^arn:[a-z][a-z0-9-]*:iam::\d{12}:role/[A-Za-z0-9+=,.@_/-]+-\*$`) | principal に書く (どちらかが必須) | CloudFormation が付ける末尾の乱数だけを -\* にしたロールの ARN (例 arn:aws:iam::123456789012:role/example-app-prod-AppTaskRole1A2B3C4D-\*。ADR 0079) |
| `secrets_access[].secrets` | 文字列の並び | **必須** | 読んでよい秘匿値の名前かパスの glob (例 [prod/app/\*, /example/prod/\*])。secret_access が、初めて読む秘匿値に数えない (一括読み出しの数には数える) |
| `secrets_access[].bulk` | `exempt` | 一括読み出しの数に数える | 一括読み出しの数の扱い。exempt なら、ECS の起動のときの読み取りを一括読み出しの数からも外す (ロールだけ。note も要る。ADR 0073・0076) |
| `secrets_access[].note` | 文字列 | 理由なし。bulk: exempt を書いたら誤り (必須) | 読んでよい理由 |

## assume_destinations

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `assume_destinations[].account` | 文字列 (形 `^\d{12}$`) | **必須** | 行き先のアカウント ID (12 桁。引用符で囲む) |
| `assume_destinations[].roles` | 文字列 (形 `^[A-Za-z0-9+=,.@_/*?-]+$`) の並び | アカウントのすべてのロール | 行き先のロールの名前の glob (ARN の role/ より後ろ。例 [ReadOnly, ops-\*]) |
| `assume_destinations[].note` | 文字列 | **必須** | このアカウントに入るのが通常の業務である理由 |
| `assume_destinations[].approved_by` | 文字列 | 記録しない | 承認した人 (短い名前。メールアドレスや氏名は書かない) |
| `assume_destinations[].approved_at` | 文字列 | 記録しない | 承認した日 (YYYY-MM-DD)。記録だけで、判定には使わない |
| `assume_destinations[].expires` | 文字列 (形 `^[0-9]{4}-[0-9]{2}-[0-9]{2}$`) | 期限なし | 承認の期限 (YYYY-MM-DD。UTC のその日の終わりまで有効)。契約の終わりに合わせる。過ぎたらまた報告される |

## assume_pairs

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `assume_pairs[].caller` | 文字列 (形 `^arn:aws[a-z-]*:(?:iam\|sts)::[0-9]{12}:(?:user\|role\|assumed-role\|federated-user)/[A-Za-z0-9+=,.@_/-]+$`) | caller_pattern か caller_account に書く (どれか 1 つが必須) | 呼び出し元の ARN (完全一致。自アカウントの主体。root は書けない)。caller・caller_pattern・caller_account のどれか 1 つだけを書く |
| `assume_pairs[].caller_pattern` | 文字列 (形 `^arn:aws[a-z-]*:(?:iam\|sts)::[0-9]{12}:(?:user\|role\|assumed-role\|federated-user)/([A-Za-z0-9+=,.@_/*?-]+)$`) | caller か caller_account に書く (どれか 1 つが必須) | 呼び出し元の ARN の glob。アカウントと種類は固定する (例 arn:aws:iam::123456789012:role/ops-\*) |
| `assume_pairs[].caller_account` | 文字列 (形 `^\d{12}$`) | caller か caller_pattern に書く (どれか 1 つが必須) | 内向きの引き受けの、呼び出し元の外部アカウント ID (12 桁。引用符で囲む。ADR 0121) |
| `assume_pairs[].roles` | 文字列 (形 `^[A-Za-z0-9+=,.@_/*?-]+$`) の並び | **必須** | 引き受けるロールの名前の glob (ARN の role/ より後ろ)。\* だけは書けない |
| `assume_pairs[].require_mfa` | 真偽値 | **必須** | true なら、MFA ありと確かめられた引き受けだけを既知とする。false なら、MFA なし・不明も既知とする |
| `assume_pairs[].note` | 文字列 | **必須** | この引き受けが通常の業務である理由 |
| `assume_pairs[].approved_by` | 文字列 | 記録しない | 承認した人 (短い名前。メールアドレスや氏名は書かない) |
| `assume_pairs[].approved_at` | 文字列 | 記録しない | 承認した日 (YYYY-MM-DD)。記録だけで、判定には使わない |
| `assume_pairs[].expires` | 文字列 (形 `^[0-9]{4}-[0-9]{2}-[0-9]{2}$`) | 期限なし | 承認の期限 (YYYY-MM-DD。UTC のその日の終わりまで有効)。過ぎたらまた報告される |

## oidc_subjects

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `oidc_subjects[].provider` | 文字列 (形 `^[A-Za-z0-9][A-Za-z0-9._/:-]{0,254}$`) | **必須** | プロバイダの名前 (ARN の oidc-provider/ より後ろ。例 token.actions.githubusercontent.com) |
| `oidc_subjects[].role` | 文字列 (形 `^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$`) | **必須** | 引き受けるロールの ARN (完全一致) |
| `oidc_subjects[].repo` | 文字列 (形 `^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$`) | GitHub では誤り (必須)。ほかのプロバイダでは書けない | 組織/リポジトリ (完全一致。例 example-org/example-repo)。GitHub (token.actions.githubusercontent.com) だけ |
| `oidc_subjects[].refs` | 文字列 (形 `^(\*\|refs/[A-Za-z0-9._/@+=*?-]*)$`) の並び | ブランチ・タグでは許さない (GitHub では refs・environments・pull_request のどれかが必須) | 許すブランチ・タグの glob (例 [refs/heads/main, refs/tags/v\*]。全部なら \*)。GitHub (token.actions.githubusercontent.com) だけ |
| `oidc_subjects[].environments` | 文字列 (形 `^[A-Za-z0-9._-](?:[A-Za-z0-9._ -]{0,253}[A-Za-z0-9._-])?$`) の並び | environment では許さない (GitHub では refs・environments・pull_request のどれかが必須) | 許す environment の名前 (完全一致。例 [production])。GitHub (token.actions.githubusercontent.com) だけ |
| `oidc_subjects[].pull_request` | 真偽値 | 既定 `false` | pull request の実行からの引き受けを許すか。GitHub (token.actions.githubusercontent.com) だけ |
| `oidc_subjects[].hours` | 文字列 (形 `^([0-9]{2}):([0-9]{2})-([0-9]{2}):([0-9]{2})$`) の並び | どの時間帯も許す | 許す時間帯 (UTC の HH:MM-HH:MM。例 [18:00-19:00]。日をまたいでよい)。外の引き受けは medium |
| `oidc_subjects[].source_ips` | 文字列 (形 `^[0-9A-Fa-f:.]+/[0-9]+$`) の並び | どの送信元も許す | 許す送信元の CIDR (自前のランナーなど)。外からの引き受けは medium |
| `oidc_subjects[].note` | 文字列 | **必須** | 何の入り口か |
| `oidc_subjects[].approved_by` | 文字列 | 記録しない | 承認した人 (短い名前。メールアドレスや氏名は書かない) |
| `oidc_subjects[].approved_at` | 文字列 | 記録しない | 承認した日 (YYYY-MM-DD)。記録だけで、判定には使わない |
| `oidc_subjects[].expires` | 文字列 (形 `^[0-9]{4}-[0-9]{2}-[0-9]{2}$`) | 期限なし | 承認の期限 (YYYY-MM-DD。UTC のその日の終わりまで有効)。過ぎたらまた報告される |

## shared_sources

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `shared_sources[].cidr` | 文字列 (形 `^[0-9A-Fa-f:.]+/[0-9]+$`) | **必須** | 送信元の範囲 (CIDR)。IPv4 は /24、IPv6 は /48 より広いと config check が警告する |
| `shared_sources[].note` | 文字列 | **必須** | なぜ人が多いのか (学校・会場・社内の回線など) |
| `shared_sources[].approved_by` | 文字列 | 記録しない | 承認した人 (短い名前。メールアドレスや氏名は書かない) |
| `shared_sources[].approved_at` | 文字列 | 記録しない | 承認した日 (YYYY-MM-DD)。記録だけで、判定には使わない |
| `shared_sources[].expires` | 文字列 (形 `^[0-9]{4}-[0-9]{2}-[0-9]{2}$`) | 期限なし | 承認の期限 (YYYY-MM-DD。UTC のその日の終わりまで有効)。過ぎたら普通の送信元に戻る |

## client_fingerprints

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `client_fingerprints[].ja4` | 文字列 (形 `^([tqd][0-9a-z]{2}[di][0-9]{4}[0-9a-z]{2}_[0-9a-f]{12}(_[0-9a-f]{12})?\|\*_[0-9a-f]{12})$`) | **必須** | JA4 の全体、a 部と b 部 (&lt;a&gt;\_&lt;b&gt;)、b 部だけ ('\*\_&lt;b&gt;') のどれか |
| `client_fingerprints[].families` | 文字列 (形 `^[a-z][a-z0-9_]{0,31}$`) の並び | すべての系統で外す | 外す名乗りの系統の名前 (設定の checks.client_mismatch.families の name) |
| `client_fingerprints[].note` | 文字列 | **必須** | どの正規の道具か |
| `client_fingerprints[].approved_by` | 文字列 | 記録しない | 承認した人 (短い名前。メールアドレスや氏名は書かない) |
| `client_fingerprints[].approved_at` | 文字列 | 記録しない | 承認した日 (YYYY-MM-DD)。記録だけで、判定には使わない |
| `client_fingerprints[].expires` | 文字列 (形 `^[0-9]{4}-[0-9]{2}-[0-9]{2}$`) | 期限なし | 承認の期限 (YYYY-MM-DD。UTC のその日の終わりまで有効)。過ぎたらまた報告される |
