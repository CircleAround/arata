# login_followup: 怪しいログインの後に、重い操作が続いた

## この指摘の意味

ログインの成功に**印**が付き、その後 `follow_window` (60 分) の間に**操作**が続いた (hourly。ADR 0163)。「ログインが怪しい」だけ・「操作が重い」だけは、どちらもふつうの人に起きる。2 つが続いた時だけ知らせる。

| 印 | 強さ | 意味 |
|---|---|---|
| `foreign` | 強 | ふだんの国 (`countries`) の外の送り元。その利用者のいつもの送り元なら付けない |
| `new_source` | 中 | その利用者が初めて使う回線の会社 (下の「いつもの送り元」) |
| `dormant` | 中 | `dormant_days` (30) 日以上、動きの無かった利用者。活動の記録が無い人は、記録の始まりと登録の日から決める (下の「見えないもの」) |
| `after_failures` | 中 | ログインの前 `failure_window` の間に、同じ利用者を相手にした失敗が `min_failures` 回以上 |
| `leaked` | 中 | 漏れたパスワードの印 (WAF のラベル。`login_waf_risk` の材料) |
| `shared_login` | 中 | 同じ IP から 10 分の間に 3 人以上がログインした (`shared_sources`・中継の出口は除く) |
| `new_device` | 弱 | いつもの会社だが、初めての端末の形 (WAF の JA4 の要約) |
| `hosting`・`proxy_label` | 弱 | クラウド・ホスティングの事業者・匿名の出口。`proxy_label` は、踏み台の回線の印 (WAF のラベル。設定の `proxy_labels`。両方付いても、弱い印 1 つと同じ) |

| 印の組 | 重い操作 (`heavy`) | 軽い操作 (`light` の口が `min_count` 以上) |
|---|---|---|
| 強が 1 つ、または中が 2 つ以上 | high | high |
| 中 1 つと弱 | high | medium |
| 中 1 つだけ | medium | 出さない |
| 弱だけ | 出さない | 出さない |

- **見る印は `marks` に書いた物だけ。中の印は、1 つでは high にしない。** 漏れたパスワードの印は、いつもの送り元からの本人にも付く。失敗の続きは打ち間違い、同じ IP の別の人は家庭や職場の出口、初めての会社は引っ越しや旅行で出る
- `known_source: skip` を書いた軽い操作 (大量の取り消しなど) は、`new_source` も `foreign` も無いログインでは数えない (正規の一括の片付けがよくある)
- **時刻は秒**。ログインの時は、その行の最初の要求の秒。操作は、その行の最初と最後のログインのそれぞれから `follow_window` の窓で数える。材料の行は最初と最後の秒しか持たないので、 確かに窓に入る数 (`min`) と、入りうる数 (`max`) を `counts` に出す。**high は `min` で決まる時だけ**。`max` でしか決まらない時は medium まで (`unknown.order`)
- Key は `<利用者>|<ログインの日>` (例 `user:42|2026-10-21`。UTC)。同じ日のログインはまとめ、いちばん重い組を取る
- data: `user`・`date`・`ip` (ログインの送り元)・`login_at`・`source_org` (回線の会社の鍵。`as64500`。AS を引けない送り元は `net:` で始まる /16・/32 の塊)・`country`・`marks`・`actions` (操作の名前)・ `counts` (操作ごとの `min`・`max`)・`stage` (表の段。1〜3)・`logins` (その日の、指摘になったログインの数)・`follow_window`・`known_after`・`unknown`
- `login_waf_risk` が、同じ回に、同じ Key で同じかそれより重い指摘を出す時は、こちらは出さない (同じ出来事を 2 件にしない)。`login_waf_risk` がその回のプロファイルに無ければ出す。 allowlist の `source_ips` の送り元からのログインは指摘にしない
- **再設定の指摘** (Key の末尾が `|reset`。設定に `reset: true` を書いた時だけ): パスワードの再設定の後に操作が続いた。**メールの側が乗っ取られていないかを先に確かめる。** 忘れただけの本人にも付く `after_failures`・`dormant` は数えず、`not_counted_marks` に出す。再設定の要求そのものは操作に数えない。`user_inactive_access` が同じ日に同じかそれより重く出していれば、そちらだけが出る (`contention` を書かない監査では、`heavy` の操作はほとんどがそちら)。 **弱い印 (`hosting`・`proxy_label`) だけの再設定は、重い操作が続いても知らせない** (再設定では `dormant`・`after_failures`・`leaked` も数えないので、`foreign`・`new_source`・`shared_login` のどれかが要る)。その件数は coverage.notes に出る
- **印だけの指摘** (Key の末尾が `|alone`): 設定の `alone` に書いた組の印が全部付いたログインを、**操作を待たずに**出す。data の `alone` は当たった組、`actions_seen` は後の操作が見えたか。**操作の前に止められる時なので、本人への確かめを急ぐ。** 後で重い操作が始まれば、もう 1 件 (`<利用者>|<日>`) で知らせる。組を足す時は、プロファイルの `trial` で始め、`report.json` の `deferred_items` の `alone` ごとに件数を数えて、多すぎる組を消す (`marks` に付いていた印の全部が出る)
- 操作との組か `login_waf_risk` が同じかそれより重い時は出さない (先に出た物は開いたまま)。見張りの一覧の例外 (`except`) は操作を除く物なので、印だけの指摘には効かない。決められない組の数は coverage.notes に出る

### いつもの送り元 (表 `user_sources`)

- 覚える単位は、利用者 × 回線の会社 (AS 番号。分からない送り元は IPv4 /16・IPv6 /32 の塊) × 端末の形。**IP そのものは覚えない** (携帯の回線は IP が毎回変わる)。「いつもの」は、最初に見てから `known_after` (24 時間) 以上たった会社。ログイン中の要求が続けば、ログインし直さなくても覚える
- **指摘にしたログインの会社は「止め」にする。** 止めた行は、ログイン中の要求では育たない (乗っ取った人が居座っても「いつもの」にならない)。 止めを外すのは、その後の、指摘にならないログインだけで、そこから数え直す 表の始まりから `min_history_days` (7) の間は、`new_source` を付けない (どの会社も初めてに見えるため)。`unknown.marks` に出る。利用者ごとの行は `max_sources_per_user` まで (古い物から消す)。消した利用者の、表に無い会社は「初めて」と言わない。行は `retention.user_sources` (90 日) 見なければ消える。 表を変えるのは、ログインの後の材料を読み終えてから (判定と知らせは待たない)

### 見えないもの (coverage.notes と `unknown` に出る)

- 活動の記録が無い人の `dormant` は、arata が記録を始めてから `dormant_days` が過ぎていれば付ける。登録しただけの人は登録の日から数える。登録の行を読まないソース (`request.signup` が無いか、`signup_burst.sources` に無い) では「分からない」のまま。 **`dormant_unrecorded: true`**: 登録の日を残し始めてから `dormant_days` がまだ過ぎず、それより前に登録しただけの新しい人に、誤って付いていることがある。**アプリの側で登録の日を見て**、`dormant_days` より新しければ `dormant` は無かった物として読む。この間は `trial` で件数を見るとよい
- `unknown.marks`: 材料が足りず決められなかった印 (表が若い、会社と国の表 `ip_orgs` を読めない、前の活動の日の記録が無い、WAF に端末の形が無い)。**付かなかった印を「無かった」と読まない**
- `unknown.follow_unread`: ログインの後の窓を、まだ全部は読んでいない (次の回で操作が増えれば、同じ Key のまま重くなる)。`unknown.truncated`: 行の上限で切れた時があり、操作が欠けうる
- 開いている指摘の data は、最初に知らせた時の値のまま残る (後で増えた数・読み終えた事は、重大度が上がるまで反映されない)。 ログインの成功は日に `max_logins_per_day` まで (早い順)。超えた数は注記に出る。 `new_device` は、WAF のログにログインの POST が残っている時だけ見える。同じ IP・同じ分に何人もログインする出口では、誰の端末かを決められない (いつもの端末が 1 つでもあれば付けない)
- ログインの無い操作 (長く続くセッション、API の鍵) は見ない。1 度も指摘にならずに `known_after` を待ってから操作する相手は、`new_source` では拾えない (`dormant`・`foreign` は残る)。`login_followup` を設定に書く前に読んだ時は、数えていない (読み直さない)

## まず確かめること

1. `marks` と `actions` を見る。どの印が付き、何をしたか。`stage` が 1 (強 1 つか中 2 つ以上) か、2・3 か
2. `login_at` からの 60 分の、その利用者のアプリのログを見る (期間と利用者の ID で絞る。Insights はスキャン量で課金される)。ログインの直後に何を見て、何を変えたか
3. `source_org`・`country` を見る。その利用者の、ふだんの送り元と比べる (`unknown.marks` に `new_source` があれば、比べる材料がまだ無い)
4. `counts` の `min` と `max` が違う時 (`unknown.order`) は、操作がログインの前か後かをログで確かめる。変えられた物 (メールアドレス、パスワード、連携、口座) が何に変わったかをアプリの記録で確かめる
5. 同じ利用者の `login_waf_risk`・`user_inactive_access`・`user_multi_source`・`write_repeat` の finding を見る (`arata report --from <日付> --to <日付>`)

## 判断の分かれ目

- **正規の可能性が高い**: 引っ越し・旅行・機種の変更の後に、本人が設定を直した。打ち間違いの後にパスワードを変えた。家庭や職場の出口から、家族や同僚と続けてログインした
- **要対応**: 本人に覚えが無い。メールアドレスやパスワードを変えた直後に、送信・支払い・退会・取り消しが続く。印が 2 つ以上重なっている (`stage` が 1)。同じ送り元から、ほかの利用者にも同じ形が出ている。 medium は「確かめる価値がある」までで、乗っ取りと決めていない。high は、すぐに本人へ確かめる

## 対処の選択肢

緊急度の順。アカウントの停止・設定の変更は**人が判断して実行する**。LLM は提案まで。

1. **封じ込め**: 本人に覚えが無ければ、セッションを切り、パスワードを変え、変えられたメールアドレス・連携・口座を戻すことを人に提案する
2. **被害の確かめ**: `login_at` の後に通った操作 (送信、支払い、取り消し、退会) を一覧にし、取り消せる物を確かめる。同じ送り元のほかの利用者も見る
3. **承認**: 正規だった場合。このチェックに既知リストの項目は無い。会社の出口は allowlist の `source_ips`、人の多い送信元は `shared_sources` に書く。確かめた 1 人の操作 1 つを 14 日まで数えないなら、見張りの一覧の `except` (`arata help ai playbook watchlist`)
4. **expected_denied**: 対象外
5. **片付け**: 下の「片付け」の節
6. **設定の修正**: 鳴りすぎる印を `marks` から外す、軽い操作の `min_count` を上げる、`known_source: skip` を付ける

### 設定の書き方

```yaml
endpoints:                           # 口の定義。設定の最上位に、名前を付けて書く (例は架空)
  email_change: [{ methods: [PATCH], paths: [/account/email] }]
  order_cancel: [{ methods: [DELETE], paths: ["/orders/:id"] }]
ip_orgs: ip-orgs.tsv                 # 会社と国の表 (new_source・foreign・new_device に要る)
checks:
  user_inactive_access: { sources: [app], states: [withdrawn], after_reset: { email_change: [email_change] } }   # 重い操作の材料
  write_repeat: { sources: [app] }   # 軽い操作の材料 (口ごとの書き込み。ほかの値は既定)
  login_followup:
    sources: [app]
    marks: [foreign, new_source, dormant, shared_login, hosting]
    countries: [JP]                  # foreign を書いたら必須
    heavy: [email_change]            # after_reset の種類
    light: [{ use: order_cancel, min_count: 20, known_source: skip }]   # skip: いつもの送り元なら数えない
    reset: true                      # 再設定の成功も起点にする (書かなければ、しない)
    alone: [{ marks: [new_source, dormant], severity: medium }]         # 操作が無くても知らせる印の組 (書かなければ、操作が続いた時だけ)
retention:
  user_sources: 90d                  # いつもの送り元の表を、最後に見てから残す期間
```

- `after_failures` は `min_failures` と `failure_window` が必須 (既定なし)。`leaked`・`new_device` は `login_waf_risk` を書いた設定でだけ。材料の無い印は `arata config check` が止める。`sources`・`heavy`・`light` は集計の条件。変えると、その後に読んだ時から日の値が変わる (前に読んだ時は作り直さない)
- `new_device` を書くと、`signup_waf` のクエリが変わる: ログインの POST を印のラベルの有無によらず残し、今まで残していた行 (登録・罠・印の付いたログイン・WAF で数える入口・見張る操作) を先に並べてから行の上限を当てる。 上限に当たっても、落ちるのは足したログインの行で、今までの検査の答えは変わらない (`followup_waf_cut` に残り、`new_device` は分からないになる)。 **`proxy_label`** は `proxy_labels: ['awswaf:managed:example:proxy']` が必須 (既定なし。`login_waf_risk` も要る)。既定は完全一致で、`:` で終わる行は前の部分の一致 (広すぎる行は `config check` が止める)。再設定でも見るなら `reset_endpoints: [password_reset]` に、**申し込みの口ではなく、新しいパスワードを送って入る口**を書く。書く前に読んだ時間は `unknown.marks` に出る。初めは `trial` で件数を見る (ADR 0177)

## 片付け

| 重大度 | 上がる余地 | 許す操作 |
|---|---|---|
| high | なし | snooze・resolve |
| medium | あり | ack・snooze・resolve |

上がる余地は、同じ Key のまま、より重い重大度で観測されうるか。ack を許すのは余地のある行だけ (ack 中に出直すのは重大度が上がったときだけ)。このチェックは event 型 (観測されなくても解消にならない)。 証拠 (ADR 0103): 重大度・付いていた印 (`marks`)・操作の名前 (`actions`)・日 (数は入れない)。印だけの指摘 (Key の末尾が `|alone`) は、当たった組 (`alone`) だけ。片付けの後は、片付けた時点に無い証拠でだけ新規として出直す。開いている間の同じ重大度での増加は通知しない。

- ack: medium を確かめたが、`follow_window` の間に操作や印が増えたら知りたいとき (同じ Key のまま high に上がれば出直す)
- resolve: 確かめて片付いた (本人だった、アカウントを取り戻した)。snooze: 本人の返事を待つ間
- 表で許さない ack は arata が止める (`ACK_REFUSED`)。終わった出来事だと確かめたうえでどうしても ack するなら、人が `--force --reason "<理由>"` を付ける (記録に force が残り、週次の報告に出る)。LLM は `--force` を提案しない

## やってはいけないこと

- 本人への確かめを、そのアカウントのメールやアプリの中のメッセージだけで済ませない (メールアドレスを変えた後なら、乗っ取った人に届く)
- 鳴るのを止めるために、確かめずに印を `marks` から外さない・`source_ips` に足さない
- 指摘が無いことを「乗っ取りは無かった」と読まない。`unknown` と coverage.notes を見る
- medium を、確かめずに乗っ取りと決めて利用者を止めない。送り元の IP を外部の検索・評判のサービスに送らない。利用者の ID・氏名・送り元の IP を、公開の場所や arata のリポジトリに書かない
- アカウントの停止・設定の戻し・取り消しを LLM が実行しない

## 関連する事例

対応する公開の事例はまだ無い (`arata help ai threats`)。
