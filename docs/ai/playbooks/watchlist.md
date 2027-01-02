# watchlist: 見張りの対象が動いた

## この指摘の意味

### 見ている事
人が「しばらく見る」と決めた利用者か送り元 (見張りの一覧。設定の `watchlist:` が指すファイル) が、一覧に書いた操作をした、または書いた印の付いたログインをした (hourly。ADR 0166)。重大度は一覧の型 (`types`) に書いた値。**怪しいから鳴ったのではなく、見ると決めた人が動いたから鳴った。**

| `any_of` に書ける語 | 何が当たるか |
|---|---|
| `write` | 通った書き込み (POST・PUT・PATCH・DELETE)。**同じ型に書いたほかの語に当たった要求は数えない** |
| `email_change`・`password_change`・`link_change`・`payout_change`・`withdraw` など | `user_inactive_access.after_reset` に書いた種類。そこに口を書いた種類だけ |
| `endpoints:`・`endpoint_groups:` の名前 | その口への、通った書き込み。`write_repeat.sources` に書いたソースだけ |
| `foreign`・`new_source`・`dormant`・`after_failures`・`leaked`・`shared_login`・`new_device`・`hosting`・`proxy_label` | `login_followup` と同じ規則の印が付いたログインの成功。`login_followup.marks` に書いた印だけ |

- Key は `<id>|<日>|<語>`。**同じ行・同じ日・同じ語は 1 つ**で、増えた分は data に足すだけ (知らせない)。別の語が来れば、前の指摘が開いていても別に知らせる
- 1 つの要求は 1 つの語だけに出る (`any_of` に書いた順で、先に当たった語)。1 つのログインに印が複数付いた時も 1 つの語だけに出し、全部の印は data の `marks` に入る
- data: `id`・`type`・`operation` (語)・`date`・`count`・`first_time`・`last_time`・`sources`・`expires`。対象が利用者なら `user` と `ips` (10 まで)、送り元なら `ip` と `users` (10 まで。`-` は番号の無い要求)。`subjects` は相手の総数
- `boundary: true`: 集めた行の幅 (部品の中の最初と最後の要求) が `from` か `expires` をまたいだ。`count` に期間の外の分が混ざりうる
- 判定は事象の時刻だけで決まる。遅れて回しても、間隔を変えても同じ答えになる。**行を足すと、前の日の頭からの分が次の回に出る** (`from` より前は出ない)
- 名指しした対象なので、allowlist の `source_ips` でも外さない。`login_followup`・`write_repeat` などと両方出ることがある

### 見えないもの (report.json の `watchlist`)
- **`unseen` に在る時間は「何も無かった」を意味しない。** 理由 (`reason`): `not_read` (材料がまだ無い)・`not_built` (行を足す前で、対象の分を作っていない。次の回に作る)・`truncated` (行の上限で切れた)・`no_endpoints`・`no_anonymous` (口・番号の無い書き込みを読んでいない)・`no_material` (その語の材料を出すソースが設定に無い)・`mark_unknown` (ログインの印を決められない)
- `state`: `ok`・`previous` (ファイルを読めず、前に読めた内容を使った)・`none` (何も見ていない)。`expiring` は 24 時間以内に期限が来る行
- 断られた要求 (4xx・5xx) と、読むだけの要求 (GET) は見ない。対象が利用者なら、番号の出ない要求も見えない

## まず確かめること

1. 一覧の `id` の行と、`ref` の記録を見る。なぜ見張ったか、何が起きたらどうすると決めたか
2. data の `operation`・`first_time`・`last_time`・`ips` を見て、アプリのログでその操作の中身を確かめる (Insights はスキャン量で課金されるので、期間と利用者の ID で絞る)
3. 同じ `id` のほかの語・前の日の指摘と、同じ利用者の `login_followup`・`user_multi_source` の指摘を見る (`arata report --from <日付> --to <日付>`)
4. 報告の `watchlist.unseen` を見る。見えていない時間があれば、その間の操作をログで確かめる

## 判断の分かれ目

- **正規の可能性が高い**: 送り元・端末がいつもの本人と同じ。本人に頼んだ作業 (パスワードの変え直し) の時刻と合う。`write` だけで、ふだんの使い方の範囲
- **要対応**: 本人が知らない操作。見張りの前に見つけた怪しい送り元からの操作。メール・パスワード・振込先の変更。`foreign`・`new_source` のログインの後に変更が続く

## 対処の選択肢

緊急度の順。アカウントの停止・変更は**人が判断して実行する**。LLM は提案まで。

1. **封じ込め**: 本人でなければ、セッションの無効化とアカウントの停止を人に提案する
2. **被害の確かめ**: 変えられた項目を戻し、その間の操作を一覧にする
3. **見張りを続ける・終える**: 一覧の行を直す (`expires` を延ばす、型を替える、外す)。1 行は 31 日まで。ずっと見る人は `user_watch` に書く
4. **承認**: 対象外 (一覧から外すか、期限を待つ) **expected_denied**: 対象外

### 一覧の書き方
```yaml
# 設定 (arata.yaml) の最上位
watchlist: { path: watchlist.yaml }    # ストア (store) の直下からの相対
profiles:
  hourly: { window: 1h, checks: [write_repeat, watchlist, watchlist_unreadable] }   # 2 つとも要る。利用者ごとの記録を読む検査も要る
```
```yaml
# watchlist.yaml (ストアの隣に、人が置く。値は架空)
version: 1
types:
  after_leak: { any_of: [email_change, password_change, foreign], severity: high }
  any_write:  { any_of: [write], severity: medium }
watch:
  - { id: w-001, target: "user:1001", type: after_leak, from: 2026-10-20T00:00:00Z, expires: 2026-10-23T00:00:00Z, ref: "case-12" }
  - { id: w-002, target: "ip:203.0.113.7", type: any_write, from: 2026-10-20T00:00:00Z, expires: 2026-10-27T00:00:00Z }
except:                                # 確かめた操作を、しばらく数えない (14 日まで)
  - { id: e-001, target: "user:1002", check: write_repeat, use: bulk_cancel, from: 2026-10-20T00:00:00Z, expires: 2026-10-23T00:00:00Z, ref: "case-14" }
```

- 置く前に `arata watchlist check <ファイル> -c arata.yaml --against <今のファイル>` を通す。誤りの行と、消える行・変わる行が `id` で出る
- **すぐ知りたい型は `severity: high` にする。** プロファイルに `min_severity: high` があると、`medium`・`low` の見張りは、その回では報告の `deferred_items` に載るだけで、知らせは下限の無い次の回 (ふつうは日次) になる。日次のプロファイルの `checks` にも `watchlist` と `watchlist_unreadable` を入れる。入れないと、どこからも知らせが出ない
- 対象は 1 つの利用者 (`<種類>:<ID>`) か 1 つの IP。範囲は書けない。`ref` は記録の番号だけ (名前や経緯を書かない)
- 送り元 (`ip:`) の行は、`write_repeat` か `long_activity` の `subjects` に `ip` が在れば、番号の無い書き込みも見る。無ければログイン中の要求だけ (`unseen` に `no_anonymous`)
- 一覧を書ける相手を 1 つに絞るには、`deploy/github-actions/runner.yaml` の `WatchlistKey` と `WatchlistWriterArn` を両方書く (監査のロール自身も書けなくなる)。書く人に読み取りの権限しか無ければ、先に `deploy/iam/watchlist-writer-role.yaml` で、一覧だけを書けるロールを作る
- ログを読む量は増えない (クエリの文も本数も同じ)。一覧は利用者の番号を含むので、公開の場所や設定のリポジトリに置かない

### 例外 (`except`)
書いた対象の、書いた検査が数える、書いた名前の操作だけを、期間の中で数えない。**足すと知らせが減る**ので、確かめてから人が書く。残りの操作で判定し直すので、ほかの操作・ほかの人・ほかの検査は今までどおり鳴る。

| `check` | `use` に書ける名前 | 対象 |
|---|---|---|
| `write_repeat`・`long_activity` | `endpoints:`・`endpoint_groups:` の、書き込みの口 | 利用者。`subjects` に `ip` が在れば送り元も (番号の無い書き込みだけ) |
| `login_followup` | `heavy` の種類か `light` の名前 (印は外せない) | 利用者 |
| `payment_probe` | `flows` の `register`・`repeats` の名前 / `direct` の名前 | 利用者 / 送り元 |

- 何を外したかは、報告の `watchlist.excepted` に `id` ごとに出る: `operations` (外した数。前の日の頭からなので、回をまたいで足さない)・`findings` (消えたか軽くなった指摘)・`unknown_hours` (`long_activity` で引けなかったかもしれない時)
- 期間の端は時に合わせる。**境をまたぐ数は外さない** (`write_repeat`・`long_activity` は 1 時間の全部が期間に入る時だけ。ほかは、集めた行の最初と最後の要求が両方入る時だけ)
- **見張りが勝つ**: 同じ対象の見張りが同じ操作を見ている間は効かない (`overridden: watch`)。同じ対象の見張りの行に誤りがあれば、その対象の例外は全部効かない (`bad_watch_row`)
- 取り消すか、ファイルが読めなくなると、外していた指摘が前の日の頭から出直す。**直しても、出た指摘は自動では閉じない** (4 つとも event 型。確かめて resolve する)
- 平常帯といつもの送り元の表には、外した分も入る。IPv6 の送り元は /64 でまとめて数えるので、例外には書けない

## 片付け

| 重大度 | 上がる余地 | 許す操作 |
|---|---|---|
| critical・high・medium・low | なし | snooze・resolve |

上がる余地は、同じ Key のまま、より重い重大度で観測されうるか。ack を許すのは余地のある行だけ (ack 中に出直すのは重大度が上がったときだけ)。このチェックは event 型 (観測されなくても解消にならない)。 証拠 (ADR 0103): 重大度・最後の要求の時刻 (`through`) (件数は入れない)。片付けの後は、片付けた時点に無い証拠でだけ新規として出直す。開いている間の同じ語の増加は通知しない。

- resolve: 確かめて片付いた。同じ日に同じ語がまた来れば出直し、次の日も続けば新規として報告される
- snooze: 本人の返事を待つ間
- 表で許さない ack は arata が止める (`ACK_REFUSED`)。終わった出来事だと確かめたうえでどうしても ack するなら、人が `--force --reason "<理由>"` を付ける (記録に force が残り、週次の報告に出る)。LLM は `--force` を提案しない

## やってはいけないこと

- 指摘が無いことを「動いていない」と読まない。`watchlist.unseen` と `state` を見る
- 一覧・利用者の番号・送り元を、Issue・PR・arata のリポジトリに書かない。記録には `id` を書く
- 本人への確かめを、そのアカウントのメールだけで済ませない (乗っ取った人が答えられる)
- アカウントの停止と、一覧の書き換えを LLM が実行しない (提案まで)

## 関連する事例

対応する公開の事例はまだ無い (`arata help ai threats`)。
