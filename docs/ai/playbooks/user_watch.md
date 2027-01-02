# user_watch: 決めた利用者の、国外からの要求と量の急な多さ

## この指摘の意味

設定に書いた利用者 (管理の画面を使う運営の人など) の要求を、時 (UTC の 1 時間) ごとに見張り、ふだんと違うものを知らせる (hourly と daily。重大度は設定に書いた medium か high。ADR 0144)。
運営の人のアカウントが乗っ取られると、一度に多くの利用者を退会・削除する、一覧を大量に取る、といった被害が大きい。ふつうの運営の操作は知らせない。

- **国外 (`foreign`)**: 送り元の国が `countries` に無い要求が 1 件でもあった。重大度は `foreign_severity`
- **要求の数 (`requests`)**: 1 時間の要求の数が、その利用者の `max_requests` を超えた (拒まれた要求も数える)。重大度は `severity`
- **通った書き込み (`writes`)**: 1 時間の通った POST・PUT・PATCH・DELETE (2xx・3xx) の数が `max_writes` を超えた。`max_writes` を書いた利用者だけ (書かなければ数えるだけ)。重大度は `severity`
- 材料は、クエリ A (`user_activity`) の部品の行から作る日の値 `user_watch_hour` (key は `<利用者>|<時>|<requests か writes>`)・
  `user_watch_country` (key は `<利用者>|<時>|<国か unknown>`、値は異なる送り元の数)・`user_watch_hours_read` (key は `<時>`、行の上限で切れた時は 1)。Logs Insights の読みは増えない
- Key は `<利用者>|<日>|<requests か writes か foreign>`。同じ日の時は 1 つにまとまる。試しの検査 (`trial`。ADR 0168) の行の `values` には、最も多い時の `count` と `line` が付く (**`line` を超えた時に出る**。国外の行には付かない)。同じ Key は回ごとに出るので、最後の行だけを数える。無い項目は「分からない」(0 ではない)
- data: `user`・`date`・`kind`・`hours` (知らせた時)・`by_hour` (時ごとの `requests`・`writes`・`sources` (異なる送り元の数)・`unknown_sources` (そのうち国を引けない数)・`countries` (国ごとの送り元の数)・
  `lower_bound` (クエリが行の上限で切れ、数が下限))・`foreign_countries`・`attribution` (国の表の出典)・`max_requests`・`max_writes`。**送り元の IP は残さない** (国に変えてから捨てる)。未対応のまま同じ日の別の時が増えると、`hours`・`by_hour`・見出しにその時が足される (知らせは増えず、前から在る時の数は変わらない。ADR 0161)。15 分の部品で読む設定では、読み終えていない時に `partial` と読んだ分 `minutes` が付き、見出しに「途中」と出る。数は下限で、読み終えるまで新しくなる (ADR 0187)
- 代わりの操作 (アプリの行に `by=` の付いた要求) は、その利用者の要求に数えない
- **操作 (`action:<種類>`)**: `waf_actions` (任意) の行に書いた入口 (退会・削除・書き出しなど。行は、設定の最上位の `endpoints:` に定義した口か、口をまとめた束 `endpoint_groups:` の名前で、行の名前が種類の名前) の、WAF が通した要求の数を、同じ時・同じ送り元で見張る利用者と結んで数え、
  その利用者の `max_actions` の種類の閾値を超えた (0 なら 1 件から。書かない種類は数えるだけ)。重大度は `severity`。ADR 0146
- **操作の全体 (`total:<種類>`)**: 見張る利用者と結ばずに、1 時間のその種類の全体の数が `max_total` を超えた。見張る人以外の運営のアカウントの乗っ取りも拾うため。Key は `*|<日>|total:<種類>`
- 操作の材料は、クエリ `signup_waf` に足す列から作る日の値 `user_watch_waf` (key は `<送り元>|<分>|<種類>`)・`user_watch_waf_hours_read` と、A から作る `user_watch_ips`
  (key は `<利用者>|<時>|<送り元>`、値は同じ時・同じ送り元のほかの利用者の数。期限のある `user_ip_metrics` に置く)。Logs Insights の読みも権限も増えない
- 操作の data: `action`・`by_hour` (時ごとの `count`・`shared_source` (yes・no・unknown)・`other_users`・`lower_bound`)・`shared_source`・`other_users`・`max_actions` (全体なら `max_total`)。
  **送り元の値は finding にも通知にも出さない** (数と共有の印だけ)
- **共有の送り元** (`shared_source: yes`): 同じ時に同じ送り元を、見張る利用者のほかにも使った利用者がいた (事務所の共有の回線など)。WAF の数は誰の要求か分けられない。
  **重大度は下げない** (共有の回線から乗っ取られた場合を見落とさないため)。A が行の上限で切れた時は、ほかの利用者を見落としうるので `unknown`

### 見えないもの (coverage.notes に出る)

- 退会・削除を、ほかの書き込みと分けられない (書き込みの数で見る)。書き出し (CSV など) を、一覧の取得と分けられない (要求の数で見る)
- 単位は 1 時間で、時を読み終えてから判定する。短い時間の集中は薄まり、知らせは遅れる
- 国を引けない送り元は国外にしない。「国を引けない送り元 N / 送り元の全体 M」の割合が多いと、国外を見落とす。表 (`ip_orgs`) が無い・読めないと、どれも引けない
- 行の上限で切れた時は、数が下限になる。知らせていない利用者は「分からない」で、「無かった」ではない
- `waf_actions` を書かなければ、退会・削除を、ほかの書き込みと分けられない (書き込みの数で見る)。書き出し (CSV など) を、一覧の取得と分けられない (要求の数で見る)

`waf_actions` の弱い所 (ADR 0146 の 4 節):

- WAF は要求を見るだけで、アプリが成功したかは分からない (WAF が通した数で数える)
- 同じパスの POST で更新と削除をするアプリでは、WAF で見分けられない (例: 投稿のレビューの削除と更新が同じパス)。そうした入口は書けない
- まとめて処理する入口は、1 件の要求で多くの利用者に及ぶ。件数では量が分からないので、別の種類にして閾値を 0 にし、1 件から知らせる
- 共有の送り元では、ほかの利用者の要求も数えうる (`shared_source`)
- 単位は 1 時間 (A が時の単位のため)。`signup_waf` が行の上限に当たった時の数は下限。A と signup_waf の両方の時を読み終えるまで判定しない

## まず確かめること

1. 本人に、その時間に作業をしていたかを、アプリの外の経路 (電話や対面、社内のチャット) で聞く。国外なら、出張・旅行・VPN の利用も聞く
2. `by_hour` の `sources` と `countries` を見る。ふだんの国と国外が同じ時に混ざっていれば、本人と別の人が同時に使っている疑いが強い
3. その時間のアプリのログを、その利用者の ID で絞って見る (期間を絞る。Insights はスキャン量で課金される)。送り元の IP、触ったパス、通った書き込みの内容を確かめる。IP は finding に無いので、ここで初めて分かる
4. 退会・削除・権限の変更・書き出しの操作が無かったかを、アプリの操作の記録でも確かめる。操作 (`action:`) の指摘は WAF が通した要求の数なので、アプリが本当に退会・削除・書き出しをしたかは、ここで確かめる。
   `shared_source: yes` なら、同じ送り元のほかの利用者の要求かもしれない (誰の要求かは、アプリのログを利用者の ID で絞って分ける)
5. 同じ利用者の `user_multi_source`・`user_inactive_access`・`login_waf_risk` の finding を見る (`arata report --from <日付> --to <日付>`)

## 判断の分かれ目

- **正規の可能性が高い**: 本人が、その時間・その場所での作業だと答えた。月末の締めや一括の作業など、前もって分かっている仕事と合う。会社の VPN の出口が国外にある
- **要対応**: 本人に覚えが無い。国外の送り元から、退会・削除・権限の変更・書き出しが通っている。ふだんの国の要求と国外の要求が同じ時に続いている
- 国は IP の割り当ての表から引いた推定で、間違うことがある (表が古い、事業者が範囲を別の国で使っている)。1 件だけの国外は、送り元の事業者も見る

## 対処の選択肢

緊急度の順。アカウントの停止・設定の変更は**人が判断して実行する**。LLM は提案まで。

1. **封じ込め**: 本人に覚えが無ければ、そのアカウントのセッションを切り、パスワードを変え、2 段階の認証を確かめることを人に提案する。必要なら、アカウントを一時的に止める
2. **被害の確かめ**: その時間に通った書き込みを一覧にし、退会・削除されたものを戻せるかを確かめる。書き出しや一覧の取得があれば、個人情報の漏れとして扱うかを人が決める
3. **承認**: 正規だった場合。このチェックに既知リストの項目は無い。続けて国外から使うなら `countries` に国を足す (見張る利用者の全員に効く)
4. **expected_denied**: 対象外
5. **片付け**: 下の「片付け」の節
6. **設定の修正**: ふだんの量に合わないなら `max_requests`・`max_writes`・`max_actions`・`max_total` を直す (日の値 `user_watch_hour`・`user_watch_waf` で、ふだんの時の数を見て決める)。人が替わったら `users` を直す。入口のパスやメソッドは最上位の `endpoints:` の口の定義、種類の分け方は `waf_actions` の行と束 (`endpoint_groups:`) を直す

### 設定の書き方

```yaml
ip_orgs: ip-orgs.tsv               # 国の表。無ければ国外を判定できない (arata help ai ip_orgs)
checks:
  user_watch:
    users:
      - { user: "admin:1001", max_requests: 2000 }                  # <種類>:<ID>。アプリの actor の行の kind と id (例は架空)
      - { user: "admin:1002", max_requests: 500, max_writes: 100 }  # max_writes は after_reset を書いたソースが要る
      - { user: "admin:1003", max_requests: 500, max_actions: { deletes: 3, exports: 0 } }  # waf_actions の種類ごとの閾値 (任意)
    severity: high
    countries: [JP]
    foreign_severity: high
    # 任意。signup_waf.sources が要る。行の名前 (口か束の名前) が種類の名前で、max_actions の key と同じ。まとめて処理する入口は別の種類にして、全体で 1 件から (max_total: 0)
    waf_actions: [deletes, { use: bulk_deletes, max_total: 0 }, exports]
endpoints:                           # 口の定義 (メソッドとパス)。設定の最上位に、名前を付けて 1 回だけ書く。例のパスは架空
  member_close:  [{ methods: [DELETE], front_methods: [POST], paths: ['/admin/members/:id/close'], any_extension: true }]  # front_methods は WAF で見えるメソッド
  member_delete: [{ methods: [DELETE], paths: ['/admin/members/:id'] }]
  bulk_deletes:  [{ methods: [POST], paths: [/admin/members/bulk_close] }]
  exports:       [{ methods: [GET], paths: [/admin/members/export] }]
endpoint_groups: { deletes: [member_close, member_delete] }  # 束: 口の名前の一覧。行に書くと、束の口をまとめて 1 つの種類として数える
```

- WAF はブラウザーが送ったとおりのメソッドを記録する。`_method` で PUT・PATCH・DELETE に読み替えるフォームの入口は、口の `front_methods` に WAF で見えるメソッド (POST) を書く。種類の名前 (行の名前) は英小文字と `_` で 32 文字まで。種類に入っている口と、効いている `max_total` は `arata config show endpoints` で見る
- 利用者の ID は、監査を回すリポジトリの設定にだけ書く
- `users` の書き間違い (種類や ID の違い) は検査で分からない。書いた次の日に、日の値 `user_watch_hour` にその利用者の行があるかを確かめる
- 見張る利用者の ID はクエリ A の文に入る (行の上限で落ちにくくする印)。文の長さが上限を超えれば `arata config check` が止める
- `waf_actions` の入口はクエリ `signup_waf` の文に入る。文の長さが上限を超えれば `arata config check` と doctor が止める。入口は監査を回すリポジトリの設定にだけ書く

## 片付け

| 重大度 | 上がる余地 | 許す操作 |
|---|---|---|
| high・medium | なし | snooze・resolve |

上がる余地は、同じ Key のまま、より重い重大度で観測されうるか。ack を許すのは余地のある行だけ (ack 中に出直すのは重大度が上がったときだけ)。このチェックは event 型 (観測されなくても解消にならない)。 証拠 (ADR 0103): 重大度・知らせた時 (`hours`)・国外の国 (`countries`)・日と種類 (数は入れない)。片付けの後は、片付けた時点に無い証拠でだけ新規として出直す。開いている間の同じ重大度での増加は通知しない。

- resolve: 本人に確かめて片付いた (本人の作業だった、アカウントを守り終えた)。Key に日が入るので、次の日も続けば新規として報告される。同じ日に別の時・別の国が出れば出直す
- snooze: 本人の返事を待つ間
- 表で許さない ack は arata が止める (`ACK_REFUSED`)。終わった出来事だと確かめたうえでどうしても ack するなら、人が `--force --reason "<理由>"` を付ける (記録に force が残り、週次の報告に出る)。LLM は `--force` を提案しない

## やってはいけないこと

- 本人への確かめを、そのアカウントのメールやアプリの中のメッセージだけで済ませない (乗っ取った人が答えられる)
- 鳴るのを止めるために、確かめずに `countries` を足さない・`users` から外さない
- 送り元の IP を外部の検索・評判のサービスに送らない (利用者の IP を外に出す)
- 利用者の ID・氏名・送り元の IP を、公開の場所や arata のリポジトリに書かない
- アカウントの停止・削除されたデータの復元を LLM が実行しない

## 関連する事例

対応する公開の事例はまだ無い (`arata help ai threats`)。
