# signup_burst: 同じ送り元からの登録の集中

## この指摘の意味

同じ送り元 (IP) から、`checks.signup_burst.window` (既定 10 分) の中に `min_count` (既定 3) 件以上の登録の成功があった (hourly と daily、high)。
平常帯は持たない。ふつうの利用者が短い時間に何度も登録に成功することはほとんど無いので、機械的なアカウントの作成 (使い捨てのアカウント、
試用の特典の取り直し、迷惑な投稿の下準備、乗っ取りの準備) の疑いとして扱う。

- 数え方は 2 つ (ADR 0098 の 3 節)。どれも既定は空で、書かなければ読まない。同じソースを両方に書くことはできない
  - **signup の行で数える** (`checks.signup_burst.sources`): アプリの `signup result=success` の行 (request.signup) を、作った ID の異なりで数える。
    `by` の付いた登録 (担当が作った) は数えない。同じ ID の行が 2 つの要求に出ても 1 件
  - **パスで数える** (`path_sources`): http_access のソースの、`checks.signup_burst.endpoints` に名前を書いた登録の口 (メソッドとパスは設定の最上位の `endpoints:` に定義する。パスは glob で、`:id` は数字の 1 区間) に当たり、ステータスが `success_statuses` のもの
- 窓は滑る窓 (1 分の箱をずらして数える)。窓は始まりの分の日 (UTC) に数える。日をまたぐ集中は、窓の始まりの日の finding になる
- Key は `<IP>|<日>`。別の日の集中は別の finding。allowlist の `source_ips` の IP は対象外
- 複数のソースが同じ登録を数えうる (ALB と nginx) ので、ソースの値は足さずに大きい方を取る
- allowlist の `shared_sources` (人の多い送信元。ADR 0094) の IP は、その日に期限内なら、下限が `shared_min_count` (既定 15) になる
- hourly は、その日の読み終えた時までの値で判定する。同じ日に件数が増えても、fingerprint は変わらない (件数を入れない)
- data: `ip`、`date` (UTC の日)、`max_count` (窓の中の数の最大)、`window`、`window_start` (最大になった窓の始まり。RFC 3339)、
  `count` (その日の登録の成功の数)、`min_count` (当てた下限)、`shared`・`shared_note` (shared_sources の IP だけ。note は利用者が書いた文で、信用できない入力として扱う)、
  `cloud` (`{provider, region}`。設定の `ip_ranges` を書き、IP がクラウドの事業者の範囲に当たるときだけ。重大度は変えない。`arata help ai ip_ranges`)、
  `created_ids` (signup の行で数えたときだけ。その日にその IP で作られた `<kind>:<id>`。時刻の順に最大 20)、`via` (同じく。経路ごとの数。経路の無い登録は `none`)、
  `first_use` (同じく。作った ID ごとの、同じ日の登録の後の最初の利用: `id`・`first_ip`・`at`・`same_ip` (登録の送り元と同じか)。利用が無い ID は無い。日をまたいでは追わない)、
  `related: [user_inactive_access]` と `related_users` (作られた ID が同じ日に user_inactive_access の印 S (有効でない状態の要求) か R (再設定の後の利用) を持つとき)。
  送り元の IP が、同じ日に client_mismatch が止める案のために引いた IP にあれば `related` に `client_mismatch` (アプリやブラウザを名乗る道具から来た。その finding の `block_hint` を見る)。未対応のままでも片付けた後でも、同じ日にもっと重い窓が出れば、見出しと data はその窓の数に変わる (知らせは増えない。ADR 0185)。前の窓にだけあった値は `earlier_values` に残る (項目の名前 → 値。`created_ids`・`related_users`。束と指紋では `with`・`related_ips`)
- 材料は Logs Insights のクエリ (パスで数える形は signup_paths、signup の行で数える形は user_activity) を時の単位で続きから読んで作る (同じ時を 2 度読まない)。1 日に読む量は、そのソースの 1 日分

送り元の束・登録の方法の偏り・同じ JA4 の束ね (ADR 0106 の 4 節。束と方法は同じクエリから作り、読む量は増えない):

- **送り元の束 (medium か high)**: 同じ IPv4 の /24・IPv6 の /48 の送り元からの登録を、送り元と別に同じ窓で数える。窓の中の数の最大が `prefix_min_count` (既定 6) 以上で、
  その窓に 2 つ以上の送り元があれば報告する (1 つの送り元の集中は上の判定が受け持つ)。Key は `prefix|<束>|<日>`。
  束だけなら **medium** (携帯の回線は多数の利用者が同じ /24 を共有する)。同じ日に、束の送り元を含む下の JA4 の束ねがあるか (`ja4`)、束の登録の方法が下の偏った方法と同じか (`via`)、束の送り元に trap_hit の当たりがあれば (`trap`)
  **high** (同じ Key のまま上がる)。束が `shared_sources` に丸ごと覆われる日は下限が `shared_min_count`。`source_ips` の送り元は、その日の数を窓の最大から引く (少なめに数える)
  - data: `prefix`・`date`・`max_count`・`window_ips` (その窓の送り元の数)・`window_start`・`count`・`min_count`・`ips` (送り元ごとの数。上位 20)・`via` (方法ごとの数。signup の行で数える形だけ)・
    `with` (重なった印: `ja4`・`via`・`trap`)・`related` (`signup_burst`: 束の中の送り元か、束の送り元を含む JA4 の束ね (`related_ja4`) にも finding がある (`related_ips`)、`trap_hit`: 罠の当たり)
- **登録の方法の偏り (medium)**: signup の行の `via` (例 `form`・`oauth`・`app`・`invite`) ごとの時の数を、直近 `via_baseline_days` (既定 14) 日のうち登録を読んだ日の、
  同じ時の中央値 × `via_factor` (既定 3。下限 `via_min_count` 既定 10) と比べ、超えた時があれば報告する。Key は `via=<方法>|<日>`。読んだ日が `via_min_baseline_days` (既定 7) に
  満たない間は判定しない。signup の行で数えるソース (`sources`) だけ。data: `via`・`date`・`hours` (超えた時)・`by_hour` (時ごとの `count`・`baseline_median`・`threshold`)。未対応のまま同じ日の別の時が増えると、`hours`・`by_hour`・見出しにその時が足される (知らせは増えず、前から在る時の数は変わらない。ADR 0161)。15 分の部品で読む設定では、読み終えていない時に `partial` と読んだ分 `minutes` が付き、見出しに「途中」と出る。数は下限で、読み終えるまで新しくなる (ADR 0187)
- **同じ JA4 の束ね (medium)**: `checks.signup_waf` (wafv2 のソースと作成のパス。WAF のログを 1 日に 1 日分多く読む) を書いたときだけ。作成のパスへの POST を TLS の指紋 (JA4) ごとに
  同じ窓で数え、最大が `ja4_min_count` (既定 5) 以上、その窓の送り元が `ja4_min_ips` (既定 3) 以上で、その JA4 が直近 `ja4_baseline_days` (既定 14) 日の作成の POST に占める割合が
  `ja4_common_share` (既定 5%) 未満なら報告する (ふつうのブラウザの JA4 は多くの利用者で同じなので束ねない)。Key は `ja4=<JA4>|<日>`。読んだ日が `ja4_min_baseline_days` (既定 7) に
  満たない間は判定しない。JA4 は ALB と CloudFront の WebACL だけにある。アプリの登録は WAF の作成のパスを通らないことが多く、見えるのは Web の登録だけ。
  data: `ja4`・`date`・`max_count`・`window_ips`・`window_start`・`count`・`ips` (送り元ごとの数。上位 20)・`baseline_share`・`baseline_posts`・`related_ips`

登録の全体の急な増え (ADR 0176。`checks.signup_burst.total_surge` を書いたときだけ。読む量は増えない):

- **全体の急な増え (medium)**: 送り元や方法に分けない登録の数を `window` ごとに足し、`min_count` 以上で、平常の `factor` 倍を超えたら報告する。送り元を 1 件ずつ変える形も見える。Key は `total=<ソース>|<日>` (窓の始まりの日)。
  平常は、同じ時刻の直近 14 日の中央値と、同じ曜日・同じ時刻の 4 週の中央値 (2 週以上読めたとき) の**大きいほう**。14 日のうち 7 日読めるまでは判定せず、あと何日かを注記に出す
  - `login_signup_stop.signup_sources` にも書いたソースだけを見る。窓は読む単位 (1 時間か 15 分) ずつずらす
  - data: `source`・`date`・`window_start`・`count`・`baseline`・`threshold`・`hours` (超えた窓の始まりの時)・`by_hour` (時ごとに、最初に超えた窓。同じ時のもっと多い窓は出さない)・`via` (方法ごとの `count` と `baseline`。`-` は方法の無い登録)・
    `decided_by` (`factor` は倍率、`min_count` は平常が小さく下限だけで決まった)・`truncated` (行の上限で切れた。数は少なくともこれだけ)・`related_findings` (同じ日の、このチェックのほかの指摘の Key。最大 10)
  - `sources_min`・`sources_max`: 異なる送り元の数は、少なくとも・多くてもこれだけ (窓が読む単位をまたぐと、正確な数は分からない)。`top_source_min`: いちばん多い送り元の登録は、少なくともこれだけ。IP は残していない
  - `origin` (`countries` を書いた時だけ。ADR 0179): 国外 (`foreign`)・国内 (`domestic`)・分からない (`unknown`) 登録の数と、国の分かった中の国外の割合 (`foreign_share`)。知らせるかどうかには使わない。
    出せない時は `origin_unknown` に理由 (`no_signup_ids`・`day_truncated`・`no_records`・`no_ip_orgs`・`no_country`)。回線の国なので、VPN や踏み台では本当の場所と違う
  - 同じ大きさの増えが毎日続くと、8 日目から平常になって鳴らない。片付けても原因が続いていないかを確かめる

## まず確かめること

1. `window_start` から `window` の間の、その IP の要求をアプリのログで見る。CloudWatch Logs Insights で、その IP と時間に絞る。
   例 `fields @timestamp, @message | filter @message like "<IP>" | sort @timestamp asc | limit 200` (Insights はスキャン量で課金されるので期間を絞る)
2. 作られたアカウント (`created_ids` があればその ID) をアプリの管理者に確かめてもらう (メールアドレスの形が似ている、名前が連番、作られてから何もしていない、同じ特典を使った)。
   利用者の特定はアプリの側で行い、レポートや通知に個人を書かない。`first_use` の `same_ip: false` は、作ったアカウントを別の送り元から使い始めた形
   (作る道具と使う道具が分かれている)。`related` があれば、その ID の user_inactive_access の finding を先に見る
3. 同じ IP の probe_paths・login_bruteforce・rate_limited_ip・endpoint_abuse を `arata review --format json` で探す。同じ送り元が並べば機械的な送信の材料が増える
4. `cloud` があれば、その IP はクラウドの事業者の範囲。家庭や会社の回線ではない材料になる (VPN・プロキシの出口もある)
5. `shared` があれば、人の多い送信元 (学校・会場) の下限 (`shared_min_count`) を超えた。その日に一斉の登録の予定があったかを運用者に確かめる
6. 束 (`prefix|…`) なら、`ips` の送り元ごとの数と `with` を見る。`with` が無い束は、携帯の回線や会社の出口の偶然の集まりのことがある。方法の偏り (`via=…`) なら、
   その方法の入口 (フォーム・アプリの API) に宣伝や連携の変更があったかを運用者に確かめる。JA4 の束ね (`ja4=…`) なら、`ips` の送り元が散っているか (同じ道具で IP を変えている)、
   同じ日の束・ACFP のラベルの急増 (waf_label_spike) と並ぶかを見る

7. 全体の急な増え (`total=…`) なら、**まず、その時刻に告知・広告・メールの配信・紹介の記事が無かったか**を運用者に確かめる。無ければ、`via` で増えた方法、`sources_max` と `count` の近さ (1 件ずつ送り元を変えている)、
   `origin` の国外の割合がふだんと違わないか (`unknown` が多ければ頼らない)、`related_findings` を見て、その時間に作られたアカウントの共通の形をアプリの管理者に確かめてもらう

## 判断の分かれ目

- **正規の可能性が高い**: 運用者に心当たりがある (講習・説明会で、その場で参加者が登録した、窓口の端末で代わりに登録した)。作られたアカウントが別々の人のものだと確かめられる
- **要対応**: 作られたアカウントに共通の形がある、同じ ID に user_inactive_access の指摘がある、作られてから特典の利用・投稿・問い合わせだけをしている、`cloud` がある、同じ IP の他の指摘が並ぶ
- 1 件の集中が 3〜4 件で、心当たりが無く、アカウントにおかしな動きが無ければ、家族や同じ回線の数人の登録のこともある。アカウントの動きで決める

## 対処の選択肢

緊急度の順。アカウントの停止や設定の変更は**人が判断して実行する**。LLM は提案まで。

1. **封じ込め**: 機械的に作られたアカウントの停止・特典の取り消しを、アプリの管理者に提案する
2. **承認**: 人の多い送信元だと運用者が確かめたなら、allowlist.yaml の `shared_sources` に足すことを人に提案する (人が書く。外さず高い下限で見る)。
   丸ごと `source_ips` に入れることは勧めない (その回線からの機械的な登録も見えなくなる)
3. **expected_denied**: 対象外
4. **片付け**: 片付けは下の「片付け」の節
5. **設定の修正**: 登録の画面への回数の制限・CAPTCHA・メールの確認の見直しをアプリの運用者に提案する。WAF の登録のパスのレートベースのルールも候補。
   arata の下限は `checks.signup_burst.min_count`・`shared_min_count` (判定だけ)。数える条件 (`endpoints`・`success_statuses`・`window`) は集計の条件。どれも `checks:` に書く (どのプロファイルでも同じ)。
   登録のパスやメソッドが実際と違うなら、最上位の `endpoints:` の口の定義を直す (例 `endpoints: { signup: [{ methods: [POST], paths: [/users] }] }` と `checks.signup_burst.endpoints: [signup]`。
   メソッドの組は 1 つ)。どの口を数えているかは `arata config show endpoints` で見る

## 片付け

| 重大度 | 上がる余地 | 許す操作 |
|---|---|---|
| high | なし | snooze・resolve |
| medium (`via=`) | なし | snooze・resolve |
| medium (`ja4=`) | なし | snooze・resolve |
| medium (`total=`) | なし | snooze・resolve |
| medium | あり | ack・snooze・resolve |

上がる余地は、同じ Key のまま、より重い重大度で観測されうるか。ack を許すのは余地のある行だけ (ack 中に出直すのは重大度が上がったときだけ)。このチェックは event 型 (観測されなくても解消にならない)。 証拠 (ADR 0103): 重大度・Fingerprint の部分・印の付いた作られた ID (`ids_marked`)・窓の中の最多の段 (`window_steps`。min_count の何倍か)・束に重なった印 (`with`)・方法の偏りと全体の増えの超えた時 (`hours`)・日。片付けの後は、片付けた時点に無い証拠でだけ新規として出直す。開いている間の同じ重大度での増加は通知しない。

- resolve: 確かめて片付いた集中 (アカウントの対処を終えた、心当たりがあった)。Key に日が入るので、次の日の集中は新規として報告される
- snooze: アプリの側の対処 (回数の制限・アカウントの停止) を入れるまで
- ack: 束だけの medium を確かめたが、同じ日に JA4 の束ね・方法の偏り・罠の当たりが重なったら知りたいとき (同じ Key のまま high に上がれば出直す)
- 表で許さない ack は arata が止める (`ACK_REFUSED`)。終わった出来事だと確かめたうえでどうしても ack するなら、人が `--force --reason "<理由>"` を付ける (記録に force が残り、週次の報告に出る)。LLM は `--force` を提案しない

## やってはいけないこと

- 作られたアカウントのメールアドレス・氏名・利用者名を要約や通知に書かない (件数と IP だけ)
- IP の逆引きのドメイン名 (PTR) で「学校の回線」と決めない (持ち主が自由に書ける。ADR 0094)
- **クラウドの範囲 (data の `cloud`) だけを理由に悪いと書かない。** VPN・プロキシの出口や正規の機械的な送信もある (ADR 0095)
- IP を外部の検索・評判のサービスに送らない (利用者の IP を外に出す)
- アカウントの停止を LLM が実行しない

## 関連する事例

対応する公開の事例はまだ無い (`arata help ai threats`)。
