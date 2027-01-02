# page_harvest: 公開の画面の大量の読み取り

## この指摘の意味

1 つの送り元が、ログインの要らない画面 (`checks.page_harvest.endpoints` に書いた口) を、`window` の中に線以上の回数読んだ (hourly、medium まで)。道具で画面を集める動きで、応答は 200 なので `probe_paths` や 429 の指摘には出ない。
線は、`min_count` と、その送り元自身の過去 `baseline_days` の日の最大 × `factor` の大きい方。平常を読めた日が `baseline_days` の半分に満たない間は low で出る。

- 数えるのは、WAF が通した (ALLOW) GET だけ。同じ画面を何度読んでも 1 回ずつ数える
- 毎時のクエリは足さない。今ある材料で「線に届きうる」と分かった時間だけ、WAF のログを 1 時間分引き直す (1 日に `max_lookups` 回まで)
- Key は `<ソース>|<送り元>|<日 (UTC)>`。日をまたぐ動きは始まった日の 1 件
- 試しの検査 (`trial`。ADR 0168) の行の `values` には、`count`・`line`・`usual_max`・`baseline_days_read` が付く。同じ Key は回ごとに出るので、最後の行だけを数える。無い項目は「分からない」(0 ではない)
- data: `ip`、`count` (窓の中の数。**少なくとも**)、`line` (線)、`window_from`・`window_to` (いちばん多い窓)、`usual_max` (過去の日の最大。0 は、線に関わる多さの記録が無い)、`baseline_days_read` (平常を読めた日数)、
  `last_ja4`・`ja4_kinds` (最後の端末の形と、その時間の種類の数)、`excluded_requests_in_source` (その日に `exclude_waf_labels` で外した要求の数)、`shared` (`shared_sources` の送り元だけ)
- **1 つずつは少ない送り元の群れは見えない。** 多くの送り元に分けた集め方は、この指摘に出ない (ADR 0183)

## まず確かめること

1. **`coverage.notes` を見る。** 上限を超えて見ていない時間、材料の無い時間、線に届いたか言い切れない送り元の数が出る。指摘が無いことを「集められていない」と読まない
2. 何を読んだかを、CloudWatch Logs Insights でその送り元と窓に絞って見る (読む量で課金されるので、範囲を窓だけにする)。
   `fields httpRequest.uri as path | filter httpRequest.clientIp = "<ip>" | stats count(*) as n by path | sort n desc | limit 50`
   番号の並んだ詳細の画面を順に読んでいれば集める動き、一覧と検索だけなら監視や連携かもしれない
3. 端末の名乗り (User-Agent) を同じ問い合わせで見る。名乗りは自由に書けるので、検索エンジンだと名乗るだけでは決めない
4. 同じ送り元の指摘 (`rate_limited_ip`・`probe_paths`・`waf_block_trend`) を `arata review --format json` で探す
5. `ja4_kinds` が多ければ、会社・学校のように多くの人が 1 つの送り元を使っている見込みがある。1 なら 1 つの道具の見込みが増える (どちらも決め手ではない)

## 判断の分かれ目

- **正規の可能性が高い**: 自社の監視・契約した連携・確かめ済みの検索エンジン。運用者に心当たりを聞く
- **多くの人の回線**: `ja4_kinds` が多く、読んだ画面もばらばら。`shared_sources` の候補
- **要対応**: 心当たりが無く、詳細の画面を番号の順に読んでいる、何日も続く、負荷が上がっている
- `usual_max` が 0 の初めての送り元は、`min_count` だけで出ている。線が低すぎないかも見る

## 対処の選択肢

緊急度の順。設定の変更は**人が判断して実行する**。LLM は提案まで。

1. **封じ込め**: 負荷が問題なら、WAF のレートベースのルールか、画面の側の回数の制限を勧める。1 つの IP の遮断は、送り元を変えれば続くので、急ぐ時だけ
2. **承認**: 自社・連携先の固定の送り元なら allowlist の `source_ips`、多くの人の回線なら `shared_sources` に足すことを人に提案する (`arata help ai approve`)
3. **expected_denied**: 対象外
4. **片付け**: 下の「片付け」の節
5. **設定の修正**: 確かめ済みのボットのラベルを `exclude_waf_labels` に書く (WAF の Bot Control を使っている時)。よく上限を超えるなら `min_count` か `max_lookups` を見直す

### 設定の書き方
```yaml
endpoints:                           # 口の定義。設定の最上位に、名前を付けて書く (例は架空)
  public_pages: [{ methods: [GET], paths: [/items, "/items/:id"] }]
checks:
  page_harvest:                      # 既定は無い。shared_min_count と exclude_waf_labels のほかは全部書く
    sources: [waf]                   # collect: hourly の wafv2 のソースだけ
    endpoints: [public_pages]
    window: 60m                      # 15m〜60m (5 分の倍数)
    min_count: 2000                  # 線。小さくすると引き直す時間が増える
    factor: 5
    baseline_days: 14
    max_lookups: 6                   # 1 日に引き直す時間の上限 (1 回に WAF のログ 1 時間分)
    exclude_waf_labels: ["awswaf:managed:aws:bot-control:bot:verified"]
```

- 読む量は、静かな日は増えない。増えても 1 日に `max_lookups` 時間分まで (`arata doctor` の `cost` に出る)
- 口・窓・外すラベル・`waf_review.trusted_cidrs` を変えると、平常を貯め直す (その間は low)

## 片付け

| 重大度 | 上がる余地 | 許す操作 |
|---|---|---|
| medium・low | なし | snooze・resolve |

上がる余地は、同じ Key のまま、より重い重大度で観測されうるか。ack を許すのは余地のある行だけ。このチェックは event 型 (観測されなくても解消にならない)。 証拠 (ADR 0103): 重大度・日。同じ日の数の増加では知らせ直さない。片付けの後は、片付けた時点に無い証拠でだけ (次の日にまた線に届いた時) 新規として出直す。

- resolve: 何を読んだかを確かめて片付いた。snooze: 運用者の返事や、WAF の対処を待つ間
- 表で許さない ack は arata が止める (`ACK_REFUSED`)。終わった出来事だと確かめたうえでどうしても ack するなら、人が `--force --reason "<理由>"` を付ける (記録に force が残り、週次の報告に出る)。LLM は `--force` を提案しない

## やってはいけないこと

- 数だけで攻撃と決めない。検索エンジン・監視・会社の回線でも届く
- User-Agent や逆引きのドメイン名だけで、検索エンジンだと決めない
- IP を外部の検索・評判のサービスに送らない
- 鳴るのを止めるために、確かめずに線を上げない・allowlist に足さない

## 関連する事例

対応する公開の事例はまだ無い (`arata help ai threats`)。
