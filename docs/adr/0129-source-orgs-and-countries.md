# 0129. `user_multi_source` の high を、送り元の組織 (AS の会社名) と国で絞る。広い送り元が `high_wide` 以上でも、クラウド・Tor の出口が無く、国が `high_countries` 未満、組織が `high_orgs` 未満なら medium にする。組織と国の表は DB-IP Lite から利用者が作って監査のリポジトリに置き、材料が 1 つでも欠けたら今までの判定 (high) に倒す

- 日付: 2026-12-17
- 状態: 採用 (2026-12-17)

判定の条件 (1 節の表) はオーナーが選んだ。DB-IP Lite は開発リードが勧め、OK が出た物。ほかはこの ADR で決め、開発リードが確かめた。

ADR 0099 の 3 節の「国は使わない」、4 節の「medium・low は持たない」、6 節の「クラウドは重大度を変えない」を、この ADR の設定を書いたときだけ置き換える
(0099・0104 は書き換えず、「## 追記」でここを指す)。例の値はすべて架空。

関係する箇所: ADR 0014 (暗黙の既定を持たない)・0022 と 0103 (重大度が上がったときの知らせ方)・0068 (ack の可否)・0082 (hourly は high 以上)・0095 (`ip_ranges`)・0099・0101 (60 分の窓)・0104 (中継)・0107 (Tor)。

## 背景

- `user_multi_source` は、1 時間の広い送り元 (IPv4 の /16・IPv6 の /32。以下 n) が `high_wide` (5) 以上なら high にする。国内の複数の回線を渡り歩くだけの正規の利用者も high になり、毎時の通知に出る
- 使い回しの形は、クラウド・Tor・複数の国・多くの会社の回線が混じることで、渡り歩く正規の利用者と分けられる。それには IP から会社と国を引く表が要る
- 軽くする変更なので、**表が無い・古い・引けないときに、黙って medium になることを一番避ける**

### DB-IP Lite で確かめたこと (2026-12-17。頁とライセンスの本文を読み、11 月版と 12 月版を取って測った)

- <https://db-ip.com/db/lite.php>: 「licensed under a Creative Commons Attribution 4.0 International License」「Lite downloads are updated monthly」「subsets of the commercial databases with reduced coverage and accuracy」。
  表示の条件は「provided you give attribution to DB-IP.com for the data」「In the case of a web application, you must include a link back to DB-IP.com on pages that display or use results from the database」。
  ウェブでないアプリだけの条件と、自動で取ることについての条件は、読んだ頁に書かれていない
- CC BY 4.0 の 3(a): 共有するときは、作者・ライセンスとその URI・元の URI・変えたことを示す。媒体に合った合理的な方法でよい
- CSV (見出しなし): ASN は `<最初の IP>,<最後の IP>,<AS 番号>,"<会社名>"`、国は `<最初の IP>,<最後の IP>,<国>`。国が分からない範囲は `ZZ` (12 月版で 18 行)

| | 11 月版 | 12 月版 |
|---|---|---|
| ASN の行 / 国の行 | 485,292 / 732,796 | 489,858 / 711,243 |
| AS の数 / 異なる会社名 | 83,024 / 74,091 | 83,557 / 74,556 |

- 1 つの AS 番号に 2 つの会社名は無い。会社名は最長 80 文字、ASCII でない名前が約 1,900、制御文字は無い。`"`・`@`・`_`・`#`・`*`・`|`・`` ` ``・見えないハイフン (U+00AD) を含む名前がある
- まだ無い月の URL は 404 を返す (2027 年 1 月版で確かめた)

## 決定

### 1. 判定

新しい設定 (7 節) を書いたときだけ効く。窓 (60 分) ごとに次を数える。

- **n**: 今と同じ広い送り元の数 (`relay_ranges` なら中継をまとめ、allowlist の `source_ips` を除いた後)
- **組織**: 会社名の文字列が同じなら 1 つ (AS 番号が違っても)。大文字・小文字や表記の違いは別の組織と数える (多めに数える向き)。グループ会社の表は作らない
- **国**: 異なる国の数
- **クラウド**: `ip_ranges` の 4 社 (AWS・Google Cloud・Azure・OCI) の範囲の IP があるか。**Tor**: `tor_exit` の IP があるか
- 中継の出口 (`icloud_relay`) は全部で 1 組織とし、国にもクラウドにも数えない (`relay_ranges` の値に依らない)。Tor の一覧にもあれば Tor と数える。
  Cloudflare の出口 (WARP など) はふつうの 1 組織で、クラウドではない

| 条件 (上から) | 重大度 |
|---|---|
| 今の critical の条件 (`critical_wide` と印) | critical (変えない) |
| 組織 ≥ `high_orgs` (8)。n が `high_wide` 未満でも | high |
| n ≥ `high_wide` (5) で、クラウドか Tor が 1 つでもある、または国 ≥ `high_countries` (3) | high |
| n ≥ `high_wide` で、材料が欠けている (2 節) | high (今までの判定) |
| n ≥ `high_wide` で、どれでもない | **medium** |

- medium は daily に残り、毎時の通知には出ない (hourly の `min_severity: high`。0082)。片付けは medium だけ ack できる (同じ Key のまま high に上がりうる。0068)
- 限界: 収集は n が 3 以上の窓がある利用者だけを残す (0099)。n が 1〜2 で組織が 8 以上の窓は見えない

### 2. 材料が欠けたら今の判定に倒す

n ≥ `high_wide` の利用者について、次のどれかなら high にし、理由の符号を data (`origin.fallback`) に、日本語の文を見出しと coverage.notes に出す。

| 符号 | 条件 |
|---|---|
| `orgs_missing` / `orgs_unreadable` | 組織と国の表 (`ip_orgs`) を書いていない / 無い・形が違う・版の月が今月より先 |
| `orgs_stale` | 表の月の 1 日から、評価する窓の終わりまでが `origin_max_age` (62 日) を超える |
| `ip_unresolved` | 組織か国の引けない IP (`ZZ` を含む) が 1 つでもある (中継の出口は除く) |
| `ranges_missing` / `ranges_incomplete` | `ip_ranges` を書いていない / クラウドの 4 社か `tor_exit` のどれかが入っていない |
| `ranges_stale` | `ip_ranges` の `tor_exit` の日が `origin_max_age` を超えて古い |
| `ips_cut` | 窓の IP が全部は残っていない (3 節の上限を超えた) |
| `windows_missing` | 3 節の表にその日の窓が無い (設定を書く前の日・保持を過ぎた日) |
| `rows_truncated` | クエリ A が行の上限に当たった日 (見えていない送り元がありうる) |

- 依頼の一覧に**足したもの**: `ranges_stale`・4 社のうち一部が無いとき・`rows_truncated`・`windows_missing`。どれも、欠けると黙って medium になりうる
- **`ranges_stale` は Tor の日で見る**: クラウドの版の日は、事業者が一覧を変えた日のことがある (OCI は 12 月 17 日に取った一覧の日が 11 月 26 日)。取ってからの長さは、取った日を版にする Tor の行で分かる。1 つのファイルは 1 回の build で作る
- **`origin_max_age` は 62 日** (31〜92 日で変えられる)。12 月版は 2 月 1 日まで使える。翌月の版を取り込むのに 1 か月近くあり、1 回飛ばせば翌々月の頭に high に戻る。
  45 日を過ぎたら coverage.notes と doctor の warn で「あと N 日で今までの判定に戻る」と先に知らせる
- 表が読めないとき、run は止めない (WARN のログと上の倒し方)。`ip_ranges` は今のまま止まる。違えた理由: この表は軽くするためだけに使い、無ければ重いほうに戻るので、監査の全部を止めるより安全

### 3. 隠れた時間: 収集が「ほかの窓に含まれない窓」を全部、短い間だけ残す

今の日の値は、n の最も多い窓だけを残す。国内だけの 7 か所の窓に、海外の混じる 5 か所の窓が隠れる。

- 収集は、利用者・日ごとに n ≥ 3 の窓のうち、**IP の集まりがほかの窓に丸ごと含まれる窓を除いた残り全部**を残す。
  1 節の条件はどれも IP が増えて軽くなることが無いので、含まれる窓を除いても結果は変わらない (ファズで確かめる)
- 置き場所は日の値 (metrics) でなく、**別の表** (schema 15)。利用者と IP の組は要る長さだけ持つ、という決まりのため (0098 の 4 節・0099 の 7 節。日の値には消す処理がまだ無い)
  - `multi_source_windows` (date, source, user, starts, cut): 窓の始点の並び。`cut` は、窓が 48 か IP が 64 を超えて全部は残せなかった印 (`ips_cut` になる)
  - `multi_source_window_ips` (date, source, user, ip, windows): その IP がいた窓の番号のビットの和 (IP ごとに 1 行で済む)
  - 日の値の利用者と同じ人だけ (n ≥ 3。1 日 500 人まで)。raw の JSONL にも書かない。rebuild は `ip_user_days` と同じく今の SQLite から引き継ぐ
- **保持は 3 日** (書く日の 3 日前まで。設定にしない)。hourly が読むのは当日、daily は前の日と当日で、2 日止まった後の流し直しまで足りる。
  それより長く止まった後の古い日は `windows_missing` で high に倒れるので、短くても見落とさない。`max_catchup` (7 日) に合わせて延ばすことはしない
- **`high_countries`・`high_orgs` を書いたときだけ**残す (どれかのプロファイルの overrides だけに書いたときも)。書いた日より前の日は `windows_missing`。どこにも書いていなければ、次の収集で表を空にする
- 日の値の n が `high_wide` 以上なのに、残った窓のどれも届かない (窓が無い・欠けたなど) ときは、日の値の n で判定する (報告を無くさない)
- チェックは残った窓を 1 つずつ 1 節で判定し、最も重い結果を採る。同じ利用者が 2 つのソースに出たら、どちらのソースの窓も見る。窓の属する日は今の規則 (0101 の 5 節) のまま
- 今の日の値 (`multi_source_ips` の 20 など) は変えない。**`ips_cut` は 20 でなく、この表の 64 で見る**。1 日の窓の和は 20 を超えやすく、全部残っていれば倒す理由が無い
- 材料はクエリ A の同じ部品。クエリは増えない

### 4. medium → high は必ず通知に出る

- finding の Key は (利用者, 日) のまま。重大度が上がれば、open・ack・snooze のどれでも `changed` として出し直し、resolve の後は新規で出る (0022・0103 の今の仕組み)。Fingerprint にも重大度が入っている
- hourly が先に high を見たときは新規で出る (hourly は medium を findings に書かない)
- high を決めた窓が見出しの窓と違うことがあるので、決めた窓の始点と広い送り元も証拠 (0103) に入れる
- high の後に daily が medium と見ても、open の finding の重大度は下げない (今の仕組み)

### 5. 表の作り方と形

- `arata iporgs build --asn F --country F --out ip-orgs.tsv` を足す。配布のままの名前の `.csv.gz` を読み、月を名前から取る (2 つの月が違えば止まる)。arata は表を同梱せず、取りにも行かない。IP は外に送らない
- 形 (テキスト、LF。行の順は決まっていて、同じ入力から同じバイト。build の時刻は書かない):

  ```
  # arata ip_orgs 1
  # IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/), modified by arata
  #source<TAB>dbip-asn-lite<TAB>2026-12<TAB><ファイルの名前><TAB><SHA-256>
  #source<TAB>dbip-country-lite<TAB>2026-12<TAB><ファイルの名前><TAB><SHA-256>
  #names
  64500<TAB>Example Telecom
  #ipv4
  192.0.2.0<TAB>64500<TAB>JP
  #ipv6
  2001:db8::<TAB>64500<TAB>JP
  ```

  - 範囲は始点だけを書き、次の行の始点の前までとする。組織と国を 1 本にまとめ、隣り合う同じ値は 1 行にする。分からない範囲は空の欄
  - 範囲の行は会社名でなく AS 番号を指す (名前の並びの番号だと、名前が 1 つ増えるだけで全部の行が変わる)
- 会社名: 文字・数字・結合文字・空白と `. , & ' ( ) / + -` だけを残し、ほかは空白にして詰める。100 文字まで。直した結果、違う名前が同じになったら ` (AS<番号>)` を付けて分ける (組織を少なく数えない)。
  読む側も同じ規則で検査し、外れた表は読まない。見出しには会社名を出さず数だけを出す。名前は data にだけ出す
- 上限: 入力は圧縮 32MB・展開 128MB・300 万行、`ip-orgs.tsv` は 64MB・300 万行。始点が昇順でない、AS に名前が無いなどは読まない
- **build の機械の確かめ**。どれかに外れたら、何も書かずに止まる (前の `--out` はそのまま)。結果は標準出力に出し、ワークフローが Issue の本文に写す:
  1. 形: 範囲の重なり・順番・始点と終点の逆転、AS 番号、国の符号 (英大文字 2 字。`ZZ` は「分からない」)、1 つの AS に 2 つの会社名
  2. 答えの分かっている IP の引き当て (持ち主ごとに IPv4 と IPv6 を 1 つずつ。値は `internal/iporgs/verify.go`。検査の例外にした値はコードとテストにだけ書く。`docs/sensitive-scan.md`)。IP は持ち主の公式の頁で確かめ、会社名でなく AS 番号で比べる (表記は変わる)。11 月版・12 月版の両方で通る

     | 持ち主 (公式の頁) | IP | 比べる物 |
     |---|---|---|
     | [Google Public DNS](https://developers.google.com/speed/public-dns/docs/using) | 公開の IPv4 / 2001:4860:4860::8888 | AS15169 |
     | [Cloudflare 1.1.1.1](https://developers.cloudflare.com/1.1.1.1/ip-addresses/) | 1.1.1.1 / 2606:4700:4700::1111 | AS13335 |
     | [Quad9](https://quad9.net/service/service-addresses-and-features/) | 公開の IPv4 / 2620:fe::fe | AS19281 |
     | [NIST の時刻サーバー](https://tf.nist.gov/tf-cgi/servers.cgi) (Gaithersburg) | 公開の IPv4 / 2610:20:6f15:15::27 | AS49 と国 US |

     公開の DNS は anycast で国が揺れる (1.1.1.1 の IPv6 は 11 月版で US、12 月版で CA) ので、国は 1 つの場所にある NIST の時刻サーバーだけで見る
  3. 前の `--out` からの変わり方: AS・会社名・国・IPv4 の範囲・IPv6 の範囲の数のどれかが 20% を超えて変わった。壊れた版で組織が少なく数えられるのを防ぐ
- **`--force` は 2 と 3 だけを通す** (形の誤りは通さない)。使うのは人だけで、ワークフローは使わない。持ち主の AS が変わって正しく外れたら、公式の頁とほかの公開の情報で確かめてから `--force` で作り、
  arata の一覧 (`internal/iporgs/verify.go`) を直した版が出たら外す。複数の IP が一度に外れたら、表が壊れているとみなして使わない

### 6. 置き場所: 監査のリポジトリに、テキストのまま置く

12 月版の実測。「月の増え方」は 11 月版と 12 月版を順にコミットし、`git gc` の後の `.git/objects` の差。「年」はその 12 倍 (1 組の月だけからの見込み)。

| 形 | 大きさ | gzip | 最初のコミット | 月の増え方 | 年 |
|---|---|---|---|---|---|
| 単純な TSV (会社名を各行に) | 62.4MB | 11.7MB | 12.0MB | 0.94MB | 約 11MB |
| **5 節の形 (始点をそのまま)** | 25.1MB | 5.7MB | 5.8MB | 0.56MB | 約 7MB |
| 始点を前の行との差で書く | 20.3MB | 4.1MB | 4.2MB | 0.58MB | 約 7MB |
| 5 節の形を gzip した 1 ファイル | 5.7MB | — | 5.6MB | 5.6MB | 約 67MB |

- **テキストが gzip の約 10 分の 1 で済む** (git が月の差だけを持つ)。gc の前は 1 か月 7MB ほど積もる。GitHub の側でいつ詰め直されるかは確かめていない
- 差で書く形は採らない: 増え方は変わらず、1 行壊れると後ろの全部がずれ、人が IP を探せない
- 読む時間 0.3〜0.4 秒、残るメモリ 27MB (最大 64MB)、1 回引くのに 0.1 マイクロ秒未満。浅い clone は手元で 1.2 秒。表を読むのは、このチェックが動き、新しい設定を書いた run だけ

| | (a) リポジトリ (採用) | (b) Release | (c) S3 のストア |
|---|---|---|---|
| 履歴 | 年に約 7MB | 増えない | 増えない |
| 毎時の run | checkout に約 6MB | 毎回約 6MB を取る。取れない失敗が増える | 毎回約 6MB を取る |
| 権限 | 今の arata-ipranges と同じ (AWS も秘密も無し) | 同じ | ワークフローに S3 へ書く AWS のロールが要る |
| 人の取り込み | PR でマージするまで効かない | 人の確認を通らない | 人の確認を通らない |
| 戻し方 | revert | 前の版を指し直す | 前の版を戻す (バージョニングが要る) |

- (a) の弱み: 1 か月の差分は約 18 万行で、人は中身を読めない。Issue に build の確かめの結果・増減・版・SHA-256 を書き、人はそれを見る
- 差分は GitHub の画面で畳む (`.gitattributes` の `ip-orgs.tsv linguist-generated`)。`arata repo init` は、`.gitattributes` が**無いときだけ**作る。利用者が自分の行を足すことのあるファイルなので、`--force` でも書き直さず、
  既にあるリポジトリには足す 1 行を README で示す
- checkout: 一式のワークフローはどれも浅い checkout (`fetch-depth` を書いていない) で、履歴は取らない。表の履歴が積もっても、毎回増えるのは今の 1 版 (約 6MB) だけ。これが変わらないことをテストで固定する

### 7. 取り直しと、気づける形

- 新しいワークフロー `arata-iporgs.yml` にする (**arata-ipranges とは分ける**)。今の arata-ipranges は 1 つでも取れないと全部を止めるので、足すと DB-IP の失敗でクラウドと Tor の更新まで止まる。分ければ枝・Issue・PR も別になる
- 毎月 3 日と 10 日の 04:17 UTC と手動。権限・curl の条件・枝と Issue の形は arata-ipranges と同じ。10 日は、3 日に取れていれば差分が無く、何もしない
- **前の月に戻す形**: 今月版の ASN か国のどちらかが 404 なら、両方とも前の月を取り、`::warning::` を出す。404 でない失敗は止める。**10 日以降は前の月に戻さず失敗にする** (新しい版が出ていないことに気づくため)

| 起きたこと | 気づく所 (今の `ip_ranges` とそろえた所) |
|---|---|
| 取得の失敗 | Actions が赤。何も push しない (同じ) |
| PR の置き忘れ | 開いたままの Issue (同じ)。45 日から coverage.notes と doctor の warn (`ip_ranges` は doctor だけで 90 日) |
| 表が壊れた | PR の `config check` が ng (同じ)。run は止めず WARN と high |
| 期限切れ | high に戻り、見出しと coverage.notes に「組織と国の表 (ip_orgs) が古い」(report.json と report.md。通しのテストで確かめる)。doctor は warn |
| どの表で判定したか | report.json の `coverage.ip_orgs` (月・名前・SHA-256。`coverage.ip_ranges` と同じ形) |

設定:

```yaml
ip_orgs: ../../ip-orgs.tsv      # 雛形ではコメント (ip_ranges と同じ。最初の PR をマージしてから外す)
checks:
  user_multi_source:
    high_countries: 3           # 2〜64
    high_orgs: 8                # 3〜64
    origin_max_age: 62d         # 31d〜92d
```

- `high_countries` と `high_orgs` を**両方書いたときだけ**効く。片方だけは `config check` の誤り。どちらも書かなければ、判定も data も今と同じ
- 判定だけの設定で、overrides で変えられる。雛形は 3 つとも書き、`config init --diff` に出る。雛形のまま表を置いていなければ `orgs_missing` で、重大度は今と同じ high

### 8. 出どころの表示

- 表のファイルの頭 (5 節)、監査のリポジトリの README の雛形、`arata help ai` の頁に、DB-IP へのリンク・CC BY 4.0・変えたことを書く
- finding: 読んだ頁の条件は「結果を表示・利用する頁」へのリンクで、ウェブアプリについて書かれている。通知や report.md がそれに当たるかは書かれていない。
  **当たる側に倒し**、組織か国の数を見出しに出したときだけ「(DB-IP.com)」を付ける (通知を短く保つ)。リンク・ライセンス・変えたことは data の `origin.attribution`・README・help に書く
- これは頁とライセンスを読んだうえの運用の決めで、法的な判断ではない

### 9. data

設定を書いたときだけ `origin` を足す (互換の追加)。今の項目 (`wide_sources`・`hour`・`sources` など) は n の最も多い窓のまま。

```json
"origin": {
  "source": "app", "hour": "2026-12-01T03:15:00Z", "wide_sources": 5, "sources": ["10.1.0.0/16"],
  "orgs": 4, "countries": 1, "cloud": false, "tor": false,
  "org_names": ["Example Telecom"], "country_codes": ["JP"], "decided_by": [], "fallback": [], "windows": 3,
  "attribution": "IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/), modified by arata"
}
```

- `source` から `country_codes` は重大度を決めた窓の値 (同じ重さなら n の多い窓、次に早い窓)。`windows` は見た窓の数
- `decided_by` は high を決めたもの (`cloud`・`tor`・`countries`・`orgs`)。`fallback` だけなら、材料が欠けたので今までの判定のまま。medium なら空
- 引けなかった値 (表が使えないときの `orgs` など) は項目ごと出さない (0 や false と読み違えさせない)
- 利用者の通信の国と会社が report.json に入る。個人の名前やメールではないが、レポートの置き場所の扱いは IP と同じにする

## 検討した選択肢

- **数だけで medium にする (n が 5〜7 なら medium など)**: 却下 (オーナー)。クラウドや複数の国からの使い回しも n は 5〜6 で、分けられない
- **組織 5 以上だけで high にする**: 却下 (オーナー)。ふつうの利用の誤検知があまり減らないため
- **ほかの表を使う**: 却下。2026-12-17 に開発リードが確かめた範囲:
  - iptoasn: パブリックドメイン (PDDL 1.0)。頁は「Updated hourly」と書くが、取った実物の Last-Modified は 2026-11-01 で、1 か月半更新が無かった
  - RIPE RIS の経路の一覧: 派生物を第三者に出すときの追加の条件があり、既定の許可はいつでも取り消せると書かれている。経路だけなので、会社名と国は別の一覧が要る
  - GeoLite: 製品に入れて配るには別の契約が要ると MaxMind のサポートの頁にある (検索の結果で見ただけ)。利用の契約は、新しい版が出てから 30 日の期限に触れている (前後の条文は読んでいない)
  - IPinfo Lite: CC BY-SA 4.0 で、取得にトークンが要る (検索の結果で見ただけ)。監査のワークフローに秘密を足すことになる
- **隠れた時間を、1 日の全部の窓の IP の和で判定する**: 却下。隠れはしないが、1 日に渡った会社と国の合計で数えるので、通勤や出張で high になる
- **隠れた時間を、収集の側で組織と国を引いて選ぶ**: 却下。表を入れ替えるたびに日の値の意味が変わる (0104 と同じ理由)
- **n の多い窓を上から数個だけ残す**: 却下。その外の窓がまた隠れる
- **窓を日の値 (metrics) に足す**: 却下。日の値は raw にも書かれ、消す処理も無いので、利用者と IP の組がずっと残る
- **表が古くても使い、警告だけ出す**: 却下。黙って軽くなる
- **`ip-ranges.tsv` に足す**: 却下。600KB の表を読む全部の run が 25MB を読み、片方の取得の失敗がもう片方を止める

## 結果 (良い点・引き受けるコスト)

- 国内の数社を渡り歩く利用者は、毎時の通知に出ず daily の medium になる。クラウド・Tor・3 か国・8 組織と critical は今のまま届く
- n が `high_wide` 未満でも組織が 8 以上なら high になる (今は出ない形が増える)
- 引き受けるコスト:
  - 国内の会社だけを 7 つまで使う使い回しは medium になり、知らせが daily まで遅れる
  - 毎月 PR が 1 つ増え、リポジトリが年に約 7MB 増える。PR を 1 か月ほど放置すると high に戻る
  - 表の精度は商用版より低い。国や会社の誤りで、重いほうにも軽いほうにもずれうる
  - 月 1 度の Tor の一覧は、新しい出口が抜ける。抜けた出口は組織と国だけで見る

## テスト

- high のまま: クラウド 1 つ・Tor 1 つ・3 か国・8 組織 (n が 4 でも)・2 節の符号のそれぞれ。critical は設定の有無で変わらない
- medium: n ≥ 5 で組織 4・7、国 1・2。境界 (国 2 と 3、組織 7 と 8)。中継だけ、WARP の会社だけ
- 設定なしで今のゴールデンと同じ。隠れた窓。medium → high が open・ack・snooze・resolve の後のそれぞれで出る
- ファズ: 表の読み取り (読めた表は書き直すと同じバイト)、会社名の直し、判定 (材料を 1 つ欠いても軽くならない、IP を足しても high・medium が軽くならない、critical は変わらない、含まれる窓を除いても同じ)
- 表はすべて架空。外のサイトに繋がない

## 追記

- 2026-12-17 (ADR 0130): `high_hosting` も書いた設定では、1 節の表に「n ≥ `high_wide` で、ホスティングの事業者の AS 番号の IP が 1 つでもある → high」を足す。国内の VPS だけを渡り歩く使い回しが medium に下がるのを塞ぐ。
  一覧が読めないときの符号 `hosting_unreadable` を 2 節の表に、`hosting`・`hosting_asns` を 9 節の data に足す。書かなければ、この ADR のまま
