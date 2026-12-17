# 溜まった「利用者の ID と IP の組」を消す手順

前の版の arata は、「どの利用者が、どの IP から使ったか」の組を、ストアの `metrics` と原本 (raw) に、期限なしで溜めていた。今の版は専用の表に置いて `retention.user_ip_days` (既定 15 日) で消すが、
**溜まった分は自動では消えない**。この手順で、版を上げた後に 1 回だけ消す (`arata purge-user-ip`。ADR 0131)。

**消すのは戻せない操作なので、ストアの持ち主が OK を出した後に、人が流す。** 数えるだけ (既定) なら、ストアに何も書かないので、いつ流してもよい。

## 1. 消す前に確かめる

1. 版を上げた後に、run が 1 回は成功していること
2. 数える。持ち主が判断する材料になる

   ```sh
   arata purge-user-ip -c arata.yaml
   arata purge-user-ip -c arata.yaml --format json   # 機械で読むとき (スキーマは arata schema purge-user-ip)
   ```

   - 値の名前ごとの件数と最も古い日が、`metrics`・raw・`audit.sqlite.bak` に分かれて出る。利用者の ID と IP は出ない
   - ストアの複製の上で実際に消し、全部のプロファイルを評価して、消す前と後の指摘を比べる。**「判定は変わらない」と出ること**
   - 複製は一時ディレクトリ (`TMPDIR`) に作り、終わったら消す。SQLite の 4〜5 倍の空きが要る。S3 のストアでは、原本も全部取得する
3. 「判定が変わる」と出たら、消さずに arata の開発者に知らせる (`--apply` を付けても、何も消さずに止まる)

比べるのは、今の時刻から max(`window`, `max_catchup`) までの、チェックの観測 (重大度・見出し・data)。指摘の表の中身は比べない: 既にある指摘が「継続中」になると、arata は前回の重大度と data をそのまま出すので、
`arata evaluate` の出力どうしを比べても、軽くなった違いが見えない。

## 2. 消す

1. ほかの実行 (定時の run、人の片付け) を止める。`dir://` のストアでは、動いていれば `STORE_LOCKED` で止まる。`s3://` では、重なると後から書く側が `STORE_CONFLICT` で止まる
2. `s3://` のストアでは、バケットのバージョニングが有効で、上書きの前の版に期限 (noncurrent の期限) が付いていることを、持ち主が確かめる。バージョニングが無効か、確かめる権限 (`s3:GetBucketVersioning`) が無ければ、arata は消さない
3. 消す

   ```sh
   arata purge-user-ip -c arata.yaml --apply
   ```

4. もう一度数えて、「消すものは無い」と出ること
5. 定時の実行を再開し、最初の run に `USER_IP_UNAVAILABLE` が出ないこと

途中で止まっても、どのファイルも元のままか、消し終えたもの。もう一度流せば続きになる。

## 3. 控え

控えにも組が残る。**消す日を決めて、消えたことまで確かめる。**

| ストア | 控え | いつ消えるか |
|---|---|---|
| `dir://` | ストアの下の `user-ip-backup/<時刻>/` (消す前の SQLite と、書き換えた原本。持ち主だけが読める) | **人が消す**。出力の日 (作った日 + `user_ip_days`) を過ぎても残っていれば、run と `arata doctor` が `USER_IP_BACKUP_OVERDUE` を警告する |
| `s3://` | バケットに残る、上書きの前の版。版の ID は、消したときの出力にある (保存しておく) | noncurrent の期限。早く消すなら、持ち主がその版を消す。**S3 の古い版は、それより前の run の分も組を持つ** |

`dir://` の控えは、戻す必要が無いと分かったら、出力に出たディレクトリを消す。その後 `arata doctor` に `user_ip_backup` の行が出なければ、残っていない。
ファイルシステムのスナップショットやバックアップを別に取っていれば、そこにも組が残る (arata からは見えない)。

rebuild の残す `audit.sqlite.bak` は別のもので、直前の rebuild を戻すためにある。`--apply` は、組を含む (または開けない) `audit.sqlite.bak` を消す。控えには入れない。

## 4. 戻す

`dir://` のストア:

```sh
arata purge-user-ip -c arata.yaml --restore <控えのディレクトリ>            # 戻せるかを確かめるだけ
arata purge-user-ip -c arata.yaml --restore <控えのディレクトリ> --apply
```

- SQLite は控えのものに置き換わる。**消した後の run・片付け (ack など)・承認による解消の記録は失われる** (次の run が、控えの時点から追いつく。追いつけるのは `max_catchup` まで)。戻す直前の SQLite は `audit.sqlite.bak` に残る
- 原本は「控えの中身 + 消した後に追記された行」になる。追記された分は失わない
- 組も戻る。もう一度消すまで残る。控えは消えない

`s3://` のストアは、arata の権限では古い版を読めないので、バケットの持ち主が、出力にある版の ID でオブジェクトを戻す。戻す前に定時の実行を止め、原本 → SQLite (`audit.sqlite.gz`) の順に戻す。

```sh
aws s3api copy-object --bucket example-arata-store --key my-service/audit.sqlite.gz \
  --copy-source 'example-arata-store/my-service/audit.sqlite.gz?versionId=<版の ID>'
```

消した後の run が追記した原本をそのまま戻すと、追記された行を失う。消した後に run していれば、SQLite だけを戻す (判定に使うのは SQLite で、原本の組は rebuild でも読まない)。
