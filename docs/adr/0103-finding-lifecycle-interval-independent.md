# 0103. finding の一生を実行の間隔に依らせない (同じ Key の「証拠」を覚え、証拠が覆われている観測では新規にも再通知にもしない。resolve と snooze は「この証拠までは片付け済み」を覚える)

- 日付: 2026-12-07
- 状態: 採用 (2026-12-07、オーナーの了承・開発リードのレビュー。実装はまだ)
- 関係する判断: ADR 0005 (event 型と state 型)、0013 (記録の遅延と再走査)、0016 (状態遷移の履歴)、0022 (ack / snooze 中の重大度の上昇)、
  0038 (報告済みの印)、0054 (機械が読む出力)、0064・0065 (続きだけ集め、日の値をストアから組み立てる)、0068 (片付けの守り)、0080 (複数の ID)、
  0082 (hourly の重大度の下限)、0087 (利用者のチェックは日の単位)、0096 (日ごとの解釈率)、0098・0099・0100 (日の鍵の event の finding)、
  0101 (15 分の実行)、0102 (AWS のスケジューラ)、0104 (中継の出口)

## 背景

### 求める性質

**同じログを daily・hourly・15 分・5 分のどの間隔で流しても、finding と通知の数が同じになる (または、この ADR で決めた差に収まる)。**
0101 で実行を 15 分 (さらに 5 分) に細かくする前に、間隔が細かいほど同じ出来事の通知が増える経路を塞ぐ。

### 今の事実 (2026-12-07 の main)

- 差分判定 (`internal/checks/diff.go`) は (チェック, Key) ごとに 1 行の finding を持ち、観測と突き合わせて class を決める:
  - finding が無い・`resolved`・期日を過ぎた `snoozed` → **new** (ID は引き継ぐ)
  - `acked` / 期日前の `snoozed` → suppressed。ただし重大度が ack / snooze したときより重ければ changed (ADR 0022)
  - `open` で重大度か Fingerprint (空なら Data) が変わった → **changed**。同じ → still_open
  - event 型で、last_seen が今回の窓より前 → recurred
- 日の値から判定するチェック (`windowDates(w)` で窓が触れる日を丸ごと評価する。`user_multi_source`・`user_inactive_access`・`signup_burst`・
  `client_mismatch`・`signin_session`・`oidc_assume_role` の平常帯超え・`principal_new_source`・`rate_limited_ip`・`probe_paths`・`user_*` の総当たり など) は、
  hourly の各回が**その日の全体の値**で評価し直す。Key に日が入るもの (`<利用者>|<日>` など) と、入らないもの (IP、利用者) がある
- `arata resolve` は status を `resolved` にするだけで、何を見て片付けたかを覚えない。だから日の途中で resolve すると、
  同じ日の次の回が**同じ証拠のまま**同じ Key を観測し、new として再び通知する
- `ack` / `snooze` / `resolve` は `resolved` の finding を `finding … is already resolved` で拒む。ログは `configErr` を通るので msg が `invalid configuration`、
  code が `CONFIG_INVALID` になり、設定の誤りと見分けがつかない
- 報告の側 (`internal/report/report.go`) は、still_open のうち窓の中で初出かつ報告済みのものを `already_reported` (本日報告済み) に回す。
  aratam (`internal/notify/blocks.go`、`docs/aratam.md`) は new / changed / recurred を通知の対象にする

### 起きたこと (値は書かない)

1. **`user_multi_source` (Key `<利用者>|<日>`)**: hourly の回で high を通知 → 担当が確かめて日中に resolve → 同じ日の次の回が、同じ時・同じ送り元の集まりのまま
   同じ Key を観測し、new として再び通知した (証拠は 1 つも増えていない)
2. **0098 の再設定の後の利用・怪しい送り元 (`user_inactive_access` の印の組、Key `<利用者>|<日>`)**: 同じ形。resolve の後の回で、同じ再設定・同じ送り元の組のまま new に戻った。
   続けて担当が「次の回で黙らせる」つもりで snooze を打つと、その時点では resolved なので `CONFIG_INVALID` で拒まれ、ログからは理由が読めなかった

どちらも「間隔が daily なら起きない (1 日 1 回の評価で、resolve の後にその日を評価し直さない)」。間隔を細かくするほど起きる回数が増える。

### 間隔で数が変わる経路 (全部)

| # | 経路 | daily | hourly 以下 |
|---|---|---|---|
| a | 日の途中の resolve の後に、同じ証拠のまま同じ日を評価し直す | 起きない | new で再通知 |
| b | open のまま、同じ重大度で証拠が増える (送り元が 1 つ増えた、理由が 1 つ増えた) | 1 回の new に畳まれる | Fingerprint が変わるたびに changed で再通知 |
| c | 重大度が日の途中で上がる | 最後の重大度で 1 回の new | new (低い) + changed (高い) |
| d | 日をまたぐ出来事 / 滑る窓 (0101) | 日の値で 1 回 | 窓の切り方で 2 回に割れる・境目で欠ける |
| e | 重大度の下限 (0082) の下の観測 | daily が new | 記録しない → daily が new (今も同じ数) |

## 決定

### 1. 同じ物の見分け: (チェック, Key) と「証拠」

- finding の同一性は今のまま (チェック, Key)。そのうえで、観測ごとに**証拠** (evidence) を作り、finding に**これまで観測した証拠の和**を持つ
- 証拠は、チェックごとに決めた次の 3 つの部分からなる小さな値 (正規の JSON。並びは固定):
  - `sev`: 重大度
  - `sets`: 名前付きの文字列の集合 (送り元の /16・/32、時、理由、日 など)
  - `levels`: 名前付きの整数の段 (閾値の何段目を超えたか。量そのものではなく、決めた段の番号)
- **覆われている** (covered): 新しい証拠 E が、比べる証拠 P に対して `E.sev ≤ P.sev`、どの集合も `E.sets[n] ⊆ P.sets[n]`、どの段も `E.levels[n] ≤ P.levels[n]`
- 覆われている観測は、何度評価し直しても**同じ finding の同じ証拠**で、新規にも再通知にもしない。間隔を細かくして同じ日を何度評価しても、証拠が同じなら数は増えない
- 量そのもの (件数・IP の数) は `levels` に入れず、data にだけ置く。量は回ごとに単調に増えるので、入れると「増えた」が毎回起きる (経路 b)
- 証拠は観測の `Data` と重大度から作る関数 (`Evidence(sev, data)`) で決める。Fingerprint は表示と従来の比較のために残すが、通知の判定には使わない
- 日の値を作り直して (ADR 0013 の再走査、0096 の前の日の値での評価、rebuild) 証拠が減っても、和は減らさない (減ったことで戻す・知らせることはしない)

#### チェックごとの証拠の表 (案。実装の段で playbook と `internal/checks` の表にし、テストで突き合わせる)

| チェック | Key に日 | sets | levels |
|---|---|---|---|
| `user_multi_source` | あり | `hours` (閾値を超えた時)、`sources` (超えた時の広い送り元)、`reasons` (critical の印) | — |
| `user_inactive_access` | あり | `states`、`signals` (R・N・D・X の印)、`sources` | `outcome` (すべて拒まれた 0 / 通った 1) |
| `signup_burst` | あり | `ids_marked` (印の付いた作られた ID) | `window_max` の段 |
| `client_mismatch` | あり | `reasons` (A の理由)、`alpn` | — |
| `ecs_exec` | あり | `sessions` (セッション ID の要約) | `denied` (すべて失敗 0 / 成功あり 1) |
| `signin_session` | あり | `prefixes` (新しい /24) | — |
| `oidc_assume_role` (平常帯超え) | あり | `dates` | `count` の段 |
| `principal_new_source` | なし | `prefixes`、`regions`、`dates` | — |
| `rate_limited_ip`・`login_bruteforce`・`probe_paths` | なし | `reasons`、`dates` | — |
| `user_denied`・`user_id_enumeration`・`user_path_breadth` | なし | `reasons`、`dates` | — |
| 窓の中の記録だけを見る event 型 (`root_usage`・`unknown_assume_role`・`iam_changes`・`defense_evasion` など) | — | `records` (記録の識別子の要約。CloudTrail の eventID のハッシュの集合を一定の数で畳んだもの) | — |
| state 型 (`posture`・`credential_hygiene` など) | — | 今の Fingerprint の部分 (状態そのもの) | — |

- Key に日の入らない日の値のチェックは `dates` を集合に入れる。別の日に同じ形が起きれば新しい証拠になり、今の「また来れば新規として報告される」を保つ
- 窓の中の記録だけを見る event 型は、観測があればそれは新しい記録 (ADR 0013 の再走査の重なりは今回初めて届いた記録だけ) なので、`records` で十分に区別できる。
  集合が大きくなりすぎないよう、要約は決まった数 (例: 64) を超えたら「超えた」印だけにする (そのときは覆われていないとみなす。見落とさない向き)
- state 型は間隔に依らない (状態のスナップショット) ので、今の振る舞いを変えない。表は形をそろえるためだけに置く

### 2. resolve の意味: 「この証拠までは片付け済み」

- `arata resolve` は、その時点の証拠の和を **片付け済みの証拠** (`settled_evidence`) として覚え、status を `resolved` にする
- resolved の finding に同じ Key の観測が来たら:
  - 片付け済みの証拠に**覆われている** → resolved のまま。通知しない。レポートには出さず、件数だけ `summary.settled_seen` に数える (黙っていることが見えるように)
  - **覆われていない** (新しい送り元・時・日・理由・記録、閾値の新しい段、重い重大度) → 今までどおり **new** として開き直す (ID は引き継ぐ)。
    data に `reopened: true` と `new_evidence` (片付け済みの証拠に無かった部分だけ) を足す
- 決定: 開き直しの class は new のまま (changed・recurred にしない)。playbook の「また起きれば新規として報告される」と、期間レポートの new の数の意味を変えないため
- 人の resolve 以外の解消 (state 型の未観測、allowlist の編集による解消 `resolved_reason`) も、その時点の証拠を片付け済みの証拠として覚える

### 3. snooze と ack

- `snooze --until` は、その時点の証拠の和を片付け済みの証拠として覚える (resolve と同じ)。期日の前は、今の規則のまま重大度が上がったときだけ戻す (ADR 0022)。
  **期日の後は resolve と同じ**: 覆われていない証拠が来たときだけ new として戻す。今の「期日の後に同じ Key が観測されたら new」は、日の値を評価し直すチェックで経路 a と同じ再通知を生むので置き換える
- `ack` は今のまま (重大度が上がったときだけ戻す。ADR 0022・0068)。ack は「この Key は重さが変わらない限り黙る」で、証拠の増加では戻さない
- **resolved の finding への操作**:
  - `resolve` は何もせずに通す (冪等。片付け済みの証拠も書き換えない)。ADR 0080 の複数の ID の中に resolved が混ざっていても、残りを止めない。出力の項目ごとに `unchanged: already_resolved` と出す
  - `ack` と `snooze` は今までどおり拒む。理由: resolved は、この ADR の後は同じ証拠では戻らない。黙らせる目的の snooze は要らなくなり、
    「期日で見直す」を resolved に付けると、見直しの意味 (期日の後に何が戻るか) が二通りになる
  - 拒むときは**専用の code `FINDING_RESOLVED`** (ERROR、終了コード 2) を付け、msg を `finding already resolved` にする。属性に `finding`・`check`・`status`・
    `resolved_at` (最後の resolve の時刻) を付ける。`CONFIG_INVALID` は設定の誤りだけに戻す。人向けの出力は「既に resolved です。同じ証拠では戻りません。
    新しい証拠が来たら新規として報告されます (ADR 0103)」。`--format json` の項目に `code` を入れる
  - 見つからない ID も同じ理由で専用の code (`FINDING_NOT_FOUND`) に分ける (同じ PR で、同じ形で)

### 4. 通知: 新規・重さが上がった・片付けの後に新しい証拠、のときだけ

| finding の今 | 観測の証拠 | class | 通知 |
|---|---|---|---|
| 無い | — | new | する |
| open | 覆われている | still_open (報告済みなら daily で already_reported) | しない |
| open | 重大度だけ同じで、集合・段が増えた | still_open。和を更新し、`evidence_grown: true` を付ける | **しない** (今は changed で知らせている。経路 b) |
| open | 重大度が上がった | changed | する |
| acked / 期日前の snoozed | 重大度が上がった | changed (ADR 0022) | する |
| acked / 期日前の snoozed | それ以外 | suppressed | しない |
| resolved / 期日後の snoozed | 片付け済みの証拠に覆われている | (resolved / snoozed のまま。`settled_seen` に数える) | しない |
| resolved / 期日後の snoozed | 覆われていない | new (`reopened`) | する |
| open で event 型、last_seen が窓より前 | 覆われていない | recurred | する |
| open で event 型、last_seen が窓より前 | 覆われている | still_open | しない |

- `evidence_grown` の finding は、daily の report.md と aratam の「本日報告済み」の行に「報告の後に証拠が増えた N 件」として出す (通知の数には入れない。1 行の集計)
- **`ecs_exec` の扱いが変わる** (2026-12-07、開発リードの判断): 今は同じ日の次のセッションで Fingerprint が変わり changed で再通知する (ADR 0072・0082)。この ADR の後は次の線にする。
  Key は `<主体>|<リージョン>/<クラスター>|<コンテナ>|<日>` で主体を含む (`internal/checks/ecs_exec.go`) ので、主体を集合に入れる必要は無い (別の主体は別の Key で new になる)
  - **通知しない**: 開いている間に、同じ Key (同じ主体・同じ日) に新しいセッションが来た。`sessions` が増えるだけなので `evidence_grown` に回す。最初の通知で人は既にその主体のその日の利用を見ている
  - **通知する (1)**: 失敗だけだったもの (`denied` の段 0) に成功が加わった (段 1)。失敗だけのときは重大度を 1 段下げているので、成功が加わると重大度も上がり、changed で知らせる (表の「重大度が上がった」)
  - **通知する (2)**: resolve (または期日後の snooze) の後に、新しいセッションが来た。片付け済みの証拠の `sessions` に無いので、片付けの後の新しい証拠として new (`reopened`) で知らせる
  - 6 節の「決めた差」は変わらない (`denied` の段の上昇は重大度の上昇と重なる)

### 5. 窓と鍵: 日の鍵と滑る窓 (0101)

- **判定の単位はチェックが決め、実行の間隔は決めない**。時の部品 (UTC の正時から 1 時間) で数えるチェックは、15 分・5 分で回しても正時の時で数える。
  まだ終わっていない時は「途中の値」で評価してよい (証拠の和が増えるだけ。覆われている部分は通知しない)
- 0101 が滑る窓 (直近 60 分) を入れるなら、窓は**間隔に依らない決まった格子**の上に並べる。格子の刻みは**使っている部品の最も短い長さ** (今は 0101 の 15 分の部品。
  UTC の 0 分から 15 分ごとの始点)。部品より細かい格子は、部品から作れないので持たない。daily で回すときも、その日の格子の窓を全部評価する (daily と 15 分で、見る窓の集まりが同じになる)
- **部品より短い間隔の run** (5 分など) は、終わった部品だけで判定する。だから結果は部品の間隔 (15 分) の run と同じになり、知るのは早まらない。
  部品より短い間隔で回しても数は増えないが、得もしない (取得の遅れを縮める目的なら、部品を短くする別の判断が要る)
- **日をまたぐ**: 窓は始点の日に属する。閾値を超えた窓が切れ目なく続く一続き (バースト) は、**最初に超えた窓の日の Key** に入れ、日をまたいで続いても次の日の Key を作らない
  (前の日の finding の証拠の和が増える)。一続きが途切れた後に次の日に超えたら、次の日の Key。翌日の評価は前の日の最後の 60 分を読み、続いているかを決める
- これで、日の境目の出来事は daily では 1 つの Key、15 分 (と、それより短い間隔) では「前の日の Key で開き、和が増える」になり、二重にも欠けにもならない
- 重大度の下限 (ADR 0082) は今のまま。下限の下の観測は記録しない (経路 e)。下限の上の観測を hourly で記録した Key は、daily で覆われていれば already_reported に回る

### 6. 決めた差 (これを超えたら誤り)

同じ記録を、人の操作なしで daily・hourly・15 分・5 分で流したとき:

1. finding の数 ((チェック, Key) の数) は同じ
2. 最後の重大度と最後の証拠の和は同じ
3. 通知の数は、細かい間隔のほうが**多くても、1 つの finding につき、途中で重大度が上がった段の数まで** (経路 c)。それ以外の差は無い。早く知れる分の差として認める (2026-12-07、開発リードの判断)
4. 人の操作 (resolve・snooze) があるときは、**通知するかどうかを、記録と操作の時刻だけで決める** (同じ時刻の resolve なら、間隔に依らず同じ回数だけ開き直す)。
   ただし間隔が粗いと、resolve の時刻までに評価が終わっていない証拠がある (daily では日中の resolve の前に、その日の評価がまだない)。比べるのは「resolve の時点で評価に入っていた証拠」に揃えたとき

### 7. 確かめ (実装の段で足すテスト)

- `internal/engine` に、同じ記録 (固定値) を 4 つの間隔で流す表のテストを置く。偽の時計で 1 日を daily 1 回・hourly 24 回・15 分 96 回・5 分 288 回に刻み、
  各回の report.json を読んで、finding の数・最後の重大度・最後の証拠・通知の対象 (new / changed / recurred) の数を比べ、6 節の差に収まることを固定する
- 5 分 288 回は、部品 (15 分) より短い間隔の run。終わった部品だけで判定するので、**288 回でも 96 回と同じ** (通知の数も、通知した回の時刻の部品も同じ) ことを固定する。
  6 節の「決めた差」(重さの段の分だけ多い) は daily・hourly・15 分の間でだけ起き、15 分と 5 分の間には差が無い
- 材料 (値は架空。上の実例の形だけを写す):
  - 形 1: 架空の利用者 1 人が、ある時に 5 つの広い送り元から使われる (high)。2 時間後に人が resolve。その後の時に、同じ時・同じ送り元の行だけが再び集計に現れる →
    どの間隔でも通知は 1 回。さらに後の時に 6 つ目の送り元が来る → どの間隔でも 1 回だけ開き直す
  - 形 2: 再設定の後の利用 (R) と怪しい送り元 (X) の組で high → resolve → 同じ組のまま次の回 → 通知しない。続けて `snooze` → `FINDING_RESOLVED` で拒み、ログに code と msg が出る
  - 形 3: 日の途中で medium → high に上がる (通知の差がちょうど 1)
  - 形 4: 23:50 から 00:20 まで続く一続き (前の日の Key 1 つ。二重にも欠けにもならない)
  - 形 5: 窓の中の記録だけを見る event 型 (`root_usage` 相当) で、同じ日に 2 回の利用 (daily 1 回、細かい間隔では 1 回 + `evidence_grown`)
- `Evidence` と「覆われている」の判定は、ストアから読み戻した data (信用できない値を含む) を解釈するので、ファズテストを足す (ADR 0041)。
  性質: パニックしない、覆われているは反射的・推移的、E と E の和は E を覆う、要約が上限を超えた証拠はどれにも覆われない
- 片付けの表のテストに、resolved への ack / snooze が `FINDING_RESOLVED` を返し、resolve は冪等であることを足す

### 8. 文書

- 各 playbook の「片付け」の節の resolve の行を直す。今の「Key に日が入るので、次の日の…は新規として報告される」に、
  「同じ日でも、片付けた時点に無かった証拠 (表の sets・levels) が来たら新規として報告される。同じ証拠では戻らない」を足す。日の入らない Key の
  「また来れば新規として報告される」は、「別の日、または新しい送り元・理由で来れば」に言い換える
- 各 playbook に「証拠」の 1 行 (このチェックで何が増えたら戻るか) を足す。表の写しを `internal/checks` に置き、テストで playbook と突き合わせる (片付けの表と同じ作り)
- `docs/design.md` の 4-2 (差分判定)、`resolve` / `snooze` の説明 (「再び観測されたら new」「期日の後の再観測で new」)、code の表 (`FINDING_RESOLVED`・`FINDING_NOT_FOUND`) を直す
- `docs/aratam.md` に `evidence_grown` と `settled_seen` の扱い (通知の数に入れない、1 行の集計) を足す
- `docs/ai/index.md` の code の表と、片付けの説明 (`arata help ai`) を直す。埋め込みの文書なのでゴールデンが変わる

### 9. ストアのスキーマ・互換・移行

- ストアの schema を 12 に上げる。`findings` に列を足す:
  - `evidence TEXT NOT NULL DEFAULT ''` (観測した証拠の和。JSON)
  - `settled_evidence TEXT NOT NULL DEFAULT ''` (resolve / snooze の時点の証拠。open・acked では空)
  - `settled_at TEXT` (片付け済みの証拠を書いた時刻)
- `finding_actions` に `evidence TEXT NOT NULL DEFAULT ''` (操作した時点の証拠) を足す。片付けが何を見て行われたかを残す
- 移行: 既存の行は data と重大度から `Evidence` で作り直して `evidence` に入れる。`resolved` と `snoozed` の行は同じ値を `settled_evidence` にも入れる
  (片付けたときの data がそのまま残っているので、今の resolved は「その時点の証拠で片付けた」とみなせる)。data から作れない古い行は空のまま残し、
  空の片付け済みの証拠は「何も覆わない」(今の振る舞い、つまり観測されたら new) にする。移行の件数を INFO で出す
- `rebuild` (ADR 0033) は findings を既存の SQLite から引き継ぐ表なので、新しい列も引き継ぐ。raw には書かない
- 古い版の arata で schema 12 のストアを開いた場合: 今の `migrate` は自分より新しい版のストアを変えずに開く。古い版は新しい列を読まず、upsert で空にも戻さない
  (`ON CONFLICT … DO UPDATE` で列を指定して書くため) が、片付けの判定は今の規則に戻る。古い版の resolve は `settled_evidence` を書かないので、
  新しい版に戻ったとき、前の片付けの証拠が残りうる。新しい版は `settled_at` と `finding_actions` の最後の resolve / snooze の時刻が違えば、片付け済みの証拠を空 (何も覆わない) とみなす。
  版を戻す運用は想定しないが、戻しても壊れない (再通知が今の形で起きるだけ) ことをテストで確かめる
- report.json: finding に `evidence` (オブジェクト) と `evidence_grown` (真偽)、`summary` に `settled_seen` を**足す**だけ。項目の追加なので `schema_version` は上げない (ADR 0054)。
  ただし `changed` に入っていた「同じ重大度で Fingerprint が変わった」finding が `still_open` (`evidence_grown`) に移る。型は変わらないが数の意味が変わるので、
  Release の本文に書く。`arata review --format json`・`ack` / `snooze` / `resolve` の `--format json` も同じ (項目の追加と code の値の追加)
- aratam は report.json の class だけで振り分けるので、変える所は `evidence_grown` の 1 行の集計だけ

## 検討した選択肢

- **Key に回の時刻を入れ、毎回別の finding にする**: 数が間隔に比例して増える。却下
- **resolve を「その日の残りは黙る」にする (Key に日が入るチェックだけ)**: 実例 1 の後に本当に新しい送り元が来ても黙る。日の入らない Key には効かない。却下
- **Fingerprint の一致で覆われているとみなす (証拠を新しく作らない)**: Fingerprint は量の要約を含むものがあり (理由の並び、IP の集合)、順序と「含まれる」を表せない。
  6 つ目の送り元で Fingerprint が変わるのは良いが、送り元の集合が前の部分集合でも変わる (別の時の評価で一部しか見えない) ので、再通知が残る。却下
- **通知の側 (aratam) で同じ Key を一定時間まとめる**: arata の finding と期間レポートの数は間隔で変わったまま。aratam は判定を持たない (ADR 0018・aratam の 2 章)。却下
- **resolved への snooze を受け付け、snoozed に戻す**: 期日の後の意味が「証拠で戻る」と「期日で戻る」の二通りになる。この ADR の後は黙らせる目的が無い。拒んで理由を出すほうが分かりやすい。却下
- **開いている間の証拠の増加も知らせる (今の changed のまま)**: 経路 b が残り、5 分の実行で同じ出来事を何度も知らせる。却下 (`ecs_exec` も同じ。4 節の線)

## 結果

- 良い点:
  - 間隔を細かくしても、同じ出来事の通知は増えない (増えるのは重大度の段の分だけ)。0101・0102 の前提がそろう
  - resolve が「片付けた」の意味どおりになる。日中の resolve の後に同じ証拠で鳴らない
  - resolved への操作が拒まれた理由が、ログの code と msg で分かる
  - 「何が増えたら戻るか」がチェックごとに表で読める (playbook)
- 引き受けるコスト:
  - チェックごとに `Evidence` を書き、表・playbook・テストを保つ (新しいチェックにも要る。表が無ければテストで落とす)
  - 開いている間に同じ重大度で増えた証拠は、通知では知らされない (daily の 1 行と report に出る)。重さの規則が正しいことに、今まで以上に頼る
  - `changed` の数が減る (Release の本文に書く)
  - `user_multi_source` は `sources` (超えた時の広い送り元) と `hours` を集合にするので、片付けた後に別の時に新しい広い送り元で閾値を超えれば、同じ日でも開き直す (意図した動き)。
    中継 (プライバシーの中継・VPN の出口のように、1 人の利用者が時ごとに別の広い送り元から来るもの) の利用者は、0104 (中継の出口) が入るまでは、
    片付けても新しい出口の分だけ開き直しが続く見込み。0104 で中継の出口を 1 つの送り元にまとめれば、出口が変わっても集合が増えず、開き直しは収まる
  - ストアの移行が 1 回要る。data から証拠を作れない古い resolved は、移行の後に 1 度だけ今の形で開き直しうる

## 追記

- 2026-12-07 (実装での追補。決定の形は変わらないので新しい ADR は作らない):
  - **1 節の表の `records`**: 窓の中の記録だけを見る event 型は、記録の識別子の集合の代わりに、段 `through` (最後の記録の時刻) と集合 `dates` (記録のある日) を使う。
    hourly が報告して人が片付けた後に、daily が同じ日を評価し直しても、同じ記録なら `through` は変わらない。片付けの後の新しい記録は `through` を進める。
    data に記録の識別子が無いチェックが多く、時刻はどのチェックの data にもあるため。片付けの前の時刻の記録が片付けの後に遅れて届いたときは覆われる (見落としうるのは片付けた時刻より前の記録だけ)
  - **日 (`dates`) の取り方**: data の `date` か `day`、無ければ `first_time` から `last_time` までの日。どれも無い観測 (`principal_new_source`・`cost_anomaly`) は dates を持たない。
    評価した窓の日は使わない。日に揃っていない 24 時間の窓 (daily) が 2 日にかかり、hourly で片付けた finding を daily が開き直した (実装のテストとレビューで見つけた)。
    日の分からない観測は、重大度と日以外の集合だけで覆いを決め、recurred は覆いに関わらず今までどおり `last_seen` と窓の始まりで決める
  - **4 節の表の recurred**: 「last_seen が窓より前」をやめ、記録の日で決める (覆われない観測の日が、前の証拠の日にもその前の日にも無いとき)。窓の短い hourly だけが同じ日に再発を出し、
    6 節の「決めた差」を超えるため。前の証拠に日が無い (移行の前の行) ときだけ、今までの境界で決める
  - **証拠が増えた still_open の data**: 書き直すのは Fingerprint が変わったとき (今までの changed のとき) だけ。重大度は重い側を保つ。still_open の data を書き直さない今までの振る舞いを変えない
  - **settled**: 片付け済みの証拠に覆われた観測では finding を書き換えない (last_seen も変えない)。差分判定の結果の class `settled` として engine に返し、報告の `summary.settled_seen` に数える
  - **7 節の確かめ**: 4 つの間隔で同じ記録を流すテストは、CloudTrail の偽物を使う engine のテスト (`internal/engine/interval_test.go`。root_usage と ecs_exec) にした。
    日の値を評価し直すチェック (形 1・2・4) は、差分判定のテスト (`internal/checks/diff_evidence_test.go`) で、日の値の観測を回ごとに作って確かめる。
    0101 の 15 分の部品の上の滑る窓 (5 節) は、0101 の実装が入れる (この実装は窓の格子に触らない)
