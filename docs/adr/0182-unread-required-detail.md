# 0182. CloudTrail の記録で、必ず送られる値を読めなかった事を注記に出す

- 日付: 2027-01-02
- 状態: 採用

例の値はすべて架空。Issue #425。

## 背景

`defense_evasion`・`public_exposure` は、CloudTrail の要求の内容から取り出した値で判定する。読めない時は「分からない」側に倒れ、指摘しない (ADR 0026)。
鍵の綴りが想定と違っても何も出ないので、WAF のログの操作を長いあいだ見落としていた (#423)。記録例が見つからず、鍵が推測のままの操作はほかにもある (`docs/cloudtrail-event-names.md`)。

## 決定

- **成功した記録で、API が必ず送らせる値を読めなければ、操作ごとに数えて `coverage.notes` に 1 行で出す**。指摘の数・重大度・読む量は変えない
- 表 (`requiredDetail`) に入れるのは、**AWS の API の文書で必須と書かれた値だけ**。正常な記録で鳴る注記は読まれなくなる
  - セキュリティグループの開放だけは、ID と名前がどちらも「任意」で、どちらか 1 つが要る。どちらも無い時だけ数える
- 見る操作は、表か、見ない理由の一覧 (`requiredDetailExempt`) のどちらかに必ず書く (テストが確かめる)。見ないのは次の操作
  - `PutInsightSelectors`: 証跡とイベントデータストアのどちらにも使え、`TrailName` は任意
  - `PutPublicAccessBlock`・`DeletePublicAccessBlock` と、アカウント単位の操作: バケットがあるとは限らない
  - `DisableSecurityHub`・`DisableSecurityHubV2`: 送る値が無い
  - `DeleteServiceLinkedConfigurationRecorder`: 対象を取り出していない
- 要求の内容が丸ごと無い記録は、別の文にする。CloudTrail は 100 KB を超える内容を落とすので、鍵の形の違いとは限らない。収集が `request_empty` の印を残す
- 失敗した操作は数えない。要求の内容が記録されないことがある
- 注記に、主体・対象などの記録の中の値を書かない
- **注記だけの報告では通知しない** (今の規則のまま。aratam は注記で送るかを決めない)。毎時の回で同じ注記が続いても Slack には出ない

## 却下した案

- **判定に使う鍵がどれも読めない時に出す**: 任意の鍵の間違いにも気づけるが、フィルタの無い `PutLoggingConfiguration` のような正常な記録でも鳴る
- **指摘 (finding) にする**: 監査の対象の出来事でなく、arata の読み方の問題で、片付けようがない

## 引き受ける事

- 任意の鍵だけの間違い (`loggingFilter` だけ違うなど) は、この方法では見えない
- 前の版で集めた記録は読み直さない。#423 より前に集めた `PutLoggingConfiguration` が窓に残っていれば、版を上げた直後だけ出ることがある
