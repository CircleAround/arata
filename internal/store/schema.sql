-- arata SQLite スキーマ (設計書 5-2)。runs / principals / principal_ips / events / metrics / findings。
-- 時刻は RFC3339 (UTC) の文字列で保存する。
CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL);

CREATE TABLE IF NOT EXISTS runs (
  id          TEXT PRIMARY KEY,
  profile     TEXT NOT NULL,
  window_from TEXT NOT NULL,
  window_to   TEXT NOT NULL,
  started_at  TEXT NOT NULL,
  finished_at TEXT,
  status      TEXT NOT NULL,
  stats       TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS runs_profile_started ON runs(profile, started_at);

CREATE TABLE IF NOT EXISTS principals (
  arn        TEXT PRIMARY KEY,
  kind       TEXT NOT NULL,
  first_seen TEXT NOT NULL,
  last_seen  TEXT NOT NULL,
  status     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS principal_ips (
  arn        TEXT NOT NULL,
  ip         TEXT NOT NULL,
  country    TEXT NOT NULL DEFAULT '',
  first_seen TEXT NOT NULL,
  last_seen  TEXT NOT NULL,
  count      INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (arn, ip)
);

CREATE TABLE IF NOT EXISTS events (
  event_id       TEXT PRIMARY KEY,
  time           TEXT NOT NULL,
  source         TEXT NOT NULL,
  name           TEXT NOT NULL,
  event_source   TEXT NOT NULL DEFAULT '',
  principal_arn  TEXT NOT NULL DEFAULT '',
  principal_kind TEXT NOT NULL DEFAULT '',
  ip             TEXT NOT NULL DEFAULT '',
  region         TEXT NOT NULL DEFAULT '',
  resource       TEXT NOT NULL DEFAULT '',
  read_only      INTEGER NOT NULL DEFAULT 0,
  error_code     TEXT NOT NULL DEFAULT '',
  data           TEXT NOT NULL DEFAULT '{}',
  -- 最初に収集した run の時刻 (固定幅の RFC3339)。再走査で遅れて届いたイベントの判定に使う (ADR 0013)。'' は schema 3 より前の収集
  collected_at   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS events_time ON events(time);
CREATE INDEX IF NOT EXISTS events_name ON events(name);

CREATE TABLE IF NOT EXISTS findings (
  id           TEXT PRIMARY KEY,
  "check"      TEXT NOT NULL,
  key          TEXT NOT NULL,
  severity     TEXT NOT NULL,
  summary      TEXT NOT NULL DEFAULT '',
  first_seen   TEXT NOT NULL,
  last_seen    TEXT NOT NULL,
  last_changed TEXT NOT NULL,
  status       TEXT NOT NULL,
  reported_at  TEXT,
  snooze_until TEXT,
  fingerprint  TEXT NOT NULL DEFAULT '',
  data         TEXT NOT NULL DEFAULT '{}',
  -- ack / snooze したときの重大度。観測がこれより重くなったら再報告する (ADR 0022)。open / resolved では空
  suppressed_severity TEXT NOT NULL DEFAULT '',
  -- 観測した証拠の和 (schema 12。ADR 0103)。checks.Evidence の JSON。空は「まだ作っていない」
  evidence     TEXT NOT NULL DEFAULT '',
  -- resolve / snooze の時点の証拠 (片付け済みの証拠) と、それを書いた時刻。open・acked では空
  settled_evidence TEXT NOT NULL DEFAULT '',
  settled_at   TEXT,
  UNIQUE ("check", key)
);
CREATE INDEX IF NOT EXISTS findings_status ON findings(status);

-- 日次集計 (Logs Insights の集計クエリの結果)。同じ (date, source, metric, key) は置き換える。
CREATE TABLE IF NOT EXISTS metrics (
  date   TEXT NOT NULL,
  source TEXT NOT NULL,
  "from" TEXT NOT NULL DEFAULT '',
  metric TEXT NOT NULL,
  key    TEXT NOT NULL DEFAULT '',
  value  REAL NOT NULL DEFAULT 0,
  PRIMARY KEY (date, source, metric, key)
);
CREATE INDEX IF NOT EXISTS metrics_metric_date ON metrics(metric, date);

-- 時ごとの集計 (schema 6。ADR 0064)。同じ (hour, source, metric, key) は置き換える。Metrics は日の値を時の和として返し、
-- 時ごとの行がある (date, source, metric) では metrics の日の行を使わない。date は hour の日 (YYYY-MM-DD。索引のため持つ)。
CREATE TABLE IF NOT EXISTS metrics_hourly (
  hour   TEXT NOT NULL,
  date   TEXT NOT NULL,
  source TEXT NOT NULL,
  "from" TEXT NOT NULL DEFAULT '',
  metric TEXT NOT NULL,
  key    TEXT NOT NULL DEFAULT '',
  value  REAL NOT NULL DEFAULT 0,
  PRIMARY KEY (hour, source, metric, key)
);
CREATE INDEX IF NOT EXISTS metrics_hourly_day ON metrics_hourly(metric, date, source);

-- 部分の行 (schema 7。ADR 0065)。Logs Insights のクエリが時の単位で返した行を、(source, query, hour) ごとに丸ごと置き換えて残す。
-- 日の値 (metrics) はその日の全部の時の行から Go で作る。raw には書かない (作業用。rebuild は既存の SQLite から引き継ぐ)。
-- rows は行の JSON の配列。date は hour の日 (古い日を消すため)。
CREATE TABLE IF NOT EXISTS metric_parts (
  source TEXT NOT NULL,
  query  TEXT NOT NULL,
  hour   TEXT NOT NULL,
  date   TEXT NOT NULL,
  rows   TEXT NOT NULL DEFAULT '[]',
  -- 部品の長さ (分。schema 13。ADR 0101 の 1 節)。60 か 15。15 分の部品の hour は「YYYY-MM-DDTHH:MM」
  minutes INTEGER NOT NULL DEFAULT 60,
  PRIMARY KEY (source, query, hour)
);
CREATE INDEX IF NOT EXISTS metric_parts_date ON metric_parts(source, date);

-- スナップショット (認証情報レポート・GuardDuty・Access Analyzer・姿勢)。収集が成功したときだけ (kind, source) 単位で丸ごと置き換える (ADR 0015)。
CREATE TABLE IF NOT EXISTS snapshot_items (
  kind         TEXT NOT NULL,
  source       TEXT NOT NULL,
  key          TEXT NOT NULL,
  data         TEXT NOT NULL DEFAULT '{}',
  collected_at TEXT NOT NULL,
  PRIMARY KEY (kind, source, key)
);

-- finding の状態遷移の履歴 (new / changed / recurred / resolved)。期間レポート (report --from --to) の元 (ADR 0016)。
-- schema 4 より前の run の遷移は残っていない (meta.history_since 以降だけ)。
CREATE TABLE IF NOT EXISTS finding_events (
  seq        INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_id TEXT NOT NULL,
  "check"    TEXT NOT NULL,
  key        TEXT NOT NULL,
  class      TEXT NOT NULL,
  severity   TEXT NOT NULL,
  summary    TEXT NOT NULL DEFAULT '',
  at         TEXT NOT NULL,
  run_id     TEXT NOT NULL DEFAULT '',
  profile    TEXT NOT NULL DEFAULT '',
  data       TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS finding_events_at ON finding_events(at);

-- 人の片付けの操作 (ack / snooze / resolve / approve) の記録 (schema 8。ADR 0068)。1 回の操作を 1 行で追記し、書き換えない。
-- 最後の操作は finding ごとの最大の seq。severity と status_before は操作したときの値。schema 8 より前の操作は残っていない。
CREATE TABLE IF NOT EXISTS finding_actions (
  seq           INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_id    TEXT NOT NULL,
  "check"       TEXT NOT NULL,
  key           TEXT NOT NULL,
  action        TEXT NOT NULL,
  "by"          TEXT NOT NULL DEFAULT '',
  reason        TEXT NOT NULL DEFAULT '',
  forced        INTEGER NOT NULL DEFAULT 0,
  severity      TEXT NOT NULL,
  status_before TEXT NOT NULL,
  snooze_until  TEXT,
  at            TEXT NOT NULL,
  -- 操作したときの証拠の和 (schema 12。ADR 0103 の 9 節)
  evidence      TEXT NOT NULL DEFAULT '',
  -- 操作したときの見出し (schema 20。#435)。空は「記録が無い」
  summary       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS finding_actions_finding ON finding_actions(finding_id, seq);

-- 怪しい IP の一覧 (schema 9。ADR 0069)。日の値 (metrics) を作るときに決まった規則で作る派生の表。(date, source) ごとに丸ごと置き換える。
-- first_seen・last_seen・件数は読むときに組み立てる。raw には書かない (rebuild は既存の SQLite から引き継ぐ)。保持の期間 (retention.ip_list) より前の日は書くときに消す。
CREATE TABLE IF NOT EXISTS ip_list_days (
  date   TEXT NOT NULL,
  source TEXT NOT NULL,
  reason TEXT NOT NULL,
  ip     TEXT NOT NULL,
  count  REAL NOT NULL DEFAULT 0,
  PRIMARY KEY (date, source, reason, ip)
);
CREATE INDEX IF NOT EXISTS ip_list_days_ip ON ip_list_days(ip, date);

-- 利用者の最後の活動の日 (ADR 0098 の 4 節)。時の部品 (user_activity) を読んだ時から作る派生の表。raw には書かない (rebuild は既存の SQLite から引き継ぐ)。
-- 持つのは種類・内部の ID・日だけ (時刻・送り元・パスは持たない)。prev_date は last_date の前の活動の日 (同じ日を何度読んでも、その日より前の日を返すため)。
CREATE TABLE IF NOT EXISTS user_last_seen (
  source     TEXT NOT NULL,
  kind       TEXT NOT NULL,
  id         TEXT NOT NULL,
  first_date TEXT NOT NULL,
  last_date  TEXT NOT NULL,
  prev_date  TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (source, kind, id)
);
CREATE INDEX IF NOT EXISTS user_last_seen_last ON user_last_seen(source, last_date);

-- IP ごとの、通った要求をした異なる利用者の数 (schema 11。ADR 0099 の 7 節)。時の部品 (user_activity) から日の値を作るときに作る派生の表。
-- 持つのは IP と数だけ (利用者と IP の組は持たない)。(date, source) ごとに丸ごと置き換える。raw には書かない (rebuild は既存の SQLite から引き継ぐ)。
-- 保持の期間 (retention.ip_user_days) より前の日は書くときに消す。
CREATE TABLE IF NOT EXISTS ip_user_days (
  date   TEXT NOT NULL,
  source TEXT NOT NULL,
  ip     TEXT NOT NULL,
  users  INTEGER NOT NULL,
  PRIMARY KEY (date, source, ip)
);
CREATE INDEX IF NOT EXISTS ip_user_days_ip ON ip_user_days(ip, date);

-- 利用者ごとの 60 分の窓と、窓ごとの IP (schema 15。ADR 0129 の 3 節)。組織と国の判定の材料で、使う設定のときだけ書く。
-- 利用者と IP の組を持つので、短い間 (書く日の 3 日前まで) だけ残し、それより前の日は書くときに消す。raw には書かない (rebuild は既存の SQLite から引き継ぐ)。
-- starts は窓の始点 (UNIX 秒) をカンマでつないだもの、windows は IP のいた窓の番号のビットの和、cut は全部は残せなかった印。
CREATE TABLE IF NOT EXISTS multi_source_windows (
  date   TEXT NOT NULL,
  source TEXT NOT NULL,
  user   TEXT NOT NULL,
  starts TEXT NOT NULL,
  cut    INTEGER NOT NULL,
  PRIMARY KEY (date, source, user)
);
CREATE TABLE IF NOT EXISTS multi_source_window_ips (
  date    TEXT NOT NULL,
  source  TEXT NOT NULL,
  user    TEXT NOT NULL,
  ip      TEXT NOT NULL,
  windows INTEGER NOT NULL,
  PRIMARY KEY (date, source, user, ip)
);

-- 利用者の ID と IP の組を持つ日の値 (schema 16。ADR 0131)。形は metrics と同じ。名前の一覧は record.UserIPMetrics。
-- 保持の期間 (retention.user_ip_days) より前の日は run と collect --incremental のたびに消す。raw には書かない (rebuild は既存の SQLite から引き継ぐ)。
-- metric が user_ip_recorded の行は、その (日, ソース, from) の組を記録し終えた印。
CREATE TABLE IF NOT EXISTS user_ip_metrics (
  date   TEXT NOT NULL,
  source TEXT NOT NULL,
  "from" TEXT NOT NULL DEFAULT '',
  metric TEXT NOT NULL,
  key    TEXT NOT NULL DEFAULT '',
  value  REAL NOT NULL DEFAULT 0,
  PRIMARY KEY (date, source, metric, "from", key)
);
CREATE INDEX IF NOT EXISTS user_ip_metrics_metric_date ON user_ip_metrics(metric, date);

-- 凍結の状態 (ADR 0106 の 2 節)。解釈率のクエリの時の部品から作る派生の表。raw には書かない (rebuild は既存の SQLite から引き継ぐ)。
-- 開いている (解除されていない) のは last_lock > last_release の行。時刻は UNIX 秒。持つのは対象の ID・凍結した種類・時刻だけ (操作者の ID は日の値だけに残す)。
-- 保持の期間 (retention.suspension_open) より前に最後の動きのある行は書くときに消す。
CREATE TABLE IF NOT EXISTS suspension_open (
  source       TEXT NOT NULL,
  id           TEXT NOT NULL,
  by_kind      TEXT NOT NULL,
  locked_at    INTEGER NOT NULL,
  last_lock    INTEGER NOT NULL,
  last_release INTEGER NOT NULL,
  PRIMARY KEY (source, id)
);

-- いつもの送り元 (schema 17。ADR 0163 の 2 節)。利用者ごとの、回線の会社と端末の形の、最初と最後に見た時刻 (UNIX 秒)。IP は持たない
-- (会社を引けない送り元は /16・/32 の塊)。device が空の行は会社の単位の行。first_seen = 0 は「いつものと数える始まりがまだ無い」。
-- clean_from は止め (store.UserSourceHeld の間は、ログイン中の要求で first_seen を作らない。外した後は、その時刻より前へ早めない)。
-- org が '*' の行は、利用者ごとの上限で行を消した印。raw には書かない (rebuild は既存の SQLite から引き継ぐ)。
-- 保持の期間 (retention.user_sources) より前に最後に見た行は、書くときに全部のソースから消す。
CREATE TABLE IF NOT EXISTS user_sources (
  source     TEXT NOT NULL,
  user       TEXT NOT NULL,
  org        TEXT NOT NULL,
  device     TEXT NOT NULL DEFAULT '',
  first_seen INTEGER NOT NULL,
  last_seen  INTEGER NOT NULL,
  clean_from INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (source, user, org, device)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS user_sources_last ON user_sources(last_seen);

-- 前に読めた見張りの一覧 (schema 18。ADR 0166 の 5 節)。ファイルを読めない回に、この内容を期限まで使う。body は行の JSON (対象を含む)。
-- expires は期限 (UNIX 秒)。期限を過ぎ、もう判定しない行は run のたびに消す。raw には書かない (rebuild は既存の SQLite から引き継ぐ)。
CREATE TABLE IF NOT EXISTS watchlist_rows (
  id      TEXT PRIMARY KEY,
  body    TEXT NOT NULL,
  expires INTEGER NOT NULL
) WITHOUT ROWID;

-- 利用者の登録の日 (schema 19。ADR 0163 の決定の直し)。login_followup が、前の活動の記録が無い人を「登録したばかり」と見分けるためだけに使う。
-- 持つのは種類・内部の ID・日だけ。残すのは dormant_days と少し (それより前の登録は、休眠と読んでよい)。raw には書かない (rebuild は既存の SQLite から引き継ぐ)。
CREATE TABLE IF NOT EXISTS user_signups (
  source TEXT NOT NULL,
  kind   TEXT NOT NULL,
  id     TEXT NOT NULL,
  date   TEXT NOT NULL,
  PRIMARY KEY (source, kind, id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS user_signups_date ON user_signups(source, date);

CREATE TABLE IF NOT EXISTS meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
