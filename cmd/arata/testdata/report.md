# arata daily レポート (acme)

- 期間: 2026-10-21T09:00:00Z 〜 2026-10-22T09:00:00Z
- 新規 3 / 変化 0 / 再発 0 / 解消 0 / 未対応 0 / 最大重大度 **critical**

## 新規 (3)

- **[critical]** ルートアカウント arn:aws:iam::123456789012:root が 198.51.100.8 から 1 件の操作 `root_usage`
  - count: 1
  - event_names: [ConsoleLogin]
  - first_time: 2026-10-22T08:00:00Z
  - ips: [198.51.100.8]
  - last_time: 2026-10-22T08:00:00Z
  - principal: arn:aws:iam::123456789012:root
  - id: f00000000006 (初出 2026-10-22T09:00:00Z)
- **[high]** 既知リストに無い自アカウントの user/mallory が自アカウントのロール Admin を 1 回引き受け (内部、MFA 不明) `unknown_assume_role`
  - allowlist_status: unknown
  - caller: arn:aws:iam::123456789012:user/mallory
  - caller_account: 123456789012
  - caller_kind: user
  - count: 1
  - direction: internal
  - event_names: [AssumeRole]
  - first_time: 2026-10-22T07:00:00Z
  - ips: [198.51.100.7]
  - last_time: 2026-10-22T07:00:00Z
  - mfa: unknown
  - role_account: 123456789012
  - role_arn: arn:aws:iam::123456789012:role/Admin
  - id: f00000000007 (初出 2026-10-22T09:00:00Z)
- **[medium]** 新規の主体 arn:aws:iam::123456789012:user/mallory (user) `new_principal`
  - allowlist_status: unknown
  - count: 1
  - first_seen: 2026-10-22T07:00:00Z
  - ips: [198.51.100.7]
  - kind: user
  - last_seen: 2026-10-22T07:00:00Z
  - id: f00000000005 (初出 2026-10-22T09:00:00Z)

## 変化 (0)

変化した指摘はありません。

## 再発 (0)

再発した指摘はありません。

## 解消 (0)

解消した指摘はありません。

## 未対応 (0)

未対応の指摘はありません。

## カバレッジ

- 取得できたソース: trail
- 取得に失敗したソース: なし
- 実行したチェック: access_denied, ai_path_usage, defense_evasion, ecs_exec, iam_changes, new_principal, oidc_assume_role, principal_new_source, public_exposure, root_usage, secret_access, unknown_assume_role
- スキップしたチェック:
  - account_suspension: checks.account_suspension.sources is empty (nothing to judge; see `arata help ai playbook account_suspension`)
  - account_suspension_open: checks.account_suspension.sources is empty (nothing to judge; see `arata help ai playbook account_suspension_open`)
  - action_surge: checks.action_surge.sources is empty (nothing to count; see `arata help ai playbook action_surge`)
  - client_mismatch: checks.client_mismatch.sources is empty (nothing to read; see `arata help ai playbook client_mismatch`)
  - cost_anomaly: no cost_anomaly source
  - dest_fanout: checks.dest_fanout.sources is empty (nothing to read; the app must emit dest lines, see `arata help ai dest`)
  - endpoint_abuse: checks.endpoint_abuse.endpoints is empty (nothing to watch; see `arata help ai playbook endpoint_abuse`)
  - endpoint_denied_spike: checks.endpoint_denied_spike.sources, statuses or groups is empty (nothing to count; see `arata help ai playbook endpoint_denied_spike`)
  - endpoint_error_spike: checks.endpoint_error_spike.error_statuses is empty (nothing to count; see `arata help ai playbook endpoint_error_spike`)
  - login_bruteforce: checks.login_bruteforce.endpoints is empty (no sign-in endpoint to count; define it under the top-level endpoints: and list its name; see `arata help ai playbook login_bruteforce`)
  - login_followup: checks.login_followup.sources is empty (see `arata help ai playbook login_followup`)
  - login_waf_risk: checks.login_waf_risk.endpoints, labels or checks.signup_waf.sources is empty (nothing to join; see `arata help ai playbook login_waf_risk`)
  - long_activity: checks.long_activity.sources is empty (nothing to count; see `arata help ai playbook long_activity`)
  - new_account_activity: checks.new_account_activity.sources is empty (nothing to watch; see `arata help ai playbook new_account_activity`)
  - page_harvest: checks.page_harvest.sources is empty (nothing to watch; see `arata help ai playbook page_harvest`)
  - payment_probe: checks.payment_probe.sources is empty (nothing to count; see `arata help ai playbook payment_probe`)
  - probe_paths: no http_access source
  - rate_limited_ip: no http_access source
  - signin_session: checks.signin_session.session_lookback is not set (no default; set it to the longest sign-in session duration, e.g. 3d. See `arata help ai playbook signin_session`)
  - signup_burst: checks.signup_burst.sources and path_sources are empty (nothing to read; see `arata help ai playbook signup_burst`)
  - signup_waf_risk: checks.signup_waf_risk.labels or checks.signup_waf.sources is empty (nothing to join; see `arata help ai playbook signup_waf_risk`)
  - source_hour_gap: checks.source_hour_gap.sources is empty (nothing to read; see `arata help ai playbook source_hour_gap`)
  - source_volume_drop: checks.source_volume_drop.sources is empty (nothing to read; see `arata help ai playbook source_volume_drop`)
  - trap_hit: checks.trap_hit.sources is empty (nothing to read; see `arata help ai playbook trap_hit`)
  - unused_region_activity: no unused_region_event source
  - user_denied: checks.user_denied.sources is empty (nothing to read; see `arata help ai playbook user_denied`)
  - user_id_enumeration: checks.user_id_enumeration.sources is empty (nothing to read; see `arata help ai playbook user_id_enumeration`)
  - user_inactive_access: checks.user_inactive_access.sources is empty (nothing to read; see `arata help ai playbook user_inactive_access`)
  - user_multi_source: checks.user_multi_source.sources is empty (nothing to read; see `arata help ai playbook user_multi_source`)
  - user_path_breadth: checks.user_path_breadth.sources is empty (nothing to read; see `arata help ai playbook user_path_breadth`)
  - user_watch: checks.user_watch.users is empty (nothing to judge; see `arata help ai playbook user_watch`)
  - waf_block_trend: no waf_action source
  - waf_collateral: checks.waf_collateral.endpoints, labels and session are empty (nothing to judge; see `arata help ai playbook waf_collateral`)
  - waf_label_spike: checks.waf_label_spike.labels is empty (nothing to judge; see `arata help ai playbook waf_label_spike`)
  - waf_rule_expect: checks.waf_rule_expect has no rules and no must_stop (nothing to judge; see `arata help ai playbook waf_rule_expect`)
  - waf_rule_shift: checks.waf_rule_shift.rules is empty (nothing to judge; see `arata help ai playbook waf_rule_shift`)
  - watchlist: watchlist: is not set in the config (no list to watch; see `arata help ai playbook watchlist`)
  - watchlist_unreadable: watchlist: is not set in the config (no list to watch; see `arata help ai playbook watchlist`)
  - write_repeat: checks.write_repeat.sources is empty (nothing to count; see `arata help ai playbook write_repeat`)
