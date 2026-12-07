package config

import (
	"fmt"
	"time"
)

// UserMultiSource は user_multi_source (同じ利用者が 1 時間に多数の広い送り元 (IPv4 の /16・IPv6 の /32) から使われたこと。ADR 0099) の設定。
//
// 決定 (ADR 0099 の 4 節・11 節):
//   - sources は既定で空 (A を流さない。ADR 0014)。閾値は実データ (1 つのアプリの 4〜7 日) から決めた値を既定にし、雛形が書き出す (`--diff` で見える)
//   - sources と new_within は収集の条件 (日の値の形を決める。CollectionParams)。high_wide・critical_wide は判定だけで、overrides で変えられる
//   - critical_wide は 3 以上 (収集は 1 時間の広い送り元が 3 以上の利用者だけを日の値に残す。2 は Wi-Fi とモバイルの回線の切り替えで普通にある)
type UserMultiSource struct {
	// Sources はクエリ A (user_activity) を流す request_lines のソース (request.user_id に user_state を書いたもの)。空なら流さない。
	Sources []string `yaml:"sources"`
	// HighWide は 1 時間の広い送り元の数がこれ以上で high。
	HighWide int `yaml:"high_wide"`
	// CriticalWide は、これ以上で id に印 (state・作ってから new_within 以内・ADR 0098 の R・N・D) があれば critical。high_wide 以下。
	CriticalWide int `yaml:"critical_wide"`
	// NewWithin は「作ったばかりの id」(登録の時刻からの長さ。時の単位で 1h〜7d)。
	NewWithin string `yaml:"new_within"`
	// RelayRanges は、同じ中継の事業者の出口 (ADR 0104。ip_ranges の icloud_relay) を、まとめて 1 つの広い送り元として数えるか。判定だけ。
	// 既定を持たない (ADR 0014。雛形が true を書く)。ip_ranges に中継の一覧が無ければ何もしない (coverage.notes に出す)
	RelayRanges bool `yaml:"relay_ranges"`
}

// MultiSourceStoreMin は、収集が日の値に残す利用者の 1 時間の広い送り元の数の下限 (critical_wide の下限でもある)。
const MultiSourceStoreMin = 3

// BlockHintDays は止める案 (block_hint) の巻き添えの根拠の日数 (評価する日の前の日。ADR 0099 の 7 節)。
const BlockHintDays = 14

// IPUserDaysDays は retention.ip_user_days の日数。
func (r Retention) IPUserDaysDays() int { return int(r.IPUserDays / (24 * time.Hour)) }

// maxWide は high_wide・critical_wide の上限 (1 時間に渡る事業者の数として十分に大きい値)。
const maxWide = 64

// Covers はソース id で A を流すか。
func (u UserMultiSource) Covers(id string) bool { return containsString(u.Sources, id) }

// NewWithinDuration は new_within の期間 (検証済みの前提。解釈できなければ 0)。
func (u UserMultiSource) NewWithinDuration() time.Duration {
	d, _ := ParseDuration(u.NewWithin)
	return d
}

func (u *UserMultiSource) applyDefaults() {
	setInt(&u.HighWide, 5)
	setInt(&u.CriticalWide, 4)
	if u.NewWithin == "" {
		u.NewWithin = "24h"
	}
}

func (u UserMultiSource) validate() error {
	if u.HighWide < MultiSourceStoreMin || u.HighWide > maxWide {
		return fmt.Errorf("high_wide must be %d to %d (got %d)", MultiSourceStoreMin, maxWide, u.HighWide)
	}
	if u.CriticalWide < MultiSourceStoreMin || u.CriticalWide > u.HighWide {
		return fmt.Errorf("critical_wide must be %d to high_wide (%d) (got %d; 2 wide sources in an hour are usual: Wi-Fi and mobile)", MultiSourceStoreMin, u.HighWide, u.CriticalWide)
	}
	if d, err := ParseDuration(u.NewWithin); err != nil || d < time.Hour || d > 7*24*time.Hour || d%time.Hour != 0 {
		return fmt.Errorf("new_within %q must be whole hours between 1h and 7d (e.g. 24h)", u.NewWithin)
	}
	return nil
}
