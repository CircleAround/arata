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
	// HighCountries と HighOrgs は、送り元の国と組織 (会社名) の数で high を絞る判定 (ADR 0129)。両方書いたときだけ使う (既定を持たない。雛形が 3 と 8 を書く)。判定だけ。
	// 広い送り元が high_wide 以上でも、クラウド・Tor の出口が無く、国が HighCountries 未満、組織が HighOrgs 未満なら medium。組織が HighOrgs 以上なら、広い送り元の数によらず high
	HighCountries int `yaml:"high_countries"`
	HighOrgs      int `yaml:"high_orgs"`
	// HighHosting は、ホスティングの事業者 (arata に埋め込んだ AS 番号の一覧) の IP が 1 つでもあれば、広い送り元が high_wide 以上を high に残すか (ADR 0130)。
	// HighCountries と HighOrgs を書いたときだけ書ける (既定を持たない。雛形が true を書く)。判定だけ
	HighHosting bool `yaml:"high_hosting"`
	// OriginMaxAge は、組織と国の表 (ip_orgs) の月の 1 日と、ip_ranges の Tor の一覧を取った日からの期限。過ぎたら絞らない (今までの判定に戻す)
	OriginMaxAge string `yaml:"origin_max_age"`
}

// OriginEnabled は、組織と国で high を絞る判定を使うか (ADR 0129)。
func (u UserMultiSource) OriginEnabled() bool { return u.HighCountries > 0 && u.HighOrgs > 0 }

// OriginMaxAgeDays は origin_max_age の日数 (検証済みの前提。解釈できなければ 0)。
func (u UserMultiSource) OriginMaxAgeDays() int {
	d, _ := ParseDuration(u.OriginMaxAge)
	return int(d / (24 * time.Hour))
}

// origin_max_age の範囲 (日)。DB-IP Lite は月に 1 度出るので、31 日より短いと次の版の前に必ず切れる。
const (
	originMaxAgeMin     = 31
	originMaxAgeMax     = 92
	originMaxAgeDefault = "62d"
)

// MultiWindowKeepDays は、利用者ごとの窓と IP (multi_source_windows) を残す日数 (書く日の何日前まで)。
//
// 決定 (ADR 0129 の 3 節): hourly は当日、daily は前の日と当日を読む。2 日止まった後の流し直しまで足りる長さ。利用者と IP の組は要る長さだけ持つので、
// 設定で延ばせない。それより前の日は材料が無いとして、今までの判定 (high) に倒れる。
const MultiWindowKeepDays = 3

// MultiWindowsWanted は、どれかのプロファイルが組織と国の判定を使うか (使うときだけ、収集が利用者ごとの窓と IP を残す)。
func (c *Config) MultiWindowsWanted() bool {
	if c.Checks.UserMultiSource.OriginEnabled() {
		return true
	}
	for name := range c.Profiles {
		if c.ChecksFor(name).UserMultiSource.OriginEnabled() {
			return true
		}
	}
	return false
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
	if u.OriginMaxAge == "" {
		u.OriginMaxAge = originMaxAgeDefault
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
	if u.HighCountries != 0 && (u.HighCountries < 2 || u.HighCountries > maxWide) {
		return fmt.Errorf("high_countries must be 2 to %d (got %d)", maxWide, u.HighCountries)
	}
	if u.HighOrgs != 0 && (u.HighOrgs < MultiSourceStoreMin || u.HighOrgs > maxWide) {
		return fmt.Errorf("high_orgs must be %d to %d (got %d)", MultiSourceStoreMin, maxWide, u.HighOrgs)
	}
	if (u.HighCountries == 0) != (u.HighOrgs == 0) {
		return fmt.Errorf("high_countries and high_orgs go together (write both to narrow high by the country and the company of the sources, or neither; ADR 0129)")
	}
	if u.HighHosting && !u.OriginEnabled() {
		return fmt.Errorf("high_hosting needs high_countries and high_orgs (without them, high_wide is high for every source; ADR 0130)")
	}
	if d, err := ParseDuration(u.OriginMaxAge); err != nil || d%(24*time.Hour) != 0 || d < originMaxAgeMin*24*time.Hour || d > originMaxAgeMax*24*time.Hour {
		return fmt.Errorf("origin_max_age %q must be whole days between %dd and %dd (e.g. %s)", u.OriginMaxAge, originMaxAgeMin, originMaxAgeMax, originMaxAgeDefault)
	}
	return nil
}
