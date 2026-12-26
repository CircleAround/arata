package config

import (
	"fmt"
	"slices"
	"time"
)

// ResetContention は、再設定の成功を「アカウントの取り合い」と「別の場所からのアカウントの変更」で見る見方の設定 (ADR 0150)。
//
// 決定 (ADR 0150):
//   - 書かなければ (ゼロ値) 今までの見方 (印の強弱。ADR 0107)。クエリ A の文・日の値・指摘は変わらない
//   - 書いたら全部の項目が必須 (暗黙の既定を持たない。ADR 0014)
//   - 見る長さ (24 時間) は設定にしない。日の値は再設定の日の次の日まで作り直し、評価も前の日までなので、それより長くは見られない
type ResetContention struct {
	// IPv4Prefix・IPv6Prefix は「別の場所」の粒度。中継の出口は粒度によらず事業者で 1 つ。
	IPv4Prefix int `yaml:"ipv4_prefix,omitempty" unset:"contention のほかの項目を書いたら誤り (必須)" minimum:"@MinContentionIPv4" maximum:"@MaxContentionIPv4" desc:"別の場所とみなす IPv4 のまとまりの長さ (例 16。16 なら /16 が違えば別の場所)"`
	IPv6Prefix int `yaml:"ipv6_prefix,omitempty" unset:"contention のほかの項目を書いたら誤り (必須)" minimum:"@MinContentionIPv6" maximum:"@MaxContentionIPv6" desc:"別の場所とみなす IPv6 のまとまりの長さ (例 48。32 にすると粗くなる)"`
	// Surge* は、件数の側の no_link・update_repeat が急に増えたときの知らせ (過去の日の最大との比べ)。
	SurgeBaselineDays    int `yaml:"surge_baseline_days,omitempty" unset:"contention のほかの項目を書いたら誤り (必須)" minimum:"1" maximum:"@MaxSurgeBaselineDays" desc:"no_link・update_repeat の数を比べる過去の日数 (例 7)"`
	SurgeMinBaselineDays int `yaml:"surge_min_baseline_days,omitempty" unset:"contention のほかの項目を書いたら誤り (必須)" minimum:"1" maximum:"@MaxSurgeBaselineDays" desc:"比べるのに要る、全部の時を読めた過去の日数 (例 5)。足りない間は知らせず、分からないと注記する"`
	SurgeFactor          int `yaml:"surge_factor,omitempty" unset:"contention のほかの項目を書いたら誤り (必須)" minimum:"1" maximum:"@MaxSurgeFactor" desc:"過去の日の最大のこの倍以上で medium を 1 件出す (例 3)"`
	SurgeMin             int `yaml:"surge_min,omitempty" unset:"contention のほかの項目を書いたら誤り (必須)" minimum:"1" maximum:"@MaxSurgeMin" desc:"急増とみなす数の下限 (例 5)"`
}

// ResetContentionWindow は再設定の前後に見る長さ。
const ResetContentionWindow = 24 * time.Hour

// contention の値の範囲。
const (
	MinContentionIPv4, MaxContentionIPv4 = 8, 32
	MinContentionIPv6, MaxContentionIPv6 = 16, 64
	MaxSurgeBaselineDays                 = 14
	MaxSurgeFactor                       = 100
	MaxSurgeMin                          = 100000
)

// IsZero は contention を書いていないか。
func (r ResetContention) IsZero() bool { return r == ResetContention{} }

// Enabled は取り合いの見方を選んだか。
func (r ResetContention) Enabled() bool { return !r.IsZero() }

func (r ResetContention) validate(u UserInactiveAccess) error {
	if r.IsZero() {
		return nil
	}
	for _, f := range []struct {
		name        string
		v, min, max int
	}{
		{"ipv4_prefix", r.IPv4Prefix, MinContentionIPv4, MaxContentionIPv4},
		{"ipv6_prefix", r.IPv6Prefix, MinContentionIPv6, MaxContentionIPv6},
		{"surge_baseline_days", r.SurgeBaselineDays, 1, MaxSurgeBaselineDays},
		{"surge_min_baseline_days", r.SurgeMinBaselineDays, 1, MaxSurgeBaselineDays},
		{"surge_factor", r.SurgeFactor, 1, MaxSurgeFactor},
		{"surge_min", r.SurgeMin, 1, MaxSurgeMin},
	} {
		if f.v < f.min || f.v > f.max {
			return fmt.Errorf("contention: %s is required and must be %d to %d (got %d)", f.name, f.min, f.max, f.v)
		}
	}
	if r.SurgeMinBaselineDays > r.SurgeBaselineDays {
		return fmt.Errorf("contention: surge_min_baseline_days (%d) must not be more than surge_baseline_days (%d)", r.SurgeMinBaselineDays, r.SurgeBaselineDays)
	}
	if len(u.AfterReset.AccountChangeKinds()) == 0 {
		return fmt.Errorf("contention: after_reset has no entry for an account change (%v): without one a takeover that changes the account is never reported", AccountChangeKinds)
	}
	return nil
}

// validateContentionSources は、contention を書いたとき、再設定の成功と失敗を利用者・送り元と結べるソースが sources に 1 つはあるかを確かめる (無ければ何も見えない)。
func (c *Config) validateContentionSources() error {
	u := c.Checks.UserInactiveAccess
	if !u.Contention.Enabled() || len(u.Sources) == 0 {
		return nil
	}
	for _, s := range c.Sources {
		if !u.Covers(s.ID) || s.Request == nil || !s.extractsField("ip") {
			continue
		}
		g, err := s.Request.AuthGroups()
		if err == nil && slices.Contains(g, "auth_kind") && slices.Contains(g, "auth_id") && slices.Contains(g, "auth_via") {
			return nil
		}
	}
	return fmt.Errorf("user_inactive_access: contention needs a source in sources that extracts ip and captures auth_kind, auth_id and auth_via in request.auth.regex (password resets and failed sign-ins are matched by user and ip)")
}
