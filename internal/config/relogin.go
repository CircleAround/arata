package config

import (
	"fmt"
	"slices"
	"time"
)

// Relogin は、ロック中の本人が外部の ID の連携で入り直した後の、通った要求を critical から下げる条件 (ADR 0123)。
//
// 決定 (ADR 0123):
//   - 既定は空 (ADR 0014)。書くなら states・via・window の 3 つとも要る
//   - via は oauth だけ。remember はロックの前に取られた cookie でも成功になり、ほかの手段も「本人が今、外部の ID で確かめられた」とは言えない
//   - 判定は収集の側 (日の値 inactive_passed_relogin) なので、収集の条件 (overrides では変えられない)
type Relogin struct {
	// States は下げてよい状態 (user_inactive_access.states の部分集合)。
	States []string `yaml:"states,omitempty" unset:"relogin のほかの項目を書いたら誤り (必須)" pattern:"@stateValue" desc:"下げてよい状態 (例 [locked])。user_inactive_access.states に書いたもの"`
	// Via は入り直しと認める auth の手段 (ReloginVia だけ)。
	Via []string `yaml:"via,omitempty" jsonschema:"enum=@ReloginVia" unset:"relogin のほかの項目を書いたら誤り (必須)" desc:"入り直しと認めるログインの手段。oauth だけ"`
	// Window は auth の成功の後、要求を「入り直しの後」と数える窓 (分の単位で 5m〜24h)。
	Window string `yaml:"window,omitempty" unset:"relogin のほかの項目を書いたら誤り (必須)" pattern:"@duration" desc:"ログインの成功の後、入り直しの後と数える窓 (分の単位で 5m〜24h)"`
}

// ReloginVia は relogin.via に書ける手段。
var ReloginVia = []string{"oauth"}

// MaxReloginWindow は relogin.window の上限。
const MaxReloginWindow = 24 * time.Hour

// ReloginLinkLookback は、要求の前に連携の変更 (after_reset.link_change) を遡って探す長さ。この中に変更があれば下げない (ADR 0123)。
const ReloginLinkLookback = 24 * time.Hour

// IsZero は relogin を書いていないか。
func (r Relogin) IsZero() bool { return len(r.States) == 0 && len(r.Via) == 0 && r.Window == "" }

// Enabled は relogin を書いたか (検証済みなら、書いたときは states がある)。
func (r Relogin) Enabled() bool { return len(r.States) > 0 }

// Covers は状態 state の要求を下げてよいか。
func (r Relogin) Covers(state string) bool { return slices.Contains(r.States, state) }

// AcceptsVia は手段 via の auth を入り直しと認めるか。
func (r Relogin) AcceptsVia(via string) bool { return slices.Contains(r.Via, via) }

// WindowDuration は window の期間 (検証済みの前提。解釈できなければ 0)。
func (r Relogin) WindowDuration() time.Duration {
	d, _ := ParseDuration(r.Window)
	return d
}

func (r Relogin) validate(u UserInactiveAccess) error {
	if r.IsZero() {
		return nil
	}
	if len(r.States) == 0 {
		return fmt.Errorf("relogin: states is required (the states a user can still sign in from with an external ID, e.g. [locked])")
	}
	for i, s := range r.States {
		if !containsString(u.States, s) {
			return fmt.Errorf("relogin: states: %q is not in states (%v)", s, u.States)
		}
		if slices.Contains(r.States[:i], s) {
			return fmt.Errorf("relogin: states: %q is listed twice", s)
		}
	}
	if len(r.Via) == 0 {
		return fmt.Errorf("relogin: via is required (write [oauth])")
	}
	for i, v := range r.Via {
		if !slices.Contains(ReloginVia, v) {
			return fmt.Errorf("relogin: via: %q cannot be used, only oauth (a remember cookie taken before the lock also signs in, and other means do not show that the external ID was checked again)", v)
		}
		if slices.Contains(r.Via[:i], v) {
			return fmt.Errorf("relogin: via: %q is listed twice", v)
		}
	}
	if w, err := ParseDuration(r.Window); err != nil || w < 5*time.Minute || w > MaxReloginWindow || w%time.Minute != 0 {
		return fmt.Errorf("relogin: window %q must be whole minutes between 5m and 24h (e.g. 1h)", r.Window)
	}
	return nil
}

// validateReloginSources は、relogin を書いたとき、auth の相手と手段と送り元を読むソースが sources に 1 つはあるかを確かめる (無ければ書いても効かない)。
func (c *Config) validateReloginSources() error {
	u := c.Checks.UserInactiveAccess
	if !u.Relogin.Enabled() || len(u.Sources) == 0 {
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
	return fmt.Errorf("user_inactive_access: relogin needs a source in sources that extracts ip and captures auth_kind, auth_id and auth_via in request.auth.regex (the sign-in is matched to the requests by user, means and ip)")
}
