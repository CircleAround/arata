package config

import "fmt"

// LoginSignupStop は login_signup_stop (ログイン・登録が止まったことを知らせる。ADR 0148) の設定。
//
// 決定 (ADR 0148 の 7 節・8 節):
//   - 今は段 1 で、部品ごとの成功の数を日の値に残すだけ。チェックはまだ無く、プロファイルの checks にも書かない。判定の項目 (閾値など) は、判定を足す段で一緒に足す
//     (書いても効かない項目を作らない)。judge は false だけを受ける
//   - 値は、クエリ A・B の部品の行から作る。どちらも流していないソースは誤りにする (黙ってクエリを増やさない・書いたのに黙って残らない、を作らない)
//   - ソースの一覧は既定で空 (暗黙の既定を持たない。ADR 0014)
type LoginSignupStop struct {
	LoginSources  []string `yaml:"login_sources" unset:"残さない" desc:"ログインの成功の数を、部品 (1 時間か 15 分) ごと・手段ごとに残すソースの id。user_inactive_access・user_multi_source・trap_hit のどれかの sources に書いてあり、request.user_id が user_state を、request.auth が auth_kind と auth_id を取り出すものだけ。クエリは増えない。集計条件"`
	SignupSources []string `yaml:"signup_sources" unset:"残さない" desc:"登録の成功の数を、部品ごとに残すソースの id。signup_burst.path_sources に書いたソースか、利用者の要求を読むソース (signup_burst・user_inactive_access・user_multi_source・trap_hit の sources) で request.signup を書いたものだけ。クエリは増えない。集計条件"`
	Judge         bool     `yaml:"judge" unset:"値を残すだけ" template:"false" desc:"止まり・急な減りを判定して知らせるか。判定はまだ無く、false だけ書ける (値を貯めてから、判定を別に足す)"`
}

// CoversLogin・CoversSignup はソース id の、ログイン・登録の成功の数を残すか。
func (l LoginSignupStop) CoversLogin(id string) bool  { return containsString(l.LoginSources, id) }
func (l LoginSignupStop) CoversSignup(id string) bool { return containsString(l.SignupSources, id) }

func (l LoginSignupStop) validate() error {
	if l.Judge {
		return fmt.Errorf("judge: true is not available yet: this version only keeps the counts (write judge: false)")
	}
	for _, x := range []struct {
		name string
		ids  []string
	}{{"login_sources", l.LoginSources}, {"signup_sources", l.SignupSources}} {
		seen := map[string]bool{}
		for _, id := range x.ids {
			if seen[id] {
				return fmt.Errorf("%s: %q is listed twice", x.name, id)
			}
			seen[id] = true
		}
	}
	return nil
}

// validateLoginSignupStop は、書いたソースの成功の数を、今流しているクエリ A・B から作れるかを確かめる。
func (c *Config) validateLoginSignupStop() error {
	l := c.Checks.LoginSignupStop
	byID := map[string]Source{}
	for _, s := range c.Sources {
		byID[s.ID] = s
	}
	const activity = "user_inactive_access.sources (or user_multi_source.sources, trap_hit.sources)"
	for _, id := range l.LoginSources {
		s, ok := byID[id]
		if !ok {
			return fmt.Errorf("login_signup_stop: login_sources: source %q is not defined", id)
		}
		if !c.Checks.ActivitySource(id) || s.Request == nil {
			return fmt.Errorf("login_signup_stop: login_sources: source %q must also be in %s: the sign-ins are read by the user_activity query; no query is added", id, activity)
		}
		users, uerr := s.Request.UserGroups()
		auth, aerr := s.Request.AuthGroups()
		if uerr != nil || aerr != nil || !containsString(users, "user_state") || !containsString(auth, "auth_kind") || !containsString(auth, "auth_id") {
			return fmt.Errorf("login_signup_stop: login_sources: source %q must capture user_state in request.user_id and auth_kind and auth_id in request.auth (the successful sign-ins)", id)
		}
	}
	for _, id := range l.SignupSources {
		s, ok := byID[id]
		if !ok {
			return fmt.Errorf("login_signup_stop: signup_sources: source %q is not defined", id)
		}
		if c.Checks.SignupBurst.CountsPaths(id) {
			continue
		}
		if !c.Checks.SignupBurst.CountsLines(id) && !c.Checks.ActivitySource(id) || s.Request == nil {
			return fmt.Errorf("login_signup_stop: signup_sources: source %q must also be in signup_burst.sources, signup_burst.path_sources or %s: the sign-ups are read by their queries; no query is added", id, activity)
		}
		if s.Request.Signup == nil {
			return fmt.Errorf("login_signup_stop: signup_sources: source %q does not read the sign-up lines (write request.signup, or count by path with signup_burst.path_sources)", id)
		}
	}
	return nil
}
