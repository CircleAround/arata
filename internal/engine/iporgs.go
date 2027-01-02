package engine

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/checks"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/hosting"
	"github.com/CircleAround/arata/internal/iporgs"
	"github.com/CircleAround/arata/internal/report/schema"
)

// LoadIPOrgs は設定の ip_orgs (組織と国の表。ADR 0129) を読む。書いていなければ nil。読めない・形が違う・版の月が now の月より先ならエラー。
// 決定: run はこのエラーで止めない (user_multi_source を今までの判定に倒し、警告を出す)。この表は high を絞るためだけに使い、無ければ重いほうに戻るので、
// 監査の全部を止めるより安全。config check と doctor は ng にする。
func LoadIPOrgs(cfg *config.Config, now time.Time) (*iporgs.Table, error) {
	if cfg.IPOrgs == "" {
		return nil, nil
	}
	f, err := os.Open(cfg.IPOrgs)
	if err != nil {
		return nil, fmt.Errorf("ip_orgs: %w (make it with arata iporgs build, or remove ip_orgs from the config)", err)
	}
	defer f.Close()
	t, err := iporgs.Parse(f)
	if err != nil {
		return nil, err
	}
	if t.Month().After(now) {
		return nil, errors.New("ip_orgs: the month of the table is in the future")
	}
	return t, nil
}

// loadOrgs は、プロファイルで組織と国の判定 (user_multi_source) ・user_watch・login_followup・signup_burst.total_surge.countries を使うときだけ表を読む (25MB ある)。1 つの Engine で 1 度だけ。
func (e *Engine) loadOrgs(profileName string) (*iporgs.Table, bool) {
	c := e.cfg.ChecksFor(profileName)
	if (!c.UserMultiSource.OriginEnabled() || len(c.UserMultiSource.Sources) == 0) && !c.UserWatch.Enabled() && !c.LoginFollowup.Enabled() && !surgeCountries(c) {
		return nil, false
	}
	return e.orgsTable()
}

// surgeCountries は、登録の全体の増えに国外の割合を添えるか (ADR 0179)。
func surgeCountries(c config.Checks) bool {
	return c.SignupBurst.TotalSurge != nil && len(c.SignupBurst.TotalSurge.Countries) > 0
}

// orgsTable は組織と国の表を 1 度だけ読む (書いていなければ nil)。
func (e *Engine) orgsTable() (*iporgs.Table, bool) {
	if e.cfg.IPOrgs == "" {
		return nil, false
	}
	e.orgsOnce.Do(func() {
		t, err := LoadIPOrgs(e.cfg, e.deps.Now())
		if err != nil {
			e.orgsUnreadable = true
			e.log.Warn("cannot read ip_orgs; user_multi_source keeps its previous severity (high is not narrowed by company and country), and user_watch and signup_burst.total_surge cannot tell foreign sources", "code", CodeIPOrgsUnreadable, "path", e.cfg.IPOrgs, "error", err.Error())
			return
		}
		e.orgs = t
	})
	return e.orgs, e.orgsUnreadable
}

// watchCountry は user_watch の収集が送り元の国を引く関数 (ADR 0144)。表が無い・読めなければ nil (送り元はどれも「分からない」)。
func (e *Engine) watchCountry() func(netip.Addr) string {
	t, _ := e.orgsTable()
	if t == nil {
		return nil
	}
	return func(a netip.Addr) string {
		_, country := t.Lookup(a)
		return country
	}
}

// UserWatchNoOrgs は、user_watch を書いたのに国の表 (ip_orgs) が無いときの知らせ (無ければ空)。config check と doctor が warn で出す。
func UserWatchNoOrgs(cfg *config.Config) string {
	if cfg.IPOrgs != "" || !cfg.Checks.UserWatch.Enabled() {
		return ""
	}
	return "user_watch cannot tell foreign sources without ip_orgs (every source is counted as unknown, and foreign_severity never fires): make the table with arata iporgs build and write ip_orgs (arata help ai ip_orgs)"
}

// hostingList は埋め込んだホスティングの事業者の一覧 (ADR 0130)。読めなければ nil (user_multi_source が high のままにし、理由を coverage.notes に出す)。
func hostingList() *hosting.List {
	l, err := hosting.Load()
	if err != nil {
		return nil
	}
	return l
}

// IPOrgsSources は組織と国の表の、元の一覧ごとの版。nil なら nil。
func IPOrgsSources(t *iporgs.Table) []schema.IPOrgsSource {
	var out []schema.IPOrgsSource
	for _, s := range t.Sources() {
		out = append(out, schema.IPOrgsSource{Dataset: s.Dataset, Month: s.Month, File: s.File, SHA256: s.SHA256})
	}
	return out
}

// ipOrgs は設定の ip_orgs (ADR 0129) の行。組織と国の判定を使うプロファイルがあるか、ip_orgs を書いたときだけ出す。
func (d *doctor) ipOrgs() {
	row := func(status, code, detail string) {
		d.res.Rows = append(d.res.Rows, DoctorRow{Source: "-", Kind: "-", Item: "ip_orgs", Status: status, Code: code, Detail: detail})
	}
	used, limit := false, d.cfg.Checks.UserMultiSource.OriginMaxAgeDays()
	reg := checks.NewRegistryFor(d.cfg.Checks)
	for name, p := range d.cfg.Profiles {
		c := d.cfg.ChecksFor(name).UserMultiSource
		if !c.OriginEnabled() || len(c.Sources) == 0 || !contains(p.ExpandChecks(reg.Defaults()), "user_multi_source") {
			continue
		}
		if n := c.OriginMaxAgeDays(); !used || n < limit {
			limit = n
		}
		used = true
	}
	if s := UserWatchNoOrgs(d.cfg); s != "" {
		row(DoctorWarn, "", s)
	}
	switch {
	case d.cfg.IPOrgs == "" && !used:
		return
	case d.cfg.IPOrgs == "":
		row(DoctorWarn, "", "書いていない: user_multi_source の high_countries・high_orgs は効かず、今までの判定 (high) のまま。arata help ai ip_orgs の手順で表を作り、ip_orgs に書く")
		return
	}
	t, err := LoadIPOrgs(d.cfg, d.now)
	if err != nil {
		row(DoctorNG, CodeConfigInvalid, err.Error())
		return
	}
	age := checks.OriginAgeDays(t.Month(), d.now)
	month := "DB-IP Lite " + t.Month().Format("2006-01")
	var readers []string
	if d.cfg.Checks.UserWatch.Enabled() {
		readers = append(readers, "user_watch")
	}
	if surgeCountries(d.cfg.Checks) {
		readers = append(readers, "signup_burst")
	}
	if !used && len(readers) > 0 {
		// 国だけを引く使い方に期限は無い (古くても国を引く。判定を緩める向きの使い方ではない)
		if age > checks.OriginWarnDays {
			row(DoctorWarn, "", fmt.Sprintf("%s は %d 日たっている。%s が送り元の国を誤りうる。新しい版を取り込む (arata help ai ip_orgs)", month, age, strings.Join(readers, "・")))
		} else {
			row(DoctorOK, "", month)
		}
		return
	}
	switch {
	case age > limit:
		row(DoctorWarn, "", fmt.Sprintf("%s は期限 (origin_max_age %d 日) を過ぎた。user_multi_source は今までの判定 (high) に戻っている。新しい版を取り込む (arata help ai ip_orgs)", month, limit))
	case age > checks.OriginWarnDays:
		row(DoctorWarn, "", fmt.Sprintf("%s は、あと %d 日で期限 (origin_max_age %d 日) が切れ、user_multi_source は今までの判定 (high) に戻る。新しい版を取り込む (arata help ai ip_orgs)", month, limit-age, limit))
	default:
		row(DoctorOK, "", month)
	}
}
