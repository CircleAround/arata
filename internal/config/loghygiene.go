package config

import (
	"fmt"
	"regexp"
	"strings"
)

// log_hygiene が数える種類 (checks.log_hygiene.kinds に書く名前。ADR 0050)。
const (
	HygieneSecretAWSAccessKey = "secret_aws_access_key" // #nosec G101 -- 種類の名前で、秘密の値ではない
	HygieneSecretSlackToken   = "secret_slack_token"    // #nosec G101 -- 種類の名前で、秘密の値ではない
	HygieneSecretPrivateKey   = "secret_private_key"    // #nosec G101 -- 種類の名前で、秘密の値ではない
	HygienePresignedLongTerm  = "presigned_url_long_term_key"
	HygienePresignedURL       = "presigned_url"
	HygieneUnfilteredParam    = "unfiltered_param"
	HygieneURLParam           = "url_param" // URL のクエリに残った項目 (ADR 0114)
	HygieneDebugSQL           = "debug_sql"
)

// hygieneKinds は種類の決まった順 (クエリの条件と finding の並び)。
var hygieneKinds = []string{HygieneSecretAWSAccessKey, HygieneSecretSlackToken, HygieneSecretPrivateKey, HygienePresignedLongTerm, HygienePresignedURL,
	HygieneUnfilteredParam, HygieneURLParam, HygieneDebugSQL}

// LogHygieneKinds は log_hygiene の種類の名前 (決まった順)。
func LogHygieneKinds() []string { return append([]string(nil), hygieneKinds...) }

// 項目名の上限 (ADR 0050)。
const (
	MaxHygieneParamFields   = 32
	MaxHygieneParamFieldLen = 64
)

// LogHygiene は log_hygiene の設定 (ADR 0050)。
//
// 決定 (ADR 0014): 既定は 4 つとも空。見るロググループ・種類・項目名は利用者が書いたものだけで、空なら何も読まない。
// 4 つとも収集の条件 (スナップショットは全プロファイルで共有) なので、overrides では変えられない (CollectionParams)。
type LogHygiene struct {
	// Sources は見る cloudwatch-logs のソースの id。
	Sources []string `yaml:"sources" unset:"何も読まない" desc:"見る cloudwatch-logs のソースの id (例 [app_prod])。空なら何も読まない。weekly の run ごとに 1 本、種類ごとの行数だけを数える。集計条件"`
	// Kinds は数える種類 (LogHygieneKinds の名前)。
	Kinds []string `yaml:"kinds" jsonschema:"enum=@hygieneKinds" unset:"何も数えない" desc:"数える種類: secret_aws_access_key / secret_slack_token / secret_private_key / presigned_url_long_term_key / presigned_url / unfiltered_param / url_param / debug_sql。集計条件"`
	// ParamFields は unfiltered_param が見る送信項目の名前 (1〜64 字の英数字・`_`・`-`、32 個まで)。
	ParamFields []string `yaml:"param_fields" unset:"kinds に unfiltered_param があれば誤り (必須)" pattern:"@hygieneParamField" maxItems:"@MaxHygieneParamFields" desc:"unfiltered_param が見る送信項目の名前 (例 [name, address, tel]。1〜64 字の英数字・_・-、32 個まで)。集計条件"`
	// URLParamFields は url_param が見る URL のクエリの項目の名前 (形と数の規則は ParamFields と同じ。ADR 0114)。
	URLParamFields []string `yaml:"url_param_fields" unset:"kinds に url_param があれば誤り (必須)" pattern:"@hygieneParamField" maxItems:"@MaxHygieneParamFields" desc:"url_param が見る URL のクエリの項目の名前 (例 [reset_password_token]。?名前=値 の値が空でない行を数える。値は読まない。形と数は param_fields と同じ)。集計条件"`
}

// Covers はソース id を log_hygiene が読むか (sources にあり、kinds が空でない)。
func (h LogHygiene) Covers(id string) bool {
	return len(h.Kinds) > 0 && contains(h.Sources, id)
}

// HasKind は種類 kind を数えるか。
func (h LogHygiene) HasKind(kind string) bool { return contains(h.Kinds, kind) }

// ValidHygieneParamField は項目名が形の規則 (1〜64 字の英数字・`_`・`-`) どおりか。
// 決定 (ADR 0050): 項目名は Insights の正規表現に入る。形をここで絞り、クエリの組み立てでも文字どおりにする (二重の守り)。
func ValidHygieneParamField(s string) bool { return hygieneParamField.MatchString(s) }

var hygieneParamField = regexp.MustCompile(fmt.Sprintf(`^[0-9A-Za-z_-]{1,%d}$`, MaxHygieneParamFieldLen))

// validate は種類と項目名を確かめる (ソースの id は Config.validateLogHygiene)。
//
// 決定: `unfiltered_param` を書いて param_fields が空、またはその逆は CONFIG_INVALID にする。前者は何も数えないのに「0 件」に見え、
// 後者は書いた項目名が見られていないのに見ているように読める。
func (h LogHygiene) validate() error {
	if d := duplicate(h.Kinds); d != "" {
		return fmt.Errorf("kinds: duplicate %q", d)
	}
	for _, k := range h.Kinds {
		if !contains(hygieneKinds, k) {
			return fmt.Errorf("kinds: unknown kind %q (want %s)", k, strings.Join(hygieneKinds, ", "))
		}
	}
	if err := validateFieldNames("param_fields", h.ParamFields); err != nil {
		return err
	}
	if err := validateFieldNames("url_param_fields", h.URLParamFields); err != nil {
		return err
	}
	if err := pairedFields(HygieneUnfilteredParam, "param_fields", h.HasKind(HygieneUnfilteredParam), len(h.ParamFields)); err != nil {
		return err
	}
	// 決定 (ADR 0114): url_param も同じ。種類と url_param_fields は両方書くか、両方書かないか
	if err := pairedFields(HygieneURLParam, "url_param_fields", h.HasKind(HygieneURLParam), len(h.URLParamFields)); err != nil {
		return err
	}
	return nil
}

// validateFieldNames は項目名の並び (param_fields・url_param_fields) の数・形・重複を確かめる。
func validateFieldNames(key string, names []string) error {
	if len(names) > MaxHygieneParamFields {
		return fmt.Errorf("%s: %d names; at most %d", key, len(names), MaxHygieneParamFields)
	}
	for _, f := range names {
		if !ValidHygieneParamField(f) {
			return fmt.Errorf("%s: %q must be 1-%d characters of letters, digits, _ and -", key, f, MaxHygieneParamFieldLen)
		}
	}
	if d := duplicate(names); d != "" {
		return fmt.Errorf("%s: duplicate %q", key, d)
	}
	return nil
}

// pairedFields は、種類 kind と項目名の並び key の片方だけが書かれていればエラーにする。
func pairedFields(kind, key string, has bool, n int) error {
	switch {
	case has && n == 0:
		return fmt.Errorf("kinds has %s but %s is empty (it would count nothing)", kind, key)
	case !has && n > 0:
		return fmt.Errorf("%s is set but kinds does not have %s (the names would not be looked at)", key, kind)
	}
	return nil
}

// validateLogHygiene は log_hygiene.sources が cloudwatch-logs のソースの id かを確かめる。形式は問わない
// (text のほか、既存の形式のソースも書ける。ADR 0050)。
func (c *Config) validateLogHygiene() error {
	h := c.Checks.LogHygiene
	if d := duplicate(h.Sources); d != "" {
		return fmt.Errorf("sources: duplicate %q", d)
	}
	byID := map[string]Source{}
	for _, s := range c.Sources {
		byID[s.ID] = s
	}
	for _, id := range h.Sources {
		if s, ok := byID[id]; !ok || s.Kind != KindCloudWatchLogs {
			return fmt.Errorf("sources: %q must be the id of a %s source", id, KindCloudWatchLogs)
		}
	}
	return nil
}

// duplicate は l の中で 2 度出る最初の値 (無ければ "")。
func duplicate(l []string) string {
	seen := map[string]bool{}
	for _, s := range l {
		if seen[s] {
			return s
		}
		seen[s] = true
	}
	return ""
}
