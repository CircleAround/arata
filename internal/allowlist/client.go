package allowlist

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/ja4"
)

// ClientFingerprintEntry は client_fingerprints の 1 件。ブラウザ・アプリの UA を名乗る正規の道具 (表示の確かめの監視・社内の自動化) の JA4 (ADR 0100 の 4 節)。
//
// 決定 (ADR 0100 の 4 節の実装):
//   - JA4 と名乗りの系統の組で外す。families を省くと全部の系統 (同じ JA4 の道具が別の系統を名乗る誤報も外す)
//   - ja4 と note は必須。ja4 は JA4 の全体 (完全一致)、a 部と b 部 (`<a>_<b>`)、b 部だけ (`*_<b>`) (ADR 0100 の追記。束で数えるので外すのも束で)。expires は任意で、期限日の終わりまで有効 (ほかの節と同じ)
type ClientFingerprintEntry struct {
	JA4        string   `yaml:"ja4" desc:"JA4 の全体、a 部と b 部 (<a>_<b>)、b 部だけ ('*_<b>') のどれか" pattern:"@ja4" jsonschema:"required"`
	Families   []string `yaml:"families" desc:"外す名乗りの系統の名前 (設定の checks.client_mismatch.families の name)" unset:"すべての系統で外す" pattern:"@familyName"`
	Note       string   `yaml:"note" desc:"どの正規の道具か" jsonschema:"required"`
	ApprovedBy string   `yaml:"approved_by" desc:"承認した人 (短い名前。メールアドレスや氏名は書かない)" unset:"記録しない"`
	ApprovedAt string   `yaml:"approved_at" desc:"承認した日 (YYYY-MM-DD)。記録だけで、判定には使わない" unset:"記録しない"`
	Expires    string   `yaml:"expires" desc:"承認の期限 (YYYY-MM-DD。UTC のその日の終わりまで有効)。過ぎたらまた報告される" unset:"期限なし" pattern:"@date"`

	expires time.Time
}

var clientFamilyName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// Subject は項目の対象の表示 (client_fingerprint:<ja4>)。
func (e *ClientFingerprintEntry) Subject() string { return "client_fingerprint:" + e.JA4 }

func (e *ClientFingerprintEntry) active(at time.Time) bool {
	return e.expires.IsZero() || at.Before(e.expires)
}

func (e *ClientFingerprintEntry) validate() error {
	if !ja4.ValidPattern(e.JA4) {
		return fmt.Errorf("ja4 %q is not a JA4 fingerprint, its a and b parts, or its b part (e.g. t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb, t13d1516h2_aaaaaaaaaaaa, '*_aaaaaaaaaaaa')", e.JA4)
	}
	for _, f := range e.Families {
		if !clientFamilyName.MatchString(f) {
			return fmt.Errorf("families: %q is not a family name (checks.client_mismatch.families[].name)", f)
		}
	}
	if strings.TrimSpace(e.Note) == "" {
		return fmt.Errorf("note is required (which legitimate tool uses this fingerprint)")
	}
	if e.Expires != "" {
		t, err := time.Parse("2006-01-02", e.Expires)
		if err != nil {
			return fmt.Errorf("expires %q: want YYYY-MM-DD", e.Expires)
		}
		e.expires = t.Add(24 * time.Hour) // 期限日の終わりまで有効
	}
	return nil
}

// ClientFingerprintAllowed は、JA4 と名乗りの系統の組が、at の時点で期限内の client_fingerprints の項目にあるか。
func (l *List) ClientFingerprintAllowed(fp, family string, at time.Time) bool {
	for i := range l.ClientFingerprints {
		e := &l.ClientFingerprints[i]
		if ja4.MatchPattern(e.JA4, fp) && e.active(at) && (len(e.Families) == 0 || slices.Contains(e.Families, family)) {
			return true
		}
	}
	return false
}
