package config

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/CircleAround/arata/internal/allowlist"
)

// ExpectedLogRetention は defense_evasion の expected_log_retention の 1 件: ある主体が、あるロググループに付ける短い保持期間は想定済み、と書く
// (ADR 0026 の追記)。
//
// 決定 (ADR 0026 の追記):
//   - 3 つとも必須。全部合う PutRetentionPolicy だけを low に下げる (消さない)。1 つでも外れれば今までどおり
//   - log_group と principal の照合は allowlist の arn_pattern と同じ glob (allowlist.MatchPattern。`*` は `/` も含む任意の文字列、`?` は 1 文字)
//   - 実質すべてに当たる書き方 (log_group の `*`・`/*`、principal の `role/*`) は、条件を書いていないのと同じなので誤りにする
//   - 理由の欄は持たない (理由は YAML のコメントに書く)
type ExpectedLogRetention struct {
	// LogGroup はロググループ名の glob。
	LogGroup string `yaml:"log_group" jsonschema:"required" pattern:"@logGroupGlob" desc:"ロググループの名前の glob (例 /example-app/staging/*。* は / も含む)"`
	// Principal は主体の ARN か、allowlist の arn_pattern と同じ形の glob (アカウントは 12 桁で書く)。
	Principal string `yaml:"principal" jsonschema:"required" pattern:"@principalGlob" desc:"主体の ARN か、allowlist の arn_pattern と同じ形の glob (アカウントは 12 桁で書く)"`
	// MinDays は想定する保持期間の下限 (日)。これより短い保持は下げない。
	MinDays int `yaml:"min_days" jsonschema:"required" minimum:"1" desc:"想定する保持の期間の下限 (日)。これより短い保持は下げない。min_log_retention_days より小さく"`
}

const (
	// MaxExpectedLogRetention は expected_log_retention の件数の上限 (1 件ずつ人が確かめて書く一覧。多すぎる設定は書き間違いとみなす)。
	MaxExpectedLogRetention = 100
	// maxLogGroupLen は CloudWatch Logs のロググループ名の長さの上限。
	maxLogGroupLen = 512
)

var (
	// logGroupGlob はロググループ名に使える文字 (CloudWatch Logs の決まり) と、glob の `*`・`?`。
	logGroupGlob = regexp.MustCompile(`^[A-Za-z0-9_./#*?-]+$`)
	// principalGlob は IAM の ARN に使える文字と、glob の `*`・`?`。
	principalGlob = regexp.MustCompile(`^[A-Za-z0-9+=,.@_/:*?-]+$`)
	fixedPart     = regexp.MustCompile(`[A-Za-z0-9]`)
)

// Validate は 1 件の形を確かめる。floor は min_log_retention_days。
func (e ExpectedLogRetention) Validate(floor int) error {
	switch g := e.LogGroup; {
	case g == "":
		return fmt.Errorf("log_group is required (a log group name or a glob such as /example-app/staging/*)")
	case len(g) > maxLogGroupLen:
		return fmt.Errorf("log_group: at most %d bytes (got %d)", maxLogGroupLen, len(g))
	case !logGroupGlob.MatchString(g):
		return fmt.Errorf("log_group %q must be a log group name, not an ARN (letters, digits, _ - / . # and the wildcards * ?)", g)
	case !fixedPart.MatchString(g):
		return fmt.Errorf("log_group %q matches every log group: write a fixed part (e.g. /example-app/staging/*)", g)
	}
	p := e.Principal
	if p == "" {
		return fmt.Errorf("principal is required (an ARN or a glob such as arn:aws:iam::123456789012:role/example-*)")
	}
	if err := allowlist.CheckARNPattern(p); err != nil {
		return fmt.Errorf("principal (the same form as arn_pattern in allowlist.yaml): %w", err)
	}
	if !principalGlob.MatchString(p) {
		return fmt.Errorf("principal %q has a character that an ARN cannot have", p)
	}
	res := strings.SplitN(p, ":", 6)[5] // 形は CheckARNPattern が確かめた
	if strings.HasPrefix(res, "assumed-role/") {
		return fmt.Errorf("principal %q: findings show the role, not the session: write arn:aws:iam::<account>:role/<name> instead of assumed-role/", p)
	}
	if _, name, ok := strings.Cut(res, "/"); ok {
		res = name
	} else if strings.ContainsAny(res, "*?") {
		res = ""
	}
	if !fixedPart.MatchString(res) {
		return fmt.Errorf("principal %q matches every principal of the account: write a fixed part in the name", p)
	}
	if e.MinDays < 1 || e.MinDays >= floor {
		return fmt.Errorf("min_days must be >= 1 and less than min_log_retention_days (%d; a longer retention is not reported at all): got %d", floor, e.MinDays)
	}
	return nil
}

// validateExpectedLogRetention は expected_log_retention の全体を確かめる。
// 決定: 同じ log_group と principal の項目は、日数が違っても誤り (短い方だけが効き、長い方は意味を失う)。glob どうしの重なりは確かめない (先に書いた項目が当たる)。
func validateExpectedLogRetention(items []ExpectedLogRetention, floor int) error {
	if len(items) > MaxExpectedLogRetention {
		return fmt.Errorf("expected_log_retention: at most %d entries (got %d)", MaxExpectedLogRetention, len(items))
	}
	seen := map[[2]string]bool{}
	for i, e := range items {
		if err := e.Validate(floor); err != nil {
			return fmt.Errorf("expected_log_retention[%d]: %w", i, err)
		}
		k := [2]string{e.LogGroup, e.Principal}
		if seen[k] {
			return fmt.Errorf("expected_log_retention[%d]: log_group %s and principal %s are listed twice: keep only one", i, e.LogGroup, e.Principal)
		}
		seen[k] = true
	}
	return nil
}
