package engine

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/checks"
	"github.com/CircleAround/arata/internal/codes"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// CodeUserIPUnavailable は、チェックの読む利用者の ID と IP の組が無い日があった (警告。ADR 0131)。
const CodeUserIPUnavailable = codes.UserIPUnavailable

// userIPKeepFrom は組を残す最初の日 (今日 − retention.user_ip_days)。
func userIPKeepFrom(cfg *config.Config, now time.Time) string {
	return cwlogs.DayStart(now).AddDate(0, 0, -cfg.Retention.UserIPKeepDays()).Format(record.DateLayout)
}

// prepareUserIPs は、前の版が書いた組を移し、期限を過ぎた組を消す (ADR 0131)。収集・評価の前に呼ぶ。
// 決定: 移す前に収集すると、その日に記録の印が付いて前の版の分を移せなくなるので、失敗したら run を止める。
func (e *Engine) prepareUserIPs(ctx context.Context, now time.Time) error {
	if e.cfg.Retention.UserIPKeepDays() <= 0 {
		return nil // 検証を通していない設定 (テスト)。消す範囲が決まらない
	}
	e.userIPFrom = userIPKeepFrom(e.cfg, now)
	err := e.st.PrepareUserIPs(ctx, store.UserIPKeep{From: e.userIPFrom, PartsQuery: cwlogs.ActivityPartsQuery,
		PartsFrom: cwlogs.DayStart(now).AddDate(0, 0, -e.cfg.UserIPPartsDays()).Format(record.DateLayout)})
	if err != nil {
		return fmt.Errorf("user ID x IP pairs: %w", err)
	}
	return nil
}

// ingestUserIP は組を持つ日の値を書く。原本の JSONL には書かず、期限より前の日の分は捨てる (ADR 0131)。
func (e *Engine) ingestUserIP(ctx context.Context, m record.Metric) error {
	if m.Date < e.userIPFrom {
		return nil
	}
	return e.st.UpsertMetric(ctx, m)
}

// missingUserIPNotes は、チェック c の読む組が無い日の注記。
func missingUserIPNotes(ctx context.Context, q store.Query, c checks.Check, w collect.Window) ([]string, error) {
	missing, err := checks.FindMissingUserIPs(ctx, q, c, w)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, m := range missing {
		srcs := make([]string, 0, len(m.Days))
		for s := range m.Days {
			srcs = append(srcs, s)
		}
		sort.Strings(srcs)
		for _, s := range srcs {
			out = append(out, fmt.Sprintf("%s: %s の %s は、利用者の ID と IP の組の記録が無い (期限を過ぎた・原本だけから作り直した): %s", c.Name(), s, strings.Join(m.Days[s], ", "), m.Need.Effect))
		}
	}
	return out, nil
}

// warnMissingUserIPs は、組の無い日のあったチェックを WARN の 1 行にまとめる (ADR 0131)。終了コードは変えない。
func (e *Engine) warnMissingUserIPs(profileName string, names []string) {
	if len(names) == 0 {
		return
	}
	e.log.Warn("user ID x IP pairs are missing for some days in the window; checks that need them may miss findings or report a lower severity", "code", CodeUserIPUnavailable,
		"profile", profileName, "checks", names, "hint", "see coverage.notes in report.json; the pairs are kept for retention.user_ip_days and are not in raw, so rebuild --from-scratch starts without them")
}

// UserIPDaysNotice は、retention.user_ip_days を書いていない設定で、要る日数が既定より長いので延ばしたことの文 (延ばしていなければ空)。doctor と config check が出す。
func UserIPDaysNotice(cfg *config.Config) string {
	r := cfg.Retention
	if r.UserIPExtended == "" {
		return ""
	}
	return fmt.Sprintf("利用者の ID と IP の組を既定の %dd でなく %s 残す (%s)。設定に retention.user_ip_days: %s と書けばこの行は出ない。短くするには、その値を小さくする",
		config.DefaultUserIPDays, r.UserIPDaysRaw, r.UserIPExtended, r.UserIPDaysRaw)
}
