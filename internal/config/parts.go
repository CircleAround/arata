package config

import (
	"fmt"
	"time"
)

// sources[].parts の値 (ADR 0101 の 1 節)。
const (
	PartsQuarter = "15m"
	PartsHour    = "1h"
)

// PartLength は時の部品 (Logs Insights のクエリごとに続きから読む部品。ADR 0065・0098 の 5 節) の長さ。
// parts: 15m なら 15 分、書かなければ (または 1h なら) 今までどおり 1 時間。
func (s Source) PartLength() time.Duration {
	if s.Parts == PartsQuarter {
		return 15 * time.Minute
	}
	return time.Hour
}

// validateParts は sources[].parts を確かめる。
//
// 決定 (ADR 0101 の 1 節): プロファイルではなくソースに書く (部品はソースごとに 1 本の続きで、daily と fast が同じ部品を読む)。
// 値は 15m と 1h だけ。暗黙の既定を変えない (書かなければ今と同じ 1 時間。ADR 0014)。
func (s *Source) validateParts() error {
	switch s.Parts {
	case "", PartsHour, PartsQuarter:
	default:
		return fmt.Errorf("parts %q: want %s or %s (or omit it for %s)", s.Parts, PartsQuarter, PartsHour, PartsHour)
	}
	if s.Parts != "" && s.Kind != KindCloudWatchLogs {
		return fmt.Errorf("parts is only for kind %s", KindCloudWatchLogs)
	}
	return nil
}
