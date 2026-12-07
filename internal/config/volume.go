package config

import "fmt"

// SourceVolumeDrop は source_volume_drop (ソースの日の量の急落。ADR 0109) の設定。
//
// 決定 (ADR 0109):
//   - sources は既定で空 (暗黙の既定を持たない。ADR 0014)。雛形も空で書く (雛形はソースの一覧を知らない)
//   - 判定だけのパラメータで、日の値 (lines_total・lines_hours) はソースによらず残すので、収集の条件ではない (overrides で変えられる。
//     ただし sources の名前は全部のチェックで共通の収集の条件なので、overrides では変えられない)
//   - 閾値は暫定の値。試験環境と利用者のアカウントで 2 週間動かして見直す
type SourceVolumeDrop struct {
	// Sources は量を見る cloudwatch-logs のソース。空なら何もしない。
	Sources []string `yaml:"sources"`
	// BaselineDays は直近の平常帯 (中央値) の日数。
	BaselineDays int `yaml:"baseline_days"`
	// WeekdayWeeks は同じ曜日の平常帯 (中央値) の週の数。
	WeekdayWeeks int `yaml:"weekday_weeks"`
	// MinWeekdayPoints は同じ曜日の平常帯を使うのに要る、読み終えた同じ曜日の日の数。足りなければ直近の平常帯だけと比べる。
	MinWeekdayPoints int `yaml:"min_weekday_points"`
	// DropRatio は、行の数が平常帯のこの割合以下で medium。
	DropRatio float64 `yaml:"drop_ratio"`
	// StopRatio は、行の数が平常帯のこの割合以下で high (止まった)。DropRatio より小さい。
	StopRatio float64 `yaml:"stop_ratio"`
	// MinLines は、平常帯の行の数がこれ未満のソースを判定しない (少ないソースの割合は揺れで大きく動く)。
	MinLines int `yaml:"min_lines"`
}

// VolumeMinBaselineDays は止まった (high) を判定し始める、読み終えた日の数。VolumeFullBaselineDays は medium も判定し始める日の数 (ADR 0109 の 4 節)。
const (
	VolumeMinBaselineDays  = 3
	VolumeFullBaselineDays = 7
)

// Covers はソース id の量を見るか。
func (v SourceVolumeDrop) Covers(id string) bool { return containsString(v.Sources, id) }

func (v *SourceVolumeDrop) applyDefaults() {
	setInt(&v.BaselineDays, 14)
	setInt(&v.WeekdayWeeks, 4)
	setInt(&v.MinWeekdayPoints, 2)
	setFloat(&v.DropRatio, 0.3)
	setFloat(&v.StopRatio, 0.05)
	setInt(&v.MinLines, 1000)
}

func (v SourceVolumeDrop) validate() error {
	if v.BaselineDays < VolumeFullBaselineDays || v.BaselineDays > 60 {
		return fmt.Errorf("baseline_days must be %d to 60 (got %d)", VolumeFullBaselineDays, v.BaselineDays)
	}
	if v.WeekdayWeeks < 1 || v.WeekdayWeeks > 8 {
		return fmt.Errorf("weekday_weeks must be 1 to 8 (got %d)", v.WeekdayWeeks)
	}
	if v.MinWeekdayPoints < 1 || v.MinWeekdayPoints > v.WeekdayWeeks {
		return fmt.Errorf("min_weekday_points must be 1 to weekday_weeks (%d) (got %d)", v.WeekdayWeeks, v.MinWeekdayPoints)
	}
	if !(v.DropRatio > 0 && v.DropRatio < 1) {
		return fmt.Errorf("drop_ratio must be greater than 0 and less than 1 (got %v)", v.DropRatio)
	}
	if !(v.StopRatio >= 0 && v.StopRatio < v.DropRatio) {
		return fmt.Errorf("stop_ratio must be 0 or more and less than drop_ratio (%v) (got %v)", v.DropRatio, v.StopRatio)
	}
	if v.MinLines < 0 {
		return fmt.Errorf("min_lines must be 0 or more (got %d)", v.MinLines)
	}
	return nil
}

// validateVolumeSources は source_volume_drop.sources が cloudwatch-logs のソースかを確かめる。
func (c *Config) validateVolumeSources() error {
	byID := map[string]Source{}
	for _, s := range c.Sources {
		byID[s.ID] = s
	}
	seen := map[string]bool{}
	for _, id := range c.Checks.SourceVolumeDrop.Sources {
		if seen[id] {
			return fmt.Errorf("config: checks: source_volume_drop: sources: %q is listed twice", id)
		}
		seen[id] = true
		s, ok := byID[id]
		if !ok {
			return fmt.Errorf("config: checks: source_volume_drop: sources: source %q is not defined", id)
		}
		if s.Kind != KindCloudWatchLogs {
			return fmt.Errorf("config: checks: source_volume_drop: sources: source %q must be a cloudwatch-logs source (the daily line count is read from Logs Insights)", id)
		}
	}
	return nil
}
