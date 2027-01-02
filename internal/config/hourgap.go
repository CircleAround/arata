package config

import (
	"fmt"
	"time"
)

// SourceHourGap は source_hour_gap (読んだ部品ごとの数の欠け。ADR 0162) の設定。
//
// 決定 (ADR 0162):
//   - sources は既定で空 (暗黙の既定を持たない。ADR 0014)。雛形は all を書く
//   - 判定だけのパラメータ。材料 (部品ごとの数の日の値) はソースによらず残すので、収集の条件ではない
//   - 指摘にする最小の長さ (60 分)・止まったを high にする長さ (60 分)・間の「分からない」で切る長さ (12 時間)・始まりを遡る日数 (7 日) は定数
//   - 閾値は暫定の値 (実データの時ごとの揺れには当てていない)
type SourceHourGap struct {
	// Sources は欠けを見る cloudwatch-logs のソース。空なら何もしない。all は読み込みで、材料のありうるソースに広げる。
	Sources VolumeSources `yaml:"sources" unset:"何も見ない (チェックは skip する)" template:"all" desc:"欠けを見る cloudwatch-logs のソースの id (例 [prod-nginx-access])。all なら、時ごとの数が残りうるソース (collect: hourly か、形式が request_lines) を全部見る。空なら何も見ない。ログを引かず、ほかのチェックや取得の回が読んだ部品の数だけを比べる"`
	// BaselineDays は直近の平常 (同じ時刻の中央値) の日数。
	BaselineDays int `yaml:"baseline_days" default:"14" minimum:"@VolumeFullBaselineDays" maximum:"@maxVolumeBaselineDays" desc:"平常 (同じ時刻の部品の数の中央値) に使う直近の日数 (7〜60)。読み終えた、切れていない部品だけを数える"`
	// WeekdayWeeks は同じ曜日の平常の週の数。
	WeekdayWeeks int `yaml:"weekday_weeks" default:"4" minimum:"1" maximum:"@maxVolumeWeekdayWeeks" desc:"同じ曜日・同じ時刻の平常 (中央値) に使う週の数 (1〜8)。直近の平常と小さいほうで比べる"`
	// MinWeekdayPoints は同じ曜日の平常を使うのに要る点の数。
	MinWeekdayPoints int `yaml:"min_weekday_points" default:"2" minimum:"1" maximum:"@maxVolumeWeekdayWeeks" desc:"同じ曜日の平常を使うのに要る、同じ曜日・同じ時刻の部品の数。足りなければ直近の平常だけと比べる"`
	// MinBaselineDays は判定に要る、直近の平常の点の数。
	MinBaselineDays int `yaml:"min_baseline_days" default:"@DefaultHourGapMinBaselineDays" minimum:"@MinHourGapBaselineDays" maximum:"@maxVolumeBaselineDays" desc:"判定に要る、直近の平常に数えた日の数 (3〜baseline_days)。満たない部品は判定しない (平常の蓄積待ち)"`
	// DropRatio は、部品の数が平常のこの割合以下で「欠けた」。
	DropRatio float64 `yaml:"drop_ratio" default:"0.3" exclusiveMinimum:"0" exclusiveMaximum:"1" desc:"部品の数が平常のこの割合以下なら欠けた部品 (報告の coverage.hours_suspect に出る。合わせて 60 分以上で medium)"`
	// StopRatio は、部品の数が平常のこの割合以下で「止まった」。
	StopRatio float64 `yaml:"stop_ratio" default:"0.05" minimum:"0" exclusiveMaximum:"1" desc:"部品の数が平常のこの割合以下なら止まった部品 (合わせて 60 分以上で high)。drop_ratio より小さく"`
	// MinLines は、平常の 1 時間あたりの数がこれ未満の部品を判定しない。
	MinLines int `yaml:"min_lines" default:"@DefaultHourGapMinLines" minimum:"0" desc:"平常の数 (1 時間あたり。15 分の部品には 1/4 を当てる) がこれ未満の部品は判定しない (夜・元から少ないソース)"`
	// HighAfter は、ほかのソースが平常だった欠けた部品が、合わせてこの長さ以上で high。
	HighAfter string `yaml:"high_after" default:"@DefaultHourGapHighAfter" pattern:"@duration" desc:"欠けた部品のうち、同じ時刻にほかのソースが欠けていなかったものが、合わせてこの長さ以上で high (15 分の倍数で 1h〜48h)。比べるソースが無い設定では、止まらない減りは medium のまま"`
}

// source_hour_gap の既定値と定数 (ADR 0162)。
const (
	DefaultHourGapMinBaselineDays = 7
	MinHourGapBaselineDays        = 3
	DefaultHourGapMinLines        = 200
	DefaultHourGapHighAfter       = "2h"
	// HourGapMinMinutes は指摘にする、欠けた部品の合計の長さの下限 (分)。HourGapStopMinutes は止まった部品の合計がこれ以上で high。
	HourGapMinMinutes  = 60
	HourGapStopMinutes = 60
	// HourGapMaxUnknown は、欠けた部品の間の「分からない」がこれを超えたら別の欠けとして切る長さ。
	HourGapMaxUnknown = 12 * time.Hour
	// HourGapLookbackDays は、欠けの始まりを遡って探す日数 (評価する最初の日の前)。
	HourGapLookbackDays = 7

	minHourGapHighAfter = time.Hour
	maxHourGapHighAfter = 48 * time.Hour
)

// Covers はソース id の欠けを見るか。
func (g SourceHourGap) Covers(id string) bool { return containsString(g.Sources, id) }

// HighAfterDuration は high_after の長さ (検証の後に呼ぶ。読めなければ既定)。
func (g SourceHourGap) HighAfterDuration() time.Duration {
	if d, err := ParseDuration(g.HighAfter); err == nil && d > 0 {
		return d
	}
	d, _ := ParseDuration(DefaultHourGapHighAfter)
	return d
}

func (g *SourceHourGap) applyDefaults() {
	setInt(&g.BaselineDays, 14)
	setInt(&g.WeekdayWeeks, 4)
	setInt(&g.MinWeekdayPoints, 2)
	setInt(&g.MinBaselineDays, DefaultHourGapMinBaselineDays)
	setFloat(&g.DropRatio, 0.3)
	setFloat(&g.StopRatio, 0.05)
	setInt(&g.MinLines, DefaultHourGapMinLines)
	if g.HighAfter == "" {
		g.HighAfter = DefaultHourGapHighAfter
	}
}

func (g SourceHourGap) validate() error {
	if g.BaselineDays < VolumeFullBaselineDays || g.BaselineDays > maxVolumeBaselineDays {
		return fmt.Errorf("baseline_days must be %d to %d (got %d)", VolumeFullBaselineDays, maxVolumeBaselineDays, g.BaselineDays)
	}
	if g.WeekdayWeeks < 1 || g.WeekdayWeeks > maxVolumeWeekdayWeeks {
		return fmt.Errorf("weekday_weeks must be 1 to %d (got %d)", maxVolumeWeekdayWeeks, g.WeekdayWeeks)
	}
	if g.MinWeekdayPoints < 1 || g.MinWeekdayPoints > g.WeekdayWeeks {
		return fmt.Errorf("min_weekday_points must be 1 to weekday_weeks (%d) (got %d)", g.WeekdayWeeks, g.MinWeekdayPoints)
	}
	if g.MinBaselineDays < MinHourGapBaselineDays || g.MinBaselineDays > g.BaselineDays {
		return fmt.Errorf("min_baseline_days must be %d to baseline_days (%d) (got %d)", MinHourGapBaselineDays, g.BaselineDays, g.MinBaselineDays)
	}
	if !(g.DropRatio > 0 && g.DropRatio < 1) {
		return fmt.Errorf("drop_ratio must be greater than 0 and less than 1 (got %v)", g.DropRatio)
	}
	if !(g.StopRatio >= 0 && g.StopRatio < g.DropRatio) {
		return fmt.Errorf("stop_ratio must be 0 or more and less than drop_ratio (%v) (got %v)", g.DropRatio, g.StopRatio)
	}
	if g.MinLines < 0 {
		return fmt.Errorf("min_lines must be 0 or more (got %d)", g.MinLines)
	}
	if d, err := ParseDuration(g.HighAfter); err != nil || d < minHourGapHighAfter || d > maxHourGapHighAfter || d%(15*time.Minute) != 0 {
		return fmt.Errorf("high_after %q must be a multiple of 15m between 1h and 48h (e.g. 2h)", g.HighAfter)
	}
	return nil
}

// hourGapMaterial は、ソース s に部品ごとの数が残りうるか (collect: hourly の形式の 1 本目のクエリの部品か、request_lines の利用者の動きの部品。ADR 0162 の 2 節)。
// 決定: 設定だけで決める。request_lines のソースは、利用者の動きを読むチェックが無ければ材料が残らないが、それは run の coverage.notes が知らせる。
func hourGapMaterial(s Source) bool {
	return s.Kind == KindCloudWatchLogs && (s.CollectHourly() || s.Format == FormatRequestLines)
}

// expandHourGapSources は sources: all を、材料のありうる cloudwatch-logs のソースの id (設定の順) に広げる。all をほかの名前と混ぜたものは誤り。
func (c *Config) expandHourGapSources() error {
	g := &c.Checks.SourceHourGap
	if !g.Sources.All() {
		if containsString(g.Sources, VolumeSourcesAll) {
			return fmt.Errorf("config: checks: source_hour_gap: sources: write %s alone (not in a list with other ids)", VolumeSourcesAll)
		}
		return nil
	}
	ids := VolumeSources{}
	for _, s := range c.Sources {
		if hourGapMaterial(s) {
			ids = append(ids, s.ID)
		}
	}
	g.Sources = ids
	return nil
}

// HourGapNoMaterial は、sources: all と書いた設定で、部品ごとの数が残らないために外した cloudwatch-logs のソースの id (設定の順)。
func (c *Config) HourGapNoMaterial() []string {
	if !c.checksRaw.SourceHourGap.Sources.All() {
		return nil
	}
	var out []string
	for _, s := range c.Sources {
		if s.Kind == KindCloudWatchLogs && !hourGapMaterial(s) {
			out = append(out, s.ID)
		}
	}
	return out
}

// validateHourGapSources は source_hour_gap.sources が、部品ごとの数の残りうる cloudwatch-logs のソースかを確かめる。
func (c *Config) validateHourGapSources() error {
	byID := map[string]Source{}
	for _, s := range c.Sources {
		byID[s.ID] = s
	}
	seen := map[string]bool{}
	for _, id := range c.Checks.SourceHourGap.Sources {
		if seen[id] {
			return fmt.Errorf("config: checks: source_hour_gap: sources: %q is listed twice", id)
		}
		seen[id] = true
		s, ok := byID[id]
		if !ok {
			return fmt.Errorf("config: checks: source_hour_gap: sources: source %q is not defined", id)
		}
		if s.Kind != KindCloudWatchLogs {
			return fmt.Errorf("config: checks: source_hour_gap: sources: source %q must be a cloudwatch-logs source", id)
		}
		if !hourGapMaterial(s) {
			return fmt.Errorf("config: checks: source_hour_gap: sources: source %q keeps no per-hour counts: it needs collect: hourly, or format request_lines (read by a user-activity check)", id)
		}
	}
	return nil
}
