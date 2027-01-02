package config

import (
	"fmt"

	"gopkg.in/yaml.v3"
)

// SourceVolumeDrop は source_volume_drop (ソースの日の量の急落。ADR 0109) の設定。
//
// 決定 (ADR 0109):
//   - sources は既定で空 (暗黙の既定を持たない。ADR 0014)。雛形は all を書く (ADR 0135。以前は空で書いていた)
//   - 判定だけのパラメータで、日の値 (lines_total・lines_hours) はソースによらず残すので、収集の条件ではない (sources の名前は全部のチェックで共通の収集の条件)
//   - 閾値は暫定の値。試験環境と利用者のアカウントで 2 週間動かして見直す
//
// 決定 (ADR 0135 の 1 節): sources に all と書けば、設定の cloudwatch-logs のソースを全部見る (読み込みで一覧に広げる)。
// 書いた物だけが動く (ADR 0014) はそのまま (書かなければ何も見ない)。雛形は all を書く
type SourceVolumeDrop struct {
	// Sources は量を見る cloudwatch-logs のソース。空なら何もしない。all は読み込みで全部の cloudwatch-logs のソースに広げる。
	Sources VolumeSources `yaml:"sources" unset:"何も見ない (チェックは skip する)" template:"all" desc:"量を見る cloudwatch-logs のソースの id (例 [prod-nginx-access])。all なら設定の cloudwatch-logs のソースを全部見る。空なら何も見ない。24h 以下の窓のプロファイルが形式を読むソースだけが判定できる (読まないソースは config check と run が warn。ADR 0135)。集計条件"`
	// BaselineDays は直近の平常帯 (中央値) の日数。
	BaselineDays int `yaml:"baseline_days" default:"14" minimum:"@VolumeFullBaselineDays" maximum:"@maxVolumeBaselineDays" desc:"平常帯 (中央値) に使う直近の日数 (7〜60)。読み終えた日だけを数える"`
	// WeekdayWeeks は同じ曜日の平常帯 (中央値) の週の数。
	WeekdayWeeks int `yaml:"weekday_weeks" default:"4" minimum:"1" maximum:"@maxVolumeWeekdayWeeks" desc:"同じ曜日の平常帯 (中央値) に使う週の数 (1〜8)。直近の平常帯と小さいほうで比べる"`
	// MinWeekdayPoints は同じ曜日の平常帯を使うのに要る、読み終えた同じ曜日の日の数。足りなければ直近の平常帯だけと比べる。
	MinWeekdayPoints int `yaml:"min_weekday_points" default:"2" minimum:"1" maximum:"@maxVolumeWeekdayWeeks" desc:"同じ曜日の平常帯を使うのに要る、読み終えた同じ曜日の日の数。足りなければ直近の平常帯だけと比べる"`
	// DropRatio は、行の数が平常帯のこの割合以下で medium。
	DropRatio float64 `yaml:"drop_ratio" default:"0.3" exclusiveMinimum:"0" exclusiveMaximum:"1" desc:"行の数が平常帯のこの割合以下で medium (大きく減った)"`
	// StopRatio は、行の数が平常帯のこの割合以下で high (止まった)。DropRatio より小さい。
	StopRatio float64 `yaml:"stop_ratio" default:"0.05" minimum:"0" exclusiveMaximum:"1" desc:"行の数が平常帯のこの割合以下で high (止まった)。drop_ratio より小さく"`
	// MinLines は、平常帯の行の数がこれ未満のソースを判定しない (少ないソースの割合は揺れで大きく動く)。
	MinLines int `yaml:"min_lines" default:"1000" minimum:"0" desc:"平常帯の行の数がこれ未満のソースは判定しない (少ないソースの割合は揺れで大きく動く)"`
	// RiseRatio は、行の数が平常帯 (直近と同じ曜日の中央値の大きいほう) のこの倍率以上で medium (急増)。0 なら見ない。
	RiseRatio float64 `yaml:"rise_ratio" unset:"増える方を見ない (減る方だけ)" template:"5" minimum:"0" maximum:"@maxVolumeRiseRatio" desc:"行の数が平常帯 (直近と同じ曜日の中央値の大きいほう) のこの倍率以上で medium (急増。攻撃・ボット・消し忘れたデバッグのログ)。2〜1000。high にはしない。平常帯が 7 日に満たない間と min_lines 未満のソースは見ない"`
}

// VolumeSourcesAll は source_volume_drop.sources に書ける、全部の cloudwatch-logs のソースを表す値 (ADR 0135)。
const VolumeSourcesAll = "all"

// VolumeSources は source_volume_drop.sources と source_hour_gap.sources (ADR 0162) の値。ソースの id の一覧か、all の 1 語 (YAML のスカラー)。
// all は読み込みの間だけ [all] で持ち、Config の読み込みが cloudwatch-logs のソースの一覧に広げる。
type VolumeSources []string

// UnmarshalYAML は一覧と、スカラーの all を受け取る。
func (v *VolumeSources) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode && n.Tag != "!!null" {
		if n.Value != VolumeSourcesAll {
			return fmt.Errorf("line %d: source_volume_drop / source_hour_gap: sources must be a list of source ids or %s (got %q)", n.Line, VolumeSourcesAll, n.Value)
		}
		*v = VolumeSources{VolumeSourcesAll}
		return nil
	}
	var ids []string
	if err := n.Decode(&ids); err != nil {
		return err
	}
	*v = ids
	return nil
}

// MarshalYAML は [all] をスカラーの all に戻す (雛形の出力)。
func (v VolumeSources) MarshalYAML() (any, error) {
	if v.All() {
		return VolumeSourcesAll, nil
	}
	return []string(v), nil
}

// All は all と書いたまま (広げる前) か。
func (v VolumeSources) All() bool { return len(v) == 1 && v[0] == VolumeSourcesAll }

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
	if v.BaselineDays < VolumeFullBaselineDays || v.BaselineDays > maxVolumeBaselineDays {
		return fmt.Errorf("baseline_days must be %d to %d (got %d)", VolumeFullBaselineDays, maxVolumeBaselineDays, v.BaselineDays)
	}
	if v.WeekdayWeeks < 1 || v.WeekdayWeeks > maxVolumeWeekdayWeeks {
		return fmt.Errorf("weekday_weeks must be 1 to %d (got %d)", maxVolumeWeekdayWeeks, v.WeekdayWeeks)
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
	if v.RiseRatio != 0 && !(v.RiseRatio >= minVolumeRiseRatio && v.RiseRatio <= maxVolumeRiseRatio) {
		return fmt.Errorf("rise_ratio must be %v to %v, or left out (got %v)", minVolumeRiseRatio, maxVolumeRiseRatio, v.RiseRatio)
	}
	if v.MinLines < 0 {
		return fmt.Errorf("min_lines must be 0 or more (got %d)", v.MinLines)
	}
	return nil
}

// expandVolumeSources は sources: all を、設定の cloudwatch-logs のソースの id (設定の順) に広げる (ADR 0135)。
// all をほかの名前と混ぜたものは誤り。
func (c *Config) expandVolumeSources() error {
	v := &c.Checks.SourceVolumeDrop
	if !v.Sources.All() {
		if containsString(v.Sources, VolumeSourcesAll) {
			return fmt.Errorf("config: checks: source_volume_drop: sources: write %s alone (not in a list with other ids)", VolumeSourcesAll)
		}
		return nil
	}
	ids := VolumeSources{}
	for _, s := range c.Sources {
		if s.Kind == KindCloudWatchLogs {
			ids = append(ids, s.ID)
		}
	}
	v.Sources = ids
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
