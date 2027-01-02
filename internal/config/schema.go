package config

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"slices"

	"gopkg.in/yaml.v3"

	"github.com/CircleAround/arata/internal/jsonschema"
	"github.com/CircleAround/arata/internal/pathids"
)

// 設定 (arata.yaml) の JSON Schema の材料 (ADR 0137)。
//
// 項目の説明・既定値・範囲は、設定の型のタグに書く (書き方は internal/jsonschema の yaml.go)。雛形のコメントも同じ説明から作る。
// 検証が使う上限・形・語彙は、タグに `@名前` と書いて schemaValues から引く (検証と同じ定数。書き写しがずれない)。
// 項目どうしの規則 (どちらかが必須、min_baseline_days <= baseline_days など) は、スキーマに書かず config check だけが見る。

// 検証とスキーマが同じ値を使う上限 (ほかの上限は、それぞれの節のファイルにある)。
const (
	maxPort               = 65535
	maxPasswordLength     = 128 // IAM のパスワードポリシーの上限
	maxCostLookbackDays   = 90
	maxClientBaselineDays = 90
	maxFlowUpdateAttempts = 100
	maxSignupFollowDays   = 14
	maxVolumeBaselineDays = 60
	maxVolumeWeekdayWeeks = 8
	// minVolumeRiseRatio・maxVolumeRiseRatio は source_volume_drop.rise_ratio の範囲 (0 は書かないのと同じ)。
	minVolumeRiseRatio  = 2
	maxVolumeRiseRatio  = 1000
	durationPattern     = `^\+?([0-9]+d|(([0-9]+\.?[0-9]*|\.[0-9]+)(ns|us|µs|μs|ms|s|m|h))+)$`
	delayPattern        = `^([+-]?0|[+-]?0*d|[+-]?((([0-9]+\.?[0-9]*|\.[0-9]+)(ns|us|µs|μs|ms|s|m|h))+)|\+?[0-9]+d)$`
	storePattern        = `^(dir://|s3://[^/])`
	safeNamePattern     = `^[^/\\\x00]+$`
	auditAccountPattern = `^(none|[0-9]{12})$`
)

// ipListReasonNames は怪しい IP の一覧に載せる理由の名前 (ip_list.reasons のキー)。
var ipListReasonNames = []string{"waf_block", "probe", "sign_in_failure"}

// schemaValues はタグの `@名前` の引き先。正規表現は検証が使うものの文字列。
var schemaValues = func() map[string]any {
	kinds := []string{}
	for k := range SupportedKinds {
		kinds = append(kinds, k)
	}
	slices.Sort(kinds)
	yields := []string{}
	for _, l := range formatYields {
		yields = append(yields, l...)
	}
	slices.Sort(yields)
	m := map[string]any{
		"duration": durationPattern, "delay": delayPattern, "storeURL": storePattern, "sourceID": safeNamePattern, "auditAccount": auditAccountPattern,
		"sourceKinds": kinds, "formats": Formats(), "yields": slices.Compact(yields), "collectModes": []string{CollectHourlyMode}, "partLengths": []string{PartsQuarter, PartsHour},
		"methodViews": MethodViews, "MaxAbuseRows": MaxAbuseRows, "MaxSimpleRows": MaxSimpleRows, "MaxEndpointDefs": MaxEndpointDefs, "MaxEndpointDefMethods": MaxEndpointDefMethods,
		"MaxEndpointDefPaths": MaxEndpointDefPaths, "MaxEndpointGroupNames": MaxEndpointGroupNames,
		"userIDFrom": []string{UserIDFromNone, UserIDFromAppLine, UserIDFromDebugSQL}, "familyKinds": []string{FamilyApp, FamilyBrowser}, "hygieneKinds": hygieneKinds,
		"ipListReasons": ipListReasonNames, "WAFChangeSeverities": WAFChangeSeverities, "ProbeHitSeverities": ProbeHitSeverities, "MinSeverities": MinSeverities, "ProfileRecords": ProfileRecords, "ReloginVia": ReloginVia,
		"DefaultComputeAPIs": DefaultComputeAPIs, "DefaultDeniedErrorCodes": DefaultDeniedErrorCodes, "DefaultExpectedCompleteRate": DefaultExpectedCompleteRate, "DefaultExpectedMatchRate": DefaultExpectedMatchRate,
		"DefaultIgnoreEventSources": DefaultIgnoreEventSources, "DefaultProbePathPrefix": DefaultProbePathPrefix, "DefaultProbeStatuses": DefaultProbeStatuses, "DefaultRateLimitedStatuses": DefaultRateLimitedStatuses,
		"DefaultRatePathGroups": DefaultRatePathGroups, "DefaultRegion": DefaultRegion, "DefaultSensitivePorts": DefaultSensitivePorts, "DefaultSignInFailures": DefaultSignInFailures,
		"MaxAfterResetEndpoints": MaxAfterResetEndpoints, "MinContentionIPv4": MinContentionIPv4, "MaxContentionIPv4": MaxContentionIPv4, "MinContentionIPv6": MinContentionIPv6, "MaxContentionIPv6": MaxContentionIPv6,
		"MaxSurgeBaselineDays": MaxSurgeBaselineDays, "MaxSurgeFactor": MaxSurgeFactor, "MaxSurgeMin": MaxSurgeMin, "MaxClientExcludes": MaxClientExcludes,
		"MaxClientFamilies": MaxClientFamilies, "MaxClientIPLookups": MaxClientIPLookups, "MaxDeniedBaselineDays": MaxDeniedBaselineDays, "MaxDeniedGroupPaths": MaxDeniedGroupPaths,
		"MaxDeniedGroups": MaxDeniedGroups, "MaxDestOps": MaxDestOps, "MaxDormantDays": MaxDormantDays, "MaxEndpointMethods": MaxEndpointMethods,
		"MaxExpectedLogRetention": MaxExpectedLogRetention, "MaxFormats": pathids.MaxFormats, "MaxHygieneParamFields": MaxHygieneParamFields, "MaxIntendedBlockPaths": MaxIntendedBlockPaths,
		"MaxListedQueries": MaxListedQueries, "MaxLoginWAFRiskLabels": MaxLoginWAFRiskLabels, "MaxLoginsPerDayLimit": MaxLoginsPerDayLimit, "LoginAccountUpdateSeverities": LoginAccountUpdateSeverities,
		"MaxMaxSegments": pathids.MaxMaxSegments, "MaxPassedExempt": MaxPassedExempt, "MaxRejectedPaths": MaxRejectedPaths,
		"MaxRequestLines": MaxRequestLines, "MaxResetEndpoints": MaxResetEndpoints, "MaxSegmentRules": pathids.MaxSegmentRules, "MaxSignupWAFRiskLabels": MaxSignupWAFRiskLabels,
		"MaxTemplates": pathids.MaxTemplates, "MaxTrapNames": MaxTrapNames, "MaxUserStoreTop": MaxUserStoreTop, "MaxUserWindowDays": MaxUserWindowDays,
		"MaxWAFManagedLabels": MaxWAFManagedLabels, "MaxWAFPaths": MaxWAFPaths, "MultiSourceStoreMin": MultiSourceStoreMin, "PartsHour": PartsHour,
		"RecommendedWAFLabels": RecommendedWAFLabels, "VolumeFullBaselineDays": VolumeFullBaselineDays, "maxClientBaselineDays": maxClientBaselineDays, "maxCostLookbackDays": maxCostLookbackDays,
		"maxDestThreshold": maxDestThreshold, "maxFlowUpdateAttempts": maxFlowUpdateAttempts, "maxPasswordLength": maxPasswordLength, "maxPort": maxPort,
		"maxSignupFollowDays": maxSignupFollowDays, "maxVolumeBaselineDays": maxVolumeBaselineDays, "maxVolumeWeekdayWeeks": maxVolumeWeekdayWeeks, "maxVolumeRiseRatio": maxVolumeRiseRatio, "maxWide": maxWide,
		"originMaxAgeDefault": originMaxAgeDefault, "MaxWAFRuleShiftRules": MaxWAFRuleShiftRules, "WAFRuleShiftDirections": WAFRuleShiftDirections, "WAFRuleShiftSeverities": WAFRuleShiftSeverities, "ErrorSpikeSeverities": ErrorSpikeSeverities,
		"MaxWAFRuleExpectRules": MaxWAFRuleExpectRules, "MaxWAFRuleExpectMustStop": MaxWAFRuleExpectMustStop, "MaxWAFExpectItems": MaxWAFExpectItems,
		"MaxWAFCollateralEndpoints": MaxWAFCollateralEndpoints, "MaxWAFCollateralSignedInSources": MaxWAFCollateralSignedInSources, "MaxWAFCollateralLookbackDays": MaxWAFCollateralLookbackDays, "WAFCollateralAbsents": WAFCollateralAbsents, "MaxWAFCollateralLines": MaxWAFCollateralLines, "MaxWAFCollateralRules": MaxWAFCollateralRules, "MaxWAFCollateralExcludeRules": MaxWAFCollateralExcludeRules, "MaxWAFCollateralExcludePaths": MaxWAFCollateralExcludePaths, "DefaultCollateralExcludePaths": DefaultCollateralExcludePaths,
		"MaxWAFCollateralCountries": MaxWAFCollateralCountries, "WAFCollateralSeverities": WAFCollateralSeverities, "WAFCollateralMatches": WAFCollateralMatches,
		"MaxQueryIDs": MaxQueryIDs, "MaxUserWatchUsers": MaxUserWatchUsers, "MaxUserWatchCountries": MaxUserWatchCountries, "MaxUserWatchWAFActions": MaxUserWatchWAFActions, "UserWatchSeverities": UserWatchSeverities,
		"DefaultWriteRepeatSubjectMin": DefaultWriteRepeatSubjectMin, "DefaultWriteRepeatStoreMin": DefaultWriteRepeatStoreMin, "DefaultWriteRepeatBaselineDays": DefaultWriteRepeatBaselineDays,
		"DefaultWriteRepeatMinBaselineDays": DefaultWriteRepeatMinBaselineDays, "DefaultWriteRepeatMinCount": DefaultWriteRepeatMinCount, "DefaultWriteRepeatHighCount": DefaultWriteRepeatHighCount,
		"DefaultWriteRepeatFactor": DefaultWriteRepeatFactor, "DefaultWriteRepeatHighFactor": DefaultWriteRepeatHighFactor, "DefaultWriteRepeatScatterRatio": DefaultWriteRepeatScatterRatio,
		"DefaultWriteRepeatMinSubjects": DefaultWriteRepeatMinSubjects, "MaxWriteRepeatBaselineDays": MaxWriteRepeatBaselineDays, "MaxWriteRepeatOverrides": MaxWriteRepeatOverrides,
		"MaxWriteRepeatExempt": MaxWriteRepeatExempt, "DefaultLongActivityActiveWrites": DefaultLongActivityActiveWrites,
		"DefaultPaymentCompletedFactor": DefaultPaymentCompletedFactor, "MaxPaymentRows": MaxPaymentRows,
		"MaxActionSurgeRows": MaxActionSurgeRows, "MaxActionSurgeBaselineDays": MaxActionSurgeBaselineDays,
		"MaxHarvestCount": MaxHarvestCount, "MaxHarvestFactor": MaxHarvestFactor, "MaxHarvestBaselineDays": MaxHarvestBaselineDays,
		"MaxNewAccountRows": MaxNewAccountRows, "MaxNewAccountCount": MaxNewAccountCount, "MaxNewAccountSignups": MaxNewAccountSignups, "MaxSignupSurgeCount": MaxSignupSurgeCount, "MaxSignupSurgeFactor": MaxSignupSurgeFactor, "DefaultNewAccountFindings": DefaultNewAccountFindings, "MaxNewAccountFindings": MaxNewAccountFindings,
		"DefaultHourGapMinBaselineDays": DefaultHourGapMinBaselineDays, "MinHourGapBaselineDays": MinHourGapBaselineDays, "DefaultHourGapMinLines": DefaultHourGapMinLines, "DefaultHourGapHighAfter": DefaultHourGapHighAfter,
		"DefaultLongActivityMinHours": DefaultLongActivityMinHours, "MaxLongActivityMinHours": MaxLongActivityMinHours, "LoginFollowupMarks": LoginFollowupMarks, "MaxFollowupAlone": MaxFollowupAlone, "MaxFollowupProxyLabels": MaxFollowupProxyLabels, "LoginFollowupKnownSource": LoginFollowupKnownSource, "AfterResetKinds": AfterResetKinds,
		"MaxLoginFollowupHistoryDays": MaxLoginFollowupHistoryDays, "DefaultLoginFollowupSourcesPerUser": DefaultLoginFollowupSourcesPerUser,
		"MaxLoginFollowupSourcesPerUser": MaxLoginFollowupSourcesPerUser, "WriteSubjects": WriteSubjects, "DefaultWriteSubjects": DefaultWriteSubjects, "WriteRepeatMethods": WriteRepeatMethods,
	}
	for name, re := range map[string]*regexp.Regexp{
		"accountID": accountID, "bucketName": bucketName, "computeAPI": computeAPI, "apiNamePrefix": apiNamePrefix, "deniedGroupName": deniedGroupName, "queryParamName": queryParamName,
		"destOpPattern": destOpPattern, "endpointName": endpointName, "endpointDefName": endpointDefName, "exemptPath": exemptPath, "familyName": familyName,
		"httpMethod": httpMethod, "hygieneParamField": hygieneParamField, "intendedPath": intendedPath, "logGroupGlob": logGroupGlob,
		"orgID": orgID, "principalGlob": principalGlob, "requestLineName": requestLineName, "resourcePattern": resourcePattern,
		"stateValue": stateValue, "stripPathPrefix": stripPathPrefix, "trailPrefix": trailPrefix, "trapNamePattern": trapNamePattern,
		"wafLabelName": wafLabelName, "wafManagedLabelPattern": wafManagedLabelPattern, "wafPathPattern": wafPathPattern, "wafRuleName": wafRuleName,
		"wafRuleRef": wafRuleRef, "wafRuleShiftName": wafRuleShiftName, "wafRuleShiftDate": wafRuleShiftDate,
		"wafCollateralName": wafCollateralName, "wafCollateralCookie": wafCollateralCookie, "wafCollateralCountry": wafCollateralCountry,
		"userWatchUser": userWatchUser, "userWatchCountry": userWatchCountry, "userWatchActionName": userWatchActionName,
	} {
		m[name] = re.String()
	}
	return m
}()

// 設定のスキーマの名前と版 (schemas/config.schema.json。ADR 0137)。
const (
	ConfigSchema            = "config"
	ConfigSchemaVersion     = 2 // 版 2 (ADR 0153): アプリの口を名前付き (endpoints・endpoint_groups) にし、検査の古い鍵と profiles.<名前>.overrides を消した
	ConfigSchemaDescription = "arata の設定ファイル (arata.yaml) の書き方。エディタの補完と、書き間違いの早い発見に使う。" +
		"ここに合っても、項目どうしの規則 (どちらかが必須、重なりなど) は arata config check だけが確かめる。" +
		"default は書かないときに効く値、x-arata-unset は default で表せない、書かないときの動き、x-arata-template は arata config init が書く勧める値 (既定ではない)"
)

// SchemaOptions は設定のスキーマを作るときの材料 (Title・ID などは呼び出し側が足す)。
func SchemaOptions() jsonschema.Options {
	return jsonschema.Options{YAML: true, Values: schemaValues, Types: map[reflect.Type]json.RawMessage{
		// 独自の読み方 (VolumeSources.UnmarshalYAML): ソースの id の一覧か、all の 1 語
		reflect.TypeOf(VolumeSources{}): json.RawMessage(`{"anyOf": [{"type": "string", "enum": ["` + VolumeSourcesAll + `"]}, {"type": ["array", "null"], "items": {"type": ["string", "number", "boolean"]}}]}`),
		// min_severity は yaml.Node のまま受け取り、文字列の語だけを通す (空や null は誤り)。語彙はタグの enum
		reflect.TypeOf(yaml.Node{}): json.RawMessage(`{"type": "string"}`),
		// 行の use: 口か束の名前 1 つか、その並び (Names.UnmarshalYAML。ADR 0153)
		reflect.TypeOf(Names{}): json.RawMessage(`{"anyOf": [{"type": "string"}, {"type": "array", "items": {"type": "string"}}]}`),
	}, TextOr: map[reflect.Type]bool{
		// 検査の行: 名前だけ (文字列) か、{use: …, 上書き…} (unmarshalRow)
		reflect.TypeOf(UseRow{}): true, reflect.TypeOf(AbuseRow{}): true, reflect.TypeOf(ErrorRow{}): true, reflect.TypeOf(WriteRow{}): true,
		reflect.TypeOf(LoginWAFRow{}): true, reflect.TypeOf(WatchActionRow{}): true, reflect.TypeOf(QueryIDRow{}): true, reflect.TypeOf(CollateralRow{}): true, reflect.TypeOf(ExemptRow{}): true,
	}}
}

// checkFields は Checks の節ごとの項目を、宣言の順に渡す (inline は展開した後)。
func checkFields(fn func(check string, f jsonschema.YAMLField)) {
	sections, err := jsonschema.YAMLFields(reflect.TypeOf(Checks{}))
	if err != nil {
		panic(err) // タグの書き誤り (スキーマのテストが先に落ちる)
	}
	for _, s := range sections {
		fields, err := jsonschema.YAMLFields(s.Field.Type)
		if err != nil {
			panic(err)
		}
		for _, f := range fields {
			fn(s.Name, f)
		}
	}
}

// ParamDescs は checks.<check>.<key> の説明 (キーは <check>.<key>。型のタグの desc)。
func ParamDescs() map[string]string {
	out := map[string]string{}
	checkFields(func(check string, f jsonschema.YAMLField) {
		if d, ok := f.Tag("desc"); ok {
			out[check+"."+f.Name] = d
		}
	})
	return out
}

// TemplateParams は、既定を持たないパラメータ (ADR 0014) の、雛形に書く値 (キーは <check>.<key>。型のタグの template)。
func TemplateParams() map[string]any {
	out := map[string]any{}
	checkFields(func(check string, f jsonschema.YAMLField) {
		tag, ok := f.Tag("template")
		if !ok {
			return
		}
		v, err := jsonschema.TagValue(f.Field.Type, tag, schemaValues)
		if err != nil {
			panic(fmt.Sprintf("checks.%s.%s: template: %v", check, f.Name, err))
		}
		out[check+"."+f.Name] = v
	})
	return out
}
