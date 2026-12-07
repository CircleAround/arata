// Package accounttest はアカウント単位の collector (認証情報レポート・GuardDuty・Access Analyzer・姿勢・WAF の設定) が使う SDK のフェイク。
package accounttest

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	aa "github.com/aws/aws-sdk-go-v2/service/accessanalyzer"
	aatypes "github.com/aws/aws-sdk-go-v2/service/accessanalyzer/types"
	acc "github.com/aws/aws-sdk-go-v2/service/account"
	acctypes "github.com/aws/aws-sdk-go-v2/service/account/types"
	ct "github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	ce "github.com/aws/aws-sdk-go-v2/service/costexplorer"
	cetypes "github.com/aws/aws-sdk-go-v2/service/costexplorer/types"
	elbv2 "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbtypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	gd "github.com/aws/aws-sdk-go-v2/service/guardduty"
	gdtypes "github.com/aws/aws-sdk-go-v2/service/guardduty/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/s3control"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3control/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/aws-sdk-go-v2/service/wafv2"
	waftypes "github.com/aws/aws-sdk-go-v2/service/wafv2/types"
	"github.com/aws/smithy-go"

	"github.com/CircleAround/arata/internal/collect/account"
)

// APIError は smithy.APIError のフェイク。Message が空なら Code を返す。
type APIError struct{ Code, Message string }

func (e APIError) Error() string {
	if e.Message != "" {
		return e.Code + ": " + e.Message
	}
	return e.Code
}
func (e APIError) ErrorCode() string { return e.Code }
func (e APIError) ErrorMessage() string {
	if e.Message != "" {
		return e.Message
	}
	return e.Code
}
func (e APIError) ErrorFault() smithy.ErrorFault { return smithy.FaultClient }

// Denied は AccessDenied のエラー。
var Denied = APIError{Code: "AccessDeniedException"}

// Fake は 1 アカウント分の状態。Errs に action (例: "guardduty:ListDetectors") → エラーを入れるとその API が失敗する。
type Fake struct {
	mu    sync.Mutex
	Errs  map[string]error
	Calls []string

	// IAM
	CredentialCSV []byte
	ReportTime    time.Time
	// ReportMissing なら GetCredentialReport は ReportNotPresent (Generate が通れば次から返す)。
	ReportMissing bool
	// InProgress 回だけ GetCredentialReport が ReportInProgress を返す。
	InProgress     int
	AccountSummary map[string]int32
	PasswordPolicy *iamtypes.PasswordPolicy // nil なら NoSuchEntity

	// GuardDuty: detector ID → 有効か (リージョン共通)
	Detectors  map[string]bool
	GDFindings []gdtypes.Finding

	// Access Analyzer
	Analyzers  []aatypes.AnalyzerSummary
	AAFindings []aatypes.FindingSummary

	// CloudTrail: 証跡と、ARN → ログ記録中か
	Trails  []cttypes.Trail
	Logging map[string]bool

	// S3 のアカウント単位の Public Access Block (nil なら未設定)
	PublicAccessBlock *s3types.PublicAccessBlockConfiguration

	// WAF は WAFv2 の WebACL (nil なら WebACL が無い)。
	WAF *WAF

	// LoadBalancers はリージョン → ロードバランサー、ALBWebACLs は ALB の ARN → 付いている WebACL の ARN (無ければ WebACL 無し)。
	LoadBalancers map[string][]elbtypes.LoadBalancer
	ALBWebACLs    map[string]string

	// Regions はアカウントのリージョンと opt-in の状態 (account:ListRegions)。
	Regions map[string]acctypes.RegionOptStatus

	// Cost Anomaly Detection のモニターと異常。AnomalyCalls は GetAnomalies の要求 (範囲と下限の確認用)。
	Monitors     []cetypes.AnomalyMonitor
	Anomalies    []cetypes.Anomaly
	AnomalyCalls []*ce.GetAnomaliesInput
}

// Clients は region のクライアントの束を返す (全部このフェイク)。
func (f *Fake) Clients(region string) account.Clients {
	return account.Clients{Region: region, IAM: f, GuardDuty: gdFake{f}, AccessAnalyzer: aaFake{f}, CloudTrail: f, S3Control: f, STS: f, WAFV2: wafFake{f, region},
		ELBV2: elbFake{f, region}, Account: f, CostExplorer: f}
}

// --- Account Management ---

func (f *Fake) ListRegions(_ context.Context, in *acc.ListRegionsInput, _ ...func(*acc.Options)) (*acc.ListRegionsOutput, error) {
	if err := f.call(account.ActionListRegions); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := &acc.ListRegionsOutput{}
	for name, st := range f.Regions {
		ok := len(in.RegionOptStatusContains) == 0
		for _, want := range in.RegionOptStatusContains {
			ok = ok || want == st
		}
		if ok {
			out.Regions = append(out.Regions, acctypes.Region{RegionName: aws.String(name), RegionOptStatus: st})
		}
	}
	return out, nil
}

// --- Cost Explorer (Cost Anomaly Detection) ---

func (f *Fake) GetAnomalyMonitors(context.Context, *ce.GetAnomalyMonitorsInput, ...func(*ce.Options)) (*ce.GetAnomalyMonitorsOutput, error) {
	if err := f.call(account.ActionGetAnomalyMonitors); err != nil {
		return nil, err
	}
	return &ce.GetAnomalyMonitorsOutput{AnomalyMonitors: f.Monitors}, nil
}

// GetAnomalies は TotalImpact の下限 (GREATER_THAN_OR_EQUAL) だけを効かせ、1 件ずつページに分けて返す。
func (f *Fake) GetAnomalies(_ context.Context, in *ce.GetAnomaliesInput, _ ...func(*ce.Options)) (*ce.GetAnomaliesOutput, error) {
	if err := f.call(account.ActionGetAnomalies); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.AnomalyCalls = append(f.AnomalyCalls, in)
	var match []cetypes.Anomaly
	for _, a := range f.Anomalies {
		if in.TotalImpact != nil && a.Impact != nil && a.Impact.TotalImpact < in.TotalImpact.StartValue {
			continue
		}
		match = append(match, a)
	}
	i := 0
	if in.NextPageToken != nil {
		fmt.Sscanf(*in.NextPageToken, "%d", &i)
	}
	out := &ce.GetAnomaliesOutput{}
	if i < len(match) {
		out.Anomalies = match[i : i+1]
	}
	if i+1 < len(match) {
		out.NextPageToken = aws.String(fmt.Sprint(i + 1))
	}
	return out, nil
}

func (f *Fake) call(action string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Calls = append(f.Calls, action)
	return f.Errs[action]
}

// Called は action が呼ばれた回数。
func (f *Fake) Called(action string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.Calls {
		if c == action {
			n++
		}
	}
	return n
}

// CredentialRow は認証情報レポートの 1 行。日時は空なら N/A。
type CredentialRow struct {
	User, ARN                 string
	Password, MFA             bool
	PasswordLastUsed          time.Time
	Key1Active, Key2Active    bool
	Key1LastUsed, Key1Rotated time.Time
	Key2LastUsed, Key2Rotated time.Time
	PasswordNotSupported      bool // ルートの行
}

// CredentialReport は行から CSV を作る。
func CredentialReport(rows ...CredentialRow) []byte {
	var b strings.Builder
	b.WriteString("user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,password_next_rotation,mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_1_last_used_region,access_key_1_last_used_service,access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date,access_key_2_last_used_region,access_key_2_last_used_service,cert_1_active,cert_1_last_rotated,cert_2_active,cert_2_last_rotated\n")
	tm := func(t time.Time) string {
		if t.IsZero() {
			return "N/A"
		}
		return t.UTC().Format("2006-01-02T15:04:05+00:00")
	}
	for _, r := range rows {
		pw := fmt.Sprint(r.Password)
		if r.PasswordNotSupported {
			pw = "not_supported"
		}
		fmt.Fprintf(&b, "%s,%s,2025-01-01T00:00:00+00:00,%s,%s,N/A,N/A,%t,%t,%s,%s,N/A,N/A,%t,%s,%s,N/A,N/A,false,N/A,false,N/A\n",
			r.User, r.ARN, pw, tm(r.PasswordLastUsed), r.MFA, r.Key1Active, tm(r.Key1Rotated), tm(r.Key1LastUsed), r.Key2Active, tm(r.Key2Rotated), tm(r.Key2LastUsed))
	}
	return []byte(b.String())
}

// --- IAM ---

func (f *Fake) GenerateCredentialReport(context.Context, *iam.GenerateCredentialReportInput, ...func(*iam.Options)) (*iam.GenerateCredentialReportOutput, error) {
	if err := f.call(account.ActionGenerateCredentialReport); err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.ReportMissing = false
	f.mu.Unlock()
	return &iam.GenerateCredentialReportOutput{State: iamtypes.ReportStateTypeStarted}, nil
}

func (f *Fake) GetCredentialReport(context.Context, *iam.GetCredentialReportInput, ...func(*iam.Options)) (*iam.GetCredentialReportOutput, error) {
	if err := f.call(account.ActionGetCredentialReport); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ReportMissing {
		return nil, APIError{Code: "ReportNotPresent"}
	}
	if f.InProgress > 0 {
		f.InProgress--
		return nil, APIError{Code: "ReportInProgress"}
	}
	return &iam.GetCredentialReportOutput{Content: f.CredentialCSV, GeneratedTime: aws.Time(f.ReportTime), ReportFormat: iamtypes.ReportFormatTypeTextCsv}, nil
}

func (f *Fake) GetAccountSummary(context.Context, *iam.GetAccountSummaryInput, ...func(*iam.Options)) (*iam.GetAccountSummaryOutput, error) {
	if err := f.call(account.ActionGetAccountSummary); err != nil {
		return nil, err
	}
	return &iam.GetAccountSummaryOutput{SummaryMap: f.AccountSummary}, nil
}

func (f *Fake) GetAccountPasswordPolicy(context.Context, *iam.GetAccountPasswordPolicyInput, ...func(*iam.Options)) (*iam.GetAccountPasswordPolicyOutput, error) {
	if err := f.call(account.ActionGetPasswordPolicy); err != nil {
		return nil, err
	}
	if f.PasswordPolicy == nil {
		return nil, APIError{Code: "NoSuchEntity"}
	}
	return &iam.GetAccountPasswordPolicyOutput{PasswordPolicy: f.PasswordPolicy}, nil
}

// --- GuardDuty ---

type gdFake struct{ *Fake }

func (f gdFake) ListDetectors(context.Context, *gd.ListDetectorsInput, ...func(*gd.Options)) (*gd.ListDetectorsOutput, error) {
	if err := f.call(account.ActionListDetectors); err != nil {
		return nil, err
	}
	out := &gd.ListDetectorsOutput{}
	for id := range f.Detectors {
		out.DetectorIds = append(out.DetectorIds, id)
	}
	return out, nil
}

func (f gdFake) GetDetector(_ context.Context, in *gd.GetDetectorInput, _ ...func(*gd.Options)) (*gd.GetDetectorOutput, error) {
	if err := f.call(account.ActionGetDetector); err != nil {
		return nil, err
	}
	st := gdtypes.DetectorStatusDisabled
	if f.Detectors[aws.ToString(in.DetectorId)] {
		st = gdtypes.DetectorStatusEnabled
	}
	return &gd.GetDetectorOutput{Status: st}, nil
}

// ListFindings は 2 件ずつページ分けして返す (ページングの確認用)。
func (f gdFake) ListFindings(_ context.Context, in *gd.ListFindingsInput, _ ...func(*gd.Options)) (*gd.ListFindingsOutput, error) {
	if err := f.call(account.ActionListGDFindings); err != nil {
		return nil, err
	}
	start := 0
	if in.NextToken != nil {
		fmt.Sscanf(*in.NextToken, "%d", &start)
	}
	var ids []string
	for _, x := range f.GDFindings {
		if x.Service != nil && aws.ToBool(x.Service.Archived) {
			continue
		}
		ids = append(ids, aws.ToString(x.Id))
	}
	end := min(start+2, len(ids))
	out := &gd.ListFindingsOutput{FindingIds: ids[start:end]}
	if end < len(ids) {
		out.NextToken = aws.String(fmt.Sprint(end))
	}
	return out, nil
}

func (f gdFake) GetFindings(_ context.Context, in *gd.GetFindingsInput, _ ...func(*gd.Options)) (*gd.GetFindingsOutput, error) {
	if err := f.call(account.ActionGetGDFindings); err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, id := range in.FindingIds {
		want[id] = true
	}
	out := &gd.GetFindingsOutput{}
	for _, x := range f.GDFindings {
		if want[aws.ToString(x.Id)] {
			out.Findings = append(out.Findings, x)
		}
	}
	return out, nil
}

// GDFinding は GuardDuty の finding を組み立てる。
func GDFinding(id, typ string, severity float64, count int32) gdtypes.Finding {
	return gdtypes.Finding{Id: aws.String(id), Type: aws.String(typ), Title: aws.String(typ), Severity: aws.Float64(severity), Region: aws.String("ap-northeast-1"),
		UpdatedAt: aws.String("2026-10-20T00:00:00.000Z"), Resource: &gdtypes.Resource{ResourceType: aws.String("Instance")}, Service: &gdtypes.Service{Count: aws.Int32(count), Archived: aws.Bool(false)}}
}

// --- Access Analyzer ---

type aaFake struct{ *Fake }

func (f aaFake) ListAnalyzers(context.Context, *aa.ListAnalyzersInput, ...func(*aa.Options)) (*aa.ListAnalyzersOutput, error) {
	if err := f.call(account.ActionListAnalyzers); err != nil {
		return nil, err
	}
	return &aa.ListAnalyzersOutput{Analyzers: f.Analyzers}, nil
}

func (f aaFake) ListFindings(_ context.Context, in *aa.ListFindingsInput, _ ...func(*aa.Options)) (*aa.ListFindingsOutput, error) {
	if err := f.call(account.ActionListAAFindings); err != nil {
		return nil, err
	}
	out := &aa.ListFindingsOutput{}
	for _, x := range f.AAFindings {
		if x.Status == aatypes.FindingStatusActive {
			out.Findings = append(out.Findings, x)
		}
	}
	return out, nil
}

// Analyzer は ACTIVE なアカウントのアナライザー。
func Analyzer(name string) aatypes.AnalyzerSummary {
	return aatypes.AnalyzerSummary{Arn: aws.String("arn:aws:access-analyzer:ap-northeast-1:123456789012:analyzer/" + name), Name: aws.String(name),
		Status: aatypes.AnalyzerStatusActive, Type: aatypes.TypeAccount}
}

// AAFinding は Access Analyzer の finding を組み立てる。
func AAFinding(id, resource string, public bool, actions ...string) aatypes.FindingSummary {
	return aatypes.FindingSummary{Id: aws.String(id), Resource: aws.String(resource), ResourceType: aatypes.ResourceTypeAwsS3Bucket, IsPublic: aws.Bool(public),
		Status: aatypes.FindingStatusActive, Action: actions, Principal: map[string]string{"AWS": "*"}}
}

// --- CloudTrail ---

func (f *Fake) DescribeTrails(context.Context, *ct.DescribeTrailsInput, ...func(*ct.Options)) (*ct.DescribeTrailsOutput, error) {
	if err := f.call(account.ActionDescribeTrails); err != nil {
		return nil, err
	}
	return &ct.DescribeTrailsOutput{TrailList: f.Trails}, nil
}

func (f *Fake) GetTrailStatus(_ context.Context, in *ct.GetTrailStatusInput, _ ...func(*ct.Options)) (*ct.GetTrailStatusOutput, error) {
	if err := f.call(account.ActionGetTrailStatus); err != nil {
		return nil, err
	}
	return &ct.GetTrailStatusOutput{IsLogging: aws.Bool(f.Logging[aws.ToString(in.Name)])}, nil
}

// Trail は証跡を組み立てる。
func Trail(name string, multiRegion, validation bool) cttypes.Trail {
	return cttypes.Trail{Name: aws.String(name), TrailARN: aws.String("arn:aws:cloudtrail:ap-northeast-1:123456789012:trail/" + name),
		IsMultiRegionTrail: aws.Bool(multiRegion), LogFileValidationEnabled: aws.Bool(validation)}
}

// --- S3 / STS ---

func (f *Fake) GetPublicAccessBlock(context.Context, *s3control.GetPublicAccessBlockInput, ...func(*s3control.Options)) (*s3control.GetPublicAccessBlockOutput, error) {
	if err := f.call(account.ActionGetPublicAccessBlock); err != nil {
		return nil, err
	}
	if f.PublicAccessBlock == nil {
		return nil, APIError{Code: "NoSuchPublicAccessBlockConfiguration"}
	}
	return &s3control.GetPublicAccessBlockOutput{PublicAccessBlockConfiguration: f.PublicAccessBlock}, nil
}

func (f *Fake) GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	return &sts.GetCallerIdentityOutput{Account: aws.String("123456789012")}, nil
}

// WAF は WAFv2 のフェイクの状態。WebACLs の key は "<scope>|<region>" (CLOUDFRONT は us-east-1 のクライアントだけが引ける)。
type WAF struct {
	WebACLs map[string][]waftypes.WebACL
	// Logging は WebACL の ARN → ログの送り先 (無ければ WAFNonexistentItemException)。
	Logging map[string][]string
	// Resources は WebACL の ARN → 資源の種類 → 関連付けた資源の ARN。
	Resources map[string]map[waftypes.ResourceType][]string
	// ResourceTypeErrs は資源の種類 → ListResourcesForWebACL のエラー。本物は種類ごとに資源のサービス側の権限も要る
	// (COGNITO_USER_POOL は cognito-idp:ListResourcesForWebACL。読み取りロールに無いので AccessDeniedException になる。sandbox で確認)。
	ResourceTypeErrs map[waftypes.ResourceType]error
	// LabelNamespaces はマネージドのルールグループ ("<vendor>/<name>") → ラベルの名前空間 (DescribeManagedRuleGroup の LabelNamespace)。
	// 無いグループは WAFNonexistentItemException。DescribeErr があればどのグループもそのエラー
	LabelNamespaces map[string]string
	// AvailableLabels はマネージドのルールグループ → 付けうるラベル (DescribeManagedRuleGroup の AvailableLabels の Name)。
	AvailableLabels map[string][]string
	DescribeErr     error
}

// DeniedCognito は読み取りロールで COGNITO_USER_POOL を問い合わせたときの本物のエラー (サービス側の権限が無い)。
var DeniedCognito = APIError{Code: "AccessDeniedException", Message: "User: arn:aws:sts::123456789012:assumed-role/arata-readonly/s is not authorized to perform: cognito-idp:ListResourcesForWebACL because no identity-based policy allows the cognito-idp:ListResourcesForWebACL action"}

type wafFake struct {
	*Fake
	region string
}

func (f wafFake) ListWebACLs(_ context.Context, in *wafv2.ListWebACLsInput, _ ...func(*wafv2.Options)) (*wafv2.ListWebACLsOutput, error) {
	if err := f.call(account.ActionListWebACLs); err != nil {
		return nil, err
	}
	out := &wafv2.ListWebACLsOutput{}
	if f.WAF == nil {
		return out, nil
	}
	acls := f.WAF.WebACLs[string(in.Scope)+"|"+f.region]
	// 1 ページ 1 件にしてページ送りを確かめる
	start := 0
	if in.NextMarker != nil {
		fmt.Sscan(*in.NextMarker, &start)
	}
	if start < len(acls) {
		a := acls[start]
		out.WebACLs = []waftypes.WebACLSummary{{ARN: a.ARN, Id: a.Id, Name: a.Name}}
		if start+1 < len(acls) {
			out.NextMarker = aws.String(fmt.Sprint(start + 1))
		}
	}
	return out, nil
}

func (f wafFake) GetWebACL(_ context.Context, in *wafv2.GetWebACLInput, _ ...func(*wafv2.Options)) (*wafv2.GetWebACLOutput, error) {
	if err := f.call(account.ActionGetWebACL); err != nil {
		return nil, err
	}
	for _, a := range f.WAF.WebACLs[string(in.Scope)+"|"+f.region] {
		if aws.ToString(a.Id) == aws.ToString(in.Id) && aws.ToString(a.Name) == aws.ToString(in.Name) {
			a := a
			return &wafv2.GetWebACLOutput{WebACL: &a}, nil
		}
	}
	return nil, APIError{Code: "WAFNonexistentItemException"}
}

func (f wafFake) DescribeManagedRuleGroup(_ context.Context, in *wafv2.DescribeManagedRuleGroupInput, _ ...func(*wafv2.Options)) (*wafv2.DescribeManagedRuleGroupOutput, error) {
	if err := f.call(account.ActionDescribeManagedRuleGroup); err != nil {
		return nil, err
	}
	if f.WAF.DescribeErr != nil {
		return nil, f.WAF.DescribeErr
	}
	ns, ok := f.WAF.LabelNamespaces[aws.ToString(in.VendorName)+"/"+aws.ToString(in.Name)]
	if !ok {
		return nil, APIError{Code: "WAFNonexistentItemException"}
	}
	out := &wafv2.DescribeManagedRuleGroupOutput{LabelNamespace: aws.String(ns)}
	for _, l := range f.WAF.AvailableLabels[aws.ToString(in.VendorName)+"/"+aws.ToString(in.Name)] {
		out.AvailableLabels = append(out.AvailableLabels, waftypes.LabelSummary{Name: aws.String(l)})
	}
	return out, nil
}

func (f wafFake) GetLoggingConfiguration(_ context.Context, in *wafv2.GetLoggingConfigurationInput, _ ...func(*wafv2.Options)) (*wafv2.GetLoggingConfigurationOutput, error) {
	if err := f.call(account.ActionGetLoggingConfiguration); err != nil {
		return nil, err
	}
	dst, ok := f.WAF.Logging[aws.ToString(in.ResourceArn)]
	if !ok {
		return nil, APIError{Code: "WAFNonexistentItemException"}
	}
	return &wafv2.GetLoggingConfigurationOutput{LoggingConfiguration: &waftypes.LoggingConfiguration{ResourceArn: in.ResourceArn, LogDestinationConfigs: dst}}, nil
}

func (f wafFake) ListResourcesForWebACL(_ context.Context, in *wafv2.ListResourcesForWebACLInput, _ ...func(*wafv2.Options)) (*wafv2.ListResourcesForWebACLOutput, error) {
	if err := f.call(account.ActionListResourcesForWebACL); err != nil {
		return nil, err
	}
	if err := f.WAF.ResourceTypeErrs[in.ResourceType]; err != nil {
		return nil, err
	}
	return &wafv2.ListResourcesForWebACLOutput{ResourceArns: f.WAF.Resources[aws.ToString(in.WebACLArn)][in.ResourceType]}, nil
}

func (f wafFake) GetWebACLForResource(_ context.Context, in *wafv2.GetWebACLForResourceInput, _ ...func(*wafv2.Options)) (*wafv2.GetWebACLForResourceOutput, error) {
	if err := f.call(account.ActionGetWebACLForResource); err != nil {
		return nil, err
	}
	arn, ok := f.ALBWebACLs[aws.ToString(in.ResourceArn)]
	if !ok {
		return &wafv2.GetWebACLForResourceOutput{}, nil // WebACL が無ければ WebACL は nil (エラーではない)
	}
	return &wafv2.GetWebACLForResourceOutput{WebACL: &waftypes.WebACL{ARN: aws.String(arn)}}, nil
}

// --- Elastic Load Balancing v2 ---

type elbFake struct {
	*Fake
	region string
}

// DescribeLoadBalancers は 1 ページ 1 件にしてページ送りを確かめる。
func (f elbFake) DescribeLoadBalancers(_ context.Context, in *elbv2.DescribeLoadBalancersInput, _ ...func(*elbv2.Options)) (*elbv2.DescribeLoadBalancersOutput, error) {
	if err := f.call(account.ActionDescribeLoadBalancers); err != nil {
		return nil, err
	}
	lbs := f.LoadBalancers[f.region]
	start := 0
	if in.Marker != nil {
		fmt.Sscan(*in.Marker, &start)
	}
	out := &elbv2.DescribeLoadBalancersOutput{}
	if start < len(lbs) {
		out.LoadBalancers = lbs[start : start+1]
	}
	if start+1 < len(lbs) {
		out.NextMarker = aws.String(fmt.Sprint(start + 1))
	}
	return out, nil
}

// ALB は Application Load Balancer のフェイク。ARN は region と名前から作る。
func ALB(region, name string, scheme elbtypes.LoadBalancerSchemeEnum) elbtypes.LoadBalancer {
	return elbtypes.LoadBalancer{LoadBalancerName: aws.String(name), Scheme: scheme, Type: elbtypes.LoadBalancerTypeEnumApplication,
		LoadBalancerArn: aws.String("arn:aws:elasticloadbalancing:" + region + ":123456789012:loadbalancer/app/" + name + "/50dc6c495c0c9188")}
}

// WebACL は WebACL のフェイク。ARN は region と scope から作る。
func WebACL(scope waftypes.Scope, region, name string, rules ...waftypes.Rule) waftypes.WebACL {
	s := "regional"
	if scope == waftypes.ScopeCloudfront {
		s = "global"
	}
	return waftypes.WebACL{Name: aws.String(name), Id: aws.String(name + "-id"),
		ARN:           aws.String(fmt.Sprintf("arn:aws:wafv2:%s:123456789012:%s/webacl/%s/%s-id", region, s, name, name)),
		DefaultAction: &waftypes.DefaultAction{Allow: &waftypes.AllowAction{}}, Rules: rules}
}
