# CloudTrail のイベント名の照合

arata が見る eventName と eventSource を、AWS の公式の文書と照合した結果 (2026-11-04)。名前の誤りはテストの固定値も同じ誤りで通るので、名前を足したらここにも根拠を足す。

- 「API 名がそのまま記録される」と明記する文書はほぼ無い。多くの行は「全 API が記録される」という記述と API の頁の組み合わせで OK としている。実際の記録例で名前を確かめた行は限られる
- 「実際の記録で確認」は開発用アカウントの CloudTrail の記録で確かめた行
- Macie の文書は S3 の文書と Public Access Block の分類が食い違う。見逃す側に倒さないよう、コードは `PutPublicAccessBlock` と `PutBucketPublicAccessBlock` の両方を見る
- 表の「誤り」は以前のコードが使っていた名前で、ADR 0037 で直した

# CloudTrail eventName / eventSource の照合

基準: 作業ツリー (sec/detection-fixes) と HEAD 5c20e43。「正しい名前」列は誤りの行では正しい名前、OK 等の行では根拠の補足。eventSource は各行の文書または EventBridge 参照 (`eventbridge/latest/ref/events-ref-<service>.html`) で確認。

| eventSource | eventName in code | status | correct name if wrong / 補足 | official URL |
|---|---|---|---|---|
| cloudtrail.amazonaws.com | StopLogging | OK | 「All CloudTrail API calls are logged by CloudTrail」 | https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_StopLogging.html ; https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-aws-service-specific-topics.html |
| cloudtrail.amazonaws.com | DeleteTrail | OK | 「All CloudTrail API calls are logged by CloudTrail」 | https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_DeleteTrail.html ; https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-aws-service-specific-topics.html |
| cloudtrail.amazonaws.com | UpdateTrail | OK | 「All CloudTrail API calls are logged by CloudTrail」 | https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_UpdateTrail.html ; https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-aws-service-specific-topics.html |
| cloudtrail.amazonaws.com | CreateTrail | OK | 「All CloudTrail API calls are logged by CloudTrail」 | https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_CreateTrail.html ; https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-aws-service-specific-topics.html |
| cloudtrail.amazonaws.com | PutEventSelectors | OK | 「All CloudTrail API calls are logged by CloudTrail」 | https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_PutEventSelectors.html ; https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-aws-service-specific-topics.html |
| cloudtrail.amazonaws.com | PutInsightSelectors | OK | 「All CloudTrail API calls are logged by CloudTrail」 | https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_PutInsightSelectors.html ; https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-aws-service-specific-topics.html |
| guardduty.amazonaws.com | DeleteDetector | OK | 「logs all the GuardDuty API operations」 | https://docs.aws.amazon.com/guardduty/latest/APIReference/API_DeleteDetector.html ; https://docs.aws.amazon.com/guardduty/latest/ug/logging-using-cloudtrail.html |
| guardduty.amazonaws.com | UpdateDetector | OK | 「logs all the GuardDuty API operations」 | https://docs.aws.amazon.com/guardduty/latest/APIReference/API_UpdateDetector.html ; https://docs.aws.amazon.com/guardduty/latest/ug/logging-using-cloudtrail.html |
| guardduty.amazonaws.com | DisassociateFromMasterAccount | OK | 「logs all the GuardDuty API operations」 | https://docs.aws.amazon.com/guardduty/latest/APIReference/API_DisassociateFromMasterAccount.html ; https://docs.aws.amazon.com/guardduty/latest/ug/logging-using-cloudtrail.html |
| guardduty.amazonaws.com | DisassociateFromAdministratorAccount | OK | 「logs all the GuardDuty API operations」 | https://docs.aws.amazon.com/guardduty/latest/APIReference/API_DisassociateFromAdministratorAccount.html ; https://docs.aws.amazon.com/guardduty/latest/ug/logging-using-cloudtrail.html |
| guardduty.amazonaws.com | CreateFilter | OK | 「logs all the GuardDuty API operations」 | https://docs.aws.amazon.com/guardduty/latest/APIReference/API_CreateFilter.html ; https://docs.aws.amazon.com/guardduty/latest/ug/logging-using-cloudtrail.html |
| guardduty.amazonaws.com | UpdateFilter | OK | 「logs all the GuardDuty API operations」 | https://docs.aws.amazon.com/guardduty/latest/APIReference/API_UpdateFilter.html ; https://docs.aws.amazon.com/guardduty/latest/ug/logging-using-cloudtrail.html |
| guardduty.amazonaws.com | DeletePublishingDestination | OK | 「logs all the GuardDuty API operations」 | https://docs.aws.amazon.com/guardduty/latest/APIReference/API_DeletePublishingDestination.html ; https://docs.aws.amazon.com/guardduty/latest/ug/logging-using-cloudtrail.html |
| access-analyzer.amazonaws.com | DeleteAnalyzer | OK | 「All IAM Access Analyzer actions are logged」 | https://docs.aws.amazon.com/access-analyzer/latest/APIReference/API_DeleteAnalyzer.html ; https://docs.aws.amazon.com/IAM/latest/UserGuide/logging-using-cloudtrail.html |
| access-analyzer.amazonaws.com | CreateArchiveRule | OK | 「All IAM Access Analyzer actions are logged」 | https://docs.aws.amazon.com/access-analyzer/latest/APIReference/API_CreateArchiveRule.html ; https://docs.aws.amazon.com/IAM/latest/UserGuide/logging-using-cloudtrail.html |
| logs.amazonaws.com | DeleteLogGroup | OK | CloudTrail ページの一覧に名前あり | https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DeleteLogGroup.html ; https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/logging_cw_api_calls_cwl.html |
| logs.amazonaws.com | DeleteLogStream | OK | CloudTrail ページの一覧に名前あり | https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DeleteLogStream.html ; https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/logging_cw_api_calls_cwl.html |
| logs.amazonaws.com | PutRetentionPolicy | OK | CloudTrail ページの一覧に名前あり | https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_PutRetentionPolicy.html ; https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/logging_cw_api_calls_cwl.html |
| logs.amazonaws.com | DeleteSubscriptionFilter | OK | CloudTrail ページの一覧に名前あり | https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DeleteSubscriptionFilter.html ; https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/logging_cw_api_calls_cwl.html |
| ec2.amazonaws.com | DeleteFlowLogs | OK | 「CloudTrail captures all Amazon EC2 API calls」 | https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteFlowLogs.html ; https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html |
| ec2.amazonaws.com | AuthorizeSecurityGroupIngress | OK | 「CloudTrail captures all Amazon EC2 API calls」 | https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AuthorizeSecurityGroupIngress.html ; https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html |
| ec2.amazonaws.com | AuthorizeSecurityGroupEgress | OK | 「CloudTrail captures all Amazon EC2 API calls」 | https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AuthorizeSecurityGroupEgress.html ; https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html |
| ec2.amazonaws.com | ModifySecurityGroupRules | OK | 「CloudTrail captures all Amazon EC2 API calls」 | https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifySecurityGroupRules.html ; https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html |
| ec2.amazonaws.com | ModifySnapshotAttribute | OK | 「CloudTrail captures all Amazon EC2 API calls」 | https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifySnapshotAttribute.html ; https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html |
| ec2.amazonaws.com | ModifyImageAttribute | OK | 「CloudTrail captures all Amazon EC2 API calls」 | https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifyImageAttribute.html ; https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html |
| ec2.amazonaws.com | RunInstances | OK | 「CloudTrail captures all Amazon EC2 API calls」 | https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_RunInstances.html ; https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html |
| ec2.amazonaws.com | RequestSpotInstances | OK | 「CloudTrail captures all Amazon EC2 API calls」 | https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_RequestSpotInstances.html ; https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html |
| ec2.amazonaws.com | RequestSpotFleet | OK | 「CloudTrail captures all Amazon EC2 API calls」 | https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_RequestSpotFleet.html ; https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html |
| ec2.amazonaws.com | CreateFleet | OK | 「CloudTrail captures all Amazon EC2 API calls」 | https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateFleet.html ; https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html |
| config.amazonaws.com | StopConfigurationRecorder | OK | 「All AWS Config operations are logged」 | https://docs.aws.amazon.com/config/latest/APIReference/API_StopConfigurationRecorder.html ; https://docs.aws.amazon.com/config/latest/developerguide/log-api-calls.html |
| config.amazonaws.com | DeleteConfigurationRecorder | OK | 「All AWS Config operations are logged」 | https://docs.aws.amazon.com/config/latest/APIReference/API_DeleteConfigurationRecorder.html ; https://docs.aws.amazon.com/config/latest/developerguide/log-api-calls.html |
| config.amazonaws.com | DeleteDeliveryChannel | OK | 「All AWS Config operations are logged」 | https://docs.aws.amazon.com/config/latest/APIReference/API_DeleteDeliveryChannel.html ; https://docs.aws.amazon.com/config/latest/developerguide/log-api-calls.html |
| securityhub.amazonaws.com | DisableSecurityHub | OK | 「logging all of the Security Hub CSPM API actions」 | https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_DisableSecurityHub.html ; https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-ct.html |
| securityhub.amazonaws.com | BatchDisableStandards | OK | 「logging all of the Security Hub CSPM API actions」 | https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_BatchDisableStandards.html ; https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-ct.html |
| wafv2.amazonaws.com | CreateWebACL | OK | 同ページに記録例がある | https://docs.aws.amazon.com/waf/latest/developerguide/understanding-waf-entries.html |
| wafv2.amazonaws.com | UpdateWebACL | OK | 同ページに記録例がある | https://docs.aws.amazon.com/waf/latest/developerguide/understanding-waf-entries.html |
| wafv2.amazonaws.com | DeleteWebACL | OK | 同ページに記録例がある | https://docs.aws.amazon.com/waf/latest/developerguide/understanding-waf-entries.html |
| wafv2.amazonaws.com | CreateRuleGroup | OK | 「All AWS WAF actions are logged by AWS CloudTrail」 | https://docs.aws.amazon.com/waf/latest/APIReference/API_CreateRuleGroup.html ; https://docs.aws.amazon.com/waf/latest/developerguide/understanding-waf-entries.html |
| wafv2.amazonaws.com | UpdateRuleGroup | OK | 「All AWS WAF actions are logged by AWS CloudTrail」 | https://docs.aws.amazon.com/waf/latest/APIReference/API_UpdateRuleGroup.html ; https://docs.aws.amazon.com/waf/latest/developerguide/understanding-waf-entries.html |
| wafv2.amazonaws.com | DeleteRuleGroup | OK | 「All AWS WAF actions are logged by AWS CloudTrail」 | https://docs.aws.amazon.com/waf/latest/APIReference/API_DeleteRuleGroup.html ; https://docs.aws.amazon.com/waf/latest/developerguide/understanding-waf-entries.html |
| wafv2.amazonaws.com | AssociateWebACL | OK | 「All AWS WAF actions are logged by AWS CloudTrail」 | https://docs.aws.amazon.com/waf/latest/APIReference/API_AssociateWebACL.html ; https://docs.aws.amazon.com/waf/latest/developerguide/understanding-waf-entries.html |
| wafv2.amazonaws.com | DisassociateWebACL | OK | 「All AWS WAF actions are logged by AWS CloudTrail」 | https://docs.aws.amazon.com/waf/latest/APIReference/API_DisassociateWebACL.html ; https://docs.aws.amazon.com/waf/latest/developerguide/understanding-waf-entries.html |
| wafv2.amazonaws.com | UpdateIPSet | OK | 「All AWS WAF actions are logged by AWS CloudTrail」 | https://docs.aws.amazon.com/waf/latest/APIReference/API_UpdateIPSet.html ; https://docs.aws.amazon.com/waf/latest/developerguide/understanding-waf-entries.html |
| wafv2.amazonaws.com | UpdateRegexPatternSet | OK | 「All AWS WAF actions are logged by AWS CloudTrail」 | https://docs.aws.amazon.com/waf/latest/APIReference/API_UpdateRegexPatternSet.html ; https://docs.aws.amazon.com/waf/latest/developerguide/understanding-waf-entries.html |
| wafv2.amazonaws.com | DeleteLoggingConfiguration | OK | 「All AWS WAF actions are logged by AWS CloudTrail」。eventSource は同ページの記録例 | https://docs.aws.amazon.com/waf/latest/APIReference/API_DeleteLoggingConfiguration.html ; https://docs.aws.amazon.com/waf/latest/developerguide/understanding-waf-entries.html |
| wafv2.amazonaws.com | PutLoggingConfiguration | OK | 「All AWS WAF actions are logged by AWS CloudTrail」。eventSource は同ページの記録例 | https://docs.aws.amazon.com/waf/latest/APIReference/API_PutLoggingConfiguration.html ; https://docs.aws.amazon.com/waf/latest/developerguide/understanding-waf-entries.html |
| cloudfront.amazonaws.com | UpdateDistribution | OK | 文書に記録例がある (us-east-1)。実物は未確認 | https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/logging_using_cloudtrail.html |
| cloudfront.amazonaws.com | CreateDistribution | OK | API の頁に名前がある。記録例は見つかっていない。実物は未確認 | https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_CreateDistribution.html ; https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/logging_using_cloudtrail.html |
| cloudfront.amazonaws.com | CreateDistributionWithTags | OK | API の頁に名前がある。記録例は見つかっていない。実物は未確認 | https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_CreateDistributionWithTags.html ; https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/logging_using_cloudtrail.html |
| cloudfront.amazonaws.com | CopyDistribution | OK | API の頁に名前がある。記録例は見つかっていない。実物は未確認 | https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_CopyDistribution.html ; https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/logging_using_cloudtrail.html |
| cloudfront.amazonaws.com | UpdateDistributionWithStagingConfig | OK | API の頁に名前がある。記録例は見つかっていない。実物は未確認 | https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_UpdateDistributionWithStagingConfig.html ; https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/logging_using_cloudtrail.html |
| cloudfront.amazonaws.com | AssociateDistributionWebACL | OK | API の頁に名前がある。記録例は見つかっていない。実物は未確認 | https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_AssociateDistributionWebACL.html ; https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/logging_using_cloudtrail.html |
| cloudfront.amazonaws.com | DisassociateDistributionWebACL | OK | API の頁に名前がある。記録例は見つかっていない。実物は未確認 | https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_DisassociateDistributionWebACL.html ; https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/logging_using_cloudtrail.html |
| cloudfront.amazonaws.com | AssociateDistributionTenantWebACL | OK | API の頁に名前がある。記録例は見つかっていない。実物は未確認 | https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_AssociateDistributionTenantWebACL.html ; https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/logging_using_cloudtrail.html |
| cloudfront.amazonaws.com | DisassociateDistributionTenantWebACL | OK | API の頁に名前がある。記録例は見つかっていない。実物は未確認 | https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_DisassociateDistributionTenantWebACL.html ; https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/logging_using_cloudtrail.html |
| rds.amazonaws.com | ModifyDBInstance | OK | 「All Amazon RDS actions are logged」 | https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBInstance.html ; https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/logging-using-cloudtrail.html |
| rds.amazonaws.com | CreateDBInstance | OK | 「All Amazon RDS actions are logged」 | https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_CreateDBInstance.html ; https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/logging-using-cloudtrail.html |
| rds.amazonaws.com | ModifyDBCluster | OK | 「All Amazon RDS actions are logged」 | https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBCluster.html ; https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/logging-using-cloudtrail.html |
| rds.amazonaws.com | ModifyDBSnapshotAttribute | OK | 「All Amazon RDS actions are logged」 | https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBSnapshotAttribute.html ; https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/logging-using-cloudtrail.html |
| rds.amazonaws.com | ModifyDBClusterSnapshotAttribute | OK | 「All Amazon RDS actions are logged」 | https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBClusterSnapshotAttribute.html ; https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/logging-using-cloudtrail.html |
| secretsmanager.amazonaws.com | GetSecretValue | OK | entries 一覧に名前あり。Batch は GetSecretValue も生成する | https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_GetSecretValue.html ; https://docs.aws.amazon.com/secretsmanager/latest/userguide/cloudtrail_log_entries.html |
| secretsmanager.amazonaws.com | BatchGetSecretValue | OK | entries 一覧に名前あり。Batch は GetSecretValue も生成する | https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_BatchGetSecretValue.html ; https://docs.aws.amazon.com/secretsmanager/latest/userguide/cloudtrail_log_entries.html |
| ssm.amazonaws.com | GetParameter | OK | 「captures all API calls」。StartSession は例示あり | https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetParameter.html ; https://docs.aws.amazon.com/systems-manager/latest/userguide/monitoring-cloudtrail-logs.html |
| ssm.amazonaws.com | GetParameters | OK | 「captures all API calls」。StartSession は例示あり | https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetParameters.html ; https://docs.aws.amazon.com/systems-manager/latest/userguide/monitoring-cloudtrail-logs.html |
| ssm.amazonaws.com | GetParametersByPath | OK | 「captures all API calls」。StartSession は例示あり | https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetParametersByPath.html ; https://docs.aws.amazon.com/systems-manager/latest/userguide/monitoring-cloudtrail-logs.html |
| ssm.amazonaws.com | StartSession | OK | 「captures all API calls」。StartSession は例示あり | https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_StartSession.html ; https://docs.aws.amazon.com/systems-manager/latest/userguide/monitoring-cloudtrail-logs.html |
| iam.amazonaws.com | CreateAccessKey | OK | 「All IAM and AWS STS actions are logged」。Attach*/Put*Policy はコードでは前方・後方一致 | https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateAccessKey.html ; https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html |
| iam.amazonaws.com | CreateUser | OK | 「All IAM and AWS STS actions are logged」。Attach*/Put*Policy はコードでは前方・後方一致 | https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateUser.html ; https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html |
| iam.amazonaws.com | UpdateAssumeRolePolicy | OK | 「All IAM and AWS STS actions are logged」。Attach*/Put*Policy はコードでは前方・後方一致 | https://docs.aws.amazon.com/IAM/latest/APIReference/API_UpdateAssumeRolePolicy.html ; https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html |
| iam.amazonaws.com | CreateLoginProfile | OK | 「All IAM and AWS STS actions are logged」。Attach*/Put*Policy はコードでは前方・後方一致 | https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateLoginProfile.html ; https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html |
| iam.amazonaws.com | AttachUserPolicy | OK | 「All IAM and AWS STS actions are logged」。Attach*/Put*Policy はコードでは前方・後方一致 | https://docs.aws.amazon.com/IAM/latest/APIReference/API_AttachUserPolicy.html ; https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html |
| iam.amazonaws.com | AttachRolePolicy | OK | 「All IAM and AWS STS actions are logged」。Attach*/Put*Policy はコードでは前方・後方一致 | https://docs.aws.amazon.com/IAM/latest/APIReference/API_AttachRolePolicy.html ; https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html |
| iam.amazonaws.com | AttachGroupPolicy | OK | 「All IAM and AWS STS actions are logged」。Attach*/Put*Policy はコードでは前方・後方一致 | https://docs.aws.amazon.com/IAM/latest/APIReference/API_AttachGroupPolicy.html ; https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html |
| iam.amazonaws.com | PutUserPolicy | OK | 「All IAM and AWS STS actions are logged」。Attach*/Put*Policy はコードでは前方・後方一致 | https://docs.aws.amazon.com/IAM/latest/APIReference/API_PutUserPolicy.html ; https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html |
| iam.amazonaws.com | PutRolePolicy | OK | 「All IAM and AWS STS actions are logged」。Attach*/Put*Policy はコードでは前方・後方一致 | https://docs.aws.amazon.com/IAM/latest/APIReference/API_PutRolePolicy.html ; https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html |
| iam.amazonaws.com | PutGroupPolicy | OK | 「All IAM and AWS STS actions are logged」。Attach*/Put*Policy はコードでは前方・後方一致 | https://docs.aws.amazon.com/IAM/latest/APIReference/API_PutGroupPolicy.html ; https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html |
| sts.amazonaws.com | AssumeRole | OK | コードは接頭辞 AssumeRole。eventSource は問わない | https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html ; https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html |
| sts.amazonaws.com | AssumeRoleWithSAML | OK | コードは接頭辞 AssumeRole。eventSource は問わない | https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithSAML.html ; https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html |
| sts.amazonaws.com | AssumeRoleWithWebIdentity | OK | コードは接頭辞 AssumeRole。eventSource は問わない | https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html ; https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html |
| ecs.amazonaws.com | CreateCluster | OK | compute_apis。「captures all API calls」 | https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_CreateCluster.html ; https://docs.aws.amazon.com/AmazonECS/latest/developerguide/logging-using-cloudtrail.html |
| ecs.amazonaws.com | RunTask | OK | compute_apis。「captures all API calls」 | https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_RunTask.html ; https://docs.aws.amazon.com/AmazonECS/latest/developerguide/logging-using-cloudtrail.html |
| ecs.amazonaws.com | CreateService | OK | compute_apis。「captures all API calls」 | https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_CreateService.html ; https://docs.aws.amazon.com/AmazonECS/latest/developerguide/logging-using-cloudtrail.html |
| eks.amazonaws.com | CreateCluster | OK | compute_apis。「All Amazon EKS actions are logged」 | https://docs.aws.amazon.com/eks/latest/APIReference/API_CreateCluster.html ; https://docs.aws.amazon.com/eks/latest/userguide/service-name-info-in-cloudtrail.html |
| eks.amazonaws.com | CreateNodegroup | OK | compute_apis。「All Amazon EKS actions are logged」 | https://docs.aws.amazon.com/eks/latest/APIReference/API_CreateNodegroup.html ; https://docs.aws.amazon.com/eks/latest/userguide/service-name-info-in-cloudtrail.html |
| batch.amazonaws.com | CreateComputeEnvironment | OK | compute_apis。記録例あり | https://docs.aws.amazon.com/batch/latest/APIReference/API_CreateComputeEnvironment.html ; https://docs.aws.amazon.com/batch/latest/userguide/understanding-service-name-entries.html |
| sagemaker.amazonaws.com | CreateNotebookInstance | OK | compute_apis。「captures all API calls」 | https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_CreateNotebookInstance.html ; https://docs.aws.amazon.com/sagemaker/latest/dg/logging-using-cloudtrail.html |
| sagemaker.amazonaws.com | CreateTrainingJob | OK | compute_apis。「captures all API calls」 | https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_CreateTrainingJob.html ; https://docs.aws.amazon.com/sagemaker/latest/dg/logging-using-cloudtrail.html |
| lightsail.amazonaws.com | CreateInstances | OK | compute_apis。「All Lightsail actions are logged」 | https://docs.aws.amazon.com/lightsail/2016-11-28/api-reference/API_CreateInstances.html ; https://docs.aws.amazon.com/lightsail/latest/userguide/logging-lightsail-api-calls-using-aws-cloudtrail.html |
| autoscaling.amazonaws.com | CreateAutoScalingGroup | OK | compute_apis。「logs all ... control plane operations」 | https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_CreateAutoScalingGroup.html ; https://docs.aws.amazon.com/autoscaling/ec2/userguide/logging-using-cloudtrail.html |
| s3.amazonaws.com | PutBucketPolicy | OK | bucket-level 一覧に名前あり | https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html |
| s3.amazonaws.com | PutBucketAcl | OK | bucket-level 一覧に名前あり | https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html |
| s3.amazonaws.com | DeleteBucketPolicy | OK | bucket-level 一覧に名前あり | https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html |
| s3.amazonaws.com | PutBucketLifecycle | OK | bucket-level 一覧に名前あり。PutBucketLifecycleConfiguration はこの名前で記録 | https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html |
| s3.amazonaws.com | PutBucketPublicAccessBlock | OK | 実際の記録で確認 (2026-11)。bucket-level 一覧にも名前あり | https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html |
| s3.amazonaws.com | DeleteBucketPublicAccessBlock | OK | bucket-level 一覧に名前あり。実際の記録は無い | https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html |
| s3.amazonaws.com | PutAccountPublicAccessBlock | OK | 実際の記録で確認 (2026-11)。eventSource は s3control.amazonaws.com ではなく s3.amazonaws.com | https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html |
| s3.amazonaws.com | DeleteAccountPublicAccessBlock | OK (eventSource は推定) | eventName は S3 の文書で確認。実際の記録は無く、eventSource は Put と同じと推定 | https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html |
| s3.amazonaws.com | PutPublicAccessBlock | 誤り (互換で残す) | 正しくは PutBucketPublicAccessBlock。確認の期間の実際の記録は 0 件。Macie の文書の記述があるのでコードは両方を見る | https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html |
| s3.amazonaws.com | DeletePublicAccessBlock | 誤り (互換で残す) | 正しくは DeleteBucketPublicAccessBlock。Macie の文書の記述があるのでコードは両方を見る | https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html |
| lambda.amazonaws.com | AddPermission (接頭辞一致) | OK | 実名 AddPermission20150331v2。接頭辞で一致 | https://docs.aws.amazon.com/lambda/latest/dg/logging-using-cloudtrail.html |
| lambda.amazonaws.com | CreateFunction (compute_apis。版を除去) | OK | 実名 CreateFunction20150331。apiOf が除去 | https://docs.aws.amazon.com/lambda/latest/dg/logging-using-cloudtrail.html |
| signin.amazonaws.com | ConsoleLogin | OK | 記録例あり | https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html |
| organizations.amazonaws.com | (eventSource のみ) | OK | 記録例あり | https://docs.aws.amazon.com/organizations/latest/userguide/orgs_cloudtrail-integration.html |
| support.amazonaws.com | (eventSource のみ) | OK | 記録例あり | https://docs.aws.amazon.com/awssupport/latest/user/logging-using-cloudtrail.html |
| health.amazonaws.com | (eventSource のみ) | OK | 記録例あり | https://docs.aws.amazon.com/health/latest/ug/logging-using-cloudtrail.html |
| ce.amazonaws.com | (eventSource のみ) | OK | 記録例あり | https://docs.aws.amazon.com/cost-management/latest/userguide/logging-with-cloudtrail.html |

## 記録の形を確かめた操作

名前だけでなく、requestParameters と responseElements の形まで確かめた操作。値は書かない (鍵と型だけ)。

### ecs.amazonaws.com の ExecuteCommand (ADR 0072)

出典: 実際の監査の記録で、2026-11-17 に開発リードが確かめた形 (成功、IAM ユーザーから)。鍵の名前は API リファレンス
(https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ExecuteCommand.html) のとおり。

```
eventSource: ecs.amazonaws.com / eventName: ExecuteCommand / eventType: AwsApiCall / managementEvent: true / readOnly: false
requestParameters: { cluster: <名前。ARN ではなかった>, container: <文字列>, command: <文字列>, interactive: true, task: <32 文字の ID>, dryrun: false }
responseElements: { clusterArn, containerArn, containerName, interactive: true, taskArn,
                    session: { sessionId, streamUrl: "wss://...", tokenValue: "HIDDEN_DUE_TO_SECURITY_REASONS" } }
```

- 要求に、API リファレンスに無い `dryrun` がある
- `tokenValue` は記録で固定の文字列に伏せられている。`streamUrl` は伏せられていない。arata はどちらも取り出さない
- 拒否された呼び出しの形は実例が無い (推定のまま。無い鍵に耐える)

### ssm.amazonaws.com の StartSession (ECS Exec のとき。ADR 0072 の 7 節)

出典: 上と同じ監査の記録で、同じ ECS Exec のときに残っていたもの (2026-11-17 に開発リードが確かめた形)。

```
eventSource: ssm.amazonaws.com / eventName: StartSession / userIdentity.type: AssumedRole / userIdentity.invokedBy: ecs.amazonaws.com
requestParameters: { target: "ecs:..." (114 文字), documentName: <文字列>, parameters: { cloudWatchLogGroupName: [...], command: [...] } }
responseElements: { sessionId, tokenValue (30 文字。上の伏せた形と同じ長さ), streamUrl }
```

- ECS Exec では、ECS が代わりに StartSession を呼ぶ。主体は `AssumedRole` で `invokedBy` が `ecs.amazonaws.com` (どのロールかは確かめていない)
- 同じとき、コンテナの中の SSM のエージェントがタスクロールで ssm の `CreateDataChannel` と、logs の `DescribeLogGroups`・`DescribeLogStreams`・`CreateLogStream` (セッションの記録用) を呼んでいた
- target は `ecs:` で始まる

### wafv2.amazonaws.com の PutLoggingConfiguration (#423)

出典: 実物の記録で、2027-01-02 に開発リードが確かめた形 (鍵の名前だけ)。`CreateWebACL`・`UpdateWebACL`・`DeleteWebACL` は AWS の文書の記録例とも合う
(https://docs.aws.amazon.com/waf/latest/developerguide/understanding-waf-entries.html)。

```
PutLoggingConfiguration  requestParameters: { loggingConfiguration: { logDestinationConfigs, logScope, logType, managedByFirewallManager, redactedFields, resourceArn } }
UpdateWebACL             requestParameters: { defaultAction, id, lockToken, name, rules, scope, visibilityConfig }
```

- 鍵は小文字始まり。API の文書の綴り (`LoggingConfiguration`) とは違う
- フィルタを書いた `PutLoggingConfiguration` と `DeleteLoggingConfiguration` の実物は見ていない。`loggingFilter`・`resourceArn` になるのは推測。arata は大文字始まりでも読む

## 要求の鍵の突き合わせ

`internal/collect/cloudtrail/detail.go` が requestParameters から読む鍵を、AWS の文書の記録例と突き合わせた結果 (2027-01-02)。**API の綴りから記録の綴りは決められない**
(多くのサービスは頭が小文字になるが、Security Hub は大文字のまま記録される)。鍵を足す時は、記録例か実物で確かめて、この表にも足す。
必ず送られる値を読めなかった時は、報告の注記に出る (ADR 0182)。任意の鍵の間違いは出ない。

- 一致: その操作の記録例か、実物の記録で、読む鍵を確かめた
- 同じ形: 同じサービスのほかの操作の記録例と、頭の大文字・小文字がそろう。その操作の記録例は見つかっていない
- 例なし: そのサービスの文書に、比べられる記録例が見つかっていない。鍵は推測

| eventSource | 操作 | 読む鍵 | 結果 | 根拠 |
|---|---|---|---|---|
| wafv2 | PutLoggingConfiguration | `loggingConfiguration.resourceArn` | **違っていた** (#423 で直した) | 上の節 |
| wafv2 | PutLoggingConfiguration・DeleteLoggingConfiguration | `loggingConfiguration.loggingFilter`・`resourceArn` | 同じ形 | 上の節 |
| wafv2 | CreateWebACL・UpdateWebACL・DeleteWebACL | `name`・`scope`・`defaultAction`・`lockToken`・`rules` の `name`・`priority`・`statement`・`action`、返事の `summary.lockToken`・`nextLockToken` | 一致 | [文書の記録例](https://docs.aws.amazon.com/waf/latest/developerguide/understanding-waf-entries.html)。`nextLockToken` から次の `lockToken` へのつながりは、実物の `UpdateWebACL` 2 件で確かめた |
| wafv2 | 同上のルールの中 | `overrideAction`・`managedRuleGroupStatement` (`vendorName`・`name`・`excludedRules`・`ruleActionOverrides`・`actionToUse`)・`ruleGroupReferenceStatement.aRN`・`rateBasedStatement.limit` | 同じ形 | 記録例に無い。実物の `UpdateWebACL` 1 件で、ルールを全部読め、グループと `nextLockToken` も取れた (2027-01-02)。上書き・回数の上限が入っていたかは記録していない。読めなければ「分からない」になる。`overrideAction` の変更 (`count` から `none`) は、実物 2 件で正しく読めた。回数の上限と、グループの中の上書きは、まだ実物で見ていない |
| wafv2 | CreateRuleGroup・UpdateRuleGroup・DeleteRuleGroup・UpdateIPSet・UpdateRegexPatternSet・AssociateWebACL・DisassociateWebACL | 上と同じ鍵と `resourceArn`・`webACLArn` | 同じ形 | 記録例は見つかっていない。大文字始まりでも読む |
| cloudfront | UpdateDistribution | `id`・`ifMatch`・`distributionConfig.webACLId`、返事の `distribution` (`id`・`distributionConfig.webACLId`)・`eTag` | 一致 | [文書の記録例](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/logging_using_cloudtrail.html) だけ。実物は未確認。WebACL の無い配信で鍵ごと無いか空の文字かも未確認 (どちらも「付いていない」と読む) |
| cloudfront | 作る・写す・ステージングの反映・付ける・外す操作 (配信テナントも) | 上と同じ鍵と `webACLArn`・`distributionConfigWithTags` | 同じ形 | 記録例は見つかっていない。大文字・小文字を問わずに読む |
| cloudtrail | UpdateTrail | `name`・`isMultiRegionTrail` | 一致 | [記録例](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-examples.html) |
| cloudtrail | CreateTrail・UpdateTrail | `enableLogFileValidation`・`s3BucketName` | 同じ形 | 同上 |
| cloudtrail | PutEventSelectors・PutInsightSelectors | `trailName`・`eventSelectors` (と中の鍵)・`advancedEventSelectors` (と中の鍵)・`insightSelectors` | 同じ形 | 同上 |
| config | StopConfigurationRecorder・DeleteDeliveryChannel | `configurationRecorderName`・`deliveryChannelName` | 一致 | [記録例](https://docs.aws.amazon.com/config/latest/developerguide/log-api-calls.html) |
| config | DeleteConfigurationRecorder | `configurationRecorderName` | 同じ形 | 同上 |
| securityhub | BatchDisableStandards | `StandardsSubscriptionArns` | 同じ形 (大文字始まり。例は CreateInsight の `Filters`・`Name`) | [記録例](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-ct.html) |
| access-analyzer | DeleteAnalyzer・CreateArchiveRule | `analyzerName`・`ruleName` | 同じ形 (例は CreateAnalyzer の `analyzerName`) | [記録例](https://docs.aws.amazon.com/IAM/latest/UserGuide/logging-using-cloudtrail.html) |
| logs | DeleteLogGroup・DeleteLogStream・PutRetentionPolicy・DeleteSubscriptionFilter | `logGroupName`・`retentionInDays`・`filterName` | 同じ形 (例は CreateExportTask の `logGroupName`) | [記録例](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/logging_cw_api_calls_cwl.html) |
| rds | ModifyDB* | `dBInstanceIdentifier`・`dBClusterIdentifier`・`dBSnapshotIdentifier`・`dBClusterSnapshotIdentifier`・`publiclyAccessible`・`attributeName`・`valuesToAdd` | 同じ形 (例は CreateDBInstance の `dBInstanceIdentifier`) | [記録例](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/logging-using-cloudtrail.html) |
| lambda | AddPermission | `functionName`・`principal`・`functionUrlAuthType`・`principalOrgID`・`sourceAccount`・`sourceArn` | 同じ形 (例は DeleteFunction の `functionName`) | [記録例](https://docs.aws.amazon.com/lambda/latest/dg/logging-using-cloudtrail.html) |
| s3 | PutBucketAcl | `bucketName`・`AccessControlPolicy` (と中の `AccessControlList.Grant`・`Permission`・`Grantee`) | 一致 | [記録例](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-understanding-s3-entries.html) |
| s3 | PutBucketAcl | `Grantee.URI`・`x-amz-acl`・`x-amz-grant-*` | 例なし | 同上の例は `Grantee.ID` だけ |
| s3 | PutBucketPolicy・PutBucketPublicAccessBlock・PutAccountPublicAccessBlock・PutBucketLifecycle | `bucketPolicy`・`PublicAccessBlockConfiguration`・`LifecycleConfiguration` (と中の鍵) | 同じ形 (要求の本文は大文字始まり) | 同上 |
| ec2 | AuthorizeSecurityGroupIngress・ModifySnapshotAttribute・ModifyImageAttribute | `groupId`・`ipPermissions.items` (と中の鍵)・`snapshotId`・`createVolumePermission.add.items`・`imageId`・`launchPermission.add.items` | 同じ形 (例は TerminateInstances の `instancesSet.items`) | [記録例](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html) |
| ec2 | ModifySecurityGroupRules・DeleteFlowLogs | `ModifySecurityGroupRulesRequest`・`DeleteFlowLogsRequest` (と中の大文字始まりの鍵) | 例なし | 同上の例には、この形が無い |
| guardduty | UpdateDetector・CreateFilter など | `detectorId`・`enable`・`features`・`action` | 例なし | [文書](https://docs.aws.amazon.com/guardduty/latest/ug/logging-using-cloudtrail.html) から記録例を読み取れなかった |
| secretsmanager | GetSecretValue | `secretId` | 一致 | 実物の記録で確かめた (2027-01-02。鍵の名前だけ) |
| secretsmanager | BatchGetSecretValue | `secretIdList`・`filters` | 例なし | [文書](https://docs.aws.amazon.com/secretsmanager/latest/userguide/cloudtrail_log_entries.html) に requestParameters の例が無い |
| ssm | GetParameter・GetParameters・GetParametersByPath | `name`・`names`・`path`・`withDecryption`・`recursive` | 同じ形 (例は DeleteDocument の `name`。StartConnection は大文字始まりで、操作で違う) | [記録例](https://docs.aws.amazon.com/systems-manager/latest/userguide/monitoring-cloudtrail-logs.html) |
