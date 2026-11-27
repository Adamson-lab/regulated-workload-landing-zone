# Security Tooling (delegated administrator) account.
# Detective controls are turned on for every current AND future account
# (auto-enable), so a newly vended PCI account is monitored before its first workload.

terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 5.40" }
  }
}

data "aws_region" "current" {}
data "aws_partition" "current" {}

# ---------------- GuardDuty (PCI 11.5.1, HIPAA 164.308(a)(1)(ii)(D))
resource "aws_guardduty_detector" "this" {
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"
  tags                         = var.tags
}

resource "aws_guardduty_organization_configuration" "this" {
  detector_id                      = aws_guardduty_detector.this.id
  auto_enable_organization_members = "ALL"
}

resource "aws_guardduty_organization_configuration_feature" "features" {
  for_each    = toset(["S3_DATA_EVENTS", "EKS_AUDIT_LOGS", "EBS_MALWARE_PROTECTION", "RDS_LOGIN_EVENTS", "LAMBDA_NETWORK_LOGS", "RUNTIME_MONITORING"])
  detector_id = aws_guardduty_detector.this.id
  name        = each.value
  auto_enable = "ALL"
}

# ---------------- Security Hub with PCI DSS + FSBP standards (PCI 12.4.2, SOC2 CC4.1)
resource "aws_securityhub_account" "this" {
  enable_default_standards  = false
  control_finding_generator = "SECURITY_CONTROL"
  auto_enable_controls      = true
}

resource "aws_securityhub_organization_configuration" "this" {
  auto_enable           = false
  auto_enable_standards = "NONE"
  organization_configuration {
    configuration_type = "CENTRAL"
  }
  depends_on = [aws_securityhub_finding_aggregator.this]
}

resource "aws_securityhub_finding_aggregator" "this" {
  linking_mode = "ALL_REGIONS"
  depends_on   = [aws_securityhub_account.this]
}

resource "aws_securityhub_standards_subscription" "pci" {
  standards_arn = "arn:${data.aws_partition.current.partition}:securityhub:${data.aws_region.current.name}::standards/pci-dss/v/4.0.1"
  depends_on    = [aws_securityhub_account.this]
}

resource "aws_securityhub_standards_subscription" "fsbp" {
  standards_arn = "arn:${data.aws_partition.current.partition}:securityhub:${data.aws_region.current.name}::standards/aws-foundational-security-best-practices/v/1.0.0"
  depends_on    = [aws_securityhub_account.this]
}

resource "aws_securityhub_standards_subscription" "nist" {
  standards_arn = "arn:${data.aws_partition.current.partition}:securityhub:${data.aws_region.current.name}::standards/nist-800-53/v/5.0.0"
  depends_on    = [aws_securityhub_account.this]
}

# Central configuration policy: regulated OUs get every PCI control, no opt-out.
resource "aws_securityhub_configuration_policy" "regulated" {
  name        = "rlz-regulated"
  description = "PCI DSS 4.0.1 + FSBP + NIST 800-53, all controls enabled"
  configuration_policy {
    service_enabled = true
    enabled_standard_arns = [
      aws_securityhub_standards_subscription.pci.standards_arn,
      aws_securityhub_standards_subscription.fsbp.standards_arn,
      aws_securityhub_standards_subscription.nist.standards_arn,
    ]
    security_controls_configuration {
      disabled_control_identifiers = []
    }
  }
  depends_on = [aws_securityhub_organization_configuration.this]
}

resource "aws_securityhub_configuration_policy_association" "regulated" {
  for_each  = toset(var.regulated_ou_ids)
  target_id = each.value
  policy_id = aws_securityhub_configuration_policy.regulated.id
}

# ---------------- Inspector v2 (PCI 6.3.3 / 11.3.1)
resource "aws_inspector2_enabler" "this" {
  account_ids    = [var.security_account_id]
  resource_types = ["EC2", "ECR", "LAMBDA", "LAMBDA_CODE"]
}

resource "aws_inspector2_organization_configuration" "this" {
  auto_enable {
    ec2         = true
    ecr         = true
    lambda      = true
    lambda_code = true
  }
  depends_on = [aws_inspector2_enabler.this]
}

# ---------------- Macie: find PAN / PHI where it should not be (PCI 12.5.2)
resource "aws_macie2_account" "this" {
  finding_publishing_frequency = "FIFTEEN_MINUTES"
  status                       = "ENABLED"
}

resource "aws_macie2_organization_configuration" "this" {
  auto_enable = true
  depends_on  = [aws_macie2_account.this]
}

resource "aws_macie2_custom_data_identifier" "mrn" {
  name                   = "medical-record-number"
  regex                  = "MRN[-: ]?[0-9]{6,10}"
  keywords               = ["MRN", "medical record"]
  maximum_match_distance = 50
  tags                   = var.tags
  depends_on             = [aws_macie2_account.this]
}

# ---------------- AWS Config conformance packs (org-wide)
resource "aws_config_organization_conformance_pack" "pci" {
  name          = "rlz-pci-dss"
  template_body = file("${path.module}/conformance/pci-core.yaml")
}

resource "aws_config_organization_conformance_pack" "hipaa" {
  name          = "rlz-hipaa"
  template_body = file("${path.module}/conformance/hipaa-core.yaml")
}

# ---------------- IAM Access Analyzer (external + unused access)
resource "aws_accessanalyzer_analyzer" "org" {
  analyzer_name = "rlz-org-external"
  type          = "ORGANIZATION"
  tags          = var.tags
}

resource "aws_accessanalyzer_analyzer" "unused" {
  analyzer_name = "rlz-org-unused"
  type          = "ORGANIZATION_UNUSED_ACCESS"
  configuration {
    unused_access {
      unused_access_age = 90 # PCI 8.2.6: inactive accounts removed within 90 days
    }
  }
  tags = var.tags
}

# ---------------- Route critical findings to the SOC (PCI 10.4.1 / 12.10.5)
resource "aws_cloudwatch_event_rule" "critical_findings" {
  name        = "rlz-critical-findings"
  description = "Security Hub CRITICAL/HIGH findings on regulated accounts"
  event_pattern = jsonencode({
    source        = ["aws.securityhub"]
    "detail-type" = ["Security Hub Findings - Imported"]
    detail = {
      findings = {
        Severity   = { Label = ["CRITICAL", "HIGH"] }
        Workflow   = { Status = ["NEW"] }
        RecordState = ["ACTIVE"]
      }
    }
  })
  tags = var.tags
}

resource "aws_sns_topic" "soc" {
  name              = "rlz-soc-critical"
  kms_master_key_id = var.kms_key_arn
  tags              = var.tags
}

resource "aws_cloudwatch_event_target" "soc" {
  rule = aws_cloudwatch_event_rule.critical_findings.name
  arn  = aws_sns_topic.soc.arn
}
