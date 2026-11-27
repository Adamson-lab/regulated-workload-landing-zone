# Baseline applied to every vended workload account, parameterised by regime.
# A PCI account and a HIPAA account get the same skeleton with different dials.

terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 5.40" }
  }
}

locals {
  regime_defaults = {
    "pci-cde"       = { classification = "restricted-pci", password_age = 90, session_hours = 1, require_inspector = true }
    "pci-connected" = { classification = "restricted-pci", password_age = 90, session_hours = 4, require_inspector = true }
    "hipaa"         = { classification = "restricted-phi", password_age = 90, session_hours = 4, require_inspector = true }
    "soc2"          = { classification = "confidential", password_age = 90, session_hours = 8, require_inspector = false }
  }
  r = local.regime_defaults[var.compliance_scope]
  tags = merge(var.tags, {
    "compliance-scope"    = var.compliance_scope
    "data-classification" = local.r.classification
    "owner"               = var.owner
  })
}

# Account-level S3 public access block (cannot be undone: SCP deny-unencrypted-storage)
resource "aws_s3_account_public_access_block" "this" {
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Break-glass users only — normal humans federate via IAM Identity Center
resource "aws_iam_account_password_policy" "this" {
  minimum_password_length        = 14  # PCI 8.3.6 (12+)
  require_lowercase_characters   = true
  require_uppercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  password_reuse_prevention      = 24  # PCI 8.3.7 (last 4) exceeded
  max_password_age               = local.r.password_age
  allow_users_to_change_password = true
}

# Workload deploy role: scoped, permission-boundary-enforced, OIDC from CI only
resource "aws_iam_role" "deployer" {
  name                 = "rlz-workload-deployer"
  max_session_duration = local.r.session_hours * 3600
  permissions_boundary = aws_iam_policy.boundary.arn
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = var.github_oidc_provider_arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = { "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com" }
        StringLike   = { "token.actions.githubusercontent.com:sub" = "repo:${var.github_repo}:environment:${var.environment}" }
      }
    }]
  })
  tags = local.tags
}

# Permissions boundary: even an over-broad policy attached later cannot escalate.
resource "aws_iam_policy" "boundary" {
  name        = "rlz-workload-boundary"
  description = "Caps every workload role: no IAM user creation, no security service tampering, no boundary removal"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Sid = "AllowWorkloadServices", Effect = "Allow", Action = var.allowed_service_actions, Resource = "*" },
      {
        Sid    = "DenyPrivilegeEscalation", Effect = "Deny",
        Action = ["iam:CreateUser", "iam:CreateAccessKey", "iam:DeleteRolePermissionsBoundary",
                  "iam:PutRolePermissionsBoundary", "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion",
                  "organizations:*", "account:*"],
        Resource = "*"
      },
      {
        Sid = "RolesMustCarryBoundary", Effect = "Deny", Action = ["iam:CreateRole"], Resource = "*",
        Condition = { StringNotEquals = { "iam:PermissionsBoundary" = "arn:aws:iam::${var.account_id}:policy/rlz-workload-boundary" } }
      },
    ]
  })
  tags = local.tags
}

# Read-only auditor role for QSA / SOC 2 auditor walkthroughs
resource "aws_iam_role" "auditor" {
  name                 = "rlz-auditor-readonly"
  max_session_duration = 4 * 3600
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow", Principal = { AWS = var.auditor_principal_arns }, Action = "sts:AssumeRole",
      Condition = { Bool = { "aws:MultiFactorAuthPresent" = "true" } }
    }]
  })
  tags = local.tags
}

resource "aws_iam_role_policy_attachment" "auditor" {
  for_each   = toset(["arn:aws:iam::aws:policy/SecurityAudit", "arn:aws:iam::aws:policy/job-function/ViewOnlyAccess"])
  role       = aws_iam_role.auditor.name
  policy_arn = each.value
}

# Regulated budget alarm — unusual spend is a classic cryptomining/compromise signal
resource "aws_budgets_budget" "guard" {
  name         = "rlz-${var.compliance_scope}-monthly"
  budget_type  = "COST"
  limit_amount = var.monthly_budget_usd
  limit_unit   = "USD"
  time_unit    = "MONTHLY"
  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 120
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = var.alert_emails
  }
}
