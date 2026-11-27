variable "compliance_scope" {
  type = string
  validation {
    condition     = contains(["pci-cde", "pci-connected", "hipaa", "soc2"], var.compliance_scope)
    error_message = "compliance_scope must be pci-cde, pci-connected, hipaa or soc2."
  }
}

variable "account_id" {
  type = string
}

variable "owner" {
  type = string
}

variable "environment" {
  type    = string
  default = "prod"
}

variable "github_repo" {
  description = "owner/repo allowed to deploy into this account via OIDC"
  type        = string
}

variable "github_oidc_provider_arn" {
  type = string
}

variable "allowed_service_actions" {
  type    = list(string)
  default = ["ec2:*", "ecs:*", "ecr:*", "elasticloadbalancing:*", "rds:*", "s3:*", "kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey*", "logs:*", "cloudwatch:*", "secretsmanager:GetSecretValue", "iam:PassRole", "iam:CreateRole", "iam:AttachRolePolicy", "iam:PutRolePolicy", "iam:GetRole", "iam:TagRole"]
}

variable "auditor_principal_arns" {
  type = list(string)
}

variable "monthly_budget_usd" {
  type    = string
  default = "5000"
}

variable "alert_emails" {
  type = list(string)
}

variable "tags" {
  type = map(string)
}

output "deployer_role_arn" {
  value = aws_iam_role.deployer.arn
}

output "auditor_role_arn" {
  value = aws_iam_role.auditor.arn
}

output "tags" {
  description = "Canonical tags for every resource in this account"
  value       = local.tags
}
