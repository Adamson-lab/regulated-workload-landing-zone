# Organization structure: compliance boundaries are OU boundaries.
# SCPs are attached by OU so every account vended into an OU inherits the
# guardrails of its regulatory regime — no per-account configuration drift.

terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 5.40" }
  }
}

resource "aws_organizations_organization" "this" {
  feature_set = "ALL"
  aws_service_access_principals = [
    "cloudtrail.amazonaws.com",
    "config.amazonaws.com",
    "config-multiaccountsetup.amazonaws.com",
    "guardduty.amazonaws.com",
    "securityhub.amazonaws.com",
    "inspector2.amazonaws.com",
    "macie.amazonaws.com",
    "malware-protection.guardduty.amazonaws.com",
    "backup.amazonaws.com",
    "sso.amazonaws.com",
    "access-analyzer.amazonaws.com",
    "member.org.stacksets.cloudformation.amazonaws.com",
  ]
  enabled_policy_types = ["SERVICE_CONTROL_POLICY", "TAG_POLICY", "BACKUP_POLICY", "RESOURCE_CONTROL_POLICY"]
}

locals {
  root_id = aws_organizations_organization.this.roots[0].id

  # Top-level OUs
  top_ous = ["Security", "Infrastructure", "Workloads", "Sandbox", "Suspended"]

  # Regulated sub-OUs under Workloads. Each maps to a regime and its extra SCPs.
  regulated_ous = {
    "PCI-CDE"       = ["cde-no-internet"]
    "PCI-Connected" = []
    "HIPAA"         = ["hipaa-eligible-services"]
    "SOC2-General"  = []
  }

  # Baseline SCPs applied at the root (inherited by everything but management)
  root_scps = ["deny-root-and-iam-users", "protect-security-services", "deny-unapproved-regions", "deny-unencrypted-storage"]
  all_scps  = toset(concat(local.root_scps, flatten(values(local.regulated_ous))))
}

resource "aws_organizations_organizational_unit" "top" {
  for_each  = toset(local.top_ous)
  name      = each.value
  parent_id = local.root_id
  tags      = merge(var.tags, { "compliance-scope" = "shared" })
}

resource "aws_organizations_organizational_unit" "regulated" {
  for_each  = local.regulated_ous
  name      = each.key
  parent_id = aws_organizations_organizational_unit.top["Workloads"].id
  tags = merge(var.tags, {
    "compliance-scope" = lower(replace(each.key, "-General", ""))
  })
}

resource "aws_organizations_policy" "scp" {
  for_each    = local.all_scps
  name        = each.value
  description = "RLZ guardrail: ${each.value}"
  type        = "SERVICE_CONTROL_POLICY"
  content     = file("${var.scp_dir}/${each.value}.json")
  tags        = var.tags
}

resource "aws_organizations_policy_attachment" "root" {
  for_each  = toset(local.root_scps)
  policy_id = aws_organizations_policy.scp[each.value].id
  target_id = local.root_id
}

resource "aws_organizations_policy_attachment" "regulated" {
  for_each = merge([
    for ou, scps in local.regulated_ous : { for s in scps : "${ou}/${s}" => { ou = ou, scp = s } }
  ]...)
  policy_id = aws_organizations_policy.scp[each.value.scp].id
  target_id = aws_organizations_organizational_unit.regulated[each.value.ou].id
}

# Suspended OU: deny everything (quarantine for compromised / offboarded accounts)
resource "aws_organizations_policy" "deny_all" {
  name    = "quarantine-deny-all"
  type    = "SERVICE_CONTROL_POLICY"
  content = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Deny", Action = "*", Resource = "*" }] })
  tags    = var.tags
}

resource "aws_organizations_policy_attachment" "quarantine" {
  policy_id = aws_organizations_policy.deny_all.id
  target_id = aws_organizations_organizational_unit.top["Suspended"].id
}

# Tag policy: enforce allowed values for data-classification across the org
resource "aws_organizations_policy" "tag_policy" {
  name = "rlz-data-classification"
  type = "TAG_POLICY"
  content = jsonencode({
    tags = {
      "data-classification" = {
        tag_key   = { "@@assign" = "data-classification" }
        tag_value = { "@@assign" = ["public", "internal", "confidential", "restricted-pci", "restricted-phi"] }
        enforced_for = { "@@assign" = ["s3:bucket", "rds:db", "dynamodb:table", "ec2:volume", "kms:key", "secretsmanager:secret"] }
      }
      "compliance-scope" = {
        tag_key   = { "@@assign" = "compliance-scope" }
        tag_value = { "@@assign" = ["pci-cde", "pci-connected", "hipaa", "soc2", "shared", "out-of-scope"] }
      }
    }
  })
  tags = var.tags
}

resource "aws_organizations_policy_attachment" "tag_policy" {
  policy_id = aws_organizations_policy.tag_policy.id
  target_id = local.root_id
}
