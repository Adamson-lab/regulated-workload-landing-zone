# Key hierarchy by data class (PCI 3.6/3.7, HIPAA 164.312(a)(2)(iv)).
# One CMK per data class per account. A PHI key can never decrypt PAN and vice
# versa, and key administrators can never use keys (separation of duties, PCI 3.6.1.2).

terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 5.40" }
  }
}

data "aws_caller_identity" "current" {}

locals {
  classes = {
    pci = { classification = "restricted-pci", scope = "pci-cde", desc = "Cardholder data (PAN) - tokenizer & card vault" }
    phi = { classification = "restricted-phi", scope = "hipaa", desc = "ePHI - clinical records" }
    confidential = { classification = "confidential", scope = "soc2", desc = "Customer confidential data (SOC 2 C1)" }
  }
  enabled = { for k, v in local.classes : k => v if contains(var.data_classes, k) }
}

resource "aws_kms_key" "this" {
  for_each                 = local.enabled
  description              = each.value.desc
  enable_key_rotation      = true
  rotation_period_in_days  = var.rotation_days
  deletion_window_in_days  = 30
  multi_region             = false
  customer_master_key_spec = "SYMMETRIC_DEFAULT"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([
      {
        Sid = "KeyAdministrationNoUse", Effect = "Allow",
        Principal = { AWS = var.key_admin_role_arns },
        Action = ["kms:Create*", "kms:Describe*", "kms:Enable*", "kms:List*", "kms:Put*", "kms:Update*",
                  "kms:Revoke*", "kms:Get*", "kms:TagResource", "kms:UntagResource"],
        Resource = "*"
      },
      {
        Sid = "DenyAdminsFromUsingKey", Effect = "Deny",
        Principal = { AWS = var.key_admin_role_arns },
        Action = ["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey*", "kms:ReEncrypt*"], Resource = "*"
      },
      {
        Sid = "AccountRootRecovery", Effect = "Allow",
        Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" },
        Action = ["kms:Describe*", "kms:Get*", "kms:List*", "kms:PutKeyPolicy"], Resource = "*"
      },
      ], length(lookup(var.key_user_role_arns, each.key, [])) == 0 ? [] : [
      {
        Sid = "KeyUseByWorkloadOnly", Effect = "Allow",
        Principal = { AWS = lookup(var.key_user_role_arns, each.key, []) },
        Action    = ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:DescribeKey"],
        Resource  = "*",
        Condition = { StringEquals = { "kms:CallerAccount" = data.aws_caller_identity.current.account_id } }
      },
      {
        Sid = "AllowAWSServiceGrants", Effect = "Allow",
        Principal = { AWS = lookup(var.key_user_role_arns, each.key, []) },
        Action = ["kms:CreateGrant", "kms:ListGrants", "kms:RevokeGrant"], Resource = "*",
        Condition = { Bool = { "kms:GrantIsForAWSResource" = "true" } }
      },
    ])
  })

  tags = merge(var.tags, {
    "data-classification" = each.value.classification
    "compliance-scope"    = each.value.scope
  })
}

resource "aws_kms_alias" "this" {
  for_each      = aws_kms_key.this
  name          = "alias/rlz-${each.key}"
  target_key_id = each.value.key_id
}

resource "aws_ebs_encryption_by_default" "this" {
  enabled = true
}

resource "aws_ebs_default_kms_key" "this" {
  count   = contains(var.data_classes, var.ebs_default_class) ? 1 : 0
  key_arn = aws_kms_key.this[var.ebs_default_class].arn
}
