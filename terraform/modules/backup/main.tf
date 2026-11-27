# Immutable backups: AWS Backup vault lock in compliance mode + cross-account copy.
# A ransomware actor with admin in the workload account still cannot delete
# recovery points (HIPAA 164.308(a)(7), SOC 2 A1.2/A1.3, PCI 12.10.1).

terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 5.40" }
  }
}

resource "aws_backup_vault" "regulated" {
  name        = "rlz-regulated-vault"
  kms_key_arn = var.kms_key_arn
  tags        = var.tags
}

resource "aws_backup_vault_lock_configuration" "regulated" {
  backup_vault_name   = aws_backup_vault.regulated.name
  min_retention_days  = var.min_retention_days
  max_retention_days  = var.max_retention_days
  changeable_for_days = 3 # after 3 days the lock is permanent (compliance mode)
}

resource "aws_backup_plan" "regulated" {
  name = "rlz-regulated"

  rule {
    rule_name                = "daily-35d"
    target_vault_name        = aws_backup_vault.regulated.name
    schedule                 = "cron(0 3 * * ? *)"
    start_window             = 60
    completion_window        = 360
    enable_continuous_backup = true # PITR for RDS/S3
    lifecycle {
      delete_after = 35
    }
    copy_action {
      destination_vault_arn = var.cross_account_vault_arn
      lifecycle {
        delete_after = 35
      }
    }
  }

  rule {
    rule_name         = "monthly-7y"
    target_vault_name = aws_backup_vault.regulated.name
    schedule          = "cron(0 4 1 * ? *)"
    lifecycle {
      cold_storage_after = 90
      delete_after       = 2555
    }
    copy_action {
      destination_vault_arn = var.cross_account_vault_arn
      lifecycle {
        cold_storage_after = 90
        delete_after       = 2555
      }
    }
  }
  tags = var.tags
}

resource "aws_iam_role" "backup" {
  name = "rlz-backup-service"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "backup.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  tags = var.tags
}

resource "aws_iam_role_policy_attachment" "backup" {
  for_each = toset([
    "arn:aws:iam::aws:policy/service-role/AWSBackupServiceRolePolicyForBackup",
    "arn:aws:iam::aws:policy/service-role/AWSBackupServiceRolePolicyForRestores",
  ])
  role       = aws_iam_role.backup.name
  policy_arn = each.value
}

# Everything tagged backup=regulated is protected automatically
resource "aws_backup_selection" "tagged" {
  name         = "rlz-tagged"
  plan_id      = aws_backup_plan.regulated.id
  iam_role_arn = aws_iam_role.backup.arn
  selection_tag {
    type  = "STRINGEQUALS"
    key   = "backup"
    value = "regulated"
  }
}

# Restore testing: proves recoverability continuously (HIPAA 164.308(a)(7)(ii)(D))
resource "aws_backup_restore_testing_plan" "monthly" {
  name                         = "rlz_monthly_restore_test"
  schedule_expression          = "cron(0 6 15 * ? *)"
  start_window_hours           = 4
  recovery_point_selection {
    algorithm             = "LATEST_WITHIN_WINDOW"
    include_vaults        = [aws_backup_vault.regulated.arn]
    recovery_point_types  = ["SNAPSHOT"]
    selection_window_days = 7
  }
}
