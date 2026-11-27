# Log Archive account: the single, immutable source of audit truth.
#   - Organization CloudTrail (all accounts, all regions, log file validation)
#   - S3 Object Lock in COMPLIANCE mode: not even root can shorten retention
#   - Dedicated CMK; only CloudTrail/Config can encrypt, only auditors can decrypt
#   - Separate evidence bucket for sealed rlz evidence packs

terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 5.40" }
  }
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  buckets = {
    archive  = { name = "${var.name_prefix}-org-log-archive", purpose = "log-archive", days = var.retention_days }
    evidence = { name = "${var.name_prefix}-audit-evidence", purpose = "log-archive", days = var.evidence_retention_days }
  }
}

resource "aws_kms_key" "logs" {
  description             = "Org audit log encryption"
  enable_key_rotation     = true
  rotation_period_in_days = 365
  deletion_window_in_days = 30
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Sid = "RootAdmin", Effect = "Allow", Principal = { AWS = "arn:${data.aws_partition.current.partition}:iam::${local.account_id}:root" }, Action = "kms:*", Resource = "*" },
      {
        Sid       = "CloudTrailEncrypt", Effect = "Allow", Principal = { Service = "cloudtrail.amazonaws.com" },
        Action    = ["kms:GenerateDataKey*", "kms:DescribeKey"], Resource = "*",
        Condition = { StringLike = { "kms:EncryptionContext:aws:cloudtrail:arn" = "arn:${data.aws_partition.current.partition}:cloudtrail:*:*:trail/*" } }
      },
      {
        Sid = "AuditorsDecrypt", Effect = "Allow", Principal = { AWS = var.auditor_role_arns },
        Action = ["kms:Decrypt", "kms:DescribeKey"], Resource = "*"
      },
    ]
  })
  tags = merge(var.tags, { "data-classification" = "confidential" })
}

resource "aws_kms_alias" "logs" {
  name          = "alias/rlz-audit-logs"
  target_key_id = aws_kms_key.logs.key_id
}

resource "aws_s3_bucket" "this" {
  for_each            = local.buckets
  bucket              = each.value.name
  object_lock_enabled = true
  force_destroy       = false
  tags                = merge(var.tags, { purpose = each.value.purpose, "data-classification" = "confidential" })
}

resource "aws_s3_bucket_versioning" "this" {
  for_each = aws_s3_bucket.this
  bucket   = each.value.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_object_lock_configuration" "this" {
  for_each = local.buckets
  bucket   = aws_s3_bucket.this[each.key].id
  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = each.value.days
    }
  }
  depends_on = [aws_s3_bucket_versioning.this]
}

resource "aws_s3_bucket_server_side_encryption_configuration" "this" {
  for_each = aws_s3_bucket.this
  bucket   = each.value.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.logs.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "this" {
  for_each                = aws_s3_bucket.this
  bucket                  = each.value.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "archive" {
  bucket = aws_s3_bucket.this["archive"].id
  rule {
    id     = "tiering"
    status = "Enabled"
    filter {}
    # PCI 10.5.1: 3 months immediately available, remainder may be archived
    transition {
      days          = 90
      storage_class = "GLACIER_IR"
    }
    transition {
      days          = 365
      storage_class = "DEEP_ARCHIVE"
    }
  }
}

resource "aws_s3_bucket_policy" "archive" {
  bucket = aws_s3_bucket.this["archive"].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid = "DenyInsecureTransport", Effect = "Deny", Principal = "*", Action = "s3:*",
        Resource  = [aws_s3_bucket.this["archive"].arn, "${aws_s3_bucket.this["archive"].arn}/*"],
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      {
        Sid = "CloudTrailAclCheck", Effect = "Allow", Principal = { Service = "cloudtrail.amazonaws.com" },
        Action = "s3:GetBucketAcl", Resource = aws_s3_bucket.this["archive"].arn
      },
      {
        Sid = "CloudTrailWrite", Effect = "Allow", Principal = { Service = "cloudtrail.amazonaws.com" },
        Action    = "s3:PutObject", Resource = "${aws_s3_bucket.this["archive"].arn}/AWSLogs/*",
        Condition = { StringEquals = { "s3:x-amz-acl" = "bucket-owner-full-control" } }
      },
      {
        Sid = "DenyDeleteEvenForAdmins", Effect = "Deny", Principal = "*",
        Action   = ["s3:DeleteObject", "s3:DeleteObjectVersion", "s3:PutLifecycleConfiguration", "s3:PutBucketObjectLockConfiguration"],
        Resource = [aws_s3_bucket.this["archive"].arn, "${aws_s3_bucket.this["archive"].arn}/*"],
        Condition = { ArnNotLike = { "aws:PrincipalArn" = "arn:${data.aws_partition.current.partition}:iam::*:role/rlz-breakglass-*" } }
      },
    ]
  })
}

resource "aws_cloudtrail" "org" {
  name                          = "rlz-org-trail"
  s3_bucket_name                = aws_s3_bucket.this["archive"].id
  is_organization_trail         = true
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  kms_key_id                    = aws_kms_key.logs.arn
  cloud_watch_logs_group_arn    = "${aws_cloudwatch_log_group.trail.arn}:*"
  cloud_watch_logs_role_arn     = aws_iam_role.trail_to_cwl.arn

  # Data events for regulated buckets (PAN/PHI object access = PCI 10.2.1.1 / HIPAA 164.312(b))
  advanced_event_selector {
    name = "Management events"
    field_selector {
      field  = "eventCategory"
      equals = ["Management"]
    }
  }
  advanced_event_selector {
    name = "Regulated S3 data events"
    field_selector {
      field  = "eventCategory"
      equals = ["Data"]
    }
    field_selector {
      field  = "resources.type"
      equals = ["AWS::S3::Object"]
    }
  }
  tags       = var.tags
  depends_on = [aws_s3_bucket_policy.archive]
}

resource "aws_cloudwatch_log_group" "trail" {
  name              = "/rlz/org-trail"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.logs.arn
  tags              = var.tags
}

resource "aws_iam_role" "trail_to_cwl" {
  name = "rlz-cloudtrail-to-cwl"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "cloudtrail.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  tags = var.tags
}

resource "aws_iam_role_policy" "trail_to_cwl" {
  role = aws_iam_role.trail_to_cwl.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${aws_cloudwatch_log_group.trail.arn}:*" }]
  })
}
