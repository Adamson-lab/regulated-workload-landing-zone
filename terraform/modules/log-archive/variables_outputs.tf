variable "name_prefix" {
  type = string
}

variable "retention_days" {
  description = "Audit log WORM retention. 2190 (6y) covers HIPAA 164.316(b)(2)(i) and PCI 10.5.1 (12 months)."
  type        = number
  default     = 2190
  validation {
    condition     = var.retention_days >= 365
    error_message = "PCI DSS 10.5.1 requires at least 12 months of audit log retention."
  }
}

variable "evidence_retention_days" {
  type    = number
  default = 2555 # 7 years for SOX-adjacent audit evidence
}

variable "auditor_role_arns" {
  description = "Read-only roles for internal audit / QSA access"
  type        = list(string)
}

variable "tags" {
  type = map(string)
}

output "archive_bucket" {
  value = aws_s3_bucket.this["archive"].id
}

output "evidence_bucket" {
  value = aws_s3_bucket.this["evidence"].id
}

output "log_kms_key_arn" {
  value = aws_kms_key.logs.arn
}

output "trail_arn" {
  value = aws_cloudtrail.org.arn
}
