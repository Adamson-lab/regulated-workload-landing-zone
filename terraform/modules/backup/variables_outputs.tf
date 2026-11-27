variable "kms_key_arn" {
  type = string
}

variable "cross_account_vault_arn" {
  description = "Vault in the isolated backup account (different blast radius)"
  type        = string
}

variable "min_retention_days" {
  type    = number
  default = 35
}

variable "max_retention_days" {
  type    = number
  default = 2555
}

variable "tags" {
  type = map(string)
}

output "vault_arn" {
  value = aws_backup_vault.regulated.arn
}
