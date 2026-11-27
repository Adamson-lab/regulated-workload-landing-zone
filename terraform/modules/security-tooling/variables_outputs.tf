variable "security_account_id" {
  type = string
}

variable "regulated_ou_ids" {
  description = "OU ids that receive the regulated Security Hub configuration policy"
  type        = list(string)
}

variable "kms_key_arn" {
  type = string
}

variable "tags" {
  type = map(string)
}

output "guardduty_detector_id" {
  value = aws_guardduty_detector.this.id
}

output "soc_topic_arn" {
  value = aws_sns_topic.soc.arn
}
