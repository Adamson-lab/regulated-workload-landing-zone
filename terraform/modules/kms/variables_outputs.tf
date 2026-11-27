variable "data_classes" {
  description = "Which data-class keys this account needs: any of pci, phi, confidential"
  type        = list(string)
  validation {
    condition     = alltrue([for c in var.data_classes : contains(["pci", "phi", "confidential"], c)])
    error_message = "data_classes must be drawn from pci, phi, confidential."
  }
}

variable "rotation_days" {
  description = "Automatic rotation period (PCI 3.7.4 cryptoperiod)"
  type        = number
  default     = 365
}

variable "key_admin_role_arns" {
  type = list(string)
}

variable "key_user_role_arns" {
  description = "Map of data class -> roles allowed to use that key"
  type        = map(list(string))
  default     = {}
}

variable "ebs_default_class" {
  type    = string
  default = "confidential"
}

variable "tags" {
  type = map(string)
}

output "key_arns" {
  value = { for k, v in aws_kms_key.this : k => v.arn }
}
