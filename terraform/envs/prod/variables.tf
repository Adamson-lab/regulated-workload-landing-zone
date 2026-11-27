variable "home_region" {
  type    = string
  default = "eu-west-1"
}

variable "name_prefix" {
  type    = string
  default = "acme"
}

variable "cost_center" {
  type    = string
  default = "CC-1031-SECURITY"
}

variable "accounts" {
  description = "Account ids by role"
  type = object({
    log_archive = string
    security    = string
    pci_cde     = string
    hipaa       = string
  })
}

variable "availability_zones" {
  type    = list(string)
  default = ["eu-west-1a", "eu-west-1b", "eu-west-1c"]
}

variable "transit_gateway_id" {
  type = string
}

variable "inspection_attachment_id" {
  type = string
}

variable "auditor_role_arns" {
  type = list(string)
}

variable "key_admin_role_arns" {
  type = list(string)
}

variable "github_repo" {
  type    = string
  default = "Adamson-lab/regulated-workload-landing-zone"
}

variable "alert_emails" {
  type = list(string)
}

variable "backup_vault_arns" {
  type = object({ pci = string, hipaa = string })
}
