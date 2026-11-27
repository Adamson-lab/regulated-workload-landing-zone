variable "scp_dir" {
  description = "Directory containing SCP JSON documents (policies/scp)"
  type        = string
}

variable "tags" {
  type = map(string)
}

output "organization_id" {
  value = aws_organizations_organization.this.id
}

output "root_id" {
  value = local.root_id
}

output "ou_ids" {
  description = "Map of OU name -> id (top-level and regulated)"
  value = merge(
    { for k, v in aws_organizations_organizational_unit.top : k => v.id },
    { for k, v in aws_organizations_organizational_unit.regulated : k => v.id },
  )
}
