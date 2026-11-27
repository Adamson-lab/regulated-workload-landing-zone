variable "cidr" {
  type    = string
  default = "10.40.0.0/16"
}

variable "availability_zones" {
  type = list(string)
}

variable "transit_gateway_id" {
  type = string
}

variable "inspection_attachment_id" {
  description = "TGW attachment of the central inspection VPC (AWS Network Firewall)"
  type        = string
}

variable "edge_cidr" {
  description = "CIDR of the edge (ALB/WAF) VPC — the only permitted inbound source"
  type        = string
}

variable "organization_id" {
  type = string
}

variable "flow_log_bucket" {
  type = string
}

variable "tags" {
  type = map(string)
}

output "vpc_id" {
  value = aws_vpc.cde.id
}

output "app_subnet_ids" {
  value = [for k, s in aws_subnet.this : s.id if local.subnets[k].tier == "app"]
}

output "data_subnet_ids" {
  value = [for k, s in aws_subnet.this : s.id if local.subnets[k].tier == "data"]
}

output "security_group_ids" {
  value = { app = aws_security_group.app.id, data = aws_security_group.data.id, endpoints = aws_security_group.endpoints.id }
}
