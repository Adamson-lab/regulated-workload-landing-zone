# Cardholder Data Environment network.
#
#   internet ──► edge (pay-edge acct, ALB+WAF) ──► TGW ──► inspection VPC (Network Firewall)
#                                                           │
#                                                           ▼
#                                         CDE VPC  (NO IGW, NO public IPs, NO peering)
#                                           ├─ app subnets   (payment-api, tokenizer)
#                                           ├─ data subnets  (card vault — no route out at all)
#                                           └─ endpoint subnets (PrivateLink to AWS APIs)
#
# Every packet into or out of the CDE crosses the inspection firewall
# (PCI 1.3.1/1.3.2/1.4.1). Egress is default-deny with an FQDN allowlist.

terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 5.40" }
  }
}

data "aws_region" "current" {}

locals {
  pci_tags = merge(var.tags, { "compliance-scope" = "pci-cde", "data-classification" = "restricted-pci" })
  azs      = slice(var.availability_zones, 0, 3)
  tiers = {
    app      = 0
    data     = 10
    endpoint = 20
    tgw      = 30
  }
  subnets = merge([
    for tier, offset in local.tiers : {
      for i, az in local.azs : "${tier}-${i}" => { tier = tier, az = az, cidr = cidrsubnet(var.cidr, 8, offset + i) }
    }
  ]...)
}

resource "aws_vpc" "cde" {
  cidr_block           = var.cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = merge(local.pci_tags, { Name = "cde" })
}

# Lock down the default SG: no rules at all (PCI 1.2.1, Config rule vpc-default-security-group-closed)
resource "aws_default_security_group" "lockdown" {
  vpc_id = aws_vpc.cde.id
  tags   = merge(local.pci_tags, { Name = "cde-default-locked" })
}

resource "aws_subnet" "this" {
  for_each                = local.subnets
  vpc_id                  = aws_vpc.cde.id
  cidr_block              = each.value.cidr
  availability_zone       = each.value.az
  map_public_ip_on_launch = false
  tags                    = merge(local.pci_tags, { Name = "cde-${each.key}", tier = each.value.tier })
}

# ---- Route tables: app -> TGW (inspected); data -> nothing but local + endpoints
resource "aws_route_table" "app" {
  vpc_id = aws_vpc.cde.id
  tags   = merge(local.pci_tags, { Name = "cde-app" })
}

resource "aws_route" "app_default_via_inspection" {
  route_table_id         = aws_route_table.app.id
  destination_cidr_block = "0.0.0.0/0"
  transit_gateway_id     = var.transit_gateway_id
  depends_on             = [aws_ec2_transit_gateway_vpc_attachment.cde]
}

resource "aws_route_table" "isolated" {
  vpc_id = aws_vpc.cde.id
  tags   = merge(local.pci_tags, { Name = "cde-isolated" })
}

resource "aws_route_table_association" "this" {
  for_each       = local.subnets
  subnet_id      = aws_subnet.this[each.key].id
  route_table_id = each.value.tier == "app" ? aws_route_table.app.id : aws_route_table.isolated.id
}

resource "aws_ec2_transit_gateway_vpc_attachment" "cde" {
  transit_gateway_id                              = var.transit_gateway_id
  vpc_id                                          = aws_vpc.cde.id
  subnet_ids                                      = [for k, s in aws_subnet.this : s.id if local.subnets[k].tier == "tgw"]
  transit_gateway_default_route_table_association = false
  transit_gateway_default_route_table_propagation = false
  appliance_mode_support                          = "enable"
  tags                                            = merge(local.pci_tags, { Name = "cde-attachment" })
}

# Dedicated TGW route table: CDE can only reach the inspection VPC.
resource "aws_ec2_transit_gateway_route_table" "cde" {
  transit_gateway_id = var.transit_gateway_id
  tags               = merge(local.pci_tags, { Name = "tgw-rt-cde" })
}

resource "aws_ec2_transit_gateway_route_table_association" "cde" {
  transit_gateway_attachment_id  = aws_ec2_transit_gateway_vpc_attachment.cde.id
  transit_gateway_route_table_id = aws_ec2_transit_gateway_route_table.cde.id
}

resource "aws_ec2_transit_gateway_route" "cde_to_inspection" {
  destination_cidr_block         = "0.0.0.0/0"
  transit_gateway_attachment_id  = var.inspection_attachment_id
  transit_gateway_route_table_id = aws_ec2_transit_gateway_route_table.cde.id
}

# ---- Security groups: tier-to-tier only, referenced by SG id, never CIDR 0.0.0.0/0
resource "aws_security_group" "app" {
  name        = "cde-app"
  description = "payment-api / tokenizer"
  vpc_id      = aws_vpc.cde.id
  tags        = local.pci_tags
}

resource "aws_security_group" "data" {
  name        = "cde-data"
  description = "card vault database"
  vpc_id      = aws_vpc.cde.id
  tags        = local.pci_tags
}

resource "aws_security_group" "endpoints" {
  name        = "cde-endpoints"
  description = "VPC interface endpoints"
  vpc_id      = aws_vpc.cde.id
  tags        = local.pci_tags
}

resource "aws_vpc_security_group_ingress_rule" "app_from_edge" {
  security_group_id = aws_security_group.app.id
  cidr_ipv4         = var.edge_cidr
  from_port         = 8443
  to_port           = 8443
  ip_protocol       = "tcp"
  description       = "From edge ALB via inspection firewall"
  tags              = local.pci_tags
}

resource "aws_vpc_security_group_ingress_rule" "data_from_app" {
  security_group_id            = aws_security_group.data.id
  referenced_security_group_id = aws_security_group.app.id
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
  tags                         = local.pci_tags
}

resource "aws_vpc_security_group_ingress_rule" "endpoints_from_vpc" {
  security_group_id = aws_security_group.endpoints.id
  cidr_ipv4         = var.cidr
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
  tags              = local.pci_tags
}

resource "aws_vpc_security_group_egress_rule" "app_to_data" {
  security_group_id            = aws_security_group.app.id
  referenced_security_group_id = aws_security_group.data.id
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
  tags                         = local.pci_tags
}

resource "aws_vpc_security_group_egress_rule" "app_to_endpoints" {
  security_group_id            = aws_security_group.app.id
  referenced_security_group_id = aws_security_group.endpoints.id
  from_port                    = 443
  to_port                      = 443
  ip_protocol                  = "tcp"
  tags                         = local.pci_tags
}

# ---- PrivateLink: AWS APIs without leaving the CDE
resource "aws_vpc_endpoint" "interface" {
  for_each            = toset(["kms", "secretsmanager", "logs", "sts", "ecr.api", "ecr.dkr", "ssm", "ssmmessages", "ec2messages"])
  vpc_id              = aws_vpc.cde.id
  service_name        = "com.amazonaws.${data.aws_region.current.name}.${each.value}"
  vpc_endpoint_type   = "Interface"
  private_dns_enabled = true
  subnet_ids          = [for k, s in aws_subnet.this : s.id if local.subnets[k].tier == "endpoint"]
  security_group_ids  = [aws_security_group.endpoints.id]
  tags                = merge(local.pci_tags, { Name = "cde-vpce-${each.value}" })
}

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.cde.id
  service_name      = "com.amazonaws.${data.aws_region.current.name}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.app.id, aws_route_table.isolated.id]
  # Data perimeter: only buckets in our org are reachable from the CDE (exfil control)
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow", Principal = "*", Action = "s3:*", Resource = "*",
      Condition = { StringEquals = { "aws:ResourceOrgID" = var.organization_id } }
    }]
  })
  tags = merge(local.pci_tags, { Name = "cde-vpce-s3" })
}

# ---- Flow logs: ALL traffic, to the central log archive (PCI 10.2.1)
resource "aws_flow_log" "cde" {
  vpc_id                   = aws_vpc.cde.id
  traffic_type             = "ALL"
  log_destination_type     = "s3"
  log_destination          = "arn:aws:s3:::${var.flow_log_bucket}/vpc-flow/cde/"
  max_aggregation_interval = 60
  log_format               = "$${version} $${account-id} $${interface-id} $${srcaddr} $${dstaddr} $${srcport} $${dstport} $${protocol} $${packets} $${bytes} $${start} $${end} $${action} $${log-status} $${vpc-id} $${subnet-id} $${tcp-flags} $${pkt-srcaddr} $${pkt-dstaddr} $${flow-direction} $${traffic-path}"
  tags                     = merge(local.pci_tags, { vpc = "cde" })
}

# ---- Network ACL on data tier: belt-and-braces stateless deny (only app tier may talk)
resource "aws_network_acl" "data" {
  vpc_id     = aws_vpc.cde.id
  subnet_ids = [for k, s in aws_subnet.this : s.id if local.subnets[k].tier == "data"]

  dynamic "ingress" {
    for_each = { for i, az in local.azs : i => cidrsubnet(var.cidr, 8, local.tiers.app + i) }
    content {
      rule_no    = 100 + ingress.key
      action     = "allow"
      protocol   = "tcp"
      from_port  = 5432
      to_port    = 5432
      cidr_block = ingress.value
    }
  }
  dynamic "egress" {
    for_each = { for i, az in local.azs : i => cidrsubnet(var.cidr, 8, local.tiers.app + i) }
    content {
      rule_no    = 100 + egress.key
      action     = "allow"
      protocol   = "tcp"
      from_port  = 1024
      to_port    = 65535
      cidr_block = egress.value
    }
  }
  tags = merge(local.pci_tags, { Name = "cde-data-nacl" })
}
