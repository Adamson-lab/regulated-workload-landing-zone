# Production composition. Each module runs in the account that owns it,
# via assume-role provider aliases. Apply order is enforced by data dependencies:
# organization -> log-archive -> security-tooling -> per-workload (kms, network, baseline, backup)

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.70" }
  }
  backend "s3" {
    # Configured with -backend-config=backend.hcl (state bucket is itself Object-Locked + KMS)
  }
}

locals {
  tags = {
    "owner"               = "platform-security"
    "data-classification" = "confidential"
    "compliance-scope"    = "shared"
    "managed-by"          = "terraform/regulated-landing-zone"
    "cost-center"         = var.cost_center
  }
  role = "OrganizationAccountAccessRole"
}

provider "aws" {
  alias  = "management"
  region = var.home_region
  default_tags { tags = local.tags }
}

provider "aws" {
  alias  = "log_archive"
  region = var.home_region
  assume_role { role_arn = "arn:aws:iam::${var.accounts.log_archive}:role/${local.role}" }
  default_tags { tags = local.tags }
}

provider "aws" {
  alias  = "security"
  region = var.home_region
  assume_role { role_arn = "arn:aws:iam::${var.accounts.security}:role/${local.role}" }
  default_tags { tags = local.tags }
}

provider "aws" {
  alias  = "pci_cde"
  region = var.home_region
  assume_role { role_arn = "arn:aws:iam::${var.accounts.pci_cde}:role/${local.role}" }
  default_tags { tags = merge(local.tags, { "compliance-scope" = "pci-cde", "data-classification" = "restricted-pci", "owner" = "payments" }) }
}

provider "aws" {
  alias  = "hipaa"
  region = var.home_region
  assume_role { role_arn = "arn:aws:iam::${var.accounts.hipaa}:role/${local.role}" }
  default_tags { tags = merge(local.tags, { "compliance-scope" = "hipaa", "data-classification" = "restricted-phi", "owner" = "clinical" }) }
}

# ------------------------------------------------------------ foundation
module "organization" {
  source    = "../../modules/organization"
  providers = { aws = aws.management }
  scp_dir   = "${path.root}/../../../policies/scp"
  tags      = local.tags
}

module "log_archive" {
  source            = "../../modules/log-archive"
  providers         = { aws = aws.log_archive }
  name_prefix       = var.name_prefix
  retention_days    = 2190
  auditor_role_arns = var.auditor_role_arns
  tags              = local.tags
}

module "security_tooling" {
  source              = "../../modules/security-tooling"
  providers           = { aws = aws.security }
  security_account_id = var.accounts.security
  regulated_ou_ids    = [for k in ["PCI-CDE", "PCI-Connected", "HIPAA", "SOC2-General"] : module.organization.ou_ids[k]]
  kms_key_arn         = module.log_archive.log_kms_key_arn
  tags                = local.tags
}

# ------------------------------------------------------------ PCI CDE account
module "pci_kms" {
  source              = "../../modules/kms"
  providers           = { aws = aws.pci_cde }
  data_classes        = ["pci", "confidential"]
  key_admin_role_arns = var.key_admin_role_arns
  key_user_role_arns  = { pci = [module.pci_baseline.deployer_role_arn] }
  tags                = module.pci_baseline.tags
}

module "pci_baseline" {
  source                   = "../../modules/workload-baseline"
  providers                = { aws = aws.pci_cde }
  compliance_scope         = "pci-cde"
  account_id               = var.accounts.pci_cde
  owner                    = "payments"
  github_repo              = var.github_repo
  github_oidc_provider_arn = "arn:aws:iam::${var.accounts.pci_cde}:oidc-provider/token.actions.githubusercontent.com"
  auditor_principal_arns   = var.auditor_role_arns
  alert_emails             = var.alert_emails
  tags                     = local.tags
}

module "pci_network" {
  source                   = "../../modules/network-cde"
  providers                = { aws = aws.pci_cde }
  cidr                     = "10.40.0.0/16"
  availability_zones       = var.availability_zones
  transit_gateway_id       = var.transit_gateway_id
  inspection_attachment_id = var.inspection_attachment_id
  edge_cidr                = "10.30.0.0/16"
  organization_id          = module.organization.organization_id
  flow_log_bucket          = module.log_archive.archive_bucket
  tags                     = module.pci_baseline.tags
}

module "pci_backup" {
  source                  = "../../modules/backup"
  providers               = { aws = aws.pci_cde }
  kms_key_arn             = module.pci_kms.key_arns["pci"]
  cross_account_vault_arn = var.backup_vault_arns.pci
  tags                    = module.pci_baseline.tags
}

# ------------------------------------------------------------ HIPAA account
module "hipaa_baseline" {
  source                   = "../../modules/workload-baseline"
  providers                = { aws = aws.hipaa }
  compliance_scope         = "hipaa"
  account_id               = var.accounts.hipaa
  owner                    = "clinical"
  github_repo              = var.github_repo
  github_oidc_provider_arn = "arn:aws:iam::${var.accounts.hipaa}:oidc-provider/token.actions.githubusercontent.com"
  auditor_principal_arns   = var.auditor_role_arns
  alert_emails             = var.alert_emails
  tags                     = local.tags
}

module "hipaa_kms" {
  source              = "../../modules/kms"
  providers           = { aws = aws.hipaa }
  data_classes        = ["phi", "confidential"]
  key_admin_role_arns = var.key_admin_role_arns
  key_user_role_arns  = { phi = [module.hipaa_baseline.deployer_role_arn] }
  tags                = module.hipaa_baseline.tags
}

module "hipaa_backup" {
  source                  = "../../modules/backup"
  providers               = { aws = aws.hipaa }
  kms_key_arn             = module.hipaa_kms.key_arns["phi"]
  cross_account_vault_arn = var.backup_vault_arns.hipaa
  tags                    = module.hipaa_baseline.tags
}
