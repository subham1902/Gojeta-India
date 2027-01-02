# Gojeta deployment skeleton (M9, G-ADR-028 §4 proposal). NOT APPLIED: applying needs the
# owner's cloud account, budget approval and the hosting decision.

module "network" {
  source      = "./modules/network"
  environment = var.environment
}

module "secrets" {
  source      = "./modules/secrets"
  environment = var.environment
}

module "storage" {
  source           = "./modules/storage"
  environment      = var.environment
  kms_key_arn      = module.secrets.kms_key_arn
  retention_days   = var.evidence_retention_days
  object_lock_mode = var.object_lock_mode
}

module "database" {
  source         = "./modules/database"
  environment    = var.environment
  subnet_ids     = module.network.private_subnet_ids
  vpc_id         = module.network.vpc_id
  kms_key_arn    = module.secrets.kms_key_arn
  instance_class = var.db_instance_class
}

module "compute" {
  source             = "./modules/compute"
  environment        = var.environment
  vpc_id             = module.network.vpc_id
  private_subnet_ids = module.network.private_subnet_ids
  api_image          = var.api_image
}

output "evidence_bucket" {
  value = module.storage.bucket_name
}
