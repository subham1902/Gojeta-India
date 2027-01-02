variable "environment" {
  description = "staging or production"
  type        = string
  validation {
    condition     = contains(["staging", "production"], var.environment)
    error_message = "environment must be staging or production"
  }
}

variable "region" {
  description = "Primary region (proposal: India, ap-south-1)"
  type        = string
  default     = "ap-south-1"
}

variable "backup_region" {
  description = "Region for backup copies and object replication (proposal: ap-south-2)"
  type        = string
  default     = "ap-south-2"
}

variable "evidence_retention_days" {
  description = "Object Lock default retention for evidence (owner to ratify)"
  type        = number
  default     = 365
}

variable "object_lock_mode" {
  description = "GOVERNANCE for staging, COMPLIANCE for production"
  type        = string
  default     = "GOVERNANCE"
}

variable "db_instance_class" {
  type    = string
  default = "db.t4g.medium"
}

variable "api_image" {
  description = "Signed image reference by digest (from the GitHub release)"
  type        = string
}
