variable "environment" { type = string }

# KMS key for the secret-store KEK, database and evidence encryption.
resource "aws_kms_key" "this" {
  description             = "gojeta-${var.environment}"
  enable_key_rotation     = true
  deletion_window_in_days = 30
}

resource "aws_kms_alias" "this" {
  name          = "alias/gojeta-${var.environment}"
  target_key_id = aws_kms_key.this.key_id
}

output "kms_key_arn" { value = aws_kms_key.this.arn }
