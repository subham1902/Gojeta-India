variable "environment" { type = string }
variable "subnet_ids" { type = list(string) }
variable "vpc_id" { type = string }
variable "kms_key_arn" { type = string }
variable "instance_class" { type = string }

resource "aws_db_subnet_group" "this" {
  name       = "gojeta-${var.environment}"
  subnet_ids = var.subnet_ids
}

resource "aws_security_group" "db" {
  name   = "gojeta-${var.environment}-db"
  vpc_id = var.vpc_id
}

resource "aws_db_instance" "this" {
  identifier                          = "gojeta-${var.environment}"
  engine                              = "postgres"
  engine_version                      = "16"
  instance_class                      = var.instance_class
  allocated_storage                   = 50
  storage_encrypted                   = true
  kms_key_id                          = var.kms_key_arn
  db_subnet_group_name                = aws_db_subnet_group.this.name
  vpc_security_group_ids              = [aws_security_group.db.id]
  username                            = "gojeta"
  manage_master_user_password         = true # stored in Secrets Manager, never in state as plain text
  backup_retention_period             = 35   # point-in-time recovery window (RPO <= 15 min proposal)
  deletion_protection                 = true
  multi_az                            = var.environment == "production"
  publicly_accessible                 = false
  iam_database_authentication_enabled = true
  performance_insights_enabled        = true
  skip_final_snapshot                 = false
  final_snapshot_identifier           = "gojeta-${var.environment}-final"
}
