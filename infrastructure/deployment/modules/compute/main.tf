variable "environment" { type = string }
variable "vpc_id" { type = string }
variable "private_subnet_ids" { type = list(string) }
variable "api_image" { type = string }

# ECS Fargate cluster for api, ingestor, scheduler and worker. Task definitions and services
# are added when the account exists; the worker gets its own subnet and security group with
# egress only (no database route), mirroring the Compose networks.
resource "aws_ecs_cluster" "this" {
  name = "gojeta-${var.environment}"
  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

resource "aws_security_group" "worker" {
  name        = "gojeta-${var.environment}-worker"
  description = "Worker: outbound HTTPS only"
  vpc_id      = var.vpc_id
  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
