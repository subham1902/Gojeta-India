# Deployment (OpenTofu skeleton, not applied)

Written in M9 from the hosting proposal in G-ADR-028 §4 (AWS, India regions). **It has never been applied.** Applying it needs the owner's cloud account and budget approval, and the hosting decision.

```bash
tofu init -backend=false
tofu validate
tofu plan -var-file=environments/staging.tfvars   # needs AWS credentials
```

What it covers: VPC with separate worker-egress subnets, KMS key with rotation, evidence bucket with versioning, Object Lock (GOVERNANCE in staging, COMPLIANCE in production) and KMS encryption, PostgreSQL 16 with 35-day point-in-time recovery and a managed master password, ECS cluster and the worker's egress-only security group.

Still to write when the account exists: state backend, ECS task definitions and services, ElastiCache Redis, load balancer and TLS, cross-region backup copies and bucket replication, alarms, and IAM roles per service.
