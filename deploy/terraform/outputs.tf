output "alb_dns_name" {
  value = aws_lb.this.dns_name
}

output "redis_primary_endpoint" {
  value = aws_elasticache_replication_group.redis.primary_endpoint_address
}

output "postgres_endpoint" {
  value = aws_db_instance.postgres.address
}

output "ecs_cluster_name" {
  value = aws_ecs_cluster.this.name
}

output "kms_key_arn" {
  value = aws_kms_key.this.arn
}

output "runtime_secret_arn" {
  value = aws_secretsmanager_secret.runtime.arn
}
